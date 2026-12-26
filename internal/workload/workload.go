// Package workload logs in GitHub Actions jobs and Kubernetes pods with the
// tokens their platform signs for them, and Linux hosts with ones they sign
// themselves. It checks a token with its issuer's
// keys, then the claims a role asks for. Which roles there are is in
// internal/config, and sessions and the counts of failed logins are in
// internal/store.
//
// The only thing a Service remembers is the issuers' public keys, which any
// server can fetch again.
package workload

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/autobutler-org/fob/internal/account"
	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/hostkey"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

// sessionTTL is how long a workload's session lasts. A pod or a job can keep
// access for this long after it is gone, on top of what is left of its token.
const sessionTTL = 15 * time.Minute

var (
	// ErrToken is returned for a token that is malformed, has a wrong
	// signature or algorithm, or is for another issuer or audience.
	ErrToken = errors.New("the token is not valid")
	// ErrExpired is returned for a token that was good.
	ErrExpired = errors.New("the token has expired")
	// ErrUnknownKey is returned for a token signed with a key that the issuer
	// is not known to have.
	ErrUnknownKey = errors.New("the token's signing key is unknown")
	// ErrClaims is returned when the role is not for this token, or there is
	// no such role or issuer.
	ErrClaims = errors.New("the token cannot take this role")
	// ErrUnavailable is returned while an issuer's keys were never fetched.
	ErrUnavailable = errors.New("the issuer's keys are not available")
)

// clockSkew is how far ahead a host's clock may be.
const clockSkew = time.Minute

// The signatures accepted from OIDC issuers and from hosts. "none" and the ones
// that use a shared secret are not among them.
var (
	algorithms     = []jose.SignatureAlgorithm{jose.RS256, jose.ES256}
	hostAlgorithms = []jose.SignatureAlgorithm{jose.EdDSA}
)

// Observe is told of each request for an issuer's keys: the issuer's kind, how
// long it took, and whether it worked.
type Observe func(ctx context.Context, provider string, took time.Duration, ok bool)

// Service logs workloads in on one server.
type Service struct {
	store   *store.Store
	roles   map[string]policy.Role
	issuers map[string]*issuer
}

// New returns a Service for the issuers and roles of cfg. It reads key files,
// and leaves other issuers for the first login, so that a server starts while
// one is down. transport is for reaching issuers, nil for the default.
func New(cfg config.Config, st *store.Store, transport http.RoundTripper, observe Observe) (*Service, error) {
	s := &Service{store: st, roles: cfg.Roles, issuers: make(map[string]*issuer, len(cfg.Issuers))}
	for _, name := range slices.Sorted(maps.Keys(cfg.Issuers)) {
		i := newIssuer(name, cfg.Issuers[name], transport, observe)
		if i.KeysFile != "" {
			if err := i.Check(context.Background()); err != nil {
				return nil, fmt.Errorf("issuers: %s: %w", name, err)
			}
		}
		s.issuers[name] = i
	}
	return s, nil
}

// Check fetches the keys of the issuer called name and says what is wrong if it
// cannot.
func Check(ctx context.Context, name string, cfg config.Issuer) error {
	return newIssuer(name, cfg, nil, func(context.Context, string, time.Duration, bool) {}).Check(ctx)
}

// Method returns the Session.Method of issuer's workloads, or "none" if there
// is no such issuer.
func (s *Service) Method(issuer string) string {
	if i, ok := s.issuers[issuer]; ok {
		return i.Method()
	}
	return "none"
}

// Current reports whether session is still good under the config this server
// has. A host's is not once its key is gone from the issuer of its role.
func (s *Service) Current(session store.Session) bool {
	if session.Method != store.MethodHost {
		return true
	}
	i := s.issuers[s.roles[session.Role].Issuer]
	return i != nil && i.HostKey != "" && session.Identity == i.host()
}

// host is who the holder of the issuer's host key is: its name, and which key
// it has.
func (i *issuer) host() string {
	public, err := hostkey.ParsePublic(i.HostKey)
	if err != nil {
		return "" // config.Parse has refused it
	}
	return i.name + " key " + hostkey.ID(public)
}

// Login checks that token was signed by issuer and can take role, and starts a
// session. remote is the client's address and port. entry is written to the audit
// log with the session. After a failure it says who the token is genuinely about,
// if anyone, and writing it is left to the caller.
func (s *Service) Login(ctx context.Context, entry *store.Entry, issuer, role string, token redact.Value, remote string) (redact.Value, store.Session, error) {
	from := store.WorkloadSource{Address: account.Network(remote)}
	i := s.issuers[issuer]
	if i != nil {
		from.Issuer = issuer
		if s.roles[role].Issuer == issuer {
			from.Role = role
			entry.Role = role
		}
	}
	if err := s.store.CheckWorkloadLimit(ctx, from); err != nil {
		return redact.Value{}, store.Session{}, err
	}
	identity, err := s.check(ctx, i, issuer, role, token)
	entry.Subject = identity
	if errors.Is(err, ErrUnavailable) {
		return redact.Value{}, store.Session{}, err
	}
	if err != nil {
		return redact.Value{}, store.Session{}, errors.Join(err, s.store.CountWorkloadFailure(ctx, from))
	}
	return s.store.Start(ctx, entry, func(st *store.Store) (redact.Value, store.Session, error) {
		return st.NewSession(ctx, i.Method(), identity, role, sessionTTL)
	})
}

// check returns who the token is about, also when it is good and only the role is
// not for it. The role is looked at last, so only those who have a good token
// can find out which roles there are.
func (s *Service) check(ctx context.Context, i *issuer, issuer, role string, token redact.Value) (string, error) {
	if i == nil {
		return "", ErrClaims
	}
	claims, err := i.verify(ctx, string(token.Reveal()))
	if err != nil {
		return "", err
	}
	text := func(name string) string { v, _ := claims[name].(string); return v }
	identity := text("repository") + " run " + text("run_id")
	switch {
	case i.HostKey != "":
		identity = i.host()
	case i.Kubernetes != "":
		identity = text("sub")
	}
	if !s.roles[role].Matches(issuer, claims) {
		return identity, ErrClaims
	}
	return identity, nil
}

// verify checks everything about a token but what its claims are good for, and
// returns them.
func (i *issuer) verify(ctx context.Context, token string) (map[string]any, error) {
	accepted := algorithms
	if i.HostKey != "" {
		accepted = hostAlgorithms
	}
	parsed, err := jose.ParseSignedCompact(token, accepted)
	if err != nil || len(parsed.Signatures) != 1 || parsed.Signatures[0].Header.KeyID == "" {
		return nil, ErrToken
	}
	kid := parsed.Signatures[0].Header.KeyID
	keys, err := i.keysWith(ctx, kid)
	if err != nil {
		return nil, err
	}
	cfg := &oidc.Config{ClientID: i.Audience, SupportedSigningAlgs: []string{string(parsed.Signatures[0].Header.Algorithm)}}
	good, err := oidc.NewVerifier(keys.issuer, &oidc.StaticKeySet{PublicKeys: keys.byID[kid]}, cfg).Verify(ctx, token)
	if _, ok := errors.AsType[*oidc.TokenExpiredError](err); ok {
		return nil, ErrExpired
	}
	claims := map[string]any{}
	if err != nil || good.Claims(&claims) != nil {
		return nil, ErrToken // the reason can quote the token
	}
	// A platform decides how long its tokens last. A host would decide for
	// itself, so nobody who copied a token may use it for long.
	if i.HostKey != "" && (good.Expiry.Sub(good.IssuedAt) > hostkey.TokenLife || time.Until(good.IssuedAt) > clockSkew) {
		return nil, ErrToken
	}
	return claims, nil
}
