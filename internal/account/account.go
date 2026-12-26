// Package account logs people in with a password and lets them change it. It
// puts the steps in the order that makes them safe: an attempt is counted
// first, then the password is checked, then the store acts on the result only
// if the password is still the one that was checked. The rules for passwords
// are in internal/password, and the counts and sessions in internal/store.
package account

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/autobutler-org/fob/internal/password"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
)

// Service logs people in on one server.
type Service struct {
	store  *store.Store
	hasher *password.Hasher
	places chan struct{}
}

// maxWait is how long a login waits for a place.
const maxWait = 2 * time.Second

// New returns a Service for a server whose database pool has pool connections,
// at least 2. Logins for one username wait for each other in the database, so
// only as many run at once as leave half of the pool to everything else.
func New(st *store.Store, hasher *password.Hasher, pool int32) *Service {
	return &Service{st, hasher, make(chan struct{}, pool/2)}
}

// enter waits for a place, before the attempt is counted or uses a database
// connection. Call leave when done with it.
func (s *Service) enter(ctx context.Context) (leave func(), err error) {
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case s.places <- struct{}{}:
		return func() { <-s.places }, nil
	case <-timer.C:
		return nil, password.ErrBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Login checks a password and starts a session. Whatever is wrong with the
// username or the password, the error is store.ErrLogin and one hash was
// computed. remote is the client's address and port. entry is written to the
// audit log with the session; that of a failure is left to the caller.
func (s *Service) Login(ctx context.Context, entry *store.Entry, username string, pw redact.Value, remote string) (redact.Value, store.Session, error) {
	leave, err := s.enter(ctx)
	if err != nil {
		return redact.Value{}, store.Session{}, err
	}
	defer leave()
	credential, rehashed, err := s.check(ctx, username, pw, remote)
	if err != nil {
		return redact.Value{}, store.Session{}, err
	}
	return s.store.Start(ctx, entry, func(st *store.Store) (redact.Value, store.Session, error) {
		return st.Login(ctx, username, credential, rehashed)
	})
}

// Setup sets username's password with a one-time code, and starts a session.
func (s *Service) Setup(ctx context.Context, entry *store.Entry, username string, code, pw redact.Value, remote string) (token redact.Value, session store.Session, err error) {
	if err := password.Check(username, pw); err != nil {
		return token, session, err
	}
	leave, err := s.enter(ctx)
	if err != nil {
		return token, session, err
	}
	defer leave()
	attempt, err := s.store.BeginAttempt(ctx, username, Network(remote))
	if err != nil {
		return token, session, err
	}
	if err := s.store.CheckSetupCode(ctx, username, code); err != nil {
		return token, session, err
	}
	hash, err := s.hasher.Hash(ctx, pw)
	if err != nil {
		return token, session, s.notChecked(ctx, attempt, err)
	}
	// Nothing may fail after Setup: it uses up the code.
	if err := s.store.Succeeded(ctx, attempt); err != nil {
		return token, session, err
	}
	return s.store.Start(ctx, entry, func(st *store.Store) (redact.Value, store.Session, error) {
		return st.Setup(ctx, username, code, hash)
	})
}

// ChangePassword replaces the password of the person who holds session, and
// ends their other sessions.
func (s *Service) ChangePassword(ctx context.Context, entry *store.Entry, session store.Session, current, next redact.Value, remote string) error {
	if err := password.Check(session.Identity, next); err != nil {
		return err
	}
	leave, err := s.enter(ctx)
	if err != nil {
		return err
	}
	defer leave()
	credential, _, err := s.check(ctx, session.Identity, current, remote)
	if err != nil {
		return err
	}
	hash, err := s.hasher.Hash(ctx, next)
	if err != nil {
		return err
	}
	return s.store.Do(ctx, entry, func(st *store.Store) error {
		return st.ChangePassword(ctx, session.Identity, credential, hash, session.ID)
	})
}

func (s *Service) check(ctx context.Context, username string, pw redact.Value, remote string) (c store.Credential, rehashed redact.Value, err error) {
	attempt, err := s.store.BeginAttempt(ctx, username, Network(remote))
	if err != nil {
		return c, rehashed, err
	}
	if c, err = s.store.Credential(ctx, username); err != nil {
		return c, rehashed, err
	}
	ok, rehashed, err := s.hasher.Verify(ctx, c.Hash, pw)
	if err != nil {
		return c, rehashed, s.notChecked(ctx, attempt, err)
	}
	if !ok {
		return c, rehashed, store.ErrLogin
	}
	return c, rehashed, s.store.Succeeded(ctx, attempt)
}

// notChecked gives back an attempt that found the server busy, so that a flood
// of logins does not lock out the people it holds up.
func (s *Service) notChecked(ctx context.Context, attempt store.Attempt, err error) error {
	if errors.Is(err, password.ErrBusy) {
		return errors.Join(err, s.store.NotChecked(ctx, attempt))
	}
	return err
}

// Network is what a client counts as: its IPv4 address, or its IPv6 /64,
// which is what one customer gets.
func Network(remote string) string {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return "unknown"
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is4() {
		return ip.String()
	}
	prefix, err := ip.Prefix(64)
	if err != nil {
		return "unknown"
	}
	return prefix.String()
}
