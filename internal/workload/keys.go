package workload

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/hostkey"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

const (
	// refreshEvery is the least time between two fetches of an issuer's keys.
	// Anyone can send a token with an unknown key.
	refreshEvery = time.Minute
	// retryEvery is the same while there are no keys at all, when nobody can
	// log in.
	retryEvery = 10 * time.Second
	// maxAge is when keys are fetched again without being asked, so that one
	// the issuer has withdrawn stops working. If that fails the old ones stay.
	maxAge = time.Hour

	fetchTimeout = 5 * time.Second
	maxKeys      = 1 << 20 // bytes
)

// keySet is an issuer's keys at one time.
type keySet struct {
	issuer  string // the iss of its tokens
	byID    map[string][]crypto.PublicKey
	fetched time.Time
}

type issuer struct {
	config.Issuer
	name      string // in the config
	transport http.RoundTripper
	observe   Observe
	// account is where Kubernetes puts the server's own service account.
	account string

	held atomic.Pointer[keySet]
	mu   sync.Mutex // held while fetching
	// tried is when keys were last asked for.
	tried time.Time
	now   func() time.Time
}

func newIssuer(name string, cfg config.Issuer, transport http.RoundTripper, observe Observe) *issuer {
	return &issuer{Issuer: cfg, name: name, transport: transport, observe: observe, account: "/var/run/secrets/kubernetes.io/serviceaccount", now: time.Now}
}

// Check fetches the keys now.
func (i *issuer) Check(ctx context.Context) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.refresh(ctx)
}

// keysWith returns the issuer's keys, which have one named kid. It fetches
// them if the ones it has will not do.
func (i *issuer) keysWith(ctx context.Context, kid string) (*keySet, error) {
	good := func(k *keySet) bool { return k != nil && len(k.byID[kid]) > 0 && i.now().Sub(k.fetched) < maxAge }
	if k := i.held.Load(); good(k) {
		return k, nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if k := i.held.Load(); good(k) {
		return k, nil
	}
	wait := refreshEvery
	if i.held.Load() == nil {
		wait = retryEvery
	}
	if i.now().Sub(i.tried) >= wait {
		_ = i.refresh(ctx) // `fob doctor --config` shows the reason
	}
	k := i.held.Load()
	switch {
	case k == nil:
		return nil, ErrUnavailable
	case len(k.byID[kid]) == 0:
		return nil, ErrUnknownKey
	}
	return k, nil
}

func (i *issuer) refresh(ctx context.Context) error {
	i.tried = i.now()
	// Not the caller's own deadline: others wait for these keys too.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()
	k, err := i.fetch(ctx)
	if err != nil {
		return err
	}
	k.fetched = i.now()
	i.held.Store(k)
	return nil
}

func (i *issuer) fetch(ctx context.Context) (*keySet, error) {
	if i.HostKey != "" {
		public, err := hostkey.ParsePublic(i.HostKey)
		if err != nil {
			return nil, fmt.Errorf("host_key: %w", err)
		}
		return &keySet{issuer: i.name, byID: map[string][]crypto.PublicKey{hostkey.ID(public): {public}}}, nil
	}
	if i.KeysFile != "" {
		raw, err := os.ReadFile(i.KeysFile)
		if err != nil {
			return nil, fmt.Errorf("read the issuer's keys (check keys_file): %w", err)
		}
		k, err := parseKeys(raw)
		if err != nil {
			return nil, fmt.Errorf("%s (use the output of `kubectl get --raw /openid/v1/jwks`): %w", i.KeysFile, err)
		}
		k.issuer = i.URL
		return k, nil
	}
	discover := i.discover
	if i.Kubernetes == config.InCluster {
		discover = i.askCluster
	}
	start := time.Now()
	k, err := discover(ctx)
	i.observe(ctx, i.Method(), time.Since(start), err == nil)
	return k, err
}

// client does not follow redirects: they could lead away from TLS, or take the
// server's own token along.
func client(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (i *issuer) discover(ctx context.Context) (*keySet, error) {
	c := client(i.transport)
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, c), i.URL)
	if err != nil {
		return nil, fmt.Errorf("discover the issuer (check its url, and that this server can reach it): %w", err)
	}
	var found struct {
		KeysURL string `json:"jwks_uri"`
	}
	if err := provider.Claims(&found); err != nil {
		return nil, fmt.Errorf("discover the issuer: %w", err)
	}
	if !strings.HasPrefix(found.KeysURL, "https://") {
		return nil, errors.New("the issuer's jwks_uri is not an https:// URL: use keys_file")
	}
	raw, err := get(ctx, c, found.KeysURL, "")
	if err != nil {
		return nil, err
	}
	k, err := parseKeys(raw)
	if err != nil {
		return nil, err
	}
	k.issuer = i.URL
	return k, nil
}

// askCluster gets the issuer's name and keys from the API server of the
// cluster Fob runs in. Every service account may read them.
func (i *issuer) askCluster(ctx context.Context) (*keySet, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("this is not a pod: run it in the cluster, or use kubernetes: external")
	}
	// Kubernetes replaces both files now and then.
	token, err := os.ReadFile(filepath.Join(i.account, "token"))
	if err != nil {
		return nil, fmt.Errorf("read the pod's service account token (check automountServiceAccountToken): %w", err)
	}
	pem, err := os.ReadFile(filepath.Join(i.account, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("read the cluster's certificate authority: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("the cluster's ca.crt holds no certificate: check the pod's service account")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	c, base, bearer := client(transport), "https://"+net.JoinHostPort(host, port), strings.TrimSpace(string(token))

	raw, err := get(ctx, c, base+"/.well-known/openid-configuration", bearer)
	if err != nil {
		return nil, err
	}
	var found struct {
		Issuer string `json:"issuer"`
	}
	if json.Unmarshal(raw, &found) != nil || found.Issuer == "" {
		return nil, errors.New("the cluster did not name its issuer: use kubernetes: external")
	}
	if raw, err = get(ctx, c, base+"/openid/v1/jwks", bearer); err != nil {
		return nil, err
	}
	k, err := parseKeys(raw)
	if err != nil {
		return nil, err
	}
	k.issuer = found.Issuer
	return k, nil
}

func get(ctx context.Context, c *http.Client, url, bearer string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("ask the issuer: %w", err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ask the issuer (check that this server can reach it): %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", url, resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxKeys))
	if err != nil {
		return nil, fmt.Errorf("read the issuer's answer: %w", err)
	}
	return raw, nil
}

// parseKeys reads a JWK set and keeps the keys that Fob can check a signature
// with. Others are normal: an issuer can have keys for other uses.
func parseKeys(raw []byte) (*keySet, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(raw, &set) != nil {
		return nil, errors.New("the keys are not a JWK set")
	}
	k := &keySet{byID: map[string][]crypto.PublicKey{}}
	for _, one := range set.Keys {
		var key jose.JSONWebKey
		if json.Unmarshal(one, &key) != nil || key.KeyID == "" || key.Use != "" && key.Use != "sig" {
			continue
		}
		switch key.Key.(type) {
		case *rsa.PublicKey, *ecdsa.PublicKey:
			k.byID[key.KeyID] = append(k.byID[key.KeyID], key.Key)
		}
	}
	if len(k.byID) == 0 {
		return nil, errors.New("the JWK set has no RSA or ECDSA signing key with a kid")
	}
	return k, nil
}
