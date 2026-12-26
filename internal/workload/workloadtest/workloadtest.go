// Package workloadtest is an issuer of workload tokens for tests.
package workloadtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/hostkey"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Audience is what the tokens are for.
const Audience = "https://fob.example.com"

// Key signs tokens.
type Key struct {
	ID        string
	Algorithm jose.SignatureAlgorithm
	Private   crypto.Signer
}

// RSA returns a new RS256 key.
func RSA(t testing.TB, id string) Key {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return Key{id, jose.RS256, private}
}

// EC returns a new ES256 key.
func EC(t testing.TB, id string) Key {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Key{id, jose.ES256, private}
}

// Host returns a new host key, and its public part for the config.
func Host(t testing.TB) (key Key, public string) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Key{hostkey.ID(pub), jose.EdDSA, private}, base64.StdEncoding.EncodeToString(pub)
}

// Sign returns a token with claims.
func (k Key) Sign(t testing.TB, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: k.Algorithm, Key: jose.JSONWebKey{Key: k.Private, KeyID: k.ID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// JWKS returns the public halves of keys as a JWK set.
func JWKS(t testing.TB, keys ...Key) []byte {
	t.Helper()
	set := jose.JSONWebKeySet{}
	for _, k := range keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: k.Private.Public(), KeyID: k.ID, Algorithm: string(k.Algorithm), Use: "sig"})
	}
	raw, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// WriteJWKS writes a JWK set to a new file and returns its path.
func WriteJWKS(t testing.TB, keys ...Key) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys.jwks")
	if err := os.WriteFile(path, JWKS(t, keys...), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// With returns claims with changes. A nil value removes a claim.
func With(claims, changes map[string]any) map[string]any {
	out := maps.Clone(claims)
	for name, value := range changes {
		if out[name] = value; value == nil {
			delete(out, name)
		}
	}
	return out
}

// Times returns the claims that make a token good now.
func Times() map[string]any {
	now := time.Now()
	return map[string]any{"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
}

// GitHub returns the claims of a deploy job on the main branch of repository
// 123456, in the environment production.
func GitHub(iss string) map[string]any {
	return With(Times(), map[string]any{
		"iss": iss, "aud": Audience, "sub": "repo:acme/app:environment:production", "repository": "acme/app", "run_id": "42",
		"repository_id": "123456", "repository_owner_id": "7890", "environment": "production", "ref": "refs/heads/main", "event_name": "push",
	})
}

// Kubernetes returns the claims of a service account's projected token.
func Kubernetes(iss, namespace, account string) map[string]any {
	return With(Times(), map[string]any{
		"iss": iss, "aud": []string{Audience}, "sub": "system:serviceaccount:" + namespace + ":" + account,
		"kubernetes.io": map[string]any{"namespace": namespace},
	})
}

// HostClaims returns the claims of a host's token. issuer is its name in the
// config.
func HostClaims(issuer string) map[string]any {
	return With(Times(), map[string]any{"iss": issuer, "aud": Audience, "sub": issuer, "nbf": nil})
}

// Issuer serves discovery and keys, at the paths that Kubernetes uses.
type Issuer struct {
	*httptest.Server
	mu      sync.Mutex
	jwks    []byte
	down    bool
	fetches int
	bearer  string
}

// NewIssuer starts an issuer with keys.
func NewIssuer(t testing.TB, keys ...Key) *Issuer {
	t.Helper()
	i := &Issuer{jwks: JWKS(t, keys...)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		i.mu.Lock()
		defer i.mu.Unlock()
		if i.down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": i.URL, "jwks_uri": i.URL + "/openid/v1/jwks"})
	})
	mux.HandleFunc("GET /openid/v1/jwks", func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		defer i.mu.Unlock()
		i.fetches++
		i.bearer = r.Header.Get("Authorization")
		if i.down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write(i.jwks)
	})
	i.Server = httptest.NewTLSServer(mux)
	t.Cleanup(i.Close)
	return i
}

// SetKeys replaces the keys.
func (i *Issuer) SetKeys(t testing.TB, keys ...Key) {
	t.Helper()
	raw := JWKS(t, keys...)
	i.mu.Lock()
	defer i.mu.Unlock()
	i.jwks = raw
}

// SetDown makes every request fail, or work again.
func (i *Issuer) SetDown(down bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.down = down
}

// Fetches returns how often the keys were asked for, and the Authorization
// header of the last time.
func (i *Issuer) Fetches() (n int, bearer string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.fetches, i.bearer
}
