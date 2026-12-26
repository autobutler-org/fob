package workload

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/hostkey"
	test "github.com/autobutler-org/fob/internal/workload/workloadtest"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// clock is a time that a test moves.
type clock struct{ now time.Time }

func (c *clock) forward(d time.Duration) { c.now = c.now.Add(d) }

func discovered(t *testing.T, remote *test.Issuer) (*issuer, *clock) {
	t.Helper()
	i := newIssuer("test", config.Issuer{URL: remote.URL, Audience: test.Audience}, remote.Client().Transport, func(context.Context, string, time.Duration, bool) {})
	c := &clock{time.Now()}
	i.now = func() time.Time { return c.now }
	return i, c
}

func TestVerify(t *testing.T) {
	known, ec, stranger := test.RSA(t, "a"), test.EC(t, "e"), test.RSA(t, "a")
	remote := test.NewIssuer(t, known, ec)
	i, _ := discovered(t, remote)
	good := test.GitHub(remote.URL)
	with := func(changes map[string]any) string { return known.Sign(t, test.With(good, changes)) }

	// Signed with the public key as if it were a shared secret.
	hmac, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: jose.JSONWebKey{Key: test.JWKS(t, known), KeyID: "a"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	confused, err := jwt.Signed(hmac).Claims(good).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	ps := known
	ps.Algorithm = jose.PS256
	noKid := known
	noKid.ID = ""
	encode := base64.RawURLEncoding.EncodeToString
	valid := with(nil)
	parts := strings.Split(valid, ".")

	tests := []struct {
		name, token string
		want        error
	}{
		{"RS256", valid, nil},
		{"ES256", ec.Sign(t, good), nil},
		{"one of several audiences", with(map[string]any{"aud": []string{"x", test.Audience}}), nil},
		{"wrong audience", with(map[string]any{"aud": "https://other.example.com"}), ErrToken},
		{"a longer audience", with(map[string]any{"aud": test.Audience + "/"}), ErrToken},
		{"no audience", with(map[string]any{"aud": nil}), ErrToken},
		{"wrong issuer", with(map[string]any{"iss": "https://other.example.com"}), ErrToken},
		{"no issuer", with(map[string]any{"iss": nil}), ErrToken},
		{"wrong signature", stranger.Sign(t, good), ErrToken},
		{"changed claims", parts[0] + "." + encode([]byte(`{"iss":"x"}`)) + "." + parts[2], ErrToken},
		{"algorithm none", encode([]byte(`{"alg":"none","kid":"a"}`)) + "." + parts[1] + ".", ErrToken},
		{"algorithm HS256", confused, ErrToken},
		{"algorithm PS256", ps.Sign(t, good), ErrToken},
		{"no key ID", noKid.Sign(t, good), ErrToken},
		{"expired", with(map[string]any{"exp": time.Now().Add(-time.Second).Unix()}), ErrExpired},
		{"no expiry", with(map[string]any{"exp": nil}), ErrExpired},
		{"not yet", with(map[string]any{"nbf": time.Now().Add(time.Hour).Unix()}), ErrToken},
		{"not a token", "fob_x_y", ErrToken},
		{"nothing", "", ErrToken},
	}
	for _, tt := range tests {
		claims, err := i.verify(t.Context(), tt.token)
		if !errors.Is(err, tt.want) || (err == nil) != (claims["repository_id"] == "123456") {
			t.Errorf("%s: %v, %v, want %v", tt.name, claims, err, tt.want)
		}
	}
}

func TestVerifyHost(t *testing.T) {
	k, public := test.Host(t)
	stranger, _ := test.Host(t)
	posing := stranger
	posing.ID = k.ID
	rsa := test.RSA(t, k.ID)
	i := newIssuer("web1", config.Issuer{HostKey: public, Audience: test.Audience}, nil, nil)
	good := test.HostClaims("web1")
	with := func(changes map[string]any) string { return k.Sign(t, test.With(good, changes)) }
	at := func(iat, exp time.Duration) string {
		now := time.Now()
		return with(map[string]any{"iat": now.Add(iat).Unix(), "exp": now.Add(exp).Unix()})
	}
	own, err := hostkey.Create(filepath.Join(t.TempDir(), "host.key"))
	if err != nil {
		t.Fatal(err)
	}
	made, err := own.Token("web1", test.Audience)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, token string
		want        error
	}{
		{"good", with(nil), nil},
		{"a clock that is a little ahead", at(30*time.Second, 5*time.Minute+30*time.Second), nil},
		{"longer than 5 minutes", at(0, 5*time.Minute+time.Second), ErrToken},
		{"longer than 5 minutes, and nearly over", at(-time.Hour, time.Minute), ErrToken},
		{"made for later", at(time.Hour, time.Hour+time.Minute), ErrToken},
		{"no start", with(map[string]any{"iat": nil}), ErrToken},
		{"no expiry", with(map[string]any{"exp": nil}), ErrExpired},
		{"expired", at(-2*time.Minute, -time.Second), ErrExpired},
		{"wrong audience", with(map[string]any{"aud": "https://other.example.com"}), ErrToken},
		{"another host's name", with(map[string]any{"iss": "web2"}), ErrToken},
		{"another key", stranger.Sign(t, good), ErrUnknownKey},
		{"another key with this one's ID", posing.Sign(t, good), ErrToken},
		{"another algorithm", rsa.Sign(t, good), ErrToken},
		{"what the CLI signs, with an unknown key", string(made.Reveal()), ErrUnknownKey},
	}
	for _, tt := range tests {
		claims, err := i.verify(t.Context(), tt.token)
		if !errors.Is(err, tt.want) || (err == nil) != (claims["sub"] == "web1") {
			t.Errorf("%s: %v, %v, want %v", tt.name, claims, err, tt.want)
		}
	}
	i = newIssuer("web1", config.Issuer{HostKey: own.Public(), Audience: test.Audience}, nil, nil)
	if _, err := i.verify(t.Context(), string(made.Reveal())); err != nil {
		t.Errorf("what the CLI signs: %v", err)
	}

	// Only hosts may use EdDSA.
	remote := test.NewIssuer(t, k, test.RSA(t, "a"))
	j, _ := discovered(t, remote)
	if _, err := j.verify(t.Context(), k.Sign(t, test.GitHub(remote.URL))); !errors.Is(err, ErrToken) {
		t.Errorf("EdDSA from an OIDC issuer: %v", err)
	}
}

func TestUnknownKeyRefreshesOnceAMinute(t *testing.T) {
	old, next := test.RSA(t, "old"), test.RSA(t, "next")
	remote := test.NewIssuer(t, old)
	i, now := discovered(t, remote)
	verify := func(k test.Key, want error) {
		t.Helper()
		if _, err := i.verify(t.Context(), k.Sign(t, test.GitHub(remote.URL))); !errors.Is(err, want) {
			t.Errorf("verify = %v, want %v", err, want)
		}
	}
	fetched := func(want int) {
		t.Helper()
		if n, _ := remote.Fetches(); n != want {
			t.Errorf("%d fetches, want %d", n, want)
		}
	}

	verify(old, nil)
	verify(old, nil)
	fetched(1)
	now.forward(refreshEvery)
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() { verify(next, ErrUnknownKey) })
	}
	all.Wait()
	fetched(2)
	now.forward(refreshEvery - time.Second)
	verify(next, ErrUnknownKey)
	fetched(2)

	remote.SetKeys(t, next)
	verify(old, nil)
	now.forward(time.Second)
	verify(next, nil)
	fetched(3)
	// The withdrawn key is gone.
	verify(old, ErrUnknownKey)

	// A failed fetch counts too, and the keys stay.
	remote.SetDown(true)
	now.forward(refreshEvery)
	verify(old, ErrUnknownKey)
	verify(old, ErrUnknownKey)
	verify(next, nil)
	fetched(3) // discovery failed first
	now.forward(maxAge)
	verify(next, nil)

	// A key withdrawn without a new one in use stops working by itself.
	remote.SetDown(false)
	remote.SetKeys(t, old)
	now.forward(maxAge)
	verify(next, ErrUnknownKey)
}

func TestIssuerDownAtFirst(t *testing.T) {
	k := test.RSA(t, "a")
	remote := test.NewIssuer(t, k)
	remote.SetDown(true)
	i, now := discovered(t, remote)
	token := k.Sign(t, test.GitHub(remote.URL))
	if _, err := i.verify(t.Context(), token); !errors.Is(err, ErrUnavailable) {
		t.Errorf("err = %v", err)
	}
	remote.SetDown(false)
	if _, err := i.verify(t.Context(), token); !errors.Is(err, ErrUnavailable) {
		t.Errorf("it was asked again at once: %v", err)
	}
	now.forward(retryEvery)
	if _, err := i.verify(t.Context(), token); err != nil {
		t.Error(err)
	}
}

func TestInCluster(t *testing.T) {
	k := test.RSA(t, "a")
	api := test.NewIssuer(t, k)
	dir := t.TempDir()
	for name, content := range map[string][]byte{
		"token": []byte("the-pods-own-token\n"), "ca.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	i := newIssuer("test", config.Issuer{Kubernetes: config.InCluster, Audience: test.Audience}, nil, func(_ context.Context, provider string, _ time.Duration, ok bool) {
		if provider != "kubernetes" || !ok {
			t.Errorf("observed %s %v", provider, ok)
		}
	})
	i.account = dir
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := i.askCluster(t.Context()); err == nil || !strings.Contains(err.Error(), "not a pod") {
		t.Errorf("outside a cluster: %v", err)
	}
	u, err := url.Parse(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", u.Hostname())
	t.Setenv("KUBERNETES_SERVICE_PORT", u.Port())
	claims, err := i.verify(t.Context(), k.Sign(t, test.Kubernetes(api.URL, "quark", "quark")))
	if err != nil || claims["sub"] != "system:serviceaccount:quark:quark" {
		t.Errorf("verify = %v, %v", claims, err)
	}
	if _, err := i.verify(t.Context(), k.Sign(t, test.Kubernetes("https://other", "quark", "quark"))); !errors.Is(err, ErrToken) {
		t.Errorf("another cluster's iss: %v", err)
	}
	if _, bearer := api.Fetches(); bearer != "Bearer the-pods-own-token" {
		t.Errorf("Authorization = %q", bearer)
	}
}

func TestParseKeys(t *testing.T) {
	k := test.RSA(t, "a")
	good := strings.TrimSuffix(strings.TrimPrefix(string(test.JWKS(t, k)), `{"keys":[`), `]}`)
	tests := []struct {
		name, raw string
		ok        bool
	}{
		{"with keys Fob cannot use", `{"keys":[{"kty":"OKP","crv":"X448","kid":"x","x":"AA"},{"kty":"oct","kid":"s","k":"c2VjcmV0"},` + good + `]}`, true},
		{"only a shared secret", `{"keys":[{"kty":"oct","kid":"s","k":"c2VjcmV0"}]}`, false},
		{"for encryption", `{"keys":[` + strings.Replace(good, `"sig"`, `"enc"`, 1) + `]}`, false},
		{"empty", `{"keys":[]}`, false},
		{"not JSON", `<html>`, false},
	}
	for _, tt := range tests {
		set, err := parseKeys([]byte(tt.raw))
		if (err == nil) != tt.ok || tt.ok && (len(set.byID) != 1 || len(set.byID["a"]) != 1) {
			t.Errorf("%s: %v, %v", tt.name, set, err)
		}
	}
}

func TestKeysFileIsReadAtStart(t *testing.T) {
	cfg := config.Config{Issuers: map[string]config.Issuer{"other": {Kubernetes: config.External, URL: "https://x", Audience: test.Audience, KeysFile: filepath.Join(t.TempDir(), "gone")}}}
	if _, err := New(cfg, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "issuers: other") {
		t.Errorf("a missing key file: %v", err)
	}
}
