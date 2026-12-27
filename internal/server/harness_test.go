package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/hybridtls"
	"github.com/autobutler-org/fob/internal/hybridtls/tlstest"
	"github.com/autobutler-org/fob/internal/password"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/telemetry"
	"github.com/jackc/pgx/v5/pgxpool"
)

// site is one installation: a database, a root key, a certificate and a
// config that any number of servers can run from.
type site struct {
	cfg         config.Config
	databaseURL string
	pool        *pgxpool.Pool
	store       *store.Store // for issuing sessions, as `fob admin token` does
	client      *http.Client
	cost        password.Params
	outside     http.RoundTripper // how the servers reach issuers and providers
	hashes      atomic.Int64      // that any of the servers were asked for
}

func newSite(t *testing.T) *site {
	t.Helper()
	dir, databaseURL := t.TempDir(), dbtest.Migrated(t)
	root, err := envelope.CreateRootKey(filepath.Join(dir, "root.key"))
	if err != nil {
		t.Fatal(err)
	}
	pool := dbtest.OpenPool(t, databaseURL)
	if _, err := store.Init(t.Context(), pool, root); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.Context(), pool, root)
	if err != nil {
		t.Fatal(err)
	}
	envs := map[string]shape.Environment{"dev": {}, "staging": {}, "prod": {}}
	for _, project := range []string{"demo", "other"} {
		declared := shape.Shape{Environments: envs, Secrets: map[string]shape.Secret{"db": {}}}
		if _, err := st.ApplyShape(t.Context(), project, declared.Normalize(), "", true); err != nil {
			t.Fatal(err)
		}
	}
	cert, key := tlstest.Write(t, dir)
	s := &site{databaseURL: databaseURL, pool: pool, store: st, client: trust(t, cert), cost: password.Params{MemoryKiB: 64, Passes: 1, Lanes: 1}, cfg: config.Config{
		Development: true,
		Listen:      "127.0.0.1:0", MetricsListen: "127.0.0.1:0", TLS: config.TLS{Cert: cert, Key: key},
		Database: config.Database{URLFile: filepath.Join(dir, "database-url"), Pool: 4},
		RootKeys: []string{filepath.Join(dir, "root.key")},
		Roles: map[string]policy.Role{
			"admin": {Allow: []policy.Rule{{Project: "*", Env: []string{"dev", "staging", "prod"}, Can: policy.Write}}},
			"dev":   {Allow: []policy.Rule{{Project: "demo", Env: []string{"dev"}, Can: policy.Write}}},
			"add":   {Allow: []policy.Rule{{Project: "app", Shape: policy.Add}, {Project: "app", Env: []string{"dev", "prod"}, Can: policy.Check}}},
			"main":  {Allow: []policy.Rule{{Project: "app", Shape: policy.Full}}},
			"ops":   {People: []string{"sam"}, Accounts: true},
			"developers": {People: []string{"dana", "canary-user"}, Allow: []policy.Rule{
				{Project: "demo", Env: []string{"dev"}, Can: policy.Write}, {Project: "demo", Env: []string{"prod"}, Can: policy.Check},
			}},
			"check": {Allow: []policy.Rule{{Project: "demo", Env: []string{"prod"}, Can: policy.Check}}},
		},
	}}
	s.useDatabase(t, databaseURL)
	return s
}

func (s *site) useDatabase(t *testing.T, databaseURL string) {
	t.Helper()
	if err := os.WriteFile(s.cfg.Database.URLFile, []byte(databaseURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// trust returns a client that accepts the certificate in the file at cert.
func trust(t *testing.T, cert string) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	cfg := hybridtls.Config()
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AppendCertsFromPEM(pem)
	transport := &http.Transport{TLSClientConfig: cfg}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 30 * time.Second}
}

func (s *site) token(t *testing.T, role string) string {
	t.Helper()
	token, _, err := s.store.NewSession(t.Context(), "admin", "tester", role, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return string(token.Reveal())
}

// running is one server.
type running struct {
	*site
	url     string
	log     *syncBuffer
	metrics http.Handler
	// stop shuts the server down and returns what Run did. Later calls return
	// the same.
	stop func() error
}

func (s *site) start(t *testing.T) *running {
	t.Helper()
	log := new(syncBuffer)
	tel, err := telemetry.New(t.Context(), "test", log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan net.Addr, 1), make(chan error, 1)
	hasher := password.New(s.cost, func(ctx context.Context, wait time.Duration, ok bool) {
		s.hashes.Add(1)
		tel.HashWait(ctx, wait, ok)
	})
	go func() { done <- run(ctx, s.cfg, "test", tel, hasher, s.outside, func(a net.Addr) { ready <- a }) }()
	stop := sync.OnceValue(func() error { cancel(); return <-done })
	select {
	case a := <-ready:
		t.Cleanup(func() {
			if err := stop(); err != nil {
				t.Errorf("Run: %v", err)
			}
		})
		return &running{site: s, url: "https://" + a.String(), log: log, metrics: tel.Metrics(), stop: stop}
	case err := <-done:
		cancel()
		t.Fatalf("the server did not start: %v", err)
	}
	return nil
}

type reply struct {
	status int
	header http.Header
	body   string
}

// field returns one member of the reply's data.
func (r reply) field(t *testing.T, name string) any {
	t.Helper()
	var out struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(r.body), &out); err != nil {
		t.Fatalf("%v in %d %s", err, r.status, r.body)
	}
	return out.Data[name]
}

func (r *running) call(t *testing.T, method, path, token, body string, headers ...string) reply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, r.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply{resp.StatusCode, resp.Header, string(raw)}
}

// want is call, failing the test unless the status is status.
func (r *running) want(t *testing.T, status int, method, path, token, body string, headers ...string) reply {
	t.Helper()
	got := r.call(t, method, path, token, body, headers...)
	if got.status != status {
		t.Errorf("%s %s = %d %s, want %d", method, path, got.status, got.body, status)
	}
	return got
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// split returns the lines that are not entries of the audit log, and those that
// are.
func (b *syncBuffer) split() (log, audit string) {
	var parts [2]strings.Builder
	for line := range strings.Lines(b.String()) {
		if strings.Contains(line, `"msg":"audit"`) {
			parts[1].WriteString(line)
		} else {
			parts[0].WriteString(line)
		}
	}
	return parts[0].String(), parts[1].String()
}

// gate is a TCP proxy in front of Postgres that a test can cut.
type gate struct {
	mu     sync.Mutex
	target string
	cut    bool
	conns  []net.Conn
}

// newGate returns a gate and databaseURL as seen through it.
func newGate(t *testing.T, databaseURL string) (*gate, string) {
	t.Helper()
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &gate{target: u.Host}
	t.Cleanup(func() { listener.Close(); g.set(true) })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			g.join(conn)
		}
	}()
	u.Host = listener.Addr().String()
	return g, u.String()
}

func (g *gate) join(client net.Conn) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cut {
		client.Close()
		return
	}
	upstream, err := net.Dial("tcp", g.target)
	if err != nil {
		client.Close()
		return
	}
	g.conns = append(g.conns, client, upstream)
	pipe := func(to, from net.Conn) { _, _ = io.Copy(to, from); to.Close(); from.Close() }
	go pipe(client, upstream)
	go pipe(upstream, client)
}

// set cuts every connection and refuses new ones, or lets them in again.
func (g *gate) set(cut bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cut = cut
	if cut {
		for _, c := range g.conns {
			c.Close()
		}
		g.conns = nil
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("still waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

var classicalOnly = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

// token returns the session token in the answer to a login.
func (r reply) token(t *testing.T) string {
	t.Helper()
	var out struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.Unmarshal([]byte(r.body), &out); err != nil || out.Auth.Token == "" {
		t.Fatalf("no token in %d %s", r.status, r.body)
	}
	return out.Auth.Token
}

// from returns r as seen by a client at address, by way of a load balancer.
func (r *running) from(t *testing.T, address string) *running {
	t.Helper()
	client := trust(t, r.cfg.TLS.Cert)
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("not a transport")
	}
	transport.DialContext = func(ctx context.Context, network, to string) (net.Conn, error) {
		conn, err := new(net.Dialer).DialContext(ctx, network, to)
		if err == nil {
			_, err = fmt.Fprintf(conn, "PROXY TCP4 %s 127.0.0.1 1000 8443\r\n", address)
		}
		return conn, err
	}
	other := *r
	other.site = &site{cfg: r.cfg, client: client}
	return &other
}

// person creates an account with a password and returns a session for it.
func (r *running) person(t *testing.T, username, pw string) string {
	t.Helper()
	code, _, err := r.store.AddAccount(t.Context(), username)
	if err != nil {
		t.Fatal(err)
	}
	return r.want(t, 200, "POST", "/v1/fob/login", "", setupBody(username, string(code.Reveal()), pw)).token(t)
}

func setupBody(username, code, pw string) string {
	return fmt.Sprintf(`{"username":%q,"setup_code":%q,"new_password":%q}`, username, code, pw)
}

func loginBody(username, pw string) string {
	return fmt.Sprintf(`{"username":%q,"password":%q}`, username, pw)
}
