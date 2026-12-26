package server

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/hybridtls/tlstest"
	"github.com/autobutler-org/fob/internal/telemetry"
)

const demoDev, demoProd = "demo/db/dev", "demo/db/prod"

func TestTwoServersShareEverything(t *testing.T) {
	site := newSite(t)
	a, b := site.start(t), site.start(t)
	token := site.token(t, "admin")

	a.want(t, 200, "POST", "/v1/secret/data/"+demoDev, token, `{"data":{"value":"one"}}`)
	got := b.want(t, 200, "GET", "/v1/secret/data/"+demoDev, token, "")
	if fields, _ := got.field(t, "data").(map[string]any); fields["value"] != "one" {
		t.Errorf("read through the other server = %s", got.body)
	}
	b.want(t, 200, "PUT", "/v1/secret/data/"+demoDev, token, `{"data":{"value":"two"},"options":{"cas":1}}`)
	a.want(t, 409, "PUT", "/v1/secret/data/"+demoDev, token, `{"data":{"value":"lost"},"options":{"cas":1}}`)

	// No version is below 0, and -1 must not mean "whatever is there now".
	a.want(t, 400, "PUT", "/v1/secret/data/"+demoDev, token, `{"data":{"value":"lost"},"options":{"cas":-1}}`)
	a.want(t, 400, "PUT", "/v1/secret/metadata/"+demoDev, token, `{"custom_metadata":{"owner":"lost"},"options":{"cas":-1}}`)

	b.want(t, 204, "POST", "/v1/auth/token/revoke-self", token, "")
	for _, s := range []*running{a, b} {
		s.want(t, 401, "GET", "/v1/secret/data/"+demoDev, token, "")
	}
}

func TestDatabaseWriterCannotForgeASession(t *testing.T) {
	site := newSite(t)
	s := site.start(t)
	token := site.token(t, "dev")
	s.want(t, 200, "GET", "/v1/auth/token/lookup-self", token, "")
	if _, err := site.pool.Exec(t.Context(), `UPDATE sessions SET role = 'admin'`); err != nil {
		t.Fatal(err)
	}
	s.want(t, 401, "GET", "/v1/auth/token/lookup-self", token, "")
}

func TestPolicy(t *testing.T) {
	site := newSite(t)
	s := site.start(t)
	admin, dev, check := site.token(t, "admin"), site.token(t, "dev"), site.token(t, "check")
	gone := site.token(t, "no-longer-in-the-config")
	for _, a := range []string{demoDev, demoProd, "other/db/dev"} {
		s.want(t, 200, "POST", "/v1/secret/data/"+a, admin, `{"data":{"value":"x"}}`)
	}

	// Denied and missing must not be told apart, by any method.
	for _, kind := range []string{"data", "metadata"} {
		for _, method := range []string{"GET", "POST", "DELETE"} {
			path := "/v1/secret/" + kind + "/demo/"
			there := s.want(t, 403, method, path+"db/prod", dev, `{"data":{"a":"b"}}`)
			missing := s.want(t, 403, method, path+"nothing/prod", dev, `{"data":{"a":"b"}}`)
			there.header.Del("Date")
			missing.header.Del("Date")
			if there.body != missing.body || !maps.EqualFunc(there.header, missing.header, func(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }) {
				t.Errorf("%s %s: a denied secret gives %+v and a missing one %+v", method, kind, there, missing)
			}
		}
	}
	s.want(t, 200, "GET", "/v1/secret/data/"+demoDev, dev, "")
	s.want(t, 403, "GET", "/v1/secret/data/other/db/dev", dev, "")
	s.want(t, 403, "GET", "/v1/secret/data/"+demoDev, gone, "")

	s.want(t, 200, "GET", "/v1/secret/metadata/"+demoProd, check, "")
	s.want(t, 403, "GET", "/v1/secret/data/"+demoProd, check, "")
	s.want(t, 403, "POST", "/v1/secret/metadata/"+demoProd, check, `{"custom_metadata":{}}`)

	for token, want := range map[string]string{admin: `["db/dev","db/prod"]`, dev: `["db/dev"]`, check: `["db/prod"]`, gone: `[]`} {
		if got := s.want(t, 200, "GET", "/v1/secret/metadata/demo", token, ""); !strings.Contains(got.body, want) {
			t.Errorf("list = %s, want %s", got.body, want)
		}
	}
}

func TestSecretRoutes(t *testing.T) {
	site := newSite(t)
	s := site.start(t)
	token := site.token(t, "admin")
	data, meta := "/v1/secret/data/"+demoDev, "/v1/secret/metadata/"+demoDev

	s.want(t, 404, "GET", data, token, "")
	s.want(t, 404, "GET", meta, token, "")
	for body, status := range map[string]int{
		`not json`: 400, `{"data":{}}`: 400, `{"data":{"value":1}}`: 400, `{"data":{"bad name":"x"}}`: 400,
		"{\"data\":{\"value\":\"\xff\"}}":                           400,
		`{"data":{"value":"` + strings.Repeat("x", 70<<10) + `"}}`:  400,
		`{"data":{"value":"` + strings.Repeat("x", 140<<10) + `"}}`: 413,
	} {
		got := s.want(t, status, "POST", data, token, body)
		if strings.Contains(got.body, "bad name") {
			t.Errorf("the answer repeats the request: %s", got.body)
		}
	}
	s.want(t, 200, "POST", data, token, `{"data":{"value":"<one> & \u00e9"}}`)
	s.want(t, 200, "POST", data, token, `{"data":{"value":"two"}}`)
	got := s.want(t, 200, "GET", data+"?version=1", token, "")
	if fields, _ := got.field(t, "data").(map[string]any); fields["value"] != "<one> & é" {
		t.Errorf("version 1 = %s", got.body)
	}
	if got.header.Get("Cache-Control") != "no-store" {
		t.Error("a secret may be cached")
	}
	s.want(t, 400, "GET", data+"?version=x", token, "")
	s.want(t, 404, "GET", data+"?version=9", token, "")

	s.want(t, 200, "POST", meta, token, `{"custom_metadata":{"owner":"ops"},"options":{"cas":0}}`)
	s.want(t, 409, "POST", meta, token, `{"custom_metadata":{"owner":"me"},"options":{"cas":0}}`)
	s.want(t, 204, "DELETE", data, token, "")
	s.want(t, 404, "GET", data, token, "")
	got = s.want(t, 200, "GET", meta, token, "")
	if got.field(t, "current_version") != 0.0 || got.field(t, "latest_version") != 3.0 || !strings.Contains(got.body, `"owner":"ops"`) {
		t.Errorf("metadata = %s", got.body)
	}
	s.want(t, 409, "POST", data, token, `{"data":{"value":"stale"},"options":{"cas":2}}`)
	s.want(t, 204, "DELETE", meta, token, "")
	s.want(t, 404, "GET", data+"?version=1", token, "")

	// The other header Vault clients use, and no login at all.
	s.want(t, 200, "GET", "/v1/auth/token/lookup-self", "", "", "Authorization", "Bearer "+token)
	s.want(t, 401, "GET", "/v1/auth/token/lookup-self", "", "")
	s.want(t, 404, "GET", "/v1/sys/mounts", token, "")
}

func TestDatabaseOutage(t *testing.T) {
	site := newSite(t)
	gate, through := newGate(t, site.databaseURL)
	site.useDatabase(t, through)
	s := site.start(t)
	token := site.token(t, "admin")
	s.want(t, 200, "POST", "/v1/secret/data/"+demoDev, token, `{"data":{"value":"one"}}`)
	s.want(t, 200, "GET", "/v1/fob/health", "", "")

	gate.set(true)
	for range 3 {
		got := s.want(t, 503, "GET", "/v1/secret/data/"+demoDev, token, "")
		if got.header.Get("Retry-After") == "" {
			t.Error("the 503 has no Retry-After")
		}
	}
	s.want(t, 503, "POST", "/v1/secret/data/"+demoDev, token, `{"data":{"value":"two"}}`)
	eventually(t, "the health check to fail", func() bool { return s.call(t, "GET", "/v1/fob/health", "", "").status == 503 })
	s.want(t, 200, "GET", "/readyz", "", "")
	s.want(t, 200, "GET", "/healthz", "", "")

	gate.set(false)
	eventually(t, "service to return", func() bool { return s.call(t, "GET", "/v1/secret/data/"+demoDev, token, "").status == 200 })
	eventually(t, "the health check to pass", func() bool { return s.call(t, "GET", "/v1/fob/health", "", "").status == 200 })
}

func TestShutdownFinishesRequests(t *testing.T) {
	site := newSite(t)
	s := site.start(t)
	token := site.token(t, "admin")
	lock, err := site.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(context.Background()) }()
	if _, err := lock.Exec(t.Context(), `LOCK TABLE secrets IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	status := make(chan int, 1)
	go func() {
		status <- s.call(t, "POST", "/v1/secret/data/"+demoDev, token, `{"data":{"value":"x"}}`).status
	}()
	eventually(t, "the write to wait", func() bool {
		var waiting int
		err := site.pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_locks WHERE NOT granted AND relation = 'secrets'::regclass`).Scan(&waiting)
		return err == nil && waiting == 1
	})
	stopped := make(chan error, 1)
	go func() { stopped <- s.stop() }()
	eventually(t, "the server to start stopping", func() bool { return strings.Contains(s.log.String(), `"stopping"`) })
	select {
	case err := <-stopped:
		t.Fatalf("the server stopped with a request in progress: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := lock.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := <-status; got != 200 {
		t.Errorf("the request in progress got %d", got)
	}
	if err := <-stopped; err != nil {
		t.Errorf("Run = %v", err)
	}
}

func TestReadyEndsAtShutdown(t *testing.T) {
	tel, err := telemetry.New(t.Context(), "test", new(syncBuffer))
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{telemetry: tel}
	srv.stopping.Store(true)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("readyz while stopping = %d", rec.Code)
	}
}

func TestTLS(t *testing.T) {
	site := newSite(t)
	s := site.start(t)
	get := func(change func(*http.Transport)) (*http.Response, error) {
		client := trust(t, site.cfg.TLS.Cert)
		transport, ok := client.Transport.(*http.Transport)
		if !ok {
			t.Fatal("not a transport")
		}
		change(transport)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.url+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return resp, err
	}
	resp, err := get(func(*http.Transport) {})
	if err != nil {
		t.Fatal(err)
	}
	if curve := resp.TLS.CurveID.String(); !strings.Contains(curve, "MLKEM") {
		t.Errorf("negotiated %s", curve)
	}
	if _, err := get(func(tr *http.Transport) { tr.TLSClientConfig.CurvePreferences = classicalOnly }); err == nil {
		t.Error("a client with only classical key exchange connected")
	}
	if _, err := get(func(tr *http.Transport) {
		tr.TLSClientConfig.MinVersion, tr.TLSClientConfig.MaxVersion = 0x0303, 0x0303
	}); err == nil {
		t.Error("a TLS 1.2 client connected")
	}
	eventually(t, "the log to explain the failure", func() bool { return strings.Contains(s.log.String(), "hybrid post-quantum") })

	// A renewed certificate, without a restart.
	before := resp.TLS.PeerCertificates[0].SerialNumber
	if err := os.WriteFile(site.cfg.TLS.Cert, []byte("half written"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.want(t, 200, "GET", "/healthz", "", "")
	tlstest.Write(t, filepath.Dir(site.cfg.TLS.Cert))
	resp, err = get(func(*http.Transport) {})
	if err != nil {
		t.Fatalf("after renewing the certificate: %v", err)
	}
	if resp.TLS.PeerCertificates[0].SerialNumber.Cmp(before) == 0 {
		t.Error("still the old certificate")
	}
}

func TestDatabaseURLIsReadAgain(t *testing.T) {
	site := newSite(t)
	gate, through := newGate(t, site.databaseURL)
	site.useDatabase(t, through)
	s := site.start(t)
	token := site.token(t, "admin")
	s.want(t, 200, "GET", "/v1/auth/token/lookup-self", token, "")
	site.useDatabase(t, site.databaseURL)
	gate.set(true)
	eventually(t, "a connection to the new address", func() bool { return s.call(t, "GET", "/v1/auth/token/lookup-self", token, "").status == 200 })
}

func TestUnknownErrorsStayPrivate(t *testing.T) {
	a := answerFor(t.Context(), errors.New("postgres://user:hunter2@host"))
	if a.status != 500 || strings.Contains(a.message, "hunter2") {
		t.Errorf("answer = %+v", a)
	}
}
