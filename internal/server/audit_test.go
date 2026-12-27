package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/rotate"
	"github.com/autobutler-org/fob/internal/store"
	test "github.com/autobutler-org/fob/internal/workload/workloadtest"
)

// newest returns the last n entries, oldest first.
func (s *site) newest(t *testing.T, n int32) []store.Entry {
	t.Helper()
	entries, err := s.store.AuditEntries(t.Context(), n)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(entries)
	return entries
}

func (s *site) countEntries(t *testing.T) (n int) {
	t.Helper()
	if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_entries`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestEveryRequestHasOneEntry(t *testing.T) {
	site := newSite(t)
	site.withWorkloads(t)
	site.cfg.Roles["all"] = policy.Role{Allow: append(slices.Clone(site.cfg.Roles["admin"].Allow), policy.Rule{Project: "*", Shape: policy.Full}), Accounts: true}
	site.cfg.Rotators = map[string]rotate.Settings{"demo/db/dev": {With: rotate.KindRandom}}
	s := site.start(t)
	s.person(t, "dana", "correct horse battery")
	fill := strings.NewReplacer("{project}", "demo", "{secret}", "db", "{environment}", "dev", "{username}", "dana", "{id}", "x", "{issuer}", "github")
	const good = `{"data":{"value":"x"},"custom_metadata":{"a":"b"},"username":"sam","shape":{"environments":{"dev":{}},"secrets":{"db":{}}},"project":"demo","environment":"prod","secrets":["db"]}`
	s.want(t, 200, "POST", "/v1/secret/data/demo/db/dev", site.token(t, "all"), good)
	done := map[string]bool{}
	count := site.countEntries(t)
	for _, r := range routes() {
		if r.action == "rotation.start" { // what was there is destroyed by now
			value := map[string]redact.Value{"value": redact.New([]byte("x"))}
			if _, err := site.store.Put(t.Context(), store.Address{Project: "demo", Secret: "db", Environment: "dev"}, value, time.Time{}, store.AnyVersion); err != nil {
				t.Fatal(err)
			}
		}
		for _, token := range []string{site.token(t, "all"), site.token(t, "check"), "not a token", ""} {
			for _, body := range []string{good, "not JSON"} {
				method, path, _ := strings.Cut(r.pattern, " ")
				got := s.call(t, method, fill.Replace(path), token, body)
				count++
				if n := site.countEntries(t); n != count {
					t.Fatalf("%s with the answer %d left %d entries, want 1", r.pattern, got.status, n-count+1)
				}
				entry := site.newest(t, 1)[0]
				if entry.Action != r.action || (entry.Result == store.ResultOK) != (got.status < 400) || entry.Address != "127.0.0.1" || len(entry.Trace) != 32 {
					t.Errorf("%s with the answer %d has the entry %+v", r.pattern, got.status, entry)
				}
				if entry.Result != store.ResultOK && entry.Reason == "" {
					t.Errorf("%s: the entry does not say why: %+v", r.pattern, entry)
				}
				done[r.action] = done[r.action] || got.status < 400
			}
		}
	}
	for _, action := range []string{"read", "write", "delete", "check", "deploy.check", "list", "destroy", "shape.read", "shape.apply", "logout", "user.list", "user.add", "user.reset", "session.revoke", "rotation.start", "rotation.show", "rotation.abort"} {
		if !done[action] {
			t.Errorf("no %s succeeded, so this proves less than it should", action)
		}
	}
	for _, path := range []string{"/healthz", "/readyz", "/v1/fob/health"} {
		s.want(t, 200, "GET", path, "", "")
	}
	if n := site.countEntries(t); n != count {
		t.Error("a probe is in the audit log")
	}
	if _, err := site.store.VerifyAudit(t.Context()); err != nil {
		t.Error(err)
	}
}

func TestEntriesSayWho(t *testing.T) {
	site := newSite(t)
	w := site.withWorkloads(t)
	s := site.start(t)
	admin := site.token(t, "admin")
	for range 2 {
		s.want(t, 200, "POST", "/v1/secret/data/demo/db/prod", admin, `{"data":{"value":"x"}}`)
	}
	job := w.job.Sign(t, test.With(test.GitHub(w.github.URL), map[string]any{"repository": "acme/app", "run_id": "812"}))
	pod := w.here.Sign(t, test.Kubernetes(clusterISS, "demo", "app"))
	const read = "/v1/secret/data/demo/db/prod"
	const trace = "4bf92f3577b34da6a3ce929d0e0e4736"

	// check returns the last two entries: a login's and a read's.
	check := func(what string, status int, token string, want store.Entry) {
		t.Helper()
		s.want(t, status, "GET", read, token, "", "traceparent", "00-"+trace+"-00f067aa0ba902b7-01")
		entries := site.newest(t, 2)
		login, got := entries[0], entries[1]
		if login.Action != "login" || login.Subject != want.Subject || login.Session == "" || login.Session != got.Session || login.Role != want.Role || login.Method != want.Method {
			t.Errorf("%s: the login's entry is %+v", what, login)
		}
		want.ID, want.Time, want.Session = got.ID, got.Time, got.Session
		want.Action, want.Address, want.Trace = "read", "127.0.0.1", trace
		want.Project, want.Secret, want.Environment = "demo", "db", "prod"
		if got != want {
			t.Errorf("%s: entry = %+v\nwant %+v", what, got, want)
		}
	}
	check("github", 200, s.want(t, 200, "POST", "/v1/auth/github/login", "", workloadBody("demo/deploy/prod", job)).token(t),
		store.Entry{Method: "github", Subject: "acme/app run 812", Role: "demo/deploy/prod", Result: "ok", Version: 2})
	check("kubernetes", 200, s.want(t, 200, "POST", "/v1/auth/cluster/login", "", workloadBody("demo/workload/prod", pod)).token(t),
		store.Entry{Method: "kubernetes", Subject: "system:serviceaccount:demo:app", Role: "demo/workload/prod", Result: "ok", Version: 2})
	check("host", 200, s.want(t, 200, "POST", "/v1/auth/web1/login", "", workloadBody("demo-web1", w.web1.Sign(t, test.HostClaims("web1")))).token(t),
		store.Entry{Method: "host", Subject: "web1 key " + w.web1.ID, Role: "demo-web1", Result: "ok", Version: 2})
	check("a person", 403, s.person(t, "dana", "correct horse battery"),
		store.Entry{Method: "password", Subject: "dana", Role: "developers", Result: "denied", Reason: "not_allowed"})

	last := func() store.Entry { return site.newest(t, 1)[0] }
	s.want(t, 401, "POST", "/v1/auth/github/login", "", workloadBody("demo/deploy/staging", job))
	if e := last(); e.Subject != "acme/app run 812" || e.Result != "denied" || e.Reason != "bad_claims" || e.Session != "" {
		t.Errorf("a job that may not have the role = %+v", e)
	}
	s.want(t, 401, "POST", "/v1/auth/github/login", "", workloadBody("demo/deploy/prod", job[:len(job)-8]+"AAAAAAAA"))
	if e := last(); e.Subject != "" || e.Result != "denied" || e.Reason != "bad_jwt" {
		t.Errorf("a token nobody signed = %+v", e)
	}
	s.want(t, 401, "POST", "/v1/fob/login", "", loginBody("dana", "wrong password of dana"))
	if e := last(); e.Subject != "dana" || e.Reason != "bad_login" {
		t.Errorf("a wrong password = %+v", e)
	}
	s.want(t, 401, "POST", "/v1/fob/login", "", loginBody("hunter2", "dana"))
	if e := last(); e.Subject != "" || strings.Contains(s.log.String(), "hunter2") {
		t.Errorf("an unknown username = %+v", e)
	}
	ops := s.person(t, "sam", "correct horse battery")
	s.want(t, 204, "POST", "/v1/fob/users/dana/disable", ops, "")
	if e := last(); e.Subject != "sam" || e.Target != "dana" || e.Role != "ops" || e.Action != "user.disable" {
		t.Errorf("an administrator's entry = %+v", e)
	}
}

// An entry says what a preview got its values from, and what a renamed secret
// is called now.
func TestEntriesOfEnvironmentsAndRenames(t *testing.T) {
	site := newSite(t)
	site.cfg.Roles["all"] = policy.Role{Allow: append(slices.Clone(site.cfg.Roles["admin"].Allow), policy.Rule{Project: "*", Shape: policy.Full}, policy.Rule{Project: "*", Env: []string{"previews"}, Can: policy.Write})}
	s := site.start(t)
	all := site.token(t, "all")
	const shapes = "/v1/fob/projects/audited/shape"
	s.want(t, 200, "PUT", shapes, all, `{"shape":{"environments":{"dev":{}},"secrets":{"old":{}}}}`)
	s.want(t, 200, "POST", "/v1/secret/data/audited/old/dev", all, `{"data":{"value":"x"}}`)
	s.want(t, 200, "PUT", shapes, all, `{"shape":{"environments":{"dev":{}},"secrets":{"new":{"renamed_from":"old"}}}}`)
	const environments = "/v1/fob/projects/audited/environments"
	for _, r := range []struct {
		status                   int
		method, path, body, want string
	}{
		{200, "GET", "/v1/secret/data/audited/old/dev", "", "read ok old dev new"},
		{200, "GET", "/v1/secret/data/audited/new/dev", "", "read ok new dev "},
		{200, "POST", environments, `{"name":"preview-1","from":"dev","ttl":"1d"}`, "env.create ok  preview-1 dev"},
		{200, "POST", environments, `{"name":"preview-2","from":"dev","ttl":"1d","copy":true}`, "env.copy ok  preview-2 dev"},
		{403, "POST", environments, `{"name":"not a preview","from":"dev","ttl":"1d"}`, "env.create denied   "},
		{204, "DELETE", environments + "/preview-1", "", "env.delete ok  preview-1 "},
		{200, "POST", shapes + "/prune", "", "shape.prune ok   "},
	} {
		s.want(t, r.status, r.method, r.path, all, r.body)
		e := site.newest(t, 1)[0]
		if got := strings.Join([]string{e.Action, e.Result, e.Secret, e.Environment, e.Target}, " "); got != r.want || e.Project != "audited" {
			t.Errorf("%s %s: entry %q, want %q", r.method, r.path, got, r.want)
		}
	}
}

func TestNothingWithoutAnEntry(t *testing.T) {
	site := newSite(t)
	s := site.start(t)
	admin := site.token(t, "admin")
	s.person(t, "dana", "correct horse battery")
	s.want(t, 200, "POST", "/v1/secret/data/"+demoDev, admin, `{"data":{"value":"kept value"}}`)
	sql := func(q string) {
		t.Helper()
		if _, err := site.pool.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	sql(`ALTER TABLE audit_entries RENAME TO gone`)
	for _, r := range [][]string{
		{"GET", "/v1/secret/data/" + demoDev, admin, ""},
		{"GET", "/v1/secret/data/" + demoDev, "", ""}, // a denial is an entry too
		{"POST", "/v1/secret/data/" + demoDev, admin, `{"data":{"value":"new value"}}`},
		{"DELETE", "/v1/secret/metadata/" + demoDev, admin, ""},
		{"POST", "/v1/fob/login", "", loginBody("dana", "correct horse battery")},
		{"POST", "/v1/auth/token/revoke-self", admin, ""},
	} {
		got := s.want(t, 500, r[0], r[1], r[2], r[3])
		if strings.Contains(got.body, "value") || strings.Contains(got.body, "client_token") || !strings.Contains(got.body, "audit log") {
			t.Errorf("%s %s = %s", r[0], r[1], got.body)
		}
	}
	rec := httptest.NewRecorder()
	s.metrics.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "\nfob_audit_write_failures_total") {
		t.Error("the failures were not counted")
	}
	sql(`ALTER TABLE gone RENAME TO audit_entries`)
	if got := s.want(t, 200, "GET", "/v1/secret/data/"+demoDev, admin, ""); !strings.Contains(got.body, "kept value") {
		t.Errorf("something was done without an entry: %s", got.body)
	}
	var sessions int
	if err := site.pool.QueryRow(t.Context(), `SELECT count(*) FROM sessions WHERE method = 'password'`).Scan(&sessions); err != nil || sessions != 1 {
		t.Errorf("%d sessions, %v: a login without an entry left one", sessions, err)
	}
}

// The audit log is the same whatever happens to telemetry, and never goes
// where telemetry goes.
func TestAuditDoesNotDependOnTelemetry(t *testing.T) {
	c := newCollector(t)
	run := func(t *testing.T) (actions []string) {
		site := newSite(t)
		s := site.start(t)
		admin := site.token(t, "admin")
		s.want(t, 200, "POST", "/v1/secret/data/"+demoDev, admin, `{"data":{"value":"x"}}`)
		s.want(t, 200, "GET", "/v1/secret/data/"+demoDev, admin, "")
		s.want(t, 403, "GET", "/v1/secret/data/"+demoDev, site.token(t, "check"), "")
		entries := site.newest(t, 3)
		if err := s.stop(); err != nil {
			t.Fatal(err)
		}
		var copies []store.Entry
		_, audit := s.log.split()
		for line := range strings.Lines(audit) {
			var out struct{ Audit store.Entry }
			if err := json.Unmarshal([]byte(line), &out); err != nil {
				t.Fatal(err)
			}
			copies = append(copies, out.Audit)
		}
		if len(copies) != len(entries) {
			t.Fatalf("%d copies of %d entries:\n%s", len(copies), len(entries), audit)
		}
		for i, e := range entries {
			if !copies[i].Time.Equal(e.Time) {
				t.Errorf("the copy's time is %s, the entry's %s", copies[i].Time, e.Time)
			}
			if copies[i].Time = e.Time; copies[i] != e {
				t.Errorf("the copy is %+v and the entry %+v", copies[i], e)
			}
			if len(e.Trace) != 32 || strings.Trim(e.Trace, "0") == "" {
				t.Errorf("trace ID %q", e.Trace)
			}
			actions = append(actions, strings.Join([]string{e.Action, e.Result, e.Subject, e.Role, e.Secret}, " "))
		}
		return actions
	}
	var on, off []string
	t.Run("on", func(t *testing.T) { exportTo(t, c.URL); on = run(t) })
	t.Run("off", func(t *testing.T) { clearOTel(t); t.Setenv("OTEL_SDK_DISABLED", "true"); off = run(t) })
	if on == nil && off == nil {
		t.SkipNow() // as both did, for want of a database
	}
	if !slices.Equal(on, off) {
		t.Errorf("with telemetry %q, without %q", on, off)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.logs) == 0 {
		t.Error("no log arrived, so this proves nothing")
	}
	for _, l := range c.logs {
		if strings.Contains(l, "audit") {
			t.Errorf("an audit entry was exported: %s", l)
		}
	}
}

// A client that sends its body slowly must not hold a database connection.
func TestSlowBodiesLeaveTheDatabaseAlone(t *testing.T) {
	site := newSite(t)
	s := site.start(t)
	token := site.token(t, "admin")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for range 2 * site.cfg.Database.Pool {
		body, send := io.Pipe()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url+"/v1/secret/data/"+demoDev, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Vault-Token", token)
		go func() {
			if resp, err := s.client.Do(req); err == nil {
				resp.Body.Close()
			}
		}()
		if _, err := send.Write([]byte("{")); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond) // for the servers to be waiting for the rest
	begin := time.Now()
	s.want(t, 200, "GET", "/v1/auth/token/lookup-self", token, "")
	if took := time.Since(begin); took > 5*time.Second {
		t.Errorf("another request took %s", took)
	}
}

func TestServerSealsAndNoticesTampering(t *testing.T) {
	site := newSite(t)
	site.start(t)
	eventually(t, "the first seal", func() bool {
		found, err := site.store.VerifyAudit(t.Context())
		return err == nil && found.Seals == 1
	})
	if _, err := site.pool.Exec(t.Context(), `UPDATE audit_state SET sealed = 0`); err != nil {
		t.Fatal(err)
	}
	s := site.start(t)
	eventually(t, "a server to report it", func() bool { return strings.Contains(s.log.String(), "tampered with") })
}
