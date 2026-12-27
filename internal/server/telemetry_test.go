package server

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/rotate"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	test "github.com/autobutler-org/fob/internal/workload/workloadtest"
	"github.com/jackc/pgx/v5"
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	spanpb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

// collector is an OTLP receiver.
type collector struct {
	*httptest.Server
	mu      sync.Mutex
	raw     map[string][]byte // by path, every body one after another
	spans   []*spanpb.Span
	metrics map[string]map[string]map[string]bool // name, attribute, values
	logs    []string
}

func newCollector(t *testing.T) *collector {
	t.Helper()
	c := &collector{raw: map[string][]byte{}, metrics: map[string]map[string]map[string]bool{}}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil {
			err = c.add(r.URL.Path, body)
		}
		if err != nil {
			t.Errorf("collector: %v", err)
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *collector) add(path string, body []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.raw[path] = append(c.raw[path], body...)
	switch path {
	case "/v1/traces":
		var in tracepb.ExportTraceServiceRequest
		if err := proto.Unmarshal(body, &in); err != nil {
			return err
		}
		for _, r := range in.GetResourceSpans() {
			for _, s := range r.GetScopeSpans() {
				c.spans = append(c.spans, s.GetSpans()...)
			}
		}
	case "/v1/metrics":
		var in metricspb.ExportMetricsServiceRequest
		if err := proto.Unmarshal(body, &in); err != nil {
			return err
		}
		for _, r := range in.GetResourceMetrics() {
			for _, s := range r.GetScopeMetrics() {
				for _, m := range s.GetMetrics() {
					c.metric(m.GetName())
					for _, p := range m.GetSum().GetDataPoints() {
						c.metric(m.GetName(), p.GetAttributes()...)
					}
					for _, p := range m.GetGauge().GetDataPoints() {
						c.metric(m.GetName(), p.GetAttributes()...)
					}
					for _, p := range m.GetHistogram().GetDataPoints() {
						c.metric(m.GetName(), p.GetAttributes()...)
					}
				}
			}
		}
	case "/v1/logs":
		var in logspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(body, &in); err != nil {
			return err
		}
		for _, r := range in.GetResourceLogs() {
			for _, s := range r.GetScopeLogs() {
				for _, l := range s.GetLogRecords() {
					c.logs = append(c.logs, l.String())
				}
			}
		}
	}
	return nil
}

func (c *collector) metric(name string, attrs ...*commonpb.KeyValue) {
	if c.metrics[name] == nil {
		c.metrics[name] = map[string]map[string]bool{}
	}
	for _, a := range attrs {
		if c.metrics[name][a.GetKey()] == nil {
			c.metrics[name][a.GetKey()] = map[string]bool{}
		}
		value := a.GetValue().GetStringValue()
		if value == "" {
			value = strconv.FormatInt(a.GetValue().GetIntValue(), 10)
		}
		c.metrics[name][a.GetKey()][value] = true
	}
}

// saw reports whether a point of metric had value for attribute.
func (c *collector) saw(metric, attribute, value string) bool {
	return c.metrics[metric][attribute][value]
}

// clearOTel removes what the developer's own shell sets.
func clearOTel(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "OTEL_") {
			t.Setenv(name, "")
		}
	}
}

func exportTo(t *testing.T, endpoint string) {
	t.Helper()
	clearOTel(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
}

func TestExport(t *testing.T) {
	c := newCollector(t)
	exportTo(t, c.URL)
	site := newSite(t)
	s := site.start(t)
	token := site.token(t, "dev")
	const traceID, parentID = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	s.want(t, 404, "GET", "/v1/secret/data/"+demoDev, token, "", "traceparent", "00-"+traceID+"-"+parentID+"-01")
	s.want(t, 403, "GET", "/v1/secret/data/"+demoProd, token, "")
	s.want(t, 401, "GET", "/v1/secret/data/"+demoProd, "fob_x_y", "")
	if _, err := site.pool.Exec(t.Context(), `ALTER TABLE secret_versions RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	s.want(t, 500, "GET", "/v1/secret/data/"+demoDev, token, "")
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	i := slices.IndexFunc(c.spans, func(s *spanpb.Span) bool { return hex.EncodeToString(s.GetParentSpanId()) == parentID })
	if i < 0 {
		t.Fatalf("no server span continues the caller's trace; got %d spans", len(c.spans))
	}
	if span := c.spans[i]; hex.EncodeToString(span.GetTraceId()) != traceID || span.GetKind() != spanpb.Span_SPAN_KIND_SERVER || span.GetName() != "GET /v1/secret/data/{project}/{secret}/{environment}" {
		t.Errorf("server span = %v", span)
	}
	if !slices.ContainsFunc(c.spans, func(s *spanpb.Span) bool {
		return hex.EncodeToString(s.GetParentSpanId()) == hex.EncodeToString(c.spans[i].GetSpanId()) && s.GetName() == "ReadSession"
	}) {
		t.Error("no span for the query the request made")
	}
	if len(c.logs) == 0 {
		t.Error("no logs arrived")
	}
	for _, reason := range []string{"bad_token", "not_allowed"} {
		if !c.saw("fob.auth.denials", "fob.denial.reason", reason) {
			t.Errorf("fob.auth.denials has no %s", reason)
		}
	}
	for _, outcome := range []string{"denied", "rejected", "fault"} {
		if !c.saw("fob.operations", "fob.outcome", outcome) {
			t.Errorf("fob.operations has no outcome %s", outcome)
		}
	}
	if !c.saw("fob.operations", "error.type", "internal") {
		t.Error("the store error did not raise a fault")
	}
}

func TestDenialsAreNotFaults(t *testing.T) {
	c := newCollector(t)
	exportTo(t, c.URL)
	site := newSite(t)
	s := site.start(t)
	s.want(t, 403, "GET", "/v1/secret/data/"+demoProd, site.token(t, "dev"), "")
	s.want(t, 401, "GET", "/v1/secret/data/"+demoProd, "", "")
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.saw("fob.operations", "fob.outcome", "fault") || len(c.metrics["fob.operations"]["error.type"]) != 0 {
		t.Errorf("a denial counted as a fault: %v", c.metrics["fob.operations"])
	}
}

func TestNoExportByDefault(t *testing.T) {
	clearOTel(t)
	// Where the SDK would send by itself.
	for _, port := range []string{"4317", "4318"} {
		listener, err := net.Listen("tcp", "127.0.0.1:"+port)
		if err != nil {
			t.Logf("port %s is taken, so it is not watched: %v", port, err)
			continue
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			if conn, err := listener.Accept(); err == nil {
				conn.Close()
				t.Errorf("something connected to port %s", port)
			}
		}()
	}
	site := newSite(t)
	s := site.start(t)
	s.want(t, 404, "GET", "/v1/secret/data/"+demoDev, site.token(t, "dev"), "")
	rec := httptest.NewRecorder()
	s.metrics.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	for _, want := range []string{"fob_operations_total{", "http_server_request_duration_seconds_bucket{", "fob_ready_ratio", "go_goroutine_count"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("/metrics has no %s", want)
		}
	}
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}
	log := s.log.String()
	if !strings.Contains(log, `"route":"/v1/secret/data/{project}/{secret}/{environment}"`) || !strings.Contains(log, `"trace_id"`) {
		t.Errorf("no JSON log line for the request:\n%s", log)
	}
	if strings.Contains(log, `"WARN"`) || strings.Contains(log, `"ERROR"`) {
		t.Errorf("a warning with nothing wrong:\n%s", log)
	}
}

func TestDeadCollector(t *testing.T) {
	// It accepts connections and never answers.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	exportTo(t, "http://"+listener.Addr().String())
	t.Setenv("OTEL_BSP_SCHEDULE_DELAY", "10")
	t.Setenv("OTEL_BSP_MAX_QUEUE_SIZE", "4")
	t.Setenv("OTEL_BSP_MAX_EXPORT_BATCH_SIZE", "2")
	site := newSite(t)
	s := site.start(t)
	token := site.token(t, "dev")
	s.want(t, 200, "POST", "/v1/secret/data/"+demoDev, token, `{"data":{"value":"x"}}`)
	for range 100 {
		start := time.Now()
		s.want(t, 200, "GET", "/v1/secret/data/"+demoDev, token, "")
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("a read took %s", took)
		}
	}
	start := time.Now()
	if err := s.stop(); err != nil {
		t.Errorf("a dead collector made the stop fail: %v", err)
	}
	if took := time.Since(start); took > flushTimeout+3*time.Second {
		t.Errorf("the stop took %s", took)
	}
}

// catalog reads the metric table of docs/observability.md.
func catalog(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile("../../docs/observability.md")
	if err != nil {
		t.Fatal(err)
	}
	quoted := regexp.MustCompile("`([^`]+)`")
	metrics := map[string][]string{}
	for line := range strings.Lines(string(raw)) {
		cells := strings.Split(line, "|")
		if len(cells) != 7 {
			continue
		}
		if name := quoted.FindStringSubmatch(cells[1]); name != nil {
			metrics[name[1]] = []string{}
			for _, a := range quoted.FindAllStringSubmatch(cells[4], -1) {
				metrics[name[1]] = append(metrics[name[1]], a[1])
			}
		}
	}
	if len(metrics) < 10 {
		t.Fatalf("the catalog has only %d metrics; did its table change shape?", len(metrics))
	}
	return metrics
}

func (c *collector) assertInCatalog(t *testing.T) {
	t.Helper()
	known := catalog(t)
	for name, attrs := range c.metrics {
		listed, ok := known[name]
		if !ok {
			t.Errorf("%s is exported but is not in docs/observability.md", name)
			continue
		}
		for attr := range attrs {
			if !slices.Contains(listed, attr) {
				t.Errorf("%s has the attribute %s, which docs/observability.md does not list", name, attr)
			}
		}
	}
	// Any request makes these, so a missing one is a broken instrument.
	for name := range known {
		if c.metrics[name] == nil && name != "db.client.connection.timeouts" && name != "go.memory.limit" {
			t.Errorf("%s is in docs/observability.md but was not exported", name)
		}
	}
}

func TestRandomRoutesStayBounded(t *testing.T) {
	c := newCollector(t)
	exportTo(t, c.URL)
	s := newSite(t).start(t)
	for i := range 1000 {
		s.want(t, 404, "GET", fmt.Sprintf("/random-%d/%d", i, i), "", "")
	}
	s.want(t, 404, "BREW", "/pot", "", "")
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if got := c.metrics["http.server.request.duration"]["http.route"]; len(got) != 1 || !got["other"] {
		t.Errorf("routes = %v, want only other", got)
	}
	if !c.saw("http.server.request.duration", "http.request.method", "_OTHER") {
		t.Error("a made-up method is not _OTHER")
	}
}

// TestCanaries sends unique markers through every route, in success and in
// failure, and looks for them in everything the server emits. A new route has
// to join it, or it fails.
func TestCanaries(t *testing.T) {
	c := newCollector(t)
	exportTo(t, c.URL)
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "200")
	site := newSite(t)
	gate, through := newGate(t, site.databaseURL)
	parsed, err := url.Parse(through)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	query.Set("application_name", "canary-database-url")
	parsed.RawQuery = query.Encode()
	site.useDatabase(t, parsed.String())
	w := site.withWorkloads(t)
	site.cfg.Roles["canary-role"] = policy.Role{
		Allow: append(slices.Clone(site.cfg.Roles["admin"].Allow), policy.Rule{Project: "*", Shape: policy.Full}, policy.Rule{Project: "*", Env: []string{"previews"}, Can: policy.Write}), Accounts: true,
	}
	site.cfg.Roles["canary-adder"] = policy.Role{Allow: []policy.Rule{{Project: "*", Shape: policy.Add}}}
	app := dbtest.NewApplication(t, "canary_pg_")
	site.cfg.Rotators = map[string]rotate.Settings{
		"canary-project/canary-secret/dev": {With: rotate.KindRandom, Alphabet: "canry-lphbet"},
		"canary-postgres/canary-db/dev":    {With: rotate.KindPostgres, Admin: "canary-postgres/canary-admin/dev", Roles: app.Roles},
	}
	cloud := site.withSpaces(t)
	stored := site.withBackups(t, "canary-bucket", "canary-access-key", "canary-secret-key")
	called := site.withAlerts(t, "canary-callee-path")
	s := site.start(t)

	issue := func(role string) string {
		token, _, err := site.store.NewSession(t.Context(), "admin", "canary-identity", role, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return string(token.Reveal())
	}
	code, _, err := site.store.AddAccount(t.Context(), "canary-user")
	if err != nil {
		t.Fatal(err)
	}
	const canaryPassword = "canary-password-1"
	set := s.want(t, 200, "POST", "/v1/fob/login", "", `{"username":"canary-user","setup_code":"`+string(code.Reveal())+`","new_password":"`+canaryPassword+`"}`)
	person := set.token(t)
	token, denied, ended := issue("canary-role"), issue("check"), issue("dev")
	s.want(t, 204, "POST", "/v1/auth/token/revoke-self", ended, "")
	jwt := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjYW5hcnktand0In0.Y2FuYXJ5LXNpZ25hdHVyZQ"
	claims := test.With(test.GitHub(w.github.URL), map[string]any{"repository": "canary-repository", "run_id": "canary-run", "sub": "canary-sub", "actor": "canary-actor"})
	signed := func(changes map[string]any) string { return w.job.Sign(t, test.With(claims, changes)) }
	goodJWT, expiredJWT, otherJWT := signed(nil), signed(map[string]any{"exp": 1}), signed(map[string]any{"environment": "canary-github-environment"})
	unknownJWT := test.RSA(t, "canary-kid").Sign(t, claims)
	hostJWT, longJWT := w.web1.Sign(t, test.With(test.HostClaims("web1"), map[string]any{"jti": "canary-host"})), w.web1.Sign(t, test.With(test.HostClaims("web1"), map[string]any{"exp": time.Now().Add(time.Hour).Unix()}))
	badJWT := signed(map[string]any{"aud": "canary-audience"})
	markers := []string{
		"canary-repository", "canary-run", "canary-sub", "canary-actor", "canary-github-environment", "canary-kid", "canary-audience", "canary-workload",
		"preview-canary", "canary-source", "canary-ttl", "canary-renamed", "canary-excuse", "canary-issuer", w.github.URL, goodJWT, expiredJWT, otherJWT, unknownJWT, badJWT,
		"canary-host", hostJWT, longJWT, w.web1.ID, site.cfg.Issuers["web1"].HostKey, "demo-web1",
		"canary-value", "canary-field", "canary-unknown", "canary-url", "canary-secret", "canary-project", "canary-metadata", "canary-key", "canary-about", "canary-owner", "canary-environment", "canary-reason", "canary-commit", "canary-adder", "canary-identity", "canary-role",
		"canry-lphbet", "canary-query", "canary-path", "canary-baggage", "canary-state", "canary-database-url", "canary-agent", "canary-user", "canary-login", canaryPassword, "canary-code",
		string(code.Reveal()), person, token, denied, ended, jwt,
		app.Database, dbtest.Password, "canary-db", "canary-postgres", "canary-admin",
		"canary-cloud", "canary-spaces", "canary-token", "canary-api-token", "canary-old-key", "canary-old-half", "canary-new-key-", "canary-new-secret-", "canary-grant-bucket", "canaryregion",
		"canary-bucket", "canary-access-key", "canary-secret-key", "canary-storage-answer", stored.URL, site.cfg.RecoveryRecipients[0],
		"canary-callee-path", "canary-callee-answer", "canary-hook-owner", called.URL, "calls/hook", "calls/beat",
	}
	// Alerts and heartbeats that arrive, are refused, and have no address.
	eventually(t, "the alert and its metrics", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return called.messages.Load() > 0 && c.saw("fob.secret.expiry.min", "fob.environment", "other") && c.saw("fob.scheduler.last_success", "fob.work", "alerts")
	})
	background, backgroundLog := site.worker(t)
	calls := func() {
		site.exec(t, `UPDATE jobs SET ran_at = now(), leased_until = now()`)
		site.exec(t, `UPDATE jobs SET ran_at = 'epoch' WHERE name IN ('alerts', 'heartbeat')`)
		site.exec(t, `DELETE FROM alerts`)
		for _, kind := range []string{store.WorkAlerts, store.WorkHeartbeat} {
			site.exec(t, `UPDATE jobs SET ran_at = now() WHERE name = 'alerts' AND $1 = 'heartbeat'`, kind)
			background.workOnce(t.Context(), site.store, background.job(t, kind))
		}
	}
	calls()
	if called.beats.Load() != 1 {
		t.Errorf("%d heartbeats:\n%s", called.beats.Load(), backgroundLog)
	}
	called.refuse.Store(true)
	calls()
	called.refuse.Store(false)
	background.alerts.webhook.Secret, background.alerts.heartbeat.Secret = "canary-secret", "canary-secret"
	calls()
	for _, reason := range []string{`"error_type":"delivery"`, `"error_type":"alerts_address"`} {
		if strings.Count(backgroundLog.String(), reason) != 2 {
			t.Errorf("the log has not two of %s:\n%s", reason, backgroundLog)
		}
	}
	// A backup that works, and one that fails on another server.
	eventually(t, "the backup and its metric", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return strings.Contains(s.log.String(), "uploaded a backup") && c.metrics["fob.backup.last_success"] != nil
	})
	stored.refuse.Store(true)
	site.makeBackupDue(t)
	failing := site.start(t)
	eventually(t, "a backup to fail", func() bool { return strings.Contains(failing.log.String(), `"error_type":"storage"`) })
	if err := failing.stop(); err != nil {
		t.Fatal(err)
	}

	// route patterns, the way the mux matches them, seen so far
	seen := map[string]bool{}
	var failures strings.Builder
	fill := strings.NewReplacer("{project}", "canary-project", "{secret}", "canary-secret", "{environment}", "dev", "{username}", "canary-user", "{id}", "canary-id", "{issuer}", "github")
	send := func(pattern, auth, body string) reply {
		method, path, _ := strings.Cut(pattern, " ")
		seen[pattern] = true
		got := s.call(t, method, fill.Replace(path)+"?canary-query=canary-query", auth, body,
			"baggage", "k=canary-baggage", "tracestate", "k=canary-state", "User-Agent", "canary-agent",
			"traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		if got.status >= 400 {
			fmt.Fprintf(&failures, "%v\n%s\n", got.header, got.body)
		}
		return got
	}
	declare := func(fields string) string {
		return `"commit":"abcdef1","shape":{"environments":{"dev":{},"canary-environment":{}},"secrets":{"canary-secret":{
			"about":"canary-about","owner":"canary-owner","fields":` + fields + `,"not_applicable":{"canary-environment":"canary-reason"}}}}`
	}
	good := `{` + declare(`{"canary-field":"string"}`) + `,"data":{"canary-field":"canary-value"},"custom_metadata":{"canary-key":"canary-metadata"},
		"username":"canary-login","password":"canary-password-1","current_password":"canary-password-1","new_password":"canary-password-2 long enough",
		"role":"demo/deploy/prod","jwt":"` + jwt + `","name":"preview-canary","from":"dev","ttl":"1d","copy":true,
		"project":"canary-project","environment":"dev","secrets":["canary-secret","canary-unknown"]}`
	// Every way a login can go, some of them over the limit.
	for _, body := range []string{
		`{"username":"canary-user","password":"canary-password-1"}`,
		`{"username":"canary-user","password":"canary-password-wrong"}`,
		`{"username":"canary-user","setup_code":"canary-code","new_password":"canary-password-3 long"}`,
		`{"username":"canary-user","setup_code":"canary-code","new_password":"canary-pass"}`,
		`{"username":"canary-password-1","password":"canary-user"}`,
	} {
		for range 7 {
			send(loginRoute, "", body)
		}
	}
	workloadLogins := func(want ...int) {
		for i, body := range []string{
			workloadBody("demo/deploy/prod", goodJWT), workloadBody("demo/deploy/prod", expiredJWT), workloadBody("demo/deploy/prod", otherJWT),
			workloadBody("demo/deploy/prod", unknownJWT), workloadBody("demo/deploy/prod", badJWT), workloadBody("canary-workload", goodJWT),
		} {
			for _, pattern := range []string{workloadLogin, workloadLoginPut} {
				if got := send(pattern, "", body); len(want) > 0 && got.status != want[min(i, len(want)-1)] {
					t.Errorf("workload login %d = %d %s", i, got.status, got.body)
				}
			}
		}
	}
	workloadLogins(200, 401)
	s.want(t, 200, "GET", "/v1/auth/token/lookup-self", s.want(t, 200, "POST", "/v1/auth/github/login", "", workloadBody("demo/deploy/prod", goodJWT)).token(t), "")
	s.want(t, 401, "POST", "/v1/auth/canary-issuer/login", "", workloadBody("canary-workload", goodJWT))
	s.want(t, 200, "POST", "/v1/auth/cluster/login", "", workloadBody("demo/workload/prod", w.here.Sign(t, test.Kubernetes(clusterISS, "demo", "app"))))
	host := s.want(t, 200, "POST", "/v1/auth/web1/login", "", workloadBody("demo-web1", hostJWT)).token(t)
	markers = append(markers, host)
	for _, body := range []string{workloadBody("demo-web1", longJWT), workloadBody("demo-web1", goodJWT), workloadBody("canary-workload", hostJWT)} {
		s.want(t, 401, "POST", "/v1/auth/web1/login", "", body)
	}
	for _, r := range routes() {
		send(r.pattern, host, good)
	}
	for _, r := range routes() {
		send(r.pattern, person, good)
	}
	everyRoute := func(auth, body string) {
		for _, r := range routes() {
			if !strings.Contains(r.pattern, "revoke-self") || auth != token {
				send(r.pattern, auth, body)
			}
		}
	}
	const write, applyRoute = "POST /v1/secret/data/{project}/{secret}/{environment}", "PUT /v1/fob/projects/{project}/shape"
	expect := func(status int, pattern, auth, body string) {
		t.Helper()
		if got := send(pattern, auth, body); got.status != status {
			t.Errorf("%s = %d %s, want %d", pattern, got.status, got.body, status)
		}
	}
	// Every way the shape can refuse something.
	adder := issue("canary-adder")
	markers = append(markers, adder)
	expect(422, write, token, good)
	expect(200, applyRoute, adder, good)
	expect(200, applyRoute, token, good)
	expect(200, write, token, good)
	expect(409, applyRoute, adder, `{`+declare(`{"canary-field":"url"}`)+`}`)
	expect(409, applyRoute, token, `{`+declare(`{"canary-field":"url"}`)+`}`)
	expect(400, applyRoute, token, `{`+declare(`{"canary-field":"canary-value"}`)+`}`)
	expect(400, applyRoute, token, `{"commit":"canary-commit","shape":{"environments":{"dev":{}}}}`)
	expect(200, applyRoute, token, `{`+declare(`{"canary-field":"string","canary-url":"url"}`)+`}`)
	expect(422, write, token, `{"data":{"canary-url":"canary-value"}}`)
	expect(200, applyRoute, token, `{"shape":{"environments":{"dev":{}}}}`)
	expect(422, write, token, good)
	expect(200, applyRoute, token, good)
	// A check, of what is set, unset, incomplete, and only seen by others.
	const checkRoute = "POST /v1/fob/check"
	expect(200, checkRoute, token, good)
	expect(200, write, token, good)
	expect(200, checkRoute, token, good)
	expect(200, applyRoute, token, `{`+declare(`{"canary-field":"string","canary-url":"url"}`)+`}`)
	if got := s.want(t, 200, "POST", checkPath, token, good); !strings.Contains(got.body, `"missing":["canary-url"]`) || strings.Contains(got.body, "canary-value") {
		t.Errorf("a check of an incomplete secret: %s", got.body)
	}
	expect(400, checkRoute, token, `{"project":"canary-project","environment":"dev"}`)
	expect(403, checkRoute, denied, good)
	expect(200, applyRoute, token, good)
	// A rotation that is aborted, and one that comes to its end.
	const startRoute, showRoute, abortRoute = "POST /v1/fob/rotations/{project}/{secret}/{environment}", "GET /v1/fob/rotations/{project}/{secret}/{environment}", "DELETE /v1/fob/rotations/{project}/{secret}/{environment}"
	turn := func() {
		site.exec(t, `UPDATE jobs SET ran_at = 'epoch', leased_until = 'epoch' WHERE name = 'rotate'`)
		site.exec(t, `UPDATE jobs SET ran_at = now() WHERE name = 'backup'`)
		site.exec(t, `UPDATE rotations SET next_at = now(), drain_until = now()`)
		background.workOnce(t.Context(), site.store, background.job(t, store.WorkRotate))
	}
	expect(200, write, token, good)
	expect(200, startRoute, token, "")
	expect(409, startRoute, token, "")
	expect(409, write, token, good)
	turn()
	expect(200, showRoute, token, "")
	expect(200, abortRoute, token, "")
	expect(404, abortRoute, token, "")
	turn()
	expect(200, startRoute, token, "")
	for range 3 {
		turn()
	}
	if got := send(showRoute, token, ""); !strings.Contains(got.body, `"state":"done"`) {
		t.Errorf("the rotation = %s\n%s", got.body, backgroundLog)
	}
	// Access keys of DigitalOcean. Every request to it fails once in each way first.
	const cloudKey = "/v1/fob/rotations/canary-cloud/canary-spaces/dev"
	left := map[string][]int{http.MethodPost: {500, 403, -1}, http.MethodGet: {429, -1}, http.MethodHead: {-1}, http.MethodDelete: {503, -1}}
	cloud.Before = func(req *http.Request) (status int) {
		if some := left[req.Method]; len(some) > 0 {
			status, left[req.Method] = some[0], some[1:]
		}
		return status
	}
	s.want(t, 200, "POST", cloudKey, token, "")
	for range 12 {
		turn()
	}
	if got := s.want(t, 200, "GET", cloudKey, token, ""); !strings.Contains(got.body, `"state":"done"`) || !slices.Equal(cloud.Deleted(), []string{"canary-old-key"}) {
		t.Errorf("the rotation of an access key = %s, and %q was deleted\n%s", got.body, cloud.Deleted(), backgroundLog)
	}
	for method, some := range left {
		if len(some) > 0 {
			t.Errorf("%s was not made to fail", method)
		}
	}
	if log := backgroundLog.String(); !strings.Contains(log, `"error_type":"rotator_token"`) || !strings.Contains(log, `"error_type":"rotator"`) {
		t.Errorf("the log does not say why the rotation failed:\n%s", log)
	}
	digitalOcean := scrape(t, background.telemetry.Metrics())
	for _, want := range []string{
		`fob_rotation_runs_total\{.*fob_rotation_result="done".*fob_rotator="digitalocean".*\} 1`,
		`fob_provider_request_duration_seconds_count\{.*fob_outcome="ok".*fob_provider="digitalocean".*\}`,
		`fob_provider_request_duration_seconds_count\{.*fob_outcome="fault".*fob_provider="digitalocean".*\}`,
	} {
		if !regexp.MustCompile(want).MatchString(digitalOcean) {
			t.Errorf("/metrics has no %s", want)
		}
	}
	// One of a Postgres credential, after everything that can keep it from going on.
	declared := shape.Shape{Environments: map[string]shape.Environment{"dev": {}}, Secrets: map[string]shape.Secret{
		"canary-db": {Fields: map[string]shape.Type{"url": shape.URL}}, "canary-admin": {Fields: map[string]shape.Type{"url": shape.URL}},
	}}
	if _, err := site.store.ApplyShape(t.Context(), "canary-postgres", declared.Normalize(), "", true); err != nil {
		t.Fatal(err)
	}
	const pgData, pgRotation = "/v1/secret/data/canary-postgres/", "/v1/fob/rotations/canary-postgres/canary-db/dev"
	putURL := func(secret, databaseURL string) {
		t.Helper()
		s.want(t, 200, "POST", pgData+secret+"/dev", token, `{"data":{"url":"`+databaseURL+`"}}`)
	}
	admin := func(sql string) {
		t.Helper()
		if _, err := app.Superuser.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	fails := func(word string) {
		t.Helper()
		before := backgroundLog.String()
		turn()
		if after := strings.TrimPrefix(backgroundLog.String(), before); !strings.Contains(after, `"error_type":"`+word+`"`) {
			t.Errorf("the log has no %s:\n%s", word, after)
		}
	}
	first := app.URL(app.Roles[0], dbtest.Password)
	putURL("canary-db", strings.Replace(first, "/"+app.Database+"?", "/fob?", 1))
	s.want(t, 200, "POST", pgRotation, token, "")
	fails("rotator_admin")
	putURL("canary-admin", app.URL(app.Rotator, dbtest.Password))
	fails("own_store")
	s.want(t, 200, "DELETE", pgRotation, token, "")
	turn()
	putURL("canary-db", app.URL("canary_pg_nobody", dbtest.Password))
	s.want(t, 200, "POST", pgRotation, token, "")
	fails("unsuitable")
	s.want(t, 200, "DELETE", pgRotation, token, "")
	turn()
	putURL("canary-db", first)
	putURL("canary-admin", app.URL(app.Rotator, "canary-wrong"))
	s.want(t, 200, "POST", pgRotation, token, "")
	fails("rotator")
	putURL("canary-admin", app.URL(app.Rotator, dbtest.Password))
	admin("REVOKE " + app.Roles[1] + " FROM " + app.Rotator)
	fails("rotator_privileges")
	admin("GRANT " + app.Roles[1] + " TO " + app.Rotator + " WITH ADMIN OPTION")
	client, err := pgx.Connect(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	turn()
	turn() // now that there is a backup
	fails("in_use")
	s.want(t, 200, "GET", pgRotation, token, "")
	_ = client.Close(t.Context())
	eventually(t, "the rotation of the Postgres credential", func() bool {
		turn()
		return s.want(t, 200, "GET", pgRotation, token, "").field(t, "state") == "done"
	})
	fresh, err := site.store.Get(t.Context(), store.Address{Project: "canary-postgres", Secret: "canary-db", Environment: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	made, err := url.Parse(string(fresh.Fields["url"].Reveal()))
	if err != nil {
		t.Fatal(err)
	}
	madePassword, _ := made.User.Password()
	markers = append(markers, "canary_pg_nobody", "canary-wrong", madePassword)
	// Environments, a rename, a prune, and a value that two environments share.
	const createRoute, pruneRoute = "POST /v1/fob/projects/{project}/environments", "POST /v1/fob/projects/{project}/shape/prune"
	expect(200, write, token, good)
	expect(200, createRoute, token, good)
	expect(409, createRoute, token, good)
	expect(400, createRoute, token, `{"name":"preview-canary","from":"dev","ttl":"canary-ttl"}`)
	expect(403, createRoute, token, `{"name":"preview-canary","from":"canary-source","ttl":"1d"}`)
	s.want(t, 200, "GET", "/v1/secret/data/canary-project/canary-secret/preview-canary", token, "")
	s.want(t, 204, "DELETE", "/v1/fob/projects/canary-project/environments/preview-canary", token, "")
	expect(200, createRoute, token, good) // stays, to be counted
	renamed := func(old string) string {
		return `{"shape":{"environments":{"dev":{},"prod":{"protected":true}},"secrets":{"canary-renamed":{` + old + `"fields":{"canary-field":"string"}}}}}`
	}
	expect(200, applyRoute, token, renamed(`"renamed_from":"canary-secret",`))
	expect(200, "GET /v1/secret/data/{project}/{secret}/{environment}", token, "")
	expect(422, write, token, good)
	expect(200, pruneRoute, token, "")
	if got := s.want(t, 200, "POST", "/v1/secret/data/canary-project/canary-renamed/prod", token, `{"data":{"canary-field":"canary-value"}}`); !strings.Contains(got.body, "warnings") {
		t.Errorf("a shared value: %s", got.body)
	}
	expect(200, "GET /v1/fob/projects/{project}/shape", token, "")
	expect(200, applyRoute, token, renamed(`"same_value_ok":"canary-excuse",`))
	expect(200, applyRoute, token, good)
	eventually(t, "the secrets to be counted", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.saw("fob.secret.states", "fob.environment", "dev") && c.saw("fob.secret.states", "fob.environment", "other") && c.saw("fob.secret.states", "fob.environment", "previews") && c.saw("fob.secret.states", "fob.secret.state", "n/a")
	})
	everyRoute(token, good)
	everyRoute(token, `{"data":{"canary field":"canary-value"},"custom_metadata":{"canary key":"canary-metadata"}}`)
	everyRoute(token, `canary-value`)
	for _, auth := range []string{denied, ended, jwt, "canary-value", ""} {
		everyRoute(auth, good)
	}
	s.call(t, "GET", "/canary-path/canary-secret", token, "")
	s.call(t, "GET", "/v1/secret/data/canary-project/canary-secret/canary-path", token, "")

	send("POST /v1/secret/data/{project}/{secret}/{environment}", token, good)
	turn()
	expect(200, startRoute, token, "")
	for _, sql := range []string{
		`UPDATE secret_versions SET fields = '\x00' WHERE state = 'current'`,
		`UPDATE shapes SET shape = '\x00'`,
		`ALTER TABLE shapes RENAME TO gone_shapes`,
		`ALTER TABLE secrets RENAME TO gone`,
		`ALTER TABLE accounts RENAME TO gone_accounts`,
		`ALTER TABLE sessions RENAME TO gone_too`,
		`ALTER TABLE audit_entries RENAME TO gone_audit`,
	} {
		if _, err := site.pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
		turn()
		everyRoute(token, good)
	}
	if !strings.Contains(backgroundLog.String(), "a rotation failed and will be tried again") {
		t.Errorf("no failed rotation in the log:\n%s", backgroundLog)
	}
	gate.set(true)
	everyRoute(token, good)
	workloadLogins(503)
	send("GET /v1/fob/health", "", "")
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}

	for _, r := range routes() {
		if !seen[r.pattern] {
			t.Errorf("%s did not take part", r.pattern)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.assertInCatalog(t)
	for _, method := range []string{"password", "admin", "github", "kubernetes", "host"} {
		if !c.saw("fob.operations", "fob.auth.method", method) {
			t.Errorf("fob.operations has no auth method %s", method)
		}
	}
	for _, reason := range []string{reasonBadJWT, reasonExpiredJWT, reasonUnknownKey, reasonBadClaims} {
		if !c.saw("fob.auth.denials", "fob.denial.reason", reason) {
			t.Errorf("fob.auth.denials has no %s", reason)
		}
	}
	if !c.saw("fob.provider.request.duration", "fob.provider", "github") {
		t.Error("fob.provider.request.duration has no fetch of the issuer's keys")
	}
	for _, outcome := range []string{"ok", "fault"} {
		if !c.saw("fob.provider.request.duration", "fob.provider", "s3") || !c.saw("fob.provider.request.duration", "fob.outcome", outcome) {
			t.Errorf("fob.provider.request.duration has no upload that was %s", outcome)
		}
	}
	for _, provider := range []string{"webhook", "heartbeat"} {
		if !c.saw("fob.provider.request.duration", "fob.provider", provider) {
			t.Errorf("fob.provider.request.duration has no %s", provider)
		}
	}
	if c.metrics["fob.audit.write.failures"] == nil {
		t.Error("fob.audit.write.failures was not counted")
	}
	log, audit := s.log.split()
	places := map[string]string{"the JSON log": log, "an error answer": failures.String(), "the JSON log of a failed backup": failing.log.String(), "the JSON log of the calls": backgroundLog.String(), "/metrics": digitalOcean}
	for path, raw := range c.raw {
		places["the export to "+path] = string(raw)
	}
	for _, signal := range []string{"/v1/traces", "/v1/metrics", "/v1/logs"} {
		if len(c.raw[signal]) == 0 {
			t.Errorf("nothing arrived at %s, so this test proves nothing about it", signal)
		}
	}
	for _, metric := range []string{"fob.operations", "fob.operation.duration"} {
		for _, operation := range []string{"shape", "environment", "rotation"} {
			if !c.saw(metric, "fob.operation", operation) {
				t.Errorf("%s has no operation %s", metric, operation)
			}
		}
	}
	if !c.saw("fob.rotation.runs", "fob.rotator", "postgres") || !c.saw("fob.provider.request.duration", "fob.provider", "postgres") {
		t.Error("the metrics do not have the rotator postgres")
	}
	assertNoMarkers(t, places, markers)

	// The audit log says who did what to which secret, and nothing else.
	names := []string{
		"canary-cloud", "canary-spaces",
		"canary-repository", "canary-run", "canary-renamed", "preview-canary", "canary-secret", "canary-project", "canary-adder", "canary-identity", "canary-role", "canary-user", "canary-login", "canary-path",
		"demo-web1", w.web1.ID, "canary-postgres", "canary-db", "canary-admin",
	}
	for _, name := range names {
		if !strings.Contains(audit, name) {
			t.Errorf("no audit entry has %s, so allowing it hides nothing: remove it here", name)
		}
	}
	assertNoMarkers(t, map[string]string{"the audit log": audit}, slices.DeleteFunc(markers, func(m string) bool { return slices.Contains(names, m) }))
}

func assertNoMarkers(t *testing.T, places map[string]string, markers []string) {
	t.Helper()
	for place, content := range places {
		for _, m := range markers {
			for encoding, form := range encodings(m) {
				if strings.Contains(content, form) {
					t.Errorf("%s contains the marker %.20s, %s", place, m, encoding)
				}
			}
		}
	}
}

func encodings(m string) map[string]string {
	escaped := new(strings.Builder)
	for _, b := range []byte(m) {
		fmt.Fprintf(escaped, "%%%02X", b)
	}
	forms := map[string]string{"plain": m, "in hex": hex.EncodeToString([]byte(m)), "in upper-case hex": strings.ToUpper(hex.EncodeToString([]byte(m))), "URL-encoded": escaped.String(), "query-escaped": url.QueryEscape(m)}
	// Inside a longer text, base64 depends on where the marker starts. The
	// characters shared with its neighbors are left out.
	for shift := range 3 {
		for name, enc := range map[string]*base64.Encoding{"base64": base64.RawStdEncoding, "base64url": base64.RawURLEncoding} {
			text := enc.EncodeToString(append(make([]byte, shift), m...))
			forms[fmt.Sprintf("in %s at offset %d", name, shift)] = text[(shift*8+5)/6 : len(text)-1]
		}
	}
	return forms
}

func TestEncodings(t *testing.T) {
	forms := encodings("canary-value")
	for _, text := range []string{"canary-value", "x canary-value y", "xy canary-value"} {
		coded := base64.StdEncoding.EncodeToString([]byte(text))
		if !slices.ContainsFunc([]int{0, 1, 2}, func(i int) bool { return strings.Contains(coded, forms[fmt.Sprintf("in base64 at offset %d", i)]) }) {
			t.Errorf("the canary test would miss %q in base64", text)
		}
	}
}
