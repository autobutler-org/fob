package server

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/telemetry"
)

// callee gets the messages and the heartbeats.
type callee struct {
	*httptest.Server
	messages, beats atomic.Int64
	refuse          atomic.Bool
}

// withAlerts makes the servers call someone, with that in both addresses. One of
// the two expires in five days.
func (s *site) withAlerts(t *testing.T, path string) *callee {
	t.Helper()
	c := new(callee)
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		switch {
		case c.refuse.Load():
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, "canary-callee-answer %s", r.URL)
		case strings.HasPrefix(r.URL.Path, "/hook/"):
			c.messages.Add(1)
		default:
			c.beats.Add(1)
		}
	}))
	t.Cleanup(c.Close)
	declared := shape.Shape{Environments: map[string]shape.Environment{"main": {}}, Secrets: map[string]shape.Secret{"hook": {Owner: "canary-hook-owner"}, "beat": {}}}
	if _, err := s.store.ApplyShape(t.Context(), "calls", declared.Normalize(), "", true); err != nil {
		t.Fatal(err)
	}
	for name, expires := range map[string]time.Time{"hook": time.Now().Add(5 * 24 * time.Hour), "beat": {}} {
		value := map[string]redact.Value{"value": redact.New([]byte(c.URL + "/" + name + "/" + path))}
		if _, err := s.store.Put(t.Context(), store.Address{Project: "calls", Secret: name, Environment: "main"}, value, expires, store.AnyVersion); err != nil {
			t.Fatal(err)
		}
	}
	s.cfg.Alerts.Webhook, s.cfg.Alerts.Heartbeat = "calls/hook/main", "calls/beat/main"
	return c
}

// worker is the part of a server that works in the background, for a test to run
// one step at a time.
func (s *site) worker(t *testing.T) (*Server, *syncBuffer) {
	t.Helper()
	log := new(syncBuffer)
	tel, err := telemetry.New(t.Context(), "test", log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.WithoutCancel(t.Context())) })
	w := &Server{store: s.store, telemetry: tel, roles: s.cfg.Roles, outside: s.outside}
	if w.rotators, err = s.cfg.Rotations(); err != nil {
		t.Fatal(err)
	}
	if err := w.watchRotation(); err != nil {
		t.Fatal(err)
	}
	w.alerts.webhook, w.alerts.sends = s.cfg.Webhook()
	w.alerts.heartbeat, w.alerts.beats = s.cfg.Heartbeat()
	if err := tel.WatchSecrets(w.countSecrets); err != nil {
		t.Fatal(err)
	}
	if err := tel.WatchWork(store.WorkKinds(), w.lastWork); err != nil {
		t.Fatal(err)
	}
	return w, log
}

// job returns one kind of the work that s does.
func (s *Server) job(t *testing.T, kind string) job {
	t.Helper()
	for _, j := range s.jobs() {
		if j.kind == kind {
			return j
		}
	}
	t.Fatalf("this server does no %s", kind)
	return job{}
}

func (s *site) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := s.pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func scrape(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	return rec.Body.String()
}

// TestHeartbeatNeedsAllWork lets each kind of work be late in turn, while the
// others are done and the server is healthy.
func TestHeartbeatNeedsAllWork(t *testing.T) {
	site := newSite(t)
	site.withBackups(t, "backups", "id", "key")
	to := site.withAlerts(t, "x")
	w, log := site.worker(t)
	w.backups.enabled = true
	beat := func(want int64, when string) {
		t.Helper()
		before, logged := to.beats.Load(), strings.Count(log.String(), `"error_type":"work_overdue"`)
		site.exec(t, `UPDATE jobs SET ran_at = 'epoch', leased_until = 'epoch' WHERE name = 'heartbeat'`)
		w.workOnce(t.Context(), site.store, w.job(t, store.WorkHeartbeat))
		if got := to.beats.Load() - before; got != want {
			t.Errorf("%s: %d heartbeats, want %d", when, got, want)
		}
		if got := strings.Count(log.String(), `"error_type":"work_overdue"`) - logged; int64(got) != 1-want {
			t.Errorf("%s: %d errors in the log", when, got)
		}
	}
	beat(0, "before any work")
	site.exec(t, `UPDATE jobs SET ran_at = now()`)
	beat(1, "when all is done")
	w.workOnce(t.Context(), site.store, w.job(t, store.WorkHeartbeat))
	if to.beats.Load() != 1 {
		t.Error("a second heartbeat within the minute")
	}
	for _, late := range []struct{ kind, by string }{
		{store.WorkPreviews, "16 minutes"}, {store.WorkCompare, "27 hours"}, {store.WorkBackup, "3 hours"}, {store.WorkAlerts, "16 minutes"}, {store.WorkRotate, "16 minutes"}, {store.WorkSeal, "6 minutes"},
	} {
		site.exec(t, `UPDATE jobs SET ran_at = now() - $2::interval WHERE name = $1`, late.kind, late.by)
		beat(0, late.kind+" is late")
		site.exec(t, `UPDATE jobs SET ran_at = now() WHERE name = $1`, late.kind)
	}
	beat(1, "when all is done again")
	w.backups.enabled = false
	site.exec(t, `UPDATE jobs SET ran_at = 'epoch' WHERE name = 'backup'`)
	beat(1, "on servers that make no backups")
}

// TestFailedWork checks that work which hangs, fails or outlives its lease does
// not count as done, and that another server gets it.
func TestFailedWork(t *testing.T) {
	site := newSite(t)
	w, log := site.worker(t)
	done := func(j job) bool {
		t.Helper()
		last, err := w.lastWork(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return !last[j.kind].IsZero()
	}
	j := w.job(t, store.WorkPreviews)
	try := func(ctx context.Context, do func(context.Context) error) {
		t.Helper()
		j.do = func(ctx context.Context, _ *store.Store, _ store.Lease, _ *slog.Logger) (time.Time, error) {
			return time.Time{}, do(ctx)
		}
		site.exec(t, `UPDATE jobs SET leased_until = 'epoch'`)
		w.workOnce(ctx, site.store, j)
		if done(j) {
			t.Error("it was recorded as done")
		}
	}
	long := j.lease
	j.lease = 600 * time.Millisecond
	try(t.Context(), func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	j.lease = long
	if n := strings.Count(log.String(), "background work failed and will be tried again"); n != 1 {
		t.Errorf("%d errors in the log after work that hung:\n%s", n, log)
	}
	if strings.Contains(log.String(), "lease_lost") {
		t.Error("work that hung ended after its lease")
	}

	try(t.Context(), func(context.Context) error { site.exec(t, `UPDATE jobs SET leased_until = now()`); return nil })
	if !strings.Contains(log.String(), `"error_type":"lease_lost"`) {
		t.Errorf("a lost lease is not in the log:\n%s", log)
	}
	metrics := scrape(t, w.telemetry.Metrics())
	for kind, want := range map[string]string{store.WorkPreviews: "1", store.WorkBackup: "0"} {
		if !regexp.MustCompile(`(?m)^fob_lease_lost_total\{.*fob_work="` + kind + `".*\} ` + want + `$`).MatchString(metrics) {
			t.Errorf("fob.lease.lost of %s is not %s", kind, want)
		}
	}

	stopping, stop := context.WithCancel(t.Context())
	logged := log.String()
	try(stopping, func(ctx context.Context) error { stop(); return ctx.Err() })
	if log.String() != logged {
		t.Error("a server that stops logged a failure")
	}
	if _, ok, err := site.store.Claim(t.Context(), j.kind, j.every, j.lease); err != nil || !ok {
		t.Errorf("a server that stopped kept its lease: %v", err)
	}
}

// TestMetricsWithoutDelivery checks what is left to alert on while the webhook
// refuses everything.
func TestMetricsWithoutDelivery(t *testing.T) {
	site := newSite(t)
	to := site.withAlerts(t, "x")
	to.refuse.Store(true)
	site.exec(t, `UPDATE jobs SET ran_at = now() - interval '20 minutes' WHERE name = 'alerts'`)
	w, log := site.worker(t)
	j := w.job(t, store.WorkAlerts)
	w.workOnce(t.Context(), site.store, j)
	if !strings.Contains(log.String(), `"error_type":"delivery"`) {
		t.Errorf("no failed delivery in the log:\n%s", log)
	}
	metrics := scrape(t, w.telemetry.Metrics())
	for _, want := range []string{`fob_secret_expiry_min_seconds\{.*fob_environment="other".*\} 4319\d\d`, `fob_scheduler_last_success_seconds\{.*fob_work="alerts".*\} [1-9]`} {
		if !regexp.MustCompile(want).MatchString(metrics) {
			t.Errorf("/metrics has no %s", want)
		}
	}
	to.refuse.Store(false)
	site.exec(t, `UPDATE jobs SET leased_until = now()`)
	w.workOnce(t.Context(), site.store, j)
	w.workOnce(t.Context(), site.store, j) // not due
	if to.messages.Load() != 1 {
		t.Errorf("%d messages once the webhook works, want 1", to.messages.Load())
	}
}

func TestServersSendOneAlert(t *testing.T) {
	site := newSite(t)
	to := site.withAlerts(t, "x")
	servers := []*running{site.start(t), site.start(t), site.start(t)}
	eventually(t, "the alert", func() bool { return to.messages.Load() > 0 })
	for _, s := range servers {
		if err := s.stop(); err != nil {
			t.Fatal(err)
		}
	}
	site.exec(t, `UPDATE jobs SET ran_at = 'epoch'`)
	again := site.start(t)
	eventually(t, "the work after a restart", func() bool {
		var ran bool
		if err := site.pool.QueryRow(t.Context(), `SELECT ran_at > 'epoch' FROM jobs WHERE name = 'alerts'`).Scan(&ran); err != nil {
			t.Fatal(err)
		}
		return ran
	})
	if err := again.stop(); err != nil {
		t.Fatal(err)
	}
	if to.messages.Load() != 1 {
		t.Errorf("%d messages, want 1", to.messages.Load())
	}
}
