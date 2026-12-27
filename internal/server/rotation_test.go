package server

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/rotate"
	"github.com/autobutler-org/fob/internal/rotate/rotatetest"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

func TestRotationOverTheAPI(t *testing.T) {
	site := newSite(t)
	site.cfg.Rotators = map[string]rotate.Settings{"demo/db/dev": {With: rotate.KindRandom}, "demo/db/prod": {With: rotate.KindExternal}}
	s := site.start(t)
	admin, checker := site.token(t, "admin"), site.token(t, "check")
	w, log := site.worker(t)
	turn := func() {
		t.Helper()
		site.exec(t, `UPDATE jobs SET ran_at = 'epoch', leased_until = 'epoch' WHERE name = 'rotate'`)
		w.workOnce(t.Context(), site.store, w.job(t, store.WorkRotate))
	}
	const rotation, data = "/v1/fob/rotations/demo/db/", "/v1/secret/data/demo/db/"
	state := func(want string) reply {
		t.Helper()
		got := s.want(t, 200, "GET", rotation+"dev", admin, "")
		if got.field(t, "state") != want {
			t.Errorf("the rotation = %s, want %s\n%s", got.body, want, log)
		}
		return got
	}
	s.want(t, 404, "GET", rotation+"dev", admin, "")
	s.want(t, 404, "POST", rotation+"dev", admin, "")
	for _, env := range []string{"dev", "prod"} {
		s.want(t, 200, "POST", data+env, admin, `{"data":{"value":"old `+env+`"}}`)
	}
	s.want(t, 422, "POST", rotation+"prod", admin, "")
	s.want(t, 422, "POST", rotation+"staging", admin, "")
	s.want(t, 404, "GET", rotation+"prod", checker, "")
	for _, method := range []string{"POST", "DELETE"} {
		s.want(t, 403, method, rotation+"prod", checker, "")
	}
	s.want(t, 403, "GET", rotation+"dev", checker, "")

	s.want(t, 200, "POST", rotation+"dev", admin, "")
	state("planned")
	for method, path := range map[string]string{"POST": rotation + "dev", "PUT": data + "dev", "DELETE": data + "dev"} {
		if got := s.want(t, 409, method, path, admin, `{"data":{"value":"x"}}`); !strings.Contains(got.body, "fob rotate --abort") {
			t.Errorf("%s %s = %s", method, path, got.body)
		}
	}
	turn() // no backup to wait for, in development
	state("draining")
	fresh := s.want(t, 200, "GET", data+"dev", admin, "")
	if again := s.want(t, 200, "GET", data+"dev?version=2", admin, ""); strings.Contains(fresh.body, "old dev") || !strings.Contains(fresh.body, `"version":2`) || again.body != fresh.body {
		t.Errorf("in the grace period the value is %s", fresh.body)
	}
	if got := s.want(t, 200, "GET", data+"dev?version=1", admin, ""); !strings.Contains(got.body, "old dev") {
		t.Errorf("version 1 = %s", got.body)
	}
	s.want(t, 200, "DELETE", rotation+"dev", admin, "")
	if got := s.want(t, 200, "GET", data+"dev", admin, ""); !strings.Contains(got.body, "old dev") {
		t.Errorf("after the abort = %s", got.body)
	}
	s.want(t, 404, "DELETE", rotation+"dev", admin, "")
	turn()
	if got := state("failed"); got.field(t, "reason") != "aborted" || got.field(t, "finished_at") == "" {
		t.Errorf("after the abort = %s", got.body)
	}

	s.want(t, 200, "POST", rotation+"dev", admin, "")
	turn()
	site.exec(t, `UPDATE rotations SET next_at = now(), drain_until = now()`)
	turn()
	state("done")
	metrics := scrape(t, w.telemetry.Metrics())
	for _, want := range []string{
		`fob_rotation_runs_total\{.*fob_rotation_result="aborted".*fob_rotator="random".*\} 1`, `fob_rotation_runs_total\{.*fob_rotation_result="done".*\} 1`,
		`fob_rotation_runs_total\{.*fob_rotation_result="failed".*\} 0`, `fob_rotation_due\S*\{.*\} 0`, `fob_rotation_lag_seconds\{.*\} 0`,
	} {
		if !regexp.MustCompile(want).MatchString(metrics) {
			t.Errorf("/metrics has no %s", want)
		}
	}
	// While it is paused after a restore.
	site.exec(t, `UPDATE store SET rotation_paused = true`)
	if got := s.want(t, 409, "POST", rotation+"dev", admin, ""); !strings.Contains(got.body, "--resume") {
		t.Errorf("while it is paused = %s", got.body)
	}
}

// TestScheduledRotation starts a server that finds a secret to be old. What it
// does by itself is in the audit log, and in its copy.
func TestScheduledRotation(t *testing.T) {
	site := newSite(t)
	site.declare(t, shape.Secret{Rotate: "30d"})
	site.cfg.Rotators = map[string]rotate.Settings{"demo/db/dev": {With: rotate.KindRandom}}
	first := site.start(t)
	first.want(t, 200, "POST", "/v1/secret/data/demo/db/dev", site.token(t, "admin"), `{"data":{"value":"old"}}`)
	if err := first.stop(); err != nil {
		t.Fatal(err)
	}
	site.exec(t, `UPDATE secret_versions SET created_at = now() - interval '31 days'`)
	site.exec(t, `UPDATE jobs SET ran_at = 'epoch', leased_until = 'epoch'`)
	s := site.start(t)
	eventually(t, "the rotation", func() bool { return strings.Contains(s.log.String(), "rotation.draining") })
	_, audit := s.log.split()
	for _, action := range []string{"planned", "created", "verified", "published", "draining"} {
		if !regexp.MustCompile(`"action":"rotation.` + action + `".*"method":"server"`).MatchString(audit) {
			t.Errorf("the copy of the audit log has no %s:\n%s", action, audit)
		}
	}
	if _, err := site.store.VerifyAudit(t.Context()); err != nil {
		t.Error(err)
	}
}

// TestExternalRotation is a secret that a workflow is to rotate, and does not.
func TestExternalRotation(t *testing.T) {
	site := newSite(t)
	to := site.withAlerts(t, "x")
	site.exec(t, `UPDATE secrets SET metadata = NULL`) // the webhook's own address does not expire here
	site.declare(t, shape.Secret{Rotate: "30d", Owner: "platform"})
	site.cfg.Rotators = map[string]rotate.Settings{"demo/db/dev": {With: rotate.KindExternal}}
	s := site.start(t)
	admin := site.token(t, "admin")
	const path = "/v1/secret/data/demo/db/dev"
	s.want(t, 200, "POST", path, admin, `{"data":{"value":"old"}}`)
	site.exec(t, `UPDATE secret_versions SET created_at = now() - interval '31 days' WHERE project = 'demo'`)
	w, _ := site.worker(t)
	look := func(state string) (alerts int64) {
		t.Helper()
		before := to.messages.Load()
		for _, kind := range []string{store.WorkRotate, store.WorkAlerts} {
			site.exec(t, `UPDATE jobs SET ran_at = 'epoch', leased_until = 'epoch' WHERE name = $1`, kind)
			w.workOnce(t.Context(), site.store, w.job(t, kind))
		}
		if !regexp.MustCompile(`fob_secret_states\{.*fob_environment="dev".*fob_secret_state="` + state + `".*\} 1`).MatchString(scrape(t, w.telemetry.Metrics())) {
			t.Errorf("it is not %s", state)
		}
		return to.messages.Load() - before
	}
	if n := look("stale"); n != 1 {
		t.Errorf("%d alerts when it is overdue, want 1", n)
	}
	if got := s.want(t, 200, "GET", path, admin, ""); !strings.Contains(got.body, "old") {
		t.Errorf("Fob replaced it: %s", got.body)
	}
	s.want(t, 200, "POST", path, admin, `{"data":{"value":"new"}}`)
	if n := look("set"); n != 0 {
		t.Errorf("%d alerts after the new version, want none", n)
	}
}

// declare gives the demo project one secret, db.
func (s *site) declare(t *testing.T, secret shape.Secret) {
	t.Helper()
	declared := shape.Shape{Environments: map[string]shape.Environment{"dev": {}, "staging": {}, "prod": {}}, Secrets: map[string]shape.Secret{"db": secret}}
	if _, err := s.store.ApplyShape(t.Context(), "demo", declared.Normalize(), "", true); err != nil {
		t.Fatal(err)
	}
}

// withSpaces adds an access key of DigitalOcean, and a rotator for it.
func (s *site) withSpaces(t *testing.T) *rotatetest.DigitalOcean {
	t.Helper()
	cloud := &rotatetest.DigitalOcean{Token: "canary-api-token", Prefix: "canary-new-", Next: s.outside}
	if cloud.Next == nil {
		cloud.Next = http.DefaultTransport
	}
	s.outside = cloud
	cloud.Add(rotatetest.Key{Name: "made by hand", ID: "canary-old-key", Secret: "canary-old-half"})
	declared := shape.Shape{Environments: map[string]shape.Environment{"dev": {}}, Secrets: map[string]shape.Secret{
		"canary-token": {}, "canary-spaces": {Fields: map[string]shape.Type{"access_key_id": shape.String, "secret_access_key": shape.String}},
	}}
	if _, err := s.store.ApplyShape(t.Context(), "canary-cloud", declared.Normalize(), "", true); err != nil {
		t.Fatal(err)
	}
	for name, fields := range map[string]map[string]string{
		"canary-token": {"value": cloud.Token}, "canary-spaces": {"access_key_id": "canary-old-key", "secret_access_key": "canary-old-half"},
	} {
		values := map[string]redact.Value{}
		for field, value := range fields {
			values[field] = redact.New([]byte(value))
		}
		if _, err := s.store.Put(t.Context(), store.Address{Project: "canary-cloud", Secret: name, Environment: "dev"}, values, time.Time{}, store.AnyVersion); err != nil {
			t.Fatal(err)
		}
	}
	s.cfg.Rotators["canary-cloud/canary-spaces/dev"] = rotate.Settings{
		With: rotate.KindSpaces, Token: "canary-cloud/canary-token/dev", Region: "canaryregion", Buckets: map[string]string{"canary-grant-bucket": "readwrite"},
	}
	return cloud
}
