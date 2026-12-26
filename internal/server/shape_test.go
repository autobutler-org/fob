package server

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

const (
	appPath  = "/v1/fob/projects/app/shape"
	appShape = `{"commit":"abcdef1","shape":{"environments":{"dev":{},"prod":{}},"secrets":{
		"db":{"fields":{"url":"url"}},"mail":{},"sentry":{"not_applicable":{"dev":"not from laptops"}}}}}`
	appWithoutMail = `{"shape":{"environments":{"dev":{},"prod":{}},"secrets":{
		"db":{"fields":{"url":"url"}},"sentry":{"not_applicable":{"dev":"not from laptops"}}}}}`
)

func TestShapeOverTwoServers(t *testing.T) {
	site := newSite(t)
	a, b := site.start(t), site.start(t)
	add, main, admin := site.token(t, "add"), site.token(t, "main"), site.token(t, "admin")
	const db, mail = "/v1/secret/data/app/db/", "/v1/secret/data/app/mail/"

	refused := func(status int, path, body string) {
		t.Helper()
		got := a.want(t, status, "POST", path, admin, body)
		if !strings.Contains(got.body, "fob.yaml") || strings.Contains(got.body, "m4rker") {
			t.Errorf("the refusal is %s", got.body)
		}
	}
	refused(422, db+"dev", `{"data":{"url":"https://x"}}`)
	got := a.want(t, 200, "PUT", appPath, add, appShape)
	if !strings.Contains(got.body, `"added":["db","mail","sentry"]`) || strings.Count(got.body, `"values":{"dev":"unset","prod":"unset"}`) != 2 || !strings.Contains(got.body, `"values":{"dev":"n/a","prod":"unset"}`) {
		t.Errorf("a secret added from a branch: %s", got.body)
	}
	if read := b.want(t, 200, "GET", appPath, add, ""); !strings.Contains(read.body, `"state":"proposed"`) || strings.Count(read.body, `"unset"`) != 5 {
		t.Errorf("the shape through the other server: %s", read.body)
	}
	for _, path := range []string{db + "dev", "/v1/secret/metadata/app/db/dev"} {
		if missing := b.want(t, 404, "GET", path, admin, ""); !strings.Contains(missing.body, "unset") {
			t.Errorf("a declared secret with no value: %s", missing.body)
		}
	}

	refused(422, "/v1/secret/data/app/nope/dev", `{"data":{"value":"m4rker"}}`)
	refused(422, db+"dev", `{"data":{"value":"m4rker"}}`)
	refused(422, db+"dev", `{"data":{"url":"m4rker"}}`)
	refused(422, "/v1/secret/data/app/sentry/dev", `{"data":{"value":"m4rker"}}`)
	for _, path := range []string{"/v1/secret/data/app/nope/dev", db + "dev"} {
		if got := a.call(t, "POST", path, admin, `{"data":{"value":"x"}}`); !strings.Contains(got.body, "fob shape apply") {
			t.Errorf("an undeclared name: %s", got.body)
		}
	}

	// Each environment keeps its own value.
	a.want(t, 200, "POST", db+"dev", admin, `{"data":{"url":"https://dev"}}`)
	a.want(t, 200, "POST", db+"prod", admin, `{"data":{"url":"https://prod"}}`)
	for env, other := range map[string]string{"dev": "prod", "prod": "dev"} {
		if got := b.want(t, 200, "GET", db+env, admin, ""); !strings.Contains(got.body, "https://"+env) || strings.Contains(got.body, "https://"+other) {
			t.Errorf("%s reads as %s", env, got.body)
		}
	}
	if _, err := site.pool.Exec(t.Context(), `UPDATE secret_versions t SET wrapped_key = f.wrapped_key, fields = f.fields FROM secret_versions f
		WHERE t.project = 'app' AND f.project = 'app' AND t.environment <> f.environment`); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"dev", "prod"} {
		if got := b.want(t, 500, "GET", db+env, admin, ""); strings.Contains(got.body, "https://") {
			t.Errorf("%s reads the other environment's row: %s", env, got.body)
		}
	}

	for _, env := range []string{"dev", "prod"} {
		a.want(t, 200, "POST", db+env, admin, `{"data":{"url":"https://again"}}`)
	}

	// Conflict, and retiring.
	b.want(t, 409, "PUT", appPath, add, strings.Replace(appShape, `"mail":{}`, `"mail":{"fields":{"token":"string"}}`, 1))
	a.want(t, 200, "POST", mail+"dev", admin, `{"data":{"value":"kept"}}`)
	a.want(t, 200, "PUT", appPath, main, appShape)
	a.want(t, 200, "PUT", appPath, add, appWithoutMail)
	a.want(t, 200, "POST", mail+"dev", admin, `{"data":{"value":"kept"}}`)
	a.want(t, 200, "PUT", appPath, main, appWithoutMail)
	b.want(t, 200, "GET", mail+"dev", admin, "")
	refused(422, mail+"dev", `{"data":{"value":"m4rker"}}`)

	for _, s := range []*running{a, b} {
		if strings.Contains(s.log.String(), "m4rker") {
			t.Error("a refused value is in the log")
		}
	}
}

func TestExpiryIsRequired(t *testing.T) {
	site := newSite(t)
	s := site.start(t)
	admin := site.token(t, "admin")
	s.want(t, 200, "PUT", appPath, site.token(t, "add"), `{"shape":{"environments":{"dev":{}},"secrets":{"cert":{"expiry":"required"}}}}`)
	const cert = "/v1/secret/data/app/cert/dev"
	if got := s.want(t, 422, "POST", cert, admin, `{"data":{"value":"x"}}`); !strings.Contains(got.body, "--expires") {
		t.Errorf("no expiry: %s", got.body)
	}
	s.want(t, 422, "POST", cert, admin, `{"data":{"value":"x"},"expires_at":"2001-01-01T00:00:00Z"}`)
	s.want(t, 400, "POST", cert, admin, `{"data":{"value":"x"},"expires_at":"soon"}`)
	s.want(t, 200, "POST", cert, admin, `{"data":{"value":"x"},"expires_at":"2099-01-01T00:00:00Z"}`)
	if got := s.want(t, 200, "GET", "/v1/secret/metadata/app/cert/dev", admin, ""); !strings.Contains(got.body, `"expires_at":"2099-01-01T00:00:00Z"`) {
		t.Errorf("metadata = %s", got.body)
	}
}

func TestWhoMaySeeAShape(t *testing.T) {
	site := newSite(t)
	s := site.start(t)
	add, admin, dev := site.token(t, "add"), site.token(t, "admin"), site.token(t, "dev")
	s.want(t, 403, "PUT", appPath, admin, appShape)
	s.want(t, 403, "PUT", "/v1/fob/projects/demo/shape", add, appShape)
	s.want(t, 404, "GET", appPath, add, "")
	none := s.want(t, 403, "GET", appPath, dev, "")
	s.want(t, 200, "PUT", appPath, add, appShape)
	if hidden := s.want(t, 403, "GET", appPath, dev, ""); hidden.body != none.body {
		t.Errorf("a hidden shape says %s and no shape %s", hidden.body, none.body)
	}
	s.want(t, 200, "GET", appPath, admin, "")
	// A role sees the environments it may check and no others.
	if got := s.want(t, 200, "GET", "/v1/fob/projects/demo/shape", dev, ""); strings.Contains(got.body, "prod") || !strings.Contains(got.body, `"dev"`) {
		t.Errorf("a role for dev sees %s", got.body)
	}
	for _, body := range []string{`{}`, `x`, `{"shape":{"environments":{"dev":{}},"secrets":{"a":{"nope":1}}}}`, `{"commit":"main; x","shape":{"environments":{"dev":{}}}}`} {
		s.want(t, 400, "PUT", appPath, add, body)
	}
}

func TestSecretStates(t *testing.T) {
	site := newSite(t)
	s := site.start(t)
	s.want(t, 200, "PUT", appPath, site.token(t, "add"), strings.Replace(appShape, `"prod":{}`, `"made-up":{}`, 1))
	s.want(t, 200, "POST", "/v1/secret/data/app/mail/dev", site.token(t, "admin"), `{"data":{"value":"x"}}`)
	rec := httptest.NewRecorder()
	s.metrics.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	got := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^fob_secret_states\{fob_environment="([^"]+)",fob_secret_state="([^"]+)".*\} (\d+)$`).FindAllStringSubmatch(rec.Body.String(), -1) {
		got[m[1]+" "+m[2]] = m[3]
	}
	// demo and other each declare one more secret, unset everywhere.
	for series, want := range map[string]string{
		"dev set": "1", "dev unset": "3", "dev n/a": "1", "dev incomplete": "0", "prod unset": "2", "other unset": "3",
	} {
		if got[series] != want {
			t.Errorf("%s = %q, want %s in %v", series, got[series], want, got)
		}
	}
	if strings.Contains(rec.Body.String(), "made-up") {
		t.Error("an environment that no role names is in the metrics")
	}
}
