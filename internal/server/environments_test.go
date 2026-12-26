package server

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/policy"
)

const teamShape = `{"shape":{"environments":{"dev":{},"staging":{},"prod":{"protected":true}},"secrets":{
	"db":{"rotate":"30d"},"key":{"generate":"random"},"sentry":{"not_applicable":{"dev":"not from laptops"}}}}}`

// team adds the roles that these tests use, and registers teamShape.
func team(t *testing.T, site *site) (operator, developer, checker, main string) {
	t.Helper()
	rule := func(can policy.Verb, env ...string) policy.Rule {
		return policy.Rule{Project: "app", Env: env, Can: can}
	}
	site.cfg.Roles["team-operators"] = policy.Role{Allow: []policy.Rule{rule(policy.Write, "dev", "previews", "staging", "prod")}}
	site.cfg.Roles["team-developers"] = policy.Role{Allow: []policy.Rule{rule(policy.Write, "dev", "previews"), rule(policy.Check, "prod"), {Project: "app", Shape: policy.Add}}}
	site.cfg.Roles["team-checkers"] = policy.Role{Allow: []policy.Rule{rule(policy.Check, "prod")}}
	site.cfg.Roles["team-dev-only"] = policy.Role{Allow: []policy.Rule{rule(policy.Write, "dev")}}
	return site.token(t, "team-operators"), site.token(t, "team-developers"), site.token(t, "team-checkers"), site.token(t, "main")
}

func TestStatusShowsNoValue(t *testing.T) {
	site := newSite(t)
	operator, developer, checker, main := team(t, site)
	s := site.start(t)
	s.want(t, 200, "PUT", appPath, main, teamShape)
	s.want(t, 200, "POST", "/v1/secret/data/app/db/dev", developer, `{"data":{"value":"m4rker-in-dev"}}`)
	if got := s.want(t, 200, "GET", appPath, operator, ""); !strings.Contains(got.body, `"values":{"dev":"set","prod":"unset","staging":"unset"}`) {
		t.Errorf("set in dev only: %s", got.body)
	}
	s.want(t, 200, "POST", "/v1/secret/data/app/db/prod", operator, `{"data":{"value":"m4rker-in-prod"},"expires_at":"2099-01-01T00:00:00Z"}`)
	if _, err := site.pool.Exec(t.Context(), `UPDATE secret_versions SET created_at = '2020-01-01T00:00:00Z' WHERE project = 'app' AND environment = 'prod'`); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{appPath, "/v1/secret/metadata/app/db/prod", "/v1/secret/metadata/app", "/v1/fob/projects/app/environments"} {
		got := s.want(t, 200, "GET", path, checker, "")
		if strings.Contains(got.body, "m4rker") || strings.Contains(got.body, "14") || regexp.MustCompile(`[0-9a-f]{32}|[A-Za-z0-9+/_-]{43}`).MatchString(got.body) {
			t.Errorf("%s tells about the value: %s", path, got.body)
		}
		if strings.Contains(got.body, "dev") || strings.Contains(got.body, "laptops") {
			t.Errorf("%s tells about another environment: %s", path, got.body)
		}
	}
	if got := s.want(t, 200, "GET", appPath, checker, ""); !strings.Contains(got.body, `"values":{"prod":"stale"},"due":{"prod":"2020-01-31T00:00:00Z"}`) {
		t.Errorf("an overdue rotation: %s", got.body)
	}
	rec := httptest.NewRecorder()
	s.metrics.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if !regexp.MustCompile(`fob_secret_states\{fob_environment="prod",fob_secret_state="stale".*\} 1\n`).MatchString(rec.Body.String()) {
		t.Error("the stale secret is not in the metrics")
	}
}

func TestRenameOverHTTP(t *testing.T) {
	site := newSite(t)
	operator, developer, _, main := team(t, site)
	site.cfg.Roles["team-one"] = policy.Role{Allow: []policy.Rule{{Project: "app", Env: []string{"prod"}, Secrets: []string{"mail"}, Can: policy.Read}, {Project: "app", Shape: policy.Add}}}
	s := site.start(t)
	const old, renamed = "/v1/secret/data/app/db/", "/v1/secret/data/app/mail/"
	s.want(t, 200, "PUT", appPath, main, teamShape)
	s.want(t, 200, "POST", old+"prod", operator, `{"data":{"value":"m4rker"}}`)
	next := strings.Replace(teamShape, `"db":{`, `"mail":{"renamed_from":"db",`, 1)

	// Whoever may add to the shape must not get at a value that way.
	one := site.token(t, "team-one")
	s.want(t, 200, "PUT", appPath, one, next)
	s.want(t, 403, "GET", renamed+"prod", one, "")
	s.want(t, 403, "GET", "/v1/secret/metadata/app/mail/prod", one, "")
	if got := s.want(t, 200, "GET", renamed+"prod", operator, ""); !strings.Contains(got.body, "m4rker") {
		t.Errorf("a proposed name: %s", got.body)
	}
	if got := s.want(t, 200, "GET", appPath, one, ""); !strings.Contains(got.body, `"values":{"prod":"unset"}`) {
		t.Errorf("the status of a value that the caller may not check: %s", got.body)
	}
	if got := s.want(t, 422, "POST", renamed+"dev", developer, `{"data":{"value":"x"}}`); !strings.Contains(got.body, "old name") {
		t.Errorf("a write to a proposed name: %s", got.body)
	}

	if got := s.want(t, 200, "PUT", appPath, main, next); !strings.Contains(got.body, `"renamed":{"mail":"db"}`) {
		t.Errorf("the rename: %s", got.body)
	}
	s.want(t, 200, "POST", renamed+"prod", operator, `{"data":{"value":"newer"}}`)
	for _, path := range []string{old, renamed} {
		if got := s.want(t, 200, "GET", path+"prod", operator, ""); !strings.Contains(got.body, `"newer"`) || !strings.Contains(got.body, `"version":2`) {
			t.Errorf("%s = %s", path, got.body)
		}
	}
	if got := s.want(t, 200, "GET", "/v1/secret/metadata/app/db/prod", operator, ""); !strings.Contains(got.body, `"latest_version":2`) {
		t.Errorf("the history of the old name: %s", got.body)
	}
	if got := s.want(t, 422, "POST", old+"prod", operator, `{"data":{"value":"x"}}`); !strings.Contains(got.body, "new name") {
		t.Errorf("a write to the old name: %s", got.body)
	}

	// Pruning keeps the old name while it is read, and says by whom.
	s.want(t, 403, "POST", appPath+"/prune", developer, "")
	if got := s.want(t, 200, "POST", appPath+"/prune", main, ""); !strings.Contains(got.body, `"pruned":[]`) || !strings.Contains(got.body, `"secret":"db"`) || !strings.Contains(got.body, `"reader":"tester as team-operators"`) {
		t.Errorf("prune: %s", got.body)
	}
	if _, err := site.pool.Exec(t.Context(), `UPDATE secret_reads SET read_at = now() - interval '8 days'`); err != nil {
		t.Fatal(err)
	}
	if got := s.want(t, 200, "POST", appPath+"/prune", main, ""); !strings.Contains(got.body, `"pruned":[{"secret":"db"`) || !strings.Contains(got.body, `"kept":[]`) {
		t.Errorf("prune after 8 days: %s", got.body)
	}
	s.want(t, 404, "GET", old+"prod", operator, "")
	s.want(t, 200, "GET", renamed+"prod", operator, "")
}

func TestPreviewsOverHTTP(t *testing.T) {
	site := newSite(t)
	operator, developer, checker, main := team(t, site)
	s := site.start(t)
	const envs = "/v1/fob/projects/app/environments"
	s.want(t, 403, "GET", envs, checker, "")
	s.want(t, 200, "PUT", appPath, main, teamShape)
	s.want(t, 200, "POST", "/v1/secret/data/app/db/dev", developer, `{"data":{"value":"copied"}}`)
	devOnly := site.token(t, "team-dev-only")

	s.want(t, 403, "POST", envs, devOnly, `{"name":"preview-1","from":"dev","ttl":"7d"}`)
	s.want(t, 403, "POST", envs, developer, `{"name":"preview-1","from":"staging","ttl":"7d"}`)
	s.want(t, 403, "POST", envs, developer, `{"name":"preview-1","from":"prod","ttl":"7d","copy":true}`)
	if got := s.want(t, 409, "POST", envs, operator, `{"name":"preview-1","from":"prod","ttl":"7d","copy":true}`); !strings.Contains(got.body, "protected") {
		t.Errorf("a copy of prod: %s", got.body)
	}
	for _, ttl := range []string{"", "7", "31d", "0h", "1w"} {
		if got := s.want(t, 400, "POST", envs, developer, `{"name":"preview-1","from":"dev","ttl":"`+ttl+`"}`); !strings.Contains(got.body, "30d") {
			t.Errorf("ttl %q: %s", ttl, got.body)
		}
	}
	s.want(t, 403, "POST", envs, developer, `{"name":"qa","from":"dev","ttl":"7d"}`)
	s.want(t, 200, "POST", envs, developer, `{"name":"preview-1","from":"dev","ttl":"7d"}`)
	s.want(t, 409, "POST", envs, developer, `{"name":"preview-1","from":"dev","ttl":"7d"}`)
	s.want(t, 200, "POST", envs, developer, `{"name":"preview-2","from":"dev","ttl":"12h","copy":true}`)
	if got := s.want(t, 200, "GET", "/v1/secret/data/app/db/preview-2", developer, ""); !strings.Contains(got.body, "copied") {
		t.Errorf("the copy: %s", got.body)
	}
	got := s.want(t, 200, "GET", appPath, developer, "")
	for _, want := range []string{`"previews":{"preview-1":{"from":"dev"`, `"preview-1":"unset","preview-2":"set"`, `"preview-1":"set","preview-2":"set"`, `"preview-1":"n/a","preview-2":"n/a"`} {
		if !strings.Contains(got.body, want) {
			t.Errorf("the status has no %s: %s", want, got.body)
		}
	}
	for _, path := range []string{appPath, envs} {
		if got := s.want(t, 200, "GET", path, devOnly, ""); strings.Contains(got.body, "preview-") {
			t.Errorf("%s shows previews to a role for dev: %s", path, got.body)
		}
	}
	s.want(t, 403, "GET", "/v1/secret/data/app/db/preview-2", devOnly, "")
	s.want(t, 403, "GET", "/v1/secret/metadata/app/db/preview-2", checker, "")
	s.want(t, 403, "DELETE", envs+"/preview-1", devOnly, "")
	if got := s.want(t, 404, "DELETE", envs+"/dev", developer, ""); !strings.Contains(got.body, "fob.yaml") {
		t.Errorf("deleting dev: %s", got.body)
	}
	s.want(t, 204, "DELETE", envs+"/preview-1", developer, "")
	s.want(t, 404, "POST", "/v1/secret/data/app/db/preview-1", developer, `{"data":{"value":"x"}}`)

	rec := httptest.NewRecorder()
	s.metrics.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if metrics := rec.Body.String(); strings.Contains(metrics, "preview-") || !strings.Contains(metrics, `fob_environment="previews",fob_secret_state="n/a"`) {
		t.Error("previews do not share one attribute value")
	}
}

func TestSameValue(t *testing.T) {
	site := newSite(t)
	operator, developer, checker, main := team(t, site)
	s := site.start(t)
	s.want(t, 200, "PUT", appPath, main, teamShape)
	const db = "/v1/secret/data/app/db/"
	put := func(env, token, value string) string {
		t.Helper()
		return s.want(t, 200, "POST", db+env, token, `{"data":{"value":"`+value+`"}}`).body
	}
	put("dev", developer, "m4rker")
	if got := put("prod", operator, "m4rker"); !strings.Contains(got, `"warnings":["`) || strings.Contains(got, "m4rker") {
		t.Errorf("prod written with the value of dev: %s", got)
	}
	if got := put("prod", operator, "another"); strings.Contains(got, "warnings") {
		t.Errorf("prod written with its own value: %s", got)
	}
	// Dev gets the same answer whatever it writes, also from someone who may
	// write prod.
	for _, token := range []string{developer, operator} {
		equal, other := put("dev", token, "another"), put("dev", token, "something else")
		version := regexp.MustCompile(`"version":\d+`)
		if version.ReplaceAllString(equal, "") != version.ReplaceAllString(other, "") || strings.Contains(equal, "warnings") {
			t.Errorf("dev learns about prod: %s and %s", equal, other)
		}
	}
	put("dev", developer, "another")
	if got := s.want(t, 200, "GET", appPath, operator, ""); !strings.Contains(got.body, `"same_as":{"prod":["dev"]}`) {
		t.Errorf("the status for a writer of prod: %s", got.body)
	}
	for _, token := range []string{developer, checker, main} {
		if got := s.want(t, 200, "GET", appPath, token, ""); strings.Contains(got.body, "same_as") {
			t.Errorf("the status for others: %s", got.body)
		}
	}
	// Nothing about it is in the database.
	var tables int
	if err := site.pool.QueryRow(t.Context(), `SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND column_name ~ 'hash|digest|fingerprint|same|match'`).Scan(&tables); err != nil || tables != 0 {
		t.Errorf("%d columns could hold a fingerprint, %v", tables, err)
	}
}

func TestBackgroundWorkRunsOnce(t *testing.T) {
	site := newSite(t)
	operator, developer, _, main := team(t, site)
	first := site.start(t)
	first.want(t, 200, "PUT", appPath, main, teamShape)
	first.want(t, 200, "POST", "/v1/fob/projects/app/environments", developer, `{"name":"preview-1","from":"dev","ttl":"1h"}`)
	first.want(t, 200, "POST", "/v1/secret/data/app/db/dev", operator, `{"data":{"value":"m4rker"}}`)
	first.want(t, 200, "POST", "/v1/secret/data/app/db/prod", operator, `{"data":{"value":"m4rker"}}`)
	eventually(t, "the first server's work", func() bool { return strings.Contains(first.log.String(), "compared the protected values") })
	if err := first.stop(); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`UPDATE previews SET expires_at = now()`, `UPDATE jobs SET ran_at = 'epoch'`} {
		if _, err := site.pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	a, b := site.start(t), site.start(t)
	logs := func() string { return a.log.String() + b.log.String() }
	const deleted, compared = "deleted expired preview environments", "a protected value is the same as in another environment"
	eventually(t, "both kinds of work", func() bool {
		return strings.Contains(logs(), deleted) && strings.Contains(logs(), compared)
	})
	for _, s := range []*running{a, b} {
		if err := s.stop(); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Count(logs(), deleted) != 1 || strings.Count(logs(), compared) != 1 || strings.Contains(logs(), "m4rker") || strings.Contains(logs(), "preview-1") {
		t.Errorf("the logs of two servers:\n%s", logs())
	}
}
