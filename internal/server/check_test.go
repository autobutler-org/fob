package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/store"
)

const checkPath = "/v1/fob/check"

type checked struct {
	Data struct {
		Workloads []string `json:"workloads"`
		Secrets   map[string]struct {
			Status       string   `json:"status"`
			Expires      string   `json:"expires_at"`
			Missing      []string `json:"missing"`
			UnreadableBy []string `json:"unreadable_by"`
			StoredAs     string   `json:"stored_as"`
		} `json:"secrets"`
	} `json:"data"`
}

func (r *running) check(t *testing.T, token, body string) (checked, string) {
	t.Helper()
	got := r.want(t, 200, "POST", checkPath, token, body)
	var out checked
	if err := json.Unmarshal([]byte(got.body), &out); err != nil {
		t.Fatal(err)
	}
	return out, got.body
}

func TestCheck(t *testing.T) {
	site := newSite(t)
	everything := []policy.Rule{{Project: "app", Env: []string{"dev", "prod"}, Can: policy.Read}}
	site.cfg.Roles["app-pod"] = policy.Role{Issuer: "cluster", Allow: []policy.Rule{{Project: "app", Env: []string{"prod"}, Secrets: []string{"db", "mail"}, Can: policy.Read}}}
	site.cfg.Roles["app-job"] = policy.Role{Issuer: "github", Allow: everything}
	site.cfg.Roles["app-ci"] = policy.Role{Issuer: "github", Allow: []policy.Rule{{Project: "app", Env: []string{"dev", "prod"}, Can: policy.Check}}}
	site.cfg.Roles["reader"] = policy.Role{People: []string{"dana"}, Allow: everything}
	site.cfg.Roles["app-one"] = policy.Role{Issuer: "github", Allow: []policy.Rule{{Project: "app", Env: []string{"prod"}, Secrets: []string{"db"}, Can: policy.Check}}}
	s := site.start(t)
	admin, ci := site.token(t, "admin"), site.token(t, "app-ci")
	s.want(t, 200, "PUT", appPath, site.token(t, "main"), `{"shape":{"environments":{"dev":{},"prod":{"protected":true}},"secrets":{
		"db":{"owner":"platform","fields":{"url":"url","password":"string"}},"mail":{},"cert":{},"sentry":{"not_applicable":{"dev":"m4rker reason"}}}}}`)
	s.want(t, 200, "POST", "/v1/secret/data/app/db/prod", admin, `{"data":{"url":"https://m4rker"}}`)
	s.want(t, 200, "POST", "/v1/secret/data/app/cert/prod", admin, `{"data":{"value":"m4rker"},"expires_at":"2099-01-01T00:00:00Z"}`)

	got, body := s.check(t, ci, `{"project":"app","environment":"prod","secrets":["db","mail","cert","nope"]}`)
	if strings.Contains(body, "m4rker") || strings.Contains(body, "reader") {
		t.Errorf("the answer has too much in it: %s", body)
	}
	if strings.Join(got.Data.Workloads, " ") != "app-job app-pod" {
		t.Errorf("workloads = %v", got.Data.Workloads)
	}
	secrets := got.Data.Secrets
	if db := secrets["db"]; db.Status != "incomplete" || strings.Join(db.Missing, " ") != "password" || len(db.UnreadableBy) != 0 {
		t.Errorf("db = %+v", db)
	}
	if cert := secrets["cert"]; cert.Status != "set" || cert.Expires != "2099-01-01T00:00:00Z" || strings.Join(cert.UnreadableBy, " ") != "app-pod" {
		t.Errorf("cert = %+v", cert)
	}
	if secrets["mail"].Status != "unset" || secrets["nope"].Status != "undeclared" {
		t.Errorf("secrets = %+v", secrets)
	}
	if entry := site.newest(t, 1)[0]; entry.Action != "deploy.check" || entry.Project != "app" || entry.Environment != "prod" || entry.Result != store.ResultOK {
		t.Errorf("the entry is %+v", entry)
	}
	if got, _ := s.check(t, ci, `{"project":"app","environment":"dev","secrets":["sentry"]}`); got.Data.Secrets["sentry"].Status != "n/a" || strings.Join(got.Data.Workloads, " ") != "app-job" {
		t.Errorf("dev = %+v", got)
	}

	// What a caller may not check looks the same whether or not it exists.
	got, _ = s.check(t, site.token(t, "app-one"), `{"project":"app","environment":"prod","secrets":["db","mail","nope"]}`)
	if got.Data.Secrets["db"].Status != "incomplete" || got.Data.Secrets["mail"].Status != "denied" || got.Data.Secrets["nope"].Status != "denied" || len(got.Data.Secrets["mail"].UnreadableBy) != 0 {
		t.Errorf("for a role with one secret = %+v", got)
	}
	one := site.token(t, "app-one")
	s.want(t, 403, "POST", checkPath, one, `{"project":"app","environment":"prod","secrets":["mail"]}`)
	s.want(t, 403, "POST", checkPath, one, `{"project":"app","environment":"dev","secrets":["db"]}`)
	s.want(t, 403, "POST", checkPath, site.token(t, "dev"), `{"project":"demo","environment":"dev","deploys":"app","secrets":["db"]}`)
	s.want(t, 400, "POST", checkPath, ci, `{"project":"app","environment":"prod"}`)

	// The roles are those of the project that is deployed, not of the secret's.
	got, _ = s.check(t, admin, `{"project":"other","environment":"prod","deploys":"app","secrets":["db"]}`)
	if strings.Join(got.Data.Secrets["db"].UnreadableBy, " ") != "app-job app-pod" {
		t.Errorf("another project's secret = %+v", got)
	}

	// A rename that main has not applied reads as the old name for those who
	// may see that.
	s.want(t, 200, "PUT", appPath, site.token(t, "add"), `{"shape":{"environments":{"dev":{},"prod":{"protected":true}},"secrets":{"post":{"renamed_from":"cert"}}}}`)
	got, _ = s.check(t, ci, `{"project":"app","environment":"prod","secrets":["post"]}`)
	if post := got.Data.Secrets["post"]; post.Status != "set" || post.StoredAs != "cert" {
		t.Errorf("a proposed rename = %+v", post)
	}
}

// TestCheckIsRejectedNotFault: an unset secret is no failure of the server's.
func TestCheckIsRejectedNotFault(t *testing.T) {
	c := newCollector(t)
	exportTo(t, c.URL)
	site := newSite(t)
	s := site.start(t)
	s.check(t, site.token(t, "check"), `{"project":"demo","environment":"prod","secrets":["db"]}`)
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.saw("fob.operations", "fob.operation", "check") || !c.saw("fob.operations", "fob.outcome", "rejected") || c.saw("fob.operations", "fob.outcome", "fault") || c.saw("fob.operations", "fob.outcome", "ok") {
		t.Errorf("fob.operations = %v", c.metrics["fob.operations"])
	}
}

// TestLookupSelfForVaultClients: External Secrets does not use a store whose
// token has no type.
func TestLookupSelfForVaultClients(t *testing.T) {
	site := newSite(t)
	got := site.start(t).want(t, 200, "GET", "/v1/auth/token/lookup-self", site.token(t, "dev"), "")
	if got.field(t, "type") != "service" {
		t.Errorf("lookup-self = %s", got.body)
	}
}
