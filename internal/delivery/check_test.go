package delivery_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/delivery"
	"github.com/autobutler-org/fob/internal/shape"
)

// checker answers a check by address, and undeclared for the rest.
type checker map[string]client.CheckedSecret

func (c checker) Check(_ context.Context, project, env, deploys string, secrets []string) (client.Check, error) {
	out := client.Check{Project: project, Environment: env, Workloads: []string{deploys + "/workload/" + env}, Secrets: map[string]client.CheckedSecret{}}
	for _, name := range secrets {
		one, ok := c[project+"/"+name]
		if !ok {
			one.Status = client.CheckUndeclared
		}
		out.Secrets[name] = one
	}
	return out, nil
}

const checkManifest = `version: 1
project: demo
default_env: dev
environments: {dev: {}, prod: {protected: true}}
secrets:
  db: {owner: platform, fields: {url: url, password: string}}
  cert: {expiry: required}
  extra: {required: false}
  sentry: {not_applicable: {dev: no}}
  idle: {}
env: {DB_URL: db#url, DB_AGAIN: db#url, CERT: cert, EXTRA: extra, SENTRY: sentry, SHARED: shared/pay#key, LEVEL: {value: info}}
files:
  db.json: {secret: db, format: json}
`

// fine is a server where nothing is wrong.
func fine(now time.Time) checker {
	in := func(d time.Duration) *time.Time { at := now.Add(d); return &at }
	value := map[string]shape.Type{"value": shape.String}
	return checker{
		"demo/db":     {Status: shape.StatusStale, Declared: shape.Secret{Fields: map[string]shape.Type{"url": shape.URL, "password": shape.String}}},
		"demo/cert":   {Status: shape.StatusExpiring, Declared: shape.Secret{Fields: value}, Expires: in(4 * 24 * time.Hour)},
		"demo/extra":  {Status: shape.StatusUnset, Declared: shape.Secret{Fields: value}},
		"demo/sentry": {Status: shape.StatusSet, Declared: shape.Secret{Fields: value}},
		"demo/idle":   {Status: shape.StatusSet, Declared: shape.Secret{Fields: value}},
		"shared/pay":  {Status: shape.StatusSet, Declared: shape.Secret{Owner: "payments", Fields: map[string]shape.Type{"key": shape.String}}},
	}
}

func TestCheck(t *testing.T) {
	now := time.Now()
	m := parse(t, checkManifest)
	check := func(c checker, env string) delivery.Report {
		t.Helper()
		report, err := delivery.Check(t.Context(), c, m, env, 72*time.Hour, now)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	good := check(fine(now), "prod")
	if len(good.Problems) != 0 || len(good.Secrets) != 6 {
		t.Errorf("nothing is wrong, and it says %+v", good)
	}
	if len(good.Warnings) != 1 || good.Warnings[0].Secret != "demo/db/prod" || !strings.Contains(good.Warnings[0].Problem, "rotation") {
		t.Errorf("warnings = %+v", good.Warnings)
	}
	// Not applicable in dev, so nobody is asked.
	if dev := check(fine(now), "dev"); len(dev.Secrets) != 5 {
		t.Errorf("dev = %+v", dev.Secrets)
	}

	at := func(d time.Duration) *time.Time { when := now.Add(d); return &when }
	tests := map[string]struct {
		address string
		change  func(*client.CheckedSecret)
		problem string // "" for a warning at most
		fixes   []string
		owner   string
	}{
		"unset":        {"demo/db", func(s *client.CheckedSecret) { s.Status = shape.StatusUnset }, "unset", []string{"fob set demo/db/prod#password", "fob set demo/db/prod#url"}, "platform"},
		"incomplete":   {"demo/db", func(s *client.CheckedSecret) { s.Status, s.Missing = shape.StatusIncomplete, []string{"url"} }, "incomplete", []string{"fob set demo/db/prod#url"}, "platform"},
		"expiring":     {"demo/cert", func(s *client.CheckedSecret) { s.Expires = at(71 * time.Hour) }, "expires in 2d", []string{"fob set demo/cert/prod --expires DATE"}, ""},
		"expired":      {"demo/idle", func(s *client.CheckedSecret) { s.Expires = at(-3 * time.Hour) }, "expired", []string{"fob set demo/idle/prod --expires DATE"}, ""},
		"unreadable":   {"demo/idle", func(s *client.CheckedSecret) { s.UnreadableBy = []string{"web1"} }, "web1", nil, ""},
		"denied":       {"demo/idle", func(s *client.CheckedSecret) { *s = client.CheckedSecret{Status: client.CheckDenied} }, "may not check", nil, ""},
		"unregistered": {"demo/idle", func(s *client.CheckedSecret) { *s = client.CheckedSecret{Status: client.CheckUndeclared} }, "registered shape", []string{"fob shape apply", "fob set demo/idle/prod"}, ""},
		"no such field": {"demo/db", func(s *client.CheckedSecret) {
			s.Declared.Fields = map[string]shape.Type{"url": shape.URL}
		}, "password", []string{"fob shape apply", "fob set demo/db/prod#password"}, "platform"},
		"not applicable there": {"demo/idle", func(s *client.CheckedSecret) { s.Status = shape.StatusNotApplicable }, "not_applicable", []string{"fob shape apply"}, ""},
		"renamed on a branch":  {"demo/idle", func(s *client.CheckedSecret) { s.Status, s.StoredAs = shape.StatusUnset, "old" }, "unset", []string{"fob set demo/old/prod"}, ""},

		"another project's":                {"shared/pay", func(s *client.CheckedSecret) { s.Status = shape.StatusUnset }, "unset", []string{"fob set shared/pay/prod#key"}, "payments"},
		"another project's field":          {"shared/pay", func(s *client.CheckedSecret) { s.Declared.Fields = map[string]shape.Type{"other": shape.String} }, `no field "key"`, nil, "payments"},
		"another project's not applicable": {"shared/pay", func(s *client.CheckedSecret) { s.Status = shape.StatusNotApplicable }, "", nil, ""},
		"optional and unreadable":          {"demo/extra", func(s *client.CheckedSecret) { s.UnreadableBy = []string{"web1"} }, "", nil, ""},
		"optional and expired":             {"demo/extra", func(s *client.CheckedSecret) { s.Status, s.Expires = shape.StatusExpiring, at(-time.Hour) }, "", nil, ""},
		"optional and unregistered":        {"demo/extra", func(s *client.CheckedSecret) { *s = client.CheckedSecret{Status: client.CheckUndeclared} }, "", nil, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			c := fine(now)
			one := c[tt.address]
			tt.change(&one)
			c[tt.address] = one
			report := check(c, "prod")
			if tt.problem == "" {
				if len(report.Problems) != 0 {
					t.Errorf("problems = %+v", report.Problems)
				}
				return
			}
			if len(report.Problems) != 1 {
				t.Fatalf("problems = %+v", report.Problems)
			}
			got := report.Problems[0]
			if got.Secret != tt.address+"/prod" || !strings.Contains(got.Problem, tt.problem) || !slices.Equal(got.Fix, tt.fixes) || got.Owner != tt.owner {
				t.Errorf("problem = %+v, want %q in it, fixes %q, owner %q", got, tt.problem, tt.fixes, tt.owner)
			}
		})
	}
	c := fine(now)
	delete(c, "demo/db")
	if got := check(c, "prod").Problems[0].NeededBy; !slices.Equal(got, []string{"DB_AGAIN", "DB_URL", "db.json"}) {
		t.Errorf("needed by %q", got)
	}
}

func TestWorkflows(t *testing.T) {
	m := parse(t, checkManifest)
	root := fstest.MapFS{
		".github/workflows/deploy.yml": {Data: []byte("on: push\nenv:\n  A: ${{ secrets.DB_URL }}\n  B: ${{ secrets['cert'] }} ${{ secrets.DB_URL_OLD }}\n  # secrets.CERT was here\n  C: ${{ my_secrets.CERT }}\n")},
		".github/workflows/ci.yaml":    {Data: []byte("x: ${{secrets.GITHUB_TOKEN}}\n")},
		".github/workflows/README.md":  {Data: []byte("secrets.CERT\n")},
	}
	got, err := delivery.Workflows(root, m)
	if err != nil || len(got) != 2 || !strings.HasPrefix(got[0], ".github/workflows/deploy.yml:3: ") || !strings.Contains(got[0], "secrets.DB_URL") || !strings.HasPrefix(got[1], ".github/workflows/deploy.yml:4: ") || !strings.Contains(got[1], "secrets.CERT") {
		t.Errorf("warnings = %q, %v", got, err)
	}
	if got, err := delivery.Workflows(fstest.MapFS{}, m); err != nil || len(got) != 0 {
		t.Errorf("no workflows = %q, %v", got, err)
	}
}
