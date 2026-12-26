package server

import (
	"fmt"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/config"
	test "github.com/autobutler-org/fob/internal/workload/workloadtest"
)

const clusterISS = "https://kubernetes.default.svc.cluster.local"

// workloads adds issuers to a site: GitHub, and two clusters with the same iss
// and different keys. The roles are what a config file's projects stand for.
type workloads struct {
	github       *test.Issuer
	job          test.Key
	here, others test.Key
	web1, web2   test.Key // hosts
}

func (s *site) withWorkloads(t *testing.T) *workloads {
	t.Helper()
	w := &workloads{job: test.RSA(t, "job"), here: test.RSA(t, "k"), others: test.EC(t, "k")}
	w.github = test.NewIssuer(t, w.job)
	var web1, web2 string
	w.web1, web1 = test.Host(t)
	w.web2, web2 = test.Host(t)
	cfg, err := config.Parse(fmt.Appendf(nil, `
tls: {cert: /x, key: /x}
database: {url_file: /x}
root_keys: [/x]
development: true
issuers:
  github: {url: %q, audience: %q, repository_owner_id: "7890"}
  cluster: {kubernetes: external, url: %q, audience: %q, keys_file: %q}
  other: {kubernetes: external, url: %q, audience: %q, keys_file: %q}
  web1: {host_key: %q, audience: %q}
  web2: {host_key: %q, audience: %q}
projects:
  demo:
    github:
      repository_id: "123456"
      environments: {production: prod, staging: staging}
    kubernetes:
      issuer: cluster
      service_account: app
      namespaces: {demo: prod, demo-staging: staging}
roles:
  other-cluster:
    issuer: other
    claims: {sub: "system:serviceaccount:demo:app"}
    allow: [{project: demo, env: [staging], can: read}]
  demo-web1:
    issuer: web1
    allow: [{project: demo, env: [prod], can: read}]
  demo-web2:
    issuer: web2
    allow: [{project: demo, env: [staging], can: read}]
`, w.github.URL, test.Audience, clusterISS, test.Audience, test.WriteJWKS(t, w.here), clusterISS, test.Audience, test.WriteJWKS(t, w.others),
		web1, test.Audience, web2, test.Audience))
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.Issuers = cfg.Issuers
	for name, role := range cfg.Roles {
		s.cfg.Roles[name] = role
	}
	s.issuers = w.github.Client().Transport
	return w
}

func workloadBody(role, token string) string { return fmt.Sprintf(`{"role":%q,"jwt":%q}`, role, token) }

func TestWorkloadsReadTheirOwnEnvironment(t *testing.T) {
	site := newSite(t)
	w := site.withWorkloads(t)
	a, b := site.start(t), site.start(t)
	admin := site.token(t, "admin")
	for _, env := range []string{"dev", "staging", "prod"} {
		a.want(t, 200, "POST", "/v1/secret/data/demo/db/"+env, admin, `{"data":{"value":"`+env+`"}}`)
	}
	a.want(t, 200, "POST", "/v1/secret/data/other/db/prod", admin, `{"data":{"value":"x"}}`)

	pr := map[string]any{"environment": nil, "event_name": "pull_request", "ref": "refs/pull/7/merge", "sub": "repo:acme/app:pull_request"}
	job := test.GitHub(w.github.URL)
	tests := []struct {
		name, issuer, role, token string
		reads                     string
		checks                    string
	}{
		{"deploy job", "github", "demo/deploy/prod", w.job.Sign(t, job), "prod", "prod"},
		{"immutable sub", "github", "demo/deploy/prod", w.job.Sign(t, test.With(job, map[string]any{"sub": "repo:acme@7890/app@123456:environment:production"})), "prod", "prod"},
		{"customized sub", "github", "demo/deploy/prod", w.job.Sign(t, test.With(job, map[string]any{"sub": "job_workflow_ref:x"})), "prod", "prod"},
		{"main branch", "github", "demo/main", w.job.Sign(t, test.With(job, map[string]any{"environment": nil})), "", "staging prod"},
		{"pull request", "github", "demo/pull-request", w.job.Sign(t, test.With(job, pr)), "", "staging prod"},
		{"pod", "cluster", "demo/workload/staging", w.here.Sign(t, test.Kubernetes(clusterISS, "demo-staging", "app")), "staging", "staging"},
		{"pod of the other cluster", "other", "other-cluster", w.others.Sign(t, test.Kubernetes(clusterISS, "demo", "app")), "staging", "staging"},
		{"host", "web1", "demo-web1", w.web1.Sign(t, test.HostClaims("web1")), "prod", "prod"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := a.want(t, 200, "PUT", "/v1/auth/"+tt.issuer+"/login", "", workloadBody(tt.role, tt.token))
			if !strings.Contains(got.body, `"lease_duration":900`) {
				t.Errorf("the session does not last 15 minutes: %s", got.body)
			}
			token := got.token(t)
			if self := b.want(t, 200, "GET", "/v1/auth/token/lookup-self", token, ""); !strings.Contains(self.body, tt.role) {
				t.Errorf("lookup-self = %s", self.body)
			}
			for _, env := range []string{"dev", "staging", "prod"} {
				status := func(list string) int {
					if strings.Contains(list, env) {
						return 200
					}
					return 403
				}
				b.want(t, status(tt.reads), "GET", "/v1/secret/data/demo/db/"+env, token, "")
				b.want(t, status(tt.checks), "GET", "/v1/secret/metadata/demo/db/"+env, token, "")
				b.want(t, 403, "POST", "/v1/secret/data/demo/db/"+env, token, `{"data":{"value":"x"}}`)
			}
			b.want(t, 403, "GET", "/v1/secret/data/other/db/prod", token, "")
			b.want(t, 403, "GET", "/v1/fob/users", token, "")
		})
	}
}

func TestWorkloadLoginRefused(t *testing.T) {
	site := newSite(t)
	w := site.withWorkloads(t)
	s := site.start(t)
	job, pod := test.GitHub(w.github.URL), test.Kubernetes(clusterISS, "demo", "app")
	stranger, unknown := test.RSA(t, "job"), test.RSA(t, "unknown")
	ps := w.job
	ps.Algorithm = "PS256"
	const deploy = "demo/deploy/prod"
	with := func(name string, value any) string { return w.job.Sign(t, test.With(job, map[string]any{name: value})) }

	tests := []struct{ name, issuer, role, token string }{
		{"audience", "github", deploy, with("aud", "https://other.example.com")},
		{"issuer", "github", deploy, with("iss", "https://other.example.com")},
		{"signature", "github", deploy, stranger.Sign(t, job)},
		{"unknown key", "github", deploy, unknown.Sign(t, job)},
		{"algorithm", "github", deploy, ps.Sign(t, job)},
		{"expired", "github", deploy, with("exp", 1)},
		{"repository ID", "github", deploy, with("repository_id", "654321")},
		{"repository ID as a number", "github", deploy, with("repository_id", 123456)},
		{"owner ID", "github", deploy, with("repository_owner_id", "1")},
		{"environment", "github", deploy, with("environment", "staging")},
		{"no environment", "github", deploy, with("environment", nil)},
		{"ref", "github", deploy, with("ref", "refs/heads/feature")},
		{"event", "github", deploy, with("event_name", "pull_request")},
		{"pull_request_target", "github", deploy, with("event_name", "pull_request_target")},
		{"no such role", "github", "nope", w.job.Sign(t, job)},
		{"a role for people", "github", "admin", w.job.Sign(t, job)},
		{"no role", "github", "", w.job.Sign(t, job)},
		{"no such issuer", "nope", deploy, w.job.Sign(t, job)},
		{"another issuer's role", "cluster", deploy, w.here.Sign(t, pod)},
		{"another namespace", "cluster", "demo/workload/staging", w.here.Sign(t, pod)},
		{"another service account", "cluster", "demo/workload/prod", w.here.Sign(t, test.Kubernetes(clusterISS, "demo", "other"))},
		{"the other cluster's pod", "cluster", "demo/workload/prod", w.others.Sign(t, pod)},
		{"the other cluster's role", "other", "other-cluster", w.here.Sign(t, pod)},
		{"the other cluster's role by this issuer", "cluster", "other-cluster", w.here.Sign(t, pod)},
		{"another host", "web1", "demo-web1", w.web2.Sign(t, test.HostClaims("web1"))},
		{"another host's role", "web1", "demo-web2", w.web1.Sign(t, test.HostClaims("web1"))},
		{"a host as another", "web2", "demo-web2", w.web1.Sign(t, test.HostClaims("web2"))},
		{"a host with another's name", "web1", "demo-web1", w.web1.Sign(t, test.With(test.HostClaims("web1"), map[string]any{"sub": "web2"}))},
		{"a host's token for an hour", "web1", "demo-web1", w.web1.Sign(t, test.With(test.HostClaims("web1"), map[string]any{"exp": time.Now().Add(time.Hour).Unix()}))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := s.want(t, 401, "POST", "/v1/auth/"+tt.issuer+"/login", "", workloadBody(tt.role, tt.token))
			if strings.Contains(got.body, "client_token") {
				t.Error("a session was started")
			}
		})
	}
	s.want(t, 400, "POST", "/v1/auth/github/login", "", `x`)
	s.want(t, 200, "POST", "/v1/auth/github/login", "", workloadBody(deploy, w.job.Sign(t, job)))
}

// TestHostKeyRemoved: a host's open sessions must not outlive its key.
func TestHostKeyRemoved(t *testing.T) {
	site := newSite(t)
	w := site.withWorkloads(t)
	before := site.start(t)
	before.want(t, 200, "POST", "/v1/secret/data/"+demoProd, site.token(t, "admin"), `{"data":{"value":"x"}}`)
	login := workloadBody("demo-web1", w.web1.Sign(t, test.HostClaims("web1")))
	token := before.want(t, 200, "POST", "/v1/auth/web1/login", "", login).token(t)
	before.want(t, 200, "GET", "/v1/secret/data/"+demoProd, token, "")

	_, replaced := test.Host(t)
	issuer, role := site.cfg.Issuers["web1"], site.cfg.Roles["demo-web1"]
	for name, change := range map[string]func(){
		"another key":          func() { issuer.HostKey = replaced; site.cfg.Issuers["web1"] = issuer },
		"a role given to web2": func() { role.Issuer = "web2"; site.cfg.Roles["demo-web1"] = role },
		"no role and no key":   func() { delete(site.cfg.Issuers, "web1"); delete(site.cfg.Roles, "demo-web1") },
	} {
		t.Run(name, func(t *testing.T) {
			issuers, roles := maps.Clone(site.cfg.Issuers), maps.Clone(site.cfg.Roles)
			defer func() { site.cfg.Issuers, site.cfg.Roles = issuers, roles }()
			site.cfg.Issuers, site.cfg.Roles = maps.Clone(issuers), maps.Clone(roles)
			change()
			after := site.start(t)
			after.want(t, 403, "GET", "/v1/secret/data/"+demoProd, token, "")
			after.want(t, 403, "GET", "/v1/secret/metadata/"+demoProd, token, "")
			after.want(t, 401, "POST", "/v1/auth/web1/login", "", login)
		})
	}
	// An ordinary restart keeps them.
	site.start(t).want(t, 200, "GET", "/v1/secret/data/"+demoProd, token, "")
}

func TestWorkloadLoginLimit(t *testing.T) {
	site := newSite(t)
	site.cfg.ProxyProtocol = []string{"127.0.0.0/8"}
	w := site.withWorkloads(t)
	a, b := site.start(t).from(t, "192.0.2.1"), site.start(t).from(t, "192.0.2.1")
	good := workloadBody("demo/deploy/prod", w.job.Sign(t, test.GitHub(w.github.URL)))
	bad := workloadBody("demo/deploy/prod", "x")

	// Good logins do not count, however many come at once.
	var all sync.WaitGroup
	for range 40 {
		all.Go(func() { a.want(t, 200, "POST", "/v1/auth/github/login", "", good) })
	}
	all.Wait()

	for i := range 30 {
		[]*running{a, b}[i%2].want(t, 401, "POST", "/v1/auth/github/login", "", bad)
	}
	for _, s := range []*running{a, b} {
		if got := s.want(t, 429, "POST", "/v1/auth/github/login", "", good); got.header.Get("Retry-After") == "" {
			t.Error("no Retry-After")
		}
	}
	// Another role, another address and people go on.
	a.want(t, 200, "POST", "/v1/auth/cluster/login", "", workloadBody("demo/workload/prod", w.here.Sign(t, test.Kubernetes(clusterISS, "demo", "app"))))
	a.from(t, "192.0.2.2").want(t, 200, "POST", "/v1/auth/github/login", "", good)
	a.want(t, 401, "POST", "/v1/fob/login", "", loginBody("dana", goodPassword))

	// Made-up roles share one count.
	for i := range 30 {
		a.want(t, 401, "POST", "/v1/auth/github/login", "", workloadBody(fmt.Sprint("made-up-", i), "x"))
	}
	a.want(t, 429, "POST", "/v1/auth/github/login", "", workloadBody("made-up", "x"))

	if _, err := site.pool.Exec(t.Context(), `UPDATE login_limits SET since = since - interval '15 minutes'`); err != nil {
		t.Fatal(err)
	}
	a.want(t, 401, "POST", "/v1/auth/github/login", "", bad)
	a.want(t, 200, "POST", "/v1/auth/github/login", "", good)
}

func TestIssuerDown(t *testing.T) {
	site := newSite(t)
	w := site.withWorkloads(t)
	w.github.SetDown(true)
	s := site.start(t) // it starts all the same
	got := s.want(t, 503, "POST", "/v1/auth/github/login", "", workloadBody("demo/main", w.job.Sign(t, test.GitHub(w.github.URL))))
	if got.header.Get("Retry-After") != "10" {
		t.Errorf("Retry-After = %q", got.header.Get("Retry-After"))
	}
	s.want(t, 200, "POST", "/v1/auth/cluster/login", "", workloadBody("demo/workload/prod", w.here.Sign(t, test.Kubernetes(clusterISS, "demo", "app"))))
}
