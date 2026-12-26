package config_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/store"
)

const workloads = `
tls: {cert: /etc/fob/tls.crt, key: /etc/fob/tls.key}
database: {url_file: /run/fob/database-url}
root_keys: [/run/fob/root.key]
development: true
issuers:
  github:
    url: https://token.actions.githubusercontent.com
    audience: https://fob.example.com
    repository_owner_id: "7890"
  cluster:
    kubernetes: in-cluster
    audience: https://fob.example.com
  other:
    kubernetes: external
    url: https://kubernetes.default.svc.cluster.local
    audience: https://fob.example.com
    keys_file: /etc/fob/other.jwks
projects:
  quark:
    github:
      repository_id: "123456"
      environments: {staging: staging, Production EU: prod, Production US: prod}
    kubernetes:
      issuer: cluster
      service_account: quark
      namespaces: {quark-staging: staging, quark: prod}
roles:
  release:
    issuer: github
    claims: {repository_id: "55", event_name: [push], ref: refs/heads/main}
    allow: [{project: quark, env: [prod], can: write}]
  batch:
    issuer: other
    claims: {sub: "system:serviceaccount:jobs:batch"}
    allow: [{project: quark, env: [prod], can: read}]
`

func TestProjects(t *testing.T) {
	cfg, err := config.Parse([]byte(workloads))
	if err != nil {
		t.Fatal(err)
	}
	const push = "push workflow_dispatch"
	want := map[string]struct {
		issuer string
		claims map[string]string
		can    map[string]policy.Verb
	}{
		"quark/deploy/staging": {
			"github",
			map[string]string{"repository_id": "123456", "repository_owner_id": "7890", "environment": "staging", "ref": "refs/heads/main", "event_name": push},
			map[string]policy.Verb{"staging": policy.Read},
		},
		"quark/deploy/prod": {
			"github",
			map[string]string{"repository_id": "123456", "repository_owner_id": "7890", "environment": "Production EU,Production US", "ref": "refs/heads/main", "event_name": push},
			map[string]policy.Verb{"prod": policy.Read},
		},
		"quark/pull-request": {
			"github",
			map[string]string{"repository_id": "123456", "repository_owner_id": "7890", "event_name": "pull_request"},
			map[string]policy.Verb{"staging": policy.Check, "prod": policy.Check},
		},
		"quark/main": {
			"github",
			map[string]string{"repository_id": "123456", "repository_owner_id": "7890", "ref": "refs/heads/main", "event_name": push},
			map[string]policy.Verb{"staging": policy.Check, "prod": policy.Check},
		},
		"quark/workload/staging": {"cluster", map[string]string{"sub": "system:serviceaccount:quark-staging:quark"}, map[string]policy.Verb{"staging": policy.Read}},
		"quark/workload/prod":    {"cluster", map[string]string{"sub": "system:serviceaccount:quark:quark"}, map[string]policy.Verb{"prod": policy.Read}},
	}
	if len(cfg.Roles) != len(want)+2 {
		t.Errorf("%d roles, want %d and the 2 written by hand", len(cfg.Roles), len(want))
	}
	for name, w := range want {
		role, ok := cfg.Roles[name]
		if !ok || role.Issuer != w.issuer || len(role.Claims) != len(w.claims) {
			t.Errorf("%s = %+v", name, role)
			continue
		}
		for claim, values := range w.claims {
			sep := ","
			if claim == "event_name" {
				sep = " "
			}
			if got := role.Claims[claim]; !slices.Equal(got, strings.Split(values, sep)) {
				t.Errorf("%s: %s = %v, want %s", name, claim, got, values)
			}
		}
		for _, env := range []string{"dev", "staging", "prod"} {
			for verb := policy.Check; verb <= policy.Write; verb++ {
				a := store.Address{Project: "quark", Secret: "db", Environment: env}
				if got := role.Can(verb, a); got != (verb <= w.can[env]) {
					t.Errorf("%s: Can(%d, %s) = %v", name, verb, env, got)
				}
				a.Project = "other"
				if role.Can(policy.Check, a) {
					t.Errorf("%s sees another project", name)
				}
			}
		}
	}
	for name, role := range cfg.Roles {
		if got := role.MayShape(policy.Add, "quark"); got != (name == "quark/main") || role.MayShape(policy.Full, "quark") != got || role.MayShape(policy.Add, "other") {
			t.Errorf("%s: shape rules = %+v", name, role.Allow)
		}
	}
	// The issuer's owner is added to a role that does not name one.
	if got := cfg.Roles["release"].Claims["repository_owner_id"]; !slices.Equal(got, []string{"7890"}) {
		t.Errorf("release: owner = %v", got)
	}

	overridden, err := config.Parse([]byte(strings.Replace(workloads, "      environments:", "      refs: [refs/heads/release]\n      environments:", 1)))
	if err != nil || overridden.Roles["quark/deploy/prod"].Claims["ref"][0] != "refs/heads/release" {
		t.Errorf("refs = %v, %v", overridden.Roles["quark/deploy/prod"].Claims, err)
	}
}

const hosts = `
tls: {cert: /etc/fob/tls.crt, key: /etc/fob/tls.key}
database: {url_file: /run/fob/database-url}
root_keys: [/run/fob/root.key]
development: true
issuers:
  web1:
    host_key: Nn2TmeV0aqSRkS13JMF6xEZHvJCJ7pX2b6DaqQbCbRw=
    audience: https://fob.example.com
roles:
  quark-web:
    issuer: web1
    allow: [{project: quark, env: [prod], can: read}]
`

func TestHosts(t *testing.T) {
	cfg, err := config.Parse([]byte(hosts))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Issuers["web1"].Method(); got != store.MethodHost {
		t.Errorf("method = %s", got)
	}
	// The issuer's name is all there is to say about a host.
	role := cfg.Roles["quark-web"]
	if !role.Matches("web1", map[string]any{"sub": "web1"}) || role.Matches("web1", map[string]any{"sub": "web2"}) || role.Matches("web2", map[string]any{"sub": "web1"}) {
		t.Errorf("claims = %v", role.Claims)
	}

	const issuer = "    audience: https://fob.example.com\n"
	tests := []struct{ name, from, to, want string }{
		{"no audience", issuer, "", "issuers: web1: audience is required"},
		{"a bad key", "Nn2T", "N", "issuers: web1: host_key"},
		{"a url", issuer, issuer + "    url: https://x.example.com\n", "issuers: web1: host_key"},
		{"a keys file", issuer, issuer + "    keys_file: /x\n", "issuers: web1: host_key"},
		{"a cluster", issuer, issuer + "    kubernetes: in-cluster\n", "issuers: web1: host_key"},
		{"an owner", issuer, issuer + "    repository_owner_id: \"1\"\n", "issuers: web1: host_key"},
		{"claims", "issuer: web1\n", "issuer: web1\n    claims: {sub: web2}\n", "roles: quark-web: claims"},
		{"a removed issuer", "  web1:", "  web2:", `roles: quark-web: there is no issuer "web1"`},
		{"accounts", "issuer: web1\n", "issuer: web1\n    accounts: true\n", "roles: quark-web: accounts is for people"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := config.Parse([]byte(strings.Replace(hosts, tt.from, tt.to, 1)))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to say %q", err, tt.want)
			}
		})
	}
}

func TestUnsafeIssuersAndRoles(t *testing.T) {
	const (
		audience = "    audience: https://fob.example.com\n    repository_owner_id"
		release  = `{repository_id: "55", event_name: [push], ref: refs/heads/main}`
		write    = "can: write"
	)
	tests := []struct{ name, from, to, want string }{
		{"GitHub without an audience", audience, "    repository_owner_id", "roles: release: the issuer github has no audience"},
		{"GitHub without an audience, by project", audience, "    repository_owner_id", "roles: quark/deploy/prod: the issuer github has no audience"},
		{"Kubernetes without an audience", "in-cluster\n    audience: https://fob.example.com", "in-cluster", "roles: quark/workload/prod: the issuer cluster has no audience"},
		{"no owner", "    repository_owner_id: \"7890\"\n", "", "roles: release: claims need repository_owner_id"},
		{"no owner, by project", "    repository_owner_id: \"7890\"\n", "", "roles: quark/deploy/prod: claims need repository_owner_id"},
		{"another owner than the issuer's", `repository_id: "55"`, `repository_id: "55", repository_owner_id: "1"`, "roles: release: repository_owner_id"},
		{"no repository", `repository_id: "55", `, "", "roles: release: claims need repository_id"},
		{"a repository's name", `repository_id: "55"`, `repository_id: acme/app`, "roles: release: repository_id"},
		{"no event", "event_name: [push], ", "", "roles: release: claims need event_name"},
		{"no place", ", ref: refs/heads/main", "", "roles: release: claims need environment, ref or job_workflow_ref"},
		{"pull_request", "[push]", "[push, pull_request]", "roles: release: event_name pull_request"},
		{"pull_request_target", "[push]", "[pull_request_target]", "roles: release: event_name pull_request_target"},
		{"issue_comment", "[push]", "[issue_comment]", "roles: release: event_name issue_comment"},
		{"workflow_run", "[push]", "[workflow_run]", "roles: release: event_name workflow_run"},
		{"pull_request, changing the shape", "event_name: [push], ref: refs/heads/main}\n    allow: [{project: quark, env: [prod], can: write}]", "event_name: [pull_request], ref: refs/heads/main}\n    allow: [{project: quark, shape: full}]", "roles: release: event_name pull_request"},
		{"no sub", `{sub: "system:serviceaccount:jobs:batch"}`, `{"kubernetes.io": x}`, "roles: batch: claims need sub"},
		{"a pattern as sub", "jobs:batch", `jobs:*`, "roles: batch: sub"},
		{"an empty claim", "ref: refs/heads/main", `ref: ""`, "roles: release: claims: ref"},
		{"a claim with no values", "ref: refs/heads/main", `ref: []`, "roles: release: claims: ref"},
		{"no claims", "claims: " + release, "claims: {}", "roles: release: "},
		{"claims without an issuer", "issuer: github\n    claims: " + release, "claims: " + release, "roles: release: claims need an issuer"},
		{"people too", "issuer: github\n", "issuer: github\n    people: [sam]\n", "roles: release: a role is for people or for an issuer"},
		{"accounts", "issuer: github\n", "issuer: github\n    accounts: true\n", "roles: release: accounts is for people"},
		{"an unknown issuer", "issuer: other", "issuer: nope", `roles: batch: there is no issuer "nope"`},
		{"a project's unknown issuer", "issuer: cluster", "issuer: nope", `roles: quark/workload/prod: there is no issuer "nope"`},
		{"a project on the wrong kind", "issuer: cluster", "issuer: github", "projects: quark: kubernetes.issuer"},
		{"plain http", "https://token.actions", "http://token.actions", "issuers: github: url"},
		{"in-cluster with a url", "in-cluster\n", "in-cluster\n    url: https://x.example.com\n", "issuers: cluster: in-cluster"},
		{"an unknown kind", "kubernetes: external", "kubernetes: elsewhere", "issuers: other: kubernetes"},
		{"an owner in Kubernetes", "kubernetes: external", "kubernetes: external\n    repository_owner_id: \"1\"", "issuers: other: repository_owner_id"},
		{"a relative key file", "/etc/fob/other.jwks", "other.jwks", "issuers: other: keys_file must be an absolute path"},
		{"a bad project name", "  quark:\n    github", "  Quark:\n    github", `projects: "Quark"`},
		{"no service account", "      service_account: quark\n", "", "projects: quark: kubernetes.service_account"},
		{"no namespaces", "namespaces: {quark-staging: staging, quark: prod}", "namespaces: {}", "projects: quark: kubernetes.namespaces"},
		{"no environments", "environments: {staging: staging, Production EU: prod, Production US: prod}", "environments: {}", "projects: quark: github.environments"},
		{"a bad Fob environment", "Production EU: prod", "Production EU: PROD", "not an environment name"},
		{"a generated name by hand", "  release:", "  quark/main:", `"quark/main" is not a role name`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changed := strings.Replace(workloads, tt.from, tt.to, 1)
			if changed == workloads {
				t.Fatal("the case changes nothing")
			}
			_, err := config.Parse([]byte(changed))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to say %q", err, tt.want)
			}
		})
	}

	for name, changed := range map[string]string{
		"allowed explicitly":  strings.Replace(strings.Replace(workloads, "[push]", "[pull_request_target]", 1), "issuer: github\n", "issuer: github\n    allow_untrusted_events: true\n", 1),
		"adding to the shape": strings.Replace(strings.Replace(workloads, "[push]", "[pull_request]", 1), "env: [prod], can: write", "shape: add", 1),
		"check only":          strings.Replace(strings.Replace(workloads, "[push]", "[pull_request_target]", 1), write, "can: check", 1),
	} {
		if _, err := config.Parse([]byte(changed)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
