package config_test

import (
	"testing"

	"github.com/autobutler-org/fob/internal/config"
)

// FuzzParse checks that a config that is accepted can be used, and has no role
// that any workload could take.
func FuzzParse(f *testing.F) {
	const issuers = `issuers:
  github: {url: "https://token.actions.githubusercontent.com", audience: "https://fob.example.com", repository_owner_id: "7890"}
  cluster: {kubernetes: in-cluster, audience: "https://fob.example.com"}
  other: {kubernetes: external, url: "https://cluster.example.com", keys_file: /etc/fob/keys.jwks, audience: "https://fob.example.com"}
  web1: {host_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", audience: "https://fob.example.com"}
projects:
  quark:
    github: {repository_id: "123456", environments: {production: prod}, refs: [refs/heads/main]}
    kubernetes: {issuer: cluster, service_account: app, namespaces: {quark: prod}}
`
	const role = "  web:\n    issuer: web1\n    allow: [{project: quark, env: [prod], can: read}]\n"
	const job = "  job:\n    issuer: github\n    claims: {repository_id: \"1\", event_name: [push], ref: refs/heads/main}\n    allow: [{project: quark, env: [prod], can: read}]\n"
	for _, text := range []string{
		"", "{}", "---\n---\n", "a: &a [*a]", valid, valid + bucket, valid + role + job + issuers,
		valid + "alerts: {webhook: fob/alerts/main, heartbeat: fob/alerts/beat}\nproxy_protocol: [10.0.0.0/8]\n",
		valid + "rotators:\n  demo/key/prod: {with: random, grace: 2d}\n  demo/api/prod: {with: external}\n" +
			"  demo/db/prod: {with: postgres, admin: demo/admin/prod, roles: [a, b]}\n" +
			"  demo/spaces/prod: {with: digitalocean-spaces, token: demo/token/prod, region: nyc3, buckets: {backups: readwrite}}\n",
	} {
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		cfg, err := config.Parse(raw)
		if err != nil {
			return
		}
		if _, err := cfg.Recipients(); err != nil {
			t.Errorf("Recipients of an accepted config: %v", err)
		}
		if _, err := cfg.Rotations(); err != nil {
			t.Errorf("Rotations of an accepted config: %v", err)
		}
		for name, role := range cfg.Roles {
			if role.Issuer != "" && (len(role.Claims) == 0 || cfg.Issuers[role.Issuer].Audience == "") {
				t.Errorf("accepted the role %q, which asks nothing of a token: %+v", name, role)
			}
		}
	})
}
