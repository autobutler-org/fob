package config_test

import (
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/store"
)

const valid = `
tls: {cert: /etc/fob/tls.crt, key: /etc/fob/tls.key}
database: {url_file: /run/fob/database-url}
root_keys: [/run/fob/root.key]
roles:
  developers:
    allow:
      - {project: "*", env: [dev], can: write}
      - {project: quark, env: [prod], secrets: [dsn], can: check}
      - {project: "*", shape: add}
`

func TestParse(t *testing.T) {
	cfg, err := config.Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":8443" || cfg.MetricsListen != "127.0.0.1:9090" || cfg.Database.Pool != 10 || cfg.AuditRetentionDays != 365 {
		t.Errorf("defaults = %+v", cfg)
	}
	if !cfg.Roles["developers"].Can(policy.Write, store.Address{Project: "x", Secret: "y", Environment: "dev"}) {
		t.Error("the role lost its rule")
	}
	tests := []struct{ name, from, to, want string }{
		{"unknown key", "root_keys:", "root_key:", `unknown key "root_key"`},
		{"unknown key in a rule", "can: write", "can: write, deny: true", `unknown key "deny"`},
		{"unknown verb", "can: write", "can: admin", "not check, read or write"},
		{"unknown shape grant", "can: write}", "can: write}\n      - {project: quark, shape: all}", "not add or full"},
		{"shape with environments", "can: write}", "can: write, shape: add}", "a rule of its own"},
		{"bad username", "developers:", "developers:\n    people: [Dana Smith]", "not a username"},
		{"bad network", "tls:", "proxy_protocol: [10.0.0.1]\ntls:", "not a network"},
		{"no verb", ", can: write", "", "can is required"},
		{"wildcard environment", "env: [dev]", `env: ["*"]`, "there is no wildcard"},
		{"no environment", "env: [dev], ", "", "env is required"},
		{"pattern in a project", "project: quark", "project: quark*", "not a project name"},
		{"relative path", "/run/fob/root.key", "root.key", "must be an absolute path"},
		{"no root key", "[/run/fob/root.key]", "[]", "root_keys needs"},
		{"three root keys", "[/run/fob/root.key]", "[/a, /b, /c]", "root_keys needs"},
		{"duplicate key", "root_keys:", "root_keys: [/a]\nroot_keys:", "already defined"},
		{"no retention", "tls:", "audit_retention_days: 0\ntls:", "audit_retention_days must be from 1"},
		{"retention that overflows", "tls:", "audit_retention_days: 999999\ntls:", "audit_retention_days must be from 1"},
		{"second document", "roles:", "---\nroles:", "more than one YAML document"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := config.Parse([]byte(strings.Replace(valid, tt.from, tt.to, 1)))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to say %q", err, tt.want)
			}
		})
	}
}
