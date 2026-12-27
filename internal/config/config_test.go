package config_test

import (
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/store"
)

const valid = `
tls: {cert: /etc/fob/tls.crt, key: /etc/fob/tls.key}
database: {url_file: /run/fob/database-url}
root_keys: [/run/fob/root.key]
development: true
roles:
  developers:
    allow:
      - {project: "*", env: [dev], can: write}
      - {project: quark, env: [prod], secrets: [dsn], can: check}
      - {project: "*", shape: add}
`

const bucket = "backup: {bucket: {endpoint: https://s3.example.com, name: backups, secret: fob/backup/main}}\n"

func TestRecoveryKeysAreRequired(t *testing.T) {
	real := strings.Replace(valid, "development: true\n", "", 1)
	if _, err := config.Parse([]byte(real)); err == nil || !strings.Contains(err.Error(), "at least 2") {
		t.Errorf("no recovery keys = %v", err)
	}
	var keys []string
	for range 2 {
		public, _, err := backup.NewRecoveryKey()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, public)
	}
	old, err := age.GenerateX25519Identity() //nolint:staticcheck // a classical key is what is tested
	if err != nil {
		t.Fatal(err)
	}
	for want, list := range map[string][]string{"at least 2": keys[:1], "classical": {keys[0], old.Recipient().String()}, "": keys} {
		cfg, err := config.Parse([]byte(real + bucket + "recovery_recipients: [" + strings.Join(list, ", ") + "]\n"))
		if want != "" {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("err = %v, want it to say %q", err, want)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if to, ok := cfg.Backup.Destination(); !ok || to.Region != "us-east-1" || to.Secret.String() != "fob/backup/main" {
			t.Errorf("Destination = %+v, %v", to, ok)
		}
	}
	cfg, err := config.Parse([]byte(valid + "alerts: {webhook: fob/alerts/main}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if to, ok := cfg.Webhook(); !ok || to.String() != "fob/alerts/main" {
		t.Errorf("Webhook = %v, %v", to, ok)
	}
	if to, ok := cfg.Heartbeat(); ok {
		t.Errorf("a config with no heartbeat has %v", to)
	}
	if _, ok := (config.Backup{}).Destination(); ok {
		t.Error("a config with no bucket has a destination")
	}
}

func TestRotators(t *testing.T) {
	const rotators = "rotators:\n  demo/key/prod: {with: random, grace: 2d}\n  demo/api/prod: {with: external}\n"
	key, api := store.Address{Project: "demo", Secret: "key", Environment: "prod"}, store.Address{Project: "demo", Secret: "api", Environment: "prod"}
	public, _, err := backup.NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	for text, needsBackup := range map[string]bool{valid + rotators: false, valid + rotators + bucket + "recovery_recipients: [" + public + "]\n": true} {
		cfg, err := config.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		all, err := cfg.Rotations()
		if got := all[key]; err != nil || len(all) != 2 || got.NeedsBackup != needsBackup || got.Grace != "2d" || got.Length == 0 {
			t.Errorf("Rotations = %+v, %v", all, err)
		}
		if all[api].Automatic() || all[api].NeedsBackup {
			t.Errorf("the external one = %+v", all[api])
		}
	}
}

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
		{"backups without a recovery key", "tls:", bucket + "tls:", "backup.bucket needs recovery_recipients"},
		{"bucket over HTTP", "tls:", strings.Replace(bucket, "https:", "http:", 1) + "tls:", "must start with https"},
		{"bucket in the endpoint", "tls:", strings.Replace(bucket, "example.com", "example.com/backups", 1) + "tls:", "without the bucket"},
		{"bad bucket", "tls:", strings.Replace(bucket, "name: b", "name: ../b", 1) + "tls:", "name of a bucket"},
		{"bad region", "tls:", strings.Replace(bucket, "name:", "region: A/b, name:", 1) + "tls:", "name of a region"},
		{"a URL in place of a secret", "tls:", "alerts: {webhook: https://hooks.example.com/x}\ntls:", "alerts.webhook must name the secret"},
		{"bad heartbeat", "tls:", "alerts: {heartbeat: fob/heartbeat}\ntls:", "alerts.heartbeat must name the secret"},
		{"a rotator for no secret", "tls:", "rotators: {demo/key: {with: random}}\ntls:", "rotators: demo/key: name the secret as PROJECT/SECRET/ENV"},
		{"a rotator for a preview", "tls:", "rotators: {demo/key/preview-1: {with: random}}\ntls:", "preview environment"},
		{"unknown rotator", "tls:", "rotators: {demo/key/prod: {with: magic}}\ntls:", "use one of random, postgres, digitalocean-spaces, external"},
		{"unknown setting", "tls:", "rotators: {demo/key/prod: {with: random, needs_backup: false}}\ntls:", `unknown key "needs_backup"`},
		{"a Postgres rotator that changes itself", "tls:", "rotators: {demo/db/prod: {with: postgres, admin: demo/db/prod, roles: [a, b]}}\ntls:", "cannot change its own"},
		{"a role of two secrets", "tls:", "rotators:\n  demo/db/prod: {with: postgres, admin: infra/pg/prod, roles: [a, b]}\n  demo/other/prod: {with: postgres, admin: infra/pg/prod, roles: [c, b]}\ntls:", "b is one of the roles of demo/db/prod already"},
		{"three roles", "tls:", "rotators: {demo/db/prod: {with: postgres, admin: infra/pg/prod, roles: [a, b, c]}}\ntls:", "want 2 elements"},
		{"a token in place of its secret", "tls:", "rotators: {demo/key/prod: {with: digitalocean-spaces, region: nyc3, full_access: true, token: dop_v1_x}}\ntls:", "token: name the secret"},
		{"weak random value", "tls:", "rotators: {demo/key/prod: {with: random, length: 8}}\ntls:", "128 random bits"},
		{"rotation without backups", "development: true", "rotators: {demo/key/prod: {with: random}}", "this needs backup.bucket"},
		{"bad secret", "tls:", strings.Replace(bucket, "fob/backup/main", "fob/backup", 1) + "tls:", "PROJECT/SECRET/ENV"},
		{"bad recovery key", "tls:", "recovery_recipients: [age1pq1]\ntls:", "recovery_recipients: number 1 is not"},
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
