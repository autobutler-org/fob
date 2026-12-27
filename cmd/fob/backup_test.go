package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
)

// TestBackupAndRestore goes through docs/recovery.md.
func TestBackupAndRestore(t *testing.T) {
	dir := t.TempDir()
	var keys, recipients []string
	for _, name := range []string{"first.txt", "second.txt"} {
		out, stderr := fob(t, 0, nil, "", "keys", "recovery")
		public, private, _ := strings.Cut(strings.TrimPrefix(out, "# public key: "), "\n")
		if !strings.HasPrefix(public, "age1pq1") || !strings.HasPrefix(private, "AGE-SECRET-KEY-PQ-1") || strings.Contains(stderr, "SECRET") {
			t.Fatalf("keys recovery = %s%s", out, stderr)
		}
		keys = append(keys, filepath.Join(dir, name))
		if err := os.WriteFile(keys[len(keys)-1], []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		recipients = append(recipients, public)
	}
	in := install(t, "recovery_recipients: ["+strings.Join(recipients, ", ")+"]\n")
	fob(t, 0, append(in.login(t, "operators"), "FOB_PROJECT=demo"), "a value", "set", "db/prod")

	expect(t, 0, "note  the servers make no backups", "doctor", "--config", in.config)
	expect(t, 1, "set backup.bucket", "backup", "--config", in.config)
	file := filepath.Join(dir, "backup.age")
	expect(t, 0, "Wrote the backup of", "backup", "--config", in.config, "--output", file)
	expect(t, 1, "exists already", "backup", "--config", in.config, "--output", file)
	expect(t, 0, "backup.create", "audit", "--config", in.config)
	root := filepath.Join(dir, "root.key")
	expect(t, 1, "not empty", "restore", "--identity", keys[0], "--root-key-file", root, file)

	t.Setenv(db.DatabaseURLEnv, dbtest.URL(t))
	expect(t, 1, "copied all of it", "restore", "--identity", file, "--root-key-file", root, file)
	expect(t, 0, "fob rotate --resume", "restore", "--identity", keys[1], "--root-key-file", root, file)
	expect(t, 0, "Nothing to do", "keys", "init", "--root-key-file", root)

	config, err := os.ReadFile(in.config)
	if err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(dir, "database-url")
	if err := os.WriteFile(moved, []byte(os.Getenv(db.DatabaseURLEnv)), 0o600); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(config), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "database:") {
			lines[i] = "database: {url_file: " + moved + "}"
		}
		if strings.HasPrefix(line, "root_keys:") {
			lines[i] = "root_keys: [" + root + "]"
		}
	}
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	expect(t, 0, "note  rotation is paused", "doctor", "--config", path)
	expect(t, 0, "no longer paused", "rotate", "--resume", "--config", path)
	expect(t, 0, "was not paused", "rotate", "--resume", "--config", path)
	expect(t, 0, "as Fob wrote it", "audit", "--verify", "--config", path)
}

func TestDoctorChecksAlerts(t *testing.T) {
	in := install(t, "")
	expect(t, 0, "note  nobody is told when a secret expires", "doctor", "--config", in.config)
	expect(t, 0, "note  nobody is told when the servers stop", "doctor", "--config", in.config)
	config, err := os.ReadFile(in.config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, append(config, "\nalerts: {webhook: demo/db/prod, heartbeat: demo/db/dev}\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(in.login(t, "operators"), "FOB_PROJECT=demo")
	fob(t, 0, env, "https://hooks.example.com/m4rker", "set", "db/prod")
	fob(t, 0, env, "m4rker", "set", "db/dev")
	out := transcript(t.Context(), "doctor", "--config", path)
	for _, want := range []string{"ok    address of the webhook", "FAIL  address of the heartbeat: no address to call", "exit 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "m4rker") {
		t.Errorf("doctor prints a value:\n%s", out)
	}
}

func TestServeNeedsRecoveryKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("tls: {cert: /x, key: /x}\ndatabase: {url_file: /x}\nroot_keys: [/x]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	expect(t, 1, "fob keys recovery", "serve", "--config", path)
}
