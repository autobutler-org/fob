package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/hostkey"
	test "github.com/autobutler-org/fob/internal/workload/workloadtest"
)

func TestHostKeyCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host.key")
	public, hint := fob(t, 0, nil, "", "host-key", "create", path)
	if _, err := hostkey.ParsePublic(strings.TrimSpace(public)); err != nil {
		t.Errorf("printed %q: %v", public, err)
	}
	if !strings.Contains(hint, "host_key: "+strings.TrimSpace(public)) {
		t.Errorf("it does not say what to put in the config: %s", hint)
	}
	private, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if body := strings.Split(string(private), "\n")[1]; strings.Contains(public+hint, body) {
		t.Error("the private key was printed")
	}
	// Again: the key stays, and its public part is shown once more.
	if again, _ := fob(t, 0, nil, "", "host-key", "create", path); again != public {
		t.Errorf("the second time = %q, want %q", again, public)
	}
	if same, err := os.ReadFile(path); err != nil || string(same) != string(private) {
		t.Errorf("the key changed (%v)", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	fob(t, 1, nil, "", "host-key", "create", path)
	fob(t, 1, nil, "", "host-key", "create", filepath.Join(path, "nowhere"))
	fob(t, 2, nil, "", "host-key", "create")
}

func TestHostLogin(t *testing.T) {
	dir := t.TempDir()
	key, stray := filepath.Join(dir, "host.key"), filepath.Join(dir, "stray.key")
	public, _ := fob(t, 0, nil, "", "host-key", "create", key)
	fob(t, 0, nil, "", "host-key", "create", stray)
	in := install(t, `
  demo-web1:
    issuer: web1
    allow: [{project: demo, env: [prod], can: read}]
issuers:
  web1: {host_key: "`+strings.TrimSpace(public)+`", audience: "`+test.Audience+`"}
`)
	fob(t, 0, in.login(t, "operators"), "live", "set", "demo/db/prod")

	host := at(t.TempDir(), in.env)
	login := []string{"login", "--role", "demo-web1", "--issuer", "web1", "--audience", test.Audience, "--host-key-file"}
	fob(t, 1, host, "", append(login, stray)...)
	fob(t, 1, host, "", append(login, filepath.Join(dir, "nowhere"))...)
	fob(t, 0, host, "", append(login, key)...)
	if out, _ := fob(t, 0, host, "", "get", "demo/db/prod"); out != "live\n" {
		t.Errorf("get = %q", out)
	}
	fob(t, 1, host, "", "get", "demo/db/dev")
	fob(t, 1, host, "x", "set", "demo/db/prod")
	if out, _ := fob(t, 0, host, "", "whoami"); !strings.Contains(out, "web1 ") || !strings.Contains(out, "by host") {
		t.Errorf("whoami = %q", out)
	}
	// The server's address is the default, and here it is not the audience.
	fob(t, 1, host, "", "login", "--role", "demo-web1", "--issuer", "web1", "--host-key-file", key)

	fob(t, 2, host, "", "login", "--role", "demo-web1", "--host-key-file", key)
	fob(t, 2, host, "", "login", "--role", "demo-web1", "--issuer", "web1", "--host-key-file", key, "--token-file", key)
	if out, _ := fob(t, 0, nil, "", "doctor", "--config", in.config); !strings.Contains(out, "ok    keys of the issuer web1") {
		t.Errorf("doctor = %s", out)
	}
}
