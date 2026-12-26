package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindManifest(t *testing.T) {
	top := repo(t, "x")
	app := filepath.Join(top, "app", "src")
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := findManifest(top); err != nil || got != filepath.Join(top, "fob.yaml") {
		t.Errorf("here = %q, %v", got, err)
	}
	if got, err := findManifest(app); err == nil {
		t.Errorf("outside a git repo it used %s from above", got)
	}
	if err := os.Mkdir(filepath.Join(top, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := findManifest(app); err != nil || got != filepath.Join(top, "fob.yaml") {
		t.Errorf("above in the repo = %q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(top, "app", "fob.yaml"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := findManifest(app); err != nil || got != filepath.Join(top, "app", "fob.yaml") {
		t.Errorf("the nearest = %q, %v", got, err)
	}
	if err := os.MkdirAll(filepath.Join(app, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := findManifest(app); err == nil {
		t.Errorf("a repo inside another used %s", got)
	}
}

func TestShapeApply(t *testing.T) {
	in := install(t)
	dev, main, ops := in.login(t, "developers"), in.login(t, "main"), in.login(t, "operators")
	mailer := strings.Replace(demoManifest, "env: {", "  mailer:\n    fields: {token: string, url: url}\nenv: {MAIL: mailer#token, ", 1)
	out, _ := fobIn(t, 0, repo(t, mailer), dev, "shape", "apply")
	if out != "demo: added mailer (token, url)\n  unset in: dev, prod\n" {
		t.Errorf("shape apply = %q", out)
	}
	if out, _ := fobIn(t, 0, repo(t, mailer), dev, "shape", "apply"); out != "demo: no secret changed\n" {
		t.Errorf("shape apply again = %q", out)
	}
	fob(t, 0, dev, "hunter2", "set", "demo/mailer/dev#token")
	if _, errOut := fob(t, 1, dev, "hunter2", "set", "demo/mailer/dev#url"); !strings.Contains(errOut, "demo/mailer/dev#url") || !strings.Contains(errOut, "type url") || strings.Contains(errOut, "hunter2") {
		t.Errorf("a wrong type: %s", errOut)
	}
	if _, errOut := fob(t, 1, dev, "x", "set", "demo/mailr/dev"); !strings.Contains(errOut, "fob.yaml") || !strings.Contains(errOut, "fob shape apply") {
		t.Errorf("an undeclared secret: %s", errOut)
	}

	if _, errOut := fobIn(t, 1, repo(t, strings.Replace(mailer, "token: string", "token: json", 1)), dev, "shape", "apply"); !strings.Contains(errOut, "demo: mailer: ") {
		t.Errorf("a conflict does not name the secret: %s", errOut)
	}
	broken := strings.Replace(mailer, "MAIL: mailer#token", "MAIL: mailer/dev#token", 1)
	if _, errOut := fobIn(t, 1, repo(t, broken), dev, "shape", "apply"); !strings.Contains(errOut, "fob.yaml:10: MAIL: ") {
		t.Errorf("a mistake in the file: %s", errOut)
	}
	if _, errOut := fobIn(t, 1, t.TempDir(), dev, "shape", "apply"); !strings.Contains(errOut, "no fob.yaml") {
		t.Errorf("no manifest: %s", errOut)
	}

	// On main, from a commit.
	dir := repo(t, mailer)
	for _, args := range [][]string{{"init", "-q"}, {"add", "fob.yaml"}, {"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "x"}} {
		if out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	head, err := exec.CommandContext(t.Context(), "git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := fobIn(t, 0, dir, main, "shape", "apply", "--json"); !strings.Contains(out, `"commit": "`+strings.TrimSpace(string(head))+`"`) {
		t.Errorf("the commit is not recorded: %s", out)
	}
	if out, _ := fobIn(t, 0, repo(t, demoManifest), main, "shape", "apply"); !strings.Contains(out, "retired mailer") {
		t.Errorf("main without a secret = %q", out)
	}
	fob(t, 0, ops, "", "get", "demo/mailer/dev#token")
	fob(t, 1, ops, "x", "set", "demo/mailer/dev#token")
	if out, _ := fobIn(t, 0, repo(t, mailer), dev, "shape", "apply"); !strings.Contains(out, "mailer stays retired") {
		t.Errorf("a stale branch = %q", out)
	}
}

func TestSetExpires(t *testing.T) {
	in := install(t)
	dev := in.login(t, "developers")
	cert := strings.Replace(demoManifest, "env: {", "  cert: {expiry: required}\nenv: {CERT: cert, ", 1)
	fobIn(t, 0, repo(t, cert), dev, "shape", "apply")
	if _, errOut := fob(t, 1, dev, "x", "set", "demo/cert/dev"); !strings.Contains(errOut, "--expires") {
		t.Errorf("no expiry: %s", errOut)
	}
	fob(t, 2, dev, "x", "set", "demo/cert/dev", "--expires", "soon")
	fob(t, 0, dev, "x", "set", "demo/cert/dev", "--expires", "2099-01-31")
	if out, _ := fob(t, 0, dev, "", "meta", "demo/cert/dev"); out != "expires_at=2099-01-31T00:00:00Z\n" {
		t.Errorf("meta = %q", out)
	}
}

// TestManifestServer: a manifest cannot make the login go to another server.
func TestManifestServer(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("FOB_SERVER", "")
	t.Setenv("FOB_TOKEN", "")
	if err := (savedLogin{Server: "https://fob.example.com", Token: "x"}).save(); err != nil {
		t.Fatal(err)
	}
	if _, err := newClientFor("https://fob.example.com"); err != nil {
		t.Errorf("the server of the login = %v", err)
	}
	if _, err := newClientFor("https://evil.example.com"); err == nil {
		t.Error("the login was used for a server that the manifest names")
	}
	t.Setenv("FOB_TOKEN", "x")
	if _, err := newClientFor("https://evil.example.com"); err == nil {
		t.Error("FOB_TOKEN was used for a server that the manifest names")
	}
}
