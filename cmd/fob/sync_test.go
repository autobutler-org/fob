package main

import (
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	args = append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)
	if out, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func put(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, parts ...string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// says checks what a command printed, and that no value is in it.
func says(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "canary") {
		t.Errorf("a value is printed:\n%s", got)
	}
}

// inProcess runs fob here, in dir, for a person who answers y.
func inProcess(t *testing.T, code int, dir string, args ...string) string {
	t.Helper()
	t.Chdir(dir)
	got, out, errOut := ask(t, strings.NewReader("y\n"), args...)
	if got != code || code == 1 && !nextStep.MatchString(errOut) {
		t.Errorf("fob %v = exit %d, want %d\n%s%s", args, got, code, out, errOut)
	}
	return out + errOut
}

// TestInitAndSync goes from a .env file to the server and back to another. No
// value may show up on the way, in fob.yaml, in the record, in what the server
// reports or in telemetry.
func TestInitAndSync(t *testing.T) {
	in := install(t, "  importers:\n    allow: [{project: imported, shape: add}, {project: imported, env: [dev], can: write}]\n")
	var requests atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer collector.Close()
	home(t, savedLogin{}, "")
	for _, entry := range append(in.login(t, "importers"), "OTEL_EXPORTER_OTLP_ENDPOINT="+collector.URL, "OTEL_TRACES_EXPORTER=otlp") {
		name, value, _ := strings.Cut(entry, "=")
		t.Setenv(name, value)
	}
	env := func(dir string) string {
		t.Helper()
		t.Chdir(dir)
		t.Setenv("OUT", filepath.Join(t.TempDir(), "env"))
		if code, _, errOut := ask(t, nil, "run", "--", "sh", "-c", `env -0 >"$OUT"`); code != 0 {
			t.Fatalf("run: %s", errOut)
		}
		return "\x00" + read(t, os.Getenv("OUT"))
	}

	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	const dotenv = "# comment\nDB_URL=postgres://canary:x@h/db?a=1&b=2\nexport KEY=\"canary-1\\ncanary-2\"\nEMPTY=\nQUOTED='canary $5 \"x\"'\nLOG_LEVEL=canary-info # c\nNODE_OPTIONS=canary\n"
	put(t, dir, ".env", dotenv)
	put(t, dir, ".env.example", "DB_URL=\nEXTRA=$anything\n")
	gitIn(t, dir, "add", ".env", ".env.example")
	gitIn(t, dir, "commit", "-qm", "x")
	said := inProcess(t, 0, dir, "init", "--from", ".env", "--project", "imported")
	says(t, said, "warning: .env is in the history", "replace each of them", "NODE_OPTIONS is left out", "stored 5 values in dev", "delete .env", "secret    db-url")
	says(t, read(t, dir, "fob.yaml"), "DB_URL: db-url\n", "extra: {required: false}\n")
	if read(t, dir, ".env") != dotenv {
		t.Error(".env was changed")
	}
	wants := []string{"DB_URL=postgres://canary:x@h/db?a=1&b=2", "KEY=canary-1\ncanary-2", "EMPTY=", `QUOTED=canary $5 "x"`, "LOG_LEVEL=canary-info"}
	got := env(dir)
	for _, want := range wants {
		if !strings.Contains(got, "\x00"+want+"\x00") {
			t.Errorf("fob run does not set %q", want)
		}
	}
	if strings.Contains(got, "\x00EXTRA=") {
		t.Error("a variable of .env.example alone is set")
	}

	// Again, and with another value.
	says(t, inProcess(t, 0, dir, "init", "--from", ".env", "--project", "imported"), "stored 0 values")
	put(t, dir, ".env", strings.Replace(dotenv, "canary-info", "canary-debug", 1))
	says(t, inProcess(t, 1, dir, "init", "--from", ".env", "--project", "imported"), "imported/log-level/dev has another value", "fob set imported/log-level/dev")
	// Another repo cannot take the project over.
	other := t.TempDir()
	put(t, other, ".env", "OTHER=canary\n")
	says(t, inProcess(t, 1, other, "init", "--from", ".env", "--project", "imported"), "other secrets already", "--project")

	// Back into files.
	gitIn(t, dir, "rm", "-q", "--cached", ".env")
	manifest := read(t, dir, "fob.yaml") + "  LEVEL: {value: info}\n\ndotenv: .env\nfiles:\n  .fob/key: {secret: key, env: KEY_FILE}\n  .fob/app: {template: app.tmpl}\n"
	put(t, dir, "fob.yaml", manifest)
	put(t, dir, "app.tmpl", "{{ .LOG_LEVEL }}")
	says(t, inProcess(t, 1, dir, "sync"), ".env: git does not ignore it", ".fob/key: git does not ignore it", ".gitignore")
	put(t, dir, ".gitignore", "/.env\n/.fob/\n")
	says(t, inProcess(t, 1, dir, "sync"), ".env: fob did not write this file", "--adopt")
	says(t, inProcess(t, 0, dir, "sync", "--adopt", "--dry-run"), "would update .env\n", "would create .fob/key\n")
	if _, err := os.Stat(filepath.Join(dir, ".fob")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a dry run wrote something: %v", err)
	}
	t.Setenv("LEVEL", "from-the-shell")
	says(t, inProcess(t, 0, dir, "sync", "--adopt"), "updated .env\n", "created .fob/app\n", "created .fob/key\n")
	if got := read(t, dir, ".fob", "key"); got != "canary-1\ncanary-2" {
		t.Errorf("the file has %q", got)
	}
	if got := read(t, dir, ".fob", "app"); got != "canary-info" {
		t.Errorf("the template became %q", got)
	}
	out, err := exec.CommandContext(t.Context(), "bash", "-c", `set -a; . "$1"; env -0`, "x", filepath.Join(dir, ".env")).Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range append(wants, "LEVEL=info", "KEY_FILE="+filepath.Join(resolved(t, dir), ".fob", "key")) {
		if !strings.Contains("\x00"+string(out), "\x00"+want+"\x00") {
			t.Errorf("bash does not get %q from .env", want)
		}
	}
	for _, name := range []string{".env", ".fob/key", ".fob/app"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, info, err)
		}
	}
	says(t, inProcess(t, 0, dir, "sync"), ".env is up to date\n")
	config, err := configDir()
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.WalkDir(config, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			says(t, read(t, path))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	// Entries that are gone, and everything.
	put(t, dir, "fob.yaml", strings.Replace(manifest, "  .fob/key: {secret: key, env: KEY_FILE}\n", "", 1))
	says(t, inProcess(t, 0, dir, "sync"), "deleted .fob/key\n", "updated .env\n")
	put(t, dir, ".fob/app", "mine")
	t.Setenv("FOB_TOKEN", "") // no login is needed
	says(t, inProcess(t, 0, dir, "sync", "--clean", "--dry-run"), "would delete .env\n")
	says(t, inProcess(t, 0, dir, "sync", "--clean"), "deleted .env\n", "warning: .fob/app is not wanted any more", "delete it yourself")
	if _, err := os.Stat(filepath.Join(dir, ".env")); !errors.Is(err, fs.ErrNotExist) || read(t, dir, ".fob/app") != "mine" {
		t.Errorf("after --clean: %v", err)
	}

	if n := requests.Load(); n != 0 {
		t.Errorf("the CLI sent %d requests to the collector", n)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, in.metrics, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	metrics, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	says(t, string(metrics), `fob_operation="read",fob_outcome="ok"`)
}

func TestSyncRefusesProtected(t *testing.T) {
	in := install(t)
	ops := in.login(t, "operators")
	fob(t, 0, ops, "canary", "set", "demo/db/prod")
	honest := strings.Replace(demoManifest, ", PG_USER: pg#username", "", 1) + "dotenv: .env\n"
	sly := strings.Replace(honest, "prod: {protected: true}", "prod: {}", 1)
	for name, manifest := range map[string]string{"honest": honest, "sly": sly, "sly default": "default_env: prod\n" + sly} {
		dir := repo(t, manifest)
		env := approving(t, dir, ops)
		for _, args := range [][]string{{"sync", "--env", "prod"}, {"sync", "--env", "prod", "--adopt"}, {"sync"}} {
			_, errOut := fobUnapproved(t, 1, dir, append([]string{"FOB_ENV=prod"}, env...), args...)
			says(t, errOut, "prod is a protected environment", "fob run --env prod")
			if _, err := os.Stat(filepath.Join(dir, ".env")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s: %v wrote .env: %v", name, args, err)
			}
		}
	}
}

func TestSyncWithoutAServer(t *testing.T) {
	home(t, savedLogin{}, "")
	base := "version: 1\nproject: demo\ndefault_env: dev\nenvironments: {dev: {}}\n"
	for text, want := range map[string]string{
		"env: {A: {value: \"it's $5\"}, B: {value: ok}}\ndotenv: .env\n": "A: bash, Node",
		"env: {UID: {value: \"1\"}}\ndotenv: .env\n":                     "UID: this means something",
		"dotenv: ../.env\n": "no ..",
		"env: {A: {value: x}}\ndotenv: out\nfiles: {out: {template: z}}\n": "is an entry of files already",
	} {
		says(t, inProcess(t, 1, repo(t, base+text), "sync"), want)
	}
	says(t, inProcess(t, 0, repo(t, base), "sync"), "Nothing to do")
	says(t, inProcess(t, 2, repo(t, base), "sync", "--clean", "--adopt"), "--clean")

	// Nobody approved it.
	dir := repo(t, base+"env: {A: {value: x}}\ndotenv: .env\n")
	t.Chdir(dir)
	if code, _, errOut := ask(t, nil, "sync"); code != 1 || !strings.Contains(errOut, "fob trust") {
		t.Errorf("sync = %d %s", code, errOut)
	}
	says(t, inProcess(t, 0, dir, "sync"), "created .env")
	// Another one is at work.
	path, err := approvalPath(resolved(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(filepath.Dir(filepath.Dir(path)), "synced", filepath.Base(path))
	unlock, err := lock(record + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	says(t, inProcess(t, 1, dir, "sync"), "another `fob sync`")
	unlock()
	if err := os.WriteFile(record, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	says(t, inProcess(t, 1, dir, "sync"), "damaged", record)
}

func TestInitWithoutAServer(t *testing.T) {
	home(t, savedLogin{}, "")
	dir := filepath.Join(t.TempDir(), "My App")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	says(t, inProcess(t, 0, dir, "init"), "0 secrets for my-app")
	says(t, inProcess(t, 1, dir, "init"), "another fob.yaml")

	for _, args := range [][]string{{"init"}, {"init", "--from", ".env.example"}} {
		dir := t.TempDir()
		put(t, dir, ".env.example", "A=canary\nB=$canary\n")
		says(t, inProcess(t, 0, dir, append(args, "--project", "demo")...), "2 secrets for demo", "fob shape apply")
		says(t, read(t, dir, "fob.yaml"), "  A: a\n", "  a: {}\n")
	}

	dir = t.TempDir()
	says(t, inProcess(t, 1, dir, "init", "--from", ".env"), "check the path")
	says(t, inProcess(t, 1, dir, "init", "--project", "No"), "not a project name")
	put(t, dir, ".env", "A=1\ncanary\n")
	says(t, inProcess(t, 1, dir, "init", "--from", ".env"), "line 2: this is not NAME=VALUE")
	put(t, dir, ".env", "A=1\nB=canary$x\n")
	says(t, inProcess(t, 1, dir, "init", "--from", ".env"), "  .env:2: B", "'single quotes'")
	if _, err := os.Stat(filepath.Join(dir, "fob.yaml")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("fob.yaml after a refusal: %v", err)
	}
	// Without a login the file is there, and the same command goes on from it.
	put(t, dir, ".env", "A=canary\n")
	for range 2 {
		says(t, inProcess(t, 1, dir, "init", "--from", ".env", "--project", "demo"), "run the same command again", "fob login")
	}
}
