package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/hybridtls/tlstest"
)

// process runs fob as a process of its own, with only env added to a bare
// environment.
func process(t *testing.T, env []string, stdin string, args ...string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), self, args...)
	cmd.Env = append([]string{"FOB_TEST_AS_COMMAND=1", "PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, env...)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd
}

// installation is a server in one process, for other processes to use.
type installation struct {
	config  string
	metrics string
	server  *exec.Cmd
	env     []string // what a client needs, but for a token
}

// install starts a server. more is added to its config.
func install(t *testing.T, more ...string) *installation {
	t.Helper()
	dir, databaseURL := t.TempDir(), dbtest.URL(t)
	t.Setenv(db.DatabaseURLEnv, databaseURL)
	root, urlFile := filepath.Join(dir, "root.key"), filepath.Join(dir, "database-url")
	expect(t, 0, "", "migrate")
	expect(t, 0, "", "keys", "init", "--root-key-file", root)
	cert, key := tlstest.Write(t, dir)
	in := &installation{config: filepath.Join(dir, "config.yaml")}
	for path, content := range map[string]string{urlFile: databaseURL, in.config: `
listen: 127.0.0.1:0
metrics_listen: 127.0.0.1:0
tls: {cert: ` + cert + `, key: ` + key + `}
database: {url_file: ` + urlFile + `}
root_keys: [` + root + `]
development: true
roles:
  administrators: {people: [sam], accounts: true}
  developers:
    people: [dana]
    allow:
      - {project: demo, env: [dev], can: write}
      - {project: demo, env: [prod], can: check}
      - {project: demo, shape: add}
  main:
    allow: [{project: "*", shape: full}]
  operators:
    allow: [{project: "*", env: [dev, prod], can: write}]
` + strings.Join(more, "")} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	in.server = process(t, nil, "", "serve", "--config", in.config)
	stdout, err := in.server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	in.server.Stderr = os.Stderr
	if err := in.server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.server.Process.Kill(); _ = in.server.Wait() })
	var line struct {
		Msg, Address string
		Metrics      string `json:"metrics_address"`
	}
	lines := bufio.NewScanner(stdout)
	for line.Msg != "serving" {
		if !lines.Scan() {
			t.Fatal("the server ended before it listened")
		}
		if err := json.Unmarshal(lines.Bytes(), &line); err != nil {
			t.Fatalf("a log line is not JSON: %s", lines.Text())
		}
	}
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
	in.metrics = "http://" + line.Metrics + "/metrics"
	in.env = []string{"FOB_SERVER=https://" + line.Address, "FOB_CA_FILE=" + cert}
	fobIn(t, 0, repo(t, demoManifest), in.login(t, "main"), "shape", "apply")
	return in
}

const demoManifest = `version: 1
project: demo
environments: {dev: {}, prod: {protected: true}}
secrets:
  db: {}
  pg:
    fields: {username: string, password: string}
env: {DB: db, PG_USER: pg#username}
`

// repo returns a directory with content as its fob.yaml.
func repo(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "fob.yaml"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// login returns the environment of someone with role.
func (in *installation) login(t *testing.T, role string) []string {
	t.Helper()
	out, err := process(t, nil, "", "admin", "token", "--config", in.config, "--role", role).Output()
	if err != nil {
		t.Fatalf("admin token: %v", err)
	}
	return append([]string{"FOB_TOKEN=" + strings.TrimSpace(string(out))}, in.env...)
}

// fob runs a client process, which must exit with code, and returns what it
// printed on both streams.
func fob(t *testing.T, code int, env []string, stdin string, args ...string) (stdout, stderr string) {
	t.Helper()
	return finish(t, code, process(t, env, stdin, args...), args)
}

// fobIn is fob, run in dir, whose fob.yaml the person has approved.
func fobIn(t *testing.T, code int, dir string, env []string, args ...string) (stdout, stderr string) {
	t.Helper()
	return fobUnapproved(t, code, dir, approving(t, dir, env), args...)
}

// approving returns env with a home where the fob.yaml in dir is approved, if
// it is one that can be.
func approving(t *testing.T, dir string, env []string) []string {
	t.Helper()
	home := t.TempDir()
	env = append(slices.Clone(env), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"))
	before, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for _, name := range []string{"FOB_SERVER", "FOB_TOKEN", "FOB_CA_FILE"} {
		t.Setenv(name, "")
	}
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		t.Setenv(name, value)
	}
	dispatch(t.Context(), []string{"trust"}, streams{in: strings.NewReader(""), out: io.Discard, err: io.Discard, tty: strings.NewReader("y\n")})
	t.Chdir(before)
	return env
}

// fobUnapproved is fob, run in dir.
func fobUnapproved(t *testing.T, code int, dir string, env []string, args ...string) (stdout, stderr string) {
	t.Helper()
	cmd := process(t, env, "", args...)
	cmd.Dir = dir
	return finish(t, code, cmd, args)
}

func finish(t *testing.T, code int, cmd *exec.Cmd, args []string) (stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	_ = cmd.Run()
	if got := cmd.ProcessState.ExitCode(); got != code {
		t.Errorf("fob %s = exit %d, want %d\n%s%s", strings.Join(args, " "), got, code, out.String(), errOut.String())
	}
	if code == 1 && !nextStep.MatchString(errOut.String()) {
		t.Errorf("fob %s fails without saying what to do next: %s", strings.Join(args, " "), errOut.String())
	}
	return out.String(), errOut.String()
}

func TestSecretsFromTheCommandLine(t *testing.T) {
	in := install(t)
	ops, dev := in.login(t, "operators"), in.login(t, "developers")
	in4 := func(env []string) []string { return append([]string{"FOB_PROJECT=demo"}, env...) }

	out, _ := fob(t, 0, ops, "hunter2\n", "set", "demo/db/dev")
	if out != "demo/db/dev version 1 is current\n" {
		t.Errorf("set = %q", out)
	}
	for _, get := range [][]string{{"get", "demo/db/dev"}, {"get", "--project", "demo", "db/dev"}} {
		if out, _ := fob(t, 0, dev, "", get...); out != "hunter2\n" {
			t.Errorf("%v = %q", get, out)
		}
	}
	if out, _ := fob(t, 0, in4(dev), "", "get", "db/dev"); out != "hunter2\n" {
		t.Errorf("get with FOB_PROJECT = %q", out)
	}
	if _, errOut := fob(t, 2, dev, "", "get", "db/dev"); !strings.Contains(errOut, "FOB_PROJECT") {
		t.Errorf("no project: %s", errOut)
	}

	// A value as an argument is refused and not repeated.
	if _, errOut := fob(t, 2, dev, "", "set", "demo/db/dev", "sup3rsecret"); strings.Contains(errOut, "sup3rsecret") || !strings.Contains(errOut, "shell history") {
		t.Errorf("a value as an argument: %s", errOut)
	}
	// Written like 'fob meta' takes its changes. The value must not be repeated,
	// for example into the log of a CI job.
	for _, arg := range []string{"demo/db/dev=sup3rsecret", "demo/db=sup3rsecret/dev", "demo/pg/dev#password=sup3rsecret"} {
		if _, errOut := fob(t, 2, dev, "x", "set", arg); strings.Contains(errOut, "sup3rsecret") || !strings.Contains(errOut, "shell history") {
			t.Errorf("set %s = %s", arg, errOut)
		}
	}
	// JSON would turn these bytes into others, and store those.
	fob(t, 1, dev, "\xff\xfe", "set", "demo/db/dev")
	fob(t, 1, dev, "{\"value\":\"\xff\xfe\"}", "set", "--json", "demo/db/dev")
	fob(t, 1, dev, "", "set", "demo/db/dev")

	// Fields.
	fob(t, 0, dev, `{"username":"app","password":"p<&>"}`, "set", "--json", "demo/pg/dev")
	fob(t, 0, dev, "new", "set", "demo/pg/dev#password")
	fob(t, 1, dev, "x", "set", "demo/pg/dev")
	if out, _ := fob(t, 0, dev, "", "get", "demo/pg/dev#username"); out != "app\n" {
		t.Errorf("the other field = %q", out)
	}
	if out, _ := fob(t, 0, dev, "", "get", "demo/pg/dev"); out != "{\n  \"password\": \"new\",\n  \"username\": \"app\"\n}\n" {
		t.Errorf("every field = %q", out)
	}
	if out, _ := fob(t, 0, dev, "", "get", "--version", "1", "demo/pg/dev#password"); out != "p<&>\n" {
		t.Errorf("version 1 = %q", out)
	}
	fob(t, 1, dev, "", "get", "demo/pg/dev#nope")

	// History, going back, and deleting.
	fob(t, 0, dev, "second", "set", "demo/db/dev")
	fob(t, 0, dev, "", "rollback", "demo/db/dev")
	if out, _ := fob(t, 0, dev, "", "get", "demo/db/dev"); out != "hunter2\n" {
		t.Errorf("after a rollback = %q", out)
	}
	fob(t, 0, dev, "", "rm", "demo/db/dev")
	fob(t, 1, dev, "", "get", "demo/db/dev")
	fob(t, 0, dev, "", "rollback", "demo/db/dev", "--to", "2")
	if out, _ := fob(t, 0, dev, "", "history", "demo/db/dev"); strings.Count(out, "\n") != 5 || strings.Contains(out, "hunter2") {
		t.Errorf("history = %q", out)
	}
	if out, _ := fob(t, 0, dev, "", "ls", "demo"); out != "db/dev\npg/dev\n" {
		t.Errorf("ls = %q", out)
	}
	fob(t, 1, dev, "", "rm", "--destroy", "demo/pg/dev")
	fob(t, 0, dev, "", "rm", "--destroy", "--yes", "demo/pg/dev")
	fob(t, 1, dev, "", "rollback", "demo/pg/dev")

	// Metadata.
	fob(t, 0, dev, "", "meta", "demo/db/dev", "owner=ops", "url=https://example.com/?a=b")
	if out, _ := fob(t, 0, dev, "", "meta", "demo/db/dev", "owner="); out != "url=https://example.com/?a=b\n" {
		t.Errorf("meta = %q", out)
	}

	// prod.
	fob(t, 0, ops, "live", "set", "demo/db/prod")
	fob(t, 1, dev, "", "get", "demo/db/prod")
	fob(t, 1, dev, "x", "set", "demo/db/prod")
	fob(t, 0, dev, "", "history", "demo/db/prod")

	if out, _ := fob(t, 0, dev, "", "whoami"); !strings.Contains(out, "developers") {
		t.Errorf("whoami = %q", out)
	}
	for _, args := range [][]string{{"doctor"}, {"doctor", "--config", in.config}} {
		if out, _ := fob(t, 0, dev, "", args...); strings.Contains(out, "FAIL") || strings.Count(out, "ok ") < 3 {
			t.Errorf("%v = %q", args, out)
		}
	}
}

func TestClientFailures(t *testing.T) {
	in := install(t)
	good := in.login(t, "developers")
	for name, tt := range map[string]struct {
		env  []string
		want string
	}{
		"no login":     {in.env, "FOB_TOKEN"},
		"bad login":    {append([]string{"FOB_TOKEN=nope"}, in.env...), "log in again"},
		"no server":    {good[:1], "FOB_SERVER"},
		"plain http":   {[]string{good[0], "FOB_SERVER=http://127.0.0.1:1"}, "https://"},
		"untrusted":    {good[:2], "FOB_CA_FILE"},
		"nobody there": {[]string{good[0], "FOB_SERVER=https://127.0.0.1:1"}, "check FOB_SERVER"},
	} {
		if _, errOut := fob(t, 1, tt.env, "", "whoami"); !strings.Contains(errOut, tt.want) {
			t.Errorf("%s: %s", name, errOut)
		}
	}
	if out := transcript(t.Context(), "admin", "token", "--config", in.config, "--role", "nope"); !strings.Contains(out, "exit 1") || !strings.Contains(out, `no role "nope"`) {
		t.Errorf("an unknown role: %s", out)
	}
	expect(t, 2, "--ttl", "admin", "token", "--config", in.config, "--role", "developers", "--ttl", "25h")
	if out := transcript(t.Context(), "doctor", "--config", "/nowhere"); !strings.Contains(out, "exit 1") || !strings.Contains(out, "FAIL  config") {
		t.Errorf("doctor: %s", out)
	}
}

// TestRedirectIsNotFollowed: the token must not go to where a server points.
func TestRedirectIsNotFollowed(t *testing.T) {
	var followed atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/elsewhere", func(http.ResponseWriter, *http.Request) { followed.Store(true) })
	mux.Handle("/", http.RedirectHandler("/elsewhere", http.StatusTemporaryRedirect))
	srv := httptest.NewUnstartedServer(mux)
	cert, key := tlstest.Write(t, t.TempDir())
	srv.TLS = loadTLS(t, cert, key)
	srv.StartTLS()
	defer srv.Close()
	fob(t, 1, []string{"FOB_SERVER=" + srv.URL, "FOB_CA_FILE=" + cert, "FOB_TOKEN=x"}, "", "whoami")
	if followed.Load() {
		t.Error("the client followed a redirect")
	}
}

func TestClientSendsNoTelemetry(t *testing.T) {
	in := install(t)
	var requests atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer collector.Close()
	env := append([]string{"OTEL_EXPORTER_OTLP_ENDPOINT=" + collector.URL, "OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf", "OTEL_TRACES_EXPORTER=otlp"}, in.login(t, "developers")...)
	fob(t, 0, env, "x", "set", "demo/db/dev")
	fob(t, 0, env, "", "get", "demo/db/dev")
	if n := requests.Load(); n != 0 {
		t.Errorf("the CLI sent %d requests to the collector", n)
	}
}

func TestServeStopsOnSIGTERM(t *testing.T) {
	in := install(t)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, in.metrics, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !strings.Contains(string(body), "fob_ready") {
		t.Errorf("/metrics = %d %v", resp.StatusCode, err)
	}

	// A read waits on this lock while the server is told to stop.
	env := in.login(t, "developers")
	fob(t, 0, env, "kept", "set", "demo/db/dev")
	pool := dbtest.OpenPool(t, os.Getenv(db.DatabaseURLEnv))
	lock, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(context.Background()) }()
	if _, err := lock.Exec(t.Context(), `LOCK TABLE secret_versions IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	get := process(t, env, "", "get", "demo/db/dev")
	var out bytes.Buffer
	get.Stdout, get.Stderr = &out, os.Stderr
	if err := get.Start(); err != nil {
		t.Fatal(err)
	}
	for waiting := 0; waiting == 0; {
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_locks WHERE NOT granted AND relation = 'secret_versions'::regclass`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if err := in.server.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := lock.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := get.Wait(); err != nil || out.String() != "kept\n" {
		t.Errorf("the request in progress = %q, %v", out.String(), err)
	}
	if err := in.server.Wait(); err != nil {
		t.Errorf("the server exited with %v, want 0", err)
	}
}
