package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/hybridtls/tlstest"
)

const runManifest = `version: 1
project: demo
default_env: dev
environments: {dev: {}, prod: {protected: true}}
secrets:
  db: {}
  pg:
    fields: {username: string, password: string}
  extra: {required: false}
env:
  DB: db
  PG_USER: pg#username
  EXTRA: extra
  LEVEL: {value: info}
files:
  .fob/pg.json: {secret: pg, format: json, env: PG_FILE}
  .fob/app.toml: {template: app.tmpl, env: APP_FILE}
`

// runRepo is a directory with runManifest and its template.
func runRepo(t *testing.T) string {
	t.Helper()
	dir := repo(t, runManifest)
	if err := os.WriteFile(filepath.Join(dir, "app.tmpl"), []byte("db = {{ .DB }}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunCommand(t *testing.T) {
	in := install(t)
	ops, dir := in.login(t, "operators"), runRepo(t)
	fobIn(t, 0, dir, in.login(t, "main"), "shape", "apply")
	temp := t.TempDir()
	env := append(approving(t, dir, ops), "TMPDIR="+temp)

	// Everything that is missing, at once, and nothing started.
	started := filepath.Join(t.TempDir(), "started")
	_, errOut := fobUnapproved(t, 1, dir, env, "run", "--", "touch", started)
	for _, want := range []string{"fob set demo/db/dev\n", "fob set demo/pg/dev#password\n", "fob set demo/pg/dev#username\n"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("no %q in:\n%s", want, errOut)
		}
	}
	if _, err := os.Stat(started); err == nil {
		t.Error("the command was started")
	}
	if out, _ := fobUnapproved(t, 1, dir, env, "export"); out != "" {
		t.Errorf("export printed %q", out)
	}

	fob(t, 0, ops, "canary-db", "set", "demo/db/dev")
	fob(t, 0, ops, `{"username":"canary-user","password":"canary-pass"}`, "set", "--json", "demo/pg/dev")
	telemetry := []string{"OTEL_SERVICE_NAME=app", "OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:1", "TRACEPARENT=00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}
	out, errOut := fobUnapproved(t, 0, dir, append(telemetry, env...), "run", "--", "env")
	for _, want := range append([]string{"DB=canary-db", "PG_USER=canary-user", "LEVEL=info", "PG_FILE=" + temp}, telemetry...) {
		if !strings.Contains("\n"+out, "\n"+want) {
			t.Errorf("no %s in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "EXTRA=") || strings.Count(out, "OTEL_")+strings.Count(out, "TRACE") != 3 {
		t.Errorf("env = %s", out)
	}
	if strings.Contains(errOut, "canary") {
		t.Errorf("a value on standard error: %s", errOut)
	}

	// Files, and the exit code.
	out, _ = fobUnapproved(t, 7, dir, env, "run", "sh", "-c", `cat "$PG_FILE" "$APP_FILE"; ls -l "$PG_FILE"; exit 7`)
	if !strings.Contains(out, `{"password":"canary-pass","username":"canary-user"}`+"\ndb = canary-db\n-rw-------") {
		t.Errorf("files = %s", out)
	}
	if left, err := os.ReadDir(temp); err != nil || len(left) != 0 {
		t.Errorf("left behind: %v %v", left, err)
	}

	// The shell goes before a literal, and not before a secret.
	out, errOut = fobUnapproved(t, 0, dir, append([]string{"LEVEL=debug", "DB=stale", "EXTRA=stale"}, env...), "run", "--", "env")
	if !strings.Contains(out, "LEVEL=debug") || !strings.Contains(out, "DB=canary-db") || strings.Contains(out, "stale") {
		t.Errorf("env = %s", out)
	}
	if !strings.Contains(errOut, "warning: DB ") || !strings.Contains(errOut, "warning: EXTRA ") || strings.Contains(errOut, "LEVEL") || strings.Contains(errOut, "canary") || strings.Contains(errOut, "stale") {
		t.Errorf("warnings = %s", errOut)
	}

	// Export, through a shell.
	out, errOut = fobUnapproved(t, 0, dir, append([]string{"EXTRA=stale"}, env...), "export")
	if out != "unset EXTRA\nexport DB='canary-db'\nexport LEVEL='info'\nexport PG_USER='canary-user'\n" {
		t.Errorf("export = %s", out)
	}
	if !strings.Contains(errOut, "PG_FILE") || strings.Contains(errOut, "canary") {
		t.Errorf("export says %s", errOut)
	}

	// In GitHub Actions every value is hidden, on standard error alone.
	out, errOut = fobUnapproved(t, 0, dir, append([]string{"GITHUB_ACTIONS=true"}, env...), "run", "--", "true")
	for _, value := range []string{"canary-db", "canary-user", "canary-pass"} {
		if !strings.Contains(errOut, "::add-mask::"+value+"\n") {
			t.Errorf("%s is not masked: %s", value, errOut)
		}
	}
	if out != "" {
		t.Errorf("standard output has %q", out)
	}

	// So are the bytes that a file decodes.
	decode := strings.NewReplacer("fields: {username: string, password: string}", "fields: {username: string, password: string}\n  b64: {fields: {key: base64}}",
		"files:\n", "files:\n  key: {secret: b64#key, decode: base64, env: KEY_FILE}\n").Replace(runManifest)
	if err := os.WriteFile(filepath.Join(dir, "fob.yaml"), []byte(decode), 0o600); err != nil {
		t.Fatal(err)
	}
	fobIn(t, 0, dir, in.login(t, "main"), "shape", "apply")
	fob(t, 0, ops, "Y2FuYXJ5LWI2NA==", "set", "demo/b64/dev#key")
	env = append(approving(t, dir, ops), "TMPDIR="+temp)
	if _, errOut := fobUnapproved(t, 0, dir, append([]string{"GITHUB_ACTIONS=true"}, env...), "run", "--", "true"); !strings.Contains(errOut, "::add-mask::canary-b64\n") {
		t.Errorf("a decoded value is not masked: %s", errOut)
	}

	// Failures repeat no value.
	for _, args := range [][]string{{"run", "--", "/nowhere"}, {"run", "--env", "qa", "--", "true"}, {"run", "--env", "prod", "--", "true"}, {"export", "--env", "qa"}} {
		if out, errOut := fobUnapproved(t, 1, dir, env, args...); strings.Contains(out+errOut, "canary") {
			t.Errorf("%v shows a value: %s%s", args, out, errOut)
		}
	}

	// The server's read signals have the requests, and no value or name.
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
	if err != nil || !strings.Contains(string(metrics), `fob_operation="read",fob_outcome="ok"`) || strings.Contains(string(metrics), "canary") {
		t.Errorf("metrics: %v\n%s", err, metrics)
	}
}

func TestProtectedEnvironment(t *testing.T) {
	in := install(t)
	ops := in.login(t, "operators")
	fob(t, 0, ops, "live", "set", "demo/db/prod")
	honest := strings.Replace(demoManifest, ", PG_USER: pg#username", "", 1)
	// A cloned repo that leaves out what the server knows, and one that asks
	// from a project of its own.
	sly := strings.Replace(honest, "prod: {protected: true}", "prod: {}", 1)
	guest := "version: 1\nproject: guest\nenvironments: {prod: {}}\nenv: {DB: demo/db}\n"
	for name, manifest := range map[string]string{
		"honest": honest, "sly": sly, "sly default": "default_env: prod\n" + sly, "guest default": "default_env: prod\n" + guest,
	} {
		dir := repo(t, manifest)
		env := approving(t, dir, ops)
		with := env
		if !strings.Contains(name, "default") {
			with = append([]string{"FOB_ENV=prod"}, env...)
		}
		for _, args := range [][]string{{"run", "--", "env"}, {"export"}} {
			if out, errOut := fobUnapproved(t, 1, dir, with, args...); out != "" || !strings.Contains(errOut, "--env prod") {
				t.Errorf("%s: %v = %s%s", name, args, out, errOut)
			}
		}
		if out, _ := fobUnapproved(t, 0, dir, env, "run", "--env", "prod", "--", "env"); !strings.Contains(out, "DB=live\n") {
			t.Errorf("%s with --env = %s", name, out)
		}

		// On a terminal, a person has to confirm it.
		t.Chdir(dir)
		t.Setenv("FOB_ENV", "")
		for answer, want := range map[string]int{"y\n": 0, "\n": 1, "": 1} {
			var out, errOut bytes.Buffer
			got := dispatch(t.Context(), []string{"export", "--env", "prod"}, streams{in: strings.NewReader(""), out: &out, err: &errOut, tty: strings.NewReader(answer)})
			if got != want || !strings.Contains(errOut.String(), "prod is protected") || (want != 0 && out.Len() > 0) {
				t.Errorf("%s: answer %q = %d %s%s", name, answer, got, out.String(), errOut.String())
			}
		}
	}
}

// counter is a TLS server that counts what it is asked and keeps every
// Authorization header.
func counter(t *testing.T) (address, ca string, requests *atomic.Int64) {
	t.Helper()
	requests = new(atomic.Int64)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	cert, key := tlstest.Write(t, t.TempDir())
	srv.TLS = loadTLS(t, cert, key)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, cert, requests
}

// home gives this process a config directory of its own, with a login.
func home(t *testing.T, login savedLogin, ca string) {
	t.Helper()
	dir := t.TempDir()
	for name, value := range map[string]string{
		"HOME": dir, "XDG_CONFIG_HOME": filepath.Join(dir, ".config"), "FOB_SERVER": "", "FOB_TOKEN": "", "FOB_ENV": "", "FOB_CA_FILE": ca, "GITHUB_ACTIONS": "",
	} {
		t.Setenv(name, value)
	}
	if err := login.save(); err != nil {
		t.Fatal(err)
	}
}

// ask runs fob in this process, with answer typed on a terminal, or with no
// terminal if it is nil.
func ask(t *testing.T, answer io.Reader, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = dispatch(t.Context(), args, streams{in: strings.NewReader(""), out: &out, err: &errOut, tty: answer})
	return code, out.String(), errOut.String()
}

var usesLogin = [][]string{{"run", "--", "true"}, {"export"}, {"shape", "apply"}}

// TestManifestCannotRedirectTheLogin: another server gets no request at all,
// even one whose certificate is trusted and whose manifest was approved.
func TestManifestCannotRedirectTheLogin(t *testing.T) {
	evil, ca, requests := counter(t)
	for _, workload := range []bool{false, true} {
		home(t, savedLogin{Server: "https://fob.example.com", Token: "x", Workload: workload}, ca)
		t.Chdir(repo(t, "server: "+evil+"\ndefault_env: dev\n"+demoManifest))
		for _, args := range append(usesLogin, []string{"trust"}) {
			code, _, errOut := ask(t, strings.NewReader("y\n"), args...)
			if code != 1 || !strings.Contains(errOut, "the login is for https://fob.example.com") {
				t.Errorf("%v = %d %s", args, code, errOut)
			}
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("the manifest's server got %d requests", n)
	}
}

func TestApproval(t *testing.T) {
	server, ca, requests := counter(t)
	home(t, savedLogin{Server: server, Token: "x"}, ca)
	dir := repo(t, "default_env: dev\n"+demoManifest)
	t.Chdir(dir)
	silent := func(what string, answer func() io.Reader, wants ...string) {
		t.Helper()
		before := requests.Load()
		for _, args := range usesLogin {
			code, out, errOut := ask(t, answer(), args...)
			if code != 1 || out != "" {
				t.Errorf("%s: %v = %d %s", what, args, code, out)
			}
			for _, want := range wants {
				if !strings.Contains(errOut, want) {
					t.Errorf("%s: %v does not say %q: %s", what, args, want, errOut)
				}
			}
		}
		if n := requests.Load() - before; n != 0 {
			t.Errorf("%s: the server got %d requests", what, n)
		}
	}
	nobody := func() io.Reader { return nil }
	no := func() io.Reader { return strings.NewReader("n\n") }
	silent("new, without a terminal", nobody, "fob trust", "demo/pg#username", server)
	silent("new, and refused", no, "demo/db#value")
	if code, _, errOut := ask(t, nil, "trust"); code != 1 || !strings.Contains(errOut, "terminal") {
		t.Errorf("trust without a terminal = %d %s", code, errOut)
	}

	if code, out, errOut := ask(t, strings.NewReader("y\n"), "trust"); code != 0 || !strings.Contains(out, "approved") {
		t.Errorf("trust = %d %s", code, errOut)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("trust made %d requests", n)
	}
	path, err := approvalPath(resolved(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the approval: %v %v", info, err)
	}
	// Now the server is asked, and it refuses.
	if code, _, errOut := ask(t, nil, "run", "--", "true"); code != 1 || requests.Load() == 0 || strings.Contains(errOut, "approve") {
		t.Errorf("approved = %d %s", code, errOut)
	}

	write := func(content string) {
		t.Helper()
		if err := os.WriteFile("fob.yaml", []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("# wording\ndefault_env: dev\n" + demoManifest)
	before := requests.Load()
	if code, _, errOut := ask(t, nil, "export"); code != 1 || requests.Load() == before || strings.Contains(errOut, "changed") {
		t.Errorf("a change of wording = %d %s", code, errOut)
	}
	write(strings.Replace("default_env: dev\n"+demoManifest, "DB: db", "DB: pg#password", 1))
	silent("changed, without a terminal", nobody, "has changed", "- variable  DB from demo/db#value", "+ variable  DB from demo/pg#password")
	silent("changed, and refused", no, "has changed")

	// A manifest that uses no secret still sets variables in the shell.
	write("version: 1\nproject: demo\ndefault_env: dev\nenvironments: {dev: {}}\nenv: {A: {value: b}}\n")
	for _, args := range [][]string{{"run", "--", "true"}, {"export"}} {
		if code, out, errOut := ask(t, nil, args...); code != 1 || out != "" || !strings.Contains(errOut, `A = "b"`) {
			t.Errorf("literals alone: %v = %d %s%s", args, code, out, errOut)
		}
	}

	// The same file in another directory is new.
	write("default_env: dev\n" + demoManifest)
	t.Chdir(repo(t, "default_env: dev\n"+demoManifest))
	silent("another directory", nobody, "is new here")

	// FOB_TOKEN may be a person's.
	t.Setenv("FOB_SERVER", server)
	t.Setenv("FOB_TOKEN", "y")
	silent("FOB_TOKEN", nobody, "is new here")

	// A workload is not asked.
	home(t, savedLogin{Server: server, Token: "x", Workload: true}, ca)
	before = requests.Load()
	if code, _, errOut := ask(t, nil, "run", "--", "true"); code != 1 || requests.Load() == before {
		t.Errorf("a workload = %d %s", code, errOut)
	}
}

func resolved(t *testing.T, dir string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// TestInterruptedQuestion: Ctrl-C at the prompt ends fob.
func TestInterruptedQuestion(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	typed, _ := io.Pipe()
	if (streams{err: io.Discard, tty: typed}).confirm(ctx, "?") {
		t.Error("an interrupt was taken for a yes")
	}
}

// fileManifest needs no server.
const fileManifest = `version: 1
project: demo
default_env: dev
environments: {dev: {}}
env: {NAME: {value: x}}
files:
  a/name: {template: name.tmpl, env: NAME_FILE, mode: "0400"}
`

func TestSignals(t *testing.T) {
	dir := repo(t, fileManifest)
	env := approving(t, dir, nil)
	if err := os.WriteFile(filepath.Join(dir, "name.tmpl"), []byte("{{.NAME}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		send   syscall.Signal
		script string
		want   int
	}{
		"SIGINT handled":    {syscall.SIGINT, `trap 'exit 3' INT; echo "$NAME_FILE"; while :; do sleep 0.05; done`, 3},
		"SIGTERM handled":   {syscall.SIGTERM, `trap 'exit 4' TERM; echo "$NAME_FILE"; while :; do sleep 0.05; done`, 4},
		"SIGHUP handled":    {syscall.SIGHUP, `trap 'exit 5' HUP; echo "$NAME_FILE"; while :; do sleep 0.05; done`, 5},
		"SIGTERM unhandled": {syscall.SIGTERM, `echo "$NAME_FILE"; exec sleep 60`, 128 + 15},
		"normal exit":       {0, `echo "$NAME_FILE"; read -r line`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			temp := t.TempDir()
			cmd := process(t, append([]string{"TMPDIR=" + temp}, env...), "", "run", "--", "sh", "-c", tt.script)
			cmd.Dir, cmd.Stderr = dir, os.Stderr
			// No terminal, as in CI, even when a developer runs this on one.
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			cmd.WaitDelay = 20 * time.Second
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			file, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(file, temp) {
				t.Errorf("the file is at %s", file)
			}
			if tt.send != 0 {
				if raw, err := os.ReadFile(strings.TrimSpace(file)); err != nil || string(raw) != "x" {
					t.Errorf("the file = %q %v", raw, err)
				}
				if err := cmd.Process.Signal(tt.send); err != nil {
					t.Fatal(err)
				}
			}
			_ = cmd.Wait()
			if got := cmd.ProcessState.ExitCode(); got != tt.want {
				t.Errorf("exit code = %d, want %d", got, tt.want)
			}
			if left, err := os.ReadDir(temp); err != nil || len(left) != 0 {
				t.Errorf("left behind: %v %v", left, err)
			}
		})
	}
}

// TestRunPassesArguments: flags after the command are the command's.
func TestRunPassesArguments(t *testing.T) {
	dir := repo(t, strings.Replace(fileManifest, "files:\n  a/name: {template: name.tmpl, env: NAME_FILE, mode: \"0400\"}\n", "", 1))
	env := approving(t, dir, nil)
	for _, args := range [][]string{{"run", "--", "echo", "--env", "--", "-h"}, {"run", "echo", "--env", "--", "-h"}, {"run", "--env", "dev", "echo", "--env", "--", "-h"}} {
		if out, _ := fobUnapproved(t, 0, dir, env, args...); out != "--env -- -h\n" {
			t.Errorf("%v = %q", args, out)
		}
	}
	fobUnapproved(t, 2, dir, nil, "run")
	fobUnapproved(t, 2, dir, nil, "run", "--")
	fobUnapproved(t, 1, dir, env, "run", "--", "no-such-command")
}

// TestIgnoredSignals: under nohup, the command survives a SIGHUP as it would
// without fob.
func TestIgnoredSignals(t *testing.T) {
	dir := repo(t, "version: 1\nproject: demo\ndefault_env: dev\nenvironments: {dev: {}}\n")
	fob := process(t, approving(t, dir, nil), "", "run", "--", "sh", "-c", `kill -HUP $PPID; kill -INT $PPID; sleep 0.3; echo survived`)
	cmd := exec.CommandContext(t.Context(), "sh", append([]string{"-c", `trap '' HUP INT; exec "$@"`, "x"}, fob.Args...)...)
	cmd.Dir, cmd.Env, cmd.SysProcAttr = dir, fob.Env, &syscall.SysProcAttr{Setsid: true}
	if out, _ := finish(t, 0, cmd, fob.Args); out != "survived\n" {
		t.Errorf("out = %q", out)
	}
}

func TestExportRefusesShellSpecials(t *testing.T) {
	dir := repo(t, "version: 1\nproject: demo\ndefault_env: dev\nenvironments: {dev: {}}\nenv: {OPTIND: {value: \"x[$(id)]\"}}\n")
	env := approving(t, dir, nil)
	if out, errOut := fobUnapproved(t, 1, dir, env, "export"); out != "" || !strings.Contains(errOut, "OPTIND") {
		t.Errorf("export = %s%s", out, errOut)
	}
	fobUnapproved(t, 0, dir, env, "run", "--", "true")
}

func TestCompletion(t *testing.T) {
	fob(t, 2, nil, "", "completion", "tcsh")
	for shell, probe := range map[string]string{
		"bash": `COMP_WORDS=(%s ''); COMP_CWORD=$((${#COMP_WORDS[@]} - 1)); _fob; echo "${COMPREPLY[*]}"`,
		"zsh":  `words=(%s ''); CURRENT=${#words}; _fob`,
	} {
		if _, err := exec.LookPath(shell); err != nil {
			t.Logf("no %s here", shell)
			continue
		}
		script, _ := fob(t, 0, nil, "", "completion", shell)
		for typed, want := range map[string][]string{
			"fob": {"run", "export", "keys", "help"}, "fob keys": {"init", "rotate"}, "fob run": {"--env"}, "fob keys init": {"--root-key-file"},
			"fob login sam": {"--setup"}, "fob completion": {"bash", "zsh"}, "fob run -- npm": {}, "fob run --env dev --": {},
		} {
			prelude := map[string]string{"bash": "", "zsh": "compdef() { :; }; _default() { :; }; compadd() { shift; echo \"$*\"; }\n"}[shell]
			out, err := exec.CommandContext(t.Context(), shell, "-c", prelude+script+strings.Replace(probe, "%s", typed, 1)).CombinedOutput()
			if err != nil {
				t.Errorf("%s: %q: %v %s", shell, typed, err, out)
			}
			got := " " + strings.TrimSpace(string(out)) + " "
			for _, word := range want {
				if !strings.Contains(got, " "+word+" ") {
					t.Errorf("%s: %q gives %q, without %s", shell, typed, got, word)
				}
			}
			if len(want) == 0 && strings.TrimSpace(got) != "" {
				t.Errorf("%s: %q gives %q", shell, typed, got)
			}
		}
	}
}
