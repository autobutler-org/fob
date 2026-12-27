package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	test "github.com/autobutler-org/fob/internal/workload/workloadtest"
)

// write puts content at a path below dir.
func write(t *testing.T, dir, path, content string) {
	t.Helper()
	path = filepath.Join(dir, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	if out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

const checkManifest = `version: 1
project: demo
default_env: dev
environments: {dev: {}, prod: {protected: true}}
secrets:
  db: {owner: sam}
  pg: {fields: {username: string, password: string}}
  extra: {required: false}
env: {DB: db, PG_USER: pg#username, EXTRA: extra}
`

func TestCheckCommand(t *testing.T) {
	jobs, pods := test.RSA(t, "job"), test.RSA(t, "pod")
	in := install(t, workloadConfig(test.WriteJWKS(t, jobs), test.WriteJWKS(t, pods)))
	checker, ops, main := in.login(t, "developers"), in.login(t, "operators"), in.login(t, "main")
	dir := repo(t, checkManifest)
	git(t, dir, "init", "--quiet")
	fobIn(t, 0, dir, main, "shape", "apply")
	fob(t, 0, ops, "hunter2", "set", "demo/db/dev")

	// developers may only check prod, and nothing is set there.
	out, errOut := fobIn(t, 1, dir, checker, "check", "--env", "prod")
	for _, want := range []string{
		"demo cannot be deployed to prod: 2 problems\n",
		"demo/db/prod: unset\n    needed by: DB\n    owner:     sam\n    fix:       fob set demo/db/prod\n",
		"demo/pg/prod: unset\n    needed by: PG_USER\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("check = %s\nwithout %q", out, want)
		}
	}
	if strings.Contains(out, "extra") || !strings.Contains(errOut, "do not deploy") {
		t.Errorf("check = %s%s", out, errOut)
	}

	// All environments: a table, and no failure for what is unset.
	out, _ = fobIn(t, 0, dir, checker, "check", "--all-envs")
	if !strings.Contains(out, "SECRET  dev               prod\ndb      set               unset\nextra   unset (optional)  unset (optional)\n") {
		t.Errorf("check --all-envs = %s", out)
	}
	broken := repo(t, checkManifest+"mistake: 1\n")
	if _, errOut := fobIn(t, 1, broken, checker, "check", "--all-envs"); !strings.Contains(errOut, "fob.yaml:") {
		t.Errorf("a broken file: %s", errOut)
	}

	fob(t, 0, ops, "hunter2", "set", "demo/db/prod")
	fob(t, 0, ops, "sam", "set", "demo/pg/prod#username")
	if out, _ := fobIn(t, 1, dir, checker, "check", "--env", "prod"); !strings.Contains(out, "1 problem\n") || !strings.Contains(out, "no value for password") {
		t.Errorf("an incomplete secret = %s", out)
	}
	fob(t, 0, ops, "pw", "set", "demo/pg/prod#password")
	if out, _ := fobIn(t, 0, dir, checker, "check", "--env", "prod"); out != "demo can be deployed to prod\n" {
		t.Errorf("a full environment = %s", out)
	}

	// JSON, and no value in it.
	out, _ = fobIn(t, 0, dir, ops, "check", "--env", "prod", "--json")
	var got checked
	if err := json.Unmarshal([]byte(out), &got); err != nil || !got.OK || len(got.Reports) != 1 || len(got.Reports[0].Workloads) != 2 {
		t.Errorf("check --json = %s, %v", out, err)
	}
	if strings.Contains(out, "hunter2") {
		t.Error("check --json has a value")
	}

	// A workflow with a copy is a warning.
	write(t, dir, ".github/workflows/deploy.yml", "env:\n  DB: ${{ secrets.DB }}\n")
	if _, errOut := fobIn(t, 0, dir, checker, "check", "--env", "prod"); !strings.Contains(errOut, ".github/workflows/deploy.yml:2: secrets.DB") {
		t.Errorf("a copy on GitHub: %s", errOut)
	}

	// Another branch adds a secret. Only its own manifest needs it.
	branch := repo(t, strings.Replace(checkManifest, "  extra:", "  new: {}\n  extra:", 1))
	fobIn(t, 0, branch, checker, "shape", "apply")
	fobIn(t, 0, dir, checker, "check", "--env", "prod")
	if out, _ := fobIn(t, 1, branch, checker, "check", "--env", "prod"); !strings.Contains(out, "demo/new/prod: unset") {
		t.Errorf("the branch itself = %s", out)
	}

	// A value that ends too soon.
	fob(t, 0, ops, "hunter2", "set", "demo/db/prod", "--expires", time.Now().UTC().AddDate(0, 0, 2).Format(time.DateOnly))
	fobIn(t, 0, dir, checker, "check", "--env", "prod", "--within", "1h")
	if out, _ := fobIn(t, 1, dir, checker, "check", "--env", "prod"); !strings.Contains(out, "demo/db/prod: expires in ") || !strings.Contains(out, "--expires") {
		t.Errorf("an expiring value = %s", out)
	}

	// Mistakes in the call.
	for _, args := range [][]string{{"--env", "prod", "--all-envs"}, {"--within", "soon"}, {"more"}} {
		fobIn(t, 2, dir, checker, append([]string{"check"}, args...)...)
	}
	fobIn(t, 1, dir, checker, "check", "--env", "nowhere")
}

// TestCheckAll is for a repo with more than one manifest, checked by a pod, whose
// login needs no approval.
func TestCheckAll(t *testing.T) {
	jobs, pods := test.RSA(t, "job"), test.RSA(t, "pod")
	in := install(t, workloadConfig(test.WriteJWKS(t, jobs), test.WriteJWKS(t, pods)))
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte(pods.Sign(t, test.Kubernetes("https://cluster.example.com", "demo", "app"))), 0o600); err != nil {
		t.Fatal(err)
	}
	pod := at(t.TempDir(), in.env)
	fob(t, 0, pod, "", "login", "--issuer", "cluster", "--role", "demo/workload/prod", "--token-file", token)

	dir := t.TempDir()
	if _, errOut := fobUnapproved(t, 1, dir, pod, "check", "--all", "--env", "prod"); !strings.Contains(errOut, "git repo") {
		t.Errorf("outside a repo: %s", errOut)
	}
	git(t, dir, "init", "--quiet")
	if _, errOut := fobUnapproved(t, 1, dir, pod, "check", "--all", "--env", "prod"); !strings.Contains(errOut, "git add") {
		t.Errorf("no manifest: %s", errOut)
	}
	const head = "version: 1\nproject: demo\n"
	write(t, dir, "fob.yaml", head+"environments: {prod: {}}\nsecrets: {db: {}}\nenv: {DB: db}\n")
	write(t, dir, "services/api/fob.yaml", head+"environments: {prod: {}}\nsecrets: {pg: {fields: {username: string, password: string}}}\nenv: {PG: pg#username}\n")
	write(t, dir, "services/laptop/fob.yaml", head+"environments: {dev: {}}\n")
	git(t, dir, "add", ".")
	write(t, dir, "untracked/fob.yaml", "not a manifest")
	sub := filepath.Join(dir, "services")
	out, errOut := fobUnapproved(t, 1, sub, pod, "check", "--all", "--env", "prod")
	if !strings.Contains(out, "demo/db/prod: unset") || !strings.Contains(out, "demo/pg/prod: unset") || !strings.Contains(errOut, "laptop/fob.yaml has no environment prod") {
		t.Errorf("check --all = %s%s", out, errOut)
	}
	fobUnapproved(t, 1, sub, pod, "check", "--all", "--env", "nowhere")
}
