package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const renderManifest = `version: 1
project: demo
environments: {dev: {}, prod: {protected: true}}
secrets: {db: {}}
env: {DB: db}
files: {app.toml: {template: app.tmpl}}
render: {kubernetes: "deploy/{env}/secret.yaml", systemd: "deploy/{env}/fob.conf"}
`

func TestRenderCommand(t *testing.T) {
	dir := repo(t, renderManifest)
	write(t, dir, "app.tmpl", "db = {{ .DB }}\n")
	// There is no server and no login here.
	run := func(code int, args ...string) (string, string) {
		t.Helper()
		return fobUnapproved(t, code, dir, nil, append([]string{"render"}, args...)...)
	}
	secret := filepath.Join(dir, "deploy/prod/secret.yaml")

	if _, errOut := run(1, "--check"); !strings.Contains(errOut, "deploy/prod/secret.yaml is missing") || !strings.Contains(errOut, "`fob render`") {
		t.Errorf("--check of nothing: %s", errOut)
	}
	if _, err := os.Stat(secret); err == nil {
		t.Error("--check wrote a file")
	}
	if out, _ := run(0, "--env", "prod"); out != "deploy/prod/secret.yaml\ndeploy/prod/fob.conf\n" {
		t.Errorf("render --env prod = %q", out)
	}
	run(0, "--check", "--env", "prod")
	run(1, "--check")
	run(0)
	run(0, "--check")
	run(1, "--env", "nowhere")

	// Any change of the manifest or of a template needs a new render.
	write(t, dir, "fob.yaml", renderManifest+"# a comment\n")
	if _, errOut := run(1, "--check"); !strings.Contains(errOut, "is out of date") {
		t.Errorf("--check after a change: %s", errOut)
	}
	run(0)
	write(t, dir, "app.tmpl", "url = {{ .DB }}\n")
	run(1, "--check")
	run(0)
	run(0, "--check")

	// A file by hand stays, and so does everything else in that run.
	write(t, dir, "deploy/prod/secret.yaml", "by: hand\n")
	write(t, dir, "fob.yaml", renderManifest)
	if _, errOut := run(1); !strings.Contains(errOut, "deploy/prod/secret.yaml") {
		t.Errorf("a file by hand: %s", errOut)
	}
	if got, err := os.ReadFile(secret); err != nil || string(got) != "by: hand\n" {
		t.Errorf("the file by hand is now %q, %v", got, err)
	}
	run(1, "--check")

	// Nothing is written through a link to somewhere else.
	elsewhere := t.TempDir()
	if err := os.RemoveAll(filepath.Join(dir, "deploy")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, "deploy")); err != nil {
		t.Fatal(err)
	}
	run(1)
	if left, err := os.ReadDir(elsewhere); err != nil || len(left) > 0 {
		t.Errorf("wrote %v through a link, %v", left, err)
	}
}
