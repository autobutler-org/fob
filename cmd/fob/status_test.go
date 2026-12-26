package main

import (
	"strings"
	"testing"
)

const teamManifest = `version: 1
project: demo
default_env: dev
environments: {dev: {}, prod: {protected: true}, staging: {}}
secrets:
  db: {}
  key: {generate: random}
  old: {rotate: 30d}
  extra: {required: false}
  sentry:
    not_applicable: {dev: errors are not reported from laptops}
env: {DB: db, KEY: key, OLD: old, EXTRA: extra, SENTRY: sentry}
`

const teamRoles = `  team:
    allow:
      - {project: demo, env: [dev, previews], can: write}
      - {project: demo, env: [staging, prod], can: check}
      - {project: demo, shape: add}
`

func TestStatusCommand(t *testing.T) {
	in := install(t, teamRoles)
	team, ops, main := in.login(t, "team"), in.login(t, "operators"), in.login(t, "main")
	dir := repo(t, teamManifest)
	fobIn(t, 0, dir, main, "shape", "apply")
	fob(t, 0, team, "hunter2", "set", "demo/db/dev")
	out, _ := fobIn(t, 0, dir, team, "status")
	//nolint:dupword // a table repeats its states
	want := `demo

SECRET  dev               staging           prod
db      set               unset             unset
extra   unset (optional)  unset (optional)  unset (optional)
key     unset             unset             unset
old     unset             unset             unset
pg      retired
sentry  n/a               unset             unset

pg is retired: it can be read and not written, until 'fob shape prune' deletes it
sentry is n/a in dev: errors are not reported from laptops
`
	want = strings.Replace(want, "pg      retired\n", "", 1)
	if out != want {
		t.Errorf("status =\n%s\nwant\n%s", out, want)
	}
	if out, _ := fob(t, 0, team, "", "status", "--project", "demo", "--json"); !strings.Contains(out, `"staging": "unset"`) || strings.Contains(out, "hunter2") {
		t.Errorf("status --json = %s", out)
	}
	if _, errOut := fob(t, 2, team, "", "status"); !strings.Contains(errOut, "--project") {
		t.Errorf("no project: %s", errOut)
	}

	// Writing prod like dev warns the writer, and shows in their status only.
	if _, errOut := fob(t, 0, ops, "hunter2", "set", "demo/db/prod", "--expires", "2099-01-31"); !strings.Contains(errOut, "warning: this value is the same") {
		t.Errorf("a value from dev in prod: %s", errOut)
	}
	if out, _ := fob(t, 0, ops, "", "status", "--project", "demo"); !strings.Contains(out, "db has the same value in prod as in dev") {
		t.Errorf("status for a writer of prod = %s", out)
	}
	if out, _ := fob(t, 0, team, "", "status", "--project", "demo"); strings.Contains(out, "same value") {
		t.Errorf("status for others = %s", out)
	}

	// A rename.
	fob(t, 0, ops, "x", "set", "demo/old/prod")
	renamed := repo(t, strings.NewReplacer("  old: {", "  new: {renamed_from: old, ", "OLD: old", "NEW: new").Replace(teamManifest))
	if out, _ := fobIn(t, 0, renamed, team, "shape", "apply"); !strings.Contains(out, "added new (value)") || !strings.Contains(out, "new reads as old until the main branch applies the rename") {
		t.Errorf("a proposed rename = %s", out)
	}
	if out, _ := fobIn(t, 0, renamed, team, "status"); !strings.Contains(out, "1 secret not on main yet") {
		t.Errorf("status of a branch = %s", out)
	}
	if out, _ := fobIn(t, 0, renamed, main, "shape", "apply"); !strings.Contains(out, "renamed old to new") {
		t.Errorf("the rename = %s", out)
	}
	if out, _ := fobIn(t, 0, renamed, team, "status"); !strings.Contains(out, "old is an old name of new") {
		t.Errorf("status after a rename = %s", out)
	}
	// Branches from before and after the rename both run.
	for _, declared := range []string{"old: {}", "new: {renamed_from: old}"} {
		branch := repo(t, "version: 1\nproject: demo\nenvironments: {dev: {}, prod: {protected: true}}\nsecrets: {"+declared+"}\nenv: {KEY: "+declared[:3]+"}\n")
		if out, _ := fobIn(t, 0, branch, ops, "export", "--env", "prod"); out != "export KEY='x'\n" {
			t.Errorf("export with %s = %q", declared, out)
		}
	}
	if _, errOut := fob(t, 1, main, "", "shape", "prune", "--project", "demo"); !strings.Contains(errOut, "--yes") {
		t.Errorf("prune without a terminal: %s", errOut)
	}
	out, _ = fobIn(t, 0, renamed, main, "shape", "prune", "--yes")
	if !strings.Contains(out, "deleted pg") || !strings.Contains(out, "revoke") || !strings.Contains(out, "kept old: admin as operators read it in prod") {
		t.Errorf("prune = %s", out)
	}
	if out, _ := fobIn(t, 0, renamed, main, "shape", "prune", "--yes", "--json"); !strings.Contains(out, `"pruned": []`) || !strings.Contains(out, `"reader": "admin as operators"`) {
		t.Errorf("prune --json = %s", out)
	}
}

func TestEnvCommands(t *testing.T) {
	in := install(t, teamRoles)
	team, dev, main := in.login(t, "team"), in.login(t, "developers"), in.login(t, "main")
	dir := repo(t, teamManifest)
	fobIn(t, 0, dir, main, "shape", "apply")
	fob(t, 0, team, "hunter2", "set", "demo/db/dev")

	out, errOut := fobIn(t, 0, dir, team, "env", "create", "preview-1", "--ttl", "2d")
	if !strings.Contains(errOut, "preview-1 follows dev until ") || !strings.Contains(out, "SECRET  dev") || !strings.Contains(out, "preview-1\n") {
		t.Errorf("env create = %s%s", out, errOut)
	}
	fob(t, 0, team, "", "env", "create", "preview-2", "--project", "demo", "--from", "dev", "--copy")
	if out, _ := fob(t, 0, team, "", "get", "demo/db/preview-2"); out != "hunter2\n" {
		t.Errorf("a copied value = %q", out)
	}
	if out, _ := fob(t, 0, team, "", "get", "demo/key/preview-1"); len(out) != 44 {
		t.Errorf("a generated value has %d characters", len(out)-1)
	}
	fob(t, 1, dev, "", "get", "demo/db/preview-2")
	fob(t, 2, team, "", "env", "create", "preview-3", "--project", "demo")
	fob(t, 2, team, "", "env", "create", "preview-3", "--project", "demo", "--from", "dev", "--ttl", "soon")
	fob(t, 2, team, "", "env", "create", "qa", "--project", "demo", "--from", "dev")
	if _, errOut := fob(t, 1, team, "", "env", "create", "preview-1", "--project", "demo", "--from", "dev"); !strings.Contains(errOut, "already") {
		t.Errorf("the same name: %s", errOut)
	}
	out, _ = fobIn(t, 0, dir, team, "env", "ls")
	if lines := strings.Split(out, "\n"); len(lines) != 7 || !strings.HasPrefix(lines[0], "ENVIRONMENT") || !strings.Contains(out, "protected") || !strings.Contains(out, "preview of dev, until ") {
		t.Errorf("env ls = %s", out)
	}
	if out, _ := fobIn(t, 0, dir, team, "env", "ls", "--json"); !strings.Contains(out, `"from": "dev"`) {
		t.Errorf("env ls --json = %s", out)
	}
	if out, _ := fobIn(t, 0, dir, team, "env", "rm", "preview-2"); out != "demo: deleted preview-2 and its values\n" {
		t.Errorf("env rm = %q", out)
	}
	fobIn(t, 1, dir, team, "env", "rm", "dev")
	fob(t, 1, team, "", "get", "demo/db/preview-2")
}
