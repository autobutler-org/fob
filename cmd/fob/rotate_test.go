package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
)

func TestRotateCommand(t *testing.T) {
	in := install(t, "rotators:\n  demo/key/dev: {with: random}\n  demo/gone/dev: {with: external}\n")
	ops, main := in.login(t, "operators"), in.login(t, "main")
	fobIn(t, 0, repo(t, teamManifest), main, "shape", "apply")
	expect(t, 0, "demo/key/dev has a rotator and no interval", "doctor", "--config", in.config)
	expect(t, 0, "names demo/gone/dev, and no fob.yaml declares", "doctor", "--config", in.config)
	raw, err := os.ReadFile(in.config)
	if err != nil {
		t.Fatal(err)
	}
	spaces := filepath.Join(t.TempDir(), "spaces.yaml")
	if err := os.WriteFile(spaces, []byte(strings.Replace(string(raw), "{with: random}", "{with: digitalocean-spaces, region: nyc3, full_access: true, token: demo/token/dev}", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	expect(t, 1, "no token that may do this: store one", "doctor", "--config", spaces)
	fob(t, 0, ops, "hunter2", "set", "demo/key/dev")
	want := func(code int, text string, args ...string) {
		t.Helper()
		out, errOut := fob(t, code, ops, "", append([]string{"rotate"}, args...)...)
		if !strings.Contains(out+errOut, text) || strings.Contains(out+errOut, "hunter2") {
			t.Errorf("rotate %q =\n%s%s\nwant %q", args, out, errOut, text)
		}
	}
	want(2, "missing <address>")
	want(2, "whole secret", "demo/key/dev#value")
	want(2, "use one of", "--status", "--abort", "demo/key/dev")
	want(1, "there is no such rotation", "--status", "demo/key/dev")
	want(1, "under rotators", "demo/db/dev")
	want(0, "demo/key/dev rotation 1 is planned: version 1 is current", "demo/key/dev")
	want(1, "in progress", "demo/key/dev")
	want(0, "rotation 1 is planned", "--status", "key/dev", "--project", "demo")
	if _, errOut := fob(t, 1, ops, "x", "set", "demo/key/dev"); !strings.Contains(errOut, "fob rotate --abort") {
		t.Errorf("a write in between: %s", errOut)
	}
	want(0, "it was aborted, and version 1 is current. A server still has to remove", "--abort", "demo/key/dev")
	want(1, "there is no such rotation", "--abort", "demo/key/dev")
	want(0, `"reason": "aborted"`, "--status", "--json", "demo/key/dev")

	// Nobody wants to go back to a credential that is revoked.
	fob(t, 0, ops, "two", "set", "demo/key/dev")
	fob(t, 0, ops, "three", "set", "demo/key/dev")
	pool := dbtest.OpenPool(t, os.Getenv(db.DatabaseURLEnv))
	if _, err := pool.Exec(t.Context(), `UPDATE secret_versions SET state = 'revoked' WHERE version = 2`); err != nil {
		t.Fatal(err)
	}
	if out, _ := fob(t, 0, ops, "", "rollback", "demo/key/dev"); !strings.Contains(out, "content of version 1") {
		t.Errorf("rollback = %s", out)
	}
}

// TestDoctorOnPostgres follows docs/postgres.md, and then goes wrong in two ways.
func TestDoctorOnPostgres(t *testing.T) {
	app := dbtest.NewApplication(t, "fob_test_app_")
	in := install(t, "rotators:\n  demo/url/dev: {with: postgres, admin: demo/admin/dev, roles: ["+app.Roles[0]+", "+app.Roles[1]+"]}\n")
	fobIn(t, 0, repo(t, `version: 1
project: demo
environments: {dev: {}, prod: {protected: true}}
secrets:
  url: {rotate: 30d, fields: {url: url}}
  admin: {fields: {url: url}}
`), in.login(t, "main"), "shape", "apply")
	ops := in.login(t, "operators")
	doctor := func(code int, text string) {
		t.Helper()
		expect(t, code, "Postgres roles of demo/url/dev"+text, "doctor", "--config", in.config)
	}
	doctor(1, ": the secret is not set")
	fob(t, 0, ops, app.URL(app.Roles[0], dbtest.Password), "set", "demo/url/dev#url")
	doctor(1, ": demo/admin/dev: the secret that admin names is not set")
	fob(t, 0, ops, app.URL(app.Rotator, dbtest.Password), "set", "demo/admin/dev#url")
	doctor(0, "\n")
	if _, err := app.Superuser.Exec(t.Context(), "REVOKE "+app.Roles[1]+" FROM "+app.Rotator); err != nil {
		t.Fatal(err)
	}
	doctor(1, `: run this as an administrator of that Postgres: GRANT "`+app.Roles[1]+`" TO "`+app.Rotator+`" WITH ADMIN OPTION`)
	fob(t, 0, ops, strings.Replace(app.URL(app.Roles[0], dbtest.Password), "/"+app.Database+"?", "/fob?", 1), "set", "demo/url/dev#url")
	doctor(1, ": this database holds a Fob store, and Fob does not rotate its own credential")
}

func TestDescribeRotation(t *testing.T) {
	for want, r := range map[string]client.Rotation{
		"version 1 is current until version 2 is known to work. It failed 3 times, and is tried again at T": {State: "created", Old: 1, New: 2, Failures: 3, NextAt: "T"},
		"version 2 is current, and version 1 works until a backup has the new one":                          {State: "published", Old: 1, New: 2},
		"version 2 is current, and version 1 works until T":                                                 {State: "draining", Old: 1, New: 2, DrainUntil: "T"},
		"version 2 is current, and version 1 works until T. It waits because something is still connected with the credential that it has to change or disable: restart whatever that is. It failed 2 times, and is tried again at U": {State: "draining", Reason: "in-use", Old: 1, New: 2, DrainUntil: "T", Failures: 2, NextAt: "U"},
		"version 2 is current, and version 1 is being revoked":                                                           {State: "draining", Old: 1, New: 2, Revoking: true},
		"version 2 is current, and version 1 was revoked at T":                                                           {State: "done", Old: 1, New: 2, FinishedAt: "T"},
		`it did not get past "created", and version 1 is current`:                                                        {State: "failed", Reason: "created", Old: 1, New: 2, FinishedAt: "T"},
		"it was aborted, and version 1 is current. A server still has to remove the new credential, which works until T": {State: "failed", Reason: "aborted", Old: 1, New: 2, DrainUntil: "T"},
		"this fob does not know that state, so get a newer one":                                                          {State: "later"},
	} {
		if got := describeRotation(r); got != want {
			t.Errorf("%+v = %q\nwant %q", r, got, want)
		}
	}
}
