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

func TestDescribeRotation(t *testing.T) {
	for want, r := range map[string]client.Rotation{
		"version 1 is current until version 2 is known to work. It failed 3 times, and is tried again at T": {State: "created", Old: 1, New: 2, Failures: 3, NextAt: "T"},
		"version 2 is current, and version 1 works until a backup has the new one":                          {State: "published", Old: 1, New: 2},
		"version 2 is current, and version 1 works until T":                                                 {State: "draining", Old: 1, New: 2, DrainUntil: "T"},
		"version 2 is current, and version 1 is being revoked":                                              {State: "draining", Old: 1, New: 2, Revoking: true},
		"version 2 is current, and version 1 was revoked at T":                                              {State: "done", Old: 1, New: 2, FinishedAt: "T"},
		`it did not get past "created", and version 1 is current`:                                           {State: "failed", Reason: "created", Old: 1, New: 2, FinishedAt: "T"},
		"this fob does not know that state, so get a newer one":                                             {State: "later"},
	} {
		if got := describeRotation(r); got != want {
			t.Errorf("%+v = %q\nwant %q", r, got, want)
		}
	}
}
