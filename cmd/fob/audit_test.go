package main

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/store"
)

func TestAudit(t *testing.T) {
	in := install(t)
	operator := in.login(t, "operators")
	fob(t, 0, operator, "marker value", "set", "demo/db/prod")
	fob(t, 0, operator, "", "get", "demo/db/prod")
	fob(t, 1, in.login(t, "developers"), "", "get", "demo/db/prod")

	out, _ := fob(t, 0, nil, "", "audit", "--config", in.config, "--json")
	var entries []store.Entry
	if err := json.Unmarshal([]byte(out), &entries); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	var read, denied, issued bool
	for _, e := range entries {
		read = read || e.Action == "read" && e.Result == "ok" && e.Version == 1 && e.Role == "operators" && e.Secret == "db"
		denied = denied || e.Action == "read" && e.Result == "denied" && e.Role == "developers"
		issued = issued || e.Action == "session.issue" && e.Subject == "operator" && e.Role == "developers"
	}
	if !read || !denied || !issued || strings.Contains(out, "marker value") {
		t.Errorf("read %v, denied %v, issued %v in:\n%s", read, denied, issued, out)
	}

	expect(t, 0, "demo/db/prod", "audit", "--config", in.config)
	expect(t, 0, "audit.read", "audit", "--config", in.config, "--limit", "2") // the last command's own entry
	expect(t, 2, "at least 1", "audit", "--config", in.config, "--limit", "0")
	expect(t, 0, "as Fob wrote it", "audit", "--config", in.config, "--verify")
	expect(t, 0, `"unsealed"`, "audit", "--config", in.config, "--verify", "--json")

	pool := dbtest.OpenPool(t, os.Getenv(db.DatabaseURLEnv))
	if _, err := pool.Exec(t.Context(), `ALTER TABLE audit_entries DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `UPDATE audit_entries SET role = 'nobody' WHERE id = (SELECT min(id) FROM audit_entries)`); err != nil {
		t.Fatal(err)
	}
	expect(t, 1, "was changed", "audit", "--config", in.config, "--verify")
	expect(t, 0, "CHANGED", "audit", "--config", in.config)
	expect(t, 0, "fault (tampered)", "audit", "--config", in.config)
}

func TestServersOwnRole(t *testing.T) {
	in := install(t)
	owner := os.Getenv(db.DatabaseURLEnv)
	pool := dbtest.OpenPool(t, owner)
	u, err := url.Parse(owner)
	if err != nil {
		t.Fatal(err)
	}
	role := "c" + u.Query().Get("search_path")
	expect(t, 1, "create it first", "migrate", "--server-role", role)
	if _, err := pool.Exec(t.Context(), `CREATE ROLE `+role+` LOGIN PASSWORD 'x'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// t's own context has ended by now.
		if _, err := pool.Exec(context.Background(), `DROP OWNED BY `+role+`; DROP ROLE `+role); err != nil {
			t.Error(err)
		}
	})
	expect(t, 0, "can run a server", "migrate", "--server-role", role)
	const note = "could change the audit log"
	expect(t, 0, note, "doctor", "--config", in.config)
	u.User = url.UserPassword(role, "x")
	if err := os.WriteFile(filepath.Join(filepath.Dir(in.config), "database-url"), []byte(u.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := transcript(t.Context(), "doctor", "--config", in.config); strings.Contains(got, note) || !strings.Contains(got, "\nexit 0") {
		t.Errorf("doctor with a role of its own:\n%s", got)
	}
}
