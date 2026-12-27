package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5"
)

// expect runs fob and checks its exit code and that its output holds want.
func expect(t *testing.T, code int, want string, args ...string) {
	t.Helper()
	got := transcript(t.Context(), args...)
	if !strings.Contains(got, "\nexit "+string(rune('0'+code))+"\n") || !strings.Contains(got, want) {
		t.Errorf("want exit %d and %q, got:\n%s", code, want, got)
	}
}

func TestDatabaseCommandsNeedAURL(t *testing.T) {
	t.Setenv(db.DatabaseURLEnv, "")
	expect(t, 1, db.DatabaseURLEnv, "migrate")
	expect(t, 1, db.DatabaseURLEnv, "keys", "init", "--root-key-file", "x")
	expect(t, 2, "missing --root-key-file", "keys", "init")
	expect(t, 2, "missing --root-key-file", "keys", "rotate")
	expect(t, 1, db.DatabaseURLEnv, "restore", "--identity", "x", "--root-key-file", "x", "x")
	expect(t, 2, "missing --identity", "restore", "x")
	expect(t, 2, "missing --root-key-file", "restore", "--identity", "x", "x")
	expect(t, 2, "missing <address>", "rotate")
	expect(t, 2, "--resume on its own", "rotate", "--resume", "app/key/prod")
	expect(t, 2, "missing --root-key-file", "keys", "new-session-key")
	expect(t, 2, "missing --new-root-key-file", "keys", "reroot", "--root-key-file", "x")
}

func TestKeysLifecycle(t *testing.T) {
	t.Setenv(db.DatabaseURLEnv, dbtest.URL(t))
	dir := t.TempDir()
	root, next, stray := filepath.Join(dir, "root.key"), filepath.Join(dir, "next.key"), filepath.Join(dir, "stray.key")

	expect(t, 1, "fob migrate", "keys", "init", "--root-key-file", root)
	expect(t, 0, "at version 10", "migrate")
	expect(t, 0, "Applied 0 migrations", "migrate")
	expect(t, 1, "fob keys init", "keys", "rotate", "--root-key-file", root)
	expect(t, 0, "Created the store", "keys", "init", "--root-key-file", root)
	expect(t, 0, "Nothing to do", "keys", "init", "--root-key-file", root)

	expect(t, 1, "different root key", "keys", "init", "--root-key-file", stray)
	if _, err := os.Stat(stray); !os.IsNotExist(err) {
		t.Errorf("init left a root key that opens nothing: %v", err)
	}
	expect(t, 0, "Replaced the key-encryption key", "keys", "rotate", "--root-key-file", root)

	reroot := []string{"keys", "reroot", "--root-key-file", root, "--new-root-key-file", next}
	expect(t, 1, "no server can hold it yet", append(reroot, "--servers-have-both")...)
	if _, err := os.Stat(next); !os.IsNotExist(err) {
		t.Errorf("reroot --servers-have-both wrote a key no server has: %v", err)
	}
	expect(t, 0, "The store is unchanged", reroot...)
	expect(t, 0, "rewrapped 0", "keys", "rotate", "--root-key-file", root)
	expect(t, 0, "under the new root key", append(reroot, "--servers-have-both")...)
	expect(t, 0, "already under the new root key", append(reroot, "--servers-have-both")...)
	expect(t, 1, "different root key", "keys", "rotate", "--root-key-file", root)
	expect(t, 0, "rewrapped 0", "keys", "rotate", "--root-key-file", next)

	expect(t, 1, "different root key", "keys", "new-session-key", "--root-key-file", root)
	expect(t, 0, "ended 0 sessions", "keys", "new-session-key", "--root-key-file", next)

	if err := os.Chmod(next, 0o644); err != nil {
		t.Fatal(err)
	}
	expect(t, 1, "chmod 600", "keys", "rotate", "--root-key-file", next)
}

// TestKilledPartway kills a real fob process while it waits, mid-transaction,
// for a row this test has locked.
func TestKilledPartway(t *testing.T) {
	tests := []struct {
		name  string
		block string // locks what the command changes last
		args  []string
	}{
		{"rotate", `SELECT 1 FROM secret_versions WHERE version = 2 FOR UPDATE`, []string{"keys", "rotate", "--root-key-file", "old"}},
		{"reroot", `SELECT 1 FROM store FOR SHARE`, []string{"keys", "reroot", "--root-key-file", "old", "--new-root-key-file", "new", "--servers-have-both"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			databaseURL, dir := dbtest.Migrated(t), t.TempDir()
			t.Setenv(db.DatabaseURLEnv, databaseURL)
			var roots []envelope.RootKey
			for _, name := range []string{"old", "new"} {
				root, err := envelope.CreateRootKey(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				roots = append(roots, root)
			}
			pool := dbtest.OpenPool(t, databaseURL)
			if _, err := store.Init(ctx, pool, roots[0]); err != nil {
				t.Fatal(err)
			}
			s, err := store.Open(ctx, pool, roots...)
			if err != nil {
				t.Fatal(err)
			}
			a := store.Address{Project: "p", Secret: "s", Environment: "dev"}
			declared := shape.Shape{Environments: map[string]shape.Environment{"dev": {}}, Secrets: map[string]shape.Secret{"s": {}}}
			if _, err := s.ApplyShape(ctx, "p", declared.Normalize(), "", true); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				if _, err := s.Put(ctx, a, map[string]redact.Value{"value": redact.New([]byte("x"))}, time.Time{}, store.AnyVersion); err != nil {
					t.Fatal(err)
				}
			}
			readAll := func() {
				t.Helper()
				for n := int64(1); n <= 3; n++ {
					if _, err := s.GetVersion(ctx, a, n); err != nil {
						t.Errorf("version %d: %v", n, err)
					}
				}
			}

			blocker, err := pgx.Connect(ctx, databaseURL)
			if err != nil {
				t.Fatal(err)
			}
			defer blocker.Close(context.WithoutCancel(ctx))
			if _, err := blocker.Exec(ctx, "BEGIN; "+tt.block); err != nil {
				t.Fatal(err)
			}
			command := func() *exec.Cmd {
				cmd := exec.CommandContext(ctx, os.Args[0], tt.args...)
				cmd.Dir, cmd.Env = dir, append(os.Environ(), "FOB_TEST_AS_COMMAND=1")
				return cmd
			}
			victim := command()
			if err := victim.Start(); err != nil {
				t.Fatal(err)
			}
			pid := blocker.PgConn().PID()
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				var waiting bool
				if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1::int = ANY (pg_blocking_pids(pid)))`, int32(pid)).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the command never reached the locked row")
				}
			}
			readAll() // readers are not blocked
			if err := victim.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = victim.Wait()
			if _, err := blocker.Exec(ctx, "ROLLBACK"); err != nil {
				t.Fatal(err)
			}
			readAll()

			if out, err := command().CombinedOutput(); err != nil {
				t.Fatalf("running it again: %v\n%s", err, out)
			}
			readAll()
		})
	}
}
