package main

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
)

func TestDoctorComparesServers(t *testing.T) {
	in := install(t)
	pool := dbtest.OpenPool(t, os.Getenv(db.DatabaseURLEnv))
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	doctor := func(code int, want ...string) {
		t.Helper()
		out := transcript(t.Context(), "doctor", "--config", in.config)
		if !strings.Contains(out, "\nexit "+string(rune('0'+code))+"\n") {
			t.Errorf("doctor, want exit %d:\n%s", code, out)
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("doctor does not say %q:\n%s", w, out)
			}
		}
	}
	doctor(0, "ok    servers run one version", "ok    servers have one config", "ok    connections to the database", "ok    clock", "ok    keys in the store")

	exec(`INSERT INTO servers (id, version, config) VALUES ('other', 'v0.0.1', 'another')`)
	doctor(1, "FAIL  servers run one version: they have different versions", "v0.0.1 on 1", "restart those", "FAIL  servers have one config", "the same config file")
	exec(`DELETE FROM servers WHERE id = 'other'`)

	exec(`CREATE TABLE orders ()`)
	doctor(0, "the table orders", "a database server of its own")
	exec(`DROP TABLE orders`)

	exec(`UPDATE store SET wrapped_session_key = NULL`)
	doctor(1, "FAIL  keys in the store", "fob keys init")

	exec(`INSERT INTO schema_migrations (version) VALUES (999)`)
	exec(`UPDATE schema_support SET oldest_server = 999`)
	doctor(1, "FAIL  schema", "upgrade fob")
	expect(t, 1, "upgrade fob", "serve", "--config", in.config)
	exec(`DELETE FROM schema_migrations WHERE version >= 9`)
	doctor(1, "FAIL  schema", "fob migrate")
	expect(t, 1, "fob migrate", "serve", "--config", in.config)
}

func TestRoomForServers(t *testing.T) {
	databaseURL := dbtest.URL(t)
	pool := dbtest.OpenPool(t, databaseURL)
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	role := "limited" + u.Query().Get("search_path")
	if _, err := pool.Exec(t.Context(), `CREATE ROLE `+role+` LOGIN PASSWORD 'x' CONNECTION LIMIT 7`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DROP ROLE `+role) })
	before, err := db.RoomForServers(t.Context(), pool)
	if err != nil || before < 8 {
		t.Fatalf("room = %d, %v", before, err)
	}
	u.User = url.UserPassword(role, "x")
	if room, err := db.RoomForServers(t.Context(), dbtest.OpenPool(t, u.String())); err != nil || room != 7 {
		t.Errorf("room of a role with a limit = %d, %v; want 7", room, err)
	}
}

func TestDoctorRules(t *testing.T) {
	now := time.Now()
	clock := func(off time.Duration) error {
		return checkClock(t.Context(), func(context.Context) (time.Time, error) { return time.Now().Add(off), nil })
	}
	for name, tt := range map[string]struct {
		err  error
		want string // empty for none
	}{
		"pool fits":              {checkPool(2, 10, 42), ""},
		"pool too large":         {checkPool(2, 10, 41), "set database.pool to 9 or less"},
		"pool cannot be smaller": {checkPool(4, 2, 25), "raise Postgres's max_connections"},
		"no server yet":          {checkPool(0, 10, 28), ""},
		"clock agrees":           {clock(4 * time.Second), ""},
		"clock behind":           {clock(time.Minute), "it is 1m0s from the database's: turn on time synchronization"},
		"clock ahead":            {clock(-time.Minute), "1m0s"},
		"backup is recent":       {checkBackupAge(now.Add(-119*time.Minute), now), ""},
		"backup is old":          {checkBackupAge(now.Add(-26*time.Hour), now), "it is 26h0m0s old: look for"},
		"no backup":              {checkBackupAge(time.Time{}, now), "there is none yet"},
	} {
		if tt.want == "" && tt.err != nil || tt.want != "" && (tt.err == nil || !strings.Contains(tt.err.Error(), tt.want)) {
			t.Errorf("%s: %v, want %q", name, tt.err, tt.want)
		}
	}
}
