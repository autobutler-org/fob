package store_test

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/store"
)

func TestOneServerClaimsTheBackup(t *testing.T) {
	first, root, databaseURL, pool := newStore(t)
	servers := []*store.Store{first, openStore(t, databaseURL, root), openStore(t, databaseURL, root)}
	claims := func() int64 {
		var got atomic.Int64
		var running sync.WaitGroup
		for _, s := range servers {
			running.Go(func() {
				claimed, err := s.ClaimBackup(t.Context())
				if err != nil {
					t.Error(err)
				}
				if claimed {
					got.Add(1)
				}
			})
		}
		running.Wait()
		return got.Load()
	}
	want := func(n int64, when string) {
		t.Helper()
		if got := claims(); got != n {
			t.Errorf("%s: %d servers claimed the backup, want %d", when, got, n)
		}
	}
	want(1, "at first")
	want(0, "while it is made")
	exec(t, pool, `UPDATE jobs SET leased_until = now() WHERE name = 'backup'`)
	want(1, "after the lease of a server that died")
	taken := time.Now().Add(-30 * time.Minute).Truncate(time.Microsecond)
	if err := errors.Join(first.RecordBackup(t.Context(), taken), first.RecordBackup(t.Context(), taken.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	if at, err := first.LastBackup(t.Context()); err != nil || !at.Equal(taken) {
		t.Errorf("LastBackup = %v, %v; want the newer one, %v", at, err, taken)
	}
	exec(t, pool, `UPDATE jobs SET leased_until = now() WHERE name = 'backup'`)
	want(0, "half an hour after the last")
	exec(t, pool, `UPDATE jobs SET ran_at = now() - interval '1 hour' WHERE name = 'backup'`)
	want(1, "an hour after the last")

	// A server of the previous release might miss a table that a new one has.
	exec(t, pool, `UPDATE jobs SET ran_at = 'epoch', leased_until = 'epoch' WHERE name = 'backup'`)
	exec(t, pool, `INSERT INTO schema_migrations (version) VALUES (999)`)
	if claimed, err := first.ClaimBackup(t.Context()); claimed || !errors.Is(err, db.ErrSchemaNew) {
		t.Errorf("under a newer schema = %v, %v", claimed, err)
	}
	if err := first.Snapshot(t.Context(), func(store.Snapshot) error { return nil }); !errors.Is(err, db.ErrSchemaNew) {
		t.Errorf("Snapshot under a newer schema = %v", err)
	}
}

// TestSnapshotWaitsForAMigration checks that a snapshot is from after a
// migration that was running when it began.
func TestSnapshotWaitsForAMigration(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	migration, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = migration.Rollback(ctx) }()
	if _, err := migration.Exec(ctx, `LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE; UPDATE store SET rotation_paused = true`); err != nil {
		t.Fatal(err)
	}
	var paused bool
	done := make(chan error, 1)
	go func() {
		done <- s.Snapshot(ctx, func(snapshot store.Snapshot) error {
			return snapshot.Tx.QueryRow(ctx, `SELECT rotation_paused FROM store`).Scan(&paused)
		})
	}()
	pid := int32(migration.Conn().PgConn().PID())
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var waiting bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1::int = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the snapshot did not wait")
		}
	}
	if err := migration.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || !paused {
		t.Errorf("the snapshot does not see the migration: %v", err)
	}
}
