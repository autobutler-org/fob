package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/store"
)

func TestRecordBackup(t *testing.T) {
	s, _, _, pool := newStore(t)
	taken := time.Now().Add(-30 * time.Minute).Truncate(time.Microsecond)
	if err := errors.Join(s.RecordBackup(t.Context(), taken), s.RecordBackup(t.Context(), taken.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	if at, err := s.LastBackup(t.Context()); err != nil || !at.Equal(taken) {
		t.Errorf("LastBackup = %v, %v; want the newer one, %v", at, err, taken)
	}

	// A server of the previous release might miss a table that a new one has.
	exec(t, pool, `UPDATE jobs SET ran_at = 'epoch'`)
	exec(t, pool, `INSERT INTO schema_migrations (version) VALUES (999)`)
	if _, ok, err := s.Claim(t.Context(), store.WorkBackup, time.Hour, time.Hour); ok || !errors.Is(err, db.ErrSchemaNew) {
		t.Errorf("under a newer schema = %v, %v", ok, err)
	}
	if err := s.Snapshot(t.Context(), func(store.Snapshot) error { return nil }); !errors.Is(err, db.ErrSchemaNew) {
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
