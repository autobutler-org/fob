package db

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestEveryTableIsInTheBackupOrLeftOut fails when a migration adds a table and
// nobody decided whether a backup has it.
func TestEveryTableIsInTheBackupOrLeftOut(t *testing.T) {
	databaseURL := os.Getenv(DatabaseURLEnv)
	if databaseURL == "" {
		t.Skip("needs Postgres. Run `make serve/postgres`, then `make test/db`")
	}
	ctx := t.Context()
	pool, err := Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() // takes the schema with it
	if _, err := tx.Exec(ctx, `CREATE SCHEMA fob_test_tables; SET LOCAL search_path = fob_test_tables`); err != nil {
		t.Fatal(err)
	}
	files, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := migrateTo(ctx, tx, len(files)); err != nil {
		t.Fatal(err)
	}
	rows, _ := tx.Query(ctx, `SELECT relname::text FROM pg_class WHERE relnamespace = current_schema()::regnamespace AND relkind IN ('r', 'p')`)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		if in, out := slices.Contains(backedUp, table), slices.Contains(leftOut, table); in == out {
			t.Errorf("the table %s must be in one of backedUp and leftOut, in dump.go", table)
		}
	}
	for _, table := range slices.Concat(backedUp, leftOut) {
		if !slices.Contains(tables, table) {
			t.Errorf("there is no table %s", table)
		}
	}
}
