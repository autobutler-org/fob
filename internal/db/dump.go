package db

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/jackc/pgx/v5"
)

// backedUp are the tables that a backup has, in an order that satisfies their
// foreign keys. leftOut are the others: a restored store starts without
// sessions, failed logins, leases and servers, and an archive records the schema
// version by itself, which also says what schema_support holds.
// TestEveryTableIsInTheBackupOrLeftOut fails for a table in neither.
var (
	backedUp = []string{"store", "secrets", "secret_versions", "accounts", "shapes", "previews", "secret_reads", "audit_entries", "audit_seals", "audit_state", "alerts", "rotations"}
	leftOut  = []string{"schema_migrations", "sessions", "login_limits", "jobs", "servers", "schema_support"}
)

var (
	// ErrSchemaNew is returned when a database or a backup has a migration that
	// this binary does not know.
	ErrSchemaNew = errors.New("the schema is newer than this fob: upgrade fob, then run this again")
	// ErrNotEmpty is returned for a restore into a database that is in use.
	ErrNotEmpty = errors.New("the database is not empty: use a new one, without running `fob migrate` first")
)

// HoldSchema keeps migrations away until tx ends, and returns the version that
// the schema is at. In a REPEATABLE READ transaction it must come first, so that
// the snapshot is from after the last migration.
func HoldSchema(ctx context.Context, tx pgx.Tx) (int, error) {
	// Migrate locks the same table against this. Any other lock would need a
	// query, and that would take the snapshot before the wait.
	if _, err := tx.Exec(ctx, `LOCK TABLE schema_migrations IN ACCESS SHARE MODE`); err != nil {
		return 0, fmt.Errorf("hold the schema: %w", err)
	}
	return knownVersion(ctx, tx)
}

// knownVersion returns the version of the schema, or ErrSchemaNew.
func knownVersion(ctx context.Context, q DBTX) (version int, err error) {
	files, err := migrations()
	if err != nil {
		return 0, err
	}
	if err := q.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	if version > len(files) {
		return 0, fmt.Errorf("at version %d of %d: %w", version, len(files), ErrSchemaNew)
	}
	return version, nil
}

// CheckNotNewer returns ErrSchemaNew when the database has a migration that
// this binary does not know, and so may have tables that it would not back up.
func CheckNotNewer(ctx context.Context, q DBTX) error {
	_, err := knownVersion(ctx, q)
	return err
}

// CopyOut writes each table of a backup, as the text of COPY with a header, to
// the writer that create returns for it.
func CopyOut(ctx context.Context, tx pgx.Tx, create func(table string) (io.Writer, error)) error {
	for _, table := range backedUp {
		w, err := create(table)
		if err != nil {
			return err
		}
		if _, err := tx.Conn().PgConn().CopyTo(ctx, w, `COPY `+table+` TO STDOUT WITH (HEADER)`); err != nil {
			return fmt.Errorf("copy %s: %w", table, err)
		}
	}
	return nil
}

// Restore fills an empty database in tx: it creates the schema at version,
// loads what open returns for each table, and applies the later migrations.
func Restore(ctx context.Context, tx pgx.Tx, version int, open func(table string) (io.ReadCloser, error)) error {
	files, err := migrations()
	if err != nil {
		return err
	}
	if version < 1 || version > len(files) {
		return fmt.Errorf("the backup is of schema version %d, and this fob knows 1 to %d: %w", version, len(files), ErrSchemaNew)
	}
	if err := lockMigrations(ctx, tx); err != nil {
		return err
	}
	var used bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_class WHERE relnamespace = current_schema()::regnamespace)`).Scan(&used); err != nil {
		return fmt.Errorf("look for tables: %w", err)
	}
	if used {
		return ErrNotEmpty
	}
	if _, _, err := migrateTo(ctx, tx, version); err != nil {
		return err
	}
	rows, _ := tx.Query(ctx, `SELECT relname::text FROM pg_class WHERE relnamespace = current_schema()::regnamespace AND relkind = 'r'`)
	existing, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the tables: %w", err)
	}
	for _, table := range backedUp {
		if slices.Contains(existing, table) { // a later migration may make it
			if err := copyIn(ctx, tx, table, open); err != nil {
				return fmt.Errorf("load %s: %w", table, err)
			}
		}
	}
	if err := advanceSequences(ctx, tx); err != nil {
		return err
	}
	_, _, err = migrateTo(ctx, tx, len(files))
	return err
}

func copyIn(ctx context.Context, tx pgx.Tx, table string, open func(string) (io.ReadCloser, error)) error {
	r, err := open(table)
	if err != nil {
		return err
	}
	defer r.Close()
	// The header must name the columns that the table has, in their order.
	_, err = tx.Conn().PgConn().CopyFrom(ctx, r, `COPY `+table+` FROM STDIN WITH (HEADER MATCH)`)
	return err
}

// advanceSequences moves every identity column's sequence past the rows that
// COPY put in with numbers of their own.
func advanceSequences(ctx context.Context, tx pgx.Tx) error {
	type identity struct{ Table, Column string }
	rows, _ := tx.Query(ctx, `SELECT c.relname::text, a.attname::text FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind = 'r' AND a.attidentity <> ''`)
	columns, err := pgx.CollectRows(rows, pgx.RowToStructByPos[identity])
	if err != nil {
		return fmt.Errorf("list the sequences: %w", err)
	}
	for _, c := range columns {
		table, column := pgx.Identifier{c.Table}.Sanitize(), pgx.Identifier{c.Column}.Sanitize()
		if _, err := tx.Exec(ctx, `SELECT setval(pg_get_serial_sequence($1, $2), coalesce(max(`+column+`), 0) + 1, false) FROM `+table, table, c.Column); err != nil {
			return fmt.Errorf("advance the sequence of %s: %w", c.Table, err)
		}
	}
	return nil
}
