package db

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// serverTables are the tables a server may do anything with. What it may do
// with the others is in GrantServer. TestServerRoleCannotChangeEntries, in
// internal/store, fails for one that is in neither place.
var serverTables = []string{"store", "secrets", "secret_versions", "sessions", "accounts", "login_limits", "shapes", "previews", "secret_reads", "jobs", "audit_seals", "audit_state", "alerts", "servers", "rotations"}

// GrantServer gives role what a server needs. It can add, seal and expire
// entries of the audit log, and cannot change what they say.
func GrantServer(ctx context.Context, pool *pgxpool.Pool, role string) error {
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var schema string
		var owns bool
		if err := tx.QueryRow(ctx, `SELECT current_schema(), pg_has_role(r.oid, c.relowner, 'MEMBER') OR r.rolsuper
			FROM pg_roles r, pg_class c WHERE r.rolname = $1 AND c.oid = 'audit_entries'::regclass`, role).Scan(&schema, &owns); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("there is no role %q: create it first, with CREATE ROLE", role)
			}
			return err
		}
		if owns {
			return fmt.Errorf("the role %q owns the tables or is a superuser, so nothing can be kept from it: use another one for the servers", role)
		}
		to := pgx.Identifier{role}.Sanitize()
		for _, sql := range []string{
			`GRANT USAGE ON SCHEMA ` + pgx.Identifier{schema}.Sanitize() + ` TO ` + to,
			`GRANT SELECT, INSERT, UPDATE, DELETE ON ` + strings.Join(serverTables, ", ") + ` TO ` + to,
			`GRANT SELECT ON schema_migrations, schema_support TO ` + to,
			`REVOKE ALL ON audit_entries FROM ` + to, // whatever someone granted by hand
			`GRANT SELECT, INSERT, DELETE, UPDATE (seal) ON audit_entries TO ` + to,
			`GRANT USAGE ON SEQUENCE audit_entries_id_seq TO ` + to,
		} {
			if _, err := tx.Exec(ctx, sql); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("set up the servers' role: %w", err)
	}
	return nil
}

// CanChangeAudit reports whether the role that pool connects as could change
// entries of the audit log.
func CanChangeAudit(ctx context.Context, pool *pgxpool.Pool) (can bool, err error) {
	err = pool.QueryRow(ctx, `SELECT has_column_privilege('audit_entries', 'action', 'UPDATE') OR pg_has_role(relowner, 'MEMBER')
		FROM pg_class WHERE oid = 'audit_entries'::regclass`).Scan(&can)
	return can, err
}
