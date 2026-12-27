package db

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RoomForServers returns how many connections Postgres would let servers have
// that connect as pool does: what its own limits and those of the role and the
// database allow, less what other roles use now.
func RoomForServers(ctx context.Context, pool *pgxpool.Pool) (room int, err error) {
	err = pool.QueryRow(ctx, `SELECT least(
		current_setting('max_connections')::int
			- current_setting('superuser_reserved_connections')::int
			- coalesce(current_setting('reserved_connections', true), '0')::int -- since Postgres 16
			- (SELECT count(*)::int FROM pg_stat_activity WHERE datid IS NOT NULL AND usename <> current_user),
		(SELECT nullif(rolconnlimit, -1) FROM pg_roles WHERE rolname = current_user),
		(SELECT nullif(datconnlimit, -1) FROM pg_database WHERE datname = current_database()))`).Scan(&room)
	if err != nil {
		return 0, fmt.Errorf("read the connection limits: %w", err)
	}
	return room, nil
}

// HoldsStore reports whether the database that conn is on has the tables of a Fob
// store, in any schema.
func HoldsStore(ctx context.Context, conn *pgx.Conn) (holds bool, err error) {
	err = conn.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_class WHERE relname IN ('audit_entries', 'secret_versions', 'schema_migrations') AND relkind = 'r'
		GROUP BY relnamespace HAVING count(*) = 3)`).Scan(&holds)
	if err != nil {
		return false, fmt.Errorf("look for the tables of a store: %w", err)
	}
	return holds, nil
}

// Neighbors lists what else the Postgres server holds: other databases, and the
// tables in this one that belong to no Fob store. Those that Postgres and
// DigitalOcean make by themselves are left out.
func Neighbors(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	rows, _ := pool.Query(ctx, `SELECT 'the database ' || quote_ident(datname) FROM pg_database
			WHERE NOT datistemplate AND datname NOT IN (current_database(), 'postgres', 'defaultdb', '_dodb')
		UNION ALL
		SELECT 'the tables of the schema ' || quote_ident(n.nspname) FROM pg_namespace n
			WHERE n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\_%' AND n.nspname <> current_schema()
			AND EXISTS (SELECT FROM pg_class c WHERE c.relnamespace = n.oid AND c.relkind = 'r')
			AND NOT EXISTS (SELECT FROM pg_class c WHERE c.relnamespace = n.oid AND c.relname = 'schema_migrations')
		UNION ALL
		SELECT 'the table ' || quote_ident(c.relname) FROM pg_class c
			WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind = 'r' AND NOT c.relname = ANY ($1)
		ORDER BY 1`, append(append([]string{}, backedUp...), leftOut...))
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("look for other databases and tables: %w", err)
	}
	return found, nil
}
