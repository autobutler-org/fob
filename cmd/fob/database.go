package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

const databaseEnv = "  " + db.DatabaseURLEnv + `
      The postgres:// URL of the store's database. It is not a flag because it
      can hold a password. It must have sslmode=verify-full, or sslmode=disable
      for a database on this machine.`

// withDatabase runs f with a pool on the database the environment names, and
// turns its error into exit code 1.
func withDatabase(ctx context.Context, s streams, name string, f func(*pgxpool.Pool) error) int {
	pool, err := db.Open(ctx, os.Getenv(db.DatabaseURLEnv))
	if err == nil {
		defer pool.Close()
		err = f(pool)
	}
	if err != nil {
		fmt.Fprintf(s.err, "fob %s: %v\n", name, err)
		return 1
	}
	return 0
}

func migrateCommand() command {
	return command{
		name:    "migrate",
		summary: "Create or update the database schema.",
		about: `Apply every pending migration to the database. The migrations are built into
this binary. It is safe to run from several servers at once and to repeat.

With --server-role, also give a Postgres role what 'fob serve' needs and no more:
it can add entries to the audit log and cannot change them. The role must exist
and must not be the one that migrates. Repeat this after every upgrade.`,
		env: databaseEnv,
		setup: func(fs *flag.FlagSet) runner {
			role := fs.String("server-role", "", "the Postgres `role` in the database URL of the servers")
			return func(ctx context.Context, _ []string, s streams) int {
				return withDatabase(ctx, s, "migrate", func(pool *pgxpool.Pool) error {
					applied, version, err := db.Migrate(ctx, pool)
					if err != nil {
						return err
					}
					fmt.Fprintf(s.out, "Applied %d migrations. The schema is at version %d.\n", applied, version)
					if *role != "" {
						if err := db.GrantServer(ctx, pool, *role); err != nil {
							return err
						}
						fmt.Fprintf(s.out, "The role %s can run a server.\n", *role)
					}
					return nil
				})
			}
		},
	}
}
