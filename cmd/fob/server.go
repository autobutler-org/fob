package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/server"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/telemetry"
)

const defaultConfig = "/etc/fob/config.yaml"

func configFlag(fs *flag.FlagSet) *string {
	return fs.String("config", defaultConfig, "the server config `file`")
}

func serveCommand() command {
	return command{
		name:    "serve",
		summary: "Run the server.",
		about: `Serve the API until SIGTERM or an interrupt, then finish the requests in
progress. The server keeps no state, so any number of them can run on one
database with the same config. Run 'fob migrate' and 'fob keys init' first.

docs/server.md describes the config file and docs/observability.md the signals.`,
		env: `  OTEL_EXPORTER_OTLP_ENDPOINT and the other standard OTEL_* variables
      Where to export traces, metrics and logs. Without them nothing is
      exported; JSON logs still go to standard output.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			return func(ctx context.Context, _ []string, s streams) int {
				cfg, err := config.Load(*path)
				if err != nil {
					return fail(s, "serve", err)
				}
				tel, err := telemetry.New(ctx, version, s.out)
				if err != nil {
					return fail(s, "serve", err)
				}
				if err := server.Run(ctx, cfg, version, tel, func(net.Addr) {}); err != nil {
					return fail(s, "serve", err)
				}
				return 0
			}
		},
	}
}

// withStore runs f with the store cfgPath names, for the commands that run
// where the server config is and do not go through the API.
func withStore(ctx context.Context, s streams, name, cfgPath string, f func(config.Config, *store.Store) error) int {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fail(s, name, err)
	}
	roots, err := cfg.LoadRootKeys()
	if err != nil {
		return fail(s, name, err)
	}
	pool, err := db.OpenFile(ctx, cfg.Database.URLFile, 1, nil)
	if err != nil {
		return fail(s, name, err)
	}
	defer pool.Close()
	st, err := store.Open(ctx, pool, roots...)
	if err == nil {
		err = f(cfg, st)
	}
	if err != nil {
		return fail(s, name, err)
	}
	return 0
}

// maxAdminTTL is the longest an administrator's token lasts.
const maxAdminTTL = 24 * time.Hour

func adminBootstrapCommand() command {
	const name = "admin bootstrap"
	return command{
		name: name, args: "<username>",
		summary: "Create or recover an administrator, from where the server runs.",
		about: `Create an account that the server config lets manage accounts, or reset it if it
exists, and print a one-time setup code. It uses the database and the root key
directly, so it also works when everyone is locked out.

The administrator then runs 'fob login --setup'.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			return func(ctx context.Context, args []string, s streams) int {
				return withStore(ctx, s, name, *path, func(cfg config.Config, st *store.Store) error {
					role, roles := policy.OfPerson(cfg.Roles, args[0])
					if !role.Accounts {
						return fmt.Errorf("no role lets %s manage accounts: add them to the people of a role with accounts: true in the server config, and restart the servers", strconv.Quote(args[0]))
					}
					var code redact.Value
					var expires time.Time
					entry := store.Operator("user.bootstrap")
					entry.Target = args[0]
					err := st.Do(ctx, entry, func(st *store.Store) (err error) {
						code, expires, err = st.AddAccount(ctx, args[0])
						if errors.Is(err, store.ErrTaken) {
							code, expires, err = st.ResetAccount(ctx, args[0])
						}
						return err
					})
					if errors.Is(err, store.ErrDisabled) {
						return errors.New("this account is disabled for good: use another username")
					}
					if err != nil {
						return err
					}
					printSetupCode(s, args[0], client.SetupCode{Code: string(code.Reveal()), Expires: expires.UTC().Format(time.RFC3339), Roles: roles})
					return nil
				})
			}
		},
	}
}

func adminTokenCommand() command {
	const name = "admin token"
	return command{
		name:    name,
		summary: "Issue a session without logging in, from where the server runs.",
		about: `Issue a session for a role in the server config and print its token. It uses the
database and the root key directly, so it works when nobody can log in.

Use the token by setting FOB_TOKEN to it.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			role := fs.String("role", "", "the `role` in the server config to act as (required)")
			ttl := fs.Duration("ttl", time.Hour, "how long the session lasts, up to 24h")
			return func(ctx context.Context, _ []string, s streams) int {
				if *role == "" {
					return usageError(s, name, "missing --role")
				}
				if *ttl < time.Second || *ttl > maxAdminTTL {
					return usageError(s, name, "--ttl must be from 1s to 24h")
				}
				return withStore(ctx, s, name, *path, func(cfg config.Config, st *store.Store) error {
					if _, ok := cfg.Roles[*role]; !ok {
						return fmt.Errorf("the server config has no role %q: use one listed under roles", *role)
					}
					entry := store.Operator("session.issue")
					entry.Role = *role
					token, session, err := st.Start(ctx, entry, func(st *store.Store) (redact.Value, store.Session, error) {
						return st.NewSession(ctx, store.MethodAdmin, "admin", *role, *ttl)
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(s.out, "%s\n", token.Reveal())
					fmt.Fprintf(s.err, "Session %s has the role %s until %s.\n", session.ID, *role, session.ExpiresAt.UTC().Format(time.RFC3339))
					return nil
				})
			}
		},
	}
}
