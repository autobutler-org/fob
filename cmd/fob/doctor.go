package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/alert"
	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/rotate"
	"github.com/autobutler-org/fob/internal/server"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/workload"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.yaml.in/yaml/v3"
)

func doctorCommand() command {
	const name = "doctor"
	return command{
		name:    name,
		summary: "Check the setup and say how to fix it.",
		about: `Check that the server answers and that your login works. With --config, check a
server's own setup where it runs: its config, certificate, root key, database
schema, that it can get the keys of each issuer, that the servers which run now
agree with each other, that Postgres has room for their connections, the clock,
the age of the last backup, and the roles of each Postgres credential that the
servers rotate. It exits 1 if anything needs fixing.

With --roles, print every role in the server config, with the ones its projects
stand for.`,
		env: clientEnv,
		setup: func(fs *flag.FlagSet) runner {
			path := fs.String("config", "", "check the server config `file` and what it names")
			roles := fs.Bool("roles", false, "print the roles of the config, by default "+defaultConfig)
			return func(ctx context.Context, _ []string, s streams) int {
				if *roles {
					if err := printRoles(s, cmp.Or(*path, defaultConfig)); err != nil {
						return fail(s, name, err)
					}
					return 0
				}
				code := 0
				report := func(what string, err error) bool {
					if err != nil {
						fmt.Fprintf(s.out, "FAIL  %s: %v\n", what, err)
						code = 1
						return false
					}
					fmt.Fprintf(s.out, "ok    %s\n", what)
					return true
				}
				if *path != "" {
					checkServer(ctx, *path, report, func(text string) { fmt.Fprintf(s.out, "note  %s\n", text) })
				} else {
					checkClient(ctx, report)
				}
				return code
			}
		},
	}
}

func printRoles(s streams, path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	enc := yaml.NewEncoder(s.out)
	enc.SetIndent(2)
	return errors.Join(enc.Encode(map[string]any{"roles": cfg.Roles}), enc.Close())
}

func checkClient(ctx context.Context, report func(string, error) bool) {
	server := os.Getenv("FOB_SERVER")
	if server == "" {
		if login, err := readLogin(""); err == nil {
			server = login.Server
		}
	}
	c, err := client.New(server, os.Getenv("FOB_CA_FILE"), redact.Value{})
	if !report("server address", err) {
		return
	}
	// macOS's curl and other old clients fail here with a bare handshake
	// error; this binary does not.
	if !report("server, TLS and its database", c.Health(ctx)) {
		return
	}
	c, err = newClient()
	if err == nil {
		_, err = c.Self(ctx)
	}
	report("login", err)
}

// expiryNotice is how long before its end a certificate is reported.
const expiryNotice = 14 * 24 * time.Hour

func checkServer(ctx context.Context, path string, report func(string, error) bool, note func(string)) {
	cfg, err := config.Load(path)
	if !report("config", err) {
		return
	}
	report("TLS certificate", checkCertificate(cfg.TLS))
	for _, name := range slices.Sorted(maps.Keys(cfg.Issuers)) {
		err := workload.Check(ctx, name, cfg.Issuers[name])
		if err != nil {
			err = fmt.Errorf("%w: check the issuer in the config, and that DNS, the firewall and any network policy let this machine reach it", err)
		}
		report("keys of the issuer "+name, err)
	}
	roots, err := cfg.LoadRootKeys()
	keysOK := report("root key file", err)
	pool, err := db.OpenFile(ctx, cfg.Database.URLFile, 1, nil)
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "53300" { // too_many_connections
		err = fmt.Errorf("%w: lower database.pool in the config of the servers, or raise Postgres's max_connections", err)
	}
	if !report("database", err) {
		return
	}
	defer pool.Close()
	if !report("schema", db.CheckSchema(ctx, pool)) || !keysOK {
		return
	}
	st, err := store.Open(ctx, pool, roots...)
	if report("root key opens the store", err) {
		report("keys in the store", st.CheckKeys(ctx))
		servers, err := st.Servers(ctx)
		if report("list of servers", err) {
			checkServers(ctx, cfg, pool, servers, report, note)
		}
		report("clock", checkClock(ctx, st.Clock))
		checkBackups(ctx, cfg, st, len(servers) > 0, report, note)
		checkAlerts(ctx, cfg, st, report, note)
		checkRotators(ctx, cfg, st, report, note)
	}
	if others, err := db.Neighbors(ctx, pool); err == nil && len(others) > 0 {
		note("Postgres also holds " + strings.Join(others, ", ") + ": give Fob a database server of its own. Changing an application's password there, or restoring or overloading it, would take away the store that holds the new password")
	}
	if can, err := db.CanChangeAudit(ctx, pool); err == nil && can {
		note("the server's database role could change the audit log: give it a role of its own with 'fob migrate --server-role'")
	}
}

// checkServers compares the servers that run now, and what they need of Postgres.
func checkServers(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, servers []store.Server, report func(string, error) bool, note func(string)) {
	versions, configs := map[string]int{}, map[string]int{}
	for _, s := range servers {
		versions[s.Version]++
		configs[s.Config]++
	}
	if len(servers) == 0 {
		note("no server runs on this database: start one with 'fob serve'")
	} else {
		report("servers run one version", oneOf(versions, "versions", "finish the upgrade, and restart those that are behind"))
		report("servers have one config", oneOf(configs, "configs", "give each the same config file, and restart those that have another"))
		if configs[cfg.Digest] == 0 {
			note("no server runs with this config file: restart them if you changed it")
		}
	}
	room, err := db.RoomForServers(ctx, pool)
	if err == nil {
		err = checkPool(len(servers), int(cfg.Database.Pool), room)
	}
	report("connections to the database", err)
}

// oneOf returns an error with the fix unless found has at most one key.
func oneOf(found map[string]int, what, fix string) error {
	if len(found) <= 1 {
		return nil
	}
	var parts []string
	for _, name := range slices.Sorted(maps.Keys(found)) {
		parts = append(parts, fmt.Sprintf("%.12s on %d", name, found[name]))
	}
	return fmt.Errorf("they have different %s (%s): %s", what, strings.Join(parts, ", "), fix)
}

// checkPool returns an error with the fix when servers could ask Postgres for
// more connections than room. One more server than now runs during a rollout, and
// each has a few connections besides its pool.
func checkPool(servers, size, room int) error {
	most := max(servers, 1) + 1
	if most*(size+server.ExtraConnections) <= room {
		return nil
	}
	fix := "raise Postgres's max_connections, or run fewer servers"
	if fits := room/most - server.ExtraConnections; fits >= 2 {
		fix = fmt.Sprintf("set database.pool to %d or less, or raise Postgres's max_connections", fits)
	}
	return fmt.Errorf("%d servers, one of them for a rollout, could open %d and Postgres has room for %d: %s", most, most*(size+server.ExtraConnections), room, fix)
}

// maxDrift is how far this machine's clock may be from the database's. Tokens of
// jobs, pods and hosts are good for minutes only.
const maxDrift = 5 * time.Second

func checkClock(ctx context.Context, read func(context.Context) (time.Time, error)) error {
	before := time.Now()
	there, err := read(ctx)
	if err != nil {
		return err
	}
	after := time.Now()
	// It was read at some time between the two, so half the wait is in doubt.
	wait := after.Sub(before) / 2
	drift := before.Add(wait).Sub(there)
	if drift.Abs() <= maxDrift+wait {
		return nil
	}
	return fmt.Errorf("it is %s from the database's: turn on time synchronization on both machines, with `timedatectl set-ntp true` on Linux", drift.Abs().Round(time.Second))
}

// maxBackupAge allows for one hourly backup that failed.
const maxBackupAge = 2 * time.Hour

func checkBackupAge(last, now time.Time) error {
	const fix = "look for \"the backup failed\" in the servers' logs, and run 'fob backup' once it is fixed"
	switch age := now.Sub(last); {
	case last.IsZero():
		return errors.New("there is none yet, and servers make one as they start: " + fix)
	case age > maxBackupAge:
		return fmt.Errorf("it is %s old: %s", age.Round(time.Minute), fix)
	}
	return nil
}

func checkBackups(ctx context.Context, cfg config.Config, st *store.Store, running bool, report func(string, error) bool, note func(string)) {
	if bucket, ok := cfg.Backup.Destination(); ok {
		report("credentials of the backup bucket", backup.CheckCredentials(ctx, st, bucket))
		last, err := st.LastBackup(ctx)
		if running || !last.IsZero() || err != nil {
			if err == nil {
				err = checkBackupAge(last, time.Now())
			}
			report("last backup", err)
		}
	} else {
		note("the servers make no backups: set backup.bucket in the server config, see docs/recovery.md")
	}
	if paused, err := st.RotationPaused(ctx); err == nil && paused {
		note("rotation is paused since a restore: run 'fob rotate --resume' once no server runs on the original store")
	}
}

func checkAlerts(ctx context.Context, cfg config.Config, st *store.Store, report func(string, error) bool, note func(string)) {
	for _, call := range []struct {
		name, without string
		address       func() (store.Address, bool)
	}{
		{"webhook", "nobody is told when a secret expires", cfg.Webhook},
		{"heartbeat", "nobody is told when the servers stop doing their work", cfg.Heartbeat},
	} {
		if a, ok := call.address(); ok {
			_, err := alert.Address(ctx, st, a)
			report("address of the "+call.name, err)
		} else {
			note(call.without + ": set alerts." + call.name + " in the server config, see docs/observability.md")
		}
	}
}

// checkRotators looks for rotators that will not do what someone expects.
func checkRotators(ctx context.Context, cfg config.Config, st *store.Store, report func(string, error) bool, note func(string)) {
	if len(cfg.Rotators) == 0 {
		return
	}
	shapes, err := st.Shapes(ctx)
	if !report("secrets of the rotators", err) {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Rotators)) {
		parts := strings.Split(name, "/") // three, as the config was checked
		if declared, ok := shapes[parts[0]].Secrets[parts[1]]; !ok || declared.State != shape.Active {
			note("rotators names " + name + ", and no fob.yaml declares that secret now: correct the name, or remove it")
			continue
		} else if declared.Rotate == "" {
			note(name + " has a rotator and no interval, so nothing makes it due: set rotate in fob.yaml")
		}
		s := cfg.Rotators[name]
		if s.Token != "" {
			report("token of the rotator of "+name, rotate.CheckToken(ctx, st, s))
		}
		if s.With == rotate.KindPostgres {
			a := store.Address{Project: parts[0], Secret: parts[1], Environment: parts[2]}
			report("Postgres roles of "+name, rotate.CheckPostgres(ctx, st, a, s, shapes[a.Project].Secrets[a.Secret].Secret))
		}
	}
}

func checkCertificate(files config.TLS) error {
	pair, err := tls.LoadX509KeyPair(files.Cert, files.Key)
	if err != nil {
		return fmt.Errorf("check tls in the config: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	switch left := time.Until(leaf.NotAfter); {
	case left <= 0:
		return errors.New("it has expired: renew it")
	case left < expiryNotice:
		return fmt.Errorf("it expires on %s: renew it", leaf.NotAfter.UTC().Format(time.DateOnly))
	}
	return nil
}
