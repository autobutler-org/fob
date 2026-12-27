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
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/workload"
	"go.yaml.in/yaml/v3"
)

func doctorCommand() command {
	const name = "doctor"
	return command{
		name:    name,
		summary: "Check the setup and say how to fix it.",
		about: `Check that the server answers and that your login works. With --config, check a
server's own setup where it runs: its config, certificate, root key, database
schema, and that it can get the keys of each issuer. It exits 1 if anything
needs fixing.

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
		report("keys of the issuer "+name, workload.Check(ctx, name, cfg.Issuers[name]))
	}
	roots, err := cfg.LoadRootKeys()
	keysOK := report("root key file", err)
	pool, err := db.OpenFile(ctx, cfg.Database.URLFile, 1, nil)
	if !report("database", err) {
		return
	}
	defer pool.Close()
	if !report("schema", db.CheckSchema(ctx, pool)) || !keysOK {
		return
	}
	st, err := store.Open(ctx, pool, roots...)
	if report("root key opens the store", err) {
		checkBackups(ctx, cfg, st, report, note)
		checkAlerts(ctx, cfg, st, report, note)
		checkRotators(ctx, cfg, st, report, note)
	}
	if can, err := db.CanChangeAudit(ctx, pool); err == nil && can {
		note("the server's database role could change the audit log: give it a role of its own with 'fob migrate --server-role'")
	}
}

func checkBackups(ctx context.Context, cfg config.Config, st *store.Store, report func(string, error) bool, note func(string)) {
	if bucket, ok := cfg.Backup.Destination(); ok {
		report("credentials of the backup bucket", backup.CheckCredentials(ctx, st, bucket))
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
		} else if declared.Rotate == "" {
			note(name + " has a rotator and no interval, so nothing makes it due: set rotate in fob.yaml")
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
