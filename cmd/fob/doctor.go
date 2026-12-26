package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
)

func doctorCommand() command {
	const name = "doctor"
	return command{
		name:    name,
		summary: "Check the setup and say how to fix it.",
		about: `Check that the server answers and that your login works. With --config, check a
server's own setup where it runs: its config, certificate, root key, database
and schema. It exits 1 if anything needs fixing.`,
		env: clientEnv,
		setup: func(fs *flag.FlagSet) runner {
			path := fs.String("config", "", "check the server config `file` and what it names")
			return func(ctx context.Context, _ []string, s streams) int {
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
					checkServer(ctx, *path, report)
				} else {
					checkClient(ctx, report)
				}
				return code
			}
		},
	}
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

func checkServer(ctx context.Context, path string, report func(string, error) bool) {
	cfg, err := config.Load(path)
	if !report("config", err) {
		return
	}
	report("TLS certificate", checkCertificate(cfg.TLS))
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
	_, err = store.Open(ctx, pool, roots...)
	report("root key opens the store", err)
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
