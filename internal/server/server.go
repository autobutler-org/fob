// Package server is Fob's HTTP API and the listeners it runs on. Handlers read
// the request, ask internal/policy whether it is allowed, call internal/store
// and shape the answer.
//
// The secret routes have the shape of Vault's KV v2 API, so its clients can
// read from Fob. That is a small subset, and nothing else about Vault is
// promised.
//
// A Server keeps no state that another one would need: sessions and secrets
// are read from Postgres on every request. It remembers the public keys of
// issuers, which any server can fetch again.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/autobutler-org/fob/internal/account"
	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/hybridtls"
	"github.com/autobutler-org/fob/internal/password"
	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/rotate"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/telemetry"
	"github.com/autobutler-org/fob/internal/workload"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pires/go-proxyproto"
)

const (
	// requestTimeout is the most time one request may spend on the database.
	requestTimeout = 10 * time.Second
	// drainTimeout is how long requests get to finish at shutdown.
	drainTimeout = 30 * time.Second
	// flushTimeout is how long telemetry gets to leave at shutdown.
	flushTimeout = 5 * time.Second
)

// Server answers the API.
type Server struct {
	store     *store.Store
	pool      *pgxpool.Pool
	roles     map[string]policy.Role
	accounts  *account.Service
	workloads *workload.Service
	telemetry *telemetry.Telemetry
	backups   backups
	alerts    alerts
	// rotators is what the config says about each secret.
	rotators map[store.Address]rotate.Settings
	// outside is how to reach issuers and the services of rotators, nil for the
	// default.
	outside  http.RoundTripper
	stopping atomic.Bool
	// self is this server in the list of those that run.
	self   store.Server
	health health
	// failures has room for the entries of failed requests that may be written at
	// a time, so that a flood of them leaves connections for the others.
	failures chan struct{}
}

// Run serves the API and the metrics as cfg says until ctx ends, then lets
// the requests in progress finish. It calls ready with the API's address once
// it listens. version is the release that this binary is.
func Run(ctx context.Context, cfg config.Config, version string, tel *telemetry.Telemetry, ready func(net.Addr)) error {
	return run(ctx, cfg, version, tel, password.New(password.Standard, tel.HashWait), nil, ready)
}

// run is Run with the parts that tests replace. outside is how to reach the
// issuers of workload tokens and the services of rotators, nil for the default.
func run(ctx context.Context, cfg config.Config, version string, tel *telemetry.Telemetry, hasher *password.Hasher, outside http.RoundTripper, ready func(net.Addr)) (err error) {
	log := tel.Logger()
	var pool *pgxpool.Pool
	defer func() {
		flush, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
		defer cancel()
		_ = tel.Shutdown(flush) // a dead collector must not turn a clean stop into a failure
		if pool != nil {
			pool.Close() // after the last collection, which counts secrets
		}
	}()

	cert, err := newCertificate(cfg.TLS, log)
	if err != nil {
		return err
	}
	roots, err := cfg.LoadRootKeys()
	if err != nil {
		return err
	}
	pool, err = db.OpenFile(ctx, cfg.Database.URLFile, cfg.Database.Pool, tel.PoolTracer())
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, pool, roots...)
	if err != nil {
		return err
	}
	st = st.CopyTo(copyAudit(tel))
	if err := tel.Watch(pool); err != nil {
		return err
	}
	workloads, err := workload.New(cfg, st, outside, tel.ProviderRequest)
	if err != nil {
		return err
	}
	recipients, err := cfg.Recipients()
	if err != nil {
		return err
	}
	bucket, enabled := cfg.Backup.Destination()
	if !enabled && !cfg.Development {
		log.Warn("this server makes no backups: set backup.bucket in the config")
	}
	alerts := alerts{}
	if alerts.webhook, alerts.sends = cfg.Webhook(); !alerts.sends && !cfg.Development {
		log.Warn("this server tells nobody about secrets that expire: set alerts.webhook in the config")
	}
	if alerts.heartbeat, alerts.beats = cfg.Heartbeat(); !alerts.beats && !cfg.Development {
		log.Warn("nobody is told when the servers stop doing their work: set alerts.heartbeat in the config")
	}
	rotators, err := cfg.Rotations()
	if err != nil {
		return err
	}
	s := &Server{
		alerts: alerts, rotators: rotators, outside: outside,
		backups: backups{enabled, bucket, recipients},
		store:   st, pool: pool, roles: cfg.Roles, telemetry: tel,
		accounts: account.New(st, hasher, cfg.Database.Pool), workloads: workloads,
		self:     store.NewServer(version, cfg.Digest),
		failures: make(chan struct{}, max(1, cfg.Database.Pool/4)),
	}

	if err := errors.Join(tel.WatchSecrets(s.countSecrets), tel.WatchAudit(st.UnsealedAge), tel.WatchBackup(st.LastBackup), tel.WatchWork(store.WorkKinds(), s.lastWork), tel.WatchServers(s.countServers), s.watchRotation()); err != nil {
		return err
	}
	stopSealing, err := s.sealAudit(ctx, cfg, roots)
	if err != nil {
		return err
	}
	defer stopSealing()
	stopWork, err := s.startWork(ctx, cfg, roots)
	if err != nil {
		return err
	}
	defer stopWork()

	var listen net.ListenConfig
	api, err := listen.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen (set listen in the config to a free address): %w", err)
	}
	if len(cfg.ProxyProtocol) > 0 {
		// Others' headers are read and ignored, so nobody can pick the address
		// their failed logins count under.
		trusted, err := proxyproto.PolicyFromRanges(cfg.ProxyProtocol, proxyproto.USE, proxyproto.IGNORE)
		if err != nil {
			return errors.Join(fmt.Errorf("proxy_protocol: %w", err), api.Close())
		}
		api = &proxyproto.Listener{Listener: api, ConnPolicy: trusted, ReadHeaderTimeout: 10 * time.Second}
	}
	metrics, err := listen.Listen(ctx, "tcp", cfg.MetricsListen)
	if err != nil {
		return errors.Join(fmt.Errorf("listen for metrics (set metrics_listen in the config to a free address): %w", err), api.Close())
	}

	scrape := http.NewServeMux()
	scrape.Handle("GET /metrics", tel.Metrics())
	servers := []*http.Server{newHTTPServer(s.Handler(), log), newHTTPServer(scrape, log)}
	servers[0].TLSConfig = hybridtls.Config()
	servers[0].TLSConfig.GetCertificate = cert.get

	failed := make(chan error, len(servers))
	var running sync.WaitGroup
	running.Go(func() { failed <- servers[0].ServeTLS(api, "", "") })
	running.Go(func() { failed <- servers[1].Serve(metrics) })
	beating, stopBeating := context.WithCancel(ctx)
	defer stopBeating()
	running.Go(func() { s.present(beating, log) })
	log.Info("serving", "address", api.Addr().String(), "metrics_address", metrics.Addr().String())
	ready(api.Addr())

	select {
	case <-ctx.Done():
		log.Info("stopping")
	case err = <-failed:
		err = fmt.Errorf("serve: %w", err)
	}
	s.stopping.Store(true)
	stopBeating()
	stopWork()
	drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	for _, srv := range servers {
		err = errors.Join(err, srv.Shutdown(drain))
	}
	running.Wait()
	return err
}

// copyAudit writes entries of the audit log to standard output too.
func copyAudit(tel *telemetry.Telemetry) func(store.Entry) {
	return func(e store.Entry) { tel.Unexported().Info("audit", "audit", e) }
}

func newHTTPServer(h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(httpErrors{log.Handler()}, slog.LevelWarn),
	}
}

// httpErrors replaces what net/http logs with fixed text: a line of its own
// can quote what a client sent.
type httpErrors struct{ slog.Handler }

func (h httpErrors) Handle(ctx context.Context, r slog.Record) error {
	msg := "the HTTP server reported an error"
	if strings.Contains(r.Message, "TLS handshake error") {
		msg = "a TLS handshake failed; clients need TLS 1.3 with hybrid post-quantum key exchange"
	}
	return h.Handler.Handle(ctx, slog.NewRecord(r.Time, r.Level, msg, r.PC))
}

// health remembers the answer of one round trip to Postgres, so the probe's
// callers cannot add load.
type health struct {
	mu      sync.Mutex
	err     error
	checked time.Time
}

const (
	healthAge     = time.Second
	healthTimeout = 2 * time.Second
)

func (h *health) check(ctx context.Context, ping func(context.Context) error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if time.Since(h.checked) > healthAge {
		// Not the caller's own deadline: others will be given this answer.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthTimeout)
		defer cancel()
		h.err = ping(ctx)
		h.checked = time.Now()
	}
	return h.err
}
