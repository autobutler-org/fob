package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/telemetry"
)

const (
	// sealEvery is how often the audit log is sealed, over all servers.
	sealEvery = 10 * time.Second
	// failureTimeout is the most time the entry of a failed request may take.
	failureTimeout = 5 * time.Second
)

// newEntry returns what the audit log will say about req, as far as the request
// alone tells. The store leaves out names that are not valid ones.
func newEntry(req *http.Request, action string) *store.Entry {
	entry := &store.Entry{
		Action: action, Method: "none", Trace: telemetry.TraceID(req.Context()),
		Project: req.PathValue("project"), Secret: req.PathValue("secret"), Environment: req.PathValue("environment"),
		Target: req.PathValue("username") + req.PathValue("id"), // no route has both
	}
	if remote, err := netip.ParseAddrPort(req.RemoteAddr); err == nil {
		entry.Address = remote.Addr().Unmap().String()
	}
	return entry
}

// auditFailure writes the entry of a request that failed with err, and returns
// the error to answer with. That is err, unless the entry cannot be written.
func (s *Server) auditFailure(ctx context.Context, entry *store.Entry, err error) error {
	failed := answerFor(ctx, err)
	entry.Result, entry.Reason = failed.outcome, failed.reason
	if entry.Reason == "" { // such as not_found
		entry.Reason = strings.ReplaceAll(strings.ToLower(http.StatusText(failed.status)), " ", "_")
	}
	// Someone who hangs up at once is in the log all the same.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureTimeout)
	defer cancel()
	isFault := failed.outcome == telemetry.OutcomeFault
	auditErr := s.recordFailure(ctx, entry)
	if auditErr != nil || isFault && errors.Is(err, store.ErrAudit) {
		s.telemetry.AuditFailure(ctx)
	}
	if auditErr != nil && !isFault {
		return auditErr
	}
	return err
}

func (s *Server) recordFailure(ctx context.Context, entry *store.Entry) error {
	select {
	case s.failures <- struct{}{}:
		defer func() { <-s.failures }()
		return s.store.Record(ctx, entry)
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", store.ErrAudit, ctx.Err())
	}
}

// sealAudit seals the audit log now and then until ctx ends or stop is called.
// It has a database connection of its own, so that requests never wait for it.
func (s *Server) sealAudit(ctx context.Context, cfg config.Config, roots []envelope.RootKey) (stop func(), err error) {
	pool, err := db.OpenFile(ctx, cfg.Database.URLFile, 1, s.telemetry.PoolTracer())
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, pool, roots...)
	if err != nil {
		pool.Close()
		return nil, err
	}
	keep := time.Duration(cfg.AuditRetentionDays) * 24 * time.Hour
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(sealEvery)
		defer tick.Stop()
		for {
			// A little less, or this server's own ticks would come too early.
			err := st.SealAudit(ctx, sealEvery-time.Second, keep)
			if _, changed := errors.AsType[*store.TamperError](err); changed {
				s.telemetry.Logger().Error("the audit log was tampered with; run `fob audit --verify`")
			} else if err != nil && ctx.Err() == nil {
				s.telemetry.Logger().Warn("the audit log could not be sealed; trying again")
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return func() { cancel(); <-done; pool.Close() }, nil
}
