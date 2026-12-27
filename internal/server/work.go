package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/autobutler-org/fob/internal/alert"
	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/rotate"
	"github.com/autobutler-org/fob/internal/store"
)

const (
	// workEvery is how often a server looks for work that is due.
	workEvery = time.Minute
	// everyMinute is a little less, or a server's own ticks would come too early.
	everyMinute = workEvery - 5*time.Second
	// retryAfter is the longest wait before work that failed is tried again.
	retryAfter = 5 * time.Minute
	// workPool is how many database connections the work has for itself, so that
	// requests never wait for it. A backup and a comparison hold one for long.
	workPool = 3
	// sealOverdue is how long sealing the audit log may fail.
	sealOverdue = 5 * time.Minute
)

// errOverdue is returned for a heartbeat that is withheld.
var errOverdue = errors.New("some background work was not done in time")

// alerts is whom to tell. Each is the address of the secret that has the URL.
type alerts struct {
	webhook, heartbeat store.Address
	sends, beats       bool
}

// job is one kind of background work.
type job struct {
	kind string
	// every is how often it is due, over all servers.
	every time.Duration
	// lease is how long one server gets for it. The work itself gets a bit less,
	// so that it ends first.
	lease time.Duration
	// overdue is how long after the last time something must be wrong.
	overdue time.Duration
	// do does the work and returns the moment it is good for, or the zero time
	// for when it was claimed.
	do func(context.Context, *store.Store, store.Lease, *slog.Logger) (time.Time, error)
}

// jobs returns the work that this server does. All servers have the same config.
func (s *Server) jobs() []job {
	list := []job{
		{store.WorkPreviews, everyMinute, 5 * time.Minute, 15 * time.Minute, s.expirePreviews},
		{store.WorkCompare, 24 * time.Hour, 30 * time.Minute, 26 * time.Hour, s.compareValues},
		{store.WorkAlerts, everyMinute, 5 * time.Minute, 15 * time.Minute, s.sendAlerts},
		{store.WorkRotate, everyMinute, 5 * time.Minute, 15 * time.Minute, s.rotate},
	}
	if s.backups.enabled {
		list = append(list, job{store.WorkBackup, time.Hour, 30 * time.Minute, 2 * time.Hour, s.backUp})
	}
	if s.alerts.beats {
		list = append(list, job{store.WorkHeartbeat, everyMinute, time.Minute, 0, s.beat})
	}
	return list
}

// startWork does what is due until ctx ends or stop is called, which waits for
// the leases to be given up. Every server runs it: the store sees to it that each
// piece of work is done by one of them.
//
// Each kind has a goroutine of its own, so that one that hangs keeps none of the
// others from being done. The heartbeat then stops.
func (s *Server) startWork(ctx context.Context, cfg config.Config, roots []envelope.RootKey) (stop func(), err error) {
	pool, err := db.OpenFile(ctx, cfg.Database.URLFile, workPool, s.telemetry.PoolTracer())
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, pool, roots...)
	if err != nil {
		pool.Close()
		return nil, err
	}
	st = st.CopyTo(copyAudit(s.telemetry))
	ctx, cancel := context.WithCancel(ctx)
	var running sync.WaitGroup
	for _, j := range s.jobs() {
		running.Go(func() {
			tick := time.NewTicker(workEvery)
			defer tick.Stop()
			for first := true; ; first = false {
				// The other work comes first, or a new store would have a
				// heartbeat that fails.
				if !first || j.kind != store.WorkHeartbeat {
					s.workOnce(ctx, st, j)
				}
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		})
	}
	return func() { cancel(); running.Wait(); pool.Close() }, nil
}

// workOnce does j if it is due and no other server has it. It logs counts and
// fixed words only, like the work itself.
func (s *Server) workOnce(ctx context.Context, st *store.Store, j job) {
	log := s.telemetry.Logger()
	limited, cancel := context.WithTimeout(ctx, j.lease*5/6)
	defer cancel()
	lease, ok, err := st.Claim(limited, j.kind, j.every, j.lease)
	if ok {
		var at time.Time
		if at, err = j.do(limited, st, lease, log); err == nil {
			if at.IsZero() {
				at = lease.At
			}
			err = st.Finish(limited, lease, at)
		}
		if err != nil {
			wait := min(retryAfter, j.every/2)
			if ctx.Err() != nil {
				wait = 0 // this server is stopping, and another can take over
			}
			release, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
			defer cancel()
			_ = st.Postpone(release, lease, wait) // or else the lease runs out
		}
	}
	if err == nil {
		return
	}
	if errors.Is(err, store.ErrLeaseLost) {
		s.telemetry.LeaseLost(ctx, j.kind)
	}
	if ctx.Err() != nil {
		return
	}
	message := "background work failed and will be tried again"
	if j.kind == store.WorkBackup {
		message = "the backup failed and will be tried again"
	}
	log.Error(message, "error_type", workError(limited, err), "work", j.kind)
}

// workError maps an error to a fixed word.
func workError(ctx context.Context, err error) string {
	for _, known := range []struct {
		err  error
		word string
	}{
		{store.ErrLeaseLost, "lease_lost"},
		{errOverdue, "work_overdue"},
		{alert.ErrDelivery, "delivery"},
		{alert.ErrNoAddress, "alerts_address"},
		{backup.ErrStorage, "storage"},
		{rotate.ErrToken, "rotator_token"},
		{rotate.ErrNoRotator, "no_rotator"},
		{rotate.ErrUnsuitable, "unsuitable"},
		{rotate.ErrInUse, "in_use"},
		{rotate.ErrAdmin, "rotator_admin"},
		{rotate.ErrPrivileges, "rotator_privileges"},
		{rotate.ErrOwnStore, "own_store"},
		{rotate.ErrCall, "rotator"}, // after those that it can wrap
		{backup.ErrNoCredentials, "storage_credentials"},
		{db.ErrSchemaNew, "schema_newer"},
	} {
		if errors.Is(err, known.err) {
			return known.word
		}
	}
	return cmp.Or(answerFor(ctx, err).reason, "internal")
}

func (*Server) expirePreviews(ctx context.Context, st *store.Store, l store.Lease, log *slog.Logger) (time.Time, error) {
	deleted, err := st.ExpirePreviews(ctx, l)
	if deleted > 0 {
		log.Info("deleted expired preview environments", "environments", deleted)
	}
	return time.Time{}, err
}

func (*Server) compareValues(ctx context.Context, st *store.Store, l store.Lease, log *slog.Logger) (time.Time, error) {
	matching, err := st.CompareAll(ctx, l)
	if err != nil {
		return time.Time{}, err
	}
	log.Info("compared the protected values with those of other environments")
	if matching > 0 {
		log.Warn("a protected value is the same as in another environment: run `fob status` with a role that may write the protected one", "secrets", matching)
	}
	return time.Time{}, nil
}

func (s *Server) backUp(ctx context.Context, st *store.Store, _ store.Lease, log *slog.Logger) (time.Time, error) {
	done, err := s.upload(ctx, st)
	if err != nil {
		return time.Time{}, err
	}
	log.Info("uploaded a backup", "bytes", done.Size)
	return done.Taken, nil
}

// sendAlerts also runs when there is nobody to tell, because the metrics need to
// know when certificates end.
func (s *Server) sendAlerts(ctx context.Context, st *store.Store, l store.Lease, log *slog.Logger) (time.Time, error) {
	// A version that cannot be read must not keep the others' alerts.
	err := st.InspectCertificates(ctx, l)
	if !s.alerts.sends {
		return time.Time{}, err
	}
	sent, sendErr := alert.Run(ctx, st, l, s.alerts.webhook, s.automatic, s.observe("webhook"))
	if sent > 0 {
		log.Info("sent alerts about secrets", "alerts", sent)
	}
	return time.Time{}, errors.Join(err, sendErr)
}

// beat calls the heartbeat address if every other kind of work was done lately,
// by whatever server.
func (s *Server) beat(ctx context.Context, st *store.Store, l store.Lease, _ *slog.Logger) (time.Time, error) {
	last, now, err := st.WorkTimes(ctx)
	if err != nil {
		return time.Time{}, err
	}
	for _, j := range append(s.jobs(), job{kind: store.WorkSeal, overdue: sealOverdue}) {
		if j.kind != store.WorkHeartbeat && now.Sub(last[j.kind]) > j.overdue {
			return time.Time{}, fmt.Errorf("%s: %w", j.kind, errOverdue)
		}
	}
	return time.Time{}, alert.Beat(ctx, st, l, s.alerts.heartbeat, s.observe("heartbeat"))
}

func (s *Server) observe(provider string) func(context.Context, time.Duration, bool) {
	return func(ctx context.Context, took time.Duration, ok bool) {
		s.telemetry.ProviderRequest(ctx, provider, took, ok)
	}
}

// lastWork is for the metric, which every server has.
func (s *Server) lastWork(ctx context.Context) (map[string]time.Time, error) {
	last, _, err := s.store.WorkTimes(ctx)
	return last, err
}
