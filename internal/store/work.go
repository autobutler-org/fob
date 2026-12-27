package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/jackc/pgx/v5"
)

// The kinds of work that servers do in the background.
const (
	WorkPreviews  = "expire-previews"
	WorkCompare   = "compare-values"
	WorkBackup    = "backup"
	WorkAlerts    = "alerts"
	WorkRotate    = "rotate"
	WorkHeartbeat = "heartbeat"
	WorkSeal      = "seal-audit"
)

// WorkKinds lists every kind of work.
func WorkKinds() []string {
	return []string{WorkPreviews, WorkCompare, WorkBackup, WorkAlerts, WorkRotate, WorkHeartbeat, WorkSeal}
}

// ErrLeaseLost is returned to a server whose lease is over: another one may be
// doing the work by now. Nothing was saved.
var ErrLeaseLost = errors.New("the lease on this work is over")

// Lease is the right to do one kind of work for a while.
type Lease struct {
	Work string
	// At is when it was claimed, by the database's clock.
	At    time.Time
	fence int64
}

// Claim gives this server the work of that kind for length, if it was last done
// at least every ago and no other server has it. Otherwise ok is false.
//
// The server that has the lease must end by Finish or Postpone. If it dies,
// another one can claim the work after length.
func (s *Store) Claim(ctx context.Context, work string, every, length time.Duration) (l Lease, ok bool, err error) {
	if work == WorkBackup {
		// A server of the previous release might miss a table that is new.
		if err := db.CheckNotNewer(ctx, s.pool); err != nil {
			return Lease{}, false, err
		}
	}
	row, err := s.queries().ClaimWork(ctx, db.ClaimWorkParams{Name: work, Every: every.Seconds(), Lease: length.Seconds()})
	if errors.Is(err, pgx.ErrNoRows) {
		return Lease{}, false, nil
	}
	if err != nil {
		return Lease{}, false, fmt.Errorf("claim work: %w", err)
	}
	return Lease{work, row.Now, row.Fence}, true, nil
}

// Holds returns ErrLeaseLost if l is over. Ask right before calling another
// service.
func (s *Store) Holds(ctx context.Context, l Lease) error { return l.hold(ctx, s.queries()) }

// hold keeps other servers from claiming the work until q's transaction ends. It
// comes last in the transaction, so that nothing is saved after the lease.
func (l Lease) hold(ctx context.Context, q *db.Queries) error {
	n, err := q.HoldLease(ctx, db.HoldLeaseParams{Name: l.Work, Fence: l.fence})
	return l.check(n, err)
}

func (l Lease) check(n int64, err error) error {
	if err != nil {
		return fmt.Errorf("check the lease: %w", err)
	}
	if n == 0 {
		return ErrLeaseLost
	}
	return nil
}

// Finish ends l and records that the work was done, as of at.
func (s *Store) Finish(ctx context.Context, l Lease, at time.Time) error {
	return l.check(s.queries().FinishWork(ctx, db.FinishWorkParams{At: at, Name: l.Work, Fence: l.fence}))
}

// Postpone ends l after a failure. Any server may try again after wait.
func (s *Store) Postpone(ctx context.Context, l Lease, wait time.Duration) error {
	return l.check(s.queries().PostponeWork(ctx, db.PostponeWorkParams{Wait: wait.Seconds(), Name: l.Work, Fence: l.fence}))
}

// WorkTimes returns when each kind of work was last done, and the time now, by
// the database's clock. It leaves out what was never done.
func (s *Store) WorkTimes(ctx context.Context) (last map[string]time.Time, now time.Time, err error) {
	rows, err := s.queries().ListWork(ctx)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("list work: %w", err)
	}
	last = map[string]time.Time{}
	for _, r := range rows {
		now = r.Now
		if r.RanAt.Unix() > 0 {
			last[r.Name] = r.RanAt
		}
	}
	return last, now, nil
}
