package rotate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

const (
	// callTimeout is the most time one call to a Rotator may take.
	callTimeout = 30 * time.Second
	// After each sweep that worked the next is a day later, and otherwise sooner.
	sweepAgain, sweepRetry = 24 * time.Hour, time.Hour
)

// The results of a rotation, for a metric.
const (
	ResultDone    = "done"
	ResultFailed  = "failed"
	ResultAborted = "aborted"
)

// Results lists every result.
func Results() []string { return []string{ResultDone, ResultFailed, ResultAborted} }

// Worker does the rotations that are due.
type Worker struct {
	Store *store.Store
	// Secrets is what the server config says about each secret.
	Secrets map[store.Address]Settings
	// Rotators are those of each kind.
	Rotators map[string]Rotator
	// Finished is told about each rotation that ended, and how.
	Finished func(rotator, result string)
	// Failed is told about work that did not succeed and will be tried again.
	// The error's text can hold anything.
	Failed func(rotator string, err error)
	// step is called where a test stops the server: around every call and every
	// commit.
	step func()
}

func (w *Worker) at() {
	if w.step != nil {
		w.step()
	}
}

// Run does what is due: it starts rotations, and takes each one as far as it can
// go now. ctx must end before the lease does. While a restore has paused rotation
// it does nothing.
//
// ponytail: one rotation after another on one server. Give each a lease of its
// own when there are so many that they are late.
func (w *Worker) Run(ctx context.Context, l store.Lease) error {
	if paused, err := w.Store.RotationPaused(ctx); err != nil || paused {
		return err
	}
	if err := w.schedule(ctx, l); err != nil {
		return err
	}
	list, unreadable := w.Store.RotationWork(ctx)
	for _, r := range list {
		if err := w.advance(ctx, l, r); err != nil {
			return errors.Join(err, unreadable)
		}
	}
	return unreadable
}

// due returns the secrets that Fob rotates and whose version is too old, in order,
// with the version and since when.
func due(shapes map[string]store.Shape, secrets map[store.Address]Settings, now time.Time) []store.Deadline {
	var list []store.Deadline
	for _, project := range slices.Sorted(maps.Keys(shapes)) {
		for _, d := range shapes[project].Deadlines(project) {
			if s, ok := secrets[d.Address]; ok && s.Automatic() && d.Kind == store.DeadlineRotation && !now.Before(d.At) {
				list = append(list, d)
			}
		}
	}
	return list
}

func (w *Worker) schedule(ctx context.Context, l store.Lease) error {
	if !slices.ContainsFunc(slices.Collect(maps.Values(w.Secrets)), Settings.Automatic) {
		return nil
	}
	shapes, err := w.Store.Shapes(ctx)
	if err != nil {
		return err
	}
	last, err := w.Store.LastRotations(ctx)
	if err != nil {
		return err
	}
	for _, d := range due(shapes, w.Secrets, l.At) {
		if r, ok := last[d.Address]; ok && (!r.Finished() || r.State == store.RotationFailed && l.At.Sub(r.FinishedAt) < day) {
			continue
		}
		w.at()
		_, err := start(ctx, w.Store, &l, d.Address, d.Version, w.Secrets[d.Address], shapes[d.Project])
		w.at()
		if stop := w.stops(ctx, err); stop != nil {
			return stop
		}
		if err != nil {
			w.Failed(w.Secrets[d.Address].With, err)
		}
	}
	return nil
}

// Start plans a rotation that a person asked for. A server does the rest.
func Start(ctx context.Context, st *store.Store, secrets map[store.Address]Settings, a store.Address) (store.Rotation, error) {
	s, ok := secrets[a]
	if !ok || !s.Automatic() {
		return store.Rotation{}, ErrNoRotator
	}
	registered, err := st.Shape(ctx, a.Project)
	if err != nil {
		return store.Rotation{}, err
	}
	return start(ctx, st, nil, a, 0, s, registered)
}

// Abort ends a rotation that a person does not want to go on. What was handed out
// already works until the grace period ends, unless it is a random value: Fob does
// not end those anyway.
func Abort(ctx context.Context, st *store.Store, a store.Address) (store.Rotation, error) {
	r, err := st.LastRotation(ctx, a)
	if errors.Is(err, store.ErrNotFound) {
		err = store.ErrNoRotation
	}
	if err != nil {
		return store.Rotation{}, err
	}
	var grace time.Duration
	if r.Rotator != KindRandom {
		var s Settings
		if err := json.Unmarshal(r.Settings, &s); err != nil {
			return store.Rotation{}, fmt.Errorf("decode the settings: %w", err)
		}
		grace, _ = shape.ParsePeriod(s.Grace)
	}
	return st.AbortRotation(ctx, a, grace)
}

func start(ctx context.Context, st *store.Store, l *store.Lease, a store.Address, old int64, s Settings, registered store.Shape) (store.Rotation, error) {
	declared, ok := registered.Secrets[a.Secret]
	if !ok {
		return store.Rotation{}, shape.ErrUndeclared
	}
	if err := suitable(s, declared.Secret); err != nil {
		return store.Rotation{}, err
	}
	settings, err := json.Marshal(s)
	if err != nil {
		return store.Rotation{}, err
	}
	return st.StartRotation(ctx, l, a, old, s.With, settings)
}

// stops returns an error if this server cannot go on with any rotation.
func (*Worker) stops(ctx context.Context, err error) error {
	if errors.Is(err, store.ErrLeaseLost) || store.Unavailable(err) && !errors.Is(err, ErrCall) {
		return err
	}
	return ctx.Err()
}

// advance takes r as far as it can go now.
func (w *Worker) advance(ctx context.Context, l store.Lease, r store.Rotation) error {
	for again := true; again; {
		next, more, err := w.next(ctx, l, r)
		if stop := w.stops(ctx, err); stop != nil {
			return stop
		}
		if errors.Is(err, store.ErrRotationChanged) {
			return nil // such as by an abort: the next round reads it again
		}
		if err != nil {
			w.Failed(r.Rotator, err)
			w.at()
			if r.Finished() {
				err = w.Store.SweptRotation(ctx, l, r, sweepRetry)
			} else {
				reason := ""
				if errors.Is(err, ErrInUse) {
					reason = store.ReasonInUse
				}
				_, err = w.Store.RetryRotation(ctx, l, r, reason)
			}
			w.at()
			if errors.Is(err, store.ErrRotationChanged) {
				return nil
			}
			return err
		}
		if next.Finished() && !r.Finished() {
			w.Finished(r.Rotator, result(next))
		}
		r, again = next, more
	}
	return nil
}

func result(r store.Rotation) string {
	switch {
	case r.State == store.RotationDone:
		return ResultDone
	case r.Reason == store.ReasonAborted:
		return ResultAborted
	}
	return ResultFailed
}

// next does the work of r's state and saves the next one. more is false when
// there is nothing else to do for now.
func (w *Worker) next(ctx context.Context, l store.Lease, r store.Rotation) (next store.Rotation, more bool, err error) {
	rotator, ok := w.Rotators[r.Rotator]
	if !ok {
		return r, false, ErrNoRotator
	}
	j := Job{ID: r.ID, Address: r.Address}
	if err := json.Unmarshal(r.Settings, &j.Settings); err != nil {
		return r, false, fmt.Errorf("decode the settings: %w", err)
	}
	old, made, gone, err := w.Store.Credentials(ctx, r)
	if err != nil {
		return r, false, err
	}
	j.Old = old
	// Without it a rotation that never made anything can still be cleaned up, or a
	// wrong name in the config would keep the secret locked.
	if j.Settings.Admin != "" && !r.Finished() && (r.State != store.RotationFailed || made != nil) {
		if j.Admin, err = readAdmin(ctx, w.Store, j.Settings); err != nil {
			return r, false, err
		}
	}
	call := func(f func(context.Context) error) error { return w.call(ctx, l, f) }
	save := func(f func(context.Context, store.Lease, store.Rotation) (store.Rotation, error)) (store.Rotation, bool, error) {
		w.at()
		saved, err := f(ctx, l, r)
		w.at()
		return saved, err == nil, err
	}

	if r.Finished() {
		if r.State == store.RotationFailed {
			made = nil
		} else if gone {
			return r, false, w.Store.SweptRotation(ctx, l, r, sweepAgain) // it may still be in use
		}
		if err := call(func(ctx context.Context) error { return rotator.Sweep(ctx, j, made) }); err != nil {
			return r, false, err
		}
		w.at()
		err := w.Store.SweptRotation(ctx, l, r, sweepAgain)
		w.at()
		return r, false, err
	}
	switch r.State {
	case store.RotationPlanned:
		var fields Fields
		if err := call(func(ctx context.Context) (err error) { fields, err = rotator.Create(ctx, j); return err }); err != nil {
			return r, false, err
		}
		return save(func(ctx context.Context, l store.Lease, r store.Rotation) (store.Rotation, error) {
			return w.Store.SaveCredential(ctx, l, r, fields)
		})
	case store.RotationCreated:
		// Now that it is known which one counts.
		if err := call(func(ctx context.Context) error { return rotator.Sweep(ctx, j, made) }); err != nil {
			return r, false, err
		}
		if err := call(func(ctx context.Context) error { return rotator.Enable(ctx, j, made) }); err != nil {
			return r, false, err
		}
		if err := call(func(ctx context.Context) error { return rotator.Verify(ctx, j, made) }); err != nil {
			return r, false, err
		}
		return save(w.Store.VerifiedRotation)
	case store.RotationVerified:
		return save(w.Store.PublishRotation)
	case store.RotationPublished:
		if r.BackupAfter.IsZero() {
			return save(w.Store.AwaitBackup)
		}
		if j.Settings.NeedsBackup {
			if last, err := w.Store.LastBackup(ctx); err != nil || !last.After(r.BackupAfter) {
				return r, false, err
			}
		}
		grace, ok := shape.ParsePeriod(j.Settings.Grace)
		if !ok {
			return r, false, errors.New("the grace period is not one")
		}
		next, _, err := save(func(ctx context.Context, l store.Lease, r store.Rotation) (store.Rotation, error) {
			return w.Store.DrainRotation(ctx, l, r, grace)
		})
		return next, false, err
	case store.RotationDraining:
		if err := call(func(ctx context.Context) error { return rotator.Verify(ctx, j, made) }); err != nil {
			return r, false, err
		}
		if !r.Revoking {
			// Before it is too late for an abort.
			if err := call(func(ctx context.Context) error { return rotator.Unused(ctx, j) }); err != nil {
				return r, false, err
			}
			return save(w.Store.BeginRevoking)
		}
		if err := call(func(ctx context.Context) error { return rotator.Revoke(ctx, j) }); err != nil {
			return r, false, err
		}
		return save(w.Store.FinishRotation)
	case store.RotationFailed:
		if err := call(func(ctx context.Context) error { return rotator.Remove(ctx, j, made) }); err != nil {
			return r, false, err
		}
		return save(w.Store.FinishRotation)
	case store.RotationDone: // is finished
	}
	return r, false, fmt.Errorf("%q is not a state that this server knows", r.State)
}

// call runs f if this server still has the lease, and for at most half of the
// time that is left, so that it ends first.
func (w *Worker) call(ctx context.Context, l store.Lease, f func(context.Context) error) error {
	w.at()
	if err := w.Store.Holds(ctx, l); err != nil {
		return err
	}
	limit := callTimeout
	if end, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(end)/2)
	}
	limited, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	err := limited.Err()
	if err == nil {
		err = f(limited)
	}
	w.at()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCall, err)
	}
	return nil
}

// Backlog returns how many rotations are waiting for a server, and for how long
// the first of them has. That is one that is due, one that began and is not in its
// grace period yet, one whose grace period is over, and one that failed and still
// has to be cleaned up.
func Backlog(ctx context.Context, st *store.Store, secrets map[store.Address]Settings) (waiting int, lag time.Duration, err error) {
	shapes, err := st.Shapes(ctx)
	if err != nil {
		return 0, 0, err
	}
	last, err := st.LastRotations(ctx)
	if err != nil {
		return 0, 0, err
	}
	now := time.Now()
	since := map[store.Address]time.Time{}
	for _, d := range due(shapes, secrets, now) {
		since[d.Address] = d.At
	}
	for a, r := range last {
		if r.Finished() {
			continue
		}
		at := r.StartedAt
		if !r.DrainUntil.IsZero() {
			at = r.DrainUntil
		}
		if at.After(now) {
			continue
		}
		if first, ok := since[a]; !ok || at.Before(first) {
			since[a] = at
		}
	}
	if len(since) == 0 {
		return 0, 0, nil
	}
	first := slices.MinFunc(slices.Collect(maps.Values(since)), time.Time.Compare)
	return len(since), max(0, now.Sub(first)), nil
}
