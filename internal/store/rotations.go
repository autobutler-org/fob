package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/jackc/pgx/v5"
)

var (
	// ErrRotating is returned for a change that a rotation in progress would
	// undo, or that would undo it.
	ErrRotating = errors.New("a rotation of it is in progress: wait for it, or end it with `fob rotate --abort`")
	// ErrNoRotation is returned when there is none to abort.
	ErrNoRotation = errors.New("no rotation of it is in progress")
	// ErrRevoking is returned for an abort that comes too late.
	ErrRevoking = errors.New("the old credential is being revoked already, so there is nothing to go back to")
	// ErrRotationPaused is returned while a restore has paused rotation.
	ErrRotationPaused = errors.New("rotation is paused since a restore: run `fob rotate --resume`")
	// ErrRotationChanged is returned when a rotation is no longer as the caller
	// read it, such as after an abort. Nothing was saved.
	ErrRotationChanged = errors.New("the rotation is in another state by now")
)

// MethodServer is the Method of what a server does by itself.
const MethodServer = "server"

// RotationState is how far a rotation has come.
type RotationState string

// The states. Each is saved before the outside calls that it is for.
const (
	// RotationPlanned rotations have to make the new credential.
	RotationPlanned RotationState = "planned"
	// RotationCreated ones have stored it, and have to try it.
	RotationCreated RotationState = "created"
	// RotationVerified ones have to make it the current version.
	RotationVerified RotationState = "verified"
	// RotationPublished ones wait for a backup that has it.
	RotationPublished RotationState = "published"
	// RotationDraining ones wait for the readers of the old one, and then
	// revoke it.
	RotationDraining RotationState = "draining"
	// RotationDone is the end.
	RotationDone RotationState = "done"
	// RotationFailed ones have to remove the new credential, and then are
	// finished too. The old version is current.
	RotationFailed RotationState = "failed"
)

const (
	// ReasonAborted is the Reason of a rotation that a person ended.
	ReasonAborted = "aborted"
	// ReasonInUse is that of one that waits, because someone still uses the
	// credential that it is about to touch.
	ReasonInUse = "in-use"
)

const (
	// giveUpAfter is how long a rotation is tried before it fails. After it has
	// published the new version it is tried forever.
	giveUpAfter = 24 * time.Hour
	// The wait between tries doubles from the first to the last.
	firstRetry, lastRetry = time.Minute, time.Hour
)

// Rotation is one run that replaces a credential. Everything about it is in the
// database, so that any server can go on with it.
type Rotation struct {
	Address
	// Number counts the rotations of this secret.
	Number int64
	// ID is random. Credentials elsewhere are named after it, so that nobody
	// takes those of another store, or of a restored copy of this one, for
	// their own.
	ID string
	// Rotator and Settings are what the server config said when it began.
	Rotator  string
	Settings json.RawMessage
	State    RotationState
	// Old and New are versions. New is 0 until there is one.
	Old, New int64
	// Revoking is set for good before the old credential is first revoked.
	Revoking bool
	// Reason is why it failed: ReasonAborted, or the state in which it did. Until
	// then it is empty, or ReasonInUse if that is why the last try did not work.
	Reason string
	// Failures counts the tries in this state that failed, the first of them at
	// FailingSince.
	Failures     int
	FailingSince time.Time
	StartedAt    time.Time
	// BackupAfter is after the new version was committed, and DrainUntil the end
	// of the grace period: that of the old credential, or of the new one after an
	// abort. Both are zero until known, like FinishedAt.
	BackupAfter, DrainUntil time.Time
	NextAt                  time.Time
	FinishedAt              time.Time
}

// Finished reports whether nothing is left to do.
func (r Rotation) Finished() bool { return !r.FinishedAt.IsZero() }

// Published reports whether the new version is the current one.
func (r Rotation) Published() bool {
	return slices.Contains([]RotationState{RotationPublished, RotationDraining, RotationDone}, r.State)
}

// plan is the part that is encrypted, because it says which credentials to touch
// and how. The rest is dates and states, as of a version.
type plan struct {
	ID       string          `json:"id"`
	Rotator  string          `json:"rotator"`
	Settings json.RawMessage `json:"settings"`
}

func openRotation(k kek, r db.Rotation) (Rotation, error) {
	a := Address{r.Project, r.Secret, r.Environment}
	plaintext, err := envelope.Open(k.key, k.bind(envelope.PurposeRotation, a, r.Number), r.Plan)
	if err != nil {
		return Rotation{}, fmt.Errorf("decrypt rotation %d of %s: %w", r.Number, a, err)
	}
	var p plan
	if err := json.Unmarshal(plaintext, &p); err != nil {
		return Rotation{}, fmt.Errorf("decode rotation %d of %s: %w", r.Number, a, err)
	}
	at := func(t *time.Time) time.Time {
		if t == nil {
			return time.Time{}
		}
		return *t
	}
	return Rotation{
		Address: a, Number: r.Number, ID: p.ID, Rotator: p.Rotator, Settings: p.Settings, State: RotationState(r.State),
		Old: r.OldVersion, New: r.NewVersion, Revoking: r.Revoking, Reason: r.Reason,
		Failures: int(r.Failures), FailingSince: at(r.FailingSince), StartedAt: r.StartedAt,
		BackupAfter: at(r.BackupAfter), DrainUntil: at(r.DrainUntil), NextAt: r.NextAt, FinishedAt: at(r.FinishedAt),
	}, nil
}

func (r Rotation) save(ctx context.Context, q *db.Queries, k kek) (Rotation, error) {
	at := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	row, err := q.SaveRotation(ctx, db.SaveRotationParams{
		State: string(r.State), NewVersion: r.New, Revoking: r.Revoking, Reason: r.Reason, Failures: int32(r.Failures),
		FailingSince: at(r.FailingSince), BackupAfter: at(r.BackupAfter), DrainUntil: at(r.DrainUntil), NextAt: r.NextAt, FinishedAt: at(r.FinishedAt),
		Project: r.Project, Secret: r.Secret, Environment: r.Environment, Number: r.Number,
	})
	if err != nil {
		return Rotation{}, err
	}
	return openRotation(k, row)
}

// refuseWhileRotating returns ErrRotating while a rotation of a is in progress.
// The caller has locked the secret.
func refuseWhileRotating(ctx context.Context, q *db.Queries, a Address) error {
	rotating, err := q.IsRotating(ctx, db.IsRotatingParams(a))
	if err == nil && rotating {
		err = fmt.Errorf("%s: %w", a, ErrRotating)
	}
	return err
}

// refuseRotating returns ErrRotating if one of the secrets has a rotation that is
// not finished in some environment. The caller has the shape FOR UPDATE.
func refuseRotating(ctx context.Context, q *db.Queries, project string, secrets []string) error {
	rotating, err := q.ListRotating(ctx, project)
	if err != nil {
		return err
	}
	for _, name := range rotating {
		if slices.Contains(secrets, name) {
			return fmt.Errorf("secret %s: %w", name, ErrRotating)
		}
	}
	return nil
}

// StartRotation plans a rotation of a, which must have a value, for whatever
// server does the work next. Settings are those of the rotator.
//
// A server that starts one by schedule passes its lease, and the version it found
// to be old: another server may have replaced that since. Both are zero for a
// person, whose request has its own entry in the audit log.
func (s *Store) StartRotation(ctx context.Context, l *Lease, a Address, old int64, rotator string, settings json.RawMessage) (Rotation, error) {
	if err := a.validate(); err != nil {
		return Rotation{}, err
	}
	var started Rotation
	err := s.withEntry(ctx, l, func(q *db.Queries, k kek) (*Entry, error) {
		if row, err := q.ReadStore(ctx); err != nil {
			return nil, err
		} else if row.RotationPaused {
			return nil, ErrRotationPaused
		}
		declared, err := writable(ctx, q, k, a)
		if err != nil {
			return nil, err
		}
		if declared.ExpiryRequired() {
			return nil, ErrNoExpiry // a rotator cannot tell one
		}
		if _, err := q.LockSecret(ctx, db.LockSecretParams(a)); errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		} else if err != nil {
			return nil, err
		}
		current, err := q.ReadVersion(ctx, db.ReadVersionParams{Project: a.Project, Secret: a.Secret, Environment: a.Environment})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		if old != 0 && old != current.SecretVersion.Version {
			return nil, ErrConflict
		}
		last, err := q.ReadLastRotationNumber(ctx, db.ReadLastRotationNumberParams(a))
		if err != nil {
			return nil, err
		}
		if last.Unfinished > 0 {
			return nil, ErrRotating
		}
		number := last.Number + 1
		plaintext, err := json.Marshal(plan{newID(), rotator, settings})
		if err != nil {
			return nil, err
		}
		sealed, err := envelope.Seal(k.key, k.bind(envelope.PurposeRotation, a, number), plaintext)
		if err != nil {
			return nil, err
		}
		row, err := q.InsertRotation(ctx, db.InsertRotationParams{
			Project: a.Project, Secret: a.Secret, Environment: a.Environment, Number: number, Plan: sealed, OldVersion: current.SecretVersion.Version,
		})
		if err != nil {
			return nil, err
		}
		started, err = openRotation(k, row)
		return entryOfRotation(started, "rotation.planned"), err
	})
	if err != nil {
		return Rotation{}, fmt.Errorf("start a rotation of %s: %w", a, err)
	}
	return started, nil
}

func entryOfRotation(r Rotation, action string) *Entry {
	return &Entry{Action: action, Method: MethodServer, Project: r.Project, Secret: r.Secret, Environment: r.Environment, Version: r.New}
}

// withEntry is inWrite for work that is done under a lease and leaves the entry
// that f returns in the audit log, if any. Without a lease Do writes one.
func (s *Store) withEntry(ctx context.Context, l *Lease, f func(*db.Queries, kek) (*Entry, error)) error {
	var entry *Entry
	err := s.inWrite(ctx, func(q *db.Queries, k kek) (err error) {
		if entry, err = f(q, k); err != nil || l == nil {
			return err
		}
		if entry != nil {
			if err := s.record(ctx, q, entry); err != nil {
				return err
			}
		}
		return l.hold(ctx, q)
	})
	if err == nil && l != nil && entry != nil && s.copyTo != nil {
		s.copyTo(*entry)
	}
	return err
}

// rotationTx is a change of one rotation, under every lock that it needs.
type rotationTx struct {
	*db.Queries
	kek
	shape  shape.Registered
	secret db.LockSecretRow
	now    time.Time
}

// change saves what f does to r, if l is not over and r is still as the caller
// read it. A new state is due at once, unless f says otherwise.
func (s *Store) change(ctx context.Context, l *Lease, r Rotation, f func(context.Context, rotationTx, *Rotation) error) (Rotation, error) {
	var saved Rotation
	err := s.withEntry(ctx, l, func(q *db.Queries, k kek) (*Entry, error) {
		tx, before, err := lockRotation(ctx, q, k, r.Address, r.Number)
		if err != nil {
			return nil, err
		}
		if before.State != r.State || before.Revoking != r.Revoking || before.Finished() != r.Finished() {
			return nil, ErrRotationChanged
		}
		next := before
		if err := f(ctx, tx, &next); err != nil {
			return nil, err
		}
		if next.State != before.State {
			next.Failures, next.FailingSince = 0, time.Time{}
			if next.State != RotationFailed {
				next.Reason = ""
			}
		}
		if saved, err = next.save(ctx, q, k); err != nil {
			return nil, err
		}
		switch {
		case next.State != before.State:
			return entryOfRotation(saved, "rotation."+string(saved.State)), nil
		case next.Revoking != before.Revoking:
			return entryOfRotation(saved, "rotation.revoke"), nil
		}
		return nil, nil
	})
	if err != nil {
		return Rotation{}, fmt.Errorf("save the rotation of %s: %w", r.Address, err)
	}
	return saved, nil
}

func lockRotation(ctx context.Context, q *db.Queries, k kek, a Address, number int64) (rotationTx, Rotation, error) {
	registered, err := lockShape(ctx, q, k, a.Project)
	if err != nil {
		return rotationTx{}, Rotation{}, err
	}
	secret, err := q.LockSecret(ctx, db.LockSecretParams(a))
	if err != nil {
		return rotationTx{}, Rotation{}, err
	}
	row, err := q.LockRotation(ctx, db.LockRotationParams{Project: a.Project, Secret: a.Secret, Environment: a.Environment, Number: number})
	if err != nil {
		return rotationTx{}, Rotation{}, err
	}
	r, err := openRotation(k, row.Rotation)
	return rotationTx{q, k, registered, secret, row.Now}, r, err
}

// setState changes the state of a version, unless that was destroyed. To make one
// current, make the current one something else first.
func (tx rotationTx) setState(ctx context.Context, a Address, version int64, state string) error {
	n, err := tx.SetVersionState(ctx, db.SetVersionStateParams{State: state, Project: a.Project, Secret: a.Secret, Environment: a.Environment, Version: version})
	if err != nil {
		return err
	}
	if n == 0 && state == stateCurrent {
		return ErrNotFound
	}
	if state != stateCurrent {
		return nil
	}
	// The declaration may have changed since the version was written.
	declared, ok := tx.shape.Secrets[a.Secret]
	if !ok {
		return nil
	}
	row, err := tx.ReadVersion(ctx, db.ReadVersionParams{Project: a.Project, Secret: a.Secret, Environment: a.Environment, Version: version})
	if err != nil {
		return err
	}
	v, err := openVersion(tx.kek, a, row.SecretVersion)
	if err != nil {
		return err
	}
	return tx.SetFieldCount(ctx, db.SetFieldCountParams{
		FieldCount: int32(countDeclared(declared.Secret, v.Fields)), Project: a.Project, Secret: a.Secret, Environment: a.Environment, Version: version,
	})
}

// isCurrent reports whether version is the current one of a.
func (tx rotationTx) isCurrent(ctx context.Context, a Address, version int64) (bool, error) {
	row, err := tx.ReadVersion(ctx, db.ReadVersionParams{Project: a.Project, Secret: a.Secret, Environment: a.Environment})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return row.SecretVersion.Version == version, err
}

// SaveCredential stores the new credential of a planned rotation as a version
// that nobody can read yet.
func (s *Store) SaveCredential(ctx context.Context, l Lease, r Rotation, fields map[string]redact.Value) (Rotation, error) {
	plaintext, err := encodeFields(fields)
	if err != nil {
		return Rotation{}, err
	}
	return s.change(ctx, &l, r, func(ctx context.Context, tx rotationTx, r *Rotation) error {
		declared, ok := tx.shape.Secrets[r.Secret]
		if !ok {
			return shape.ErrUndeclared
		}
		if err := declared.Check(fields); err != nil {
			return err
		}
		r.New, r.State, r.NextAt = tx.secret.LatestVersion+1, RotationCreated, tx.now
		return addVersion(ctx, tx.Queries, tx.kek, r.Address, statePending, r.New, plaintext, len(fields), nil)
	})
}

// VerifiedRotation records that the new credential works.
func (s *Store) VerifiedRotation(ctx context.Context, l Lease, r Rotation) (Rotation, error) {
	return s.change(ctx, &l, r, func(_ context.Context, tx rotationTx, r *Rotation) error {
		r.State, r.NextAt = RotationVerified, tx.now
		return nil
	})
}

// PublishRotation makes the new version the current one, and the old one the
// previous. Both can be read by number until the old one is revoked, and longer.
func (s *Store) PublishRotation(ctx context.Context, l Lease, r Rotation) (Rotation, error) {
	return s.change(ctx, &l, r, func(ctx context.Context, tx rotationTx, r *Rotation) error {
		// A server of the previous release may have let someone write.
		if current, err := tx.isCurrent(ctx, r.Address, r.Old); err != nil {
			return err
		} else if !current {
			return ErrConflict
		}
		r.State, r.NextAt = RotationPublished, tx.now
		if err := tx.setState(ctx, r.Address, r.Old, statePrevious); err != nil {
			return err
		}
		return tx.setState(ctx, r.Address, r.New, stateCurrent)
	})
}

// AwaitBackup notes a moment after the new version was committed. Only a backup
// that was taken later is sure to have it. It is a transaction of its own because
// the time inside a transaction is that of its beginning.
func (s *Store) AwaitBackup(ctx context.Context, l Lease, r Rotation) (Rotation, error) {
	return s.change(ctx, &l, r, func(_ context.Context, tx rotationTx, r *Rotation) error {
		r.BackupAfter, r.NextAt = tx.now, tx.now
		return nil
	})
}

// DrainRotation begins the grace period.
func (s *Store) DrainRotation(ctx context.Context, l Lease, r Rotation, grace time.Duration) (Rotation, error) {
	return s.change(ctx, &l, r, func(_ context.Context, tx rotationTx, r *Rotation) error {
		r.State, r.DrainUntil = RotationDraining, tx.now.Add(grace)
		r.NextAt = r.DrainUntil
		return nil
	})
}

// BeginRevoking makes it too late for an abort. It comes before the first call
// that revokes the old credential, so that such a call is right whenever it
// arrives.
func (s *Store) BeginRevoking(ctx context.Context, l Lease, r Rotation) (Rotation, error) {
	return s.change(ctx, &l, r, func(ctx context.Context, tx rotationTx, r *Rotation) error {
		if current, err := tx.isCurrent(ctx, r.Address, r.New); err != nil {
			return err
		} else if !current {
			return ErrConflict
		}
		if tx.now.Before(r.DrainUntil) {
			return ErrRotationChanged
		}
		r.Revoking, r.Reason = true, ""
		return nil
	})
}

// FinishRotation ends a rotation whose old credential is revoked, or a failed one
// whose new credential is removed.
func (s *Store) FinishRotation(ctx context.Context, l Lease, r Rotation) (Rotation, error) {
	return s.change(ctx, &l, r, func(ctx context.Context, tx rotationTx, r *Rotation) error {
		r.FinishedAt, r.NextAt = tx.now, tx.now
		r.Failures, r.FailingSince = 0, time.Time{}
		if r.State == RotationFailed {
			return nil
		}
		if !r.Revoking {
			return ErrRotationChanged
		}
		r.State = RotationDone
		return tx.setState(ctx, r.Address, r.Old, stateRevoked)
	})
}

// RetryRotation records that the work of r's state failed, and when to try again.
// If that has gone on for a day and the new version is not published, the rotation
// fails. reason is ReasonInUse or empty.
func (s *Store) RetryRotation(ctx context.Context, l Lease, r Rotation, reason string) (Rotation, error) {
	return s.change(ctx, &l, r, func(ctx context.Context, tx rotationTx, r *Rotation) error {
		if r.FailingSince.IsZero() {
			r.FailingSince = tx.now
		}
		if !r.Published() && r.State != RotationFailed && tx.now.Sub(r.FailingSince) >= giveUpAfter {
			return tx.fail(ctx, r, string(r.State))
		}
		if r.State != RotationFailed {
			r.Reason = reason
		}
		r.NextAt = tx.now.Add(min(lastRetry, firstRetry<<min(r.Failures, 10)))
		r.Failures++
		return nil
	})
}

// fail makes the old version current again, and leaves it to a server to remove
// the new credential.
func (tx rotationTx) fail(ctx context.Context, r *Rotation, reason string) error {
	current := false
	if r.New != 0 {
		var err error
		if current, err = tx.isCurrent(ctx, r.Address, r.New); err != nil {
			return err
		}
		if err := tx.setState(ctx, r.Address, r.New, stateRevoked); err != nil {
			return err
		}
	}
	if current {
		if err := tx.setState(ctx, r.Address, r.Old, stateCurrent); err != nil {
			return err
		}
	}
	r.State, r.Reason, r.NextAt = RotationFailed, reason, tx.now
	return nil
}

// AbortRotation goes back to the old version, unless the old credential is being
// revoked already. If the new one was current, it is removed after grace, because
// someone may have it.
func (s *Store) AbortRotation(ctx context.Context, a Address, grace time.Duration) (Rotation, error) {
	r, err := s.LastRotation(ctx, a)
	if errors.Is(err, ErrNotFound) {
		err = ErrNoRotation
	}
	if err != nil {
		return Rotation{}, err
	}
	var saved Rotation
	err = s.inWrite(ctx, func(q *db.Queries, k kek) error {
		tx, r, err := lockRotation(ctx, q, k, a, r.Number)
		switch {
		case err != nil:
			return err
		case r.Finished() || r.State == RotationFailed:
			return ErrNoRotation
		case r.Revoking:
			return ErrRevoking
		}
		published := r.Published()
		if err := tx.fail(ctx, &r, ReasonAborted); err != nil {
			return err
		}
		if published {
			r.DrainUntil = tx.now.Add(grace)
			r.NextAt = r.DrainUntil
		}
		r.Failures, r.FailingSince = 0, time.Time{}
		saved, err = r.save(ctx, q, k)
		return err
	})
	if err != nil {
		return Rotation{}, fmt.Errorf("abort the rotation of %s: %w", a, err)
	}
	return saved, nil
}

// SweptRotation records that orphans of a finished rotation were looked for, and
// when to look again.
func (s *Store) SweptRotation(ctx context.Context, l Lease, r Rotation, wait time.Duration) error {
	_, err := s.change(ctx, &l, r, func(_ context.Context, tx rotationTx, r *Rotation) error {
		r.NextAt = tx.now.Add(wait)
		return nil
	})
	return err
}

// RotationWork returns the rotations that a server has something to do for, and
// last the finished ones to look for orphans of. One that cannot be read does not
// keep it from the others: then it returns those and an error.
func (s *Store) RotationWork(ctx context.Context) ([]Rotation, error) {
	rows, err := s.queries().ListRotationWork(ctx)
	if err != nil {
		return nil, fmt.Errorf("list rotations: %w", err)
	}
	var list []Rotation
	var errs error
	for _, row := range rows {
		k, err := s.openKEK(row.Store)
		if err != nil {
			return nil, err
		}
		r, err := openRotation(k, row.Rotation)
		if err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		list = append(list, r)
	}
	return list, errs
}

// LastRotations returns the last rotation of every secret that has one.
func (s *Store) LastRotations(ctx context.Context) (map[Address]Rotation, error) {
	rows, err := s.queries().ListLastRotations(ctx)
	if err != nil {
		return nil, fmt.Errorf("list the last rotations: %w", err)
	}
	last := make(map[Address]Rotation, len(rows))
	for _, row := range rows {
		k, err := s.openKEK(row.Store)
		if err != nil {
			return nil, err
		}
		r, err := openRotation(k, row.Rotation)
		if err != nil {
			return nil, err
		}
		last[r.Address] = r
	}
	return last, nil
}

// LastRotation returns the last rotation of a, or ErrNotFound.
func (s *Store) LastRotation(ctx context.Context, a Address) (Rotation, error) {
	if err := a.validate(); err != nil {
		return Rotation{}, err
	}
	row, err := s.queries().ReadLastRotation(ctx, db.ReadLastRotationParams(a))
	if errors.Is(err, pgx.ErrNoRows) {
		return Rotation{}, fmt.Errorf("a rotation of %s: %w", a, ErrNotFound)
	}
	if err != nil {
		return Rotation{}, fmt.Errorf("read the rotation of %s: %w", a, err)
	}
	k, err := s.openKEK(row.Store)
	if err != nil {
		return Rotation{}, err
	}
	return openRotation(k, row.Rotation)
}

// Credentials returns the fields of a rotation's old and new version. Each is nil
// if there is none, and gone is set if the new one was destroyed, so that nobody
// can tell which credential it was.
func (s *Store) Credentials(ctx context.Context, r Rotation) (old, made map[string]redact.Value, gone bool, err error) {
	read := func(version int64) (map[string]redact.Value, error) {
		if version == 0 {
			return nil, nil
		}
		v, err := s.read(ctx, r.Address, version)
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return v.Fields, err
	}
	if old, err = read(r.Old); err != nil {
		return nil, nil, false, err
	}
	if made, err = read(r.New); err != nil {
		return nil, nil, false, err
	}
	return old, made, r.New != 0 && made == nil, nil
}
