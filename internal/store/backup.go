package store

import (
	"context"
	"fmt"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/jackc/pgx/v5"
)

// Snapshot is the store at one moment, for a backup.
type Snapshot struct {
	// Tx sees that moment only, and writes nothing.
	Tx pgx.Tx
	// Taken is just before the moment, by the database's clock.
	Taken time.Time
	// Schema is the version of the schema.
	Schema int
	// Root is the key that the store was under.
	Root envelope.RootKey
}

// Snapshot runs f with everything in the store as it was at one moment. Other
// servers go on writing meanwhile, and migrations wait.
func (s *Store) Snapshot(ctx context.Context, f func(Snapshot) error) error {
	options := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	return pgx.BeginTxFunc(ctx, s.pool, options, func(tx pgx.Tx) error {
		version, err := db.HoldSchema(ctx, tx)
		if err != nil {
			return err
		}
		row, err := db.New(tx).ReadStoreAndClock(ctx)
		if err != nil {
			return storeError(err)
		}
		if _, err := s.openKEK(row.Store); err != nil {
			return err
		}
		for _, root := range s.roots {
			if root.ID == row.Store.RootID {
				return f(Snapshot{Tx: tx, Taken: row.Now, Schema: version, Root: root})
			}
		}
		return ErrWrongRootKey
	})
}

// Adopt makes what tx has just restored ready for use under root. Sessions and
// setup codes from before the backup do not work any more, and rotation is
// paused.
func Adopt(ctx context.Context, tx pgx.Tx, root envelope.RootKey) error {
	s, q := &Store{roots: []envelope.RootKey{root}, tx: tx}, db.New(tx)
	row, err := q.LockStoreForKeyChange(ctx)
	if err != nil {
		return storeError(err)
	}
	if _, err := s.openKEK(row); err != nil {
		return err
	}
	if _, err := s.addMissingKeys(ctx, q, row); err != nil {
		return err
	}
	if _, err := s.ReplaceSessionKey(ctx); err != nil {
		return err
	}
	if _, err := q.SetRotationPaused(ctx, true); err != nil {
		return fmt.Errorf("pause rotation: %w", err)
	}
	return s.record(ctx, q, Operator("backup.restore"))
}

// ClaimBackup reports whether this server should make the hourly backup now. No
// other server gets it for the next BackupLease, or until PostponeBackup.
func (s *Store) ClaimBackup(ctx context.Context) (bool, error) {
	// The claim is left to servers of the release that migrated.
	if err := db.CheckNotNewer(ctx, s.pool); err != nil {
		return false, err
	}
	n, err := s.queries().ClaimBackup(ctx)
	if err != nil {
		return false, fmt.Errorf("claim the backup: %w", err)
	}
	return n > 0, nil
}

// BackupLease is how long ClaimBackup gives a server. It is also in the query.
const BackupLease = 30 * time.Minute

// PostponeBackup gives up the claim after a failure. The next try, by any
// server, is in five minutes.
func (s *Store) PostponeBackup(ctx context.Context) error { return s.queries().PostponeBackup(ctx) }

// RecordBackup notes that a backup taken at that time was uploaded.
func (s *Store) RecordBackup(ctx context.Context, taken time.Time) error {
	if err := s.queries().RecordBackup(ctx, taken); err != nil {
		return fmt.Errorf("record the backup: %w", err)
	}
	return nil
}

// LastBackup returns when the last backup that was uploaded was taken, or the
// zero time if there is none.
func (s *Store) LastBackup(ctx context.Context) (time.Time, error) {
	at, err := s.queries().ReadLastBackup(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("read the last backup: %w", err)
	}
	if at.Unix() <= 0 {
		return time.Time{}, nil
	}
	return at, nil
}

// ResumeRotation ends the pause that a restore begins. It reports whether there
// was one.
func (s *Store) ResumeRotation(ctx context.Context) (bool, error) {
	n, err := s.queries().SetRotationPaused(ctx, false)
	if err != nil {
		return false, fmt.Errorf("resume rotation: %w", err)
	}
	return n > 0, nil
}

// RotationPaused reports whether a restore has paused rotation.
func (s *Store) RotationPaused(ctx context.Context) (bool, error) {
	row, err := s.queries().ReadStore(ctx)
	if err != nil {
		return false, storeError(err)
	}
	return row.RotationPaused, nil
}
