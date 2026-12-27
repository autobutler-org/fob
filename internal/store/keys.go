package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// kek is the store's key-encryption key, unwrapped.
//
// It is never cached. Each read and write gets the wrapped KEK in the same
// snapshot as the row it wraps, so a server cannot hold an outdated one, and
// unwrapping it is one AES operation on 32 bytes.
type kek struct {
	storeID, id string
	key         redact.Value
}

func (k kek) bind(p envelope.Purpose, a Address, version int64) envelope.Binding {
	return envelope.Binding{
		StoreID: k.storeID, Purpose: p, Project: a.Project, Secret: a.Secret, Environment: a.Environment,
		Version: version, WrappingKeyID: k.id,
	}
}

// fieldsBinding names no wrapping key: a data key seals one version's fields
// and is itself bound to the KEK, which can then change without touching them.
func fieldsBinding(storeID string, a Address, version int64) envelope.Binding {
	return envelope.Binding{
		StoreID: storeID, Purpose: envelope.PurposeFields, Project: a.Project, Secret: a.Secret, Environment: a.Environment,
		Version: version,
	}
}

func wrapKEK(k kek, root envelope.RootKey) ([]byte, error) {
	return envelope.Seal(root.Key, kekBinding(k.storeID, k.id, root.ID), k.key.Reveal())
}

// kekBinding carries the KEK's own ID where a secret's name would go, so one
// store's wrapped KEK cannot be passed off under another ID.
func kekBinding(storeID, kekID, rootID string) envelope.Binding {
	return envelope.Binding{StoreID: storeID, Purpose: envelope.PurposeKEK, Secret: kekID, WrappingKeyID: rootID}
}

// rootBinding is for the two keys that the root key wraps besides the KEK: the
// one that signs sessions and the one that authenticates the audit log.
// Replacing the KEK leaves both alone.
func rootBinding(p envelope.Purpose, storeID, rootID string) envelope.Binding {
	return envelope.Binding{StoreID: storeID, Purpose: p, WrappingKeyID: rootID}
}

func (s *Store) openSessionKey(row db.Store) (redact.Value, error) {
	return s.openRootWrapped(row, envelope.PurposeSessionKey, row.WrappedSessionKey, ErrNoSessionKey)
}

func (s *Store) openAuditKey(row db.Store) (redact.Value, error) {
	return s.openRootWrapped(row, envelope.PurposeAuditKey, row.WrappedAuditKey, ErrNoAuditKey)
}

func (s *Store) openRootWrapped(row db.Store, p envelope.Purpose, wrapped []byte, missing error) (redact.Value, error) {
	if wrapped == nil {
		return redact.Value{}, missing
	}
	for _, root := range s.roots {
		if root.ID != row.RootID {
			continue
		}
		key, err := envelope.Open(root.Key, rootBinding(p, row.ID, root.ID), wrapped)
		if err != nil {
			return redact.Value{}, fmt.Errorf("unwrap the %s: %w", p, err)
		}
		return redact.New(key), nil
	}
	return redact.Value{}, ErrWrongRootKey
}

func (s *Store) openKEK(row db.Store) (kek, error) {
	for _, root := range s.roots {
		if root.ID != row.RootID {
			continue
		}
		key, err := envelope.Open(root.Key, kekBinding(row.ID, row.KekID, root.ID), row.WrappedKek)
		if err != nil {
			return kek{}, fmt.Errorf("unwrap the key-encryption key: %w", err)
		}
		return kek{row.ID, row.KekID, redact.New(key)}, nil
	}
	return kek{}, ErrWrongRootKey
}

// Init creates the store under root. It reports false when the store already
// exists under that key, and fails when it exists under another one. A store
// that an earlier release made gets the keys it lacks.
func Init(ctx context.Context, pool *pgxpool.Pool, root envelope.RootKey) (created bool, err error) {
	if err := db.CheckSchema(ctx, pool); err != nil {
		return false, err
	}
	k := kek{newID(), newID(), envelope.NewKey()}
	wrapped, err := wrapKEK(k, root)
	if err != nil {
		return false, err
	}
	s := &Store{pool: pool, roots: []envelope.RootKey{root}}
	err = pgx.BeginTxFunc(ctx, pool, readCommitted, func(tx pgx.Tx) error {
		q := db.New(tx)
		n, err := q.InitStore(ctx, db.InitStoreParams{ID: k.storeID, KekID: k.id, WrappedKek: wrapped, RootID: root.ID})
		if err != nil {
			return fmt.Errorf("create store: %w", err)
		}
		created = n > 0
		row, err := q.LockStoreForKeyChange(ctx)
		if err != nil {
			return storeError(err)
		}
		if _, err := s.openKEK(row); err != nil {
			return err
		}
		added, err := s.addMissingKeys(ctx, q, row)
		if err != nil || !added {
			return err
		}
		return s.record(ctx, q, Operator("key.init"))
	})
	if err != nil {
		return false, err
	}
	return created, nil
}

// addMissingKeys makes the session key and the audit key that a store made by
// an earlier release lacks. It reports whether it began an audit log. The caller
// holds row FOR UPDATE.
func (s *Store) addMissingKeys(ctx context.Context, q *db.Queries, row db.Store) (begun bool, err error) {
	if row.WrappedSessionKey == nil {
		sealed, err := s.wrapUnderRoot(envelope.PurposeSessionKey, row.ID, row.RootID, envelope.NewKey())
		if err != nil {
			return false, err
		}
		if err := q.SetSessionKey(ctx, sealed); err != nil {
			return false, err
		}
	}
	if row.WrappedAuditKey != nil {
		return false, nil
	}
	sealed, err := s.wrapUnderRoot(envelope.PurposeAuditKey, row.ID, row.RootID, envelope.NewKey())
	if err != nil {
		return false, err
	}
	if err := q.SetAuditKey(ctx, sealed); err != nil {
		return false, err
	}
	return true, s.beginAudit(ctx, q)
}

// ReplaceSessionKey ends every session and makes a new key to authenticate the
// next ones with. A session made with a copy of the old key no longer works.
// It returns how many sessions it ended.
func (s *Store) ReplaceSessionKey(ctx context.Context) (ended int64, err error) {
	err = s.inTx(ctx, func(q *db.Queries) error {
		row, err := q.LockStoreForKeyChange(ctx)
		if err != nil {
			return storeError(err)
		}
		sealed, err := s.wrapUnderRoot(envelope.PurposeSessionKey, row.ID, row.RootID, envelope.NewKey())
		if err != nil {
			return err
		}
		if err := q.SetSessionKey(ctx, sealed); err != nil {
			return err
		}
		ended, err = q.DeleteAllSessions(ctx)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("replace the session key: %w", err)
	}
	return ended, nil
}

// RotateKEK replaces the KEK and re-encrypts everything under it: every data
// key, all metadata, the password hashes, the shapes and the plans of rotations.
// The fields themselves are not touched. It returns how many versions it
// rewrapped.
//
// It is one transaction. Until it commits, every reader sees the old KEK and
// the rows under it; afterwards, the new ones. Writers wait for it.
func (s *Store) RotateKEK(ctx context.Context) (versions int, err error) {
	err = s.inTx(ctx, func(q *db.Queries) error {
		row, err := q.LockStoreForKeyChange(ctx)
		if err != nil {
			return storeError(err)
		}
		old, err := s.openKEK(row)
		if err != nil {
			return err
		}
		next := kek{old.storeID, newID(), envelope.NewKey()}
		if err := s.saveKEK(ctx, q, next, row.RootID); err != nil {
			return err
		}
		reseal := func(p envelope.Purpose, a Address, version int64, ciphertext []byte) ([]byte, error) {
			plaintext, err := envelope.Open(old.key, old.bind(p, a, version), ciphertext)
			if err != nil {
				return nil, fmt.Errorf("%s of %s version %d: %w", p, a, version, err)
			}
			return envelope.Seal(next.key, next.bind(p, a, version), plaintext)
		}

		// ponytail: every wrapped key and all metadata in memory at once, and
		// writers wait. Batch by primary key when a store outgrows that.
		keys, err := q.ListWrappedKeys(ctx)
		if err != nil {
			return err
		}
		rewrapped := make([]db.RewrapKeyParams, len(keys))
		for i, r := range keys {
			a := Address{r.Project, r.Secret, r.Environment}
			wrapped, err := reseal(envelope.PurposeDataKey, a, r.Version, r.WrappedKey)
			if err != nil {
				return err
			}
			rewrapped[i] = db.RewrapKeyParams{
				KekID: next.id, WrappedKey: wrapped,
				Project: a.Project, Secret: a.Secret, Environment: a.Environment, Version: r.Version,
			}
		}
		if err := batchError(q.RewrapKey(ctx, rewrapped).Exec); err != nil {
			return err
		}

		metadata, err := q.ListMetadata(ctx)
		if err != nil {
			return err
		}
		reencrypted := make([]db.ReencryptMetadataParams, len(metadata))
		for i, r := range metadata {
			a := Address{r.Project, r.Secret, r.Environment}
			sealed, err := reseal(envelope.PurposeMetadata, a, r.MetadataRevision, r.Metadata)
			if err != nil {
				return err
			}
			reencrypted[i] = db.ReencryptMetadataParams{Metadata: sealed, Project: a.Project, Secret: a.Secret, Environment: a.Environment}
		}
		if err := batchError(q.ReencryptMetadata(ctx, reencrypted).Exec); err != nil {
			return err
		}

		passwords, err := q.ListPasswords(ctx)
		if err != nil {
			return err
		}
		rehoused := make([]db.ReencryptPasswordParams, len(passwords))
		for i, r := range passwords {
			sealed, err := reseal(envelope.PurposePassword, accountPlace(r.Username), r.Revision, r.Password)
			if err != nil {
				return err
			}
			rehoused[i] = db.ReencryptPasswordParams{Password: sealed, Username: r.Username}
		}
		if err := batchError(q.ReencryptPassword(ctx, rehoused).Exec); err != nil {
			return err
		}

		shapes, err := q.ReadShapes(ctx, "")
		if err != nil {
			return err
		}
		reshaped := make([]db.ReencryptShapeParams, len(shapes))
		for i, r := range shapes {
			sealed, err := reseal(envelope.PurposeShape, Address{Project: r.Shape.Project}, r.Shape.Revision, r.Shape.Shape)
			if err != nil {
				return err
			}
			reshaped[i] = db.ReencryptShapeParams{Shape: sealed, Project: r.Shape.Project}
		}
		if err := batchError(q.ReencryptShape(ctx, reshaped).Exec); err != nil {
			return err
		}

		plans, err := q.ListRotationPlans(ctx)
		if err != nil {
			return err
		}
		replanned := make([]db.ReencryptRotationParams, len(plans))
		for i, r := range plans {
			a := Address{r.Project, r.Secret, r.Environment}
			sealed, err := reseal(envelope.PurposeRotation, a, r.Number, r.Plan)
			if err != nil {
				return err
			}
			replanned[i] = db.ReencryptRotationParams{Plan: sealed, Project: a.Project, Secret: a.Secret, Environment: a.Environment, Number: r.Number}
		}
		versions = len(keys)
		return batchError(q.ReencryptRotation(ctx, replanned).Exec)
	})
	if err != nil {
		return 0, fmt.Errorf("rotate the key-encryption key: %w", err)
	}
	return versions, nil
}

// Reroot puts the KEK, the session key and the audit key under the root key
// named newRootID, which must be one the Store holds. It reports false when it already is. Every server must hold
// both root keys before this runs; one that does not cannot read afterwards.
func (s *Store) Reroot(ctx context.Context, newRootID string) (changed bool, err error) {
	err = s.inTx(ctx, func(q *db.Queries) error {
		row, err := q.LockStoreForKeyChange(ctx)
		if err != nil {
			return storeError(err)
		}
		k, err := s.openKEK(row)
		if err != nil {
			return err
		}
		if row.RootID == newRootID {
			return nil
		}
		changed = true
		if row.WrappedSessionKey != nil {
			key, err := s.openSessionKey(row)
			if err != nil {
				return err
			}
			sealed, err := s.wrapUnderRoot(envelope.PurposeSessionKey, row.ID, newRootID, key)
			if err != nil {
				return err
			}
			if err := q.SetSessionKey(ctx, sealed); err != nil {
				return err
			}
		}
		key, err := s.openAuditKey(row)
		if err != nil {
			return err
		}
		sealed, err := s.wrapUnderRoot(envelope.PurposeAuditKey, row.ID, newRootID, key)
		if err != nil {
			return err
		}
		if err := q.SetAuditKey(ctx, sealed); err != nil {
			return err
		}
		return s.saveKEK(ctx, q, k, newRootID)
	})
	if err != nil {
		return false, fmt.Errorf("change the root key: %w", err)
	}
	return changed, nil
}

func (s *Store) wrapUnderRoot(p envelope.Purpose, storeID, rootID string, key redact.Value) ([]byte, error) {
	for _, root := range s.roots {
		if root.ID == rootID {
			return envelope.Seal(root.Key, rootBinding(p, storeID, rootID), key.Reveal())
		}
	}
	return nil, ErrWrongRootKey
}

func (s *Store) saveKEK(ctx context.Context, q *db.Queries, k kek, rootID string) error {
	for _, root := range s.roots {
		if root.ID == rootID {
			wrapped, err := wrapKEK(k, root)
			if err != nil {
				return err
			}
			return q.SetKEK(ctx, db.SetKEKParams{KekID: k.id, WrappedKek: wrapped, RootID: root.ID})
		}
	}
	return ErrWrongRootKey
}

// batchError runs a sqlc batch and joins its errors.
func batchError(exec func(func(int, error))) error {
	var errs error
	exec(func(_ int, err error) { errs = errors.Join(errs, err) })
	return errs
}
