// Package store keeps encrypted secrets in Postgres. It owns the key
// hierarchy, versions and compare-and-set.
//
// A Store holds the root keys and a connection pool and nothing else: any
// number of them, in any number of processes, can share one database. It does
// not know who is asking; authorization happens before it is called.
package store

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MaxVersionSize is the most bytes the field names and values of one version
// may add up to, and the most its metadata may.
const MaxVersionSize = 64 << 10

// AnyVersion as a compare-and-set argument writes whatever is there now.
const AnyVersion int64 = -1

var (
	// ErrNotInitialized is returned when the database has no store yet.
	ErrNotInitialized = errors.New("the store is not initialized: run `fob keys init`")
	// ErrWrongRootKey is returned when no root key given opens the store.
	ErrWrongRootKey = errors.New("the store is under a different root key: point --root-key-file at the key it was made or last rerooted with")
	// ErrNotFound is returned for a secret, version or metadata that does not
	// exist.
	ErrNotFound = errors.New("not found")
	// ErrConflict is returned when compare-and-set finds another version than
	// the caller expected.
	ErrConflict = errors.New("it changed since you read it: read it again, then retry")
	// ErrInvalid is returned for an address or content Fob does not accept.
	ErrInvalid = errors.New("invalid")
)

// Address names one secret in one environment.
type Address struct{ Project, Secret, Environment string }

func (a Address) String() string { return a.Project + "/" + a.Secret + "/" + a.Environment }

var (
	namePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	fieldPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$`)
)

func (a Address) validate() error {
	for _, part := range []struct{ kind, name string }{{"project", a.Project}, {"secret", a.Secret}, {"environment", a.Environment}} {
		if !namePattern.MatchString(part.name) {
			return fmt.Errorf("%w %s name %q: use 1 to 63 lowercase letters, digits, dots, dashes or underscores, starting with a letter or digit", ErrInvalid, part.kind, part.name)
		}
	}
	return nil
}

// Version is one version of a secret, decrypted.
type Version struct {
	Number    int64
	State     string
	CreatedAt time.Time
	Fields    map[string]redact.Value
}

// Store reads and writes secrets.
type Store struct {
	pool  *pgxpool.Pool
	roots []envelope.RootKey
}

// Open returns a Store on pool. It takes the store's root key, and a second
// one while the root key is being changed. It checks that the schema is new
// enough and that one of the keys opens the store.
func Open(ctx context.Context, pool *pgxpool.Pool, roots ...envelope.RootKey) (*Store, error) {
	if err := db.CheckSchema(ctx, pool); err != nil {
		return nil, err
	}
	s := &Store{pool, roots}
	row, err := db.New(pool).ReadStore(ctx)
	if err != nil {
		return nil, storeError(err)
	}
	if _, err := s.openKEK(row); err != nil {
		return nil, err
	}
	return s, nil
}

// Put writes a new current version of a secret and returns its number. The
// version that was current becomes previous.
//
// With cas set to AnyVersion the write always happens. Otherwise cas is the
// latest version the caller knows of, 0 for none, and the write fails with
// ErrConflict if that is no longer so.
func (s *Store) Put(ctx context.Context, a Address, fields map[string]redact.Value, cas int64) (int64, error) {
	if err := a.validate(); err != nil {
		return 0, err
	}
	plaintext, err := encodeFields(fields)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", a, err)
	}
	var number int64
	err = s.inWrite(ctx, func(q *db.Queries, k kek) error {
		if err := q.EnsureSecret(ctx, db.EnsureSecretParams(a)); err != nil {
			return err
		}
		row, err := q.LockSecret(ctx, db.LockSecretParams(a))
		if err != nil {
			return err
		}
		if cas != AnyVersion && cas != row.LatestVersion {
			return fmt.Errorf("%s is at version %d, not %d: %w", a, row.LatestVersion, cas, ErrConflict)
		}
		number = row.LatestVersion + 1
		dataKey := envelope.NewKey()
		wrapped, err := envelope.Seal(k.key, k.bind(envelope.PurposeDataKey, a, number), dataKey.Reveal())
		if err != nil {
			return err
		}
		sealed, err := envelope.Seal(dataKey, fieldsBinding(k.storeID, a, number), plaintext)
		if err != nil {
			return err
		}
		if err := q.DemoteCurrent(ctx, db.DemoteCurrentParams(a)); err != nil {
			return err
		}
		if _, err := q.InsertCurrentVersion(ctx, db.InsertCurrentVersionParams{
			Project: a.Project, Secret: a.Secret, Environment: a.Environment, Version: number,
			KekID: k.id, WrappedKey: wrapped, Fields: sealed,
		}); err != nil {
			return err
		}
		return q.SetLatestVersion(ctx, db.SetLatestVersionParams{
			LatestVersion: number, Project: a.Project, Secret: a.Secret, Environment: a.Environment,
		})
	})
	if err != nil {
		return 0, fmt.Errorf("write secret: %w", err)
	}
	return number, nil
}

// Get returns the current version of a secret.
func (s *Store) Get(ctx context.Context, a Address) (Version, error) { return s.read(ctx, a, 0) }

// GetVersion returns one version of a secret by number.
func (s *Store) GetVersion(ctx context.Context, a Address, number int64) (Version, error) {
	if number < 1 {
		return Version{}, fmt.Errorf("%w version %d: versions start at 1", ErrInvalid, number)
	}
	return s.read(ctx, a, number)
}

func (s *Store) read(ctx context.Context, a Address, number int64) (Version, error) {
	if err := a.validate(); err != nil {
		return Version{}, err
	}
	row, err := db.New(s.pool).ReadVersion(ctx, db.ReadVersionParams{
		Project: a.Project, Secret: a.Secret, Environment: a.Environment, Version: number,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Version{}, fmt.Errorf("%s: %w", a, ErrNotFound)
	}
	if err != nil {
		return Version{}, fmt.Errorf("read %s: %w", a, err)
	}
	k, err := s.openKEK(row.Store)
	if err != nil {
		return Version{}, err
	}
	// The address asked for goes into the bindings, not the one in the row.
	v := row.SecretVersion
	fail := func(err error) (Version, error) {
		return Version{}, fmt.Errorf("decrypt %s version %d: %w", a, v.Version, err)
	}
	dataKey, err := envelope.Open(k.key, k.bind(envelope.PurposeDataKey, a, v.Version), v.WrappedKey)
	if err != nil {
		return fail(err)
	}
	plaintext, err := envelope.Open(redact.New(dataKey), fieldsBinding(k.storeID, a, v.Version), v.Fields)
	if err != nil {
		return fail(err)
	}
	values, err := decodeMap(plaintext)
	if err != nil {
		return fail(err)
	}
	fields := make(map[string]redact.Value, len(values))
	for name, value := range values {
		fields[name] = redact.New([]byte(value))
	}
	return Version{Number: v.Version, State: v.State, CreatedAt: v.CreatedAt, Fields: fields}, nil
}

// SetMetadata replaces the metadata of a secret that exists and returns the
// new revision. cas works as it does for Put, against the revision.
func (s *Store) SetMetadata(ctx context.Context, a Address, metadata map[string]string, cas int64) (int64, error) {
	if err := a.validate(); err != nil {
		return 0, err
	}
	plaintext, err := encodeMap(metadata)
	if err != nil {
		return 0, fmt.Errorf("%s metadata: %w", a, err)
	}
	var revision int64
	err = s.inWrite(ctx, func(q *db.Queries, k kek) error {
		row, err := q.LockSecret(ctx, db.LockSecretParams(a))
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%s: %w", a, ErrNotFound)
		}
		if err != nil {
			return err
		}
		if cas != AnyVersion && cas != row.MetadataRevision {
			return fmt.Errorf("%s metadata is at revision %d, not %d: %w", a, row.MetadataRevision, cas, ErrConflict)
		}
		revision = row.MetadataRevision + 1
		sealed, err := envelope.Seal(k.key, k.bind(envelope.PurposeMetadata, a, revision), plaintext)
		if err != nil {
			return err
		}
		return q.SetMetadata(ctx, db.SetMetadataParams{
			Metadata: sealed, MetadataRevision: revision, Project: a.Project, Secret: a.Secret, Environment: a.Environment,
		})
	})
	if err != nil {
		return 0, fmt.Errorf("write metadata: %w", err)
	}
	return revision, nil
}

// Metadata returns a secret's metadata and its revision, which is 0 when none
// was ever set.
func (s *Store) Metadata(ctx context.Context, a Address) (map[string]string, int64, error) {
	if err := a.validate(); err != nil {
		return nil, 0, err
	}
	row, err := db.New(s.pool).ReadMetadata(ctx, db.ReadMetadataParams(a))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, fmt.Errorf("%s: %w", a, ErrNotFound)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("read %s metadata: %w", a, err)
	}
	if row.MetadataRevision == 0 {
		return map[string]string{}, 0, nil
	}
	k, err := s.openKEK(row.Store)
	if err != nil {
		return nil, 0, err
	}
	plaintext, err := envelope.Open(k.key, k.bind(envelope.PurposeMetadata, a, row.MetadataRevision), row.Metadata)
	if err != nil {
		return nil, 0, fmt.Errorf("decrypt %s metadata: %w", a, err)
	}
	metadata, err := decodeMap(plaintext)
	if err != nil {
		return nil, 0, fmt.Errorf("decrypt %s metadata: %w", a, err)
	}
	return metadata, row.MetadataRevision, nil
}

// inWrite runs f in a transaction that holds the store row FOR SHARE, so the
// KEK it is given stays the current one until the write commits.
func (s *Store) inWrite(ctx context.Context, f func(*db.Queries, kek) error) error {
	return inTx(ctx, s.pool, func(q *db.Queries) error {
		row, err := q.LockStoreForWrite(ctx)
		if err != nil {
			return storeError(err)
		}
		k, err := s.openKEK(row)
		if err != nil {
			return err
		}
		return f(q, k)
	})
}

// inTx names the isolation level because the locking relies on it: at read
// committed, a statement that waited for a lock sees what its holder wrote.
func inTx(ctx context.Context, pool *pgxpool.Pool, f func(*db.Queries) error) error {
	return pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		return f(db.New(tx))
	})
}

func storeError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotInitialized
	}
	return fmt.Errorf("read store: %w", err)
}

func encodeFields(fields map[string]redact.Value) ([]byte, error) {
	if len(fields) == 0 {
		return nil, fmt.Errorf("%w secret: it needs at least one field", ErrInvalid)
	}
	values := make(map[string]string, len(fields))
	for name, value := range fields {
		values[name] = string(value.Reveal())
	}
	return encodeMap(values)
}

// encodeMap checks m and returns it as JSON. Its errors name a key, never a
// value.
func encodeMap(m map[string]string) ([]byte, error) {
	size := 0
	for name, value := range m {
		if !fieldPattern.MatchString(name) {
			return nil, fmt.Errorf("%w name %q: use 1 to 63 letters, digits, dots, dashes or underscores", ErrInvalid, name)
		}
		if !utf8.ValidString(value) {
			return nil, fmt.Errorf("%w value for %s: it is not UTF-8; encode binary data as base64", ErrInvalid, name)
		}
		size += len(name) + len(value)
	}
	if size > MaxVersionSize {
		return nil, fmt.Errorf("%w size: %d bytes is over the limit of %d", ErrInvalid, size, MaxVersionSize)
	}
	if m == nil {
		m = map[string]string{}
	}
	return json.Marshal(m)
}

func decodeMap(plaintext []byte) (map[string]string, error) {
	var m map[string]string
	if err := json.Unmarshal(plaintext, &m); err != nil {
		return nil, errors.New("the content is not what fob writes") // json's error could quote it
	}
	return m, nil
}

func newID() string { return strings.ToLower(rand.Text()) }
