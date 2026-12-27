// Package store keeps encrypted secrets in Postgres. It owns the key
// hierarchy, versions and compare-and-set.
//
// A Store holds the root keys and a connection pool and nothing else: any
// number of them, in any number of processes, can share one database. It does
// not decide who may ask; authorization happens before it is called. Do writes
// down who asked, in the audit log. It takes names as they are, and leaves
// following a rename to the caller: see Resolve.
package store

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	// ErrNoSessionKey is returned when the store was made by a release without
	// sessions.
	ErrNoSessionKey = errors.New("the store has no session key: run `fob keys init` again to add one")
	// ErrNoAuditKey is returned when the store was made by a release without
	// an audit log.
	ErrNoAuditKey = errors.New("the store has no audit key: if you have just upgraded from a release without an audit log, run `fob keys init` again to add one; otherwise someone removed it")
	// ErrNoExpiry is returned for a write that needs an expiry date in the
	// future and has none.
	ErrNoExpiry = errors.New("it needs an expiry date in the future: pass --expires")
	// ErrInvalid is returned for an address or content Fob does not accept.
	ErrInvalid = errors.New("invalid")
)

// ExpiresAt is the metadata key that holds a secret's expiry date.
const ExpiresAt = "expires_at"

// Address names one secret in one environment.
type Address struct{ Project, Secret, Environment string }

func (a Address) String() string { return a.Project + "/" + a.Secret + "/" + a.Environment }

// ValidName reports whether name can be a project, secret or environment.
func ValidName(name string) bool { return shape.ValidName(name) }

// ParseAddress reads PROJECT/SECRET/ENV. It reports false for anything else.
func ParseAddress(text string) (Address, bool) {
	parts := strings.Split(text, "/")
	if len(parts) != 3 || slices.ContainsFunc(parts, func(p string) bool { return !ValidName(p) }) {
		return Address{}, false
	}
	return Address{Project: parts[0], Secret: parts[1], Environment: parts[2]}, true
}

func (a Address) validate() error {
	for _, part := range []struct{ kind, name string }{{"project", a.Project}, {"secret", a.Secret}, {"environment", a.Environment}} {
		if !ValidName(part.name) {
			return fmt.Errorf("%w %s name %q: use 1 to 63 lowercase letters, digits, dots, dashes or underscores, starting with a letter or digit", ErrInvalid, part.kind, part.name)
		}
	}
	return nil
}

// The version states. Only one version of a secret is current. After Delete
// none is.
const (
	// statePending is a new credential that a rotation has not published yet.
	// Nobody can read it.
	statePending   = "pending"
	stateCurrent   = "current"
	statePrevious  = "previous"
	stateRevoked   = "revoked" // by a rotation
	stateDestroyed = "destroyed"
)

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
	// tx is the transaction of the action being audited, nil outside Do.
	tx pgx.Tx
	// copyTo is shown each entry of the audit log once it is committed.
	copyTo func(Entry)
}

// Open returns a Store on pool. It takes the store's root key, and a second
// one while the root key is being changed. It checks that the schema is new
// enough and that one of the keys opens the store.
func Open(ctx context.Context, pool *pgxpool.Pool, roots ...envelope.RootKey) (*Store, error) {
	if err := db.CheckSchema(ctx, pool); err != nil {
		return nil, err
	}
	s := &Store{pool: pool, roots: roots}
	row, err := s.queries().ReadStore(ctx)
	if err != nil {
		return nil, storeError(err)
	}
	if _, err := s.openKEK(row); err != nil {
		return nil, err
	}
	if _, err := s.openAuditKey(row); err != nil {
		return nil, err
	}
	return s, nil
}

// queries runs in the transaction of Do if there is one.
func (s *Store) queries() *db.Queries {
	if s.tx != nil {
		return db.New(s.tx)
	}
	return db.New(s.pool)
}

// Put writes a new current version of a secret and returns its number. The
// version that was current becomes previous.
//
// With cas set to AnyVersion the write always happens. Otherwise cas is the
// latest number the caller knows of, 0 for none, and the write fails with
// ErrConflict if that is no longer so. Removing a secret uses up a number too.
//
// The registered shape must declare the secret, its fields and their types.
// expires is the new version's expiry date and goes into the metadata with it.
// It may be zero unless the shape requires one.
func (s *Store) Put(ctx context.Context, a Address, fields map[string]redact.Value, expires time.Time, cas int64) (int64, error) {
	if err := a.validate(); err != nil {
		return 0, err
	}
	plaintext, err := encodeFields(fields)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", a, err)
	}
	if !expires.IsZero() && !expires.After(time.Now()) {
		return 0, fmt.Errorf("%s: %w", a, ErrNoExpiry)
	}
	var number int64
	err = s.inWrite(ctx, func(q *db.Queries, k kek) error {
		declared, err := writable(ctx, q, k, a)
		if err != nil {
			return err
		}
		if err := declared.Check(fields); err != nil {
			return fmt.Errorf("%s: %w", a, err)
		}
		if declared.ExpiryRequired() && expires.IsZero() {
			return fmt.Errorf("%s: %w", a, ErrNoExpiry)
		}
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
		if err := refuseWhileRotating(ctx, q, a); err != nil {
			return err
		}
		if err := insertVersion(ctx, q, k, a, number, plaintext, len(fields), nil); err != nil {
			return err
		}
		if !expires.IsZero() {
			metadata, err := openMetadata(k, a, row.Metadata, row.MetadataRevision)
			if err != nil {
				return err
			}
			metadata[ExpiresAt] = expires.UTC().Format(time.RFC3339)
			return setMetadata(ctx, q, k, a, metadata, row.MetadataRevision+1)
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("write secret: %w", err)
	}
	return number, nil
}

// insertVersion makes plaintext, which has n fields, the current version of a
// secret whose row the caller has locked. created is when the value was made, or
// nil for now.
func insertVersion(ctx context.Context, q *db.Queries, k kek, a Address, number int64, plaintext []byte, n int, created *time.Time) error {
	if _, err := q.DemoteCurrent(ctx, db.DemoteCurrentParams(a)); err != nil {
		return err
	}
	return addVersion(ctx, q, k, a, stateCurrent, number, plaintext, n, created)
}

// addVersion is insertVersion for a version in any state. It leaves the others
// as they are.
func addVersion(ctx context.Context, q *db.Queries, k kek, a Address, state string, number int64, plaintext []byte, n int, created *time.Time) error {
	dataKey := envelope.NewKey()
	wrapped, err := envelope.Seal(k.key, k.bind(envelope.PurposeDataKey, a, number), dataKey.Reveal())
	if err != nil {
		return err
	}
	sealed, err := envelope.Seal(dataKey, fieldsBinding(k.storeID, a, number), plaintext)
	if err != nil {
		return err
	}
	if err := q.InsertVersion(ctx, db.InsertVersionParams{
		Project: a.Project, Secret: a.Secret, Environment: a.Environment, Version: number, State: state,
		KekID: k.id, WrappedKey: wrapped, Fields: sealed, FieldCount: int32(n), CreatedAt: created,
	}); err != nil {
		return err
	}
	return q.SetLatestVersion(ctx, db.SetLatestVersionParams{
		LatestVersion: number, Project: a.Project, Secret: a.Secret, Environment: a.Environment,
	})
}

// Get returns the current version of a secret.
func (s *Store) Get(ctx context.Context, a Address) (Version, error) { return s.read(ctx, a, 0) }

// GetVersion returns one version of a secret by number.
func (s *Store) GetVersion(ctx context.Context, a Address, number int64) (Version, error) {
	if number < 1 {
		return Version{}, fmt.Errorf("%w version %d: versions start at 1", ErrInvalid, number)
	}
	v, err := s.read(ctx, a, number)
	if err == nil && v.State == statePending {
		return Version{}, fmt.Errorf("%s version %d is not published yet: %w", a, number, ErrNotFound)
	}
	return v, err
}

// read also returns a pending version, which is for the rotation that made it.
func (s *Store) read(ctx context.Context, a Address, number int64) (Version, error) {
	if err := a.validate(); err != nil {
		return Version{}, err
	}
	row, err := s.queries().ReadVersion(ctx, db.ReadVersionParams{
		Project: a.Project, Secret: a.Secret, Environment: a.Environment, Version: number,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Version{}, fmt.Errorf("%s: %w", a, ErrNotFound)
	}
	if err != nil {
		return Version{}, fmt.Errorf("read %s: %w", a, err)
	}
	if row.SecretVersion.State == stateDestroyed {
		return Version{}, fmt.Errorf("%s version %d was destroyed: %w", a, number, ErrNotFound)
	}
	k, err := s.openKEK(row.Store)
	if err != nil {
		return Version{}, err
	}
	// The address asked for goes into the bindings, not the one in the row.
	return openVersion(k, a, row.SecretVersion)
}

func openVersion(k kek, a Address, v db.SecretVersion) (Version, error) {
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
	if _, err := encodeMap(metadata); err != nil {
		return 0, fmt.Errorf("%s metadata: %w", a, err)
	}
	var revision int64
	err := s.inWrite(ctx, func(q *db.Queries, k kek) error {
		declared, err := writable(ctx, q, k, a)
		if err != nil {
			return err
		}
		if _, dated := parseDate(metadata[ExpiresAt]); declared.ExpiryRequired() && !dated {
			return fmt.Errorf("%s: %w", a, ErrNoExpiry)
		}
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
		return setMetadata(ctx, q, k, a, metadata, revision)
	})
	if err != nil {
		return 0, fmt.Errorf("write metadata: %w", err)
	}
	return revision, nil
}

func setMetadata(ctx context.Context, q *db.Queries, k kek, a Address, metadata map[string]string, revision int64) error {
	plaintext, err := encodeMap(metadata)
	if err != nil {
		return fmt.Errorf("%s metadata: %w", a, err)
	}
	sealed, err := envelope.Seal(k.key, k.bind(envelope.PurposeMetadata, a, revision), plaintext)
	if err != nil {
		return err
	}
	return q.SetMetadata(ctx, db.SetMetadataParams{
		Metadata: sealed, MetadataRevision: revision, Project: a.Project, Secret: a.Secret, Environment: a.Environment,
	})
}

// openMetadata decrypts a secret's metadata, which is nil when it was never
// set or was destroyed.
func openMetadata(k kek, a Address, sealed []byte, revision int64) (map[string]string, error) {
	if sealed == nil {
		return map[string]string{}, nil
	}
	plaintext, err := envelope.Open(k.key, k.bind(envelope.PurposeMetadata, a, revision), sealed)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s metadata: %w", a, err)
	}
	metadata, err := decodeMap(plaintext)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s metadata: %w", a, err)
	}
	return metadata, nil
}

// parseDate reads a date, or a time as RFC 3339 has it.
func parseDate(text string) (time.Time, bool) {
	for _, layout := range []string{time.DateOnly, time.RFC3339} {
		if t, err := time.Parse(layout, text); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// Metadata returns a secret's metadata and its revision, which is 0 when none
// was ever set.
func (s *Store) Metadata(ctx context.Context, a Address) (map[string]string, int64, error) {
	if err := a.validate(); err != nil {
		return nil, 0, err
	}
	row, err := s.queries().ReadMetadata(ctx, db.ReadMetadataParams(a))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, fmt.Errorf("%s: %w", a, ErrNotFound)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("read %s metadata: %w", a, err)
	}
	k, err := s.openKEK(row.Store)
	if err != nil {
		return nil, 0, err
	}
	metadata, err := openMetadata(k, a, row.Metadata, row.MetadataRevision)
	if err != nil {
		return nil, 0, err
	}
	return metadata, row.MetadataRevision, nil
}

// Summary describes one version without its content.
type Summary struct {
	Number    int64
	State     string
	CreatedAt time.Time
}

// Current reports whether reads return this version.
func (v Summary) Current() bool { return v.State == stateCurrent }

// Destroyed reports whether the version's content is gone for good.
func (v Summary) Destroyed() bool { return v.State == stateDestroyed }

// History lists every version of a secret, oldest first, and returns the
// number to give Put as cas. That is the last version's, or higher once the
// secret has been deleted or destroyed.
func (s *Store) History(ctx context.Context, a Address) (versions []Summary, latest int64, err error) {
	if err := a.validate(); err != nil {
		return nil, 0, err
	}
	rows, err := s.queries().ListVersions(ctx, db.ListVersionsParams(a))
	if err != nil {
		return nil, 0, fmt.Errorf("list versions of %s: %w", a, err)
	}
	if len(rows) == 0 {
		return nil, 0, fmt.Errorf("%s: %w", a, ErrNotFound)
	}
	versions = make([]Summary, len(rows))
	for i, r := range rows {
		versions[i] = Summary{r.Version, r.State, r.CreatedAt}
	}
	return versions, rows[0].LatestVersion, nil
}

// List returns the address of every secret in project that has a current
// version. The caller filters it by what its user may see.
func (s *Store) List(ctx context.Context, project string) ([]Address, error) {
	if !ValidName(project) {
		return nil, fmt.Errorf("%w project name %q", ErrInvalid, project)
	}
	rows, err := s.queries().ListSecrets(ctx, project)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	list := make([]Address, len(rows))
	for i, r := range rows {
		list[i] = Address{project, r.Secret, r.Environment}
	}
	return list, nil
}

// Delete leaves a secret without a current version. Its versions can still be
// read by number and written again.
func (s *Store) Delete(ctx context.Context, a Address) error {
	return s.remove(ctx, a, func(q *db.Queries) (int64, error) { return q.DemoteCurrent(ctx, db.DemoteCurrentParams(a)) })
}

// Destroy erases every version of a secret and its metadata. Backups made
// earlier still have them.
func (s *Store) Destroy(ctx context.Context, a Address) error {
	return s.remove(ctx, a, func(q *db.Queries) (int64, error) {
		if err := q.DestroyMetadata(ctx, db.DestroyMetadataParams(a)); err != nil {
			return 0, err
		}
		return q.DestroyVersions(ctx, db.DestroyVersionsParams(a))
	})
}

func (s *Store) remove(ctx context.Context, a Address, f func(*db.Queries) (int64, error)) error {
	if err := a.validate(); err != nil {
		return err
	}
	err := s.inWrite(ctx, func(q *db.Queries, k kek) error {
		// The shape too, so that no rename copies what is being removed.
		registered, err := lockShape(ctx, q, k, a.Project)
		if err != nil {
			return err
		}
		if registered.Secrets[a.Secret].RenamedTo != "" {
			return shape.ErrRenamed
		}
		if _, err := q.LockSecret(ctx, db.LockSecretParams(a)); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if err := refuseWhileRotating(ctx, q, a); err != nil {
			return err
		}
		n, err := f(q)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return q.SkipVersion(ctx, db.SkipVersionParams(a))
	})
	if err != nil {
		return fmt.Errorf("delete %s: %w", a, err)
	}
	return nil
}

// Unavailable reports whether err means Postgres could not be reached or
// refused service, so that trying again later can work.
func Unavailable(err error) bool {
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		// Connection exceptions, too many connections, and shutting down.
		return strings.HasPrefix(pgErr.Code, "08") || strings.HasPrefix(pgErr.Code, "53") || strings.HasPrefix(pgErr.Code, "57P")
	}
	if _, ok := errors.AsType[*pgconn.ConnectError](err); ok {
		return true
	}
	if _, ok := errors.AsType[net.Error](err); ok {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) ||
		errors.Is(err, net.ErrClosed) || pgconn.SafeToRetry(err)
}

// inWrite runs f in a transaction that holds the store row FOR SHARE, so the
// KEK it is given stays the current one until the write commits.
func (s *Store) inWrite(ctx context.Context, f func(*db.Queries, kek) error) error {
	return s.inTx(ctx, func(q *db.Queries) error {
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

// readCommitted is named because the locking relies on it: a statement that
// waited for a lock sees what its holder wrote.
var readCommitted = pgx.TxOptions{IsoLevel: pgx.ReadCommitted}

// inTx runs f in a transaction. Inside Do that is a savepoint, so an f that
// fails leaves nothing behind there either.
func (s *Store) inTx(ctx context.Context, f func(*db.Queries) error) error {
	run := func(tx pgx.Tx) error { return f(db.New(tx)) }
	if s.tx != nil {
		return pgx.BeginFunc(ctx, s.tx, run)
	}
	return pgx.BeginTxFunc(ctx, s.pool, readCommitted, run)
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
		if !shape.ValidField(name) {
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
