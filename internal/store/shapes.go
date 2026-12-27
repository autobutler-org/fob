package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/jackc/pgx/v5"
)

// maxShapeSize is the most bytes a project's registered shape may have. Each
// write of a secret decrypts it.
const maxShapeSize = 256 << 10

// ErrShapeMisfit is returned for a shape that a stored value does not fit.
var ErrShapeMisfit = errors.New("a stored value does not fit the new declaration: write a value that does first, or declare a new secret")

// ErrNewNameTaken is returned for a rename to a name that has a value of its own
// where the old one has one too.
var ErrNewNameTaken = errors.New("the new name of a secret has a value already: delete it with `fob rm`, then apply again")

// Shape is a project's registered shape, its preview environments, and which
// secrets have a value.
type Shape struct {
	shape.Registered
	Revision int64
	Previews map[string]Preview
	current  map[Address]currentVersion
}

// markers returns the environment whose not_applicable markers count in env.
func (s Shape) markers(env string) string {
	if p, ok := s.Previews[env]; ok {
		return p.From
	}
	return env
}

// Status returns the status of a declared secret in one environment. due is when
// it expires, or when its rotation was due.
func (s Shape) Status(a Address) (status shape.Status, due time.Time) {
	from := a
	from.Secret, _ = s.Resolve(a.Secret)
	var value *shape.Value
	if v, ok := s.current[from]; ok {
		value = &v.Value
	}
	return s.Registered.Status(a.Secret, s.markers(a.Environment), value, time.Now())
}

// Expires returns when the current value at a expires. It is zero for never, or
// for no value. It does not follow renames.
func (s Shape) Expires(a Address) time.Time { return s.current[a].Expires }

// Declares reports whether a may be written.
func (s Shape) Declares(a Address) bool {
	_, err := s.Writable(a.Secret, s.markers(a.Environment))
	return err == nil
}

// Resolve returns the address that has the values of a, which is another one
// after a rename. With pending set, the caller must check that whoever asks may
// use that one too: anyone who may add to the shape can propose a rename.
//
// The names come from the encrypted shape. So someone who can only write to the
// database cannot make one name read as another.
func (s *Store) Resolve(ctx context.Context, a Address) (at Address, pending bool, err error) {
	if err := a.validate(); err != nil {
		return a, false, err
	}
	rows, err := s.queries().ReadShapes(ctx, a.Project)
	if err != nil {
		return a, false, fmt.Errorf("read shape: %w", err)
	}
	if len(rows) == 0 {
		return a, false, nil
	}
	k, err := s.openKEK(rows[0].Store)
	if err != nil {
		return a, false, err
	}
	registered, err := openShape(k, a.Project, rows[0].Shape.Revision, rows[0].Shape.Shape)
	if err != nil {
		return a, false, err
	}
	at = a
	at.Secret, pending = registered.Resolve(a.Secret)
	return at, pending, nil
}

// Shape returns a project's registered shape, or ErrNotFound.
func (s *Store) Shape(ctx context.Context, project string) (Shape, error) {
	if !ValidName(project) {
		return Shape{}, fmt.Errorf("%w project name %q", ErrInvalid, project)
	}
	all, err := s.shapes(ctx, project)
	if err != nil {
		return Shape{}, err
	}
	found, ok := all[project]
	if !ok {
		return Shape{}, fmt.Errorf("the shape of %s: %w", project, ErrNotFound)
	}
	return found, nil
}

// Shapes returns every project's registered shape, by project.
func (s *Store) Shapes(ctx context.Context) (map[string]Shape, error) { return s.shapes(ctx, "") }

// shapes reads the shape of one project, or of all when project is empty.
func (s *Store) shapes(ctx context.Context, project string) (map[string]Shape, error) {
	q := s.queries()
	rows, err := q.ReadShapes(ctx, project)
	if err != nil {
		return nil, fmt.Errorf("read shapes: %w", err)
	}
	versions, err := q.DescribeCurrent(ctx, project)
	if err != nil {
		return nil, fmt.Errorf("describe versions: %w", err)
	}
	current := make(map[Address]currentVersion, len(versions))
	var k kek
	for _, v := range versions {
		if k.id != v.Store.KekID { // one statement, so it is the same for all
			if k, err = s.openKEK(v.Store); err != nil {
				return nil, err
			}
		}
		a := Address{v.Project, v.Secret, v.Environment}
		metadata, err := openMetadata(k, a, v.Metadata, v.MetadataRevision)
		if err != nil {
			return nil, err
		}
		expires, _ := parseDate(metadata[ExpiresAt])
		known := currentVersion{Value: shape.Value{Fields: int(v.FieldCount), Created: v.CreatedAt, Expires: expires}, number: v.Version}
		if v.CertificateEnds != nil && v.CertificateEnds.Unix() > 0 {
			known.certificate = *v.CertificateEnds
		}
		current[a] = known
	}
	previews, err := q.ListPreviews(ctx, project)
	if err != nil {
		return nil, fmt.Errorf("list previews: %w", err)
	}
	all := make(map[string]Shape, len(rows))
	for _, r := range rows {
		k, err := s.openKEK(r.Store)
		if err != nil {
			return nil, err
		}
		registered, err := openShape(k, r.Shape.Project, r.Shape.Revision, r.Shape.Shape)
		if err != nil {
			return nil, err
		}
		all[r.Shape.Project] = Shape{registered, r.Shape.Revision, map[string]Preview{}, current}
	}
	for _, p := range previews {
		if found, ok := all[p.Project]; ok {
			found.Previews[p.Environment] = Preview{p.Source, p.ExpiresAt}
		}
	}
	return all, nil
}

// ApplyShape merges declared into a project's registered shape. Without full it
// only adds. With full, declared is what main has: see shape.Registered.Apply.
//
// A declaration that full makes active or changes must fit every current value.
// Without full the values are not compared, since that would tell someone who
// may only add names what kind of value an environment holds.
//
// A rename gives the new name a copy of every current value of the old one, in
// the same transaction. After it the old name has no values of its own.
func (s *Store) ApplyShape(ctx context.Context, project string, declared shape.Shape, commit string, full bool) (shape.Changes, error) {
	if !ValidName(project) {
		return shape.Changes{}, fmt.Errorf("%w project name %q", ErrInvalid, project)
	}
	var changes shape.Changes
	err := s.inWrite(ctx, func(q *db.Queries, k kek) error {
		if err := q.EnsureShape(ctx, project); err != nil {
			return err
		}
		row, err := q.LockShapeForChange(ctx, project)
		if err != nil {
			return err
		}
		old, err := openShape(k, project, row.Revision, row.Shape)
		if err != nil {
			return err
		}
		next, made, err := old.Apply(declared, commit, full)
		if err != nil {
			return err
		}
		changes = made
		if len(made.Renamed) > 0 {
			var names []string
			for name, from := range made.Renamed {
				names = append(names, name, from)
			}
			if err := refuseRotating(ctx, q, project, names); err != nil {
				return err
			}
		}
		for name, from := range made.Renamed {
			// What an old name had before it became one is out of date.
			replace := old.Secrets[name].RenamedTo != ""
			if err := moveValues(ctx, q, k, project, from, name, replace); err != nil {
				return err
			}
		}
		if err := fit(ctx, q, k, project, old, next, full); err != nil {
			return err
		}
		before, err := json.Marshal(old)
		if err != nil {
			return err
		}
		after, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if string(before) == string(after) {
			return nil
		}
		return saveShape(ctx, q, k, project, row.Revision+1, after)
	})
	if err != nil {
		return shape.Changes{}, fmt.Errorf("apply the shape of %s: %w", project, err)
	}
	return changes, nil
}

func saveShape(ctx context.Context, q *db.Queries, k kek, project string, revision int64, plaintext []byte) error {
	if len(plaintext) > maxShapeSize {
		return fmt.Errorf("%w shape: %d bytes is over the limit of %d", ErrInvalid, len(plaintext), maxShapeSize)
	}
	sealed, err := envelope.Seal(k.key, k.bind(envelope.PurposeShape, Address{Project: project}, revision), plaintext)
	if err != nil {
		return err
	}
	return q.SetShape(ctx, db.SetShapeParams{Revision: revision, Shape: sealed, Project: project})
}

// moveValues gives the secret to the current values of from, in every
// environment. With replace, those of to are out of date and make way.
func moveValues(ctx context.Context, q *db.Queries, k kek, project, from, to string, replace bool) error {
	rows, err := q.ListCurrent(ctx, db.ListCurrentParams{Project: project, Secrets: []string{from, to}})
	if err != nil {
		return err
	}
	old, taken := map[string]db.SecretVersion{}, map[string]bool{}
	for _, r := range rows {
		if r.Secret == from {
			old[r.Environment] = r
		} else {
			taken[r.Environment] = true
		}
	}
	for env := range taken {
		a := Address{project, to, env}
		if _, both := old[env]; both && !replace {
			return fmt.Errorf("%s: %w", a, ErrNewNameTaken)
		}
		if !replace {
			continue
		}
		if _, err := q.DemoteCurrent(ctx, db.DemoteCurrentParams(a)); err != nil {
			return err
		}
		if err := q.SkipVersion(ctx, db.SkipVersionParams(a)); err != nil {
			return err
		}
	}
	for env, v := range old {
		if err := copyValue(ctx, q, k, v, Address{project, to, env}); err != nil {
			return err
		}
	}
	return nil
}

// copyValue makes the content of v, and the metadata of its secret, the current
// one of to. It is encrypted again, because the address is part of the binding.
// The caller holds the project's shape FOR UPDATE.
func copyValue(ctx context.Context, q *db.Queries, k kek, v db.SecretVersion, to Address) error {
	from := Address{v.Project, v.Secret, v.Environment}
	version, err := openVersion(k, from, v)
	if err != nil {
		return err
	}
	source, err := q.LockSecret(ctx, db.LockSecretParams(from))
	if err != nil {
		return err
	}
	metadata, err := openMetadata(k, from, source.Metadata, source.MetadataRevision)
	if err != nil {
		return err
	}
	return insertNew(ctx, q, k, to, version.Fields, metadata, &v.CreatedAt)
}

// insertNew writes a version and all the metadata of a, whatever is there.
func insertNew(ctx context.Context, q *db.Queries, k kek, a Address, fields map[string]redact.Value, metadata map[string]string, created *time.Time) error {
	plaintext, err := encodeFields(fields)
	if err != nil {
		return err
	}
	if err := q.EnsureSecret(ctx, db.EnsureSecretParams(a)); err != nil {
		return err
	}
	row, err := q.LockSecret(ctx, db.LockSecretParams(a))
	if err != nil {
		return err
	}
	if err := insertVersion(ctx, q, k, a, row.LatestVersion+1, plaintext, len(fields), created); err != nil {
		return err
	}
	return setMetadata(ctx, q, k, a, metadata, row.MetadataRevision+1)
}

// fit counts the declared fields in the current values of each secret whose
// declaration is new, and with strict refuses values that are not of it.
func fit(ctx context.Context, q *db.Queries, k kek, project string, old, next shape.Registered, strict bool) error {
	var names []string
	for _, name := range slices.Sorted(maps.Keys(next.Secrets)) {
		was, existed := old.Secrets[name]
		is := next.Secrets[name]
		if is.State != shape.Retired && (!existed || was.State != is.State || !was.Same(is.Secret)) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	rows, err := q.ListCurrent(ctx, db.ListCurrentParams{Project: project, Secrets: names})
	if err != nil {
		return err
	}
	for _, r := range rows {
		a := Address{r.Project, r.Secret, r.Environment}
		v, err := openVersion(k, a, r)
		if err != nil {
			return err
		}
		n := countDeclared(next.Secrets[r.Secret].Secret, v.Fields)
		if strict && n < len(v.Fields) {
			return fmt.Errorf("%s: %w", a, ErrShapeMisfit)
		}
		if err := q.SetFieldCount(ctx, db.SetFieldCountParams{
			FieldCount: int32(n), Project: r.Project, Secret: r.Secret, Environment: r.Environment, Version: r.Version,
		}); err != nil {
			return err
		}
	}
	return nil
}

// countDeclared returns how many of the fields are declared and have a value of
// their type.
func countDeclared(declared shape.Secret, fields map[string]redact.Value) (n int) {
	for name, value := range fields {
		if declared.Fits(name, value.Reveal()) {
			n++
		}
	}
	return n
}

// writable returns the declaration of a, and holds the shape until the write
// commits.
func writable(ctx context.Context, q *db.Queries, k kek, a Address) (shape.Secret, error) {
	registered, err := lockShape(ctx, q, k, a.Project)
	if err != nil {
		return shape.Secret{}, err
	}
	env := a.Environment
	if shape.IsPreview(env) {
		// Whoever deletes it waits for the shape, so it stays until the commit.
		p, err := q.ReadPreview(ctx, db.ReadPreviewParams{Project: a.Project, Environment: env})
		if errors.Is(err, pgx.ErrNoRows) {
			return shape.Secret{}, fmt.Errorf("%s: %w", a, ErrNoPreview)
		}
		if err != nil {
			return shape.Secret{}, err
		}
		env = p.Source
	}
	declared, err := registered.Writable(a.Secret, env)
	if err != nil {
		return shape.Secret{}, fmt.Errorf("%s: %w", a, err)
	}
	return declared, nil
}

// lockShape returns a project's shape and holds it FOR SHARE until the write
// commits.
func lockShape(ctx context.Context, q *db.Queries, k kek, project string) (shape.Registered, error) {
	row, err := q.LockShapeForWrite(ctx, project)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return shape.Registered{}, err
	}
	return openShape(k, project, row.Revision, row.Shape)
}

// openShape decrypts a shape. Revision 0 is a project that has none yet.
func openShape(k kek, project string, revision int64, sealed []byte) (shape.Registered, error) {
	if revision == 0 {
		return shape.Registered{}, nil
	}
	plaintext, err := envelope.Open(k.key, k.bind(envelope.PurposeShape, Address{Project: project}, revision), sealed)
	if err != nil {
		return shape.Registered{}, fmt.Errorf("decrypt the shape of %s: %w", project, err)
	}
	var registered shape.Registered
	if err := json.Unmarshal(plaintext, &registered); err != nil {
		return shape.Registered{}, fmt.Errorf("decode the shape of %s: %w", project, err)
	}
	return registered, nil
}
