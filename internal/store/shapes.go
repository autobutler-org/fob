package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/jackc/pgx/v5"
)

// maxShapeSize is the most bytes a project's registered shape may have. Each
// write of a secret decrypts it.
const maxShapeSize = 256 << 10

// ErrShapeMisfit is returned for a shape that a stored value does not fit.
var ErrShapeMisfit = errors.New("a stored value does not fit the new declaration: write a value that does first, or declare a new secret")

// Shape is a project's registered shape, and which secrets have a value.
type Shape struct {
	shape.Registered
	Revision int64
	// fields is how many declared fields each current version has.
	fields map[Address]int
}

// Status returns the status of a declared secret in one environment.
func (s Shape) Status(a Address) shape.Status {
	n, ok := s.fields[a]
	if !ok {
		n = -1
	}
	return s.Registered.Status(a.Secret, a.Environment, n)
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
	q := db.New(s.pool)
	rows, err := q.ReadShapes(ctx, project)
	if err != nil {
		return nil, fmt.Errorf("read shapes: %w", err)
	}
	counts, err := q.CountFields(ctx, project)
	if err != nil {
		return nil, fmt.Errorf("count fields: %w", err)
	}
	fields := make(map[Address]int, len(counts))
	for _, c := range counts {
		fields[Address{c.Project, c.Secret, c.Environment}] = int(c.FieldCount)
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
		all[r.Shape.Project] = Shape{registered, r.Shape.Revision, fields}
	}
	return all, nil
}

// ApplyShape merges declared into a project's registered shape. Without full it
// only adds. With full, declared is what main has: see shape.Registered.Apply.
//
// A declaration that full makes active or changes must fit every current value.
// Without full the values are not compared, since that would tell someone who
// may only add names what kind of value an environment holds.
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
		if len(after) > maxShapeSize {
			return fmt.Errorf("%w shape: %d bytes is over the limit of %d", ErrInvalid, len(after), maxShapeSize)
		}
		if string(before) == string(after) {
			return nil
		}
		revision := row.Revision + 1
		sealed, err := envelope.Seal(k.key, k.bind(envelope.PurposeShape, Address{Project: project}, revision), after)
		if err != nil {
			return err
		}
		return q.SetShape(ctx, db.SetShapeParams{Revision: revision, Shape: sealed, Project: project})
	})
	if err != nil {
		return shape.Changes{}, fmt.Errorf("apply the shape of %s: %w", project, err)
	}
	return changes, nil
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
		declared, n := next.Secrets[r.Secret], 0
		for name, value := range v.Fields {
			if declared.Fits(name, value.Reveal()) {
				n++
			}
		}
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

// writable returns the declaration of a, and holds the shape until the write
// commits.
func writable(ctx context.Context, q *db.Queries, k kek, a Address) (shape.Secret, error) {
	row, err := q.LockShapeForWrite(ctx, a.Project)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return shape.Secret{}, err
	}
	registered, err := openShape(k, a.Project, row.Revision, row.Shape)
	if err != nil {
		return shape.Secret{}, err
	}
	declared, err := registered.Writable(a.Secret, a.Environment)
	if err != nil {
		return shape.Secret{}, fmt.Errorf("%s: %w", a, err)
	}
	return declared, nil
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
