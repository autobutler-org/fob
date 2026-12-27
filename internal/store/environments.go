package store

import (
	"context"
	"encoding/base64"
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

// MaxPreviewTTL is the longest a preview environment lasts.
const MaxPreviewTTL = 30 * 24 * time.Hour

var (
	// ErrBadPreview is returned for a preview environment that cannot be made
	// as asked.
	ErrBadPreview = errors.New("a preview environment has a name that starts with preview- and lasts up to 30d")
	// ErrPreviewExists is returned when there is a preview environment of
	// that name.
	ErrPreviewExists = errors.New("there is an environment of that name already")
	// ErrNoPreview is returned when there is none.
	ErrNoPreview = errors.New("there is no such preview environment: make it with `fob env create`")
	// ErrProtected is returned for copying values out of a protected
	// environment.
	ErrProtected = errors.New("values are never copied from a protected environment")
)

// Preview is a temporary environment.
type Preview struct {
	// From is the environment whose not_applicable markers it follows.
	From    string
	Expires time.Time
}

// CreatePreview makes a temporary environment with every secret of the
// project's shape. Those marked generate get fresh random values, and the others
// are unset, or with copyValues get the current values of from.
func (s *Store) CreatePreview(ctx context.Context, project, env, from string, ttl time.Duration, copyValues bool) (Preview, error) {
	made := Preview{From: from}
	if !shape.IsPreview(env) || !ValidName(env) || ttl <= 0 || ttl > MaxPreviewTTL {
		return Preview{}, ErrBadPreview
	}
	err := s.inWrite(ctx, func(q *db.Queries, k kek) error {
		registered, _, err := lockShapeForChange(ctx, q, k, project)
		if err != nil {
			return err
		}
		source, ok := registered.Environments[from]
		if !ok {
			return shape.ErrUndeclared
		}
		if copyValues && source.Protected {
			return ErrProtected
		}
		made.Expires, err = q.InsertPreview(ctx, db.InsertPreviewParams{Project: project, Environment: env, Source: from, Seconds: ttl.Seconds()})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPreviewExists
		}
		if err != nil {
			return err
		}
		var toCopy []string
		for _, name := range slices.Sorted(maps.Keys(registered.Secrets)) {
			declared, err := registered.Writable(name, from)
			switch {
			case err != nil: // retired, not applicable, or a name for another one
			case declared.Generate != "":
				metadata := map[string]string{}
				if declared.ExpiryRequired() {
					metadata[ExpiresAt] = made.Expires.UTC().Format(time.RFC3339)
				}
				if err := insertNew(ctx, q, k, Address{project, name, env}, randomFields(declared), metadata, nil); err != nil {
					return err
				}
			case copyValues:
				toCopy = append(toCopy, name)
			}
		}
		if len(toCopy) == 0 {
			return nil
		}
		rows, err := q.ListCurrent(ctx, db.ListCurrentParams{Project: project, Secrets: toCopy})
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.Environment != from {
				continue
			}
			if err := copyValue(ctx, q, k, r, Address{project, r.Secret, env}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Preview{}, fmt.Errorf("create %s in %s: %w", env, project, err)
	}
	return made, nil
}

// randomFields returns 256 random bits for each field, as text.
func randomFields(s shape.Secret) map[string]redact.Value {
	fields := make(map[string]redact.Value, len(s.Fields))
	for name := range s.Fields {
		fields[name] = redact.New([]byte(base64.RawURLEncoding.EncodeToString(envelope.NewKey().Reveal())))
	}
	return fields
}

// DeletePreview deletes a preview environment and every value in it.
func (s *Store) DeletePreview(ctx context.Context, project, env string) error {
	deleted, err := s.dropPreview(ctx, project, env, nil)
	if err == nil && !deleted {
		err = ErrNoPreview
	}
	if err != nil {
		return fmt.Errorf("delete %s in %s: %w", env, project, err)
	}
	return nil
}

// ExpirePreviews deletes the preview environments whose time is up, and returns
// how many this call deleted.
func (s *Store) ExpirePreviews(ctx context.Context, l Lease) (n int, err error) {
	expired, err := s.queries().ListExpiredPreviews(ctx)
	if err != nil {
		return 0, fmt.Errorf("list expired previews: %w", err)
	}
	var errs error
	for _, p := range expired {
		deleted, err := s.dropPreview(ctx, p.Project, p.Environment, &l)
		errs = errors.Join(errs, err)
		if deleted {
			n++
		}
	}
	if errs != nil {
		return n, fmt.Errorf("delete expired previews: %w", errs)
	}
	return n, nil
}

// dropPreview reports false when there is nothing to delete, or no longer. With a
// lease it deletes only what has expired.
func (s *Store) dropPreview(ctx context.Context, project, env string, l *Lease) (deleted bool, err error) {
	err = s.inWrite(ctx, func(q *db.Queries, _ kek) error {
		// Every write into the environment holds this row FOR SHARE.
		if _, err := q.LockShapeForChange(ctx, project); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		n, err := q.DeletePreview(ctx, db.DeletePreviewParams{Project: project, Environment: env, OnlyExpired: l != nil})
		if err != nil || n == 0 {
			return err
		}
		deleted = true
		if err := q.DeleteVersionsOf(ctx, db.DeleteVersionsOfParams{Project: project, Environment: env}); err != nil {
			return err
		}
		if err := q.DeleteSecretsOf(ctx, db.DeleteSecretsOfParams{Project: project, Environment: env}); err != nil {
			return err
		}
		if err := q.DeleteReadsOf(ctx, db.DeleteReadsOfParams{Project: project, Environment: env}); err != nil || l == nil {
			return err
		}
		return l.hold(ctx, q)
	})
	return deleted && err == nil, err
}

// RecordRead notes that reader read a value of a just now, for PruneShape. It is
// kept to the minute.
func (s *Store) RecordRead(ctx context.Context, a Address, reader string) error {
	err := s.queries().RecordRead(ctx, db.RecordReadParams{Project: a.Project, Secret: a.Secret, Environment: a.Environment, Reader: reader})
	if err != nil {
		return fmt.Errorf("record a read of %s: %w", a, err)
	}
	return nil
}

// Read is the last read of a retired secret, which is why it was not pruned.
type Read struct {
	Secret, Environment, Reader string
	At                          time.Time
}

// PruneShape deletes the retired secrets of a project, with their values, that
// nobody has read for 7 days. It returns the declarations of those, and the last
// read of each one it kept.
func (s *Store) PruneShape(ctx context.Context, project string) (pruned map[string]shape.RegisteredSecret, kept []Read, err error) {
	if !ValidName(project) {
		return nil, nil, fmt.Errorf("%w project name %q", ErrInvalid, project)
	}
	err = s.inWrite(ctx, func(q *db.Queries, k kek) error {
		old, revision, err := lockShapeForChange(ctx, q, k, project)
		if err != nil {
			return err
		}
		reads, err := q.ListRecentReads(ctx, project)
		if err != nil {
			return err
		}
		last := map[string]Read{}
		read := map[string]bool{}
		for _, r := range reads {
			last[r.Secret], read[r.Secret] = Read{r.Secret, r.Environment, r.Reader, r.ReadAt}, true
		}
		next, names, stay := old.Prune(read)
		pruned = map[string]shape.RegisteredSecret{}
		for _, name := range names {
			pruned[name] = old.Secrets[name]
		}
		for _, name := range stay {
			r, ok := last[name]
			for alias, by := range last {
				if !ok && old.Secrets[alias].RenamedTo == name {
					r, ok = by, true
				}
			}
			r.Secret = name
			kept = append(kept, r)
		}
		if len(names) == 0 {
			return nil
		}
		if err := refuseRotating(ctx, q, project, names); err != nil {
			return err
		}
		if err := q.PruneVersions(ctx, db.PruneVersionsParams{Project: project, Secrets: names}); err != nil {
			return err
		}
		if err := q.PruneSecrets(ctx, db.PruneSecretsParams{Project: project, Secrets: names}); err != nil {
			return err
		}
		if err := q.PruneReads(ctx, db.PruneReadsParams{Project: project, Secrets: names}); err != nil {
			return err
		}
		plaintext, err := json.Marshal(next)
		if err != nil {
			return err
		}
		return saveShape(ctx, q, k, project, revision+1, plaintext)
	})
	if err != nil {
		return nil, nil, fmt.Errorf("prune the shape of %s: %w", project, err)
	}
	return pruned, kept, nil
}

// lockShapeForChange returns a project's shape and its revision, and holds it
// until the change commits. It is ErrNotFound when there is none.
func lockShapeForChange(ctx context.Context, q *db.Queries, k kek, project string) (shape.Registered, int64, error) {
	row, err := q.LockShapeForChange(ctx, project)
	if errors.Is(err, pgx.ErrNoRows) {
		return shape.Registered{}, 0, ErrNotFound
	}
	if err != nil {
		return shape.Registered{}, 0, err
	}
	registered, err := openShape(k, project, row.Revision, row.Shape)
	return registered, row.Revision, err
}

// Match is a value in a protected environment that another environment has too,
// in the same field.
type Match struct {
	Protected Address
	Other     string
	version   int64 // of the protected one
}

// compare finds the values of secrets, or of all when it is empty, that a
// protected environment has in common with another one, unless the shape says
// they may be the same. Nothing is compared but the pairs that wanted allows.
//
// It decrypts in memory and compares MACs under a random key that is dropped on
// return. Nothing derived from a value is stored or logged.
func compare(ctx context.Context, q *db.Queries, k kek, project string, registered shape.Registered, secrets []string, wanted func(protected, other Address) bool) ([]Match, error) {
	var names []string
	for _, name := range slices.Sorted(maps.Keys(registered.Secrets)) {
		if s := registered.Secrets[name]; s.State != shape.Retired && s.SameValueOK == "" && (len(secrets) == 0 || slices.Contains(secrets, name)) {
			names = append(names, name)
		}
	}
	rows, err := q.ListCurrent(ctx, db.ListCurrentParams{Project: project, Secrets: names})
	if err != nil {
		return nil, err
	}
	bySecret := map[string][]db.SecretVersion{}
	for _, r := range rows {
		bySecret[r.Secret] = append(bySecret[r.Secret], r)
	}
	key := envelope.NewKey()
	macs := map[Address]map[string]bool{}
	digest := func(r db.SecretVersion) (map[string]bool, error) {
		a := Address{r.Project, r.Secret, r.Environment}
		if found, ok := macs[a]; ok {
			return found, nil
		}
		v, err := openVersion(k, a, r)
		if err != nil {
			return nil, err
		}
		macs[a] = map[string]bool{}
		for field, value := range v.Fields {
			if len(value.Reveal()) > 0 {
				macs[a][string(envelope.MAC(key, "same-value", field, string(value.Reveal())))] = true
			}
		}
		return macs[a], nil
	}
	var matches []Match
	for _, name := range names {
		for _, p := range bySecret[name] {
			if !registered.Environments[p.Environment].Protected {
				continue
			}
			for _, o := range bySecret[name] {
				at := Address{project, name, p.Environment}
				if o.Environment == p.Environment || !wanted(at, Address{project, name, o.Environment}) {
					continue
				}
				ours, err := digest(p)
				if err != nil {
					return nil, err
				}
				theirs, err := digest(o)
				if err != nil {
					return nil, err
				}
				for mac := range ours {
					if theirs[mac] {
						matches = append(matches, Match{at, o.Environment, p.Version})
						break
					}
				}
			}
		}
	}
	return matches, nil
}

// Matches compares the protected values of a project with those of its other
// environments; see compare. secret may be empty for all of them. The answer
// tells about both values, so wanted must allow only pairs that the caller may
// know about, and it is asked before anything is decrypted. protected says
// whether the other environment is one as well.
func (s *Store) Matches(ctx context.Context, project, secret string, wanted func(at, other Address, protected bool) bool) ([]Match, error) {
	var matches []Match
	err := s.inWrite(ctx, func(q *db.Queries, k kek) error {
		registered, err := lockShape(ctx, q, k, project)
		if err != nil {
			return err
		}
		var secrets []string
		if secret != "" {
			secrets = []string{secret}
		}
		matches, err = compare(ctx, q, k, project, registered, secrets, func(at, other Address) bool {
			return wanted(at, other, registered.Environments[other.Environment].Protected)
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("compare the values of %s: %w", project, err)
	}
	return matches, nil
}

// CompareAll compares every protected value with those of the other
// environments, and leaves an alert for each one that another environment has
// too. It returns how many there are.
//
// ponytail: one transaction, which a key change waits for. Take one project at a
// time when that takes long.
func (s *Store) CompareAll(ctx context.Context, l Lease) (matching int, err error) {
	err = s.inWrite(ctx, func(q *db.Queries, k kek) error {
		rows, err := q.ReadShapes(ctx, "")
		if err != nil {
			return err
		}
		found := map[Address]int64{}
		for _, r := range rows {
			registered, err := openShape(k, r.Shape.Project, r.Shape.Revision, r.Shape.Shape)
			if err != nil {
				return err
			}
			matches, err := compare(ctx, q, k, r.Shape.Project, registered, nil, func(Address, Address) bool { return true })
			if err != nil {
				return err
			}
			for _, m := range matches {
				found[m.Protected] = m.version
			}
		}
		matching = len(found)
		if err := savePending(ctx, q, found); err != nil {
			return err
		}
		return l.hold(ctx, q)
	})
	if err != nil {
		return 0, fmt.Errorf("compare protected values: %w", err)
	}
	return matching, nil
}
