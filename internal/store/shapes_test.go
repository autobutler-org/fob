package store_test

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

func decode(t *testing.T, raw string) shape.Shape {
	t.Helper()
	s, err := shape.Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func apply(t *testing.T, s *store.Store, raw string, full bool) shape.Changes {
	t.Helper()
	changes, err := s.ApplyShape(t.Context(), "app", decode(t, raw), "", full)
	if err != nil {
		t.Fatal(err)
	}
	return changes
}

func status(t *testing.T, s *store.Store, secret, env string) shape.Status {
	t.Helper()
	registered, err := s.Shape(t.Context(), "app")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := registered.Status(store.Address{Project: "app", Secret: secret, Environment: env})
	return got
}

func fields(pairs ...string) map[string]redact.Value {
	m := map[string]redact.Value{}
	for i := 0; i < len(pairs); i += 2 {
		m[pairs[i]] = redact.New([]byte(pairs[i+1]))
	}
	return m
}

const (
	appShape = `{"environments":{"dev":{},"prod":{}},"secrets":{
		"db":{"fields":{"url":"url","user":"string"}},
		"sentry":{"not_applicable":{"dev":"not reported from laptops"}},
		"cert":{"expiry":"required"}}}`
	appWithoutDB = `{"environments":{"dev":{},"prod":{}},"secrets":{
		"sentry":{"not_applicable":{"dev":"not reported from laptops"}},"cert":{"expiry":"required"}}}`
)

func TestWritesFollowTheShape(t *testing.T) {
	s, _, _, _ := newStore(t)
	ctx := t.Context()
	at := func(secret, env string) store.Address {
		return store.Address{Project: "app", Secret: secret, Environment: env}
	}
	write := func(a store.Address, f map[string]redact.Value, expires time.Time) error {
		_, err := s.Put(ctx, a, f, expires, store.AnyVersion)
		return err
	}
	if err := write(at("db", "dev"), fields("user", "x"), time.Time{}); !errors.Is(err, shape.ErrUndeclared) {
		t.Errorf("a write to a project with no shape = %v", err)
	}
	apply(t, s, appShape, false)
	for _, env := range []string{"dev", "prod"} {
		if got := status(t, s, "db", env); got != shape.StatusUnset {
			t.Errorf("a secret just added is %s in %s", got, env)
		}
	}
	never, soon := time.Time{}, time.Now().Add(time.Hour)
	for _, tt := range []struct {
		name    string
		at      store.Address
		fields  map[string]redact.Value
		expires time.Time
		want    error
	}{
		{"undeclared secret", at("nope", "dev"), fields("value", "x"), never, shape.ErrUndeclared},
		{"undeclared field", at("db", "dev"), fields("value", "x"), never, shape.ErrUndeclared},
		{"undeclared environment", at("db", "qa"), fields("user", "x"), never, shape.ErrUndeclared},
		{"not applicable", at("sentry", "dev"), fields("value", "x"), never, shape.ErrNotApplicable},
		{"applicable", at("sentry", "prod"), fields("value", "x"), never, nil},
		{"no expiry", at("cert", "dev"), fields("value", "x"), never, store.ErrNoExpiry},
		{"past expiry", at("cert", "dev"), fields("value", "x"), time.Now().Add(-time.Hour), store.ErrNoExpiry},
		{"expiry", at("cert", "dev"), fields("value", "x"), soon, nil},
		{"some fields", at("db", "dev"), fields("user", "x"), never, nil},
	} {
		if err := write(tt.at, tt.fields, tt.expires); !errors.Is(err, tt.want) {
			t.Errorf("%s = %v, want %v", tt.name, err, tt.want)
		}
	}
	err := write(at("db", "dev"), fields("url", "marker-value"), never)
	if wrong, ok := errors.AsType[*shape.TypeError](err); !ok || wrong.Field != "url" || strings.Contains(err.Error(), "marker") {
		t.Errorf("a wrong type = %v", err)
	}
	if got := status(t, s, "db", "dev"); got != shape.StatusIncomplete {
		t.Errorf("with one of two fields it is %s", got)
	}
	if err := write(at("db", "dev"), fields("url", "https://x", "user", "x"), never); err != nil || status(t, s, "db", "dev") != shape.StatusSet {
		t.Errorf("with both fields: %v, %s", err, status(t, s, "db", "dev"))
	}
	if got := status(t, s, "sentry", "dev"); got != shape.StatusNotApplicable {
		t.Errorf("not applicable = %s", got)
	}
	if err := s.Delete(ctx, at("db", "dev")); err != nil || status(t, s, "db", "dev") != shape.StatusUnset {
		t.Errorf("after a delete: %v, %s", err, status(t, s, "db", "dev"))
	}

	// The date is kept with the version, and cannot be taken away.
	meta, revision, err := s.Metadata(ctx, at("cert", "dev"))
	if err != nil || revision != 1 || meta[store.ExpiresAt] != soon.UTC().Format(time.RFC3339) {
		t.Errorf("metadata = %v at %d, %v", meta, revision, err)
	}
	if _, err := s.SetMetadata(ctx, at("cert", "dev"), map[string]string{"owner": "x"}, revision); !errors.Is(err, store.ErrNoExpiry) {
		t.Errorf("metadata without the date = %v", err)
	}
	if _, err := s.SetMetadata(ctx, at("cert", "dev"), map[string]string{"owner": "x", store.ExpiresAt: "2030-01-31"}, revision); err != nil {
		t.Errorf("metadata with another date = %v", err)
	}
	if err := write(at("cert", "dev"), fields("value", "y"), soon); err != nil {
		t.Fatal(err)
	}
	if meta, _, err := s.Metadata(ctx, at("cert", "dev")); err != nil || meta["owner"] != "x" || meta[store.ExpiresAt] == "2030-01-31" {
		t.Errorf("a new version with a date = %v, %v; want the date replaced and the rest kept", meta, err)
	}
}

func TestRetire(t *testing.T) {
	s, _, _, _ := newStore(t)
	ctx := t.Context()
	db := store.Address{Project: "app", Secret: "db", Environment: "prod"}
	apply(t, s, appShape, true)
	if _, err := s.Put(ctx, db, fields("user", "kept"), time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	if changes := apply(t, s, appWithoutDB, false); changes.Any() {
		t.Errorf("an add that lacks a secret changed %+v", changes)
	}
	if _, err := s.Put(ctx, db, fields("user", "kept"), time.Time{}, 1); err != nil {
		t.Errorf("a write after that add = %v", err)
	}
	if changes := apply(t, s, appWithoutDB, true); !slices.Equal(changes.Retired, []string{"db"}) {
		t.Errorf("full without a secret changed %+v", changes)
	}
	if v, err := s.Get(ctx, db); err != nil || string(v.Fields["user"].Reveal()) != "kept" {
		t.Errorf("a retired secret reads as %v", err)
	}
	if _, err := s.Put(ctx, db, fields("user", "new"), time.Time{}, store.AnyVersion); !errors.Is(err, shape.ErrRetired) {
		t.Errorf("a write to a retired secret = %v", err)
	}
	if _, err := s.SetMetadata(ctx, db, nil, store.AnyVersion); !errors.Is(err, shape.ErrRetired) {
		t.Errorf("metadata of a retired secret = %v", err)
	}
}

func TestChangedDeclarationMustFit(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	db := store.Address{Project: "app", Secret: "db", Environment: "prod"}
	apply(t, s, appShape, true)
	if _, err := s.Put(ctx, db, fields("user", "not json"), time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"another type": {`"user":"string"`, `"user":"json"`},
		"no field":     {`,"user":"string"`, ``},
	} {
		_, err := s.ApplyShape(ctx, "app", decode(t, strings.Replace(appShape, change[0], change[1], 1)), "", true)
		if !errors.Is(err, store.ErrShapeMisfit) || strings.Contains(err.Error(), "not json") {
			t.Errorf("%s = %v, want ErrShapeMisfit", name, err)
		}
	}
	apply(t, s, strings.Replace(appShape, `"user":"string"`, `"user":"string","more":"json"`, 1), true)

	// A value from before shapes existed. An add must not tell whether it
	// fits; main has to know.
	exec(t, pool, `UPDATE shapes SET project = 'gone' WHERE project = 'app'`)
	exec(t, pool, `UPDATE secret_versions SET field_count = NULL`)
	misfit := strings.Replace(appShape, `"user":"string"`, `"user":"json"`, 1)
	apply(t, s, misfit, false)
	if got := status(t, s, "db", "prod"); got != shape.StatusIncomplete {
		t.Errorf("an old value that does not fit is %s", got)
	}
	if _, err := s.ApplyShape(ctx, "app", decode(t, misfit), "", true); !errors.Is(err, store.ErrShapeMisfit) {
		t.Errorf("main with an old value that does not fit = %v", err)
	}
	exec(t, pool, `DELETE FROM shapes WHERE project = 'app'`)
	apply(t, s, strings.Replace(appShape, `"url":"url",`, ``, 1), false)
	if got := status(t, s, "db", "prod"); got != shape.StatusSet {
		t.Errorf("an old value that fits is %s", got)
	}
}

// TestConflictOverTwoServers applies two declarations of one new name at the
// same moment.
func TestConflictOverTwoServers(t *testing.T) {
	a, root, databaseURL, _ := newStore(t)
	servers := []*store.Store{a, openStore(t, databaseURL, root)}
	declared := []shape.Shape{
		decode(t, `{"environments":{"dev":{}},"secrets":{"mail":{"fields":{"token":"string"}}}}`),
		decode(t, `{"environments":{"dev":{}},"secrets":{"mail":{"fields":{"key":"string"}}}}`),
	}
	for round := range 20 {
		project := "race-" + string(rune('a'+round))
		errs := make([]error, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range servers {
			wg.Go(func() {
				<-start
				_, errs[i] = servers[i].ApplyShape(t.Context(), project, declared[i], "", false)
			})
		}
		close(start)
		wg.Wait()
		won := 0
		if errs[0] != nil {
			won = 1
		}
		if errs[won] != nil || !errors.Is(errs[1-won], shape.ErrConflict) {
			t.Fatalf("two declarations of one name = %v; want one accepted and one ErrConflict", errs)
		}
		if got, err := a.Shape(t.Context(), project); err != nil || !got.Secrets["mail"].Same(declared[won].Secrets["mail"]) {
			t.Errorf("registered = %+v, %v", got.Secrets, err)
		}
	}
}

// TestWriteWaitsForAnApply holds a write to the shape that is there once an
// apply in progress on another server commits.
func TestWriteWaitsForAnApply(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	apply(t, s, appShape, true)
	lock, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(ctx) }()
	if _, err := lock.Exec(ctx, `SELECT FROM shapes WHERE project = 'app' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.Put(ctx, store.Address{Project: "app", Secret: "db", Environment: "dev"}, fields("user", "x"), time.Time{}, 0)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("a write did not wait for the apply: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestShapeIsBound(t *testing.T) {
	s, _, _, pool := newStore(t)
	apply(t, s, appShape, true)
	exec(t, pool, `UPDATE shapes t SET shape = f.shape, revision = f.revision FROM shapes f WHERE t.project = 'app' AND f.project = 'quark'`)
	if _, err := s.Shape(t.Context(), "app"); !errors.Is(err, envelope.ErrOpen) {
		t.Errorf("another project's shape = %v, want ErrOpen", err)
	}
	if _, err := s.Shape(t.Context(), "nothing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("no shape = %v, want ErrNotFound", err)
	}
}
