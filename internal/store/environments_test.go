package store_test

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

const teamShape = `{"environments":{"dev":{},"prod":{"protected":true}},"secrets":{
	"db":{"fields":{"url":"url","user":"string"}},
	"key":{"generate":"random","fields":{"a":"string","b":"string"}},
	"sentry":{"not_applicable":{"dev":"not reported from laptops"}},
	"token":{"rotate":"30d"}}}`

func app(secret, env string) store.Address {
	return store.Address{Project: "app", Secret: secret, Environment: env}
}

// value follows renames, as the server does.
func value(t *testing.T, s *store.Store, a store.Address, field string) string {
	t.Helper()
	at, _, err := s.Resolve(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Get(t.Context(), at)
	if errors.Is(err, store.ErrNotFound) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(v.Fields[field].Reveal())
}

func putNow(t *testing.T, s *store.Store, a store.Address, pairs ...string) {
	t.Helper()
	if _, err := s.Put(t.Context(), a, fields(pairs...), time.Time{}, store.AnyVersion); err != nil {
		t.Fatal(err)
	}
}

func TestRenameEverywhere(t *testing.T) {
	a, root, databaseURL, pool := newStore(t)
	b := openStore(t, databaseURL, root)
	ctx := t.Context()
	apply(t, a, teamShape, true)
	if _, err := a.CreatePreview(ctx, "app", "preview-1", "dev", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"dev", "prod", "preview-1"} {
		putNow(t, a, app("token", env), "value", "of "+env)
	}
	if _, err := a.SetMetadata(ctx, app("token", "prod"), map[string]string{"owner": "sam", store.ExpiresAt: "2099-01-31"}, store.AnyVersion); err != nil {
		t.Fatal(err)
	}
	exec(t, pool, `UPDATE secret_versions SET created_at = now() - interval '40 days' WHERE project = 'app'`)
	renamed := strings.Replace(teamShape, `"token":{`, `"mailer":{"renamed_from":"token",`, 1)

	apply(t, b, renamed, false)
	if got := value(t, a, app("mailer", "dev"), "value"); got != "of dev" {
		t.Errorf("a proposed name reads %q", got)
	}
	if _, pending, _ := a.Resolve(ctx, app("mailer", "dev")); !pending {
		t.Error("a proposed name is not marked, so nobody checks the old one's permissions")
	}
	if _, err := a.Put(ctx, app("mailer", "dev"), fields("value", "x"), time.Time{}, store.AnyVersion); !errors.Is(err, shape.ErrRenamePending) {
		t.Errorf("a write to a proposed name = %v", err)
	}
	changes := apply(t, b, renamed, true)
	if changes.Renamed["mailer"] != "token" {
		t.Fatalf("main changed %+v", changes)
	}
	same := func(env, want string) {
		t.Helper()
		if old, now := value(t, a, app("token", env), "value"), value(t, b, app("mailer", env), "value"); old != want || now != want {
			t.Errorf("in %s the old name reads %q and the new one %q, want %q", env, old, now, want)
		}
	}
	for _, env := range []string{"dev", "prod", "preview-1"} {
		same(env, "of "+env)
	}
	if meta, _, err := a.Metadata(ctx, app("mailer", "prod")); err != nil || meta["owner"] != "sam" || meta[store.ExpiresAt] != "2099-01-31" {
		t.Errorf("metadata after the rename = %v, %v", meta, err)
	}
	if got := status(t, a, "mailer", "dev"); got != shape.StatusStale {
		t.Errorf("a rename made an old value look %s", got)
	}
	putNow(t, a, app("mailer", "prod"), "value", "newer")
	same("prod", "newer")
	for name, write := range map[string]func() error{
		"put": func() error {
			_, err := a.Put(ctx, app("token", "prod"), fields("value", "x"), time.Time{}, store.AnyVersion)
			return err
		},
		"metadata": func() error { _, err := a.SetMetadata(ctx, app("token", "prod"), nil, store.AnyVersion); return err },
		"delete":   func() error { return a.Delete(ctx, app("token", "prod")) },
		"destroy":  func() error { return a.Destroy(ctx, app("token", "prod")) },
	} {
		if err := write(); !errors.Is(err, shape.ErrRenamed) {
			t.Errorf("%s of the old name = %v", name, err)
		}
	}

	// Main goes back: what was written meanwhile stays, and what was deleted
	// does not return.
	if err := a.Delete(ctx, app("mailer", "dev")); err != nil {
		t.Fatal(err)
	}
	apply(t, a, teamShape, true)
	same("prod", "newer")
	same("dev", "")
	putNow(t, a, app("token", "prod"), "value", "newest")
	same("prod", "newest")
}

func TestRenameToATakenName(t *testing.T) {
	s, _, _, _ := newStore(t)
	apply(t, s, teamShape, true)
	putNow(t, s, app("token", "dev"), "value", "old")
	apply(t, s, strings.Replace(teamShape, `"token":{`, `"mailer":{},"token":{`, 1), false)
	putNow(t, s, app("mailer", "dev"), "value", "own")
	renamed := decode(t, strings.Replace(teamShape, `"token":{`, `"mailer":{"renamed_from":"token",`, 1))
	if _, err := s.ApplyShape(t.Context(), "app", renamed, "", true); !errors.Is(err, store.ErrNewNameTaken) {
		t.Errorf("a rename to a name with a value = %v", err)
	}
	if got := value(t, s, app("mailer", "dev"), "value"); got != "own" {
		t.Errorf("the refused rename left %q", got)
	}
}

func TestPrune(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	apply(t, s, teamShape, true)
	putNow(t, s, app("db", "dev"), "user", "kept")
	putNow(t, s, app("token", "dev"), "value", "gone")
	if err := s.RecordRead(ctx, app("db", "dev"), "dana"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordRead(ctx, app("token", "dev"), "dana"); err != nil {
		t.Fatal(err)
	}
	apply(t, s, `{"environments":{"dev":{},"prod":{"protected":true}},"secrets":{"sentry":{"not_applicable":{"dev":"not reported from laptops"}}}}`, true)
	exec(t, pool, `UPDATE secret_reads SET read_at = now() - interval '8 days' WHERE secret = 'token'`)

	pruned, kept, err := s.PruneShape(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	if len(pruned) != 2 || pruned["token"].State != shape.Retired || pruned["key"].State != shape.Retired {
		t.Errorf("pruned %v, want token and key", pruned)
	}
	if len(kept) != 1 || kept[0].Secret != "db" || kept[0].Reader != "dana" || kept[0].Environment != "dev" || time.Since(kept[0].At) > time.Minute {
		t.Errorf("kept %+v, want db, last read by dana", kept)
	}
	if got := value(t, s, app("db", "dev"), "user"); got != "kept" {
		t.Errorf("the one that was read is now %q", got)
	}
	if _, err := s.GetVersion(ctx, app("token", "dev"), 1); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a pruned value = %v", err)
	}
	if registered, err := s.Shape(ctx, "app"); err != nil || len(registered.Secrets) != 2 {
		t.Errorf("the shape after it = %v, %v", registered.Secrets, err)
	}
	// The name is free, and starts empty.
	apply(t, s, teamShape, true)
	if got := status(t, s, "token", "dev"); got != shape.StatusUnset {
		t.Errorf("the name declared again is %s", got)
	}
}

func TestReadsAreKeptToTheMinute(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	for _, reader := range []string{"dana", "lee"} {
		if err := s.RecordRead(ctx, app("db", "dev"), reader); err != nil {
			t.Fatal(err)
		}
	}
	reader := func() (name string) {
		if err := pool.QueryRow(ctx, `SELECT reader FROM secret_reads WHERE project = 'app'`).Scan(&name); err != nil {
			t.Fatal(err)
		}
		return name
	}
	if got := reader(); got != "dana" {
		t.Errorf("two reads in a minute recorded %s", got)
	}
	exec(t, pool, `UPDATE secret_reads SET read_at = now() - interval '2 minutes'`)
	if err := s.RecordRead(ctx, app("db", "dev"), "lee"); err != nil || reader() != "lee" {
		t.Errorf("a later read recorded %s, %v", reader(), err)
	}
}

func TestPreview(t *testing.T) {
	s, _, _, _ := newStore(t)
	ctx := t.Context()
	if _, err := s.CreatePreview(ctx, "nothing", "preview-1", "dev", time.Hour, false); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a preview of nothing = %v", err)
	}
	apply(t, s, strings.Replace(teamShape, `"token":{`, `"cert":{"generate":"random","expiry":"required"},"token":{`, 1), true)
	putNow(t, s, app("db", "dev"), "url", "https://dev", "user", "app")
	putNow(t, s, app("db", "prod"), "url", "https://prod", "user", "app")
	putNow(t, s, app("key", "dev"), "a", "dev a", "b", "dev b")
	for name, tt := range map[string]struct {
		env, from string
		ttl       time.Duration
		copy      bool
		want      error
	}{
		"permanent name":   {"qa", "dev", time.Hour, false, store.ErrBadPreview},
		"bad name":         {"preview-X", "dev", time.Hour, false, store.ErrBadPreview},
		"too long":         {"preview-1", "dev", store.MaxPreviewTTL + time.Hour, false, store.ErrBadPreview},
		"no time":          {"preview-1", "dev", 0, false, store.ErrBadPreview},
		"unknown source":   {"preview-1", "qa", time.Hour, false, shape.ErrUndeclared},
		"copy a protected": {"preview-1", "prod", time.Hour, true, store.ErrProtected},
		"empty":            {"preview-1", "dev", time.Hour, false, nil},
		"copy":             {"preview-2", "dev", time.Hour, true, nil},
	} {
		if _, err := s.CreatePreview(ctx, "app", tt.env, tt.from, tt.ttl, tt.copy); !errors.Is(err, tt.want) {
			t.Errorf("%s = %v, want %v", name, err, tt.want)
		}
	}
	if _, err := s.CreatePreview(ctx, "app", "preview-1", "dev", time.Hour, false); !errors.Is(err, store.ErrPreviewExists) {
		t.Errorf("the same name again = %v", err)
	}

	registered, err := s.Shape(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		secret     string
		empty, own shape.Status
	}{
		{"db", shape.StatusUnset, shape.StatusSet},
		{"key", shape.StatusSet, shape.StatusSet},
		{"cert", shape.StatusExpiring, shape.StatusExpiring}, // with the environment
		{"sentry", shape.StatusNotApplicable, shape.StatusNotApplicable},
		{"token", shape.StatusUnset, shape.StatusUnset},
	} {
		for env, want := range map[string]shape.Status{"preview-1": tt.empty, "preview-2": tt.own} {
			if got, _ := registered.Status(app(tt.secret, env)); got != want {
				t.Errorf("%s in %s is %s, want %s", tt.secret, env, got, want)
			}
		}
	}
	seen := []string{"dev a", "dev b"}
	for _, env := range []string{"preview-1", "preview-2"} {
		for _, field := range []string{"a", "b"} {
			got := value(t, s, app("key", env), field)
			if len(got) != 43 || slices.Contains(seen, got) {
				t.Errorf("a generated value in %s is not fresh", env)
			}
			seen = append(seen, got)
		}
	}
	if got := value(t, s, app("db", "preview-2"), "url"); got != "https://dev" {
		t.Errorf("the copy reads %q", got)
	}
	putNow(t, s, app("token", "preview-1"), "value", "x")
	if _, err := s.Put(ctx, app("sentry", "preview-1"), fields("value", "x"), time.Time{}, 0); !errors.Is(err, shape.ErrNotApplicable) {
		t.Errorf("a write that the source marks not applicable = %v", err)
	}
	// Main's next apply leaves previews alone.
	apply(t, s, teamShape, true)
	if got := value(t, s, app("token", "preview-1"), "value"); got != "x" {
		t.Errorf("after an apply it reads %q", got)
	}

	if err := s.DeletePreview(ctx, "app", "preview-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePreview(ctx, "app", "preview-1"); !errors.Is(err, store.ErrNoPreview) {
		t.Errorf("deleting it twice = %v", err)
	}
	if err := s.DeletePreview(ctx, "app", "dev"); !errors.Is(err, store.ErrNoPreview) {
		t.Errorf("deleting a permanent environment = %v", err)
	}
	if _, err := s.Put(ctx, app("token", "preview-1"), fields("value", "x"), time.Time{}, 0); !errors.Is(err, store.ErrNoPreview) {
		t.Errorf("a write to a deleted environment = %v", err)
	}
	if value(t, s, app("token", "preview-1"), "value") != "" || value(t, s, app("db", "preview-2"), "url") == "" {
		t.Error("the deletion took too little or too much")
	}
}

// TestWorkIsDoneOnce has two servers look for the same work at the same moment.
func TestWorkIsDoneOnce(t *testing.T) {
	a, root, databaseURL, pool := newStore(t)
	servers := []*store.Store{a, openStore(t, databaseURL, root)}
	ctx := t.Context()
	apply(t, a, teamShape, true)
	putNow(t, a, app("token", "dev"), "value", "same")
	putNow(t, a, app("token", "prod"), "value", "same")
	putNow(t, a, app("db", "dev"), "user", "x")
	putNow(t, a, app("db", "prod"), "user", "y")
	for round := range 5 {
		for _, env := range []string{"preview-1", "preview-2", "preview-3"} {
			if _, err := a.CreatePreview(ctx, "app", env, "dev", time.Hour, round%2 == 0); err != nil {
				t.Fatal(err)
			}
		}
		exec(t, pool, `UPDATE previews SET expires_at = now() WHERE environment <> 'preview-3'`)
		exec(t, pool, `UPDATE jobs SET ran_at = now() - interval '25 hours'`)
		deleted, ran, matching := make([]int, 2), make([]bool, 2), make([]int, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, s := range servers {
			wg.Go(func() {
				<-start
				var err1, err2 error
				deleted[i], err1 = s.ExpirePreviews(ctx)
				ran[i], matching[i], err2 = s.CompareDaily(ctx)
				if err := errors.Join(err1, err2); err != nil {
					t.Error(err)
				}
			})
		}
		close(start)
		wg.Wait()
		if deleted[0]+deleted[1] != 2 {
			t.Errorf("%v environments deleted, want 2 in total", deleted)
		}
		if ran[0] == ran[1] || matching[0]+matching[1] != 1 {
			t.Errorf("compared by %v with %v matching, want one server and one match", ran, matching)
		}
		if again, _, err := a.CompareDaily(ctx); again || err != nil {
			t.Errorf("a second time in a day = %v, %v", again, err)
		}
		if err := a.DeletePreview(ctx, "app", "preview-3"); err != nil {
			t.Errorf("the one with time left: %v", err)
		}
	}
	var left int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM secret_versions WHERE environment LIKE 'preview-%'`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d values left, %v", left, err)
	}
}

func TestMatches(t *testing.T) {
	s, _, _, _ := newStore(t)
	ctx := t.Context()
	excused := strings.Replace(teamShape, `"token":{`, `"public":{"same_value_ok":"it is public"},"token":{`, 1)
	apply(t, s, strings.Replace(excused, `"dev":{}`, `"dev":{},"staging":{"protected":true}`, 1), true)
	for _, env := range []string{"dev", "staging", "prod"} {
		putNow(t, s, app("token", env), "value", "same")
		putNow(t, s, app("public", env), "value", "same")
		putNow(t, s, app("db", env), "url", "https://"+env, "user", "")
	}
	open := func(_, _ store.Address, protected bool) bool { return !protected }
	matches, err := s.Matches(ctx, "app", "", open)
	if err != nil || len(matches) != 2 || matches[0].Protected.Secret != "token" || matches[0].Other != "dev" || matches[1].Other != "dev" {
		t.Errorf("matches = %+v, %v; want token in prod and staging, with dev", matches, err)
	}
	if matches, err = s.Matches(ctx, "app", "db", open); err != nil || len(matches) != 0 {
		t.Errorf("different values = %+v, %v", matches, err)
	}
	if matches, err = s.Matches(ctx, "app", "", func(_, _ store.Address, _ bool) bool { return false }); err != nil || len(matches) != 0 {
		t.Errorf("nothing wanted = %+v, %v", matches, err)
	}
}
