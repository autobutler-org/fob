package store_test

import (
	"testing"

	"github.com/autobutler-org/fob/internal/store"
)

func TestServers(t *testing.T) {
	first, root, databaseURL, pool := newStore(t)
	second := openStore(t, databaseURL, root)
	ctx := t.Context()
	a, b := store.NewServer("v1", "x"), store.NewServer("v2", "y")
	want := func(when string, n int) {
		t.Helper()
		if got, err := first.Servers(ctx); err != nil || len(got) != n {
			t.Errorf("%s: %v, %v; want %d servers", when, got, err, n)
		}
	}
	beat := func(s *store.Store, server store.Server) {
		t.Helper()
		if err := s.Beat(ctx, server); err != nil {
			t.Fatal(err)
		}
	}
	want("before any", 0)
	beat(first, a)
	beat(second, b)
	beat(second, b)
	want("two servers", 2)
	exec(t, pool, `UPDATE servers SET seen_at = now() - interval '61 seconds' WHERE id = '`+a.ID+`'`)
	want("one was killed", 1)
	beat(first, a)
	want("it was only slow", 2)
	exec(t, pool, `UPDATE servers SET seen_at = now() - interval '2 hours' WHERE id = '`+a.ID+`'`)
	if err := second.Forget(ctx, b); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM servers`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d rows left (%v), want none", left, err)
	}
}

func TestCheckKeys(t *testing.T) {
	s, _, _, pool := newStore(t)
	if err := s.CheckKeys(t.Context()); err != nil {
		t.Fatal(err)
	}
	exec(t, pool, `UPDATE store SET wrapped_session_key = NULL`)
	if err := s.CheckKeys(t.Context()); err == nil {
		t.Error("a missing session key was not noticed")
	}
}
