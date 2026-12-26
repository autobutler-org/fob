package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
)

func login(t *testing.T, s *store.Store, role string, ttl time.Duration) (redact.Value, store.Session) {
	t.Helper()
	token, session, err := s.NewSession(t.Context(), "admin", "ops", role, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return token, session
}

func TestSessionsAcrossServers(t *testing.T) {
	a, root, databaseURL, _ := newStore(t)
	b := openStore(t, databaseURL, root)
	token, issued := login(t, a, "dev", time.Hour)
	for _, s := range []*store.Store{a, b} {
		got, err := s.Authenticate(t.Context(), token)
		if err != nil || got.ID != issued.ID || got.Role != "dev" || got.Identity != "ops" || !got.ExpiresAt.Equal(issued.ExpiresAt) {
			t.Fatalf("Authenticate = %+v, %v; want %+v", got, err, issued)
		}
	}
	if err := b.EndSession(t.Context(), issued.ID); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*store.Store{a, b} {
		if _, err := s.Authenticate(t.Context(), token); !errors.Is(err, store.ErrNoSession) {
			t.Errorf("a revoked session gave %v", err)
		}
	}
	if err := a.EndSession(t.Context(), issued.ID); !errors.Is(err, store.ErrNoSession) {
		t.Errorf("ending it twice gave %v", err)
	}
}

func TestSessionRefused(t *testing.T) {
	s, _, _, pool := newStore(t)
	token, session := login(t, s, "dev", time.Hour)
	other, otherSession := login(t, s, "admin", time.Hour)
	expired, _ := login(t, s, "dev", -time.Second)
	raw := string(token.Reveal())
	secretOf := func(v redact.Value) string { return string(v.Reveal())[strings.LastIndex(string(v.Reveal()), "_")+1:] }
	for name, tok := range map[string]string{
		"empty": "", "garbage": "x", "prefix only": "fob_", "no secret": "fob_" + session.ID, "empty secret": "fob_" + session.ID + "_",
		"changed secret": raw[:len(raw)-2] + "zz", "another session's secret": "fob_" + session.ID + "_" + secretOf(other),
		"expired": string(expired.Reveal()), "NUL": "fob_\x00_x", "unknown id": "fob_nope_" + secretOf(token),
	} {
		if _, err := s.Authenticate(t.Context(), redact.New([]byte(tok))); !errors.Is(err, store.ErrNoSession) {
			t.Errorf("%s: got %v, want ErrNoSession", name, err)
		}
	}

	// Someone who can write to the database but has no key.
	for name, sql := range map[string]string{
		"role":     `UPDATE sessions SET role = 'admin' WHERE id = $1`,
		"identity": `UPDATE sessions SET identity = 'root' WHERE id = $1`,
		"method":   `UPDATE sessions SET method = 'oidc' WHERE id = $1`,
		"expiry":   `UPDATE sessions SET expires_at = expires_at + interval '1 day' WHERE id = $1`,
		"start":    `UPDATE sessions SET created_at = created_at - interval '1 day' WHERE id = $1`,
		"mac":      `UPDATE sessions SET mac = (SELECT mac FROM sessions WHERE role = 'admin' AND id <> $1 LIMIT 1) WHERE id = $1`,
	} {
		victim, row := login(t, s, "dev", time.Hour)
		if _, err := s.Authenticate(t.Context(), victim); err != nil {
			t.Fatal(err)
		}
		exec(t, pool, sql, row.ID)
		if _, err := s.Authenticate(t.Context(), victim); !errors.Is(err, store.ErrNoSession) {
			t.Errorf("changed %s: got %v, want ErrNoSession", name, err)
		}
	}
	exec(t, pool, `INSERT INTO sessions SELECT 'forged', method, identity, role, created_at, expires_at, mac FROM sessions WHERE id = $1`, otherSession.ID)
	if _, err := s.Authenticate(t.Context(), redact.New([]byte("fob_forged_"+secretOf(other)))); !errors.Is(err, store.ErrNoSession) {
		t.Errorf("an inserted row gave %v, want ErrNoSession", err)
	}
}

func TestSessionsSurviveKeyChanges(t *testing.T) {
	s, root, databaseURL, _ := newStore(t)
	token, _ := login(t, s, "dev", time.Hour)
	if _, err := s.RotateKEK(t.Context()); err != nil {
		t.Fatal(err)
	}
	next := newRoot(t)
	both := openStore(t, databaseURL, root, next)
	if _, err := both.Reroot(t.Context(), next.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := both.Authenticate(t.Context(), token); err != nil {
		t.Errorf("after changing both keys: %v", err)
	}
	if _, err := s.Authenticate(t.Context(), token); !errors.Is(err, store.ErrWrongRootKey) {
		t.Errorf("a server without the new root key gave %v, want ErrWrongRootKey", err)
	}
}

func TestDeleteAndDestroy(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	for name, f := range map[string]func(context.Context, store.Address) error{"Delete": s.Delete, "Destroy": s.Destroy} {
		if err := f(ctx, dev); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s of nothing gave %v", name, err)
		}
	}
	put(t, s, dev, "first")
	put(t, s, dev, "second")
	put(t, s, prod, "other")
	if _, err := s.SetMetadata(ctx, dev, map[string]string{"owner": "ops"}, 0); err != nil {
		t.Fatal(err)
	}

	if err := s.Delete(ctx, dev); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, dev); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a deleted secret gave %v", err)
	}
	if v, err := s.GetVersion(ctx, dev, 2); err != nil || reveal(v) != "second" {
		t.Errorf("version 2 after a delete = %v, want it still there", err)
	}
	if list, err := s.List(ctx, "quark"); err != nil || len(list) != 1 || list[0] != prod {
		t.Errorf("List = %v, %v; want only %v", list, err, prod)
	}
	if n := put(t, s, dev, "third"); n != 4 {
		t.Errorf("the write after a delete got version %d, want 4", n)
	}

	if err := s.Destroy(ctx, dev); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetVersion(ctx, dev, 1); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a destroyed version gave %v", err)
	}
	if meta, _, err := s.Metadata(ctx, dev); err != nil || len(meta) != 0 {
		t.Errorf("metadata after a destroy = %v, %v", meta, err)
	}
	history, _, err := s.History(ctx, dev)
	if err != nil || len(history) != 3 || !history[0].Destroyed() || !history[2].Destroyed() {
		t.Errorf("History = %v, %v", history, err)
	}
	var left int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM secret_versions WHERE environment = 'dev' AND (octet_length(fields) > 0 OR octet_length(wrapped_key) > 0)`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d destroyed versions still hold ciphertext (%v)", left, err)
	}
	if _, err := s.RotateKEK(ctx); err != nil {
		t.Errorf("rotate with destroyed versions: %v", err)
	}
	if v, err := s.Get(ctx, prod); err != nil || reveal(v) != "other" {
		t.Errorf("another environment's secret: %v", err)
	}
	if n := put(t, s, dev, "fourth"); n != 6 {
		t.Errorf("the write after a destroy got version %d, want 6", n)
	}
}

// A writer who read the secret before it was removed must not bring it back.
func TestStaleWriteAfterRemoval(t *testing.T) {
	a, root, databaseURL, _ := newStore(t)
	b := openStore(t, databaseURL, root)
	ctx := t.Context()
	for name, remove := range map[string]func(context.Context, store.Address) error{"Delete": b.Delete, "Destroy": b.Destroy} {
		where := store.Address{Project: "quark", Secret: strings.ToLower(name), Environment: "dev"}
		seen := put(t, a, where, "old")
		if err := remove(ctx, where); err != nil {
			t.Fatal(err)
		}
		if n, err := a.Put(ctx, where, one("old"), time.Time{}, seen); !errors.Is(err, store.ErrConflict) {
			t.Errorf("after %s a stale write = version %d, %v; want ErrConflict", name, n, err)
		}
		if _, err := a.Get(ctx, where); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("after %s and a stale write, Get = %v", name, err)
		}
		// Someone who looks again can write.
		_, latest, err := a.History(ctx, where)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Put(ctx, where, one("new"), time.Time{}, latest); err != nil {
			t.Errorf("after %s a fresh write = %v", name, err)
		}
	}
	where := store.Address{Project: "quark", Secret: "meta", Environment: "dev"}
	put(t, a, where, "x")
	if err := b.Destroy(ctx, where); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetMetadata(ctx, where, map[string]string{"owner": "ops"}, 0); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale metadata after Destroy = %v, want ErrConflict", err)
	}
}

func TestReplaceSessionKey(t *testing.T) {
	a, root, databaseURL, pool := newStore(t)
	b := openStore(t, databaseURL, root)
	ctx := t.Context()
	token, session := login(t, a, "dev", time.Hour)
	exec(t, pool, `CREATE TABLE copied AS SELECT * FROM sessions`)
	put(t, a, dev, "kept")
	if n, err := b.ReplaceSessionKey(ctx); err != nil || n != 1 {
		t.Fatalf("ReplaceSessionKey ended %d, %v", n, err)
	}
	// What was genuine under the old key is refused, even if it is put back.
	exec(t, pool, `INSERT INTO sessions SELECT * FROM copied`)
	for _, s := range []*store.Store{a, b} {
		if _, err := s.Authenticate(ctx, token); !errors.Is(err, store.ErrNoSession) {
			t.Errorf("session %s under the old key = %v", session.ID, err)
		}
	}
	fresh, _ := login(t, a, "dev", time.Hour)
	if _, err := b.Authenticate(ctx, fresh); err != nil {
		t.Errorf("a new session = %v", err)
	}
	if v, err := a.Get(ctx, dev); err != nil || reveal(v) != "kept" {
		t.Errorf("a secret after it = %v", err)
	}
}
