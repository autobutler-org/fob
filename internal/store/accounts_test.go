package store_test

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
)

func val(s string) redact.Value { return redact.New([]byte(s)) }

// setUp gives username the password hash, and returns its session's token.
func setUp(t *testing.T, s *store.Store, username, hash string) redact.Value {
	t.Helper()
	code, _, err := s.AddAccount(t.Context(), username)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := s.Setup(t.Context(), username, code, val(hash))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func credential(t *testing.T, s *store.Store, username string) store.Credential {
	t.Helper()
	c, err := s.Credential(t.Context(), username)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Postgres takes no NUL in text, and that is no fault of the database.
func TestNoSuchName(t *testing.T) {
	s, _, _, _ := newStore(t)
	const name = "\x00"
	for what, err := range map[string]error{"DisableAccount": s.DisableAccount(t.Context(), name), "UnlockAccount": s.UnlockAccount(t.Context(), name)} {
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s = %v", what, err)
		}
	}
	if n, err := s.EndSessionsOf(t.Context(), name); n != 0 || err != nil {
		t.Errorf("EndSessionsOf = %d, %v", n, err)
	}
	if err := s.EndSession(t.Context(), name); !errors.Is(err, store.ErrNoSession) {
		t.Errorf("EndSession = %v", err)
	}
}

func TestSetupCode(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	code, expires, err := s.AddAccount(ctx, "dana")
	if err != nil || time.Until(expires) < 23*time.Hour || time.Until(expires) > 25*time.Hour {
		t.Fatalf("expires %s, %v", expires, err)
	}
	if _, _, err := s.AddAccount(ctx, "dana"); !errors.Is(err, store.ErrTaken) {
		t.Errorf("adding twice = %v", err)
	}
	// Someone with only the database cannot make it last, or make one.
	exec(t, pool, `UPDATE accounts SET setup_expires_at = setup_expires_at + interval '1 day'`)
	if err := s.CheckSetupCode(ctx, "dana", code); !errors.Is(err, store.ErrLogin) {
		t.Errorf("with a changed expiry = %v", err)
	}
	exec(t, pool, `UPDATE accounts SET setup_expires_at = setup_expires_at - interval '1 day'`)
	if err := s.CheckSetupCode(ctx, "dana", code); err != nil {
		t.Fatal(err)
	}

	code, _, err = s.ResetAccount(ctx, "dana")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetupExpiry(ctx, "dana", code, -time.Second); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Setup(ctx, "dana", code, val("hash")); !errors.Is(err, store.ErrLogin) {
		t.Errorf("after it expired = %v", err)
	}
	if err := s.SetSetupExpiry(ctx, "dana", code, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Setup(ctx, "dana", code, val("hash")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Setup(ctx, "dana", code, val("other")); !errors.Is(err, store.ErrLogin) {
		t.Errorf("the second use = %v", err)
	}
}

func TestPasswordHashIsBound(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	setUp(t, s, "dana", "dana's hash")
	setUp(t, s, "sam", "sam's hash")
	if _, err := s.RotateKEK(ctx); err != nil {
		t.Fatal(err)
	}
	if c := credential(t, s, "dana"); string(c.Hash.Reveal()) != "dana's hash" {
		t.Error("the hash did not survive a new KEK")
	}
	exec(t, pool, `UPDATE accounts SET password = (SELECT password FROM accounts WHERE username = 'dana') WHERE username = 'sam'`)
	if c, err := s.Credential(ctx, "sam"); !errors.Is(err, envelope.ErrOpen) {
		t.Errorf("a copied hash = %d bytes, %v", len(c.Hash.Reveal()), err)
	}
	for _, username := range []string{"nobody", "", "Not a name", "\x00", "\xff"} {
		if c := credential(t, s, username); len(c.Hash.Reveal()) != 0 {
			t.Errorf("%q has a hash", username)
		}
	}
}

// A login that checked the old password must not finish after a change.
func TestLoginAfterAChange(t *testing.T) {
	s, _, _, _ := newStore(t)
	ctx := t.Context()
	first := setUp(t, s, "dana", "old")
	session, err := s.Authenticate(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	old := credential(t, s, "dana")
	if _, _, err := s.Login(ctx, "dana", old, val("old, rehashed")); err != nil {
		t.Fatal(err)
	}
	if c := credential(t, s, "dana"); string(c.Hash.Reveal()) != "old, rehashed" {
		t.Error("the better hash was not kept")
	}
	if err := s.ChangePassword(ctx, "dana", old, val("new"), session.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Login(ctx, "dana", old, redact.Value{}); !errors.Is(err, store.ErrLogin) {
		t.Errorf("login = %v", err)
	}
	if err := s.ChangePassword(ctx, "dana", old, val("newer"), ""); !errors.Is(err, store.ErrLogin) {
		t.Errorf("change = %v", err)
	}
	if list, err := s.Sessions(ctx); err != nil || len(list) != 1 || list[0].ID != session.ID {
		t.Errorf("sessions = %v, %v; want only the one that made the change", list, err)
	}
	now := credential(t, s, "dana")
	if err := s.DisableAccount(ctx, "dana"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Login(ctx, "dana", now, redact.Value{}); !errors.Is(err, store.ErrLogin) {
		t.Errorf("login once disabled = %v", err)
	}
}

func TestLoginLimits(t *testing.T) {
	a, root, databaseURL, pool := newStore(t)
	b := openStore(t, databaseURL, root)
	ctx := t.Context()
	servers := []*store.Store{a, b}
	try := func(i int, username, address string) (store.Attempt, time.Duration) {
		attempt, err := servers[i%2].BeginAttempt(ctx, username, address)
		if err == nil {
			return attempt, 0
		}
		limited, ok := errors.AsType[*store.ThrottledError](err)
		if !ok {
			t.Fatal(err)
		}
		return attempt, limited.Wait
	}
	past := func(d string) {
		exec(t, pool, `UPDATE login_limits SET since = since - $1::interval, next_at = next_at - $1::interval`, d)
	}

	// Five, then 1 s, 2 s, 4 s... up to 15 minutes.
	for i := range 5 {
		if _, wait := try(i, "dana", "192.0.2.1"); wait != 0 {
			t.Fatalf("failure %d had to wait %s", i+1, wait)
		}
	}
	for i, want := range []time.Duration{1, 2, 4, 8, 16} {
		if _, wait := try(i, "dana", "192.0.2.1"); wait > want*time.Second || wait < want*time.Second-900*time.Millisecond {
			t.Errorf("wait %d = %s, want %ds", i, wait, want)
		}
		past("16 seconds")
		if _, wait := try(i, "dana", "192.0.2.1"); wait != 0 {
			t.Errorf("after the delay it still waits %s", wait)
		}
	}
	exec(t, pool, `UPDATE login_limits SET failures = 25, next_at = 'epoch' WHERE failures = 10 AND account IS NOT NULL`)
	try(0, "dana", "192.0.2.1")
	if _, wait := try(1, "dana", "192.0.2.1"); wait > 15*time.Minute || wait < 14*time.Minute {
		t.Errorf("the longest wait = %s", wait)
	}
	// Someone else at that address, and dana elsewhere, are not held up.
	if _, wait := try(0, "sam", "192.0.2.1"); wait != 0 {
		t.Errorf("another account waits %s", wait)
	}
	attempt, wait := try(0, "dana", "192.0.2.2")
	if wait != 0 {
		t.Errorf("another address waits %s", wait)
	}
	if err := a.Succeeded(ctx, attempt); err != nil {
		t.Fatal(err)
	}

	// One address over many accounts: 30 in 15 minutes.
	exec(t, pool, `DELETE FROM login_limits`)
	for i := range 30 {
		if _, wait := try(i, "user"+string(rune('a'+i)), "192.0.2.9"); wait != 0 {
			t.Fatalf("login %d waits", i+1)
		}
	}
	if _, wait := try(0, "another", "192.0.2.9"); wait < 14*time.Minute {
		t.Errorf("the 31st from one address waits %s", wait)
	}
	past("15 minutes")
	if _, wait := try(0, "another", "192.0.2.9"); wait != 0 {
		t.Errorf("after the window it waits %s", wait)
	}

	// One account from many addresses: 100 in an hour.
	exec(t, pool, `DELETE FROM login_limits`)
	for i := range 100 {
		if _, wait := try(i, "dana", "10.0.0."+string(rune('A'+i))); wait != 0 {
			t.Fatalf("login %d waits", i+1)
		}
	}
	if _, wait := try(0, "dana", "10.1.1.1"); wait < 59*time.Minute {
		t.Errorf("the 101st for one account waits %s", wait)
	}
	setUp(t, a, "dana", "hash") // adding an account starts its counts over
	if _, wait := try(0, "dana", "10.1.1.1"); wait != 0 {
		t.Errorf("after an operator stepped in it waits %s", wait)
	}

	// An attempt that was never checked does not count.
	exec(t, pool, `DELETE FROM login_limits`)
	for i := range 20 {
		attempt, wait := try(i, "dana", "192.0.2.3")
		if wait != 0 {
			t.Fatalf("attempt %d waits %s", i, wait)
		}
		if err := b.NotChecked(ctx, attempt); err != nil {
			t.Fatal(err)
		}
	}
	var stored int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM login_limits t WHERE t::text LIKE '%dana%'`).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("%d limits hold the username (%v)", stored, err)
	}
}

// holdAccount locks username's row until release, and returns a function that
// waits for n others to queue behind it.
func holdAccount(t *testing.T, databaseURL, username string) (waitFor func(n int), release func()) {
	t.Helper()
	pool := dbtest.OpenPool(t, databaseURL)
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM accounts WHERE username = $1 FOR UPDATE`, username); err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := pool.QueryRow(t.Context(), `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	waitFor = func(n int) {
		t.Helper()
		var waiting int
		for deadline := time.Now().Add(20 * time.Second); waiting < n; time.Sleep(5 * time.Millisecond) {
			// Anyone who waits holds a lock on a table of this test's schema.
			err := pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity a WHERE cardinality(pg_blocking_pids(a.pid)) > 0
				AND EXISTS (SELECT FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
				            WHERE l.pid = a.pid AND c.relnamespace = $1::regnamespace)`, schema).Scan(&waiting)
			if err != nil {
				t.Fatal(err)
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d are waiting, want %d", waiting, n)
			}
		}
	}
	return waitFor, func() {
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// Without the row lock in LockAccount, both would see the code as unused.
func TestSetupCodeWorksOnceAtTheSameTime(t *testing.T) {
	a, root, databaseURL, _ := newStore(t)
	servers := []*store.Store{a, openStore(t, databaseURL, root)}
	code, _, err := a.AddAccount(t.Context(), "dana")
	if err != nil {
		t.Fatal(err)
	}
	waitFor, release := holdAccount(t, databaseURL, "dana")
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Go(func() { _, _, errs[i] = s.Setup(t.Context(), "dana", code, val("hash of "+strconv.Itoa(i))) })
	}
	waitFor(len(servers))
	release()
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if !errors.Is(err, store.ErrLogin) {
			t.Error(err)
		}
	}
	if won != 1 {
		t.Errorf("the code worked %d times (%v)", won, errs)
	}
}

// Without the lock on the store row in inAccounts, the new hash would be
// sealed under a KEK that the rotation has just retired.
func TestRotateDuringAPasswordChange(t *testing.T) {
	a, root, databaseURL, _ := newStore(t)
	b := openStore(t, databaseURL, root)
	setUp(t, a, "dana", "old")
	old := credential(t, a, "dana")
	waitFor, release := holdAccount(t, databaseURL, "dana")
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := a.ChangePassword(t.Context(), "dana", old, val("new"), ""); err != nil {
			t.Errorf("change: %v", err)
		}
	})
	waitFor(1)
	wg.Go(func() {
		if _, err := b.RotateKEK(t.Context()); err != nil {
			t.Errorf("rotate: %v", err)
		}
	})
	waitFor(2)
	release()
	wg.Wait()
	if c := credential(t, b, "dana"); string(c.Hash.Reveal()) != "new" {
		t.Error("the change was lost")
	}
}
