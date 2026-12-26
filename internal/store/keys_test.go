package store_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestInit(t *testing.T) {
	ctx := t.Context()
	empty := dbtest.OpenPool(t, dbtest.URL(t))
	if _, err := store.Init(ctx, empty, newRoot(t)); !errors.Is(err, db.ErrSchemaOld) {
		t.Errorf("Init before migrate = %v, want ErrSchemaOld", err)
	}
	if _, err := store.Open(ctx, empty, newRoot(t)); !errors.Is(err, db.ErrSchemaOld) {
		t.Errorf("Open before migrate = %v, want ErrSchemaOld", err)
	}

	databaseURL := dbtest.Migrated(t)
	pool, root := dbtest.OpenPool(t, databaseURL), newRoot(t)
	if _, err := store.Open(ctx, pool, root); !errors.Is(err, store.ErrNotInitialized) {
		t.Errorf("Open before Init = %v, want ErrNotInitialized", err)
	}
	var created atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		other := dbtest.OpenPool(t, databaseURL)
		wg.Go(func() {
			ok, err := store.Init(ctx, other, root)
			if err != nil {
				t.Error(err)
			}
			if ok {
				created.Add(1)
			}
		})
	}
	wg.Wait()
	if created.Load() != 1 {
		t.Errorf("%d of 4 concurrent Inits created the store, want 1", created.Load())
	}
	if _, err := store.Init(ctx, pool, newRoot(t)); !errors.Is(err, store.ErrWrongRootKey) {
		t.Errorf("Init under another root key = %v, want ErrWrongRootKey", err)
	}
	if _, err := store.Open(ctx, pool, newRoot(t)); !errors.Is(err, store.ErrWrongRootKey) {
		t.Errorf("Open with another root key = %v, want ErrWrongRootKey", err)
	}
}

// traffic runs readers and writers on every server until stop, and fails the
// test on any error or wrong value. Each value names its own secret and
// version, so a mixed-up read shows.
func traffic(t *testing.T, servers []*store.Store) (stop func() (writes int64)) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	declare(t, servers[0], "load", "s0-0", "s0-1", "s0-2", "s1-0", "s1-1", "s1-2")
	var writes atomic.Int64
	var wg sync.WaitGroup
	for i, s := range servers {
		for w := range 3 {
			a := store.Address{Project: "load", Secret: fmt.Sprintf("s%d-%d", i, w), Environment: "dev"}
			wg.Go(func() {
				for n := int64(1); ctx.Err() == nil; n++ {
					value := a.Secret + "/" + strconv.FormatInt(n, 10)
					got, err := s.Put(context.WithoutCancel(ctx), a, one(value), time.Time{}, n-1)
					if err != nil || got != n {
						t.Errorf("Put %s = %d, %v", value, got, err)
						return
					}
					if _, err := s.SetMetadata(context.WithoutCancel(ctx), a, map[string]string{"n": value}, n-1); err != nil {
						t.Errorf("SetMetadata %s: %v", value, err)
						return
					}
					writes.Add(1)
					for _, reader := range servers {
						v, err := reader.Get(context.WithoutCancel(ctx), a)
						if err != nil || reveal(v) != value {
							t.Errorf("Get %s: %v", value, err)
							return
						}
						if m, _, err := reader.Metadata(context.WithoutCancel(ctx), a); err != nil || m["n"] != value {
							t.Errorf("Metadata %s: %v", value, err)
							return
						}
					}
				}
			})
		}
	}
	return func() int64 { cancel(); wg.Wait(); return writes.Load() }
}

func TestRotateWhileServing(t *testing.T) {
	a, root, databaseURL, pool := newStore(t)
	servers := []*store.Store{a, openStore(t, databaseURL, root)}
	stop := traffic(t, servers)
	var operators sync.WaitGroup
	for range 2 {
		operator := openStore(t, databaseURL, root)
		operators.Go(func() {
			for range 10 {
				if _, err := operator.RotateKEK(t.Context()); err != nil {
					t.Error(err)
				}
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
	operators.Wait()
	if stop() < 15 {
		t.Error("too few writes happened during the rotations for this test to mean anything")
	}
	assertAllReadable(t, pool, servers...)
}

// assertAllReadable reads every version and all metadata through every server
// and checks that no row is under a retired KEK.
func assertAllReadable(t *testing.T, pool *pgxpool.Pool, servers ...*store.Store) {
	t.Helper()
	ctx := t.Context()
	var retired int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM secret_versions WHERE kek_id <> (SELECT kek_id FROM store)`).Scan(&retired); err != nil {
		t.Fatal(err)
	}
	if retired != 0 {
		t.Errorf("%d versions are under a retired KEK", retired)
	}
	keys, err := db.New(pool).ListWrappedKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) == 0 {
		t.Fatal("no versions to check")
	}
	for i, s := range servers {
		if _, err := s.Shapes(ctx); err != nil {
			t.Errorf("server %d: %v", i, err)
		}
		for _, k := range keys {
			a := store.Address{Project: k.Project, Secret: k.Secret, Environment: k.Environment}
			if _, err := s.GetVersion(ctx, a, k.Version); err != nil {
				t.Errorf("server %d: %v", i, err)
			}
			if _, _, err := s.Metadata(ctx, a); err != nil {
				t.Errorf("server %d: %v", i, err)
			}
		}
	}
}

func TestRerootWhileServing(t *testing.T) {
	first, old, databaseURL, pool := newStore(t)
	put(t, first, prod, "kept")
	next := newRoot(t)

	// A store that lacks the new key must refuse, or it would lock itself out.
	if _, err := first.Reroot(t.Context(), next.ID); !errors.Is(err, store.ErrWrongRootKey) {
		t.Errorf("Reroot to a key the store does not hold = %v, want ErrWrongRootKey", err)
	}

	servers := []*store.Store{openStore(t, databaseURL, old, next), openStore(t, databaseURL, next, old)}
	stop := traffic(t, servers)
	for i := range 10 {
		to := next.ID
		if i%2 == 1 {
			to = old.ID
		}
		if changed, err := servers[0].Reroot(t.Context(), to); err != nil || !changed {
			t.Errorf("Reroot %d = %v, %v", i, changed, err)
		}
		if _, err := servers[1].RotateKEK(t.Context()); err != nil {
			t.Error(err)
		}
	}
	if changed, err := servers[0].Reroot(t.Context(), next.ID); err != nil || !changed {
		t.Errorf("last Reroot = %v, %v", changed, err)
	}
	stop()
	if changed, err := servers[1].Reroot(t.Context(), next.ID); err != nil || changed {
		t.Errorf("Reroot again = %v, %v; want nothing to do", changed, err)
	}
	assertAllReadable(t, pool, append(servers, openStore(t, databaseURL, next))...)
	if _, err := store.Open(t.Context(), pool, old); !errors.Is(err, store.ErrWrongRootKey) {
		t.Errorf("Open with only the old key = %v, want ErrWrongRootKey", err)
	}
	if _, err := first.Get(t.Context(), prod); !errors.Is(err, store.ErrWrongRootKey) {
		t.Errorf("Get on a server with only the old key = %v, want ErrWrongRootKey", err)
	}
}

// A rotation that finds a damaged row changes nothing, so the rest of the
// store stays readable and the damage is reported by address.
func TestRotateStopsAtDamage(t *testing.T) {
	s, _, _, pool := newStore(t)
	put(t, s, dev, "good")
	put(t, s, prod, "bad")
	exec(t, pool, `UPDATE secret_versions SET wrapped_key = set_byte(wrapped_key, 0, get_byte(wrapped_key, 0) # 1) WHERE environment = 'prod'`)
	if _, err := s.RotateKEK(t.Context()); err == nil || !strings.Contains(err.Error(), prod.String()) {
		t.Errorf("RotateKEK = %v, want an error naming %s", err, prod)
	}
	if v, err := s.Get(t.Context(), dev); err != nil || reveal(v) != "good" {
		t.Errorf("Get of the good secret: %v", err)
	}
}
