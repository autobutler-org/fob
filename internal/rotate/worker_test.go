package rotate

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// provider is an outside system that hands out credentials. Like a real one it
// knows nothing about leases, and tells the secret half only at creation.
type provider struct {
	mu   sync.Mutex
	live map[string]string // credential: the run it is named after
	next int
	// broken says that new credentials do not work.
	broken bool
	// down makes every call fail.
	down bool
	// busy says that someone still uses the old credential.
	busy bool
	// ended records each credential that a call took away, and by which server.
	ended []string
	// settings are those that calls came with.
	settings []Settings
}

// seen is a provider as one server calls it. step is called inside each call,
// before and after it has its effect.
type seen struct {
	*provider
	server string
	step   func()
}

var errProvider = errors.New("canary: the provider's own words")

func (s seen) effect(j Job, f func() error) error {
	s.step()
	defer s.step()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.ContainsFunc(s.settings, func(seen Settings) bool { return reflect.DeepEqual(seen, j.Settings) }) {
		s.settings = append(s.settings, j.Settings)
	}
	if s.down {
		return errProvider
	}
	return f()
}

func value(f Fields) string { return string(f["value"].Reveal()) }

func (s seen) end(credential string) {
	if _, ok := s.live[credential]; ok {
		delete(s.live, credential)
		s.ended = append(s.ended, s.server+" "+credential)
	}
}

func (s seen) Create(_ context.Context, j Job) (made Fields, err error) {
	err = s.effect(j, func() error {
		s.next++
		credential := fmt.Sprintf("credential-%d", s.next)
		s.live[credential] = j.ID
		made = Fields{"value": redact.New([]byte(credential))}
		return nil
	})
	return made, err
}

func (s seen) Verify(_ context.Context, j Job, made Fields) error {
	return s.effect(j, func() error {
		if _, ok := s.live[value(made)]; !ok || s.broken {
			return errProvider
		}
		return nil
	})
}

func (s seen) Enable(_ context.Context, j Job, _ Fields) error {
	return s.effect(j, func() error { return nil })
}

func (s seen) Unused(_ context.Context, j Job) error {
	return s.effect(j, func() error {
		if s.busy {
			return ErrInUse
		}
		return nil
	})
}

func (s seen) Revoke(_ context.Context, j Job) error {
	return s.effect(j, func() error { s.end(value(j.Old)); return nil })
}

func (s seen) Remove(ctx context.Context, j Job, _ Fields) error { return s.Sweep(ctx, j, nil) }

func (s seen) Sweep(_ context.Context, j Job, keep Fields) error {
	return s.effect(j, func() error {
		for credential, run := range maps.Clone(s.live) {
			if run == j.ID && (keep == nil || credential != value(keep)) {
				s.end(credential)
			}
		}
		return nil
	})
}

// site is a database with any number of servers.
type site struct {
	*store.Store
	t    *testing.T
	root envelope.RootKey
	url  string
	pool *pgxpool.Pool
	// servers are the replicas, each with connections of its own.
	servers map[string]*store.Store
}

func newSite(t *testing.T) *site {
	t.Helper()
	root, err := envelope.CreateRootKey(filepath.Join(t.TempDir(), "root.key"))
	if err != nil {
		t.Fatal(err)
	}
	s := &site{t: t, root: root, url: dbtest.Migrated(t)}
	s.pool = dbtest.OpenPool(t, s.url)
	if _, err := store.Init(t.Context(), s.pool, root); err != nil {
		t.Fatal(err)
	}
	s.Store = s.open()
	s.servers = map[string]*store.Store{}
	return s
}

// replica is the store of the server with a name.
func (s *site) replica(name string) *store.Store {
	if s.servers[name] == nil {
		s.servers[name] = s.open()
	}
	return s.servers[name]
}

func (s *site) open() *store.Store {
	s.t.Helper()
	st, err := store.Open(s.t.Context(), dbtest.OpenPool(s.t, s.url), s.root)
	if err != nil {
		s.t.Fatal(err)
	}
	return st
}

func (s *site) exec(sql string, args ...any) {
	s.t.Helper()
	if _, err := s.pool.Exec(s.t.Context(), sql, args...); err != nil {
		s.t.Fatal(err)
	}
}

// declare registers a project whose one secret is to be rotated every day.
func (s *site) declare(project string) store.Address {
	s.t.Helper()
	declared := shape.Shape{Environments: map[string]shape.Environment{"prod": {}}, Secrets: map[string]shape.Secret{"key": {Rotate: "1d"}}}
	if _, err := s.ApplyShape(s.t.Context(), project, declared.Normalize(), "", true); err != nil {
		s.t.Fatal(err)
	}
	return store.Address{Project: project, Secret: "key", Environment: "prod"}
}

// credential is one secret, whose first credential was made by hand, and the
// provider that it is for.
type credential struct {
	*site
	store.Address
	*provider
	settings Settings
}

const fakeKind = "fake"

func (s *site) credential(project string) *credential {
	s.t.Helper()
	c := &credential{s, s.declare(project), &provider{live: map[string]string{"by-hand": ""}}, Settings{With: fakeKind, Grace: "1h", NeedsBackup: true}}
	if _, err := s.Put(s.t.Context(), c.Address, Fields{"value": redact.New([]byte("by-hand"))}, time.Time{}, store.AnyVersion); err != nil {
		s.t.Fatal(err)
	}
	s.exec(`UPDATE secret_versions SET created_at = now() - interval '2 days' WHERE project = $1`, project)
	return c
}

// server is one replica.
type server struct {
	*credential
	*Worker
	name     string
	results  []string
	troubles []error
}

func (c *credential) server(name string, step func()) *server {
	c.t.Helper()
	s := &server{credential: c, name: name}
	if step == nil {
		step = func() {}
	}
	s.Worker = &Worker{
		Store: c.replica(name), Secrets: map[store.Address]Settings{c.Address: c.settings}, Rotators: map[string]Rotator{fakeKind: seen{c.provider, name, step}},
		Finished: func(rotator, result string) { s.results = append(s.results, rotator+" "+result) },
		Failed:   func(_ string, err error) { s.troubles = append(s.troubles, err) },
		step:     step,
	}
	return s
}

// killed is what the step of a test panics with, to stop a server on the spot.
type killed struct{}

// tick is one minute of a server. A server that is killed keeps its lease.
func (s *server) tick() (err error) {
	s.t.Helper()
	ctx := s.t.Context()
	l, ok, err := s.Store.Claim(ctx, store.WorkRotate, 0, time.Hour)
	if err != nil || !ok {
		s.t.Fatalf("%s got no lease: %v", s.name, err)
	}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(killed); !ok {
				panic(r)
			}
			err = nil
			return
		}
		_ = s.Store.Postpone(ctx, l, 0)
	}()
	return s.Run(ctx, l)
}

// later makes everything due that waits for time to pass or for a backup, and
// ends the lease of whoever has one.
func (c *credential) later() {
	c.t.Helper()
	c.exec(`UPDATE jobs SET leased_until = 'epoch' WHERE name = 'rotate'`)
	c.exec(`UPDATE rotations SET next_at = now(), drain_until = now(), failing_since = failing_since - interval '25 hours' WHERE project = $1`, c.Project)
	c.exec(`UPDATE jobs SET ran_at = now() WHERE name = 'backup'`)
}

func (c *credential) last() store.Rotation {
	c.t.Helper()
	r, err := c.LastRotation(c.t.Context(), c.Address)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		c.t.Fatal(err)
	}
	return r
}

// finish lets servers take turns until the rotation is over, and then until its
// orphans were looked for once more.
func (c *credential) finish(servers ...*server) {
	c.t.Helper()
	after := 0
	for i := range 40 {
		c.later()
		if err := servers[i%len(servers)].tick(); err != nil {
			c.t.Fatal(err)
		}
		if c.last().Finished() {
			if after++; after == 2 {
				return
			}
		}
	}
	c.t.Fatalf("not finished: %+v", c.last())
}

// assertOne checks that the provider has one credential, that it is the current
// value, and that no version is left half done.
func (c *credential) assertOne(when string, state store.RotationState) {
	c.t.Helper()
	v, err := c.Get(c.t.Context(), c.Address)
	if err != nil {
		c.t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if left := slices.Collect(maps.Keys(c.live)); len(left) != 1 || left[0] != value(v.Fields) {
		c.t.Errorf("%s: the provider has %q, and the current value is %q", when, left, value(v.Fields))
	}
	if r := c.last(); r.State != state || !r.Finished() {
		c.t.Errorf("%s: the rotation is %s", when, r.State)
	}
	if replaced := value(v.Fields) != "by-hand"; replaced != (state == store.RotationDone) {
		c.t.Errorf("%s: the rotation is %s and the value %q", when, state, value(v.Fields))
	}
	var pending int
	if err := c.pool.QueryRow(c.t.Context(), `SELECT count(*) FROM secret_versions WHERE state = 'pending' AND project = $1`, c.Project).Scan(&pending); err != nil || pending != 0 {
		c.t.Errorf("%s: %d versions are pending, %v", when, pending, err)
	}
}

// TestStoppedAtEveryStep stops a server before and after every outside call and
// every commit, and inside each call before and after it has its effect. It is
// killed and restarted, killed with two others there, or paused past its lease
// while two others finish. Each way there must be one credential left that works.
func TestStoppedAtEveryStep(t *testing.T) {
	const shards = 3
	for _, broken := range []bool{false, true} {
		for _, paused := range []bool{false, true} {
			for shard := range shards {
				t.Run(fmt.Sprintf("broken=%t/paused=%t/%d", broken, paused, shard), func(t *testing.T) {
					t.Parallel()
					site := newSite(t)
					steps := site.stopAt(broken, paused, 0)
					if steps < 20 {
						t.Fatalf("a rotation has only %d steps, so this test stops at too few", steps)
					}
					for i := 1 + shard; i <= steps; i += shards {
						site.stopAt(broken, paused, i)
					}
				})
			}
		}
	}
}

// stopAt runs one rotation whose first server is stopped at a step, and says how
// many steps that server came through. Step 0 is none.
func (s *site) stopAt(broken, paused bool, at int) (steps int) {
	s.t.Helper()
	c := s.credential(fmt.Sprintf("stopped-%d", at))
	c.broken = broken
	state := store.RotationDone
	if broken {
		state = store.RotationFailed
	}
	ended := -1
	a := c.server("a", func() {
		if steps++; steps != at {
			return
		}
		if !paused {
			panic(killed{})
		}
		c.finish(c.server("b", nil), c.server("c", nil))
		ended = len(c.ended)
	})
	// Until it is stopped, only this one works.
	for range 20 {
		c.later()
		_ = a.tick() // a server that lost its lease says so
		if at > 0 && steps >= at || c.last().Finished() {
			break
		}
	}
	if at > 0 && steps < at {
		s.t.Fatalf("step %d never came", at)
	}
	if ended >= 0 {
		for _, by := range c.ended[ended:] {
			if strings.HasPrefix(by, "a ") {
				s.t.Errorf("paused at step %d, the server ended a credential after its lease: %s", at, by)
			}
		}
	}
	c.finish(c.server("b", nil), c.server("c", nil), c.server("a", nil))
	c.assertOne(fmt.Sprintf("stopped at step %d", at), state)
	return steps
}

func TestOldCredentialOutlivesEverything(t *testing.T) {
	c := newSite(t).credential("app")
	a, ctx := c.server("a", nil), t.Context()
	tick := func() store.Rotation {
		t.Helper()
		c.exec(`UPDATE rotations SET next_at = now() WHERE finished_at IS NULL AND drain_until IS NULL`)
		if err := a.tick(); err != nil {
			t.Fatal(err)
		}
		return c.last()
	}
	c.exec(`UPDATE jobs SET ran_at = now() + interval '1 microsecond' WHERE name = 'backup'`) // before the new version
	if r := tick(); r.State != store.RotationPublished {
		t.Fatalf("without a backup the rotation is %s", r.State)
	}
	if r := tick(); r.State != store.RotationPublished {
		t.Fatalf("with only an older backup the rotation is %s", r.State)
	}
	// Both can be read by number, and the new one is the default.
	for number, want := range map[int64]string{0: "credential-1", 1: "by-hand", 2: "credential-1"} {
		v, err := c.Get(ctx, c.Address)
		if number > 0 {
			v, err = c.GetVersion(ctx, c.Address, number)
		}
		if err != nil || value(v.Fields) != want {
			t.Errorf("version %d = %q, %v, want %q", number, value(v.Fields), err, want)
		}
	}
	if err := c.RecordBackup(ctx, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	r := tick()
	if left := time.Until(r.DrainUntil); r.State != store.RotationDraining || left < 59*time.Minute || left > 61*time.Minute {
		t.Fatalf("after the backup the rotation is %s for %s", r.State, left)
	}
	if r = tick(); r.State != store.RotationDraining || len(c.ended) != 0 {
		t.Fatalf("within the grace period: %s, and %q was revoked", r.State, c.ended)
	}
	c.broken = true
	c.later()
	if r = tick(); r.State != store.RotationDraining || r.Failures != 1 || len(c.ended) != 0 {
		t.Fatalf("with a new credential that stopped working: %s, and %q was revoked", r.State, c.ended)
	}
	c.exec(`UPDATE rotations SET failing_since = now() - interval '9 days'`)
	c.later()
	if r = tick(); r.State != store.RotationDraining || r.Failures != 2 {
		t.Fatalf("a published rotation gave up: %+v", r)
	}
	c.broken = false
	c.later()
	if r = tick(); r.State != store.RotationDone {
		t.Fatalf("at the end: %+v", r)
	}
	c.assertOne("at the end", store.RotationDone)
	if v, err := c.GetVersion(ctx, c.Address, 1); err != nil || v.State != "revoked" {
		t.Errorf("the old version is %s, %v", v.State, err)
	}
	if !slices.Equal(a.results, []string{fakeKind + " done"}) {
		t.Errorf("results = %q", a.results)
	}
	if _, err := c.VerifyAudit(ctx); err != nil {
		t.Error(err)
	}
	entries, err := c.AuditEntries(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range entries {
		if e.Method == store.MethodServer && e.Project == "app" && e.Secret == "key" {
			actions = append(actions, strings.TrimPrefix(e.Action, "rotation."))
		}
	}
	slices.Reverse(actions)
	if got := strings.Join(actions, " "); got != "planned created verified published draining revoke done" {
		t.Errorf("the audit log has %s", got)
	}
}

// TestInUse has somebody who does not give up the old credential.
func TestInUse(t *testing.T) {
	site := newSite(t)
	for name, abort := range map[string]bool{"until-it-goes": false, "until-an-abort": true} {
		t.Run(name, func(t *testing.T) {
			c := site.credential(name)
			a := c.server("a", nil)
			c.busy = true
			for range 4 {
				c.later()
				if err := a.tick(); err != nil {
					t.Fatal(err)
				}
			}
			if r := c.last(); r.State != store.RotationDraining || r.Reason != store.ReasonInUse || r.Revoking || r.Failures == 0 || len(c.ended) != 0 {
				t.Fatalf("while it is in use: %+v, and %q was revoked", r, c.ended)
			}
			state := store.RotationDone
			if abort {
				state = store.RotationFailed
				if _, err := Abort(t.Context(), c.Store, c.Address); err != nil {
					t.Fatal(err)
				}
			}
			c.busy = false
			c.finish(a)
			c.assertOne("at the end", state)
			if r := c.last(); r.Reason == store.ReasonInUse {
				t.Errorf("the reason stays: %+v", r)
			}
		})
	}
}

// TestSettingsOfTheBeginning changes the config in the middle, as far as leaving
// the secret out of it.
func TestSettingsOfTheBeginning(t *testing.T) {
	c := newSite(t).credential("app")
	if err := c.server("a", nil).tick(); err != nil {
		t.Fatal(err)
	}
	if r := c.last(); r.State != store.RotationPublished {
		t.Fatalf("the rotation is %s", r.State)
	}
	first := c.settings
	c.settings = Settings{With: KindRandom, Grace: "9d"}
	b := c.server("b", nil)
	c.settings = first
	none := c.server("c", nil)
	none.Secrets = nil
	c.later()
	if err := b.tick(); err != nil {
		t.Fatal(err)
	}
	if left := time.Until(c.last().DrainUntil); left > time.Hour {
		t.Errorf("the grace period is %s, that of the new config", left)
	}
	c.finish(none, b)
	c.assertOne("after the config changed", store.RotationDone)
	if len(c.provider.settings) != 1 || !reflect.DeepEqual(c.provider.settings[0], first) {
		t.Errorf("the provider saw the settings %+v", c.provider.settings)
	}
}

func TestOneRotationAtATime(t *testing.T) {
	c := newSite(t).credential("app")
	ctx := t.Context()
	secrets := map[store.Address]Settings{c.Address: c.settings}
	servers := []*store.Store{c.open(), c.open(), c.open()}
	var running sync.WaitGroup
	var mu sync.Mutex
	started, refused := 0, 0
	for i := range 12 {
		running.Go(func() {
			_, err := Start(ctx, servers[i%3], secrets, c.Address)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				started++
			case errors.Is(err, store.ErrRotating):
				refused++
			default:
				t.Error(err)
			}
		})
	}
	running.Wait()
	if started != 1 || refused != 11 {
		t.Errorf("%d rotations started and %d were refused", started, refused)
	}
	// Nothing may get in between.
	if _, err := c.Put(ctx, c.Address, Fields{"value": redact.New([]byte("x"))}, time.Time{}, store.AnyVersion); !errors.Is(err, store.ErrRotating) {
		t.Errorf("Put = %v", err)
	}
	for name, remove := range map[string]func(context.Context, store.Address) error{"Delete": c.Delete, "Destroy": c.Destroy} {
		if err := remove(ctx, c.Address); !errors.Is(err, store.ErrRotating) {
			t.Errorf("%s = %v", name, err)
		}
	}
	renamed := shape.Shape{Environments: map[string]shape.Environment{"prod": {}}, Secrets: map[string]shape.Secret{"new": {RenamedFrom: "key"}}}
	if _, err := c.ApplyShape(ctx, "app", renamed.Normalize(), "", true); !errors.Is(err, store.ErrRotating) {
		t.Errorf("a rename = %v", err)
	}
	retired := shape.Shape{Environments: renamed.Environments}
	if _, err := c.ApplyShape(ctx, "app", retired.Normalize(), "", true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.PruneShape(ctx, "app"); !errors.Is(err, store.ErrRotating) {
		t.Errorf("a prune = %v", err)
	}
	c.declare("app")
	c.finish(c.server("a", nil))
	c.assertOne("at the end", store.RotationDone)
	if _, err := c.ApplyShape(ctx, "app", renamed.Normalize(), "", true); err != nil {
		t.Errorf("a rename afterwards = %v", err)
	}
}

func TestAbort(t *testing.T) {
	site := newSite(t)
	for i, state := range []store.RotationState{store.RotationPlanned, store.RotationCreated, store.RotationPublished, store.RotationDraining} {
		t.Run(string(state), func(t *testing.T) {
			c := site.credential(fmt.Sprintf("app%d", i))
			a := c.server("a", nil)
			if _, err := Abort(t.Context(), c.Store, c.Address); !errors.Is(err, store.ErrNoRotation) {
				t.Errorf("with none = %v", err)
			}
			switch state {
			case store.RotationPlanned:
				c.down = true
			case store.RotationCreated:
				c.broken = true
			default:
			}
			if err := a.tick(); err != nil {
				t.Fatal(err)
			}
			if state == store.RotationDraining {
				c.later()
				if err := a.tick(); err != nil {
					t.Fatal(err)
				}
			}
			if r := c.last(); r.State != state {
				t.Fatalf("the rotation is %s", r.State)
			}
			if r, err := Abort(t.Context(), c.Store, c.Address); err != nil || r.State != store.RotationFailed || r.Reason != store.ReasonAborted {
				t.Fatalf("abort = %+v, %v", r, err)
			}
			if v, err := c.Get(t.Context(), c.Address); err != nil || value(v.Fields) != "by-hand" || v.Number != 1 {
				t.Errorf("right after the abort the value is %q, %v", value(v.Fields), err)
			}
			if _, err := Abort(t.Context(), c.Store, c.Address); !errors.Is(err, store.ErrNoRotation) {
				t.Errorf("a second abort = %v", err)
			}
			c.down, c.broken = false, false
			c.finish(a)
			c.assertOne("after the abort", store.RotationFailed)
			if !slices.Equal(a.results, []string{fakeKind + " aborted"}) {
				t.Errorf("results = %q", a.results)
			}
			// It is overdue, and the schedule waits a day all the same.
			if err := a.tick(); err != nil || c.last().Number != 1 {
				t.Errorf("a new rotation right after the abort: %v", err)
			}
			c.exec(`UPDATE rotations SET finished_at = now() - interval '25 hours' WHERE project = $1`, c.Project)
			if err := a.tick(); err != nil || c.last().Number != 2 {
				t.Errorf("no new rotation a day later: %v", err)
			}
		})
	}

	t.Run("too late", func(t *testing.T) {
		c := site.credential("late")
		a := c.server("a", nil)
		for c.last().State != store.RotationDraining {
			c.later()
			if err := a.tick(); err != nil {
				t.Fatal(err)
			}
		}
		// It dies right after it has decided to revoke.
		dies := c.server("b", nil)
		dies.step = func() {
			if c.last().Revoking {
				panic(killed{})
			}
		}
		c.later()
		_ = dies.tick()
		if !c.last().Revoking || len(c.ended) != 0 {
			t.Fatalf("not in the middle: %+v", c.last())
		}
		if _, err := Abort(t.Context(), c.Store, c.Address); !errors.Is(err, store.ErrRevoking) {
			t.Errorf("abort = %v", err)
		}
		c.finish(a)
		c.assertOne("after the refused abort", store.RotationDone)
		if _, err := Abort(t.Context(), c.Store, c.Address); !errors.Is(err, store.ErrNoRotation) {
			t.Errorf("abort at the end = %v", err)
		}
	})
}

// TestAbortDuringACall ends a rotation while a server is making its credential.
func TestAbortDuringACall(t *testing.T) {
	c := newSite(t).credential("app")
	a := c.server("a", func() {
		if len(c.live) == 2 && c.last().State == store.RotationPlanned {
			if _, err := Abort(t.Context(), c.Store, c.Address); err != nil {
				t.Error(err)
			}
		}
	})
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	c.finish(a)
	c.assertOne("after the abort", store.RotationFailed)
}

func TestRetries(t *testing.T) {
	c := newSite(t).credential("app")
	a := c.server("a", nil)
	c.down = true
	wait := func(want time.Duration) {
		t.Helper()
		c.exec(`UPDATE rotations SET next_at = now()`)
		if err := a.tick(); err != nil {
			t.Fatal(err)
		}
		if got := time.Until(c.last().NextAt); got > want || got < want-10*time.Second {
			t.Errorf("the next try is in %s, want %s", got, want)
		}
	}
	for _, minutes := range []int{1, 2, 4, 8, 16, 32, 60, 60} {
		wait(time.Duration(minutes) * time.Minute)
	}
	if len(a.troubles) != 8 || !errors.Is(a.troubles[0], ErrCall) {
		t.Errorf("%d failures were reported: %v", len(a.troubles), a.troubles)
	}
	// One that cannot be done keeps no other from being done.
	other := c.credential("other")
	a.Secrets[other.Address] = Settings{With: KindRandom, Grace: "1h", Length: 30, Alphabet: defaultAlphabet}
	a.Rotators[KindRandom] = random{}
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	if r := other.last(); r.State != store.RotationDraining {
		t.Errorf("the other rotation is %s", r.State)
	}
	c.exec(`UPDATE rotations SET failing_since = now() - interval '24 hours', next_at = now() WHERE project = 'app'`)
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	if r := c.last(); r.State != store.RotationFailed || r.Reason != string(store.RotationPlanned) || r.Finished() {
		t.Errorf("after a day: %+v", r)
	}
	// It is not over while something may be left at the provider.
	if _, err := Start(t.Context(), c.Store, a.Secrets, c.Address); !errors.Is(err, store.ErrRotating) {
		t.Errorf("another one before the first is cleaned up = %v", err)
	}
	c.down = false
	c.finish(a)
	c.assertOne("at the end", store.RotationFailed)
}

func TestPausedByARestore(t *testing.T) {
	c := newSite(t).credential("app")
	a := c.server("a", nil)
	c.exec(`UPDATE store SET rotation_paused = true`)
	if err := a.tick(); err != nil || c.last().Number != 0 {
		t.Errorf("a paused store rotated: %v", err)
	}
	if _, err := Start(t.Context(), c.Store, a.Secrets, c.Address); !errors.Is(err, store.ErrRotationPaused) {
		t.Errorf("Start = %v", err)
	}
	if _, err := c.ResumeRotation(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.finish(a)
	c.assertOne("after the pause", store.RotationDone)
}

// TestChangeOfKeys replaces the KEK in the middle.
func TestChangeOfKeys(t *testing.T) {
	c := newSite(t).credential("app")
	a := c.server("a", nil)
	for range 3 {
		if _, err := c.RotateKEK(t.Context()); err != nil {
			t.Fatal(err)
		}
		c.later()
		if err := a.tick(); err != nil {
			t.Fatal(err)
		}
	}
	c.finish(a)
	c.assertOne("after new keys", store.RotationDone)
}

func TestTamperedPlan(t *testing.T) {
	site := newSite(t)
	c, other := site.credential("app"), site.credential("other")
	for _, x := range []*credential{c, other} {
		if _, err := Start(t.Context(), x.Store, map[store.Address]Settings{x.Address: x.settings}, x.Address); err != nil {
			t.Fatal(err)
		}
	}
	site.exec(`UPDATE rotations SET plan = (SELECT plan FROM rotations WHERE project = 'other') WHERE project = 'app'`)
	a := other.server("a", nil)
	a.Secrets = nil
	list, err := site.RotationWork(t.Context())
	if len(list) != 1 || list[0].Project != "other" || !errors.Is(err, envelope.ErrOpen) {
		t.Errorf("RotationWork = %+v, %v", list, err)
	}
}

func TestBacklog(t *testing.T) {
	c := newSite(t).credential("app")
	a := c.server("a", nil)
	want := func(when string, n int, lag time.Duration) {
		t.Helper()
		waiting, got, err := Backlog(t.Context(), c.Store, a.Secrets)
		if err != nil || waiting != n || got < lag || got > lag+time.Minute {
			t.Errorf("%s: %d are waiting for %s, %v; want %d for %s", when, waiting, got, err, n, lag)
		}
	}
	want("when it is due", 1, 24*time.Hour)
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	want("while it waits for a backup", 1, 0)
	c.later()
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	want("in the grace period", 0, 0)
	c.exec(`UPDATE rotations SET drain_until = now() - interval '3 hours'`)
	want("after it", 1, 3*time.Hour)
	c.finish(a)
	want("at the end", 0, 0)
	c.exec(`UPDATE secret_versions SET created_at = now() - interval '2 days'`)
	a.Secrets[c.Address] = Settings{With: KindExternal}
	want("when somebody else rotates it", 0, 0)
}
