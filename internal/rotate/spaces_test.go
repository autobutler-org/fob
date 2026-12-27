package rotate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/rotate/rotatetest"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

const (
	doToken  = "do-token"
	tokenAt  = "fob/digitalocean/main"
	idField  = "access_key_id"
	keyField = "secret_access_key"
)

func spacesSettings(change func(*Settings)) Settings {
	s := Settings{With: KindSpaces, Token: tokenAt, Region: "nyc3", Buckets: map[string]string{"a-bucket": "readwrite"}}
	if change != nil {
		change(&s)
	}
	return s
}

func pair(id, secret string) Fields {
	return Fields{idField: redact.New([]byte(id)), keyField: redact.New([]byte(secret))}
}

// spacesKey is a secret with a key that was made by hand, in an account that has
// others.
type spacesKey struct {
	*credential
	account *rotatetest.DigitalOcean
}

func (s *site) spacesKey(project string, change func(*Settings)) *spacesKey {
	s.t.Helper()
	ctx := s.t.Context()
	settings, err := spacesSettings(change).Complete()
	if err != nil {
		s.t.Fatal(err)
	}
	for name, secret := range map[string]shape.Secret{
		"fob": {}, project: {Rotate: "1d", Fields: map[string]shape.Type{idField: shape.String, keyField: shape.String}},
	} {
		declared := shape.Shape{Environments: map[string]shape.Environment{"main": {}}, Secrets: map[string]shape.Secret{"digitalocean": secret}}
		if _, err := s.ApplyShape(ctx, name, declared.Normalize(), "", true); err != nil {
			s.t.Fatal(err)
		}
	}
	at := store.Address{Project: project, Secret: "digitalocean", Environment: "main"}
	for a, fields := range map[store.Address]Fields{
		{Project: "fob", Secret: "digitalocean", Environment: "main"}: {"value": redact.New([]byte(doToken))}, at: pair("by-hand", "by-hand-secret"),
	} {
		if _, err := s.Put(ctx, a, fields, time.Time{}, store.AnyVersion); err != nil {
			s.t.Fatal(err)
		}
	}
	s.exec(`UPDATE secret_versions SET created_at = now() - interval '2 days' WHERE project = $1`, project)
	k := &spacesKey{&credential{s, at, &provider{}, settings}, &rotatetest.DigitalOcean{Token: doToken, PerPage: 2}}
	for _, other := range []string{"unrelated", "fob-unrelated", "fob-", "fob"} {
		k.account.Add(rotatetest.Key{Name: other, ID: "of-" + other})
	}
	k.account.Add(rotatetest.Key{Name: "made by hand", ID: "by-hand", Secret: "by-hand-secret"})
	return k
}

func (k *spacesKey) rotator() spaces {
	r := newSpaces(k.Store, k.account, func(context.Context, string, time.Duration, bool) {})
	r.patience, r.pause = 0, time.Millisecond
	return r
}

func (k *spacesKey) server(name string, step func()) *server {
	k.t.Helper()
	s := k.credential.server(name, step)
	s.Rotators = map[string]Rotator{KindSpaces: k.rotator()}
	return s
}

// assertOne checks that of the keys for the secret the account has only the one
// that is stored, with both halves, and that all others are left.
func (k *spacesKey) assertOne(when string, state store.RotationState) {
	k.t.Helper()
	v, err := k.Get(k.t.Context(), k.Address)
	if err != nil {
		k.t.Fatal(err)
	}
	var left []string
	for _, key := range k.account.Keys() {
		if key.Secret != "" {
			left = append(left, key.ID+" "+key.Secret)
		}
	}
	if stored := string(v.Fields[idField].Reveal()) + " " + string(v.Fields[keyField].Reveal()); len(left) != 1 || left[0] != stored {
		k.t.Errorf("%s: the account has %q, and %q is stored", when, left, stored)
	}
	if n := len(k.account.Keys()); n != 5 {
		k.t.Errorf("%s: %d keys are left, want this one and the 4 that are not Fob's", when, n)
	}
	if r := k.last(); r.State != state || !r.Finished() {
		k.t.Errorf("%s: the rotation is %s", when, r.State)
	}
}

func TestSpacesRotation(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*Settings)
		want   []rotatetest.Grant
	}{
		"buckets": {func(s *Settings) { s.Buckets["b-bucket"] = "read" }, []rotatetest.Grant{{Bucket: "a-bucket", Permission: "readwrite"}, {Bucket: "b-bucket", Permission: "read"}}},
		"full":    {func(s *Settings) { s.Buckets, s.FullAccess = nil, true }, []rotatetest.Grant{{Permission: "fullaccess"}}},
	} {
		t.Run(name, func(t *testing.T) {
			k := newSite(t).spacesKey("app", tt.change)
			a := k.server("a", nil)
			if err := a.tick(); err != nil {
				t.Fatal(err)
			}
			keys := k.account.Keys()
			if made := keys[len(keys)-1]; made.Name != "fob-"+k.last().ID || !reflect.DeepEqual(made.Grants, tt.want) || len(k.account.Deleted()) != 0 {
				t.Errorf("made %+v, and deleted %q before the grace period", made, k.account.Deleted())
			}
			// Either version is a whole key.
			for number, want := range map[int64]string{1: "by-hand by-hand-secret", 2: "key-1 secret-1"} {
				v, err := k.GetVersion(t.Context(), k.Address, number)
				if got := string(v.Fields[idField].Reveal()) + " " + string(v.Fields[keyField].Reveal()); err != nil || got != want {
					t.Errorf("version %d = %q, %v", number, got, err)
				}
			}
			k.finish(a)
			k.assertOne("at the end", store.RotationDone)
			if got := k.account.Deleted(); !slices.Equal(got, []string{"by-hand"}) || len(a.troubles) != 0 {
				t.Errorf("deleted %q, with the failures %v", got, a.troubles)
			}
		})
	}
}

// TestSpacesStopped stops a server at every step and around every request. It is
// killed, or paused past its lease while others finish, and then goes on: its
// late requests may make a key that nobody knows, and may delete none that counts.
func TestSpacesStopped(t *testing.T) {
	for _, paused := range []bool{false, true} {
		t.Run(fmt.Sprintf("paused=%t", paused), func(t *testing.T) {
			t.Parallel()
			site := newSite(t)
			stopAt := func(at int) (steps int) {
				when := fmt.Sprintf("stopped at step %d", at)
				k := site.spacesKey(fmt.Sprintf("stopped-%d", at), nil)
				var a *server
				busy := false
				step := func() {
					if busy {
						return
					}
					if steps++; steps != at {
						return
					}
					if busy = true; !paused {
						panic(killed{})
					}
					k.finish(k.server("b", nil), k.server("c", nil))
					busy = false
				}
				a = k.server("a", step)
				hook := func(*http.Request) int { step(); return 0 }
				k.account.Before, k.account.After = hook, hook
				for range 20 {
					k.later()
					_ = a.tick() // a server that lost its lease says so
					if at > 0 && steps >= at || k.last().Finished() {
						break
					}
				}
				if at > 0 && steps < at {
					t.Fatalf("%s: never came", when)
				}
				k.account.Before, k.account.After = nil, nil
				k.finish(k.server("b", nil), k.server("c", nil))
				k.assertOne(when, store.RotationDone)
				return steps
			}
			steps := stopAt(0)
			if steps < 20 {
				t.Fatalf("a rotation has only %d steps", steps)
			}
			for i := 1; i <= steps; i++ {
				stopAt(i)
			}
		})
	}
}

// TestSpacesLateDuplicate has a server without a lease make a key long after the
// rotation is over.
func TestSpacesLateDuplicate(t *testing.T) {
	k := newSite(t).spacesKey("app", nil)
	a := k.server("a", nil)
	k.finish(a)
	late := Job{ID: k.last().ID, Address: k.Address, Settings: k.settings, Old: pair("by-hand", "x")}
	if _, err := k.rotator().Create(t.Context(), late); err != nil {
		t.Fatal(err)
	}
	k.exec(`UPDATE rotations SET next_at = now()`)
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	k.assertOne("after the sweep", store.RotationDone)
}

// TestSpacesRetries has every request fail in every way before it works, with and
// without its effect.
func TestSpacesRetries(t *testing.T) {
	k := newSite(t).spacesKey("app", nil)
	a := k.server("a", nil)
	for _, before := range []bool{true, false} {
		left := map[string][]int{}
		for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodHead, http.MethodDelete} {
			left[method] = []int{429, 500, 503, -1}
		}
		fail := func(req *http.Request) (status int) {
			if some := left[req.Method]; len(some) > 0 {
				status, left[req.Method] = some[0], some[1:]
			}
			return status
		}
		k.account.Before, k.account.After = nil, fail
		if before {
			k.account.Before, k.account.After = fail, nil
		}
		a.troubles = nil
		number := k.last().Number + 1
		for range 60 {
			k.exec(`UPDATE jobs SET leased_until = 'epoch' WHERE name = 'rotate'`)
			k.exec(`UPDATE jobs SET ran_at = now() WHERE name = 'backup'`)
			k.exec(`UPDATE rotations SET next_at = now(), drain_until = now()`)
			if err := a.tick(); err != nil {
				t.Fatal(err)
			}
			if k.last().Finished() && k.last().Number == number && len(left[http.MethodGet]) == 0 {
				break
			}
		}
		k.assertOne(fmt.Sprintf("before=%t", before), store.RotationDone)
		if len(a.troubles) < 13 {
			t.Errorf("before=%t: only %d failures: %v", before, len(a.troubles), a.troubles)
		}
		for _, err := range a.troubles {
			if !errors.Is(err, ErrCall) || strings.Contains(err.Error(), "by-hand") || strings.Contains(err.Error(), "key-") {
				t.Errorf("a failure is %v", err)
			}
		}
		k.exec(`UPDATE secret_versions SET created_at = now() - interval '2 days'`)
	}
}

func TestSpacesVerify(t *testing.T) {
	k := newSite(t).spacesKey("app", nil)
	r, ctx := k.rotator(), t.Context()
	j := Job{ID: "run", Settings: k.settings, Old: pair("by-hand", "x")}
	k.account.Inactive = 3
	made, err := r.Create(ctx, j)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(ctx, j, made); err == nil {
		t.Error("a key that does not work yet was accepted")
	}
	r.patience = time.Minute
	if err := r.Verify(ctx, j, made); err != nil {
		t.Errorf("a key that works after a moment: %v", err)
	}
	r.patience = 20 * time.Millisecond
	id := string(made[idField].Reveal())
	if err := r.Verify(ctx, j, pair(id, "of another key")); err == nil {
		t.Error("halves of two keys were accepted")
	}
	j.Settings.Buckets = map[string]string{"a-bucket": "readwrite", "other": "read"}
	if err := r.Verify(ctx, j, made); err == nil {
		t.Error("a key without a grant for every bucket was accepted")
	}
	r.patience, r.pause = time.Hour, time.Hour
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := r.Verify(short, j, made); err == nil {
		t.Error("it went on after its time")
	}
}

// TestSpacesDeletesNoOther passes what must never become a request to delete.
func TestSpacesDeletesNoOther(t *testing.T) {
	k := newSite(t).spacesKey("app", nil)
	r, ctx := k.rotator(), t.Context()
	j := Job{ID: "unrelated", Settings: k.settings}
	for _, old := range []Fields{nil, {}, pair("", "x"), pair("../../droplets", "x"), pair("..", "x"), pair("a?b", "x")} {
		j.Old = old
		if err := r.Revoke(ctx, j); !errors.Is(err, ErrUnsuitable) {
			t.Errorf("Revoke = %v", err)
		}
		if _, err := r.Create(ctx, j); !errors.Is(err, ErrUnsuitable) {
			t.Errorf("Create = %v", err)
		}
		if err := r.Sweep(ctx, j, old); old != nil && !errors.Is(err, ErrUnsuitable) {
			t.Errorf("Sweep = %v", err)
		}
	}
	if got := k.account.Deleted(); !slices.Equal(got, []string{"of-fob-unrelated"}) { // by the Sweep that keeps none
		t.Errorf("deleted %q", got)
	}
	j.Old = pair("gone", "x")
	if err := r.Revoke(ctx, j); err != nil {
		t.Errorf("a key that is gone already: %v", err)
	}
}

func TestSpacesToken(t *testing.T) {
	k := newSite(t).spacesKey("app", nil)
	a := k.server("a", nil)
	try := func(want error) {
		t.Helper()
		if err := CheckToken(t.Context(), k.Store, k.settings); !errors.Is(err, want) {
			t.Errorf("CheckToken = %v", err)
		}
	}
	try(nil)
	k.account.Token = "another"
	if err := a.tick(); err != nil || len(a.troubles) != 1 || !errors.Is(a.troubles[0], ErrToken) {
		t.Errorf("with a refused token: %v, %v", err, a.troubles)
	}
	at, _ := store.ParseAddress(tokenAt)
	if err := k.Delete(t.Context(), at); err != nil {
		t.Fatal(err)
	}
	try(ErrToken)
	k.exec(`UPDATE rotations SET next_at = now()`)
	if err := a.tick(); err != nil || len(a.troubles) != 2 || !errors.Is(a.troubles[1], ErrToken) {
		t.Errorf("with no token: %v, %v", err, a.troubles)
	}
}

func TestSpacesFields(t *testing.T) {
	fields := func(names ...string) shape.Secret {
		s := shape.Secret{Fields: map[string]shape.Type{}}
		for _, name := range names {
			s.Fields[name] = shape.String
		}
		return s
	}
	url := fields(idField, keyField)
	url.Fields[keyField] = shape.URL
	for _, tt := range []struct {
		declared shape.Secret
		want     error
	}{{fields(idField, keyField), nil}, {fields(idField), ErrUnsuitable}, {fields(idField, "other"), ErrUnsuitable}, {fields(idField, keyField, "bucket"), ErrUnsuitable}, {url, ErrUnsuitable}} {
		if err := suitable(Settings{With: KindSpaces}, tt.declared); !errors.Is(err, tt.want) {
			t.Errorf("%v = %v, want %v", tt.declared.Fields, err, tt.want)
		}
	}
}
