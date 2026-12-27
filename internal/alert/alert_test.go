package alert_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/alert"
	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

const day = 24 * time.Hour

// site has any number of servers on one database, a clock that the test moves,
// and somebody who gets the messages.
type site struct {
	*store.Store
	t       *testing.T
	root    envelope.RootKey
	url     string
	pool    *pgxpool.Pool
	now     time.Time
	webhook store.Address
	// automatic are the secrets that the servers rotate.
	automatic map[store.Address]bool
	hook      *httptest.Server
	mu        sync.Mutex
	status    int
	got       []string
}

func newSite(t *testing.T, declared string) *site {
	t.Helper()
	root, err := envelope.CreateRootKey(filepath.Join(t.TempDir(), "root.key"))
	if err != nil {
		t.Fatal(err)
	}
	s := &site{t: t, root: root, url: dbtest.Migrated(t), now: time.Now().Truncate(time.Second), webhook: at("fob", "hook", "main"), status: 200}
	s.pool = dbtest.OpenPool(t, s.url)
	if _, err := store.Init(t.Context(), s.pool, root); err != nil {
		t.Fatal(err)
	}
	s.Store = s.server()
	s.hook = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in) != 1 || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s with %v, %v", r.Method, in, err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.status != 200 {
			http.Redirect(w, r, "/m4rker-elsewhere", s.status)
			return
		}
		s.got = append(s.got, in["text"])
	}))
	t.Cleanup(s.hook.Close)
	s.apply("fob", `{"environments":{"main":{}},"secrets":{"hook":{}}}`)
	s.put(s.webhook, s.hook.URL+"/m4rker-path", time.Time{})
	s.apply("app", declared)
	return s
}

func at(project, secret, env string) store.Address {
	return store.Address{Project: project, Secret: secret, Environment: env}
}

// server returns another server, or one that has just restarted.
func (s *site) server() *store.Store {
	s.t.Helper()
	st, err := store.Open(s.t.Context(), s.pool, s.root)
	if err != nil {
		s.t.Fatal(err)
	}
	return st
}

func (s *site) apply(project, raw string) {
	s.t.Helper()
	declared, err := shape.Decode([]byte(raw))
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := s.ApplyShape(s.t.Context(), project, declared, "", true); err != nil {
		s.t.Fatal(err)
	}
}

func (s *site) put(a store.Address, value string, expires time.Time) {
	s.t.Helper()
	if _, err := s.Put(s.t.Context(), a, map[string]redact.Value{"value": redact.New([]byte(value))}, expires, store.AnyVersion); err != nil {
		s.t.Fatal(err)
	}
}

// run is one server doing the work, if it gets the lease.
func (s *site) run(st *store.Store) error {
	ctx := s.t.Context()
	l, ok, err := st.Claim(ctx, store.WorkAlerts, 0, time.Minute)
	if err != nil || !ok {
		return err
	}
	l.At = s.now
	_, err = alert.Run(ctx, st, l, s.webhook, func(a store.Address) bool { return s.automatic[a] }, func(context.Context, time.Duration, bool) {})
	return errors.Join(err, st.Postpone(ctx, l, 0))
}

// messages returns what was sent since the last call.
func (s *site) messages() []string {
	s.t.Helper()
	if err := s.run(s.Store); err != nil {
		s.t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	got := s.got
	s.got = nil
	for _, m := range got {
		if strings.Contains(m, "m4rker") {
			s.t.Errorf("a message has a value: %s", m)
		}
	}
	return got
}

func (s *site) want(when string, lines ...string) {
	s.t.Helper()
	got := strings.Join(s.messages(), "\n---\n")
	want := ""
	if len(lines) > 0 {
		want = "Fob: secrets that need attention\n• " + strings.Join(lines, "\n• ")
	}
	if got != want {
		s.t.Errorf("%s:\n%s\nwant:\n%s", when, got, want)
	}
}

// TestEachThresholdOnce moves the clock from 35 days before an expiry to 3 days
// after it, with three servers that go on being restarted.
func TestEachThresholdOnce(t *testing.T) {
	s := newSite(t, `{"environments":{"prod":{}},"secrets":{"dsn":{"owner":"platform"}}}`)
	expires := s.now.Add(35 * day)
	s.put(at("app", "dsn", "prod"), "m4rker", expires)
	on := expires.UTC().Format(time.DateOnly)
	due := map[time.Duration]string{
		30 * day: "expires within 30 days, on", 14 * day: "expires within 14 days, on", 7 * day: "expires within 7 days, on", day: "expires within a day, on",
		0: "expired on", -day: "expired on", -2 * day: "expired on",
	}
	servers := []*store.Store{s.server(), s.server(), s.server()}
	for left := 35 * day; left > -3*day; left -= 12 * time.Hour {
		s.now = expires.Add(-left)
		servers[int(left/(12*time.Hour)+100)%len(servers)] = s.server()
		var running sync.WaitGroup
		for _, st := range servers {
			running.Go(func() {
				if err := s.run(st); err != nil {
					t.Error(err)
				}
			})
		}
		running.Wait()
		if what, ok := due[left]; ok {
			s.want(fmt.Sprint(left), "app/dsn in prod "+what+" "+on+". Owner: platform")
		} else {
			s.want(fmt.Sprint(left))
		}
	}
	if err := s.run(s.Store); err != nil {
		t.Fatal(err)
	}
	s.put(at("app", "dsn", "prod"), "m4rker", s.now.Add(60*day))
	s.want("after a new version")
	if left, err := s.Alerts(t.Context()); err != nil || len(left) != 0 {
		t.Errorf("a new version left the alerts %+v, %v", left, err)
	}
	s.now = s.now.Add(30 * day)
	s.want("30 days before the next expiry", "app/dsn in prod expires within 30 days, on "+s.now.Add(30*day).UTC().Format(time.DateOnly)+". Owner: platform")
}

func TestFailedDeliveryIsTriedAgain(t *testing.T) {
	s := newSite(t, `{"environments":{"prod":{}},"secrets":{"dsn":{"owner":"platform"}}}`)
	s.put(at("app", "dsn", "prod"), "m4rker", s.now.Add(5*day))
	fails := func(want error) {
		t.Helper()
		for range 2 {
			if err := s.run(s.Store); !errors.Is(err, want) || strings.Contains(err.Error(), "m4rker") || strings.Contains(err.Error(), "http://") {
				t.Errorf("run = %v, want %v and no address", err, want)
			}
		}
	}
	for _, status := range []int{500, 404, 302} {
		s.status = status
		fails(alert.ErrDelivery)
	}
	s.status = 200
	for _, address := range []string{"http://hooks.example.com/m4rker", "m4rker", "https://", "http://127.0.0.1:1/\x7fm4rker"} {
		s.put(s.webhook, address, time.Time{})
		fails(alert.ErrNoAddress)
	}
	s.put(s.webhook, "http://127.0.0.1:1/m4rker", time.Time{})
	fails(alert.ErrDelivery)
	if err := s.Delete(t.Context(), s.webhook); err != nil {
		t.Fatal(err)
	}
	fails(alert.ErrNoAddress)
	s.put(s.webhook, s.hook.URL, time.Time{})
	s.want("once the webhook works", "app/dsn in prod expires within 7 days, on "+s.now.Add(5*day).UTC().Format(time.DateOnly)+". Owner: platform")
	s.want("afterwards")
}

// TestLostLeaseSendsNothing is a server that was paused before its call.
func TestLostLeaseSendsNothing(t *testing.T) {
	s := newSite(t, `{"environments":{"prod":{}},"secrets":{"dsn":{"owner":"platform"}}}`)
	s.put(at("app", "dsn", "prod"), "m4rker", s.now.Add(5*day))
	l, ok, err := s.Claim(t.Context(), store.WorkAlerts, 0, time.Minute)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := s.pool.Exec(t.Context(), `UPDATE jobs SET leased_until = now()`); err != nil {
		t.Fatal(err)
	}
	ignore := func(context.Context, time.Duration, bool) { t.Error("it made a call") }
	if n, err := alert.Run(t.Context(), s.Store, l, s.webhook, func(store.Address) bool { return false }, ignore); n != 0 || !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("Run = %d, %v", n, err)
	}
	if err := alert.Beat(t.Context(), s.Store, l, s.webhook, ignore); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("Beat = %v", err)
	}
}

func TestRotationAndOwners(t *testing.T) {
	s := newSite(t, `{"environments":{"dev":{},"prod":{}},"secrets":{
		"weekly":{"rotate":"7d","owner":" <!channel> &\n\tco "},
		"nobody":{"rotate":"60d"},
		"unused":{"rotate":"1d","not_applicable":{"prod":"not there"}}}}`)
	created := s.now
	for _, name := range []string{"weekly", "nobody"} {
		s.put(at("app", name, "prod"), "m4rker", time.Time{})
	}
	on := func(d time.Duration) string { return created.Add(d).UTC().Format(time.DateOnly) }
	s.want("at first")
	s.now = created.Add(6*day + time.Hour)
	s.want("a day before the rotation", "app/weekly in prod is to be rotated within a day, on "+on(7*day)+". Owner: &lt;!channel&gt; &amp; co")
	s.now = created.Add(7*day + time.Hour)
	s.want("when it is overdue", "app/weekly in prod was to be rotated on "+on(7*day)+". Owner: &lt;!channel&gt; &amp; co")
	s.put(at("app", "weekly", "prod"), "m4rker", s.now.Add(1000*day))
	if _, err := s.pool.Exec(t.Context(), `UPDATE secret_versions SET created_at = now() + interval '100 days' WHERE secret = 'weekly'`); err != nil {
		t.Fatal(err)
	}
	nobody := "app/nobody in prod is due on " + on(60*day) + " and has no owner: set one in fob.yaml"
	s.now = created.Add(30*day + time.Hour)
	s.want("with no owner", "app/nobody in prod is to be rotated within 30 days, on "+on(60*day)+". It has no owner.", nobody)
	s.now = s.now.Add(23 * time.Hour)
	s.want("the same day")
	s.now = s.now.Add(time.Hour)
	s.want("the next day", nobody)
	s.apply("app", `{"environments":{"prod":{}},"secrets":{"nobody":{"rotate":"60d","owner":"sam"}}}`)
	s.now = s.now.Add(day)
	s.want("with an owner")
}

func TestRotationsByFob(t *testing.T) {
	s := newSite(t, `{"environments":{"prod":{}},"secrets":{"key":{"rotate":"7d","owner":"platform"}}}`)
	key, created, ctx := at("app", "key", "prod"), s.now, t.Context()
	s.automatic = map[store.Address]bool{key: true}
	s.put(key, "m4rker", time.Time{})
	for _, wait := range []time.Duration{0, 6*day + time.Hour, 7*day + time.Hour} {
		s.now = created.Add(wait)
		s.want("before anything is wrong")
	}
	s.now = created.Add(8*day + time.Hour)
	s.want("when Fob has not done it for a day", "app/key in prod was to be rotated on "+created.Add(7*day).UTC().Format(time.DateOnly)+". Owner: platform")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE secret_versions SET created_at = now() + interval '100 days'`)
	s.want("when it is not due any more")

	if _, err := s.StartRotation(ctx, nil, key, 0, "random", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	s.want("while it is rotated")
	exec(`UPDATE rotations SET state = 'failed', reason = 'aborted', finished_at = now()`)
	s.want("after an abort")
	exec(`UPDATE rotations SET reason = 'created'`)
	s.want("after a failure", "app/key in prod was not rotated, because the new credential did not work. The old one is still current, and Fob tries again a day later. Owner: platform")
	s.now = s.now.Add(3 * day)
	s.want("days after it")

	if _, err := s.StartRotation(ctx, nil, key, 0, "random", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	s.want("while it is rotated again")
	since := s.now
	on := since.UTC().Format(time.DateOnly)
	exec(`UPDATE rotations SET state = 'draining', failures = 9, failing_since = $1 WHERE number = 2`, since)
	s.want("at the first failure")
	for range 2 {
		s.now = s.now.Add(day)
		s.want("each day after it", "The rotation of app/key in prod tries in vain since "+on+" to go on. Both versions still work, and the new one is current: see the servers' log and `fob rotate --status`. Owner: platform")
		s.want("the same day")
	}
	exec(`UPDATE rotations SET reason = 'in-use', failures = 1, failing_since = $1 WHERE number = 2`, s.now)
	inUse := "The rotation of app/key in prod waits since " + s.now.UTC().Format(time.DateOnly) + ", because something is still connected with the old credential. It was not disabled, and the new one is current: restart whatever still uses the old one. Owner: platform"
	s.want("at once when the old credential is in use", inUse)
	s.want("the same day")
	s.now = s.now.Add(day)
	s.want("a day later", inUse)
	exec(`UPDATE rotations SET state = 'published', reason = '', failures = 0, failing_since = NULL, backup_after = $1 WHERE number = 2`, since)
	s.now = s.now.Add(day)
	s.want("without backups", "The rotation of app/key in prod waits since "+on+" for a backup that has the new version. The old one still works: see the servers' log. Owner: platform")
	exec(`UPDATE rotations SET state = 'done', finished_at = now()`)
	s.want("at the end")
}

func TestSharedValueOnceADay(t *testing.T) {
	const declared = `{"environments":{"dev":{},"prod":{"protected":true}},"secrets":{"token":{"owner":"platform"%s}}}`
	s := newSite(t, fmt.Sprintf(declared, ""))
	s.put(at("app", "token", "dev"), "m4rker", time.Time{})
	s.put(at("app", "token", "prod"), "m4rker", time.Time{})
	compare := func() {
		t.Helper()
		l, ok, err := s.Claim(t.Context(), store.WorkCompare, 0, time.Minute)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		if n, err := s.CompareAll(t.Context(), l); err != nil || n != 1 {
			t.Fatalf("CompareAll = %d, %v", n, err)
		}
		if err := s.Postpone(t.Context(), l, 0); err != nil {
			t.Fatal(err)
		}
	}
	line := func() string {
		return "app/token in prod, which is protected, has the same value as another environment, found on " + s.now.UTC().Format(time.DateOnly) + ": run `fob status` to see which. Owner: platform"
	}
	s.want("before the comparison")
	compare()
	s.want("after it", line())
	for range 5 {
		compare()
		s.now = s.now.Add(4 * time.Hour)
		s.want("the same day")
	}
	s.now = s.now.Add(4 * time.Hour)
	s.want("the next day", line())
	compare()
	s.now = s.now.Add(day)
	s.put(at("app", "token", "prod"), "m4rker of its own", time.Time{})
	s.want("after a new value")
	s.put(at("app", "token", "prod"), "m4rker", time.Time{})
	compare()
	s.apply("app", fmt.Sprintf(declared, `,"same_value_ok":"a public key"`))
	s.want("once it is excused")
}

func TestAlertsAreGrouped(t *testing.T) {
	declared := make([]string, 60)
	for i := range declared {
		declared[i] = fmt.Sprintf(`"s%d":{"owner":"platform"}`, i)
	}
	s := newSite(t, `{"environments":{"prod":{}},"secrets":{`+strings.Join(declared, ",")+`}}`)
	for i := range declared {
		s.put(at("app", fmt.Sprintf("s%d", i), "prod"), "m4rker", s.now.Add(5*day))
	}
	got := s.messages()
	if len(got) != 2 || strings.Count(got[0], "\n") != 50 || strings.Count(got[1], "\n") != 10 {
		t.Errorf("%d messages: %q", len(got), got)
	}
}
