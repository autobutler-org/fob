package rotate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/hybridtls/tlstest"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5"
)

// rotated is the credential of an application's database, kept in Fob.
type rotated struct {
	*credential
	*dbtest.Application
	declared shape.Secret
	mu       sync.Mutex
	// requests counts those that were observed, by whether they were answered.
	requests map[bool]int
}

func (s *site) rotated(project string) *rotated {
	s.t.Helper()
	app := dbtest.NewApplication(s.t, "fob_test_app_")
	r := &rotated{Application: app, requests: map[bool]int{}, declared: shape.Secret{
		Rotate: "1d", Fields: map[string]shape.Type{"url": shape.URL, "username": shape.String, "password": shape.String},
	}}
	declared := shape.Shape{Environments: map[string]shape.Environment{"prod": {}}, Secrets: map[string]shape.Secret{
		"db": r.declared, "admin": {Fields: map[string]shape.Type{"url": shape.URL}},
	}}
	if _, err := s.ApplyShape(s.t.Context(), project, declared.Normalize(), "", true); err != nil {
		s.t.Fatal(err)
	}
	settings, err := Settings{With: KindPostgres, Admin: project + "/admin/prod", Roles: app.Roles, Grace: "1h"}.Complete()
	if err != nil {
		s.t.Fatal(err)
	}
	settings.NeedsBackup = true
	r.credential = &credential{s, store.Address{Project: project, Secret: "db", Environment: "prod"}, &provider{}, settings}
	r.put("admin", Fields{"url": text(app.URL(app.Rotator, dbtest.Password))})
	r.put("db", Fields{"url": text(app.URL(app.Roles[0], dbtest.Password)), "username": text(app.Roles[0]), "password": text(dbtest.Password)})
	r.overdue()
	return r
}

func text(s string) redact.Value { return redact.New([]byte(s)) }

func (r *rotated) put(secret string, fields Fields) {
	r.t.Helper()
	if _, err := r.Put(r.t.Context(), store.Address{Project: r.Project, Secret: secret, Environment: "prod"}, fields, time.Time{}, store.AnyVersion); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rotated) overdue() {
	r.t.Helper()
	r.exec(`UPDATE secret_versions SET created_at = now() - interval '2 days' WHERE project = $1`, r.Project)
}

func (r *rotated) server(name string, step func()) *server {
	s := r.credential.server(name, step)
	s.Rotators = Rotators(s.Store, nil, func(_ context.Context, provider string, _ time.Duration, ok bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if provider != KindPostgres {
			r.t.Errorf("a request to %q", provider)
		}
		r.requests[ok]++
	})
	return s
}

func (r *rotated) admin(sql string) {
	r.t.Helper()
	if _, err := r.Superuser.Exec(r.t.Context(), sql); err != nil {
		r.t.Fatalf("%s: %v", sql, err)
	}
}

func (r *rotated) version(number int64) Fields {
	r.t.Helper()
	v, err := r.GetVersion(r.t.Context(), r.Address, number)
	if number == 0 {
		v, err = r.Get(r.t.Context(), r.Address)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return v.Fields
}

func (r *rotated) login(fields Fields) (*pgx.Conn, error) {
	return pgx.Connect(r.t.Context(), string(fields["url"].Reveal()))
}

func (r *rotated) mustLogin(fields Fields) *pgx.Conn {
	r.t.Helper()
	conn, err := r.login(fields)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

// assertRole checks that the current value logs in as role, that all its fields
// agree, and that the other role cannot log in at all.
func (r *rotated) assertRole(when, role string) {
	r.t.Helper()
	v := r.version(0)
	conn, err := r.login(v)
	if err != nil {
		r.t.Errorf("%s the current value does not log in: %v", when, err)
		return
	}
	cfg := conn.Config()
	if cfg.User != role || string(v["username"].Reveal()) != role || string(v["password"].Reveal()) != cfg.Password {
		r.t.Errorf("%s the value is for %s, want %s, or its fields do not agree", when, cfg.User, role)
	}
	_ = conn.Close(r.t.Context())
	var able []string
	if err := r.Superuser.QueryRow(r.t.Context(), `SELECT array_agg(rolname::text) FROM pg_authid WHERE rolname = ANY ($1) AND (rolcanlogin OR rolpassword IS NOT NULL)`, r.Roles[:]).Scan(&able); err != nil {
		r.t.Fatal(err)
	}
	if len(able) != 1 || able[0] != role {
		r.t.Errorf("%s these can log in: %q, want only %s", when, able, role)
	}
}

// drain takes a rotation to the end of its grace period.
func (r *rotated) drain(a *server) {
	r.t.Helper()
	for range 10 {
		r.exec(`UPDATE jobs SET ran_at = now() WHERE name = 'backup'`)
		r.exec(`UPDATE rotations SET next_at = now() WHERE finished_at IS NULL AND drain_until IS NULL`)
		if err := a.tick(); err != nil {
			r.t.Fatal(err)
		}
		if r.last().State == store.RotationDraining {
			return
		}
	}
	r.t.Fatalf("it does not drain: %+v, %v", r.last(), a.troubles)
}

// TestPostgresClients rotates ten times while clients work without a pause. Some
// keep a connection and some log in for each query. Each reads its URL again
// once in the grace period.
func TestPostgresClients(t *testing.T) {
	r := newSite(t).rotated("app")
	a := r.server("a", nil)
	r.admin(`SET ROLE ` + r.Owner + `; CREATE TABLE work (n int); RESET ROLE`)
	ctx, stop := context.WithCancel(t.Context())
	var running sync.WaitGroup
	defer running.Wait()
	defer stop()
	var queries [6]int
	reload := make([]chan chan struct{}, len(queries))
	for i := range reload {
		reload[i] = make(chan chan struct{})
		fields := r.version(0)
		running.Go(func() {
			var conn *pgx.Conn
			hangUp := func() {
				if conn != nil {
					_ = conn.Close(context.WithoutCancel(ctx))
					conn = nil
				}
			}
			defer hangUp()
			for {
				select {
				case <-ctx.Done():
					return
				case done := <-reload[i]:
					v, err := r.Get(ctx, r.Address)
					if err != nil {
						t.Error(err)
					}
					fields = v.Fields
					hangUp()
					close(done)
				default:
				}
				var err error
				if conn == nil {
					conn, err = pgx.Connect(context.WithoutCancel(ctx), string(fields["url"].Reveal()))
				}
				if err == nil {
					_, err = conn.Exec(context.WithoutCancel(ctx), `INSERT INTO work VALUES (1)`)
				}
				if err != nil {
					t.Errorf("client %d after %d queries: %v", i, queries[i], err)
					return
				}
				queries[i]++
				if i%2 == 1 {
					hangUp()
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
	for n := range 10 {
		r.overdue()
		r.drain(a)
		time.Sleep(50 * time.Millisecond) // both credentials are in use
		for _, c := range reload {
			done := make(chan struct{})
			select {
			case c <- done:
				<-done
			case <-time.After(10 * time.Second):
				t.Fatal("a client has stopped")
			}
		}
		r.finish(a)
		if got := r.last(); got.Number != int64(n+1) || got.State != store.RotationDone {
			t.Fatalf("rotation %d: %+v, %v", n+1, got, a.troubles)
		}
		r.assertRole(fmt.Sprintf("after rotation %d", n+1), r.Roles[(n+1)%2])
	}
	stop()
	running.Wait()
	total, rows := 0, 0
	for i, n := range queries {
		if n < 20 {
			t.Errorf("client %d made only %d queries", i, n)
		}
		total += n
	}
	if err := r.Superuser.QueryRow(t.Context(), `SELECT count(*) FROM work`).Scan(&rows); err != nil || rows != total {
		t.Errorf("%d of %d rows arrived, %v", rows, total, err)
	}
	if r.requests[true] < 50 || r.requests[false] != 0 {
		t.Errorf("requests by whether they were answered: %v", r.requests)
	}
}

func TestPostgresObjectsBelongToBoth(t *testing.T) {
	r := newSite(t).rotated("app")
	r.drain(r.server("a", nil))
	conns := []*pgx.Conn{r.mustLogin(r.version(1)), r.mustLogin(r.version(2))}
	for i, maker := range conns {
		user := conns[1-i]
		for _, step := range []struct {
			conn *pgx.Conn
			sql  string
		}{
			{maker, `CREATE SCHEMA s; CREATE TABLE s.t (id int GENERATED ALWAYS AS IDENTITY, n int); CREATE VIEW s.v AS SELECT n FROM s.t`},
			{user, `INSERT INTO s.t (n) VALUES (1); UPDATE s.t SET n = 2; SELECT * FROM s.v; ALTER TABLE s.t ADD COLUMN more text; CREATE INDEX ON s.t (n)`},
			{maker, `INSERT INTO s.t (more) VALUES ('x')`},
			{user, `DROP SCHEMA s CASCADE`},
		} {
			if _, err := step.conn.Exec(t.Context(), step.sql); err != nil {
				t.Errorf("%s for %s: %v", step.conn.Config().User, step.sql, err)
			}
		}
	}
}

// TestPostgresLog reads the log of the server, which has every statement.
func TestPostgresLog(t *testing.T) {
	r := newSite(t).rotated("app")
	r.admin(fmt.Sprintf(`ALTER DATABASE %[1]s SET log_statement = 'all'; ALTER DATABASE %[1]s SET log_min_duration_statement = 0`, r.Database))
	read := func() string {
		t.Helper()
		var file *string
		if err := r.Superuser.QueryRow(t.Context(), `SELECT pg_current_logfile()`).Scan(&file); err != nil {
			t.Fatal(err)
		}
		if file == nil {
			t.Fatal("this Postgres keeps no log that can be read: start it with `make serve/postgres`, or with logging_collector=on")
		}
		var content string
		if err := r.Superuser.QueryRow(t.Context(), `SELECT encode(pg_read_binary_file($1), 'escape')`, *file).Scan(&content); err != nil {
			t.Fatal(err)
		}
		return content
	}
	a := r.server("a", nil)
	r.finish(a)
	r.overdue()
	r.finish(a)
	conn := r.mustLogin(r.version(0))
	if _, err := conn.Exec(t.Context(), `SELECT 'the end of `+r.Database+`'`); err != nil {
		t.Fatal(err)
	}
	log := ""
	for try := 0; !strings.Contains(log, "the end of "+r.Database); try++ {
		if try == 100 {
			t.Fatal("the log does not have the last statement")
		}
		time.Sleep(50 * time.Millisecond)
		log = read()
	}
	for _, role := range r.Roles {
		for _, want := range []string{`ALTER ROLE "` + role + `" LOGIN PASSWORD 'SCRAM-SHA-256$`, `ALTER ROLE "` + role + `" NOLOGIN PASSWORD NULL`} {
			if !strings.Contains(log, want) {
				t.Errorf("the log does not have %s, so this test proves nothing", want)
			}
		}
	}
	for number := range int64(2) {
		if password := string(r.version(number + 2)["password"].Reveal()); len(password) < 26 || strings.Contains(log, password) {
			t.Errorf("the log has the password of version %d", number+2)
		}
	}
}

func TestPostgresInUse(t *testing.T) {
	r := newSite(t).rotated("app")
	a := r.server("a", nil)
	late := r.mustLogin(r.version(1))
	r.drain(a)
	r.later()
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	if got := r.last(); got.State != store.RotationDraining || got.Reason != store.ReasonInUse || got.Revoking {
		t.Fatalf("while the old role has a session: %+v", got)
	}
	again := r.mustLogin(r.version(1)) // so it is not disabled
	_ = late.Close(t.Context())
	_ = again.Close(t.Context())
	r.finish(a)
	r.assertRole("at the end", r.Roles[1])

	// The idle role is not given a new password while someone uses it.
	r.admin(`ALTER ROLE ` + r.Roles[0] + ` LOGIN PASSWORD '` + dbtest.Password + `'`)
	other := r.mustLogin(r.version(1))
	r.overdue()
	r.later()
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	if got := r.last(); got.Number != 2 || got.State != store.RotationPlanned || got.Reason != store.ReasonInUse {
		t.Fatalf("while the idle role has a session: %+v", got)
	}
	r.mustLogin(r.version(1)).Close(t.Context())
	_ = other.Close(t.Context())
	r.finish(a)
	r.assertRole("after the second", r.Roles[0])
}

// TestPostgresAbort goes back after clients have the new credential.
func TestPostgresAbort(t *testing.T) {
	r := newSite(t).rotated("app")
	a := r.server("a", nil)
	r.drain(a)
	early := r.mustLogin(r.version(2))
	if got, err := Abort(t.Context(), r.Store, r.Address); err != nil || time.Until(got.NextAt) < 59*time.Minute {
		t.Fatalf("Abort = %+v, %v", got, err)
	}
	// A client that logs in for each query has no session to be seen.
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	_ = r.mustLogin(r.version(2)).Close(t.Context())
	if waiting, _, err := Backlog(t.Context(), r.Store, nil); err != nil || waiting != 0 {
		t.Errorf("%d rotations wait for a server in the grace period, %v", waiting, err)
	}
	r.later()
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	if got := r.last(); got.Finished() || got.Reason != store.ReasonAborted {
		t.Fatalf("while the new role has a session: %+v", got)
	}
	_ = early.Close(t.Context())
	r.finish(a)
	r.assertRole("after the abort", r.Roles[0])
}

// TestPostgresStoppedAtEveryStep stops a server before and after each call and
// each commit, such as after the change of the password and before the state is
// saved. Another one goes on by itself.
func TestPostgresStoppedAtEveryStep(t *testing.T) {
	const shards = 4
	for shard := range shards {
		t.Run(strconv.Itoa(shard), func(t *testing.T) {
			t.Parallel()
			r := newSite(t).rotated("app")
			for at, n := 1+shard, 0; ; at += shards {
				steps := 0
				dies := r.server("a", func() {
					if steps++; steps == at {
						panic(killed{})
					}
				})
				before := r.last().Number
				r.exec(`UPDATE rotations SET finished_at = finished_at - interval '31 days'`) // or each would add steps
				r.overdue()
				for range 10 {
					r.later()
					_ = dies.tick()
					if steps >= at || r.last().Finished() && r.last().Number > before {
						break
					}
				}
				r.finish(r.server("b", nil))
				if r.last().Number == before { // it died before it began one
					r.finish(r.server("b", nil))
				}
				n++
				if got := r.last(); got.State != store.RotationDone || got.Number != before+1 {
					t.Fatalf("stopped at step %d: %+v", at, got)
				}
				r.assertRole(fmt.Sprintf("stopped at step %d", at), r.Roles[n%2])
				if steps < at {
					if at < 20 {
						t.Errorf("a rotation has only %d steps", steps)
					}
					return
				}
			}
		})
	}
}

// TestPostgresPrivileges takes away what the guide sets up, one thing at a time,
// and puts it right with nothing but the statements in the error.
func TestPostgresPrivileges(t *testing.T) {
	r := newSite(t).rotated("app")
	check := func() error { return CheckPostgres(t.Context(), r.Store, r.Address, r.settings, r.declared) }
	if err := check(); err != nil {
		t.Fatalf("after the guide: %v", err)
	}
	names := strings.NewReplacer("DB", r.Database, "OWNER", r.Owner, "ROTATOR", r.Rotator, "ROLE_A", r.Roles[0], "ROLE_B", r.Roles[1])
	const connect = "GRANT CONNECT ON DATABASE \"DB\" TO "
	for _, c := range []struct{ take, want string }{
		{`REVOKE ADMIN OPTION FOR ROLE_B FROM ROTATOR`, `GRANT "ROLE_B" TO "ROTATOR" WITH ADMIN OPTION`},
		{`REVOKE ROLE_A FROM ROTATOR`, `GRANT "ROLE_A" TO "ROTATOR" WITH ADMIN OPTION`},
		{`REVOKE OWNER FROM ROLE_B`, `GRANT "OWNER" TO "ROLE_B" WITH SET TRUE`},
		{`GRANT OWNER TO ROLE_A WITH SET FALSE`, `GRANT "OWNER" TO "ROLE_A" WITH SET TRUE`},
		{`ALTER ROLE ROLE_B RESET role`, `ALTER ROLE "ROLE_B" SET role = "OWNER"`},
		{`ALTER ROLE ROTATOR NOCREATEROLE`, `ALTER ROLE "ROTATOR" CREATEROLE`},
		{`ALTER ROLE ROLE_A SUPERUSER`, `ALTER ROLE "ROLE_A" NOSUPERUSER`},
		{
			`REVOKE ROLE_A, ROLE_B FROM ROTATOR; ALTER ROLE ROTATOR NOCREATEROLE`,
			`ALTER ROLE "ROTATOR" CREATEROLE; GRANT "ROLE_A" TO "ROTATOR" WITH ADMIN OPTION; GRANT "ROLE_B" TO "ROTATOR" WITH ADMIN OPTION`,
		},
		{`REVOKE CONNECT ON DATABASE DB FROM PUBLIC`, connect + `"ROTATOR"`}, // and then for the other two
		{`REVOKE CONNECT ON DATABASE DB FROM ROLE_B`, connect + `"ROLE_B"`},
		{`ALTER ROLE ROLE_B SET role = ROLE_A; GRANT ROLE_A TO ROLE_B`, `ALTER ROLE "ROLE_B" SET role = "OWNER"`},
	} {
		r.admin(names.Replace(c.take))
		err := check()
		if !errors.Is(err, ErrPrivileges) || !strings.HasSuffix(err.Error(), ": "+names.Replace(c.want)) {
			t.Fatalf("after %s:\n%v\nwant %s", c.take, err, c.want)
		}
		for range 2 {
			if errors.Is(err, ErrPrivileges) {
				_, fix, _ := strings.Cut(err.Error(), ": ")
				r.admin(fix)
				err = check()
			}
		}
		if err != nil {
			t.Fatalf("after %s and what it takes to put it right: %v", c.take, err)
		}
	}
	r.admin(names.Replace(`REVOKE ROLE_B FROM ROTATOR`))
	a := r.server("a", nil)
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	if len(a.troubles) != 1 || !errors.Is(a.troubles[0], ErrPrivileges) || r.last().State != store.RotationPlanned {
		t.Errorf("a rotation without the privilege: %v", a.troubles)
	}
}

// TestPostgresOwnStore aims at the database that Fob is in.
func TestPostgresOwnStore(t *testing.T) {
	r := newSite(t).rotated("app")
	own := func(u string) redact.Value {
		return text(strings.Replace(u, "/"+r.Database+"?", "/fob?", 1))
	}
	r.put("db", Fields{"url": own(r.URL(r.Roles[0], dbtest.Password))})
	r.overdue()
	if err := CheckPostgres(t.Context(), r.Store, r.Address, r.settings, r.declared); !errors.Is(err, ErrOwnStore) {
		t.Errorf("the check = %v", err)
	}
	a := r.server("a", nil)
	if err := a.tick(); err != nil {
		t.Fatal(err)
	}
	if len(a.troubles) != 1 || !errors.Is(a.troubles[0], ErrOwnStore) || r.last().State != store.RotationPlanned {
		t.Errorf("the rotation: %+v, %v", r.last(), a.troubles)
	}
	// Even if it came that far.
	j := Job{Address: r.Address, Settings: r.settings, Old: r.version(0), Admin: Fields{"url": text(r.URL(r.Rotator, dbtest.Password))}}
	for name, call := range map[string]func() error{
		"Enable": func() error {
			return a.Rotators[KindPostgres].Enable(t.Context(), j, Fields{"url": own(r.URL(r.Roles[1], "x"))})
		},
		"Verify": func() error { return a.Rotators[KindPostgres].Verify(t.Context(), j, j.Old) },
		"Revoke": func() error { return a.Rotators[KindPostgres].Revoke(t.Context(), j) },
	} {
		if err := call(); !errors.Is(err, ErrOwnStore) {
			t.Errorf("%s = %v", name, err)
		}
	}
}

func TestPostgresUnsuitable(t *testing.T) {
	r := newSite(t).rotated("app")
	check := func(want error, text string) {
		t.Helper()
		err := CheckPostgres(t.Context(), r.Store, r.Address, r.settings, r.declared)
		if err == nil || want != nil && !errors.Is(err, want) || !strings.Contains(err.Error(), text) || strings.Contains(err.Error(), dbtest.Password) {
			t.Errorf("%v, want %v %q", err, want, text)
		}
	}
	r.put("db", Fields{"url": text(r.URL("someone", dbtest.Password))})
	check(ErrUnsuitable, "neither of the two roles")
	r.put("db", Fields{"url": text(r.URL(r.Roles[0], dbtest.Password))})
	r.put("admin", Fields{"url": text(r.URL(r.Roles[1], dbtest.Password))})
	check(nil, "")
	if err := r.Delete(t.Context(), store.Address{Project: "app", Secret: "admin", Environment: "prod"}); err != nil {
		t.Fatal(err)
	}
	check(ErrAdmin, "app/admin/prod")
	a := r.server("a", nil)
	r.overdue()
	if err := a.tick(); err != nil || len(a.troubles) != 1 || !errors.Is(a.troubles[0], ErrAdmin) {
		t.Errorf("a rotation without a credential = %v, %v", err, a.troubles)
	}
	if _, err := Abort(t.Context(), r.Store, r.Address); err != nil {
		t.Fatal(err)
	}
	if err := a.tick(); err != nil || !r.last().Finished() {
		t.Errorf("after an abort the secret is still locked: %+v, %v", r.last(), err)
	}
	for _, fields := range []map[string]shape.Type{
		{"value": shape.URL}, {"url": shape.String}, {"url": shape.URL, "host": shape.String}, {"url": shape.URL, "password": shape.Base64},
	} {
		if err := suitable(r.settings, shape.Secret{Fields: fields}); !errors.Is(err, ErrUnsuitable) {
			t.Errorf("%v = %v", fields, err)
		}
	}
}

// TestPostgresOtherServer has an admin of another server than the application's. A
// proxy in front of the same one is no other.
func TestPostgresOtherServer(t *testing.T) {
	r := newSite(t).rotated("app")
	r.put("db", Fields{"url": text(r.URL(r.Roles[0], dbtest.Password) + "&schema=public&connection_limit=5")})
	check := func() error { return CheckPostgres(t.Context(), r.Store, r.Address, r.settings, r.declared) }
	if err := check(); err != nil {
		t.Errorf("with parameters of a driver: %v", err)
	}
	// Tests have only one server, so its answer is changed for one of the roles.
	r.admin(`CREATE SCHEMA fake; GRANT USAGE ON SCHEMA fake TO PUBLIC; CREATE FUNCTION fake.pg_postmaster_start_time() RETURNS timestamptz LANGUAGE sql AS 'SELECT now()';
		ALTER ROLE ` + r.Rotator + ` SET search_path = fake, pg_catalog`)
	if err := check(); !errors.Is(err, errServers) {
		t.Errorf("with two servers: %v", err)
	}
}

func TestReplaceLogin(t *testing.T) {
	for old, want := range map[string]string{
		"postgres://a:old@db.example.com:25060/quark?sslmode=require":                           "postgres://b:new@db.example.com:25060/quark?sslmode=require",
		"postgresql://a:p%40ss@one:5432,two:5432/q?target_session_attrs=primary&sslrootcert=/x": "postgresql://b:new@one:5432,two:5432/q?target_session_attrs=primary&sslrootcert=/x",
		"postgres://a:o@d@localhost/q?sslmode=disable&application_name=x@y":                     "postgres://b:new@localhost/q?sslmode=disable&application_name=x@y",
		"postgres://db.example.com/q":                                                           "",
		"postgres://a:old@db.example.com/q?user=c":                                              "",
		"postgres://a:old@db.example.com/q?password=c":                                          "",
		"mysql://a:old@db.example.com/q":                                                        "",
		"host=db user=a password=old":                                                           "",
	} {
		got, err := replaceLogin(text(old), "b", "new")
		if string(got.Reveal()) != want || (err == nil) != (want != "") {
			t.Errorf("%s became %s, %v; want %q", old, got.Reveal(), err, want)
		}
	}
}

// TestConnConfig checks that Fob never sends a login to a machine that it has not
// recognized, even where the application does.
func TestConnConfig(t *testing.T) {
	for query, strict := range map[string]bool{"": true, "?sslmode=require": true, "?sslmode=prefer&sslrootcert=/on/another/machine": true, "?sslmode=verify-full": true, "?sslmode=disable": false} {
		cfg, err := connConfig(text("postgres://a:old@db.example.com/q"+query), nil)
		if !strict {
			if err == nil || strings.Contains(err.Error(), "old") {
				t.Errorf("%s = %v", query, err)
			}
			continue
		}
		if err != nil || cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName != "db.example.com" || len(cfg.Fallbacks) != 0 {
			t.Errorf("%s = %+v, %v", query, cfg, err)
		}
	}
	if _, err := connConfig(text("postgres://a:old@db.example.com/q"), []byte("no certificate")); err == nil {
		t.Error("an authority that is none was accepted")
	}
	file, _ := tlstest.Write(t, t.TempDir())
	authority, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err := connConfig(text("postgres://a:old@db.example.com/q"), authority); err != nil || cfg.TLSConfig.RootCAs == nil {
		t.Errorf("with an authority: %v", err)
	}
	if os.Getenv(db.DatabaseURLEnv) == "" {
		return
	}
	// One that was paused has no connection left afterwards.
	r := newSite(t).rotated("app")
	j := Job{Settings: r.settings, Old: r.version(0), Admin: Fields{"url": text(r.URL(r.Rotator, dbtest.Password))}}
	if err := (postgres{func(context.Context, string, time.Duration, bool) {}}).asAdmin(t.Context(), j, func(conn *pgx.Conn) error {
		for _, name := range []string{"idle_session_timeout", "statement_timeout"} {
			var got string
			if err := conn.QueryRow(t.Context(), `SELECT current_setting($1)`, name).Scan(&got); err != nil || got != adminTimeout {
				t.Errorf("%s = %s, %v", name, got, err)
			}
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}
