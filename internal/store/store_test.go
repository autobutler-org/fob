package store_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"strconv"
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

var (
	dev  = store.Address{Project: "quark", Secret: "db", Environment: "dev"}
	prod = store.Address{Project: "quark", Secret: "db", Environment: "prod"}
)

func newRoot(t testing.TB) envelope.RootKey {
	t.Helper()
	root, err := envelope.CreateRootKey(filepath.Join(t.TempDir(), "root.key"))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// newStore returns an initialized store, its root key, and the database URL
// and pool, for opening more servers on it.
func newStore(t testing.TB) (*store.Store, envelope.RootKey, string, *pgxpool.Pool) {
	t.Helper()
	databaseURL, root := dbtest.Migrated(t), newRoot(t)
	pool := dbtest.OpenPool(t, databaseURL)
	if created, err := store.Init(t.Context(), pool, root); err != nil || !created {
		t.Fatalf("Init = %v, %v", created, err)
	}
	s := openStore(t, databaseURL, root)
	declare(t, s, "quark", "db", "other", "new", "delete", "destroy", "meta")
	declare(t, s, "larder", "db")
	return s, root, databaseURL, pool
}

// declare registers secrets in dev and prod that have every field the tests
// use.
func declare(t testing.TB, s *store.Store, project string, secrets ...string) {
	t.Helper()
	d := shape.Shape{Environments: map[string]shape.Environment{"dev": {}, "prod": {}}, Secrets: map[string]shape.Secret{}}
	for _, name := range secrets {
		d.Secrets[name] = shape.Secret{Fields: map[string]shape.Type{"value": shape.String, "username": shape.String, "password": shape.String, "a": shape.String, "marker_field_4821": shape.String}}
	}
	if _, err := s.ApplyShape(t.Context(), project, d, "", true); err != nil {
		t.Fatal(err)
	}
}

// openStore opens a server of its own on databaseURL.
func openStore(t testing.TB, databaseURL string, roots ...envelope.RootKey) *store.Store {
	t.Helper()
	s, err := store.Open(t.Context(), dbtest.OpenPool(t, databaseURL), roots...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func one(value string) map[string]redact.Value {
	return map[string]redact.Value{"value": redact.New([]byte(value))}
}

func put(t *testing.T, s *store.Store, a store.Address, value string) int64 {
	t.Helper()
	n, err := s.Put(t.Context(), a, one(value), time.Time{}, store.AnyVersion)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func reveal(v store.Version) string { return string(v.Fields["value"].Reveal()) }

func exec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func TestTwoServersShareOneStore(t *testing.T) {
	a, root, databaseURL, _ := newStore(t)
	b := openStore(t, databaseURL, root)
	fields := map[string]redact.Value{"username": redact.New([]byte("u")), "password": redact.New([]byte("p<&>\n\u2028é"))}
	if n, err := a.Put(t.Context(), prod, fields, time.Time{}, 0); err != nil || n != 1 {
		t.Fatalf("Put = %d, %v", n, err)
	}
	got, err := b.Get(t.Context(), prod)
	if err != nil {
		t.Fatal(err)
	}
	if got.Number != 1 || got.State != "current" || len(got.Fields) != 2 || string(got.Fields["password"].Reveal()) != "p<&>\n\u2028é" {
		t.Fatalf("the other server read version %d, %s, %d fields", got.Number, got.State, len(got.Fields))
	}
	put(t, b, prod, "second")
	if got, err = a.Get(t.Context(), prod); err != nil || got.Number != 2 || reveal(got) != "second" {
		t.Fatalf("Get after the other server wrote = version %d, %v", got.Number, err)
	}
	if got, err = a.GetVersion(t.Context(), prod, 1); err != nil || got.State != "previous" {
		t.Fatalf("version 1 = %s, %v; want previous", got.State, err)
	}
}

func TestNotFoundAndInvalid(t *testing.T) {
	s, _, _, _ := newStore(t)
	ctx := t.Context()
	if _, err := s.Get(ctx, prod); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Get of nothing = %v", err)
	}
	if _, err := s.SetMetadata(ctx, prod, nil, store.AnyVersion); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("SetMetadata of nothing = %v", err)
	}
	put(t, s, prod, "x")
	if _, err := s.GetVersion(ctx, prod, 2); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetVersion 2 = %v", err)
	}
	if _, err := s.GetVersion(ctx, prod, 0); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("GetVersion 0 = %v", err)
	}
	for _, bad := range []store.Address{{}, {"a/b", "c", "d"}, {"a", "b#c", "d"}, {"a", "b", "PROD"}, {"a", "b\n", "d"}, {"a", strings.Repeat("b", 64), "d"}} {
		if _, err := s.Put(ctx, bad, one("x"), time.Time{}, store.AnyVersion); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("Put %q = %v, want ErrInvalid", bad, err)
		}
	}
	const marker = "marker-value"
	for name, fields := range map[string]map[string]redact.Value{
		"no fields": {},
		"bad name":  {"a b": redact.New([]byte(marker))},
		"not UTF-8": {"a": redact.New([]byte(marker + "\xff"))},
		"too large": {"a": redact.New([]byte(marker + strings.Repeat("x", store.MaxVersionSize)))},
	} {
		_, err := s.Put(ctx, prod, fields, time.Time{}, store.AnyVersion)
		if !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		} else if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the error quotes the value: %v", name, err)
		}
	}
	if _, err := s.Put(ctx, dev, map[string]redact.Value{"a": redact.New(bytes.Repeat([]byte("x"), store.MaxVersionSize-1))}, time.Time{}, 0); err != nil {
		t.Errorf("a version of exactly the largest size: %v", err)
	}
}

func TestMetadata(t *testing.T) {
	s, _, _, _ := newStore(t)
	ctx := t.Context()
	put(t, s, prod, "x")
	if m, rev, err := s.Metadata(ctx, prod); err != nil || rev != 0 || len(m) != 0 {
		t.Fatalf("before any = %v, %d, %v", m, rev, err)
	}
	want := map[string]string{"owner": "platform", "expires_at": "2027-01-01"}
	if rev, err := s.SetMetadata(ctx, prod, want, 0); err != nil || rev != 1 {
		t.Fatalf("SetMetadata = %d, %v", rev, err)
	}
	if m, rev, err := s.Metadata(ctx, prod); err != nil || rev != 1 || !maps.Equal(m, want) {
		t.Fatalf("Metadata = %v, %d, %v", m, rev, err)
	}
	if _, err := s.SetMetadata(ctx, prod, want, 0); !errors.Is(err, store.ErrConflict) {
		t.Errorf("a stale revision = %v, want ErrConflict", err)
	}
}

// Rows are copied within the database, as someone who can edit it but holds no
// key would do.
func TestMovedCiphertextDoesNotOpen(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	other := store.Address{Project: "quark", Secret: "other", Environment: "prod"}
	project := store.Address{Project: "larder", Secret: "db", Environment: "prod"}
	for _, a := range []store.Address{dev, prod, other, project} {
		put(t, s, a, "first")
		put(t, s, a, "second")
		if _, err := s.SetMetadata(ctx, a, map[string]string{"owner": "x"}, 0); err != nil {
			t.Fatal(err)
		}
	}
	for name, from := range map[string]store.Address{"environment": dev, "secret": other, "project": project} {
		t.Run(name, func(t *testing.T) {
			exec(t, pool, `UPDATE secret_versions t SET wrapped_key = f.wrapped_key, fields = f.fields FROM secret_versions f
				WHERE (t.project, t.secret, t.environment, t.version) = ($1, $2, $3, 2)
				  AND (f.project, f.secret, f.environment, f.version) = ($4, $5, $6, 2)`,
				prod.Project, prod.Secret, prod.Environment, from.Project, from.Secret, from.Environment)
			if v, err := s.Get(ctx, prod); !errors.Is(err, envelope.ErrOpen) || v.Fields != nil {
				t.Errorf("Get = %v, want ErrOpen and no fields", err)
			}
			exec(t, pool, `UPDATE secrets t SET metadata = f.metadata FROM secrets f
				WHERE (t.project, t.secret, t.environment) = ($1, $2, $3) AND (f.project, f.secret, f.environment) = ($4, $5, $6)`,
				prod.Project, prod.Secret, prod.Environment, from.Project, from.Secret, from.Environment)
			if m, _, err := s.Metadata(ctx, prod); !errors.Is(err, envelope.ErrOpen) || m != nil {
				t.Errorf("Metadata = %v, want ErrOpen and none", err)
			}
		})
	}
	t.Run("version", func(t *testing.T) {
		exec(t, pool, `UPDATE secret_versions t SET wrapped_key = f.wrapped_key, fields = f.fields FROM secret_versions f
			WHERE t.environment = 'dev' AND t.version = 2 AND f.environment = 'dev' AND f.version = 1`)
		if _, err := s.Get(ctx, dev); !errors.Is(err, envelope.ErrOpen) {
			t.Errorf("Get = %v, want ErrOpen", err)
		}
	})
	t.Run("metadata revision", func(t *testing.T) {
		exec(t, pool, `UPDATE secrets SET metadata_revision = 2 WHERE environment = 'dev'`)
		if _, _, err := s.Metadata(ctx, dev); !errors.Is(err, envelope.ErrOpen) {
			t.Errorf("Metadata = %v, want ErrOpen", err)
		}
	})
}

func TestFlippedBytesDoNotOpen(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	put(t, s, prod, "plain")
	if _, err := s.SetMetadata(ctx, prod, map[string]string{"owner": "x"}, 0); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ table, column string }{
		{"secret_versions", "fields"},
		{"secret_versions", "wrapped_key"},
		{"secrets", "metadata"},
		{"store", "wrapped_kek"},
	} {
		var original []byte
		if err := pool.QueryRow(ctx, fmt.Sprintf(`SELECT %s FROM %s`, c.column, c.table)).Scan(&original); err != nil {
			t.Fatal(err)
		}
		update := fmt.Sprintf(`UPDATE %s SET %s = $1`, c.table, c.column)
		for i := range original {
			flipped := bytes.Clone(original)
			flipped[i] ^= 0x80
			exec(t, pool, update, flipped)
			var err error
			if c.column == "metadata" {
				_, _, err = s.Metadata(ctx, prod)
			} else {
				_, err = s.Get(ctx, prod)
			}
			if !errors.Is(err, envelope.ErrOpen) {
				t.Errorf("%s.%s byte %d flipped: %v, want ErrOpen", c.table, c.column, i, err)
			}
		}
		exec(t, pool, update, original)
	}
	if v, err := s.Get(ctx, prod); err != nil || reveal(v) != "plain" {
		t.Fatalf("restored: %v", err)
	}
}

// recorder keeps every byte a server sends to Postgres. What never crosses
// that connection cannot be in a table, the write-ahead log or a server log.
type recorder struct {
	mu   sync.Mutex
	sent bytes.Buffer
}

type recordedConn struct {
	net.Conn
	r *recorder
}

func (c recordedConn) Write(b []byte) (int, error) {
	c.r.mu.Lock()
	c.r.sent.Write(b)
	c.r.mu.Unlock()
	return c.Conn.Write(b)
}

func TestPostgresNeverSeesPlaintext(t *testing.T) {
	_, root, databaseURL, pool := newStore(t)
	ctx := t.Context()
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	var r recorder
	cfg.ConnConfig.TLSConfig = nil
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		return recordedConn{conn, &r}, err
	}
	recorded, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer recorded.Close()
	newer := newRoot(t)
	s, err := store.Open(ctx, recorded, root, newer)
	if err != nil {
		t.Fatal(err)
	}
	markers := []string{"marker-value-4821", "marker_field_4821", "marker_key_4821", "marker-meta-4821", "marker-about-4821", string(root.Key.Reveal()), string(newer.Key.Reveal())}
	if _, err := s.Put(ctx, prod, map[string]redact.Value{markers[1]: redact.New([]byte(markers[0]))}, time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetMetadata(ctx, prod, map[string]string{markers[2]: markers[3]}, 0); err != nil {
		t.Fatal(err)
	}
	about := shape.Shape{Environments: map[string]shape.Environment{"dev": {}}, Secrets: map[string]shape.Secret{"about": {About: markers[4]}}}
	if _, err := s.ApplyShape(ctx, "about", about.Normalize(), "", false); err != nil {
		t.Fatal(err)
	}
	markers = append(markers, "marker-rotator-4821", "marker-settings-4821")
	if _, err := s.StartRotation(ctx, nil, prod, 0, "marker-rotator-4821", []byte(`"marker-settings-4821"`)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateKEK(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reroot(ctx, newer.ID); err != nil {
		t.Fatal(err)
	}
	entry := store.Operator("read")
	entry.Claimed = "marker claimed 4821"
	entry.Subject, entry.Role, entry.Secret = "", "x", "Marker-not-a-name-4821"
	markers = append(markers, entry.Claimed, entry.Secret)
	if err := s.Do(ctx, entry, func(s *store.Store) error { _, err := s.Get(ctx, prod); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.SealAudit(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}

	var dump strings.Builder
	for _, table := range []string{"store", "secrets", "secret_versions", "sessions", "accounts", "login_limits", "shapes", "previews", "secret_reads", "jobs", "audit_entries", "audit_seals", "audit_state", "alerts", "servers", "schema_support", "rotations", "schema_migrations"} {
		rows, err := pool.Query(ctx, `SELECT t::text FROM `+table+` t`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var row string
			if err := rows.Scan(&row); err != nil {
				t.Fatal(err)
			}
			dump.WriteString(row + "\n")
		}
		if rows.Err() != nil {
			t.Fatal(rows.Err())
		}
	}
	var tables int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()`).Scan(&tables); err != nil || tables != 18 {
		t.Errorf("%d tables (%v), but this test dumps 18: add the new one", tables, err)
	}
	sent := r.sent.String()
	if !strings.Contains(sent, "quark") || !strings.Contains(dump.String(), "quark") {
		t.Fatal("the project name is missing, so this test is not looking at the right thing")
	}
	for _, where := range []struct{ name, content string }{{"the dump", dump.String()}, {"the connection", sent}} {
		for i, m := range markers {
			for _, form := range []string{m, hex.EncodeToString([]byte(m)), base64.StdEncoding.EncodeToString([]byte(m))} {
				if strings.Contains(where.content, form) {
					t.Errorf("%s contains marker %d", where.name, i)
				}
			}
		}
	}
}

func TestConcurrentWrites(t *testing.T) {
	a, root, databaseURL, pool := newStore(t)
	servers := []*store.Store{a, openStore(t, databaseURL, root)}
	const perServer, workers = 20, 4

	t.Run("unconditional", func(t *testing.T) {
		var mu sync.Mutex
		written := map[int64]string{}
		var wg sync.WaitGroup
		for i, s := range servers {
			for w := range workers {
				wg.Go(func() {
					for n := range perServer {
						value := fmt.Sprintf("%d-%d-%d", i, w, n)
						number, err := s.Put(t.Context(), prod, one(value), time.Time{}, store.AnyVersion)
						if err != nil {
							t.Error(err)
							return
						}
						mu.Lock()
						if prior, taken := written[number]; taken {
							t.Errorf("version %d was given to both %s and %s", number, prior, value)
						}
						written[number] = value
						mu.Unlock()
					}
				})
			}
		}
		wg.Wait()
		total := int64(len(servers) * workers * perServer)
		for n := int64(1); n <= total; n++ {
			v, err := servers[n%2].GetVersion(t.Context(), prod, n)
			if err != nil || reveal(v) != written[n] {
				t.Fatalf("version %d lost or changed: %v", n, err)
			}
		}
		var current, latest int64
		if err := pool.QueryRow(t.Context(), `SELECT count(*), max(version) FROM secret_versions WHERE state = 'current'`).Scan(&current, &latest); err != nil {
			t.Fatal(err)
		}
		if current != 1 || latest != total {
			t.Errorf("%d current versions, the latest %d; want 1 and %d", current, latest, total)
		}
	})

	// Every increment reads, adds one, and retries on a conflict. A lost
	// update would leave the counter short.
	t.Run("compare and set", func(t *testing.T) {
		var wg sync.WaitGroup
		for _, s := range servers {
			for range workers {
				wg.Go(func() {
					for done := 0; done < perServer; {
						count, version := 0, int64(0)
						v, err := s.Get(t.Context(), dev)
						if err == nil {
							version = v.Number
							count, _ = strconv.Atoi(reveal(v))
						} else if !errors.Is(err, store.ErrNotFound) {
							t.Error(err)
							return
						}
						_, err = s.Put(t.Context(), dev, one(strconv.Itoa(count+1)), time.Time{}, version)
						switch {
						case err == nil:
							done++
						case !errors.Is(err, store.ErrConflict):
							t.Error(err)
							return
						}
					}
				})
			}
		}
		wg.Wait()
		want := len(servers) * workers * perServer
		if v, err := a.Get(t.Context(), dev); err != nil || reveal(v) != strconv.Itoa(want) || v.Number != int64(want) {
			t.Errorf("counter = %s at version %d (%v), want %d", reveal(v), v.Number, err, want)
		}
	})

	t.Run("one winner", func(t *testing.T) {
		contested := store.Address{Project: "quark", Secret: "new", Environment: "prod"}
		errs := make([]error, 8)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() { _, errs[i] = servers[i%2].Put(t.Context(), contested, one("x"), time.Time{}, 0) })
		}
		wg.Wait()
		won := 0
		for _, err := range errs {
			if err == nil {
				won++
			} else if !errors.Is(err, store.ErrConflict) {
				t.Errorf("loser got %v, want ErrConflict", err)
			}
		}
		if won != 1 {
			t.Errorf("%d writers won, want 1", won)
		}
	})
}
