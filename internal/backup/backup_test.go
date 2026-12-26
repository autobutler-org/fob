package backup_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

var known = store.Address{Project: "quark", Secret: "known-secret-name", Environment: "prod"}

const knownValue = "the-known-value"

func one(value string) map[string]redact.Value {
	return map[string]redact.Value{"value": redact.New([]byte(value))}
}

func put(t *testing.T, st *store.Store, a store.Address, fields map[string]redact.Value) {
	t.Helper()
	if _, err := st.Put(t.Context(), a, fields, time.Time{}, store.AnyVersion); err != nil {
		t.Fatal(err)
	}
}

// original is a store with something in every table.
type original struct {
	*store.Store
	pool        *pgxpool.Pool
	databaseURL string
	root        envelope.RootKey
	session     redact.Value
	setupCode   redact.Value
}

func newOriginal(t *testing.T) original {
	t.Helper()
	ctx, databaseURL := t.Context(), dbtest.Migrated(t)
	root, err := envelope.CreateRootKey(filepath.Join(t.TempDir(), "root.key"))
	if err != nil {
		t.Fatal(err)
	}
	pool := dbtest.OpenPool(t, databaseURL)
	if _, err := store.Init(ctx, pool, root); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, pool, root)
	if err != nil {
		t.Fatal(err)
	}
	two := map[string]shape.Type{"access_key_id": shape.String, "secret_access_key": shape.String}
	declared := shape.Shape{Environments: map[string]shape.Environment{"dev": {}, "prod": {}}, Secrets: map[string]shape.Secret{known.Secret: {}, "bucket": {Fields: two}}}
	if _, err := st.ApplyShape(ctx, known.Project, declared.Normalize(), "", true); err != nil {
		t.Fatal(err)
	}
	put(t, st, known, one("an-older-value"))
	put(t, st, known, one(knownValue))
	if _, err := st.SetMetadata(ctx, known, map[string]string{"note": "tab\there, \\. and a\nnew line"}, store.AnyVersion); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordRead(ctx, known, "dana"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreatePreview(ctx, known.Project, "preview-1", "dev", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	code, _, err := st.AddAccount(ctx, "dana")
	if err != nil {
		t.Fatal(err)
	}
	session, _, err := st.NewSession(ctx, "admin", "tester", "dev", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := st.Record(ctx, store.Operator("audit.read")); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			if err := st.SealAudit(ctx, 0, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	return original{st, pool, databaseURL, root, session, code}
}

func newKey(t *testing.T) *age.HybridIdentity {
	t.Helper()
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func write(t *testing.T, st *store.Store, keys ...*age.HybridIdentity) []byte {
	t.Helper()
	var recipients []age.Recipient
	for _, key := range keys {
		recipients = append(recipients, key.Recipient())
	}
	var out bytes.Buffer
	if _, err := backup.Write(t.Context(), st, recipients, &out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// restore loads raw into a new database and opens the store there.
func restore(t *testing.T, raw []byte, key age.Identity) (*store.Store, *pgxpool.Pool) {
	t.Helper()
	pool, path := dbtest.OpenPool(t, dbtest.URL(t)), filepath.Join(t.TempDir(), "root.key")
	if _, err := backup.Restore(t.Context(), pool, []age.Identity{key}, bytes.NewReader(raw), int64(len(raw)), path); err != nil {
		t.Fatal(err)
	}
	root, err := envelope.LoadRootKey(path, false)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.Context(), pool, root)
	if err != nil {
		t.Fatal(err)
	}
	return st, pool
}

func wantKnown(t *testing.T, st *store.Store) {
	t.Helper()
	got, err := st.Get(t.Context(), known)
	if err != nil || string(got.Fields["value"].Reveal()) != knownValue || got.Number != 2 {
		t.Errorf("the known secret = version %d, %v", got.Number, err)
	}
}

func TestRestoreWithEachKeyAlone(t *testing.T) {
	from, first, second := newOriginal(t), newKey(t), newKey(t)
	ctx, raw := t.Context(), write(t, from.Store, first, second)
	before, err := from.VerifyAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]age.Identity{"first": first, "second": second} {
		t.Run(name, func(t *testing.T) {
			st, pool := restore(t, raw, key)
			wantKnown(t, st)
			if old, err := st.GetVersion(ctx, known, 1); err != nil || string(old.Fields["value"].Reveal()) != "an-older-value" {
				t.Errorf("version 1: %v", err)
			}
			if metadata, _, err := st.Metadata(ctx, known); err != nil || metadata["note"] != "tab\there, \\. and a\nnew line" {
				t.Errorf("metadata = %q, %v", metadata, err)
			}

			if _, err := st.Authenticate(ctx, from.session); !errors.Is(err, store.ErrNoSession) {
				t.Errorf("a session from before = %v, want ErrNoSession", err)
			}
			// Someone who kept the rows cannot put them back either.
			if _, err := pool.Exec(ctx, `INSERT INTO sessions SELECT * FROM `+schemaOf(t, from.pool)+`.sessions`); err != nil {
				t.Fatal(err)
			}
			if _, err := st.Authenticate(ctx, from.session); !errors.Is(err, store.ErrNoSession) {
				t.Errorf("a session whose row was put back = %v, want ErrNoSession", err)
			}
			if _, _, err := st.Setup(ctx, "dana", from.setupCode, redact.New([]byte("hash"))); !errors.Is(err, store.ErrLogin) {
				t.Errorf("a setup code from before = %v, want ErrLogin", err)
			}

			after, err := st.VerifyAudit(ctx)
			if err != nil || after.Entries != before.Entries || after.Seals != before.Seals || after.Unsealed != before.Unsealed+1 {
				t.Errorf("the audit log = %+v, %v; want %+v and the entry of the restore", after, err, before)
			}
			if entries, err := st.AuditEntries(ctx, 1); err != nil || entries[0].Action != "backup.restore" {
				t.Errorf("the newest entry = %+v, %v", entries, err)
			}

			if paused, err := st.RotationPaused(ctx); err != nil || !paused {
				t.Errorf("rotation is not paused: %v", err)
			}
			for _, want := range []bool{true, false} {
				if resumed, err := st.ResumeRotation(ctx); err != nil || resumed != want {
					t.Errorf("ResumeRotation = %v, %v; want %v", resumed, err, want)
				}
			}
			if paused, err := st.RotationPaused(ctx); err != nil || paused {
				t.Errorf("rotation is still paused: %v", err)
			}

			// The copy is a store like any other.
			put(t, st, known, one("newer"))
			if due, err := st.ClaimBackup(ctx); err != nil || !due {
				t.Errorf("a restored store is not due for a backup: %v", err)
			}
		})
	}
	if paused, err := from.RotationPaused(ctx); err != nil || paused {
		t.Errorf("the original is paused: %v", err)
	}
}

func schemaOf(t *testing.T, pool *pgxpool.Pool) (name string) {
	t.Helper()
	if err := pool.QueryRow(t.Context(), `SELECT current_schema()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestRestoreRefuses(t *testing.T) {
	from, key := newOriginal(t), newKey(t)
	ctx, raw := t.Context(), write(t, from.Store, key)
	changed := bytes.Clone(raw)
	changed[len(raw)/2] ^= 1
	tests := []struct {
		name  string
		raw   []byte
		key   age.Identity
		setup string // run in the database first
		want  string
	}{
		{"a database in use", raw, key, `CREATE TABLE anything ()`, "not empty"},
		{"another key", raw, newKey(t), "", "does not open this backup"},
		{"a file cut short", raw[:len(raw)-100], key, "", "not a whole backup"},
		{"a changed file", changed, key, "", ""},
		{"no file", nil, key, "", "not a whole backup"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pool, path := dbtest.OpenPool(t, dbtest.URL(t)), filepath.Join(t.TempDir(), "root.key")
			if tt.setup != "" {
				if _, err := pool.Exec(ctx, tt.setup); err != nil {
					t.Fatal(err)
				}
			}
			before := relations(t, pool)
			_, err := backup.Restore(ctx, pool, []age.Identity{tt.key}, bytes.NewReader(tt.raw), int64(len(tt.raw)), path)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to say %q", err, tt.want)
			}
			if after := relations(t, pool); after != before {
				t.Errorf("it left %d relations where there were %d", after, before)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("it left a root key file: %v", err)
			}
		})
	}
	t.Run("a migrated database", func(t *testing.T) {
		pool := dbtest.OpenPool(t, dbtest.Migrated(t))
		if _, err := backup.Restore(ctx, pool, []age.Identity{key}, bytes.NewReader(raw), int64(len(raw)), filepath.Join(t.TempDir(), "root.key")); !errors.Is(err, db.ErrNotEmpty) {
			t.Errorf("err = %v, want ErrNotEmpty", err)
		}
	})
	t.Run("a root key file with another key", func(t *testing.T) {
		pool, path := dbtest.OpenPool(t, dbtest.URL(t)), filepath.Join(t.TempDir(), "root.key")
		other, err := envelope.CreateRootKey(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = backup.Restore(ctx, pool, []age.Identity{key}, bytes.NewReader(raw), int64(len(raw)), path)
		if err == nil || !strings.Contains(err.Error(), "another root key") || relations(t, pool) != 0 {
			t.Errorf("err = %v, with %d relations", err, relations(t, pool))
		}
		if kept, err := envelope.LoadRootKey(path, false); err != nil || kept.ID != other.ID {
			t.Errorf("the other key was not kept: %v", err)
		}
	})
	t.Run("a root key file with the same key", func(t *testing.T) {
		pool, path := dbtest.OpenPool(t, dbtest.URL(t)), filepath.Join(t.TempDir(), "root.key")
		if err := os.WriteFile(path, from.root.Key.Reveal(), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := backup.Restore(ctx, pool, []age.Identity{key}, bytes.NewReader(raw), int64(len(raw)), path); err != nil {
			t.Error(err)
		}
	})
}

func relations(t *testing.T, pool *pgxpool.Pool) (n int) {
	t.Helper()
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_class WHERE relnamespace = current_schema()::regnamespace`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestAgeTool opens a backup with the standard tool, which is a go tool of this
// module, or the program in FOB_AGE where there is no go.
func TestAgeTool(t *testing.T) {
	from, key := newOriginal(t), newKey(t)
	raw := write(t, from.Store, newKey(t), key)
	for _, name := range []string{known.Secret, known.Project, "dana", "secret_versions", "root.key", knownValue} {
		if bytes.Contains(raw, []byte(name)) {
			t.Errorf("the backup has %q in the clear", name)
		}
	}
	dir := t.TempDir()
	identity, sealed, opened := filepath.Join(dir, "recovery.txt"), filepath.Join(dir, "backup.age"), filepath.Join(dir, "backup.zip")
	if err := errors.Join(os.WriteFile(identity, []byte(key.String()+"\n"), 0o600), os.WriteFile(sealed, raw, 0o600)); err != nil {
		t.Fatal(err)
	}
	tool := []string{"go", "tool", "age"}
	if path := os.Getenv("FOB_AGE"); path != "" {
		tool = []string{path}
	}
	cmd := exec.CommandContext(t.Context(), tool[0], append(tool[1:], "-d", "-i", identity, "-o", opened, sealed)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("age: %v\n%s", err, out)
	}
	archive, err := zip.OpenReader(opened)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	content := map[string]string{}
	for _, f := range archive.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		content[f.Name] = string(raw)
	}
	if content["root.key"] != string(from.root.Key.Reveal()) {
		t.Error("root.key is not the root key")
	}
	if table := content["tables/secrets.copy"]; !strings.HasPrefix(table, "project\tsecret\tenvironment\t") || !strings.Contains(table, known.Secret) {
		t.Errorf("tables/secrets.copy = %q", table)
	}
	for _, gone := range []string{"sessions", "login_limits", "jobs"} {
		if _, ok := content["tables/"+gone+".copy"]; ok {
			t.Errorf("%s is in the backup", gone)
		}
	}
	if strings.Contains(fmt.Sprint(content), knownValue) {
		t.Error("a value is not encrypted under the root key inside the backup")
	}
}

// TestBackupWhileOthersWrite takes backups while two servers write, seal and
// change keys, and checks that each restores to one moment.
func TestBackupWhileOthersWrite(t *testing.T) {
	from, key := newOriginal(t), newKey(t)
	ctx, cancel := context.WithCancel(t.Context())
	var running sync.WaitGroup
	loop := func(what string, f func(st *store.Store, i int) error) {
		st, err := store.Open(ctx, dbtest.OpenPool(t, from.databaseURL), from.root)
		if err != nil {
			t.Fatal(err)
		}
		running.Go(func() {
			for i := 0; ctx.Err() == nil; i++ {
				if err := f(st, i); err != nil && ctx.Err() == nil {
					t.Errorf("%s: %v", what, err)
					return
				}
			}
		})
	}
	for server := range 2 {
		loop("write", func(st *store.Store, i int) error {
			entry := store.Operator("write")
			return st.Do(ctx, entry, func(st *store.Store) (err error) {
				a := known
				a.Environment = []string{"dev", "prod"}[(i+server)%2]
				entry.Project, entry.Secret, entry.Environment = a.Project, a.Secret, a.Environment
				entry.Version, err = st.Put(ctx, a, one("value "+strconv.Itoa(i)), time.Time{}, store.AnyVersion)
				return err
			})
		})
	}
	loop("seal", func(st *store.Store, _ int) error { return st.SealAudit(ctx, 0, 0) })
	loop("rotate", func(st *store.Store, _ int) error { _, err := st.RotateKEK(ctx); return err })

	var backups [][]byte
	for range 5 {
		backups = append(backups, write(t, from.Store, key))
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	running.Wait()

	total := 0
	for i, raw := range backups {
		st, pool := restore(t, raw, key)
		if _, err := st.VerifyAudit(t.Context()); err != nil {
			t.Errorf("backup %d: %v", i, err)
		}
		versions := 0
		for _, env := range []string{"dev", "prod"} {
			a := known
			a.Environment = env
			var latest int64
			if err := pool.QueryRow(t.Context(), `SELECT coalesce(max(latest_version), 0) FROM secrets WHERE secret = $1 AND environment = $2`, a.Secret, env).Scan(&latest); err != nil {
				t.Fatal(err)
			}
			for n := int64(1); n <= latest; n++ {
				if _, err := st.GetVersion(t.Context(), a, n); err != nil {
					t.Errorf("backup %d: %v", i, err)
				}
				versions++
			}
		}
		// Each write and its entry are one transaction.
		var written, entries int
		if err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM secret_versions) - 2, (SELECT count(*) FROM audit_entries WHERE action = 'write')`).Scan(&written, &entries); err != nil {
			t.Fatal(err)
		}
		if written != entries {
			t.Errorf("backup %d has %d writes and %d entries of them", i, written, entries)
		}
		total = versions
	}
	if total < 10 {
		t.Errorf("only %d versions, so nothing was written meanwhile", total)
	}
}

// oldestFixture is the schema version of the first release that has a fixture.
const oldestFixture = 6

// TestRestoreOfEarlierReleases restores one backup for each schema version from
// testdata. A new migration needs a new one: `make test/backup-fixture` writes it
// with the code of the release that has that version.
func TestRestoreOfEarlierReleases(t *testing.T) {
	entries, err := os.ReadDir("../db/migrations")
	if err != nil {
		t.Fatal(err)
	}
	fixture := func(version int) string { return filepath.Join("testdata", fmt.Sprintf("schema-%d.age", version)) }
	raw, err := os.ReadFile("testdata/recovery.txt")
	if err != nil {
		t.Fatal(err)
	}
	identities, err := age.ParseIdentities(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	key, ok := identities[0].(*age.HybridIdentity)
	if !ok {
		t.Fatal("testdata/recovery.txt has another kind of key")
	}
	if os.Getenv("UPDATE_BACKUP_FIXTURE") != "" {
		if err := os.WriteFile(fixture(len(entries)), write(t, newOriginal(t).Store, key), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for version := oldestFixture; version <= len(entries); version++ {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			raw, err := os.ReadFile(fixture(version))
			if err != nil {
				t.Fatalf("%v: run `make test/backup-fixture`, and commit the file", err)
			}
			st, pool := restore(t, raw, key)
			wantKnown(t, st)
			if err := db.CheckSchema(t.Context(), pool); err != nil {
				t.Error(err)
			}
			if _, err := st.VerifyAudit(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
}

// storageServer is an S3 bucket that keeps what it gets.
type storageServer struct {
	*httptest.Server
	mu      sync.Mutex
	status  int
	objects map[string][]byte
	auth    string
}

func newStorage(t *testing.T) *storageServer {
	t.Helper()
	s := &storageServer{status: 200, objects: map[string][]byte{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		if err != nil || r.Method != http.MethodPut || r.ContentLength != int64(len(body)) || r.Header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sum[:]) {
			t.Errorf("%s %s with %d of %d bytes: %v", r.Method, r.URL, len(body), r.ContentLength, err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.auth = r.Header.Get("Authorization")
		if s.status != 200 {
			w.WriteHeader(s.status)
			fmt.Fprintf(w, "<Error><Code>AccessDenied</Code><Resource>%s</Resource></Error>", r.URL.Path)
			return
		}
		s.objects[r.URL.Path] = body
	}))
	t.Cleanup(s.Close)
	return s
}

func TestUpload(t *testing.T) {
	from, key, storage := newOriginal(t), newKey(t), newStorage(t)
	ctx := t.Context()
	bucket := backup.Bucket{Endpoint: storage.URL, Name: "backups", Region: "us-east-1", Secret: store.Address{Project: "quark", Secret: "bucket", Environment: "prod"}}
	var outcomes []bool
	upload := func(allow error) (backup.Uploaded, error) {
		return backup.Upload(ctx, from.Store, []age.Recipient{key.Recipient()}, bucket, func(context.Context) error { return allow }, func(_ context.Context, _ time.Duration, ok bool) { outcomes = append(outcomes, ok) })
	}
	if _, err := upload(nil); !errors.Is(err, backup.ErrNoCredentials) {
		t.Errorf("without credentials = %v", err)
	}
	put(t, from.Store, bucket.Secret, map[string]redact.Value{"access_key_id": redact.New([]byte("m4rker-id"))})
	if _, err := upload(nil); !errors.Is(err, backup.ErrNoCredentials) {
		t.Errorf("without a secret key = %v", err)
	}
	put(t, from.Store, bucket.Secret, map[string]redact.Value{"access_key_id": redact.New([]byte("m4rker-id")), "secret_access_key": redact.New([]byte("m4rker-key"))})
	refusal := errors.New("not now")
	if _, err := upload(refusal); !errors.Is(err, refusal) || len(storage.objects) != 0 || len(outcomes) != 0 {
		t.Errorf("a backup that was not allowed = %v, and %d left", err, len(storage.objects))
	}
	storage.status = 403
	if _, err := upload(nil); !errors.Is(err, backup.ErrStorage) || !strings.Contains(err.Error(), "403 AccessDenied") || strings.Contains(err.Error(), "m4rker") {
		t.Errorf("a refused upload = %v", err)
	}
	if at, err := from.LastBackup(ctx); err != nil || !at.IsZero() {
		t.Errorf("LastBackup before the first = %v, %v", at, err)
	}
	storage.status = 200
	done, err := upload(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(outcomes, []bool{false, true}) {
		t.Errorf("outcomes = %v", outcomes)
	}
	if !regexp.MustCompile(`^fob-\d{8}T\d{6}Z-[a-z2-7]{8}\.age$`).MatchString(done.Name) {
		t.Errorf("name = %s", done.Name)
	}
	if at, err := from.LastBackup(ctx); err != nil || !at.Equal(done.Taken) || time.Since(at).Abs() > time.Minute {
		t.Errorf("LastBackup = %v, %v; want %v", at, err, done.Taken)
	}
	if due, err := from.ClaimBackup(ctx); err != nil || due {
		t.Errorf("another backup is due at once: %v", err)
	}
	if !strings.Contains(storage.auth, "Credential=m4rker-id/") || strings.Contains(storage.auth, "m4rker-key") {
		t.Errorf("Authorization = %s", storage.auth)
	}
	raw := storage.objects["/backups/"+done.Name]
	if int64(len(raw)) != done.Size {
		t.Fatalf("stored %d bytes of %d", len(raw), done.Size)
	}
	st, _ := restore(t, raw, key)
	wantKnown(t, st)
}
