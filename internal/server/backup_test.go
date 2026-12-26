package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

// storage is a bucket that counts what it gets.
type storage struct {
	*httptest.Server
	puts   atomic.Int64
	refuse atomic.Bool
}

// withBackups makes the servers back up to a bucket of that name, with those
// credentials.
func (s *site) withBackups(t *testing.T, name, keyID, secretKey string) *storage {
	t.Helper()
	st := new(storage)
	st.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if st.refuse.Load() {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, "<Error><Code>canary-storage-answer</Code><Message>canary-storage-answer %s</Message></Error>", r.URL)
			return
		}
		st.puts.Add(1)
	}))
	t.Cleanup(st.Close)
	declared := shape.Shape{Environments: map[string]shape.Environment{"main": {}}, Secrets: map[string]shape.Secret{
		"backup": {Fields: map[string]shape.Type{"access_key_id": shape.String, "secret_access_key": shape.String}},
	}}
	if _, err := s.store.ApplyShape(t.Context(), "fob", declared.Normalize(), "", true); err != nil {
		t.Fatal(err)
	}
	fields := map[string]redact.Value{"access_key_id": redact.New([]byte(keyID)), "secret_access_key": redact.New([]byte(secretKey))}
	if _, err := s.store.Put(t.Context(), store.Address{Project: "fob", Secret: "backup", Environment: "main"}, fields, time.Time{}, store.AnyVersion); err != nil {
		t.Fatal(err)
	}
	public, _, err := backup.NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.RecoveryRecipients = []string{public}
	s.cfg.Backup.Bucket = &config.Bucket{Endpoint: st.URL, Name: name, Secret: "fob/backup/main"}
	return st
}

func (s *site) makeBackupDue(t *testing.T) {
	t.Helper()
	if _, err := s.pool.Exec(t.Context(), `UPDATE jobs SET ran_at = now() - interval '61 minutes', leased_until = 'epoch' WHERE name = 'backup'`); err != nil {
		t.Fatal(err)
	}
}

func TestOneServerBacksUp(t *testing.T) {
	site := newSite(t)
	bucket := site.withBackups(t, "backups", "id", "key")
	servers := []*running{site.start(t), site.start(t), site.start(t)}
	uploads := func() (n int) {
		for _, s := range servers {
			n += strings.Count(s.log.String(), `"msg":"uploaded a backup"`)
		}
		return n
	}
	eventually(t, "a backup", func() bool { return uploads() > 0 })
	servers = append(servers, site.start(t)) // finds nothing to do
	for _, s := range servers {
		if err := s.stop(); err != nil {
			t.Fatal(err)
		}
	}
	if uploads() != 1 || bucket.puts.Load() != 1 {
		t.Errorf("%d uploads logged and %d made, want one", uploads(), bucket.puts.Load())
	}
}

func TestBackupTriesAgain(t *testing.T) {
	site := newSite(t)
	bucket := site.withBackups(t, "backups", "id", "key")
	bucket.refuse.Store(true)
	s := site.start(t)
	eventually(t, "the failure", func() bool {
		return strings.Contains(s.log.String(), `"msg":"the backup failed and will be tried again","error_type":"storage"`)
	})
	bucket.refuse.Store(false)
	eventually(t, "the lease to be given up", func() bool {
		var soon bool
		if err := site.pool.QueryRow(t.Context(), `SELECT leased_until < now() + interval '6 minutes' FROM jobs WHERE name = 'backup'`).Scan(&soon); err != nil {
			t.Fatal(err)
		}
		return soon
	})
	if _, err := site.pool.Exec(t.Context(), `UPDATE jobs SET leased_until = now() WHERE name = 'backup'`); err != nil {
		t.Fatal(err)
	}
	other := site.start(t)
	eventually(t, "another server to make it", func() bool { return strings.Contains(other.log.String(), "uploaded a backup") })
}
