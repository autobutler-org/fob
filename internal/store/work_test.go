package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// claim gets the lease on work that must be free.
func claim(t *testing.T, s *store.Store, work string) store.Lease {
	t.Helper()
	l, ok, err := s.Claim(t.Context(), work, 0, time.Hour)
	if err != nil || !ok {
		t.Fatalf("Claim(%s) = %v, %v", work, ok, err)
	}
	return l
}

func endLease(t *testing.T, pool *pgxpool.Pool, work string) {
	t.Helper()
	exec(t, pool, `UPDATE jobs SET leased_until = now() WHERE name = $1`, work)
}

func TestOneServerClaimsWork(t *testing.T) {
	first, root, databaseURL, pool := newStore(t)
	servers := []*store.Store{first, openStore(t, databaseURL, root), openStore(t, databaseURL, root)}
	for _, work := range store.WorkKinds() {
		var lease store.Lease
		want := func(n int64, when string) {
			t.Helper()
			var got atomic.Int64
			var running sync.WaitGroup
			var mu sync.Mutex
			for _, s := range servers {
				running.Go(func() {
					l, ok, err := s.Claim(t.Context(), work, time.Hour, 30*time.Minute)
					if err != nil {
						t.Error(err)
					}
					if ok {
						got.Add(1)
						mu.Lock()
						defer mu.Unlock()
						lease = l
					}
				})
			}
			running.Wait()
			if got.Load() != n {
				t.Errorf("%s %s: %d servers claimed it, want %d", work, when, got.Load(), n)
			}
		}
		want(1, "at first")
		want(0, "while it is done")
		endLease(t, pool, work)
		want(1, "after the lease of a server that died")
		if err := first.Finish(t.Context(), lease, lease.At); err != nil {
			t.Fatal(err)
		}
		want(0, "after it was done")
		exec(t, pool, `UPDATE jobs SET ran_at = now() - interval '1 hour' WHERE name = $1`, work)
		want(1, "when it is due again")
		if err := first.Postpone(t.Context(), lease, time.Hour); err != nil {
			t.Fatal(err)
		}
		want(0, "after a failure")
		endLease(t, pool, work)
		want(1, "when the wait is over")
		if err := first.Postpone(t.Context(), lease, 0); err != nil {
			t.Fatal(err)
		}
		want(1, "after a server that stopped")
	}
	last, now, err := first.WorkTimes(t.Context())
	if err != nil || len(last) != len(store.WorkKinds()) || now.Sub(last[store.WorkAlerts]).Round(time.Minute) != time.Hour {
		t.Errorf("WorkTimes = %v, %v, %v", last, now, err)
	}
}

// TestPausedServerSavesNothing goes through everything that is saved under a
// lease, by a server that slept past the end of its own.
func TestPausedServerSavesNothing(t *testing.T) {
	paused, root, databaseURL, pool := newStore(t)
	other, ctx := openStore(t, databaseURL, root), t.Context()
	apply(t, paused, teamShape, true)
	putNow(t, paused, app("token", "dev"), "value", "same")
	putNow(t, paused, app("token", "prod"), "value", "same")
	if _, err := paused.CreatePreview(ctx, "app", "preview-1", "dev", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	exec(t, pool, `UPDATE previews SET expires_at = now()`)
	if _, err := paused.StartRotation(ctx, nil, app("token", "prod"), 0, "random", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	rotation, err := paused.LastRotation(ctx, app("token", "prod"))
	if err != nil {
		t.Fatal(err)
	}
	alert := []store.Alert{{Address: app("token", "prod"), Kind: store.DeadlineExpiry, Version: 1}}
	for name, c := range map[string]struct {
		work string
		save func(store.Lease) error
	}{
		"previews":     {store.WorkPreviews, func(l store.Lease) error { _, err := paused.ExpirePreviews(ctx, l); return err }},
		"comparison":   {store.WorkCompare, func(l store.Lease) error { _, err := paused.CompareAll(ctx, l); return err }},
		"certificates": {store.WorkAlerts, func(l store.Lease) error { return paused.InspectCertificates(ctx, l) }},
		"alerts":       {store.WorkAlerts, func(l store.Lease) error { return paused.SaveAlerts(ctx, l, alert, nil) }},
		"a rotation":   {store.WorkRotate, func(l store.Lease) error { _, err := paused.RetryRotation(ctx, l, rotation, ""); return err }},
		"a new rotation": {store.WorkRotate, func(l store.Lease) error {
			_, err := paused.StartRotation(ctx, &l, app("token", "dev"), 1, "random", []byte(`{}`))
			return err
		}},
		"a call":  {store.WorkHeartbeat, func(l store.Lease) error { return paused.Holds(ctx, l) }},
		"the end": {store.WorkBackup, func(l store.Lease) error { return paused.Finish(ctx, l, time.Now()) }},
	} {
		t.Run(name, func(t *testing.T) {
			state := func() (all string) {
				t.Helper()
				if err := pool.QueryRow(ctx, `SELECT concat((SELECT string_agg(j::text, ' ' ORDER BY name) FROM jobs j), (SELECT count(*) FROM previews),
					(SELECT string_agg(a::text, ' ') FROM alerts a), (SELECT count(certificate_ends) FROM secret_versions),
					(SELECT string_agg(r::text, ' ' ORDER BY environment) FROM rotations r), (SELECT count(*) FROM audit_entries))`).Scan(&all); err != nil {
					t.Fatal(err)
				}
				return all
			}
			old := claim(t, paused, c.work)
			endLease(t, pool, c.work)
			before := state()
			if err := c.save(old); !errors.Is(err, store.ErrLeaseLost) {
				t.Errorf("after the lease = %v, want ErrLeaseLost", err)
			}
			if after := state(); after != before {
				t.Errorf("it saved something after its lease:\n%s\n%s", before, after)
			}
			current := claim(t, other, c.work)
			before = state()
			if err := c.save(old); !errors.Is(err, store.ErrLeaseLost) {
				t.Errorf("while another server has the lease = %v, want ErrLeaseLost", err)
			}
			if err := paused.Postpone(ctx, old, 0); !errors.Is(err, store.ErrLeaseLost) {
				t.Errorf("Postpone = %v, want ErrLeaseLost", err)
			}
			if after := state(); after != before {
				t.Errorf("it saved something under another server's lease:\n%s\n%s", before, after)
			}
			if err := c.save(current); err != nil {
				t.Errorf("the server with the lease: %v", err)
			}
			_ = other.Postpone(ctx, current, 0)
		})
	}
}

// TestSealingIsRecorded checks that a server which finds another one sealing does
// not report the work as done: the other one may be stuck.
func TestSealingIsRecorded(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	sealed := func() bool {
		t.Helper()
		last, _, err := s.WorkTimes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return !last[store.WorkSeal].IsZero()
	}
	stuck, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stuck.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := stuck.Exec(ctx, `SELECT FROM audit_state FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	seal(t, s, 0)
	if sealed() {
		t.Error("sealing was recorded while another server was at it")
	}
	if err := stuck.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	seal(t, s, 0)
	if !sealed() {
		t.Error("sealing was not recorded")
	}
	exec(t, pool, `UPDATE jobs SET ran_at = 'epoch'`)
	exec(t, pool, `UPDATE audit_state SET sealed = sealed + 1`)
	if err := s.SealAudit(ctx, 0, 0); err == nil || sealed() {
		t.Errorf("after tampering = %v, and it was recorded: %v", err, sealed())
	}
}

// certificate returns one that ends then, as PEM.
func certificate(t *testing.T, ends time.Time) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: ends.Add(-time.Hour), NotAfter: ends}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestDeadlines(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	apply(t, s, `{"environments":{"dev":{},"prod":{"protected":true}},"secrets":{
		"tls":{"owner":"platform","fields":{"chain":"pem","key":"string"}},
		"token":{"rotate":"30d"},
		"unused":{"rotate":"30d","not_applicable":{"dev":"not there"}},
		"plain":{}}}`, true)
	soon, later := time.Now().Add(48*time.Hour).UTC().Truncate(time.Second), time.Now().Add(9000*time.Hour).UTC().Truncate(time.Second)
	chain := "a comment\n" + certificate(t, later) + "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" + certificate(t, soon)
	putNow(t, s, app("tls", "prod"), "chain", chain, "key", "x")
	putNow(t, s, app("plain", "prod"), "value", "x")
	putNow(t, s, app("token", "dev"), "value", "x")
	if _, err := s.CreatePreview(ctx, "app", "preview-1", "dev", time.Hour, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetMetadata(ctx, app("token", "dev"), map[string]string{store.ExpiresAt: "2099-01-31"}, store.AnyVersion); err != nil {
		t.Fatal(err)
	}
	deadlines := func() (all []string) {
		t.Helper()
		registered, err := s.Shape(ctx, "app")
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range registered.Deadlines("app") {
			line := d.Secret + " " + d.Environment + " " + d.Kind + " " + d.Owner
			if d.Kind == store.DeadlineCertificate && !d.At.Equal(soon) {
				t.Errorf("the certificate ends at %s, want the first one's %s", d.At, soon)
			}
			all = append(all, line)
		}
		return all
	}
	if got := strings.Join(deadlines(), ";"); got != "token dev expires ;token dev rotation " {
		t.Errorf("before the certificates are inspected: %s", got)
	}

	// One that cannot be read keeps none of the others back.
	exec(t, pool, `UPDATE secret_versions SET fields = '\x00' WHERE secret = 'plain'`)
	lease := claim(t, s, store.WorkAlerts)
	if err := s.InspectCertificates(ctx, lease); err == nil || strings.Contains(err.Error(), "BEGIN") {
		t.Errorf("InspectCertificates with a damaged version = %v", err)
	}
	exec(t, pool, `DELETE FROM secret_versions WHERE secret = 'plain'`)
	if err := s.InspectCertificates(ctx, lease); err != nil {
		t.Error(err)
	}
	if got := strings.Join(deadlines(), ";"); got != "tls prod certificate platform;token dev expires ;token dev rotation " {
		t.Errorf("deadlines: %s", got)
	}
	apply(t, s, `{"environments":{"dev":{},"prod":{"protected":true}},"secrets":{"token":{}}}`, true)
	if got := strings.Join(deadlines(), ";"); got != "token dev expires " {
		t.Errorf("after the certificate was retired and the rotation removed: %s", got)
	}
}
