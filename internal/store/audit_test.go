package store_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func reader(a store.Address) *store.Entry {
	return &store.Entry{
		Action: "read", Method: "github", Subject: "acme/app run 9", Role: "quark/deploy/prod", Address: "192.0.2.1",
		Project: a.Project, Secret: a.Secret, Environment: a.Environment, Trace: "4bf92f3577b34da6a3ce929d0e0e4736",
	}
}

// record writes n entries.
func record(t *testing.T, s *store.Store, n int) {
	t.Helper()
	for range n {
		if err := s.Record(t.Context(), reader(prod)); err != nil {
			t.Fatal(err)
		}
	}
}

func seal(t *testing.T, s *store.Store, keep time.Duration) {
	t.Helper()
	if err := s.SealAudit(t.Context(), 0, keep); err != nil {
		t.Fatal(err)
	}
}

func verify(t *testing.T, s *store.Store) store.AuditSummary {
	t.Helper()
	found, err := s.VerifyAudit(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestNoActionWithoutItsEntry(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	var copies []store.Entry
	s = s.CopyTo(func(e store.Entry) { copies = append(copies, e) })
	write := func(value string) error {
		return s.Do(ctx, reader(prod), func(s *store.Store) error {
			_, err := s.Put(ctx, prod, one(value), time.Time{}, store.AnyVersion)
			return err
		})
	}
	if err := write("first"); err != nil {
		t.Fatal(err)
	}
	entries, err := s.AuditEntries(ctx, 1)
	if err != nil || len(copies) != 1 || len(entries) != 1 {
		t.Fatalf("%d copies, %d entries, %v", len(copies), len(entries), err)
	}
	got, want := entries[0], *reader(prod)
	if !got.Time.Equal(copies[0].Time) || got.ID != copies[0].ID {
		t.Errorf("the copy is %+v and the entry %+v", copies[0], got)
	}
	want.ID, want.Time, want.Result = got.ID, got.Time, store.ResultOK
	if got != want {
		t.Errorf("entry = %+v, want %+v", got, want)
	}

	exec(t, pool, `CREATE FUNCTION swallow() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END'`)
	exec(t, pool, `CREATE TRIGGER swallow BEFORE INSERT ON audit_entries FOR EACH ROW EXECUTE FUNCTION swallow()`)
	if err := write("swallowed"); !errors.Is(err, store.ErrAudit) {
		t.Errorf("a write whose entry the database dropped = %v", err)
	}
	exec(t, pool, `DROP TRIGGER swallow ON audit_entries`)
	exec(t, pool, `ALTER TABLE audit_entries RENAME TO gone`)
	if err := write("second"); !errors.Is(err, store.ErrAudit) {
		t.Errorf("a write without an audit log = %v", err)
	}
	if err := s.Record(ctx, reader(prod)); !errors.Is(err, store.ErrAudit) {
		t.Errorf("Record without an audit log = %v", err)
	}
	if v, err := s.Get(ctx, prod); err != nil || v.Number != 1 {
		t.Errorf("version %d, %v; the write without an entry must be undone", v.Number, err)
	}
	if len(copies) != 1 {
		t.Error("there is a copy of an entry that was not committed")
	}
}

// Someone may type a password where the username goes.
func TestUnknownUsernamesAreNotKept(t *testing.T) {
	s, _, _, _ := newStore(t)
	if _, _, err := s.AddAccount(t.Context(), "dana"); err != nil {
		t.Fatal(err)
	}
	for claimed, want := range map[string]string{"dana": "dana", "hunter2": "", "Not A Name\x00": ""} {
		e := store.Entry{Action: "login", Result: "denied", Claimed: claimed, Role: "developers"}
		if err := s.Record(t.Context(), &e); err != nil {
			t.Fatal(err)
		}
		if e.Subject != want || (e.Role == "") != (want == "") {
			t.Errorf("%q is in the log as %q with the role %q", claimed, e.Subject, e.Role)
		}
	}
}

func TestVerifyNamesTheFirstProblem(t *testing.T) {
	s, _, _, pool := newStore(t)
	ctx := t.Context()
	seal(t, s, 0) // the entry that Init wrote
	for range 4 {
		record(t, s, 3)
		seal(t, s, 0)
	}
	record(t, s, 2)
	if got := verify(t, s); got.Entries != 13 || got.Seals != 5 || got.Unsealed != 2 || !got.ExpiredAt.IsZero() {
		t.Fatalf("before anything = %+v", got)
	}
	// The IDs of each seal, as the database has them.
	ids := map[int64][]int64{}
	rows, err := db.New(pool).ListSeals(ctx, db.ListSealsParams{Most: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		ids[r.Number] = r.Entries
	}
	third := ids[3][1]
	last := ids[5][2]

	type tampering struct{ name, sql, want string }
	tests := []tampering{
		{"nothing", `SELECT 1`, ""},
		{"remove an entry", fmt.Sprintf(`DELETE FROM audit_entries WHERE id = %d`, third), fmt.Sprintf("entry %d is missing from seal 3", third)},
		{"remove the last entry of a seal", fmt.Sprintf(`DELETE FROM audit_entries WHERE id = %d`, last), fmt.Sprintf("entry %d is missing from seal 5", last)},
		{"remove a seal's entries", `DELETE FROM audit_entries WHERE seal = 2`, fmt.Sprintf("entry %d is missing from seal 2", ids[2][0])},
		{"remove a seal", `DELETE FROM audit_seals WHERE number = 3`, "seal 3 is missing"},
		{"remove a seal and its entries", `DELETE FROM audit_entries WHERE seal = 3; DELETE FROM audit_seals WHERE number = 3`, "seal 3 is missing"},
		{"remove the first seal", `DELETE FROM audit_entries WHERE seal = 1; DELETE FROM audit_seals WHERE number = 1`, "seal 1 is missing"},
		{"remove the last seal", `DELETE FROM audit_entries WHERE seal = 5; DELETE FROM audit_seals WHERE number = 5`, "seal 5 is missing"},
		{"remove everything", `DELETE FROM audit_entries; DELETE FROM audit_seals`, "seal 1 is missing"},
		{"remove the state", `DELETE FROM audit_state`, "audit_state is missing"},
		{"turn back the state", `UPDATE audit_state SET sealed = 4`, "audit_state was changed"},
		{"pretend to expire", `DELETE FROM audit_entries WHERE seal = 1; DELETE FROM audit_seals WHERE number = 1; UPDATE audit_state SET expired = 1`, "audit_state was changed"},
		{"begin again", `UPDATE audit_state SET sealed = 0, sealed_mac = ''; DELETE FROM audit_entries; DELETE FROM audit_seals`, "audit_state was changed"},
		{"unseal an entry", fmt.Sprintf(`UPDATE audit_entries SET seal = NULL WHERE id = %d`, third), fmt.Sprintf("entry %d is missing from seal 3", third)},
		{"move an entry to another seal", fmt.Sprintf(`UPDATE audit_entries SET seal = 2 WHERE id = %d`, third), fmt.Sprintf("entry %d is not one that seal 2", third)},
		{"seal an entry in no known seal", `UPDATE audit_entries SET seal = 9 WHERE seal IS NULL`, "names a seal that is not part of the chain"},
		{"drop an entry from a seal's list", fmt.Sprintf(`DELETE FROM audit_entries WHERE id = %d; UPDATE audit_seals SET entries = array_remove(entries, %[1]d) WHERE number = 3`, third), "seal 3 was changed"},
		{"change when a seal was made", `UPDATE audit_seals SET at = at - interval '2 years' WHERE number = 2`, "seal 2 was changed"},
		{"swap two seals", `UPDATE audit_seals SET number = -number WHERE number IN (2, 3); UPDATE audit_seals SET number = 5 + number WHERE number < 0`, "seal 2"},
		{"add a seal", `INSERT INTO audit_seals SELECT 6, at, entries, mac FROM audit_seals WHERE number = 5`, "seal 6 is not part of the chain"},
		{"forge an entry", `INSERT INTO audit_entries SELECT 99999, at, action, result, reason, method, subject, role, session, address, project, secret, environment, version, target, trace, mac, NULL FROM audit_entries WHERE id = ` + strconv.FormatInt(third, 10), "entry 99999 was changed, or Fob did not write it"},
		{"two problems", fmt.Sprintf(`UPDATE audit_entries SET subject = 'x' WHERE id IN (%d, %d)`, third, last), fmt.Sprintf("entry %d was changed", third)},
	}
	for column, value := range map[string]string{
		"at": `at + interval '1 second'`, "action": `'x'`, "result": `'x'`, "reason": `'x'`, "method": `'x'`, "subject": `'x'`, "role": `'x'`, "session": `'x'`,
		"address": `'x'`, "project": `'x'`, "secret": `'x'`, "environment": `'x'`, "version": `7`, "target": `'x'`, "trace": `'x'`, "mac": `'\x00'`,
	} {
		tests = append(tests, tampering{"edit " + column, fmt.Sprintf(`UPDATE audit_entries SET %s = %s WHERE id = %d`, column, value, third), fmt.Sprintf("entry %d was changed", third)})
	}
	loosen := `ALTER TABLE audit_entries DROP CONSTRAINT audit_entries_at_check, ALTER subject DROP NOT NULL;
		ALTER TABLE audit_seals DROP CONSTRAINT audit_seals_at_check, DROP CONSTRAINT audit_seals_entries_check;
		ALTER TABLE audit_state DROP CONSTRAINT audit_state_sealed_at_check; `
	tests = append(tests,
		tampering{"an entry from the end of time", loosen + fmt.Sprintf(`UPDATE audit_entries SET at = 'infinity' WHERE id = %d`, third), fmt.Sprintf("entry %d was changed", third)},
		tampering{"an entry by nobody", loosen + fmt.Sprintf(`UPDATE audit_entries SET subject = NULL WHERE id = %d`, third), fmt.Sprintf("entry %d was changed", third)},
		tampering{"a seal from the end of time", loosen + `UPDATE audit_seals SET at = 'infinity' WHERE number = 3`, "seal 3 was changed"},
		tampering{"a seal of nothing", loosen + `UPDATE audit_seals SET entries = array_append(entries, NULL) WHERE number = 3`, "seal 3 was changed"},
		tampering{"a state from the end of time", loosen + `UPDATE audit_state SET sealed_at = 'infinity'`, "audit_state was changed"},
	)
	tests = append(tests, tampering{"edit an entry with no seal", `UPDATE audit_entries SET subject = 'x' WHERE seal IS NULL`, "was changed"})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			// As someone does who owns the tables: without the trigger.
			if _, err := tx.Exec(ctx, `ALTER TABLE audit_entries DISABLE TRIGGER ALL; `+tt.sql); err != nil {
				t.Fatal(err)
			}
			err = s.VerifyAuditIn(ctx, tx)
			if tt.want == "" {
				if err != nil {
					t.Error(err)
				}
				return
			}
			if _, ok := errors.AsType[*store.TamperError](err); !ok || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Verify = %v, want %q", err, tt.want)
			}
		})
	}
}

// killable opens a server whose connections a test can end, as when the process
// is killed.
func killable(t *testing.T, databaseURL, name string, open func(string) *store.Store) *store.Store {
	t.Helper()
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("application_name", name)
	u.RawQuery = q.Encode()
	return open(u.String())
}

func TestEveryEntryIsInOneSeal(t *testing.T) {
	a, root, databaseURL, pool := newStore(t)
	b := killable(t, databaseURL, "fob-killed", func(u string) *store.Store { return openStore(t, u, root) })
	const total, workers = 10_000, 12
	var written atomic.Int64
	var killed atomic.Bool
	work, stop := context.WithCancel(t.Context())
	defer stop()
	var writers, sealers sync.WaitGroup
	for i, s := range []*store.Store{a, b} {
		alive := func() bool { return i == 0 || !killed.Load() }
		for range workers {
			writers.Go(func() {
				for written.Load() < total && alive() {
					err := s.Record(work, reader(prod))
					switch {
					case err == nil:
						written.Add(1)
					case alive():
						t.Errorf("server %d: %v", i, err)
						return
					}
				}
			})
		}
		sealers.Go(func() {
			for work.Err() == nil && alive() {
				if err := s.SealAudit(work, 0, 0); err != nil && work.Err() == nil && alive() {
					t.Errorf("sealer %d: %v", i, err)
				}
			}
		})
	}
	for written.Load() < total/3 && !t.Failed() {
		time.Sleep(time.Millisecond)
	}
	killed.Store(true)
	exec(t, pool, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'fob-killed'`)
	writers.Wait()
	stop()
	sealers.Wait()

	// Postgres may take a moment to notice that a sealer is gone, and to give
	// its lease to the next.
	got := verify(t, a)
	for deadline := time.Now().Add(40 * time.Second); got.Unsealed > 0 && time.Now().Before(deadline); got = verify(t, a) {
		seal(t, a, 0)
	}
	if got.Entries < total || got.Unsealed != 0 {
		t.Errorf("%+v, want all of %d entries sealed", got, total)
	}
	var entries, listed, distinct int
	if err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM audit_entries), count(id), count(DISTINCT id)
		FROM audit_seals, unnest(entries) id`).Scan(&entries, &listed, &distinct); err != nil {
		t.Fatal(err)
	}
	if entries != listed || listed != distinct || entries != got.Entries {
		t.Errorf("%d entries, and the seals list %d, of which %d are distinct", entries, listed, distinct)
	}
}

func TestRequestsDoNotWaitForTheSealer(t *testing.T) {
	a, root, databaseURL, pool := newStore(t)
	b := openStore(t, databaseURL, root)
	record(t, a, 5)
	// A sealer that got this far and then stalls.
	stalled, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stalled.Rollback(context.Background()) }()
	if _, err := db.New(stalled).LeaseAuditState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.New(stalled).SealEntries(t.Context(), db.SealEntriesParams{Seal: 1, Most: 10}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for _, s := range []*store.Store{a, b} {
		if err := s.Do(ctx, reader(prod), func(s *store.Store) error {
			_, err := s.Put(ctx, prod, one("x"), time.Time{}, store.AnyVersion)
			return err
		}); err != nil {
			t.Error(err)
		}
		if err := s.SealAudit(ctx, 0, 0); err != nil {
			t.Errorf("a server without the lease: %v", err)
		}
	}
	if err := stalled.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	seal(t, b, 0)
	if got := verify(t, a); got.Unsealed != 0 || got.Seals != 1 {
		t.Errorf("after the stall = %+v", got)
	}

	// Another server's seal is recent enough.
	record(t, a, 1)
	if err := a.SealAudit(ctx, time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if got := verify(t, a); got.Unsealed != 1 {
		t.Errorf("sealed too early: %+v", got)
	}
	if age, err := a.UnsealedAge(ctx); err != nil || age <= 0 || age > time.Minute {
		t.Errorf("UnsealedAge = %s, %v", age, err)
	}
	seal(t, a, 0)
	if age, err := a.UnsealedAge(ctx); err != nil || age != 0 {
		t.Errorf("UnsealedAge with nothing unsealed = %s, %v", age, err)
	}
}

func TestExpiry(t *testing.T) {
	s, _, _, pool := newStore(t)
	for range 60 { // more than expire at a time
		record(t, s, 2)
		seal(t, s, 0)
	}
	seal(t, s, time.Hour)
	if got := verify(t, s); got.Seals != 60 {
		t.Fatalf("young entries expired: %+v", got)
	}
	record(t, s, 1)
	seal(t, s, time.Microsecond)
	got := verify(t, s)
	if got.Entries+got.Seals > 2 || got.ExpiredAt.IsZero() {
		t.Errorf("after expiry = %+v", got)
	}
	record(t, s, 3)
	seal(t, s, 0)
	record(t, s, 3)
	seal(t, s, 0)
	before := verify(t, s)

	// Evidence does not expire.
	exec(t, pool, `UPDATE audit_seals SET at = at - interval '1 day' WHERE number = (SELECT min(number) FROM audit_seals)`)
	err := s.SealAudit(t.Context(), 0, time.Hour)
	if _, ok := errors.AsType[*store.TamperError](err); !ok {
		t.Errorf("expiring a seal that was changed = %v", err)
	}
	var seals int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_seals`).Scan(&seals); err != nil || seals != before.Seals {
		t.Errorf("%d seals are left of %d, %v", seals, before.Seals, err)
	}
}

func TestServerRoleCannotChangeEntries(t *testing.T) {
	owner, root, databaseURL, pool := newStore(t)
	ctx := t.Context()
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	role := "r" + u.Query().Get("search_path")
	exec(t, pool, `CREATE ROLE `+role+` LOGIN PASSWORD 'x'`)
	t.Cleanup(func() {
		_, err := pool.Exec(context.Background(), `DROP OWNED BY `+role+`; DROP ROLE `+role)
		if err != nil {
			t.Error(err)
		}
	})
	if err := db.GrantServer(ctx, pool, "nobody-"+role); err == nil || !strings.Contains(err.Error(), "create it") {
		t.Errorf("a role that does not exist: %v", err)
	}
	if err := db.GrantServer(ctx, pool, u.User.Username()); err == nil {
		t.Error("the owner was accepted as the servers' role")
	}
	for range 2 { // it is repeated after every upgrade
		if err := db.GrantServer(ctx, pool, role); err != nil {
			t.Fatal(err)
		}
	}
	u.User = url.UserPassword(role, "x")
	limited := dbtest.OpenPool(t, u.String())
	for p, want := range map[*pgxpool.Pool]bool{pool: true, limited: false} {
		if can, err := db.CanChangeAudit(ctx, p); err != nil || can != want {
			t.Errorf("CanChangeAudit = %v, %v; want %v", can, err, want)
		}
	}
	s, err := store.Open(ctx, limited, root)
	if err != nil {
		t.Fatal(err)
	}

	// Everything a server does.
	stop := traffic(t, []*store.Store{s})
	if err := s.RecordRead(ctx, store.Address{Project: "p", Secret: "s", Environment: "dev"}, "dana"); err != nil {
		t.Error(err)
	}
	if err := s.DeletePreview(ctx, "p", "preview-1"); !errors.Is(err, store.ErrNoPreview) {
		t.Errorf("DeletePreview = %v", err)
	}
	if _, err := s.ExpirePreviews(ctx, claim(t, s, store.WorkPreviews)); err != nil {
		t.Error(err)
	}
	if _, err := s.CompareAll(ctx, claim(t, s, store.WorkCompare)); err != nil {
		t.Error(err)
	}
	alerts, stored := claim(t, s, store.WorkAlerts), []store.Alert{{Address: prod, Kind: store.DeadlineExpiry, Version: 1}}
	if err := errors.Join(s.InspectCertificates(ctx, alerts), s.SaveAlerts(ctx, alerts, stored, nil), s.SaveAlerts(ctx, alerts, nil, stored)); err != nil {
		t.Error(err)
	}
	if err := s.Postpone(ctx, alerts, time.Minute); err != nil {
		t.Error(err)
	}
	if err := s.Finish(ctx, claim(t, s, store.WorkBackup), time.Now()); err != nil {
		t.Error(err)
	}
	if err := s.Snapshot(ctx, func(snapshot store.Snapshot) error {
		return db.CopyOut(ctx, snapshot.Tx, func(string) (io.Writer, error) { return io.Discard, nil })
	}); err != nil {
		t.Errorf("Snapshot: %v", err)
	}
	if err := s.RecordBackup(ctx, time.Now()); err != nil {
		t.Error(err)
	}
	server := store.NewServer("v1", "x")
	if err := errors.Join(s.Beat(ctx, server), s.Beat(ctx, server), s.Forget(ctx, server)); err != nil {
		t.Error(err)
	}
	exec(t, pool, `INSERT INTO schema_migrations (version) VALUES (999)`)
	if _, err := store.Open(ctx, limited, root); err != nil {
		t.Errorf("Open under a newer schema that supports it: %v", err)
	}
	exec(t, pool, `DELETE FROM schema_migrations WHERE version = 999`)
	setUp(t, s, "dana", "hash")
	attempt, err := s.BeginAttempt(ctx, "dana", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Succeeded(ctx, attempt); err != nil {
		t.Fatal(err)
	}
	if err := s.CountWorkloadFailure(ctx, store.WorkloadSource{}); err != nil {
		t.Fatal(err)
	}
	put(t, s, prod, "x")
	if err := s.Destroy(ctx, prod); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EndSessionsOf(ctx, "dana"); err != nil {
		t.Fatal(err)
	}
	if err := s.DisableAccount(ctx, "dana"); err != nil {
		t.Fatal(err)
	}
	stop()
	record(t, s, 3)
	seal(t, s, 0)
	record(t, s, 1)
	seal(t, s, time.Microsecond)
	record(t, s, 1)
	verify(t, s)

	denied := func(err error) bool {
		pgErr, ok := errors.AsType[*pgconn.PgError](err)
		return ok && pgErr.Code == "42501"
	}
	for _, sql := range []string{
		`UPDATE audit_entries SET subject = 'x'`, `UPDATE audit_entries SET subject = 'x', seal = 1`, `UPDATE audit_entries SET mac = ''`,
		`TRUNCATE audit_entries`, `ALTER TABLE audit_entries DISABLE TRIGGER ALL`, `DROP TRIGGER audit_entry_stays ON audit_entries`,
		`CREATE OR REPLACE FUNCTION audit_entry_stays() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'`,
		`SET session_replication_role = replica`, `GRANT UPDATE ON audit_entries TO ` + role, `INSERT INTO schema_migrations VALUES (99)`,
	} {
		_, err := limited.Exec(ctx, sql)
		var changed bool
		if e := pool.QueryRow(ctx, `SELECT has_column_privilege($1, 'audit_entries', 'subject', 'UPDATE')`, role).Scan(&changed); e != nil || changed {
			t.Errorf("%s gave the role more rights (%v)", sql, e)
		}
		if !denied(err) && !strings.HasPrefix(sql, "GRANT") { // Postgres only warns about that one
			t.Errorf("%s = %v, want permission denied", sql, err)
		}
	}
	// Nor can the owner by accident, nor anyone move an entry to another seal.
	seal(t, owner, 0)
	for _, p := range []*pgxpool.Pool{pool, limited} {
		if _, err := p.Exec(ctx, `UPDATE audit_entries SET seal = 99`); err == nil {
			t.Error("a sealed entry was given another seal")
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE audit_entries SET subject = 'x'`); err == nil {
		t.Error("the owner changed an entry")
	}

	// A table that a later migration adds has to be granted, or left out on
	// purpose.
	rows, err := pool.Query(ctx, `SELECT relname::text FROM pg_class
		WHERE relnamespace = current_schema()::regnamespace AND relkind = 'r' AND NOT has_table_privilege($1, oid, 'SELECT')`, role)
	if err != nil {
		t.Fatal(err)
	}
	if missing, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || len(missing) > 0 {
		t.Errorf("the servers' role cannot read %v (%v): add them to GrantServer", missing, err)
	}
}

func TestStoreFromBeforeTheAuditLog(t *testing.T) {
	s, root, _, pool := newStore(t)
	ctx := t.Context()
	put(t, s, prod, "kept")
	exec(t, pool, `UPDATE store SET wrapped_audit_key = NULL`)
	if _, err := store.Open(ctx, pool, root); !errors.Is(err, store.ErrNoAuditKey) {
		t.Errorf("Open = %v, want ErrNoAuditKey", err)
	}
	// A log whose key someone took away is not a new one.
	if _, err := store.Init(ctx, pool, root); err == nil || !strings.Contains(err.Error(), "removed") {
		t.Errorf("Init on a log without its key = %v", err)
	}
	exec(t, pool, `DELETE FROM audit_state`)
	exec(t, pool, `DELETE FROM audit_entries`)
	for range 2 {
		if created, err := store.Init(ctx, pool, root); err != nil || created {
			t.Fatalf("Init = %v, %v", created, err)
		}
	}
	s, err := store.Open(ctx, pool, root)
	if err != nil {
		t.Fatal(err)
	}
	if got := verify(t, s); got.Unsealed != 1 {
		t.Errorf("after Init = %+v", got)
	}
	if v, err := s.Get(ctx, prod); err != nil || reveal(v) != "kept" {
		t.Errorf("Get = %v", err)
	}
}

func TestAuditOutlivesKeyChanges(t *testing.T) {
	_, root, databaseURL, pool := newStore(t)
	next := newRoot(t)
	s := openStore(t, databaseURL, root, next)
	ctx := t.Context()
	for _, change := range []func(*store.Store) error{
		func(s *store.Store) error { _, err := s.RotateKEK(ctx); return err },
		func(s *store.Store) error { _, err := s.ReplaceSessionKey(ctx); return err },
		func(s *store.Store) error { _, err := s.Reroot(ctx, next.ID); return err },
	} {
		if err := s.Do(ctx, store.Operator("key.x"), change); err != nil {
			t.Fatal(err)
		}
		seal(t, s, 0)
	}
	after, err := store.Open(ctx, pool, next)
	if err != nil {
		t.Fatal(err)
	}
	if got := verify(t, after); got.Entries != 4 || got.Unsealed != 0 {
		t.Errorf("after every change of keys = %+v", got)
	}
}
