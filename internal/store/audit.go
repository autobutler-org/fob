package store

import (
	"cmp"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/jackc/pgx/v5"
)

// ErrAudit is returned when an action was undone because its entry could not
// be written.
var ErrAudit = errors.New("the audit log could not be written")

// ResultOK is the Result of an action that was done.
const ResultOK = "ok"

// MethodAdmin is how someone acts who has the root key and the database.
const MethodAdmin = "admin"

// Entry is one line of the audit log. It never holds a value, a password, a
// token or a code, nor any text a client sent that could be one: names that are
// not valid ones are left out.
type Entry struct {
	ID   int64     `json:"id"`
	Time time.Time `json:"time"`
	// Action is a word from a fixed list, such as "read".
	Action string `json:"action"`
	// Result is ResultOK, or how the action failed, and Reason says why.
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`
	// Method is how the caller proved who they are.
	Method string `json:"method"`
	// Subject is a username, "REPOSITORY run ID" for a GitHub job, or a
	// Kubernetes service account, or a host and its key. It is empty when nobody
	// was proved.
	Subject string `json:"subject,omitempty"`
	// Role has every role of a person, separated by commas.
	Role    string `json:"role,omitempty"`
	Session string `json:"session,omitempty"`
	// Address is where the caller connected from.
	Address     string `json:"address,omitempty"`
	Project     string `json:"project,omitempty"`
	Secret      string `json:"secret,omitempty"`
	Environment string `json:"environment,omitempty"`
	// Version is the version read or written, or the revision of metadata or a
	// shape. It is 0 where there is none.
	Version int64 `json:"version,omitempty"`
	// Target is the account or session that an administrator acted on, the
	// environment a preview follows, or the present name of a renamed secret.
	Target string `json:"target,omitempty"`
	Trace  string `json:"trace_id,omitempty"`

	// Changed marks an entry that is not as Fob wrote it. Only its ID is given.
	Changed bool `json:"changed,omitempty"`

	// Claimed is who someone says they are at a login. It becomes the Subject
	// if there is an account of that name. Otherwise it is dropped, with Role,
	// because people sometimes type a password there.
	Claimed string `json:"-"`
}

// Operator returns the entry of an action by someone who runs a command where
// the root key and the database are.
func Operator(action string) *Entry {
	return &Entry{Action: action, Method: MethodAdmin, Subject: "operator"}
}

// CopyTo returns the same store, which shows f each entry once it is
// committed. f must not block.
func (s *Store) CopyTo(f func(Entry)) *Store {
	c := *s
	c.copyTo = f
	return &c
}

// Do runs one action and writes its entry of the audit log, in one
// transaction: if either fails, neither happened. f must do everything through
// the Store it is given, and may fill in e. What f returns to its caller must
// not be used before Do has succeeded.
func (s *Store) Do(ctx context.Context, e *Entry, f func(*Store) error) error {
	err := pgx.BeginTxFunc(ctx, s.pool, readCommitted, func(tx pgx.Tx) error {
		if err := f(&Store{pool: s.pool, roots: s.roots, tx: tx}); err != nil {
			return err
		}
		return s.record(ctx, db.New(tx), e)
	})
	if err == nil && s.copyTo != nil {
		s.copyTo(*e)
	}
	return err
}

// Start is Do for an f that starts a session, which goes into e. If it fails
// there is no token.
func (s *Store) Start(ctx context.Context, e *Entry, f func(*Store) (redact.Value, Session, error)) (redact.Value, Session, error) {
	var token redact.Value
	var session Session
	err := s.Do(ctx, e, func(st *Store) (err error) {
		token, session, err = f(st)
		e.Session = session.ID
		return err
	})
	if err != nil {
		e.Session = ""
		return redact.Value{}, Session{}, err
	}
	return token, session, nil
}

// Record writes the entry of an action that failed, or that changed nothing.
func (s *Store) Record(ctx context.Context, e *Entry) error {
	return s.Do(ctx, e, func(*Store) error { return nil })
}

// record completes e and inserts it.
func (s *Store) record(ctx context.Context, q *db.Queries, e *Entry) error {
	fail := func(err error) error { return fmt.Errorf("%w: %w", ErrAudit, err) }
	if e.Result == "" {
		e.Result = ResultOK
	}
	if e.Subject == "" && e.Claimed != "" {
		known := false
		if ValidName(e.Claimed) {
			var err error
			if known, err = q.HasAccount(ctx, e.Claimed); err != nil {
				return fail(err)
			}
		}
		if known {
			e.Subject = e.Claimed
		} else {
			e.Role = ""
		}
	}
	for _, name := range []*string{&e.Project, &e.Secret, &e.Environment, &e.Target} {
		if !ValidName(*name) {
			*name = ""
		}
	}
	begun, err := q.BeginAuditEntry(ctx)
	if err != nil {
		return fail(storeError(err))
	}
	key, err := s.openAuditKey(begun.Store)
	if err != nil {
		return fail(err)
	}
	e.ID, e.Time = begun.ID, begun.Now
	n, err := q.InsertAuditEntry(ctx, db.InsertAuditEntryParams{
		ID: e.ID, At: e.Time, Action: e.Action, Result: e.Result, Reason: e.Reason, Method: e.Method, Subject: e.Subject, Role: e.Role,
		Session: e.Session, Address: e.Address, Project: e.Project, Secret: e.Secret, Environment: e.Environment, Version: e.Version,
		Target: e.Target, Trace: e.Trace, Mac: auditKey{key, begun.Store.ID}.entry(*e),
	})
	if err != nil {
		return fail(err)
	}
	if n != 1 {
		return fail(errors.New("the database did not keep the entry: look for a trigger or a rule on audit_entries"))
	}
	return nil
}

// auditKey makes the MACs of the audit log.
type auditKey struct {
	key     redact.Value
	storeID string
}

func number(n int64) string { return strconv.FormatInt(n, 10) }

func (k auditKey) entry(e Entry) []byte {
	return envelope.MAC(k.key, "audit-entry", k.storeID, number(e.ID), number(e.Time.UnixMicro()), e.Action, e.Result, e.Reason, e.Method,
		e.Subject, e.Role, e.Session, e.Address, e.Project, e.Secret, e.Environment, number(e.Version), e.Target, e.Trace)
}

// seal covers the seal before this one and each entry's ID and MAC.
func (k auditKey) seal(n int64, at time.Time, previous []byte, entries []sealedEntry) []byte {
	parts := []string{"audit-seal", k.storeID, number(n), number(at.UnixMicro()), hex.EncodeToString(previous)}
	for _, e := range entries {
		parts = append(parts, number(e.id), hex.EncodeToString(e.mac))
	}
	return envelope.MAC(k.key, parts...)
}

func (k auditKey) state(s db.AuditState) []byte {
	return envelope.MAC(k.key, "audit-state", k.storeID, number(s.Sealed), number(s.SealedAt.UnixMicro()), hex.EncodeToString(s.SealedMac),
		number(s.Expired), number(s.ExpiredAt.UnixMicro()), hex.EncodeToString(s.ExpiredMac))
}

type sealedEntry struct {
	id  int64
	mac []byte
}

func entryOf(r db.AuditEntry) Entry {
	return Entry{
		ID: r.ID, Time: r.At, Action: r.Action, Result: r.Result, Reason: r.Reason, Method: r.Method, Subject: r.Subject, Role: r.Role,
		Session: r.Session, Address: r.Address, Project: r.Project, Secret: r.Secret, Environment: r.Environment, Version: r.Version,
		Target: r.Target, Trace: r.Trace,
	}
}

// beginAudit signs the state of a log that has nothing in it yet.
func (s *Store) beginAudit(ctx context.Context, q *db.Queries) error {
	row, err := q.ReadStoreAndClock(ctx)
	if err != nil {
		return storeError(err)
	}
	key, err := s.openAuditKey(row.Store)
	if err != nil {
		return err
	}
	fresh := db.AuditState{SealedAt: row.Now, ExpiredAt: row.Now}
	n, err := q.InitAuditState(ctx, db.InitAuditStateParams{At: row.Now, Mac: auditKey{key, row.Store.ID}.state(fresh)})
	if err != nil {
		return fmt.Errorf("begin the audit log: %w", err)
	}
	if n == 0 {
		return errors.New("the store has an audit log and no key for it, so someone removed the key: restore the store row from a backup")
	}
	return nil
}

const (
	// maxSealed is the most entries of one seal.
	maxSealed = 1000
	// sealsAtOnce is how many seals are checked or expire at a time.
	sealsAtOnce = 50
)

// SealAudit puts every entry that is in no seal into one, unless another
// server is doing that or did within every. Then it deletes the seals older
// than keep, with their entries, if keep is not 0. Requests never wait for it.
//
// It returns a *TamperError if the row of audit_state was changed, and then does
// nothing, or if a seal that should expire was, and then keeps it. It does not
// look at other seals: VerifyAudit does.
//
// It records the work as done unless another server was in the way, since that
// one may be stuck.
func (s *Store) SealAudit(ctx context.Context, every, keep time.Duration) error {
	var held [2]bool
	for step, more := range []func(context.Context, *db.Queries, *auditLease) (bool, error){
		func(ctx context.Context, q *db.Queries, l *auditLease) (bool, error) {
			held[0] = true
			// A negative age means that the database's clock was set back.
			if age := l.now.Sub(l.state.SealedAt); age >= 0 && age < every && l.state.Sealed > 0 {
				return false, nil
			}
			every = 0 // the rest of the backlog follows at once
			return l.sealSome(ctx, q)
		},
		func(ctx context.Context, q *db.Queries, l *auditLease) (bool, error) {
			held[1] = true
			if keep <= 0 {
				return false, nil
			}
			return l.expireSome(ctx, q, l.now.Add(-keep))
		},
	} {
		for again := true; again; {
			var err error
			if again, err = s.withAuditLease(ctx, more); err != nil {
				return fmt.Errorf("%s: %w", []string{"seal the audit log", "expire audit entries"}[step], err)
			}
		}
	}
	if !held[0] || !held[1] {
		return nil
	}
	if err := s.queries().RecordWork(ctx, WorkSeal); err != nil {
		return fmt.Errorf("record that the audit log was sealed: %w", err)
	}
	return nil
}

// auditLease is the right to seal, for one transaction.
type auditLease struct {
	key   auditKey
	state db.AuditState
	now   time.Time
}

// withAuditLease runs f if no other server has the lease, and saves the state
// f leaves behind. It returns what f does.
func (s *Store) withAuditLease(ctx context.Context, f func(context.Context, *db.Queries, *auditLease) (bool, error)) (more bool, err error) {
	err = s.inTx(ctx, func(q *db.Queries) error {
		if err := q.LimitTransaction(ctx); err != nil {
			return err
		}
		row, err := q.LeaseAuditState(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			// Another server has it, or the row is gone.
			if _, err = q.ReadAuditState(ctx); errors.Is(err, pgx.ErrNoRows) {
				return errStateGone
			}
			return err
		}
		if err != nil {
			return err
		}
		key, err := s.openAuditKey(row.Store)
		if err != nil {
			return err
		}
		l := &auditLease{auditKey{key, row.Store.ID}, row.AuditState, row.Now}
		if !hmac.Equal(l.key.state(l.state), l.state.Mac) {
			return errStateChanged
		}
		before := l.state
		if more, err = f(ctx, q, l); err != nil {
			return err
		}
		if l.state.Sealed == before.Sealed && l.state.Expired == before.Expired {
			return nil
		}
		return q.SetAuditState(ctx, db.SetAuditStateParams{
			Sealed: l.state.Sealed, SealedAt: l.state.SealedAt, SealedMac: l.state.SealedMac,
			Expired: l.state.Expired, ExpiredAt: l.state.ExpiredAt, ExpiredMac: l.state.ExpiredMac, Mac: l.key.state(l.state),
		})
	})
	return more && err == nil, err
}

func (l *auditLease) sealSome(ctx context.Context, q *db.Queries) (more bool, err error) {
	next := l.state.Sealed + 1
	rows, err := q.SealEntries(ctx, db.SealEntriesParams{Seal: next, Most: maxSealed})
	if err != nil || len(rows) == 0 {
		return false, err
	}
	entries := make([]sealedEntry, len(rows))
	for i, r := range rows {
		entries[i] = sealedEntry{r.ID, r.Mac}
	}
	slices.SortFunc(entries, func(a, b sealedEntry) int { return cmp.Compare(a.id, b.id) })
	ids := make([]int64, len(entries))
	for i, e := range entries {
		ids[i] = e.id
	}
	mac := l.key.seal(next, l.now, l.state.SealedMac, entries)
	if err := q.InsertSeal(ctx, db.InsertSealParams{Number: next, At: l.now, Entries: ids, Mac: mac}); err != nil {
		return false, err
	}
	l.state.Sealed, l.state.SealedAt, l.state.SealedMac = next, l.now, mac
	return len(rows) == maxSealed, nil
}

// expireSome deletes the oldest seals made before cutoff. It checks them
// first: deleting what was tampered with would delete the evidence.
func (l *auditLease) expireSome(ctx context.Context, q *db.Queries, cutoff time.Time) (more bool, err error) {
	seals, err := q.ListSeals(ctx, db.ListSealsParams{After: l.state.Expired, Most: sealsAtOnce})
	if err != nil {
		return false, err
	}
	old := 0
	for old < len(seals) && seals[old].At.Before(cutoff) {
		old++
	}
	if old == 0 {
		return false, nil
	}
	if _, _, err := l.key.checkSeals(ctx, q, l.state.Expired, l.state.ExpiredMac, seals[:old]); err != nil {
		return false, err
	}
	first, last := seals[0].Number, seals[old-1]
	if err := q.DeleteSealedEntries(ctx, db.DeleteSealedEntriesParams{First: first, Last: last.Number}); err != nil {
		return false, err
	}
	if err := q.DeleteSeals(ctx, db.DeleteSealsParams{First: first, Last: last.Number}); err != nil {
		return false, err
	}
	l.state.Expired, l.state.ExpiredAt, l.state.ExpiredMac = last.Number, last.At, last.Mac
	return old == sealsAtOnce, nil
}

// TamperError names the first thing in the audit log that Fob did not leave
// there.
type TamperError struct{ Problem string }

func (e *TamperError) Error() string { return "the audit log was tampered with: " + e.Problem }

func tampered(format string, args ...any) error { return &TamperError{fmt.Sprintf(format, args...)} }

var (
	errStateGone    = tampered("the row of audit_state is missing")
	errStateChanged = tampered("the row of audit_state was changed")
)

// checkSeals checks that seals follow seal number after, whose MAC is previous,
// and that each has its entries. It returns the last one's MAC and how many
// entries there were.
func (k auditKey) checkSeals(ctx context.Context, q *db.Queries, after int64, previous []byte, seals []db.AuditSeal) ([]byte, int, error) {
	if len(seals) == 0 {
		return previous, 0, nil
	}
	rows, err := q.ListSealedEntries(ctx, db.ListSealedEntriesParams{First: after + 1, Last: seals[len(seals)-1].Number})
	if err != nil {
		return nil, 0, err
	}
	total := len(rows)
	for _, seal := range seals {
		after++
		if seal.Number != after {
			return nil, 0, tampered("seal %d is missing", after)
		}
		var entries []sealedEntry
		for _, id := range seal.Entries {
			if len(rows) == 0 || rows[0].Seal.Int64 != after || rows[0].ID > id {
				return nil, 0, tampered("entry %d is missing from seal %d", id, after)
			}
			if err := k.checkEntry(rows[0]); err != nil {
				return nil, 0, err
			}
			if rows[0].ID < id {
				return nil, 0, tampered("entry %d is not one that seal %d was made for", rows[0].ID, after)
			}
			entries = append(entries, sealedEntry{id, rows[0].Mac})
			rows = rows[1:]
		}
		if len(rows) > 0 && rows[0].Seal.Int64 == after {
			return nil, 0, tampered("entry %d is not one that seal %d was made for", rows[0].ID, after)
		}
		if !hmac.Equal(k.seal(after, seal.At, previous, entries), seal.Mac) {
			return nil, 0, tampered("seal %d was changed", after)
		}
		previous = seal.Mac
	}
	return previous, total, nil
}

func (k auditKey) checkEntry(r db.AuditEntry) error {
	if !hmac.Equal(k.entry(entryOf(r)), r.Mac) {
		return tampered("entry %d was changed, or Fob did not write it", r.ID)
	}
	return nil
}

// AuditSummary is what VerifyAudit found in a log that is as Fob left it.
type AuditSummary struct {
	Entries int `json:"entries"`
	Seals   int `json:"seals"`
	// Unsealed is how many more entries there are that no seal has yet.
	Unsealed int `json:"unsealed"`
	// ExpiredAt is when the last seal that expired was made, zero if none has.
	ExpiredAt time.Time `json:"expired_at,omitzero"`
}

// VerifyAudit checks the whole audit log. It returns a *TamperError for the
// first problem, oldest first.
func (s *Store) VerifyAudit(ctx context.Context) (found AuditSummary, err error) {
	// One snapshot, so that servers can go on writing and sealing meanwhile.
	snapshot := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err = pgx.BeginTxFunc(ctx, s.pool, snapshot, func(tx pgx.Tx) error {
		found, err = s.verifyAudit(ctx, db.New(tx))
		return err
	})
	if err != nil {
		return AuditSummary{}, fmt.Errorf("verify the audit log: %w", err)
	}
	return found, nil
}

func (s *Store) verifyAudit(ctx context.Context, q *db.Queries) (found AuditSummary, err error) {
	if row, err := q.FindUnreadable(ctx); err == nil {
		return found, tampered("%s was changed", row)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return found, err
	}
	row, err := q.ReadAuditState(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return found, errStateGone
	}
	if err != nil {
		return found, err
	}
	key, err := s.openAuditKey(row.Store)
	if err != nil {
		return found, err
	}
	k, state := auditKey{key, row.Store.ID}, row.AuditState
	if !hmac.Equal(k.state(state), state.Mac) {
		return found, errStateChanged
	}
	if state.Expired > 0 {
		found.ExpiredAt = state.ExpiredAt
	}

	at, previous := state.Expired, state.ExpiredMac
	for at < state.Sealed {
		seals, err := q.ListSeals(ctx, db.ListSealsParams{After: at, Most: int32(min(sealsAtOnce, state.Sealed-at))})
		if err != nil {
			return found, err
		}
		if len(seals) == 0 {
			return found, tampered("seal %d is missing", at+1)
		}
		mac, entries, err := k.checkSeals(ctx, q, at, previous, seals)
		if err != nil {
			return found, err
		}
		at, previous = at+int64(len(seals)), mac
		found.Seals += len(seals)
		found.Entries += entries
	}
	if !hmac.Equal(previous, state.SealedMac) {
		return found, tampered("seal %d is not the last one that was made", state.Sealed)
	}
	if n, err := q.FindStraySeal(ctx, db.FindStraySealParams{Expired: state.Expired, Sealed: state.Sealed}); err == nil {
		return found, tampered("seal %d is not part of the chain", n)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return found, err
	}
	if id, err := q.FindStrayEntry(ctx, db.FindStrayEntryParams{Expired: state.Expired, Sealed: state.Sealed}); err == nil {
		return found, tampered("entry %d names a seal that is not part of the chain", id)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return found, err
	}

	for after := int64(math.MinInt64); ; {
		rows, err := q.ListUnsealedEntries(ctx, db.ListUnsealedEntriesParams{After: after, Most: maxSealed})
		if err != nil {
			return found, err
		}
		for _, r := range rows {
			if err := k.checkEntry(r); err != nil {
				return found, err
			}
			after = r.ID
		}
		found.Unsealed += len(rows)
		if len(rows) < maxSealed {
			return found, nil
		}
	}
}

// AuditEntries returns the newest entries, at most that many, newest first. It
// marks those that were changed, and does not notice ones that are missing:
// only VerifyAudit does.
func (s *Store) AuditEntries(ctx context.Context, most int32) ([]Entry, error) {
	q := s.queries()
	row, err := q.ReadStore(ctx)
	if err != nil {
		return nil, storeError(err)
	}
	key, err := s.openAuditKey(row)
	if err != nil {
		return nil, err
	}
	rows, err := q.ListAuditEntries(ctx, most)
	if err != nil {
		return nil, fmt.Errorf("read the audit log: %w", err)
	}
	list := make([]Entry, len(rows))
	for i, r := range rows {
		if list[i] = entryOf(r); (auditKey{key, row.ID}).checkEntry(r) != nil {
			list[i] = Entry{ID: r.ID, Changed: true}
		}
	}
	return list, nil
}

// UnsealedAge is how old the oldest entry is that no seal has yet, 0 if there
// is none.
func (s *Store) UnsealedAge(ctx context.Context) (time.Duration, error) {
	seconds, err := s.queries().UnsealedAge(ctx)
	if err != nil {
		return 0, fmt.Errorf("read the audit log: %w", err)
	}
	return time.Duration(seconds * float64(time.Second)), nil
}
