package store

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/jackc/pgx/v5"
)

// How the holder of a session proved who they are, in Session.Method.
const (
	MethodPassword   = "password"
	MethodGitHub     = "github"
	MethodKubernetes = "kubernetes"
	MethodHost       = "host"
)

const (
	personTTL    = 8 * time.Hour
	setupCodeTTL = 24 * time.Hour
)

var (
	// ErrLogin is every reason a login fails, so that none can be told from
	// another.
	ErrLogin = errors.New("login refused")
	// ErrTaken is returned for a username that has or had an account.
	ErrTaken = errors.New("the username is taken")
	// ErrDisabled is returned to those who manage accounts, never to someone
	// who logs in.
	ErrDisabled = errors.New("the account is disabled")
)

// Account describes a person's account.
type Account struct {
	Username    string
	Disabled    bool
	HasPassword bool
	CreatedAt   time.Time
}

// accountPlace is where a password hash belongs, for its Binding.
func accountPlace(username string) Address { return Address{Secret: username} }

// AddAccount creates an account and returns the one-time code its owner sets a
// password with. It returns ErrTaken if there ever was one of that name.
func (s *Store) AddAccount(ctx context.Context, username string) (redact.Value, time.Time, error) {
	return s.issueSetupCode(ctx, username, func(q *db.Queries) error {
		n, err := q.AddAccount(ctx, username)
		if err == nil && n == 0 {
			err = ErrTaken
		}
		return err
	})
}

// ResetAccount takes away an account's password, ends its sessions, lifts its
// login limits and returns a new setup code.
func (s *Store) ResetAccount(ctx context.Context, username string) (redact.Value, time.Time, error) {
	return s.issueSetupCode(ctx, username, func(*db.Queries) error { return nil })
}

func (s *Store) issueSetupCode(ctx context.Context, username string, first func(*db.Queries) error) (redact.Value, time.Time, error) {
	code := strings.ToLower(rand.Text()) // at least 128 random bits
	var expires time.Time
	if !ValidName(username) {
		return redact.Value{}, expires, fmt.Errorf("%w username", ErrInvalid)
	}
	err := s.inAccounts(ctx, func(q *db.Queries, _ kek, h hashes) error {
		if err := first(q); err != nil {
			return err
		}
		row, err := lockAccount(ctx, q, username)
		if err != nil {
			return err
		}
		if row.Account.Disabled {
			return ErrDisabled
		}
		expires = row.Now.Add(setupCodeTTL).Truncate(time.Microsecond)
		if err := q.SetSetupCode(ctx, db.SetSetupCodeParams{Username: username, SetupMac: h.setup(username, expires, code), SetupExpiresAt: &expires}); err != nil {
			return err
		}
		if _, err := q.DeleteSessionsOf(ctx, db.DeleteSessionsOfParams{Method: MethodPassword, Identity: username}); err != nil {
			return err
		}
		return q.DeleteLimitsOf(ctx, h.account(username))
	})
	if err != nil {
		return redact.Value{}, time.Time{}, fmt.Errorf("issue a setup code: %w", err)
	}
	return redact.New([]byte(code)), expires, nil
}

// DisableAccount ends an account for good, with its sessions.
func (s *Store) DisableAccount(ctx context.Context, username string) error {
	if !ValidName(username) {
		return fmt.Errorf("disable the account: %w", ErrNotFound)
	}
	err := s.inAccounts(ctx, func(q *db.Queries, _ kek, _ hashes) error {
		n, err := q.DisableAccount(ctx, username)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		_, err = q.DeleteSessionsOf(ctx, db.DeleteSessionsOfParams{Method: MethodPassword, Identity: username})
		return err
	})
	if err != nil {
		return fmt.Errorf("disable the account: %w", err)
	}
	return nil
}

// UnlockAccount lifts the login limits on an account. Limits on an address
// over all accounts stay.
func (s *Store) UnlockAccount(ctx context.Context, username string) error {
	err := s.inAccounts(ctx, func(q *db.Queries, _ kek, h hashes) error {
		if _, err := lockAccount(ctx, q, username); err != nil {
			return err
		}
		return q.DeleteLimitsOf(ctx, h.account(username))
	})
	if err != nil {
		return fmt.Errorf("unlock the account: %w", err)
	}
	return nil
}

// Accounts lists every account.
func (s *Store) Accounts(ctx context.Context) ([]Account, error) {
	rows, err := s.queries().ListAccounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	list := make([]Account, len(rows))
	for i, r := range rows {
		list[i] = Account{r.Username, r.Disabled, r.HasPassword, r.CreatedAt}
	}
	return list, nil
}

// Credential is what a password is checked against.
type Credential struct {
	// Hash is empty when nobody can log in as this username.
	Hash     redact.Value
	revision int64
}

// Credential reads the password hash of username, which can be any text. For
// one that has none it returns an empty Credential and no error.
func (s *Store) Credential(ctx context.Context, username string) (Credential, error) {
	if !ValidName(username) {
		username = "" // the same work, with text Postgres accepts
	}
	row, err := s.queries().ReadAccount(ctx, username)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (row.Account.Disabled || row.Account.Password == nil) {
		return Credential{}, nil
	}
	if err != nil {
		return Credential{}, fmt.Errorf("read account: %w", err)
	}
	k, err := s.openKEK(row.Store)
	if err != nil {
		return Credential{}, err
	}
	hash, err := envelope.Open(k.key, k.bind(envelope.PurposePassword, accountPlace(username), row.Account.Revision), row.Account.Password)
	if err != nil {
		return Credential{}, fmt.Errorf("decrypt a password hash: %w", err)
	}
	return Credential{redact.New(hash), row.Account.Revision}, nil
}

// Login starts a session for username, whose password was checked against c.
// It returns ErrLogin if the password was changed or taken away since. A new
// hash of the same password, if there is one, replaces the old.
func (s *Store) Login(ctx context.Context, username string, c Credential, rehashed redact.Value) (token redact.Value, session Session, err error) {
	err = s.inAccounts(ctx, func(q *db.Queries, k kek, _ hashes) error {
		row, err := lockAccount(ctx, q, username)
		if err != nil {
			return notFoundIsLogin(err)
		}
		if row.Account.Disabled || row.Account.Password == nil || row.Account.Revision != c.revision {
			return ErrLogin
		}
		if len(rehashed.Reveal()) > 0 {
			if err := setPassword(ctx, q, k, username, c.revision, rehashed); err != nil {
				return err
			}
		}
		token, session, err = s.newSession(ctx, q, MethodPassword, username, "", personTTL)
		return err
	})
	if err != nil {
		return redact.Value{}, Session{}, fmt.Errorf("log in: %w", err)
	}
	return token, session, nil
}

// ChangePassword replaces the hash of a password that was checked against c,
// and ends every session of username but the one named keep.
func (s *Store) ChangePassword(ctx context.Context, username string, c Credential, hash redact.Value, keep string) error {
	err := s.inAccounts(ctx, func(q *db.Queries, k kek, _ hashes) error {
		row, err := lockAccount(ctx, q, username)
		if err != nil {
			return notFoundIsLogin(err)
		}
		if row.Account.Disabled || row.Account.Password == nil || row.Account.Revision != c.revision {
			return ErrLogin
		}
		if err := setPassword(ctx, q, k, username, c.revision+1, hash); err != nil {
			return err
		}
		_, err = q.DeleteSessionsOf(ctx, db.DeleteSessionsOfParams{Method: MethodPassword, Identity: username, Keep: keep})
		return err
	})
	if err != nil {
		return fmt.Errorf("change the password: %w", err)
	}
	return nil
}

// CheckSetupCode returns ErrLogin unless code would set up username now. Use
// it before the work of hashing; Setup checks again.
func (s *Store) CheckSetupCode(ctx context.Context, username string, code redact.Value) error {
	return s.inAccounts(ctx, func(q *db.Queries, _ kek, h hashes) error { return checkSetup(ctx, q, h, username, code) })
}

// Setup uses up a setup code: it sets username's first or next password and
// starts a session.
func (s *Store) Setup(ctx context.Context, username string, code, hash redact.Value) (token redact.Value, session Session, err error) {
	err = s.inAccounts(ctx, func(q *db.Queries, k kek, h hashes) error {
		if err := checkSetup(ctx, q, h, username, code); err != nil {
			return err
		}
		row, err := lockAccount(ctx, q, username)
		if err != nil {
			return err
		}
		if err := setPassword(ctx, q, k, username, row.Account.Revision+1, hash); err != nil {
			return err
		}
		token, session, err = s.newSession(ctx, q, MethodPassword, username, "", personTTL)
		return err
	})
	if err != nil {
		return redact.Value{}, Session{}, fmt.Errorf("set up the account: %w", err)
	}
	return token, session, nil
}

// EndSessionsOf ends every session of a person and returns how many.
func (s *Store) EndSessionsOf(ctx context.Context, username string) (int64, error) {
	if !ValidName(username) {
		return 0, nil
	}
	n, err := s.queries().DeleteSessionsOf(ctx, db.DeleteSessionsOfParams{Method: MethodPassword, Identity: username})
	if err != nil {
		return 0, fmt.Errorf("end sessions: %w", err)
	}
	return n, nil
}

// Sessions lists the sessions that have not ended. The list is only as true as
// the database: unlike Authenticate, it does not check that rows are genuine.
func (s *Store) Sessions(ctx context.Context) ([]Session, error) {
	rows, err := s.queries().ListSessions(ctx)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	list := make([]Session, len(rows))
	for i, r := range rows {
		list[i] = Session(r)
	}
	return list, nil
}

func checkSetup(ctx context.Context, q *db.Queries, h hashes, username string, code redact.Value) error {
	if !ValidName(username) {
		return ErrLogin
	}
	row, err := lockAccount(ctx, q, username)
	if err != nil {
		return notFoundIsLogin(err)
	}
	a := row.Account
	if a.Disabled || a.SetupMac == nil || a.SetupExpiresAt == nil || !row.Now.Before(*a.SetupExpiresAt) ||
		!hmac.Equal(a.SetupMac, h.setup(username, *a.SetupExpiresAt, string(code.Reveal()))) {
		return ErrLogin
	}
	return nil
}

func setPassword(ctx context.Context, q *db.Queries, k kek, username string, revision int64, hash redact.Value) error {
	sealed, err := envelope.Seal(k.key, k.bind(envelope.PurposePassword, accountPlace(username), revision), hash.Reveal())
	if err != nil {
		return err
	}
	return q.SetPassword(ctx, db.SetPasswordParams{Username: username, Password: sealed, Revision: revision})
}

func lockAccount(ctx context.Context, q *db.Queries, username string) (db.LockAccountRow, error) {
	if !ValidName(username) {
		return db.LockAccountRow{}, ErrNotFound
	}
	row, err := q.LockAccount(ctx, username)
	if errors.Is(err, pgx.ErrNoRows) {
		return row, ErrNotFound
	}
	return row, err
}

func notFoundIsLogin(err error) error {
	if errors.Is(err, ErrNotFound) {
		return ErrLogin
	}
	return err
}

// inAccounts is inWrite with the hashes that need the session key.
func (s *Store) inAccounts(ctx context.Context, f func(*db.Queries, kek, hashes) error) error {
	return s.inTx(ctx, func(q *db.Queries) error {
		row, err := q.LockStoreForWrite(ctx)
		if err != nil {
			return storeError(err)
		}
		k, err := s.openKEK(row)
		if err != nil {
			return err
		}
		key, err := s.openSessionKey(row)
		if err != nil {
			return err
		}
		return f(q, k, hashes{key, row.ID})
	})
}

// hashes makes the keyed hashes that stand for setup codes and for whom a
// login limit counts.
type hashes struct {
	key     redact.Value
	storeID string
}

func (h hashes) setup(username string, expires time.Time, code string) []byte {
	return envelope.MAC(h.key, "setup-code", h.storeID, username, strconv.FormatInt(expires.UnixMicro(), 10), code)
}

func (h hashes) account(username string) []byte {
	return envelope.MAC(h.key, "limit-account", h.storeID, username)
}

func (h hashes) accountFrom(username, address string) []byte {
	return envelope.MAC(h.key, "limit-account-address", h.storeID, username, address)
}

func (h hashes) address(address string) []byte {
	return envelope.MAC(h.key, "limit-address", h.storeID, address)
}

// The login limits.
const (
	freeFailures = 5 // for one account from one address, before the delays start
	maxDelay     = 15 * time.Minute

	accountFailures, accountWindow = 100, time.Hour
	addressFailures, addressWindow = 30, 15 * time.Minute

	forgetAfter = 24 * time.Hour
)

// ThrottledError is returned when a login has to wait.
type ThrottledError struct{ Wait time.Duration }

func (e *ThrottledError) Error() string { return "too many failed logins" }

// limit is one count that an attempt is in.
type limit struct {
	key, account []byte
	max          int32         // failures allowed in window; 0 for the count that delays instead
	window       time.Duration // after which the count starts over
}

// Attempt is one login that was counted as a failure before it was checked.
type Attempt struct {
	limits []limit
}

// BeginAttempt counts a login by username from address as a failure, or
// returns a *ThrottledError without counting it. Because the count is in
// Postgres and comes first, guesses made at the same time on several servers
// all count. username can be any text.
func (s *Store) BeginAttempt(ctx context.Context, username, address string) (Attempt, error) {
	fail := func(err error) (Attempt, error) { return Attempt{}, fmt.Errorf("count the login: %w", err) }
	q := s.queries()
	if err := q.DeleteOldLimits(ctx); err != nil {
		return fail(err)
	}
	row, err := q.ReadStore(ctx)
	if err != nil {
		return fail(storeError(err))
	}
	key, err := s.openSessionKey(row)
	if err != nil {
		return fail(err)
	}
	h := hashes{key, row.ID}
	account := h.account(username)
	limits := []limit{
		{h.accountFrom(username, address), account, 0, forgetAfter},
		{account, account, accountFailures, accountWindow},
		{h.address(address), nil, addressFailures, addressWindow},
	}
	// Everyone locks in the same order, so two logins cannot deadlock.
	slices.SortFunc(limits, func(a, b limit) int { return bytes.Compare(a.key, b.key) })
	err = s.inTx(ctx, func(q *db.Queries) error {
		var wait time.Duration
		updates := make([]db.SetLimitParams, len(limits))
		for i, l := range limits {
			row, err := q.LockLimit(ctx, db.LockLimitParams{Key: l.key, Account: l.account})
			if err != nil {
				return err
			}
			u := db.SetLimitParams{Key: l.key, Failures: row.Failures, Since: row.Since, NextAt: row.NextAt}
			if row.Now.Sub(row.Since) >= l.window {
				u.Failures, u.Since = 0, row.Now
			}
			if l.max > 0 && u.Failures >= l.max {
				wait = max(wait, u.Since.Add(l.window).Sub(row.Now))
			}
			wait = max(wait, u.NextAt.Sub(row.Now))
			u.Failures++
			if l.max == 0 {
				u.Since = row.Now
				u.NextAt = row.Now.Add(delayAfter(u.Failures))
			}
			updates[i] = u
		}
		if wait > 0 {
			return &ThrottledError{wait}
		}
		for _, u := range updates {
			if err := q.SetLimit(ctx, u); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fail(err)
	}
	return Attempt{limits}, nil
}

// delayAfter is how long the next login has to wait after failures of them.
func delayAfter(failures int32) time.Duration {
	if failures < freeFailures {
		return 0
	}
	return min(maxDelay, time.Second<<min(failures-freeFailures, 20))
}

// Succeeded takes back the count of an attempt that was right, and forgets the
// earlier failures of that account from that address.
func (s *Store) Succeeded(ctx context.Context, a Attempt) error { return s.settle(ctx, a, true) }

// NotChecked takes back the count of an attempt whose password was never
// looked at.
func (s *Store) NotChecked(ctx context.Context, a Attempt) error { return s.settle(ctx, a, false) }

func (s *Store) settle(ctx context.Context, a Attempt, forget bool) error {
	err := s.inTx(ctx, func(q *db.Queries) error {
		for _, l := range a.limits {
			settle := q.RefundLimit
			if forget && l.max == 0 {
				settle = q.DeleteLimit
			}
			if err := settle(ctx, l.key); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("take back a login's count: %w", err)
	}
	return nil
}
