package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/jackc/pgx/v5"
)

// ErrNoSession is returned for a token that opens no session: it was never
// issued, has ended or was revoked, or its row was tampered with.
var ErrNoSession = errors.New("no such session")

// Session is one login. It says who, not what they may do: the server works
// that out from its config on every request.
type Session struct {
	ID string
	// Method is how the holder proved who they are.
	Method, Identity, Role string
	CreatedAt, ExpiresAt   time.Time
}

const tokenPrefix = "fob_"

// NewSession issues a session and returns its token, which is not stored and
// cannot be shown again.
func (s *Store) NewSession(ctx context.Context, method, identity, role string, ttl time.Duration) (token redact.Value, session Session, err error) {
	// In a write, so that the session key cannot be replaced meanwhile.
	err = s.inAccounts(ctx, func(q *db.Queries, _ kek, _ hashes) error {
		token, session, err = s.newSession(ctx, q, method, identity, role, ttl)
		return err
	})
	if err != nil {
		return redact.Value{}, Session{}, err
	}
	return token, session, nil
}

func (s *Store) newSession(ctx context.Context, q *db.Queries, method, identity, role string, ttl time.Duration) (redact.Value, Session, error) {
	fail := func(err error) (redact.Value, Session, error) {
		return redact.Value{}, Session{}, fmt.Errorf("start session: %w", err)
	}
	if err := q.DeleteExpiredSessions(ctx); err != nil {
		return fail(err)
	}
	row, err := q.ReadStoreAndClock(ctx)
	if err != nil {
		return fail(storeError(err))
	}
	key, err := s.openSessionKey(row.Store)
	if err != nil {
		return fail(err)
	}
	random := make([]byte, 32)
	_, _ = rand.Read(random) // never fails; it ends the program instead
	secret := base64.RawURLEncoding.EncodeToString(random)
	session := Session{newID(), method, identity, role, row.Now, row.Now.Add(ttl).Truncate(time.Microsecond)}
	err = q.InsertSession(ctx, db.InsertSessionParams{
		ID: session.ID, Method: method, Identity: identity, Role: role,
		CreatedAt: session.CreatedAt, ExpiresAt: session.ExpiresAt, Mac: sessionMAC(key, row.Store.ID, session, secret),
	})
	if err != nil {
		return fail(err)
	}
	return redact.New([]byte(tokenPrefix + session.ID + "_" + secret)), session, nil
}

// Authenticate returns the session that token opens. It asks the database
// every time, so a session revoked through one server ends on all of them.
func (s *Store) Authenticate(ctx context.Context, token redact.Value) (Session, error) {
	rest, ok := strings.CutPrefix(string(token.Reveal()), tokenPrefix)
	id, secret, ok2 := strings.Cut(rest, "_")
	if !ok || !ok2 {
		return Session{}, ErrNoSession
	}
	if !ValidName(id) {
		return Session{}, ErrNoSession
	}
	row, err := s.queries().ReadSession(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, fmt.Errorf("read session: %w", err)
	}
	key, err := s.openSessionKey(row.Store)
	if err != nil {
		return Session{}, err
	}
	r := row.Session
	session := Session{r.ID, r.Method, r.Identity, r.Role, r.CreatedAt, r.ExpiresAt}
	if !hmac.Equal(sessionMAC(key, row.Store.ID, session, secret), r.Mac) {
		return Session{}, ErrNoSession
	}
	return session, nil
}

// EndSession revokes one session.
func (s *Store) EndSession(ctx context.Context, id string) error {
	if !ValidName(id) {
		return ErrNoSession
	}
	n, err := s.queries().DeleteSession(ctx, id)
	if err != nil {
		return fmt.Errorf("end session: %w", err)
	}
	if n == 0 {
		return ErrNoSession
	}
	return nil
}

func sessionMAC(key redact.Value, storeID string, s Session, secret string) []byte {
	return envelope.MAC(key, "session", storeID, s.ID, s.Method, s.Identity, s.Role,
		strconv.FormatInt(s.CreatedAt.UnixMicro(), 10), strconv.FormatInt(s.ExpiresAt.UnixMicro(), 10), secret)
}
