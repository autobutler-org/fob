package store

import (
	"context"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/jackc/pgx/v5"
)

// VerifyAuditIn is VerifyAudit in a transaction that a test has tampered in.
func (s *Store) VerifyAuditIn(ctx context.Context, tx pgx.Tx) error {
	_, err := s.verifyAudit(ctx, db.New(tx))
	return err
}

// SetSetupExpiry makes code a genuine setup code that ends after ttl.
func (s *Store) SetSetupExpiry(ctx context.Context, username string, code redact.Value, ttl time.Duration) error {
	return s.inAccounts(ctx, func(q *db.Queries, _ kek, h hashes) error {
		expires := time.Now().Add(ttl).Truncate(time.Microsecond)
		return q.SetSetupCode(ctx, db.SetSetupCodeParams{Username: username, SetupMac: h.setup(username, expires, string(code.Reveal())), SetupExpiresAt: &expires})
	})
}
