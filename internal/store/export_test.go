package store

import (
	"context"
	"time"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/redact"
)

// SetSetupExpiry makes code a genuine setup code that ends after ttl.
func (s *Store) SetSetupExpiry(ctx context.Context, username string, code redact.Value, ttl time.Duration) error {
	return s.inAccounts(ctx, func(q *db.Queries, _ kek, h hashes) error {
		expires := time.Now().Add(ttl).Truncate(time.Microsecond)
		return q.SetSetupCode(ctx, db.SetSetupCodeParams{Username: username, SetupMac: h.setup(username, expires, string(code.Reveal())), SetupExpiresAt: &expires})
	})
}
