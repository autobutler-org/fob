package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/jackc/pgx/v5"
)

// WorkloadSource is what the failed logins of workloads count under. The role
// is in it because pods and jobs share addresses, and one that is set up wrong
// must not keep the others out. Use empty names for an issuer or a role that
// is not in the config, so that nobody can make up new counts.
type WorkloadSource struct{ Issuer, Role, Address string }

func (h hashes) workload(from WorkloadSource) []byte {
	return envelope.MAC(h.key, "limit-workload", h.storeID, from.Issuer, from.Role, from.Address)
}

func (s *Store) workloadLimit(ctx context.Context, from WorkloadSource) ([]byte, error) {
	row, err := db.New(s.pool).ReadStore(ctx)
	if err != nil {
		return nil, storeError(err)
	}
	key, err := s.openSessionKey(row)
	if err != nil {
		return nil, err
	}
	return hashes{key, row.ID}.workload(from), nil
}

// CheckWorkloadLimit returns a *ThrottledError if too many logins from there
// have failed. Unlike a password, a signature cannot be guessed, so failures
// are counted after the check and many good logins at once never add up.
func (s *Store) CheckWorkloadLimit(ctx context.Context, from WorkloadSource) error {
	key, err := s.workloadLimit(ctx, from)
	if err != nil {
		return fmt.Errorf("check the login limit: %w", err)
	}
	row, err := db.New(s.pool).ReadLimit(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check the login limit: %w", err)
	}
	if wait := row.Since.Add(addressWindow).Sub(row.Now); row.Failures >= addressFailures && wait > 0 {
		return &ThrottledError{wait}
	}
	return nil
}

// CountWorkloadFailure counts a login that was refused.
func (s *Store) CountWorkloadFailure(ctx context.Context, from WorkloadSource) error {
	key, err := s.workloadLimit(ctx, from)
	if err != nil {
		return fmt.Errorf("count the login: %w", err)
	}
	q := db.New(s.pool)
	if err := q.DeleteOldLimits(ctx); err != nil {
		return fmt.Errorf("count the login: %w", err)
	}
	if err := q.CountFailure(ctx, db.CountFailureParams{Key: key, Seconds: addressWindow.Seconds()}); err != nil {
		return fmt.Errorf("count the login: %w", err)
	}
	return nil
}
