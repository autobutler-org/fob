package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/autobutler-org/fob/internal/db"
)

// Server is one server that runs on this store. Nothing here is secret or
// authenticated: it only helps an operator to see that servers differ.
type Server struct {
	ID string
	// Version is the release, and Config a digest of the config file.
	Version, Config string
}

// NewServer returns a server of that version and config, with a new ID.
func NewServer(version, config string) Server { return Server{newID(), version, config} }

// Beat notes that server runs. It is listed for a minute after each call.
func (s *Store) Beat(ctx context.Context, server Server) error {
	if err := s.queries().Beat(ctx, db.BeatParams{ID: server.ID, Version: server.Version, Config: server.Config}); err != nil {
		return fmt.Errorf("record that this server runs: %w", err)
	}
	return nil
}

// Forget takes server off the list, and those that ended long ago without
// doing so.
func (s *Store) Forget(ctx context.Context, server Server) error {
	if err := errors.Join(s.queries().ForgetServer(ctx, server.ID), s.queries().ForgetStaleServers(ctx)); err != nil {
		return fmt.Errorf("forget the servers that ended: %w", err)
	}
	return nil
}

// Servers lists the servers that run now. One that was killed is on the list
// for up to a minute.
func (s *Store) Servers(ctx context.Context) ([]Server, error) {
	rows, err := s.queries().ListServers(ctx)
	if err != nil {
		return nil, fmt.Errorf("list the servers: %w", err)
	}
	servers := make([]Server, len(rows))
	for i, r := range rows {
		servers[i] = Server(r)
	}
	return servers, nil
}

// Clock returns the database's time, which every server goes by.
func (s *Store) Clock(ctx context.Context) (time.Time, error) {
	now, err := s.queries().ReadClock(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("read the database's clock: %w", err)
	}
	return now, nil
}

// CheckKeys returns an error that names the fix when the store lacks a key
// that Open does without.
func (s *Store) CheckKeys(ctx context.Context) error {
	row, err := s.queries().ReadStore(ctx)
	if err != nil {
		return storeError(err)
	}
	_, err = s.openSessionKey(row)
	return err
}
