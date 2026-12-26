// Package account logs people in with a password and lets them change it. It
// puts the steps in the order that makes them safe: an attempt is counted
// first, then the password is checked, then the store acts on the result only
// if the password is still the one that was checked. The rules for passwords
// are in internal/password, and the counts and sessions in internal/store.
package account

import (
	"context"
	"errors"
	"net/netip"

	"github.com/autobutler-org/fob/internal/password"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
)

// Service logs people in on one server.
type Service struct {
	Store  *store.Store
	Hasher *password.Hasher
}

// Login checks a password and starts a session. Whatever is wrong with the
// username or the password, the error is store.ErrLogin and one hash was
// computed. remote is the client's address and port.
func (s Service) Login(ctx context.Context, username string, pw redact.Value, remote string) (redact.Value, store.Session, error) {
	credential, rehashed, err := s.check(ctx, username, pw, remote)
	if err != nil {
		return redact.Value{}, store.Session{}, err
	}
	return s.Store.Login(ctx, username, credential, rehashed)
}

// Setup sets username's password with a one-time code, and starts a session.
func (s Service) Setup(ctx context.Context, username string, code, pw redact.Value, remote string) (token redact.Value, session store.Session, err error) {
	if err := password.Check(username, pw); err != nil {
		return token, session, err
	}
	attempt, err := s.Store.BeginAttempt(ctx, username, network(remote))
	if err != nil {
		return token, session, err
	}
	if err := s.Store.CheckSetupCode(ctx, username, code); err != nil {
		return token, session, err
	}
	hash, err := s.Hasher.Hash(ctx, pw)
	if err != nil {
		return token, session, s.notChecked(ctx, attempt, err)
	}
	if token, session, err = s.Store.Setup(ctx, username, code, hash); err != nil {
		return token, session, err
	}
	return token, session, s.Store.Succeeded(ctx, attempt)
}

// ChangePassword replaces the password of the person who holds session, and
// ends their other sessions.
func (s Service) ChangePassword(ctx context.Context, session store.Session, current, next redact.Value, remote string) error {
	if err := password.Check(session.Identity, next); err != nil {
		return err
	}
	credential, _, err := s.check(ctx, session.Identity, current, remote)
	if err != nil {
		return err
	}
	hash, err := s.Hasher.Hash(ctx, next)
	if err != nil {
		return err
	}
	return s.Store.ChangePassword(ctx, session.Identity, credential, hash, session.ID)
}

func (s Service) check(ctx context.Context, username string, pw redact.Value, remote string) (c store.Credential, rehashed redact.Value, err error) {
	attempt, err := s.Store.BeginAttempt(ctx, username, network(remote))
	if err != nil {
		return c, rehashed, err
	}
	if c, err = s.Store.Credential(ctx, username); err != nil {
		return c, rehashed, err
	}
	ok, rehashed, err := s.Hasher.Verify(ctx, c.Hash, pw)
	if err != nil {
		return c, rehashed, s.notChecked(ctx, attempt, err)
	}
	if !ok {
		return c, rehashed, store.ErrLogin
	}
	return c, rehashed, s.Store.Succeeded(ctx, attempt)
}

// notChecked gives back an attempt that found the server busy, so that a flood
// of logins does not lock out the people it holds up.
func (s Service) notChecked(ctx context.Context, attempt store.Attempt, err error) error {
	if errors.Is(err, password.ErrBusy) {
		return errors.Join(err, s.Store.NotChecked(ctx, attempt))
	}
	return err
}

// network is what a client counts as: its IPv4 address, or its IPv6 /64,
// which is what one customer gets.
func network(remote string) string {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return "unknown"
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is4() {
		return ip.String()
	}
	prefix, err := ip.Prefix(64)
	if err != nil {
		return "unknown"
	}
	return prefix.String()
}
