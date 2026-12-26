// Package password hashes passwords with Argon2id and says which passwords are
// acceptable. It runs a few hashes at a time, because each takes 64 MiB. It
// stores nothing and does not count attempts; internal/store does.
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/autobutler-org/fob/internal/redact"
	"golang.org/x/crypto/argon2"
)

var (
	// ErrBusy is returned when no hashing slot came free in time.
	ErrBusy = errors.New("too many passwords are being checked at once")
	// ErrWeak is returned for a password that Check refuses.
	ErrWeak = errors.New("a password needs 15 to 128 characters and must not contain the username")
)

const (
	minLength, maxLength = 15, 128 // characters

	// slots is how many hashes run at once on one server: 256 MiB of them.
	slots = 4
	// maxWait is how long a caller waits for a slot.
	maxWait = 2 * time.Second

	saltSize, hashSize = 16, 32
)

// Check returns ErrWeak unless pw may become username's password.
func Check(username string, pw redact.Value) error {
	text := string(pw.Reveal())
	if n := utf8.RuneCountInString(text); !utf8.ValidString(text) || n < minLength || n > maxLength ||
		strings.Contains(strings.ToLower(text), strings.ToLower(username)) {
		return ErrWeak
	}
	return nil
}

// Params is the cost of an Argon2id hash.
type Params struct {
	MemoryKiB, Passes uint32
	Lanes             uint8
}

// Standard is the cost of every new hash.
var Standard = Params{MemoryKiB: 64 << 10, Passes: 3, Lanes: 1}

// Hasher hashes for one server.
type Hasher struct {
	params  Params
	slots   chan struct{}
	maxWait time.Duration
	waited  func(ctx context.Context, wait time.Duration, ok bool)
	derive  func(password, salt []byte, p Params) []byte
}

// New returns a Hasher that makes hashes of cost p. It calls waited once for
// each hash asked for, with the time spent waiting for a slot and whether one
// came free.
func New(p Params, waited func(ctx context.Context, wait time.Duration, ok bool)) *Hasher {
	return &Hasher{p, make(chan struct{}, slots), maxWait, waited, func(password, salt []byte, p Params) []byte {
		return argon2.IDKey(password, salt, p.Passes, p.MemoryKiB, p.Lanes, hashSize)
	}}
}

// slot waits for a hashing slot. Call release when done with it.
func (h *Hasher) slot(ctx context.Context) (release func(), err error) {
	start := time.Now()
	timer := time.NewTimer(h.maxWait)
	defer timer.Stop()
	select {
	case h.slots <- struct{}{}:
	case <-timer.C:
		err = ErrBusy
	case <-ctx.Done():
		err = ctx.Err()
	}
	h.waited(ctx, time.Since(start), err == nil)
	if err != nil {
		return nil, err
	}
	return func() { <-h.slots }, nil
}

// Hash returns a hash of pw with a random salt and its cost.
func (h *Hasher) Hash(ctx context.Context, pw redact.Value) (redact.Value, error) {
	release, err := h.slot(ctx)
	if err != nil {
		return redact.Value{}, err
	}
	defer release()
	return h.hash(pw), nil
}

func (h *Hasher) hash(pw redact.Value) redact.Value {
	salt := make([]byte, saltSize)
	_, _ = rand.Read(salt) // never fails; it ends the program instead
	b64 := base64.RawStdEncoding.EncodeToString
	return redact.New(fmt.Appendf(nil, layout+"$%s$%s", argon2.Version, h.params.MemoryKiB, h.params.Passes, h.params.Lanes,
		b64(salt), b64(h.derive(pw.Reveal(), salt, h.params))))
}

const layout = "$argon2id$v=%d$m=%d,t=%d,p=%d"

// Verify reports whether pw is what hash was made from. An empty hash matches
// nothing and costs as much as a real one, so that the time does not say
// whether there is an account. When pw is right and hash has another cost than
// new ones, rehashed is a new hash of it.
func (h *Hasher) Verify(ctx context.Context, hash, pw redact.Value) (ok bool, rehashed redact.Value, err error) {
	params, salt, want := h.params, make([]byte, saltSize), make([]byte, hashSize)
	known := len(hash.Reveal()) > 0
	if known {
		if params, salt, want, err = parse(string(hash.Reveal())); err != nil {
			return false, redact.Value{}, err
		}
	}
	release, err := h.slot(ctx)
	if err != nil {
		return false, redact.Value{}, err
	}
	defer release()
	same := subtle.ConstantTimeCompare(h.derive(pw.Reveal(), salt, params), want) == 1
	if !same || !known {
		return false, redact.Value{}, nil
	}
	if params != h.params {
		rehashed = h.hash(pw)
	}
	return true, rehashed, nil
}

func parse(hash string) (p Params, salt, sum []byte, err error) {
	bad := errors.New("a stored password hash is not one fob writes")
	parts := strings.Split(hash, "$")
	if len(parts) != 6 {
		return p, nil, nil, bad
	}
	var version int
	if n, err := fmt.Sscanf(strings.Join(parts[:4], "$"), layout, &version, &p.MemoryKiB, &p.Passes, &p.Lanes); err != nil || n != 4 || version != argon2.Version || p.Passes == 0 || p.Lanes == 0 {
		return p, nil, nil, bad
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	sum, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(sum) != hashSize {
		return p, nil, nil, bad
	}
	return p, salt, sum, nil
}
