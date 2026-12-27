// Package rotate replaces credentials on a schedule. A Worker takes each rotation
// from one saved state to the next, and a Rotator is how one kind of credential
// is made, tried and revoked.
//
// It keeps nothing: the store has the state, and any server can go on where
// another one stopped. It has no clock of its own but for how long a call may
// take. Its errors never go into a log or a metric, because those of a service
// can hold anything.
package rotate

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

// The kinds of rotator.
const (
	// KindRandom makes a random value.
	KindRandom = "random"
	// KindPostgres alternates between two login roles of a Postgres server.
	KindPostgres = "postgres"
	// KindExternal is for what a workflow or a person rotates. Fob only tells
	// when that is late.
	KindExternal = "external"
	// KindSpaces makes access keys for DigitalOcean Spaces.
	KindSpaces = "digitalocean-spaces"
)

// Kinds lists every kind.
func Kinds() []string { return []string{KindRandom, KindPostgres, KindSpaces, KindExternal} }

var (
	// ErrUnsuitable is returned for a secret that its rotator cannot rotate.
	ErrUnsuitable = errors.New("the fields of the secret do not fit its rotator")
	// ErrNoRotator is returned for a secret that Fob does not rotate.
	ErrNoRotator = errors.New("this server has no rotator for it")
	// ErrInUse is returned while someone uses a credential that is about to stop
	// working.
	ErrInUse = errors.New("something is still connected with it")
	// ErrAdmin is returned when there is no credential to change others with.
	ErrAdmin = errors.New("the secret that admin names is not set, or has no field url")
	// ErrPrivileges is returned when that credential may not do what it has to.
	ErrPrivileges = errors.New("run this as an administrator of that Postgres")
	// ErrOwnStore is returned for Fob's own database.
	ErrOwnStore = errors.New("this database holds a Fob store, and Fob does not rotate its own credential: name another secret under rotators, and change this one by hand")
	// ErrCall is returned for whatever error a Rotator had.
	ErrCall = errors.New("the rotator failed")
)

const (
	defaultGrace    = "24h"
	defaultLength   = 43
	defaultAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	// minBits is the least randomness of a value.
	minBits   = 128
	maxLength = 4096
)

// Settings say how to rotate one secret in one environment. They come from the
// server config, and a rotation keeps those it began with.
type Settings struct {
	With string `json:"with" yaml:"with"`
	// Grace is how long the old credential goes on working.
	Grace string `json:"grace,omitempty" yaml:"grace"`
	// Length and Alphabet are for random values.
	Length   int    `json:"length,omitempty"   yaml:"length"`
	Alphabet string `json:"alphabet,omitempty" yaml:"alphabet"`
	// Admin is the PROJECT/SECRET/ENV in this store that has the credential which
	// may change the two Roles. Both are for Postgres.
	Admin string    `json:"admin,omitempty" yaml:"admin"`
	Roles [2]string `json:"roles,omitzero"  yaml:"roles"`
	// Token is the PROJECT/SECRET/ENV that has the token for the provider's API.
	Token string `json:"token,omitempty" yaml:"token"`
	// Region, Buckets and FullAccess are for access keys. Buckets has what a key
	// may do in each.
	Region     string            `json:"region,omitempty"      yaml:"region"`
	Buckets    map[string]string `json:"buckets,omitempty"     yaml:"buckets"`
	FullAccess bool              `json:"full_access,omitempty" yaml:"full_access"`
	// NeedsBackup is set unless the servers make no backups. The old credential
	// is then kept until a backup has the new one.
	NeedsBackup bool `json:"needs_backup,omitempty" yaml:"-"`
}

// Automatic reports whether Fob does the rotation itself.
func (s Settings) Automatic() bool { return s.With != KindExternal }

// Complete fills in defaults and returns every mistake.
func (s Settings) Complete() (Settings, error) {
	switch s.With {
	case KindExternal:
		if !reflect.DeepEqual(s, Settings{With: KindExternal}) {
			return s, errors.New("external takes no other settings: the workflow that rotates the secret has them")
		}
		return s, nil
	case KindRandom, KindPostgres, KindSpaces:
	default:
		return s, fmt.Errorf("with: %q is not a rotator: use one of %s", s.With, strings.Join(Kinds(), ", "))
	}
	var errs []error
	if s.Grace == "" {
		s.Grace = defaultGrace
	}
	if _, ok := shape.ParsePeriod(s.Grace); !ok {
		errs = append(errs, errors.New("grace: use a number of hours or days, such as 24h or 7d"))
	}
	switch s.With {
	case KindPostgres:
		return s, errors.Join(append(errs, s.checkPostgres())...)
	case KindSpaces:
		return s, errors.Join(append(errs, s.checkSpaces())...)
	}
	if !reflect.DeepEqual(s, Settings{With: s.With, Grace: s.Grace, Length: s.Length, Alphabet: s.Alphabet}) {
		errs = append(errs, errors.New("random takes only grace, length and alphabet"))
	}
	if s.Length == 0 {
		s.Length = defaultLength
	}
	if s.Alphabet == "" {
		s.Alphabet = defaultAlphabet
	}
	seen := map[rune]bool{}
	for _, c := range s.Alphabet {
		if c < '!' || c > '~' || seen[c] {
			errs = append(errs, errors.New("alphabet: list each character once, from the visible ones of ASCII"))
			break
		}
		seen[c] = true
	}
	if bits := float64(s.Length) * math.Log2(float64(len(s.Alphabet))); s.Length < 0 || s.Length > maxLength || bits < minBits {
		errs = append(errs, fmt.Errorf("length: a value needs at least %d random bits, such as 22 letters and digits, and at most %d characters", minBits, maxLength))
	}
	return s, errors.Join(errs...)
}

// Job is what a Rotator gets to know about a rotation.
type Job struct {
	// ID is what a new credential is named after.
	ID string
	store.Address
	Settings Settings
	// Old are the fields of the version that is replaced, or nil if they are
	// gone.
	Old Fields
	// Admin are the fields of the secret that Settings.Admin names. They are
	// there until the rotation is finished.
	Admin Fields
}

// Fields is the content of one version of a secret.
type Fields = map[string]redact.Value

// Rotator is one way to replace a credential. Each method can be called again
// after it worked, and may be called by a server that was paused and has lost its
// lease while others went on. So none may do harm then. What is gone already
// counts as removed.
//
// A context ends well before the lease does. Wait for no longer than that.
type Rotator interface {
	// Create makes a credential named after j.ID and returns it. An earlier call
	// may have made one that was not saved. Create must not remove that, since
	// it may be another server's and in use by now: Sweep does.
	Create(ctx context.Context, j Job) (Fields, error)
	// Enable makes made work, for a service where Create could not do so without
	// changing something that may be in use. made is saved by now.
	Enable(ctx context.Context, j Job, made Fields) error
	// Verify uses made for real. An error means that it does not work, or not
	// yet.
	Verify(ctx context.Context, j Job, made Fields) error
	// Unused returns ErrInUse while someone is seen to use j.Old.
	Unused(ctx context.Context, j Job) error
	// Revoke makes j.Old stop working.
	Revoke(ctx context.Context, j Job) error
	// Remove undoes Create after a rotation failed. made is nil if it was never
	// saved.
	Remove(ctx context.Context, j Job, made Fields) error
	// Sweep removes every credential named after j.ID other than keep, which is
	// nil for none. It is called up to a month after the rotation.
	Sweep(ctx context.Context, j Job, keep Fields) error
}

// Word is what the metrics call a kind. All that are for one service share its name.
func Word(kind string) string {
	if kind == KindSpaces {
		return wordDigitalOcean
	}
	return kind
}

// Automatic lists the words for the kinds that Fob does itself.
func Automatic() []string { return []string{Word(KindRandom), Word(KindPostgres), Word(KindSpaces)} }

// Observe is told how long a request to another service took, and whether it was
// answered well. provider is the word for the service.
type Observe func(ctx context.Context, provider string, took time.Duration, ok bool)

// Rotators returns the rotator of each kind that Fob does itself. They read the
// tokens they need from st. outside is how to reach other services over HTTP, nil
// for the default.
func Rotators(st *store.Store, outside http.RoundTripper, observe Observe) map[string]Rotator {
	return map[string]Rotator{KindRandom: random{}, KindPostgres: postgres{observe}, KindSpaces: newSpaces(st, outside, observe)}
}

// random has nobody to tell about a new value: services ask Fob for both versions
// until the grace period ends. So there is nothing to revoke or to sweep.
type random struct{}

func (random) Create(_ context.Context, j Job) (Fields, error) {
	if len(j.Old) != 1 {
		return nil, ErrUnsuitable
	}
	size := big.NewInt(int64(len(j.Settings.Alphabet)))
	value := make([]byte, j.Settings.Length)
	for i := range value {
		n, err := rand.Int(rand.Reader, size)
		if err != nil {
			return nil, err
		}
		value[i] = j.Settings.Alphabet[n.Int64()]
	}
	made := Fields{}
	for name := range j.Old {
		made[name] = redact.New(value)
	}
	return made, nil
}

func (random) Verify(_ context.Context, j Job, made Fields) error {
	if len(made) != len(j.Old) {
		return ErrUnsuitable
	}
	return nil
}

func (random) Enable(context.Context, Job, Fields) error { return nil }
func (random) Unused(context.Context, Job) error         { return nil }
func (random) Revoke(context.Context, Job) error         { return nil }
func (random) Remove(context.Context, Job, Fields) error { return nil }
func (random) Sweep(context.Context, Job, Fields) error  { return nil }

// suitable checks what can be known before a rotation begins.
func suitable(s Settings, declared shape.Secret) error {
	switch s.With {
	case KindPostgres:
		return suitsPostgres(declared)
	case KindRandom:
		if len(declared.Fields) != 1 {
			return ErrUnsuitable
		}
	case KindSpaces:
		_, id := declared.Fields[backup.FieldKeyID]
		_, key := declared.Fields[backup.FieldSecretKey]
		if len(declared.Fields) != 2 || !id || !key {
			return ErrUnsuitable
		}
	default:
		return nil
	}
	for _, t := range declared.Fields {
		if t != shape.String {
			return ErrUnsuitable
		}
	}
	return nil
}

// day is how long the schedule waits after a rotation that failed or was aborted.
const day = 24 * time.Hour
