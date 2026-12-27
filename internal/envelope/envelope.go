// Package envelope is Fob's encryption: AES-256-GCM from the standard library
// with random nonces, and a Binding that ties each ciphertext to the one place
// it belongs, so a ciphertext moved anywhere else fails to open.
//
// The key order is root key, key-encryption key (KEK), then one data key per
// secret version. This package has no SQL and does not decide which key wraps
// what; internal/store does.
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/autobutler-org/fob/internal/redact"
)

// KeySize is the length of every key, for AES-256.
const KeySize = 32

// format versions the ciphertext layout and the Binding encoding.
const format = "fob/v1"

// ErrOpen is returned for any ciphertext that does not open: it was changed,
// it belongs elsewhere, or the key is wrong. AES-GCM cannot tell which.
var ErrOpen = errors.New("ciphertext does not open: it was changed, moved, or encrypted under another key")

// Purpose says what a ciphertext holds.
type Purpose string

// The purposes.
const (
	PurposeKEK      Purpose = "kek"
	PurposeDataKey  Purpose = "data-key"
	PurposeFields   Purpose = "fields"
	PurposeMetadata Purpose = "metadata"
	PurposeShape    Purpose = "shape"
	PurposeRotation Purpose = "rotation"

	PurposeSessionKey Purpose = "session-key"
	PurposeAuditKey   Purpose = "audit-key"
	PurposePassword   Purpose = "password-hash"
)

// Binding is the place a ciphertext belongs. It is authenticated with the
// ciphertext and not stored in it.
type Binding struct {
	StoreID     string
	Purpose     Purpose
	Project     string
	Secret      string
	Environment string
	// Version is the secret version, the revision for metadata and shapes, or the
	// number of a rotation.
	Version int64
	// WrappingKeyID names the key that seals, when that key can be replaced
	// or shared. It is empty for fields, whose data key seals nothing else.
	WrappingKeyID string
}

// encode is injective: every string is length-prefixed and the order is fixed.
func (b Binding) encode() []byte {
	var out []byte
	out = appendParts(out, format, b.StoreID, string(b.Purpose), b.Project, b.Secret, b.Environment, b.WrappingKeyID)
	return binary.BigEndian.AppendUint64(out, uint64(b.Version))
}

func appendParts(out []byte, parts ...string) []byte {
	for _, s := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(s)))
		out = append(out, s...)
	}
	return out
}

// MAC returns the HMAC-SHA-256 of parts under key. The parts are
// length-prefixed, so no two lists of parts share one. The first part must say
// what the MAC is for. Compare MACs with hmac.Equal.
func MAC(key redact.Value, parts ...string) []byte {
	mac := hmac.New(sha256.New, key.Reveal())
	mac.Write(appendParts([]byte(format), parts...))
	return mac.Sum(nil)
}

// NewKey returns a random key.
func NewKey() redact.Value {
	key := make([]byte, KeySize)
	_, _ = rand.Read(key) // crypto/rand.Read never fails; it ends the program instead
	return redact.New(key)
}

// Seal encrypts plaintext under key, bound to b. The random nonce is the
// start of the result.
func Seal(key redact.Value, b Binding, plaintext []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, plaintext, b.encode()), nil
}

// Open decrypts what Seal returned for the same key and Binding. On failure it
// returns ErrOpen and no plaintext.
func Open(key redact.Value, b Binding, ciphertext []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nil, ciphertext, b.encode())
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

func newAEAD(key redact.Value) (cipher.AEAD, error) {
	if n := len(key.Reveal()); n != KeySize {
		return nil, fmt.Errorf("key is %d bytes, want %d", n, KeySize)
	}
	block, err := aes.NewCipher(key.Reveal())
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
