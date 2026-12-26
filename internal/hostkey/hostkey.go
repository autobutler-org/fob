// Package hostkey is the Ed25519 key a Linux host proves itself with: its
// file, its public part as the server config has it, and the short-lived tokens
// it signs. It does not check tokens; internal/workload does.
package hostkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// TokenLife is the longest a host's token may last.
const TokenLife = 5 * time.Minute

// maxFile is more than any key file has.
const maxFile = 4 << 10

// Key is a host's private key.
type Key struct {
	seed   redact.Value
	public ed25519.PublicKey
}

func newKey(private ed25519.PrivateKey) Key {
	return Key{redact.New(private.Seed()), private.Public().(ed25519.PublicKey)}
}

// Create writes a new key to path, which must not exist, and syncs it to disk
// before it returns.
func Create(path string) (Key, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, fmt.Errorf("make a host key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return Key{}, errors.New("encode the host key")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Key{}, fmt.Errorf("create the host key file (check that its directory exists and that you can write there): %w", err)
	}
	err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return Key{}, fmt.Errorf("write the host key file: %w", err)
	}
	return newKey(private), nil
}

// Load reads a key file. It refuses one that anyone but its owner can reach.
func Load(path string) (Key, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return Key{}, fmt.Errorf("no host key (run `fob host-key create %s` to make one): %w", path, err)
	}
	if err != nil {
		return Key{}, fmt.Errorf("read the host key (check the path, and run this as the key's owner): %w", err)
	}
	defer f.Close()
	info, err := f.Stat() // the open file, so it cannot be swapped after the check
	if err != nil {
		return Key{}, fmt.Errorf("check the host key file: %w", err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return Key{}, fmt.Errorf("the host key file %s has mode %04o, so other users can reach it: run `chmod 600 %s`", path, mode, path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		return Key{}, fmt.Errorf("read the host key: %w", err)
	}
	if block, _ := pem.Decode(raw); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if private, ok := parsed.(ed25519.PrivateKey); err == nil && ok {
			return newKey(private), nil
		}
	}
	return Key{}, fmt.Errorf("%s holds no Ed25519 private key: use a file that `fob host-key create` made", path)
}

// Public returns the public part, as the server config has it.
func (k Key) Public() string { return base64.StdEncoding.EncodeToString(k.public) }

// Token signs a token that says this is the host the server config calls
// issuer, for the server that calls itself audience.
func (k Key) Token(issuer, audience string) (redact.Value, error) {
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.EdDSA,
		Key:       jose.JSONWebKey{Key: ed25519.NewKeyFromSeed(k.seed.Reveal()), KeyID: ID(k.public)},
	}, nil)
	if err != nil {
		return redact.Value{}, errors.New("sign a token with the host key")
	}
	now := time.Now()
	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: issuer, Subject: issuer, Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(TokenLife)),
	}).Serialize()
	if err != nil {
		return redact.Value{}, errors.New("sign a token with the host key")
	}
	return redact.New([]byte(token)), nil
}

// ParsePublic reads what Public returned.
func ParsePublic(text string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("it is not an Ed25519 public key: use the line that `fob host-key create` prints")
	}
	return raw, nil
}

// ID names a public key, in tokens and in the list of sessions.
func ID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}
