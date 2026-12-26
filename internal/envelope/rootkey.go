package envelope

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/autobutler-org/fob/internal/redact"
)

// RootKey is the key at the top of the hierarchy. It comes from a file and is
// never in the database.
type RootKey struct {
	// ID names the key without revealing it, so the store can record which
	// root key it is under.
	ID  string
	Key redact.Value
}

func newRootKey(key redact.Value) RootKey {
	mac := hmac.New(sha256.New, key.Reveal())
	mac.Write([]byte("fob/v1 root key id"))
	return RootKey{ID: hex.EncodeToString(mac.Sum(nil)[:16]), Key: key}
}

// LoadRootKey reads a root key file: exactly 32 random bytes, readable by its
// owner only. groupReadable also accepts a group-readable file, which is how
// Kubernetes mounts a secret for a pod with an fsGroup. A file other users can
// read is always refused.
func LoadRootKey(path string, groupReadable bool) (RootKey, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return RootKey{}, fmt.Errorf("no root key file at %s: point --root-key-file at the store's root key, or run `fob keys init` for a new store: %w", path, err)
	}
	if err != nil {
		return RootKey{}, fmt.Errorf("open root key file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat() // the open file, so it cannot be swapped after the check
	if err != nil {
		return RootKey{}, fmt.Errorf("check root key file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return RootKey{}, fmt.Errorf("root key file %s is not a regular file: point --root-key-file at the key itself", path)
	}
	mode := info.Mode().Perm()
	allowed := os.FileMode(0o700)
	if groupReadable {
		allowed |= 0o040
	}
	if extra := mode &^ allowed; extra != 0 {
		hint := ""
		if extra == 0o040 {
			hint = ", or pass --root-key-group-readable (root_key_group_readable: true in the server config) if this is a Kubernetes secret mount"
		}
		return RootKey{}, fmt.Errorf("root key file %s has mode %04o, so other users can reach it: run `chmod 600 %s`%s", path, mode, path, hint)
	}
	key, err := io.ReadAll(io.LimitReader(f, KeySize+1))
	if err != nil {
		return RootKey{}, fmt.Errorf("read root key file: %w", err)
	}
	if len(key) != KeySize {
		return RootKey{}, fmt.Errorf("root key file %s is not exactly %d bytes: restore the original file from your backup; editors that add a newline break it", path, KeySize)
	}
	return newRootKey(redact.New(key)), nil
}

// CreateRootKey writes a new random root key to path, which must not exist,
// and syncs it to disk before it returns.
func CreateRootKey(path string) (RootKey, error) { return writeRootKey(path, NewKey()) }

// ParseRootKey returns the root key with the given bytes.
func ParseRootKey(key redact.Value) (RootKey, error) {
	if n := len(key.Reveal()); n != KeySize {
		return RootKey{}, fmt.Errorf("the root key is %d bytes, not %d", n, KeySize)
	}
	return newRootKey(key), nil
}

// KeepRootKey writes root to path, as CreateRootKey does, and reports whether
// it did. A file that has this key already is left alone.
func KeepRootKey(path string, root RootKey) (created bool, err error) {
	switch there, err := LoadRootKey(path, true); {
	case errors.Is(err, os.ErrNotExist):
		_, err = writeRootKey(path, root.Key)
		return err == nil, err
	case err != nil:
		return false, err
	case there.ID != root.ID:
		return false, fmt.Errorf("%s holds another root key: point --root-key-file at a file that does not exist yet", path)
	}
	return false, nil
}

func writeRootKey(path string, key redact.Value) (RootKey, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return RootKey{}, fmt.Errorf("create root key file: %w", err)
	}
	_, err = f.Write(key.Reveal())
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return RootKey{}, fmt.Errorf("write root key file: %w", err)
	}
	return newRootKey(key), nil
}
