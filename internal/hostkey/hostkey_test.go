package hostkey_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/hostkey"
)

func TestCreateAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host.key")
	if _, err := hostkey.Load(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no file: %v", err)
	}
	made, err := hostkey.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v", info.Mode(), err)
	}
	read, err := hostkey.Load(path)
	if err != nil || read.Public() != made.Public() {
		t.Errorf("read %s, %v, want %s", read.Public(), err, made.Public())
	}
	if _, err := hostkey.Create(path); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a key was replaced: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := hostkey.Load(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("a file that others can read: %v", err)
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"empty": nil, "cut short": raw[:len(raw)/2], "another kind of key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
	} {
		bad := filepath.Join(t.TempDir(), "bad.key")
		if err := os.WriteFile(bad, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := hostkey.Load(bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestParsePublic(t *testing.T) {
	k, err := hostkey.Create(filepath.Join(t.TempDir(), "host.key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hostkey.ParsePublic(k.Public()); err != nil {
		t.Error(err)
	}
	for _, text := range []string{"", "x", k.Public()[1:], base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.StdEncoding.EncodeToString(make([]byte, 64))} {
		if _, err := hostkey.ParsePublic(text); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}
