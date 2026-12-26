package envelope

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	key := NewKey()
	base := Binding{StoreID: "s", Purpose: PurposeFields, Project: "quark", Secret: "db", Environment: "prod", Version: 1, WrappingKeyID: "k"}
	sealed, err := Seal(key, base, []byte("plain"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Open(key, base, sealed); err != nil || string(got) != "plain" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	again, _ := Seal(key, base, []byte("plain"))
	if bytes.Equal(sealed, again) {
		t.Error("two seals of one plaintext are equal: the nonce is not random")
	}

	moved := map[string]func(*Binding){
		"store":        func(b *Binding) { b.StoreID = "t" },
		"purpose":      func(b *Binding) { b.Purpose = PurposeMetadata },
		"project":      func(b *Binding) { b.Project = "other" },
		"secret":       func(b *Binding) { b.Secret = "other" },
		"environment":  func(b *Binding) { b.Environment = "dev" },
		"version":      func(b *Binding) { b.Version = 2 },
		"wrapping key": func(b *Binding) { b.WrappingKeyID = "other" },
		"shifted text": func(b *Binding) { b.Project, b.Secret = "quarkd", "b" },
	}
	for name, change := range moved {
		b := base
		change(&b)
		if got, err := Open(key, b, sealed); !errors.Is(err, ErrOpen) || got != nil {
			t.Errorf("%s changed: Open = %q, %v; want ErrOpen and no plaintext", name, got, err)
		}
	}
	for i := range sealed {
		flipped := bytes.Clone(sealed)
		flipped[i] ^= 1
		if got, err := Open(key, base, flipped); !errors.Is(err, ErrOpen) || got != nil {
			t.Errorf("byte %d flipped: Open = %q, %v; want ErrOpen and no plaintext", i, got, err)
		}
	}
	for n := range sealed {
		if _, err := Open(key, base, sealed[:n]); !errors.Is(err, ErrOpen) {
			t.Errorf("truncated to %d bytes: %v, want ErrOpen", n, err)
		}
	}
	if _, err := Open(NewKey(), base, sealed); !errors.Is(err, ErrOpen) {
		t.Errorf("another key: %v, want ErrOpen", err)
	}
}

func TestRootKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "root.key")
	created, err := CreateRootKey(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRootKey(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ID != created.ID || !bytes.Equal(loaded.Key.Reveal(), created.Key.Reveal()) {
		t.Error("the loaded key is not the created one")
	}
	if _, err := CreateRootKey(path); !errors.Is(err, os.ErrExist) {
		t.Errorf("creating over a key = %v, want ErrExist", err)
	}

	tests := []struct {
		name          string
		size          int
		mode          os.FileMode
		groupReadable bool
		want          string // empty: accepted
	}{
		{name: "owner only", size: 32, mode: 0o400},
		{name: "group readable", size: 32, mode: 0o440, want: "chmod 600"},
		{name: "group readable names the flag", size: 32, mode: 0o440, want: "--root-key-group-readable"},
		{name: "group readable accepted", size: 32, mode: 0o440, groupReadable: true},
		{name: "group writable", size: 32, mode: 0o660, groupReadable: true, want: "chmod 600"},
		{name: "world readable", size: 32, mode: 0o444, groupReadable: true, want: "chmod 600"},
		{name: "empty", size: 0, mode: 0o600, want: "not exactly 32 bytes"},
		{name: "short", size: 31, mode: 0o600, want: "not exactly 32 bytes"},
		{name: "long", size: 33, mode: 0o600, want: "not exactly 32 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "root.key")
			if err := os.WriteFile(path, make([]byte, tt.size), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tt.mode); err != nil {
				t.Fatal(err)
			}
			_, err := LoadRootKey(path, tt.groupReadable)
			if tt.want == "" && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("err = %v, want it to say %q", err, tt.want)
			}
		})
	}
	if _, err := LoadRootKey(dir, false); err == nil {
		t.Error("a directory was accepted")
	}
	if _, err := LoadRootKey(filepath.Join(dir, "none"), false); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file = %v, want ErrNotExist", err)
	}
}
