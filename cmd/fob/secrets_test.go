package main

import (
	"crypto/tls"
	"testing"

	"github.com/autobutler-org/fob/internal/hybridtls"
)

func loadTLS(t *testing.T, cert, key string) *tls.Config {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := hybridtls.Config()
	cfg.Certificates = []tls.Certificate{pair}
	return cfg
}

func TestParseAddress(t *testing.T) {
	t.Setenv("FOB_PROJECT", "")
	tests := []struct{ arg, project, want, field string }{
		{"db/dev", "demo", "demo/db/dev", ""},
		{"other/db/dev#user", "demo", "other/db/dev", "user"},
		{"db/dev", "", "", ""},
		{"db", "demo", "", ""},
		{"a/b/c/d", "demo", "", ""},
		{"db/dev#", "demo", "", ""},
		{"/dev", "demo", "", ""},
		{"DB/dev", "demo", "", ""},
		{"../dev", "demo", "", ""},
	}
	for _, tt := range tests {
		a, field, err := parseAddress(tt.arg, tt.project)
		if tt.want == "" {
			if err == nil {
				t.Errorf("%q was accepted as %s", tt.arg, a)
			}
			continue
		}
		if err != nil || a.String() != tt.want || field != tt.field {
			t.Errorf("%q = %s %q, %v; want %s %q", tt.arg, a, field, err, tt.want, tt.field)
		}
	}
}
