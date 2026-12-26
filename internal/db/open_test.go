package db_test

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/db/dbtest"
)

func TestOpenRefusesUnverifiedTLS(t *testing.T) {
	for _, query := range []string{"", "?sslmode=disable", "?sslmode=allow", "?sslmode=prefer", "?sslmode=require", "?sslmode=verify-ca"} {
		_, err := db.Open(t.Context(), "postgres://u:hunter2@db.invalid/fob"+query)
		if err == nil || !strings.Contains(err.Error(), "sslmode=verify-full") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: %v, want it refused without the password", query, err)
		}
	}
	_, err := db.Open(t.Context(), "postgres://u:hunter2@db.invalid/fob?sslmode=verify-full&connect_timeout=1")
	if err == nil || strings.Contains(err.Error(), "sslmode") || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("sslmode=verify-full: %v, want only the connection to fail", err)
	}
	if _, err := db.Open(t.Context(), "postgres://u:hunter2@[bad/fob"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a broken URL: %v, want it refused without the password", err)
	}
}

// TestOpenNeverFallsBack uses a server that says it has no TLS and then asks
// for the password, as someone in the middle would.
func TestOpenNeverFallsBack(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	var leaked atomic.Bool
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					switch {
					case strings.Contains(string(buf[:n]), "hunter2"):
						leaked.Store(true)
						return
					case n == 8: // SSLRequest
						_, err = io.WriteString(conn, "N")
					default: // the startup message; ask for the password in the clear
						_, err = conn.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 3})
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	base := "postgres://u:hunter2@" + listener.Addr().String() + "/fob"
	for _, query := range []string{"", "?sslmode=allow", "?sslmode=prefer"} {
		_, err := db.Open(t.Context(), base+query)
		if err == nil || !strings.Contains(err.Error(), "sslmode=disable") {
			t.Errorf("%q: %v, want it to ask for an explicit choice", query, err)
		}
		if leaked.Swap(false) {
			t.Errorf("%q: the password was sent in the clear", query)
		}
	}
	// Said out loud, on this machine, it is allowed.
	if _, err := db.Open(t.Context(), base+"?sslmode=disable"); err == nil || !leaked.Load() {
		t.Errorf("sslmode=disable on loopback did not connect: %v", err)
	}
}

func urlFile(t *testing.T, url string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "url")
	if err := os.WriteFile(path, []byte(url+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOpenFileRefusesUnverifiedTLS(t *testing.T) {
	for _, mode := range []string{"", "disable", "prefer", "require", "verify-ca"} {
		_, err := db.OpenFile(t.Context(), urlFile(t, "postgres://u:hunter2@db.invalid/fob?sslmode="+mode), 1, nil)
		if err == nil || !strings.Contains(err.Error(), "sslmode") && !strings.Contains(err.Error(), "valid postgres") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("sslmode=%q: %v, want it refused without the password", mode, err)
		}
	}
	_, err := db.OpenFile(t.Context(), urlFile(t, "postgres://u:hunter2@db.invalid/fob?sslmode=verify-full&connect_timeout=1"), 1, nil)
	if err == nil || strings.Contains(err.Error(), "sslmode") || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("sslmode=verify-full: %v, want only the connection to fail", err)
	}
}

func TestOpenFileReadsTheURLAgain(t *testing.T) {
	good := dbtest.URL(t)
	path := urlFile(t, good)
	pool, err := db.OpenFile(t.Context(), path, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	rename := func(name string) {
		if err := os.WriteFile(path, []byte(good+"&application_name="+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rename("changed")
	pool.Reset()
	var got string
	if err := pool.QueryRow(t.Context(), "SELECT current_setting('application_name')").Scan(&got); err != nil || got != "changed" {
		t.Errorf("application_name = %q, %v; want the one now in the file", got, err)
	}
}
