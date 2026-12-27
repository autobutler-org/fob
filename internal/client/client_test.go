package client

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/hybridtls"
	"github.com/autobutler-org/fob/internal/hybridtls/tlstest"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
)

var address = store.Address{Project: "p", Secret: "s", Environment: "dev"}

// serve runs handler and returns a client for it.
func serve(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	cert, key := tlstest.Write(t, t.TempDir())
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = hybridtls.Config()
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS.Certificates = []tls.Certificate{pair}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, cert, redact.Value{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// drop ends the connection of a request without an answer, as a server does
// that is killed.
func drop() { panic(http.ErrAbortHandler) }

func TestReadSurvivesALostServer(t *testing.T) {
	var tries atomic.Int64
	c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		if tries.Add(1) < 3 {
			drop()
		}
		_, _ = io.WriteString(w, `{"data":{"data":{"value":"x"},"metadata":{"version":4}}}`)
	})
	if got, err := c.Get(t.Context(), address, 0); err != nil || got.Version != 4 {
		t.Errorf("Get = %v, %v after %d tries", got, err, tries.Load())
	}
}

func TestWriteWhoseAnswerIsLost(t *testing.T) {
	for name, tt := range map[string]struct {
		stored string
		ok     bool
	}{"its own": {"mine", true}, "someone else's": {"theirs", false}} {
		written := false
		c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Query().Get("version") == "8":
				_, _ = io.WriteString(w, `{"data":{"data":{"value":"`+tt.stored+`"},"metadata":{"version":8}}}`)
			case !written:
				written = true
				drop()
			default:
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"errors":["conflict"]}`)
			}
		})
		version, _, err := c.Put(t.Context(), address, map[string]string{"value": "mine"}, time.Time{}, 7)
		if tt.ok && (err != nil || version != 8) || !tt.ok && !IsStatus(err, http.StatusConflict) {
			t.Errorf("a write that conflicts with %s = %d, %v", name, version, err)
		}
	}
}

func TestDeleteIsNotRepeated(t *testing.T) {
	var tries atomic.Int64
	c := serve(t, func(http.ResponseWriter, *http.Request) { tries.Add(1); drop() })
	if err := c.Delete(t.Context(), address, false); err == nil || tries.Load() != 1 {
		t.Errorf("Delete = %v after %d tries, want one", err, tries.Load())
	}
}

func TestNobodyThere(t *testing.T) {
	c, err := New("https://127.0.0.1:1", "", redact.Value{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	// Nothing was sent, so even a delete is tried again.
	err = c.Delete(ctx, address, false)
	if err == nil || !strings.Contains(err.Error(), "check FOB_SERVER") {
		t.Errorf("Delete = %v", err)
	}
	if took := time.Since(start); took < 300*time.Millisecond || took > 2*time.Second {
		t.Errorf("it gave up after %s, want when the context ended", took)
	}
}
