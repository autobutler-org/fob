package password

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
)

func secret(s string) redact.Value { return redact.New([]byte(s)) }

var cheap = Params{MemoryKiB: 64, Passes: 1, Lanes: 1}

func ignore(context.Context, time.Duration, bool) {}

func TestCheck(t *testing.T) {
	for pw, ok := range map[string]bool{
		strings.Repeat("a", 14): false, strings.Repeat("a", 15): true, strings.Repeat("é", 14): false, strings.Repeat("é", 15): true,
		strings.Repeat("a", 128): true, strings.Repeat("a", 129): false,
		"my name is DANA, hello": false, "my name is hidden, hello": true, "\xff" + strings.Repeat("a", 20): false,
	} {
		if err := Check("dana", secret(pw)); (err == nil) != ok {
			t.Errorf("Check(%q) = %v, want ok %v", pw, err, ok)
		}
	}
}

func TestVerify(t *testing.T) {
	h := New(cheap, ignore)
	right, wrong := secret("correct horse battery"), secret("correct horse battery ")
	hash, err := h.Hash(t.Context(), right)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := h.Hash(t.Context(), right); string(again.Reveal()) == string(hash.Reveal()) {
		t.Error("two hashes share a salt")
	}
	if ok, rehashed, err := h.Verify(t.Context(), hash, right); !ok || err != nil || len(rehashed.Reveal()) != 0 {
		t.Errorf("the right password: %v %v", ok, err)
	}
	if ok, _, err := h.Verify(t.Context(), hash, wrong); ok || err != nil {
		t.Errorf("a wrong password: %v %v", ok, err)
	}
	if ok, _, err := h.Verify(t.Context(), redact.Value{}, right); ok || err != nil {
		t.Errorf("no account: %v %v", ok, err)
	}
	if _, _, err := h.Verify(t.Context(), secret("$argon2id$v=19$m=0"), right); err == nil {
		t.Error("a broken hash was accepted")
	}

	costlier := New(Params{MemoryKiB: 128, Passes: 2, Lanes: 1}, ignore)
	if ok, rehashed, _ := costlier.Verify(t.Context(), hash, wrong); ok || len(rehashed.Reveal()) != 0 {
		t.Error("a wrong password was rehashed")
	}
	ok, rehashed, err := costlier.Verify(t.Context(), hash, right)
	if !ok || err != nil || !strings.Contains(string(rehashed.Reveal()), "$m=128,t=2,p=1$") {
		t.Errorf("an old hash was not upgraded: %v %v", ok, err)
	}
	if ok, _, err := costlier.Verify(t.Context(), rehashed, right); !ok || err != nil {
		t.Errorf("the upgraded hash: %v %v", ok, err)
	}
}

func TestStandardCost(t *testing.T) {
	hash, err := New(Standard, ignore).Hash(t.Context(), secret("x"))
	if err != nil || !strings.HasPrefix(string(hash.Reveal()), "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Errorf("the standard hash is not 64 MiB, 3 passes, 1 lane: %v", err)
	}
}

func TestAtMostFourAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var refused atomic.Int64
		h := New(cheap, func(_ context.Context, _ time.Duration, ok bool) {
			if !ok {
				refused.Add(1)
			}
		})
		var running, most atomic.Int64
		h.derive = func(_, _ []byte, _ Params) []byte {
			n := running.Add(1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
				continue
			}
			time.Sleep(100 * time.Millisecond)
			running.Add(-1)
			return make([]byte, hashSize)
		}
		var done, busy atomic.Int64
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() {
				switch _, _, err := h.Verify(t.Context(), redact.Value{}, secret("x")); {
				case err == nil:
					done.Add(1)
				case errors.Is(err, ErrBusy):
					busy.Add(1)
				default:
					t.Error(err)
				}
			})
		}
		wg.Wait()
		// Four at a time for two seconds, at a tenth of a second each.
		if most.Load() != slots || done.Load() < 80 || done.Load()+busy.Load() != 100 || busy.Load() == 0 || refused.Load() != busy.Load() {
			t.Errorf("%d at once, %d done, %d busy", most.Load(), done.Load(), busy.Load())
		}
	})
}
