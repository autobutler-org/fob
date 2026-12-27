package store_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
)

// FuzzAuthenticate checks that no token opens a session but the one that was
// issued for it, and that a wrong one is never an error of the database.
func FuzzAuthenticate(f *testing.F) {
	s, _, _, _ := newStore(f)
	issued, session, err := s.NewSession(f.Context(), store.MethodPassword, "dana", "", 24*time.Hour)
	if err != nil {
		f.Fatal(err)
	}
	good := string(issued.Reveal())
	for _, token := range []string{"", "fob_", "fob__", "fob_x_y", "fob_\x00_y", "fob_\xff_y", good, good + "A", good[:len(good)-1], strings.ToUpper(good), "fob_" + session.ID, "fob_" + session.ID + "_"} {
		f.Add(token)
	}
	f.Fuzz(func(t *testing.T, token string) {
		got, err := s.Authenticate(t.Context(), redact.New([]byte(token)))
		if token == good {
			if err != nil || got.ID != session.ID {
				t.Errorf("the token that was issued = %+v, %v", got, err)
			}
			return
		}
		if !errors.Is(err, store.ErrNoSession) {
			t.Errorf("a token that was not issued = %+v, %v", got, err)
		}
	})
}
