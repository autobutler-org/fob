package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/rotate"
	"github.com/autobutler-org/fob/internal/store"
)

const opRotation = "rotation"

// rotate does the rotations that are due. One that fails is tried again on its own
// schedule, so it is no failure of this work.
func (s *Server) rotate(ctx context.Context, st *store.Store, l store.Lease, log *slog.Logger) (time.Time, error) {
	w := rotate.Worker{
		Store: st, Secrets: s.rotators, Rotators: rotate.Rotators(st, s.outside, s.telemetry.ProviderRequest),
		Finished: func(rotator, result string) {
			s.telemetry.RotationRun(ctx, rotate.Word(rotator), result)
			log.Info("a rotation ended", "rotator", rotator, "result", result)
		},
		Failed: func(rotator string, err error) {
			log.Error("a rotation failed and will be tried again", "rotator", rotator, "error_type", workError(ctx, err))
		},
	}
	return time.Time{}, w.Run(ctx, l)
}

func (s *Server) watchRotation() error {
	return s.telemetry.WatchRotation(rotate.Automatic(), rotate.Results(), func(ctx context.Context) (int, time.Duration, error) {
		return rotate.Backlog(ctx, s.store, s.rotators)
	})
}

// automatic reports whether the servers rotate a.
func (s *Server) automatic(a store.Address) bool {
	settings, ok := s.rotators[a]
	return ok && settings.Automatic()
}

func (s *Server) startRotation(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Write)
	if err != nil {
		return nil, err
	}
	r, err := rotate.Start(req.Context(), who.store, s.rotators, a)
	return describeRotation(who, r, err)
}

func (s *Server) readRotation(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Check)
	if err != nil {
		return nil, err
	}
	r, err := who.store.LastRotation(req.Context(), a)
	if errors.Is(err, store.ErrNotFound) {
		err = store.ErrNoRotation
	}
	return describeRotation(who, r, err)
}

func (s *Server) abortRotation(req *http.Request, who caller) (any, error) {
	a, err := who.address(req, policy.Write)
	if err != nil {
		return nil, err
	}
	r, err := who.store.AbortRotation(req.Context(), a)
	return describeRotation(who, r, err)
}

func describeRotation(who caller, r store.Rotation, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	who.entry.Version = r.New
	at := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	return data(map[string]any{
		"number": r.Number, "rotator": r.Rotator, "state": r.State, "reason": r.Reason, "old_version": r.Old, "new_version": r.New,
		"failures": r.Failures, "revoking": r.Revoking, "started_at": at(r.StartedAt), "drain_until": at(r.DrainUntil), "next_at": at(r.NextAt), "finished_at": at(r.FinishedAt),
	}), nil
}
