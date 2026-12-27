package server

import (
	"cmp"
	"context"
	"log/slog"
	"time"
)

// beatEvery is how often a server says that it runs. The list keeps it for a
// minute, so a few may fail.
const beatEvery = 15 * time.Second

// ExtraConnections is how many database connections a server can open besides
// its pool: one to seal the audit log, and those of the background work.
const ExtraConnections = 1 + workPool

// present keeps this server on the list of those that run until ctx ends, and then
// takes it off. A failure is only logged, since no request depends on the list.
func (s *Server) present(ctx context.Context, log *slog.Logger) {
	try := func(ctx context.Context, f func(context.Context) error) {
		limited, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthTimeout)
		defer cancel()
		if err := f(limited); err != nil {
			log.Warn("the list of servers was not updated", "error_type", cmp.Or(answerFor(limited, err).reason, "internal"))
		}
	}
	tick := time.NewTicker(beatEvery)
	defer tick.Stop()
	for {
		try(ctx, func(ctx context.Context) error { return s.store.Beat(ctx, s.self) })
		select {
		case <-ctx.Done():
			try(ctx, func(ctx context.Context) error { return s.store.Forget(ctx, s.self) })
			return
		case <-tick.C:
		}
	}
}

func (s *Server) countServers(ctx context.Context) (servers, configs int64, err error) {
	list, err := s.store.Servers(ctx)
	if err != nil {
		return 0, 0, err
	}
	seen := map[string]bool{}
	for _, server := range list {
		seen[server.Config] = true
	}
	return int64(len(list)), int64(len(seen)), nil
}
