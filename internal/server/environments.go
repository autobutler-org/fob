package server

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

type environmentView struct {
	Name      string `json:"name"`
	Protected bool   `json:"protected"`
	// Preview is set for a temporary environment.
	Preview *previewView `json:"preview,omitempty"`
}

type previewView struct {
	From    string    `json:"from"`
	Expires time.Time `json:"expires_at"`
}

// environmentsOf returns the environments of a project that role may check
// something in, or all of the permanent ones with a grant on the shape.
func environmentsOf(project string, s store.Shape, role policy.Role) []environmentView {
	granted := role.MayShape(policy.Add, project)
	seen := func(env string) bool {
		if role.Can(policy.Check, store.Address{Project: project, Environment: env}) {
			return true
		}
		for name := range s.Secrets {
			if role.Can(policy.Check, store.Address{Project: project, Secret: name, Environment: env}) {
				return true
			}
		}
		return false
	}
	list := []environmentView{}
	for _, name := range slices.Sorted(maps.Keys(s.Environments)) {
		if granted || seen(name) {
			list = append(list, environmentView{Name: name, Protected: s.Environments[name].Protected})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(s.Previews)) {
		if seen(name) {
			list = append(list, environmentView{Name: name, Preview: &previewView{s.Previews[name].From, s.Previews[name].Expires}})
		}
	}
	return list
}

func (*Server) listEnvironments(req *http.Request, who caller) (any, error) {
	project := req.PathValue("project")
	registered, err := visibleShape(req.Context(), project, who)
	if err != nil {
		return nil, err
	}
	list := environmentsOf(project, registered, who.role)
	if len(list) == 0 {
		return nil, errDenied
	}
	return data(map[string]any{"environments": list}), nil
}

// createPreview needs write on every secret of the group previews. Copying needs
// read on every secret of the source, and following it check.
func (*Server) createPreview(req *http.Request, who caller) (any, error) {
	var in struct {
		Name string `json:"name"`
		From string `json:"from"`
		TTL  string `json:"ttl"`
		Copy bool   `json:"copy"`
	}
	if err := decode(req, &in); err != nil {
		return nil, err
	}
	project, source := req.PathValue("project"), policy.Check
	if shape.IsPreview(in.Name) {
		who.entry.Environment = in.Name
	}
	if in.Copy {
		source, who.entry.Action = policy.Read, "env.copy"
	}
	if !who.role.Can(policy.Write, store.Address{Project: project, Environment: in.Name}) || !who.role.Can(source, store.Address{Project: project, Environment: in.From}) {
		return nil, errDenied
	}
	who.entry.Target = in.From
	ttl, ok := shape.ParsePeriod(in.TTL)
	if !ok {
		return nil, store.ErrBadPreview
	}
	made, err := who.store.CreatePreview(req.Context(), project, in.Name, in.From, ttl, in.Copy)
	if err != nil {
		return nil, err
	}
	return data(environmentView{Name: in.Name, Preview: &previewView{made.From, made.Expires}}), nil
}

func (*Server) deletePreview(req *http.Request, who caller) (any, error) {
	project, env := req.PathValue("project"), req.PathValue("environment")
	if !who.role.Can(policy.Write, store.Address{Project: project, Environment: env}) {
		return nil, errDenied
	}
	return nil, who.store.DeletePreview(req.Context(), project, env)
}

type prunedView struct {
	Secret string `json:"secret"`
	Owner  string `json:"owner,omitempty"`
	// RenamedTo is set for an old name, whose credential is still in use.
	RenamedTo string `json:"renamed_to,omitempty"`
}

type keptView struct {
	Secret      string    `json:"secret"`
	Environment string    `json:"environment"`
	Reader      string    `json:"reader"`
	ReadAt      time.Time `json:"read_at"`
}

func (*Server) pruneShape(req *http.Request, who caller) (any, error) {
	project := req.PathValue("project")
	if !who.role.MayShape(policy.Full, project) {
		return nil, errDenied
	}
	gone, reads, err := who.store.PruneShape(req.Context(), project)
	if err != nil {
		return nil, err
	}
	pruned, kept := []prunedView{}, []keptView{}
	for _, name := range slices.Sorted(maps.Keys(gone)) {
		pruned = append(pruned, prunedView{name, gone[name].Owner, gone[name].RenamedTo})
	}
	for _, r := range reads {
		kept = append(kept, keptView{r.Secret, r.Environment, r.Reader, r.At})
	}
	return data(map[string]any{"pruned": pruned, "kept": kept}), nil
}

// sharesValue reports whether the value just written to a protected environment
// is that of another environment as well. For any other environment it compares
// nothing: whoever may write dev could guess at prod that way.
//
// An error here must not make a write that happened look as if it failed. The
// daily comparison finds what this misses.
func sharesValue(ctx context.Context, a store.Address, who caller) bool {
	matches, err := who.store.Matches(ctx, a.Project, a.Secret, func(at, other store.Address, protected bool) bool {
		return at == a && mayCompare(who.role, at, other, protected)
	})
	return err == nil && len(matches) > 0
}

// mayCompare reports whether role may learn that two values are the same. at is
// in a protected environment, and protected says whether other is too.
func mayCompare(role policy.Role, at, other store.Address, protected bool) bool {
	return role.Can(policy.Write, at) && (!protected || role.Can(policy.Write, other))
}

const (
	// workEvery is how often a server looks for work that is due.
	workEvery = time.Minute
	// workTimeout is the most time it spends on it.
	workTimeout = 5 * time.Minute
)

// work does what is due until ctx ends. Every server runs it: the store sees to
// it that each piece of work is done by one of them.
func (s *Server) work(ctx context.Context, log *slog.Logger) {
	tick := time.NewTicker(workEvery)
	defer tick.Stop()
	for {
		s.workOnce(ctx, log)
		s.backUp(ctx, log)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// workOnce logs counts and fixed words only, like everything else here.
func (s *Server) workOnce(ctx context.Context, log *slog.Logger) {
	limited, cancel := context.WithTimeout(ctx, workTimeout)
	defer cancel()
	deleted, err1 := s.store.ExpirePreviews(limited)
	if deleted > 0 {
		log.Info("deleted expired preview environments", "environments", deleted)
	}
	ran, matching, err2 := s.store.CompareDaily(limited)
	if ran {
		log.Info("compared the protected values with those of other environments")
	}
	if matching > 0 {
		log.Warn("a protected value is the same as in another environment: run `fob status` with a role that may write the protected one", "secrets", matching)
	}
	if err := errors.Join(err1, err2); err != nil && ctx.Err() == nil {
		log.Error("background work failed and will be tried again", "error_type", answerFor(ctx, err).reason)
	}
}
