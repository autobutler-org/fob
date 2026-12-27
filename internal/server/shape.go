package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/telemetry"
)

var commitPattern = regexp.MustCompile(`^([0-9a-f]{7,64})?$`)

// readShape shows a project's shape. Someone with a grant on it sees every
// declaration, and others only secrets they may check. A project with no shape
// and one the caller may see nothing of give the same answer.
func (*Server) readShape(req *http.Request, who caller) (any, error) {
	project := req.PathValue("project")
	registered, err := visibleShape(req.Context(), project, who)
	if err != nil {
		return nil, err
	}
	seen := describeShape(project, registered, who.role)
	if len(seen.Secrets) == 0 && !who.role.MayShape(policy.Add, project) {
		return nil, errDenied
	}
	matches, err := who.store.Matches(req.Context(), project, "", func(at, other store.Address, protected bool) bool {
		return mayCompare(who.role, at, other, protected) && who.role.Can(policy.Check, other)
	})
	if err != nil {
		return nil, err
	}
	for _, m := range matches {
		view := seen.Secrets[m.Protected.Secret]
		if view.SameAs == nil {
			view.SameAs = map[string][]string{}
		}
		view.SameAs[m.Protected.Environment] = append(view.SameAs[m.Protected.Environment], m.Other)
		seen.Secrets[m.Protected.Secret] = view
	}
	return data(seen), nil
}

// visibleShape is a project's shape. For a caller with no grant on it, none is
// the same as one they may not see.
func visibleShape(ctx context.Context, project string, who caller) (store.Shape, error) {
	registered, err := who.store.Shape(ctx, project)
	if (errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrInvalid)) && !who.role.MayShape(policy.Add, project) {
		return store.Shape{}, errDenied
	}
	return registered, err
}

func (*Server) applyShape(req *http.Request, who caller) (any, error) {
	project := req.PathValue("project")
	if !who.role.MayShape(policy.Add, project) {
		return nil, errDenied
	}
	var in struct {
		Shape  json.RawMessage `json:"shape"`
		Commit string          `json:"commit"`
	}
	if err := decode(req, &in); err != nil {
		return nil, err
	}
	declared, err := shape.Decode(in.Shape)
	if err != nil || !commitPattern.MatchString(in.Commit) {
		return nil, errBadShape
	}
	changes, err := who.store.ApplyShape(req.Context(), project, declared, in.Commit, who.role.MayShape(policy.Full, project))
	if err != nil {
		return nil, err
	}
	registered, err := who.store.Shape(req.Context(), project)
	if err != nil {
		return nil, err
	}
	who.entry.Version = registered.Revision
	return data(struct {
		shape.Changes
		Shape shapeView `json:"shape"`
	}{changes, describeShape(project, registered, who.role)}), nil
}

type shapeView struct {
	Project      string                       `json:"project"`
	Revision     int64                        `json:"revision"`
	Commit       string                       `json:"commit"`
	Environments map[string]shape.Environment `json:"environments"`
	// Previews are the temporary environments that the caller may check.
	Previews map[string]previewView `json:"previews"`
	Secrets  map[string]secretView  `json:"secrets"`
}

type secretView struct {
	shape.RegisteredSecret
	// Values says where the secret has a value, in the environments the caller
	// may check.
	Values map[string]shape.Status `json:"values"`
	// Due says when an expiring value expires, or when the rotation of a stale
	// one was due.
	Due map[string]time.Time `json:"due,omitempty"`
	// SameAs lists, by protected environment, the others that have the same
	// value. Only those who may write the protected one see it.
	SameAs map[string][]string `json:"same_as,omitempty"`
}

func describeShape(project string, s store.Shape, role policy.Role) shapeView {
	view := shapeView{project, s.Revision, s.Commit, map[string]shape.Environment{}, map[string]previewView{}, map[string]secretView{}}
	granted := role.MayShape(policy.Add, project)
	if granted {
		view.Environments = s.Environments
	}
	for _, env := range environmentsOf(project, s, role) {
		if env.Preview != nil {
			view.Previews[env.Name] = *env.Preview
		}
	}
	// A caller sees the other name of a renamed secret if they may see that.
	visible := func(name string) string {
		for env := range s.Environments {
			if granted || role.Can(policy.Check, store.Address{Project: project, Secret: name, Environment: env}) {
				return name
			}
		}
		return ""
	}
	for name, secret := range s.Secrets {
		values, reasons, due := map[string]shape.Status{}, map[string]string{}, map[string]time.Time{}
		status := func(env string) {
			a := store.Address{Project: project, Secret: name, Environment: env}
			at := a
			var pending bool
			if at.Secret, pending = s.Resolve(name); pending && !role.Can(policy.Check, at) {
				values[env] = shape.StatusUnset
				return
			}
			var when time.Time
			if values[env], when = s.Status(a); !when.IsZero() {
				due[env] = when.UTC()
			}
		}
		for env := range view.Previews {
			if role.Can(policy.Check, store.Address{Project: project, Secret: name, Environment: env}) {
				status(env)
			}
		}
		for env, about := range s.Environments {
			a := store.Address{Project: project, Secret: name, Environment: env}
			if !role.Can(policy.Check, a) {
				continue
			}
			status(env)
			view.Environments[env] = about
			if reason, ok := secret.NotApplicable[env]; ok {
				reasons[env] = reason
			}
		}
		if !granted {
			if len(values) == 0 {
				continue
			}
			secret.NotApplicable = reasons
			secret.RenamedFrom, secret.RenamedTo = visible(secret.RenamedFrom), visible(secret.RenamedTo)
		}
		view.Secrets[name] = secretView{RegisteredSecret: secret, Values: values, Due: due}
	}
	return view
}

// explainMissing tells a secret that is declared and has no value from one that
// does not exist. The caller may check a.
func explainMissing(ctx context.Context, st *store.Store, a store.Address, err error) error {
	if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	registered, shapeErr := st.Shape(ctx, a.Project)
	if shapeErr != nil {
		return err // it is still not found
	}
	if !registered.Declares(a) {
		return err
	}
	return fmt.Errorf("%s: %w", a, errUnset)
}

// otherEnvironment stands for every environment that no role names.
const otherEnvironment = "other"

// countSecrets counts the secrets that are declared and not retired. An
// environment is named only if the server config does, since anyone with
// `shape: add` can make up another. All previews count as one. It also finds the
// first value or certificate of each environment to expire, but for previews.
func (s *Server) countSecrets(ctx context.Context) (telemetry.Secrets, error) {
	all, err := s.store.Shapes(ctx)
	if err != nil {
		return telemetry.Secrets{}, err
	}
	known := map[string]bool{}
	for _, role := range s.roles {
		for _, rule := range role.Allow {
			for _, env := range rule.Env {
				known[env] = true
			}
		}
	}
	labelOf := func(env string) string {
		switch {
		case shape.IsPreview(env):
			return shape.Previews
		case known[env]:
			return env
		}
		return otherEnvironment
	}
	counts, expiry := map[string]map[shape.Status]int64{}, map[string]time.Duration{}
	for project, registered := range all {
		for _, d := range registered.Deadlines(project) {
			left, label := time.Until(d.At), labelOf(d.Environment)
			if first, ok := expiry[label]; d.Kind != store.DeadlineRotation && (!ok || left < first) {
				expiry[label] = left
			}
		}
		envs := slices.Collect(maps.Keys(registered.Environments))
		for _, env := range slices.AppendSeq(envs, maps.Keys(registered.Previews)) {
			label := labelOf(env)
			if counts[label] == nil {
				counts[label] = map[shape.Status]int64{}
			}
			for name, secret := range registered.Secrets {
				if secret.State != shape.Retired {
					status, _ := registered.Status(store.Address{Project: project, Secret: name, Environment: env})
					counts[label][status]++
				}
			}
		}
	}
	var out []telemetry.SecretCount
	for env, byStatus := range counts {
		for _, status := range shape.Statuses() { // zeros too, so that a fixed problem shows
			out = append(out, telemetry.SecretCount{Environment: env, Status: string(status), Secrets: byStatus[status]})
		}
	}
	return telemetry.Secrets{Counts: out, Expiry: expiry}, nil
}
