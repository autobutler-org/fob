package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"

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
	granted := who.role.MayShape(policy.Add, project)
	registered, err := who.store.Shape(req.Context(), project)
	if !granted && (errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrInvalid)) {
		return nil, errDenied
	}
	if err != nil {
		return nil, err
	}
	seen := describeShape(project, registered, who.role)
	if !granted && len(seen.Secrets) == 0 {
		return nil, errDenied
	}
	return data(seen), nil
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
	Secrets      map[string]secretView        `json:"secrets"`
}

type secretView struct {
	shape.RegisteredSecret
	// Values says where the secret has a value, in the environments the caller
	// may check.
	Values map[string]shape.Status `json:"values"`
}

func describeShape(project string, s store.Shape, role policy.Role) shapeView {
	view := shapeView{project, s.Revision, s.Commit, map[string]shape.Environment{}, map[string]secretView{}}
	granted := role.MayShape(policy.Add, project)
	if granted {
		view.Environments = s.Environments
	}
	for name, secret := range s.Secrets {
		values, reasons := map[string]shape.Status{}, map[string]string{}
		for env, about := range s.Environments {
			a := store.Address{Project: project, Secret: name, Environment: env}
			if !role.Can(policy.Check, a) {
				continue
			}
			values[env] = s.Status(a)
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
		}
		view.Secrets[name] = secretView{secret, values}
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
	if _, notWritable := registered.Writable(a.Secret, a.Environment); notWritable != nil {
		return err
	}
	return fmt.Errorf("%s: %w", a, errUnset)
}

// otherEnvironment stands for every environment that no role names.
const otherEnvironment = "other"

// countSecrets counts the secrets that are declared and not retired. An
// environment is named only if the server config does, since anyone with
// `shape: add` can make up another.
func (s *Server) countSecrets(ctx context.Context) ([]telemetry.SecretCount, error) {
	all, err := s.store.Shapes(ctx)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, role := range s.roles {
		for _, rule := range role.Allow {
			for _, env := range rule.Env {
				known[env] = true
			}
		}
	}
	counts := map[string]map[shape.Status]int64{}
	for project, registered := range all {
		for env := range registered.Environments {
			label := env
			if !known[env] {
				label = otherEnvironment
			}
			if counts[label] == nil {
				counts[label] = map[shape.Status]int64{}
			}
			for name, secret := range registered.Secrets {
				if secret.State != shape.Retired {
					counts[label][registered.Status(store.Address{Project: project, Secret: name, Environment: env})]++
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
	return out, nil
}
