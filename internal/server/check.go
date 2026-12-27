package server

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/autobutler-org/fob/internal/telemetry"
)

// What a check says of a secret that has no shape.Status.
const (
	// checkDenied is the answer for a secret that the caller may not check,
	// whether or not it exists.
	checkDenied shape.Status = "denied"
	// checkUndeclared is for one that the registered shape does not have.
	checkUndeclared shape.Status = "undeclared"
)

type checkView struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
	// Workloads are the roles of the server config that something deployed there
	// can run with.
	Workloads []string               `json:"workloads"`
	Secrets   map[string]checkedView `json:"secrets"`
}

type checkedView struct {
	Status shape.Status `json:"status"`
	// Declared says what a caller needs to know to fix it. It has no reasons and
	// no other names in it.
	Declared *shape.Secret `json:"declared,omitempty"`
	State    shape.State   `json:"state,omitempty"`
	// StoredAs is the name to write it by, if that is another one.
	StoredAs string     `json:"stored_as,omitempty"`
	Expires  *time.Time `json:"expires_at,omitempty"`
	// Missing are the declared fields that an incomplete secret lacks.
	Missing []string `json:"missing,omitempty"`
	// UnreadableBy are those of the workloads that may not read it.
	UnreadableBy []string `json:"unreadable_by,omitempty"`
}

// checkDeploy says whether what is deployed to one environment will find its
// secrets there, and may read them. No value is in the answer.
func (s *Server) checkDeploy(req *http.Request, who caller) (any, error) {
	var in struct {
		Project     string   `json:"project"`
		Environment string   `json:"environment"`
		Secrets     []string `json:"secrets"`
		// Deploys is the project that is deployed, if the secrets are another's.
		Deploys string `json:"deploys"`
	}
	if err := decode(req, &in); err != nil {
		return nil, err
	}
	if in.Deploys == "" {
		in.Deploys = in.Project
	}
	who.entry.Project, who.entry.Environment = in.Project, in.Environment
	if len(in.Secrets) == 0 {
		return nil, errBadRequest
	}
	address := func(secret string) store.Address {
		return store.Address{Project: in.Project, Secret: secret, Environment: in.Environment}
	}
	if !who.role.Reaches(policy.Check, in.Deploys, in.Environment) ||
		!slices.ContainsFunc(in.Secrets, func(name string) bool { return who.role.Can(policy.Check, address(name)) }) {
		return nil, errDenied
	}
	registered, err := who.store.Shape(req.Context(), in.Project)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	view := checkView{in.Project, in.Environment, s.workloadsOf(in.Deploys, in.Environment), map[string]checkedView{}}
	for _, name := range in.Secrets {
		one := checkedView{Status: checkDenied}
		if a := address(name); who.role.Can(policy.Check, a) {
			if one, err = s.checkSecret(req, who, registered, a, view.Workloads); err != nil {
				return nil, err
			}
		}
		view.Secrets[name] = one
		if !one.deliverable() {
			// The request was fine, but the deployment is not.
			telemetry.Describe(req.Context()).Outcome = telemetry.OutcomeRejected
		}
	}
	return data(view), nil
}

// workloadsOf returns the roles that the workloads of a project can have in one
// environment: those for an issuer's tokens that read anything there. A role that
// only checks is not one, and neither is a person's.
func (s *Server) workloadsOf(project, env string) []string {
	names := []string{}
	for _, name := range slices.Sorted(maps.Keys(s.roles)) {
		if role := s.roles[name]; role.Issuer != "" && role.Reaches(policy.Read, project, env) {
			names = append(names, name)
		}
	}
	return names
}

func (s *Server) checkSecret(req *http.Request, who caller, registered store.Shape, a store.Address, workloads []string) (checkedView, error) {
	_, permanent := registered.Environments[a.Environment]
	_, preview := registered.Previews[a.Environment]
	secret, ok := registered.Secrets[a.Secret]
	view := checkedView{Status: checkUndeclared}
	at, pending := a, false
	if ok && (permanent || preview) {
		at.Secret, pending = registered.Resolve(a.Secret)
		view.Declared = &shape.Secret{Owner: secret.Owner, Required: secret.Required, Expiry: secret.Expiry, Fields: secret.Fields}
		view.State = secret.State
	}
	for _, name := range workloads {
		// As readSecret decides it.
		if role := s.roles[name]; !role.Can(policy.Read, a) || pending && !role.Can(policy.Read, at) {
			view.UnreadableBy = append(view.UnreadableBy, name)
		}
	}
	if view.Declared == nil {
		return view, nil
	}
	if pending && !who.role.Can(policy.Check, at) {
		view.Status = shape.StatusUnset
		return view, nil
	}
	if at != a {
		view.StoredAs = at.Secret
	}
	view.Status, _ = registered.Status(a)
	if expires := registered.Expires(at); !expires.IsZero() {
		view.Expires = &expires
	}
	if view.Status != shape.StatusIncomplete {
		return view, nil
	}
	v, err := who.store.Get(req.Context(), at)
	if errors.Is(err, store.ErrNotFound) { // deleted just now
		view.Status, view.Expires = shape.StatusUnset, nil
		return view, nil
	}
	if err != nil {
		return checkedView{}, err
	}
	for _, field := range slices.Sorted(maps.Keys(secret.Fields)) {
		if _, ok := v.Fields[field]; !ok {
			view.Missing = append(view.Missing, field)
		}
	}
	return view, nil
}

// deliverable reports whether a workload that needs the secret can start. How
// soon is too soon to expire is for the caller to say.
func (v checkedView) deliverable() bool {
	if v.Declared != nil && v.Declared.Required != nil && !*v.Declared.Required && v.Status == shape.StatusUnset {
		return true
	}
	if v.Status == shape.StatusNotApplicable {
		return true
	}
	expired := v.Expires != nil && v.Expires.Before(time.Now())
	return !expired && len(v.UnreadableBy) == 0 && slices.Contains([]shape.Status{shape.StatusSet, shape.StatusExpiring, shape.StatusStale}, v.Status)
}
