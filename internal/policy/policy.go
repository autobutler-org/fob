// Package policy decides what a role may do. Roles come from the server's
// config file and nowhere else, and anything a role does not allow is denied.
// There are no deny rules, so order never matters. It does not check that a
// token or a password is genuine.
package policy

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

// Verb is what a rule allows. Each verb includes the ones before it.
type Verb int

// The verbs.
const (
	// Check allows seeing names, metadata and history, but no value.
	Check Verb = iota + 1
	// Read allows reading values.
	Read
	// Write allows writing and deleting.
	Write
)

// UnmarshalText implements encoding.TextUnmarshaler, for the config file.
func (v *Verb) UnmarshalText(text []byte) error {
	i := slices.Index([]string{"check", "read", "write"}, string(text))
	if i < 0 {
		return fmt.Errorf("can: %q is not check, read or write", text)
	}
	*v = Verb(i + 1)
	return nil
}

// Grant is what a rule allows on a project's shape. Full includes Add.
type Grant int

// The grants.
const (
	// Add allows registering new secrets, and never takes anything away.
	Add Grant = iota + 1
	// Full allows changing and retiring secrets too. It is for main.
	Full
)

// UnmarshalText implements encoding.TextUnmarshaler, for the config file.
func (g *Grant) UnmarshalText(text []byte) error {
	i := slices.Index([]string{"add", "full"}, string(text))
	if i < 0 {
		return fmt.Errorf("shape: %q is not add or full", text)
	}
	*g = Grant(i + 1)
	return nil
}

// MarshalText implements encoding.TextMarshaler, for printing roles.
func (g Grant) MarshalText() ([]byte, error) {
	if g < Add || g > Full {
		return nil, fmt.Errorf("%d is not a grant", int(g))
	}
	return []byte([]string{"add", "full"}[g-1]), nil
}

// MarshalText implements encoding.TextMarshaler, for printing roles.
func (v Verb) MarshalText() ([]byte, error) {
	if v < Check || v > Write {
		return nil, fmt.Errorf("%d is not a verb", int(v))
	}
	return []byte([]string{"check", "read", "write"}[v-1]), nil
}

// AnyProject is the only wildcard, and only a rule's project may be it.
const AnyProject = "*"

// Rule allows one verb on a project's environments, or a grant on its shape.
type Rule struct {
	Project string `yaml:"project"`
	// Env lists environments by name, so a new one is closed until it is
	// added here. "previews" stands for every preview environment, which
	// nothing else covers.
	Env []string `yaml:"env,flow,omitempty"`
	// Secrets limits the rule to these secrets. Empty means all of them.
	Secrets []string `yaml:"secrets,flow,omitempty"`
	Can     Verb     `yaml:"can,omitempty"`
	// Shape is for a rule of its own, since a shape is the same in every
	// environment.
	Shape Grant `yaml:"shape,omitempty"`
}

// Values are the values a claim may have. The config file gives one, or a list.
type Values []string

// UnmarshalYAML reads one value or a list of them.
func (v *Values) UnmarshalYAML(unmarshal func(any) error) error {
	var one string
	if unmarshal(&one) == nil {
		*v = Values{one}
		return nil
	}
	return unmarshal((*[]string)(v))
}

// Role is a named set of rules, for people or for the workloads of one issuer.
type Role struct {
	// People lists the usernames that hold the role.
	People []string `yaml:"people,flow,omitempty"`
	// Issuer names the issuer whose tokens can take the role, if they have
	// every one of Claims.
	Issuer string `yaml:"issuer,omitempty"`
	// Claims match exactly. There are no patterns.
	Claims map[string]Values `yaml:"claims,omitempty"`
	// AllowUntrustedEvents lets a GitHub role that reads or writes be taken by
	// jobs that people outside the repository can start or influence.
	AllowUntrustedEvents bool   `yaml:"allow_untrusted_events,omitempty"`
	Allow                []Rule `yaml:"allow"`
	// Accounts allows managing accounts and sessions. Resetting a password
	// lets the holder log in as that person, so it is worth every role any
	// person holds.
	Accounts bool `yaml:"accounts,omitempty"`
}

// Matches reports whether a token of issuer with these claims can take the
// role.
func (r Role) Matches(issuer string, claims map[string]any) bool {
	if r.Issuer == "" || r.Issuer != issuer || len(r.Claims) == 0 {
		return false
	}
	for name, values := range r.Claims {
		if value, ok := claims[name].(string); !ok || !slices.Contains(values, value) {
			return false
		}
	}
	return true
}

// Reads reports whether the role allows reading any value.
func (r Role) Reads() bool {
	return slices.ContainsFunc(r.Allow, func(rule Rule) bool { return rule.Can >= Read })
}

// OfPerson returns everything username may do under roles, as one role, and
// the names of the roles that say so.
func OfPerson(roles map[string]Role, username string) (Role, []string) {
	var all Role
	names := []string{}
	for _, name := range slices.Sorted(maps.Keys(roles)) {
		if role := roles[name]; slices.Contains(role.People, username) {
			names = append(names, name)
			all.Allow = append(all.Allow, role.Allow...)
			all.Accounts = all.Accounts || role.Accounts
		}
	}
	return all, names
}

// Can reports whether the role allows verb on a. An address without a secret
// stands for all of them, so one rule has to allow it with no list of secrets.
func (r Role) Can(verb Verb, a store.Address) bool {
	return slices.ContainsFunc(r.Allow, func(rule Rule) bool {
		return rule.covers(verb, a.Project, a.Environment) &&
			(len(rule.Secrets) == 0 || slices.Contains(rule.Secrets, a.Secret))
	})
}

// Reaches reports whether the role allows verb on any secret of a project's
// environment, be it only one.
func (r Role) Reaches(verb Verb, project, env string) bool {
	return slices.ContainsFunc(r.Allow, func(rule Rule) bool { return rule.covers(verb, project, env) })
}

// covers reports whether the rule allows verb on some secret of a project's
// environment.
func (rule Rule) covers(verb Verb, project, env string) bool {
	if shape.IsPreview(env) {
		env = shape.Previews
	}
	return rule.Can >= verb && (rule.Project == AnyProject || rule.Project == project) && slices.Contains(rule.Env, env)
}

// MayShape reports whether the role allows grant on project's shape.
func (r Role) MayShape(grant Grant, project string) bool {
	return slices.ContainsFunc(r.Allow, func(rule Rule) bool {
		return rule.Shape >= grant && (rule.Project == AnyProject || rule.Project == project)
	})
}

// Validate returns every mistake in the role.
func (r Role) Validate() error {
	var errs []error
	for _, username := range r.People {
		if !store.ValidName(username) {
			errs = append(errs, fmt.Errorf("people: %q is not a username", username))
		}
	}
	switch {
	case r.Issuer == "" && len(r.Claims) > 0:
		errs = append(errs, errors.New("claims need an issuer: name one listed under issuers"))
	case r.Issuer != "" && len(r.Claims) == 0:
		errs = append(errs, errors.New("claims are required: list what a token must say to take the role"))
	}
	if r.Issuer != "" && len(r.People) > 0 {
		errs = append(errs, errors.New("a role is for people or for an issuer, not both: make two roles"))
	}
	if r.Issuer != "" && r.Accounts {
		errs = append(errs, errors.New("accounts is for people, not for an issuer's workloads"))
	}
	for _, name := range slices.Sorted(maps.Keys(r.Claims)) {
		if values := r.Claims[name]; len(values) == 0 || slices.Contains(values, "") {
			errs = append(errs, fmt.Errorf("claims: %s needs a value, or a list of them", name))
		}
	}
	for i, rule := range r.Allow {
		fail := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf("allow[%d]: "+format, append([]any{i}, args...)...))
		}
		if rule.Project != AnyProject && !store.ValidName(rule.Project) {
			fail("project %q is not a project name or \"*\"", rule.Project)
		}
		if rule.Shape != 0 {
			if rule.Can != 0 || len(rule.Env) > 0 || len(rule.Secrets) > 0 {
				fail("shape covers a whole project: give it a rule of its own, without env, secrets or can")
			}
			continue
		}
		if rule.Can == 0 {
			fail("can is required: check, read or write")
		}
		if len(rule.Env) == 0 {
			fail("env is required: list each environment by name")
		}
		for _, env := range rule.Env {
			if !store.ValidName(env) {
				fail("env %q is not an environment name; there is no wildcard, so that a new environment starts closed", env)
			}
			if shape.IsPreview(env) {
				fail("env %q is a preview environment: use previews, which covers all of them", env)
			}
		}
		for _, secret := range rule.Secrets {
			if !store.ValidName(secret) {
				fail("secrets: %q is not a secret name", secret)
			}
		}
	}
	return errors.Join(errs...)
}
