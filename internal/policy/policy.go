// Package policy decides what a role may do. Roles come from the server's
// config file and nowhere else, and anything a role does not allow is denied.
// There are no deny rules, so order never matters. It does not know who holds
// a role.
package policy

import (
	"errors"
	"fmt"
	"maps"
	"slices"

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

// AnyProject is the only wildcard, and only a rule's project may be it.
const AnyProject = "*"

// Rule allows one verb on a project's environments, or a grant on its shape.
type Rule struct {
	Project string `yaml:"project"`
	// Env lists environments by name, so a new one is closed until it is
	// added here.
	Env []string `yaml:"env"`
	// Secrets limits the rule to these secrets. Empty means all of them.
	Secrets []string `yaml:"secrets"`
	Can     Verb     `yaml:"can"`
	// Shape is for a rule of its own, since a shape is the same in every
	// environment.
	Shape Grant `yaml:"shape"`
}

// Role is a named set of rules.
type Role struct {
	Allow []Rule `yaml:"allow"`
	// People lists the usernames that hold the role.
	People []string `yaml:"people"`
	// Accounts allows managing accounts and sessions. Resetting a password
	// lets the holder log in as that person, so it is worth every role any
	// person holds.
	Accounts bool `yaml:"accounts"`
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

// Can reports whether the role allows verb on a.
func (r Role) Can(verb Verb, a store.Address) bool {
	return slices.ContainsFunc(r.Allow, func(rule Rule) bool {
		return rule.Can >= verb &&
			(rule.Project == AnyProject || rule.Project == a.Project) &&
			slices.Contains(rule.Env, a.Environment) &&
			(len(rule.Secrets) == 0 || slices.Contains(rule.Secrets, a.Secret))
	})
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
		}
		for _, secret := range rule.Secrets {
			if !store.ValidName(secret) {
				fail("secrets: %q is not a secret name", secret)
			}
		}
	}
	return errors.Join(errs...)
}
