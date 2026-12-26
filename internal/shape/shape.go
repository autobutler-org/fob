// Package shape is the one definition of a project's secrets: which there are,
// with which fields and types, in every environment alike. It checks a shape,
// merges an uploaded one into the registered one, and says whether a value may
// be written under it. It knows no YAML, SQL or HTTP, and it never holds a
// secret's value.
package shape

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
)

var (
	// ErrUndeclared is returned for a secret, field or environment that the
	// registered shape does not have.
	ErrUndeclared = errors.New("not in the registered shape: declare it in fob.yaml, then run `fob shape apply`")
	// ErrRetired is returned for a write to a secret that was removed from
	// the shape.
	ErrRetired = errors.New("retired: it can be read and not written")
	// ErrNotApplicable is returned for a write to an environment the shape
	// marks as having no use for the secret.
	ErrNotApplicable = errors.New("marked not_applicable in this environment")
	// ErrConflict is returned when an apply that may only add would change
	// what is registered.
	ErrConflict = errors.New("already declared differently")
	// ErrRenamed is returned for a write to the old name of a secret.
	ErrRenamed = errors.New("renamed: write it by its new name")
	// ErrRenamePending is returned for a write to a new name before main has
	// applied the rename.
	ErrRenamePending = errors.New("not renamed on main yet: write it by its old name until then")
	// ErrOldName is returned when main declares a secret under a name that
	// still stands for another one.
	ErrOldName = errors.New("still the old name of another secret: run `fob shape prune` first, or use another name")
)

// Previews is the group of all preview environments, in roles and in metrics.
const Previews = "previews"

const previewPrefix = "preview-"

// IsPreview reports whether env is made by `fob env create`. The name alone
// decides it. So no access rule needs a lookup, and nothing in the database can
// make one kind of environment pass for the other.
func IsPreview(env string) bool { return strings.HasPrefix(env, previewPrefix) }

// ParsePeriod reads a number of hours or days, such as 12h or 30d.
func ParsePeriod(text string) (time.Duration, bool) {
	if !periodPattern.MatchString(text) {
		return 0, false
	}
	n, _ := strconv.Atoi(text[:len(text)-1]) // the pattern allows four digits
	if text[len(text)-1] == 'd' {
		n *= 24
	}
	return time.Duration(n) * time.Hour, true
}

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	fieldPattern  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$`)
	periodPattern = regexp.MustCompile(`^[1-9][0-9]{0,3}[hd]$`)
	urlPattern    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^\s[:cntrl:]]+$`)
)

// ValidName reports whether name can be a project, secret or environment.
func ValidName(name string) bool { return namePattern.MatchString(name) }

// ValidField reports whether name can be a field.
func ValidField(name string) bool { return fieldPattern.MatchString(name) }

// ValueField is the field of a secret that has only one.
const ValueField = "value"

// Type is what a field's values must look like.
type Type string

// The types.
const (
	String Type = "string"
	URL    Type = "url"
	PEM    Type = "pem"
	JSON   Type = "json"
	Base64 Type = "base64"
)

// Valid reports whether t is one of the types.
func (t Type) Valid() bool { return slices.Contains([]Type{String, URL, PEM, JSON, Base64}, t) }

// Accepts reports whether value is of type t.
func (t Type) Accepts(value []byte) bool {
	switch t {
	case String:
		return true
	case URL:
		// Not net/url: it refuses connection strings with several hosts.
		return urlPattern.Match(value)
	case PEM:
		block, rest := pem.Decode(value)
		for block != nil && bytes.Contains(rest, []byte("-----BEGIN")) {
			block, rest = pem.Decode(rest)
		}
		return block != nil
	case JSON:
		return json.Valid(value)
	case Base64:
		_, err := base64.StdEncoding.DecodeString(string(value))
		return err == nil && len(value) > 0
	}
	return false
}

// TypeError is returned for a value that is not of its field's type. It does
// not hold the value.
type TypeError struct {
	Field string
	Type  Type
}

func (e *TypeError) Error() string {
	return fmt.Sprintf("the value of %s is not of type %s", e.Field, e.Type)
}

// Shape is what fob.yaml declares and `fob shape apply` uploads.
type Shape struct {
	Environments map[string]Environment `json:"environments" yaml:"environments"`
	Secrets      map[string]Secret      `json:"secrets"      yaml:"secrets"`
}

// Environment is one environment of a project.
type Environment struct {
	// Protected environments must be named explicitly and are never written
	// to a repo.
	Protected bool `json:"protected,omitempty" yaml:"protected"`
}

// Secret declares one secret.
type Secret struct {
	About string `json:"about,omitempty" yaml:"about"`
	Owner string `json:"owner,omitempty" yaml:"owner"`
	// Required is nil for the default, true.
	Required *bool `json:"required,omitempty" yaml:"required"`
	// Rotate is how often to rotate, such as 30d.
	Rotate string `json:"rotate,omitempty" yaml:"rotate"`
	// Expiry is "required" when every version needs an expiry date.
	Expiry string `json:"expiry,omitempty" yaml:"expiry"`
	// Generate is "random" when a new environment gets a random value.
	Generate string `json:"generate,omitempty" yaml:"generate"`
	// Fields defaults to one string field named value.
	Fields map[string]Type `json:"fields" yaml:"fields"`
	// NotApplicable gives the reason for each environment that has no use for
	// the secret.
	NotApplicable map[string]string `json:"not_applicable,omitempty" yaml:"not_applicable"`
	// RenamedFrom is the name the secret had before.
	RenamedFrom string `json:"renamed_from,omitempty" yaml:"renamed_from"`
	// SameValueOK is the reason why a protected environment may have the same
	// value as another one.
	SameValueOK string `json:"same_value_ok,omitempty" yaml:"same_value_ok"`
}

// ExpiryRequired reports whether every version needs an expiry date.
func (s Secret) ExpiryRequired() bool { return s.Expiry == "required" }

// Fits reports whether the secret declares field and value has its type.
func (s Secret) Fits(field string, value []byte) bool {
	t, ok := s.Fields[field]
	return ok && t.Accepts(value)
}

// Check returns an error unless every field is declared and has the type
// declared for it. Declared fields may be missing.
func (s Secret) Check(fields map[string]redact.Value) error {
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		t, ok := s.Fields[name]
		if !ok {
			return fmt.Errorf("field %s: %w", name, ErrUndeclared)
		}
		if !t.Accepts(fields[name].Reveal()) {
			return &TypeError{name, t}
		}
	}
	return nil
}

// Same reports whether two normalized declarations are equal.
func (s Secret) Same(other Secret) bool {
	x, err1 := json.Marshal(s)
	y, err2 := json.Marshal(other)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// Normalize fills in defaults, so that two spellings of one declaration are
// equal.
func (s Shape) Normalize() Shape {
	secrets := make(map[string]Secret, len(s.Secrets))
	for name, secret := range s.Secrets {
		if len(secret.Fields) == 0 {
			secret.Fields = map[string]Type{ValueField: String}
		}
		if secret.Required != nil && *secret.Required {
			secret.Required = nil
		}
		secrets[name] = secret
	}
	return Shape{Environments: s.Environments, Secrets: secrets}
}

// Problem is a mistake in a shape. Path is where, as the keys that lead there.
type Problem struct {
	Path []string
	Text string
}

// Problems returns every mistake in a normalized shape.
func (s Shape) Problems() []Problem {
	var found []Problem
	add := func(text string, path ...string) { found = append(found, Problem{path, text}) }
	const nameRule = "is not a name: use 1 to 63 lowercase letters, digits, dots, dashes or underscores, starting with a letter or digit"
	if len(s.Environments) == 0 {
		add("environments is required: list at least one, such as dev: {}", "environments")
	}
	for _, env := range slices.Sorted(maps.Keys(s.Environments)) {
		if !ValidName(env) {
			add(fmt.Sprintf("environment %q %s", env, nameRule), "environments", env)
		}
		if env == Previews || IsPreview(env) {
			add(fmt.Sprintf("environment %q: this name is for temporary environments: make one with `fob env create`, or use another name", env), "environments", env)
		}
	}
	renamed := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(s.Secrets)) {
		secret := s.Secrets[name]
		at := func(text string, path ...string) {
			add(name+": "+text, append([]string{"secrets", name}, path...)...)
		}
		if !ValidName(name) {
			add(fmt.Sprintf("secret %q %s", name, nameRule), "secrets", name)
		}
		if secret.Rotate != "" && !periodPattern.MatchString(secret.Rotate) {
			at("rotate: use a number of days or hours, such as 30d or 12h", "rotate")
		}
		if secret.Expiry != "" && !secret.ExpiryRequired() {
			at("expiry: use required, or leave it out", "expiry")
		}
		if secret.Generate != "" && secret.Generate != "random" {
			at("generate: use random, or leave it out", "generate")
		}
		if from := secret.RenamedFrom; from != "" {
			if !ValidName(from) {
				at(fmt.Sprintf("renamed_from: %q %s", from, nameRule), "renamed_from")
			}
			if _, ok := s.Secrets[from]; ok {
				at("renamed_from: "+from+" is still declared: remove it, because its name goes on working by itself", "renamed_from")
			}
			if other, ok := renamed[from]; ok {
				at("renamed_from: "+from+" is renamed to "+other+" already", "renamed_from")
			}
			renamed[from] = name
		}
		if secret.SameValueOK != "" && strings.TrimSpace(secret.SameValueOK) == "" {
			at("same_value_ok needs a reason: say why the value may be the same", "same_value_ok")
		}
		for _, field := range slices.Sorted(maps.Keys(secret.Fields)) {
			t := secret.Fields[field]
			switch {
			case !ValidField(field):
				at(fmt.Sprintf("field %q is not a field name: use 1 to 63 letters, digits, dots, dashes or underscores", field), "fields", field)
			case !t.Valid():
				at(fmt.Sprintf("field %s: %q is not a type: use string, url, pem, json or base64", field, string(t)), "fields", field)
			case secret.Generate != "" && t != String:
				at(fmt.Sprintf("field %s: generate makes strings, so its type must be string", field), "fields", field)
			}
		}
		for _, env := range slices.Sorted(maps.Keys(secret.NotApplicable)) {
			if _, ok := s.Environments[env]; !ok {
				at(fmt.Sprintf("not_applicable: %q is not one of the environments", env), "not_applicable", env)
			}
			if strings.TrimSpace(secret.NotApplicable[env]) == "" {
				at("not_applicable: "+env+" needs a reason: say why it has no use for this secret", "not_applicable", env)
			}
		}
	}
	return found
}

// Decode reads an uploaded shape. A key it does not know is an error, so a
// server never drops a rule that a newer client sent.
func Decode(raw []byte) (Shape, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s Shape
	if err := dec.Decode(&s); err != nil {
		return Shape{}, fmt.Errorf("decode the shape: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Shape{}, errors.New("decode the shape: something follows it")
	}
	s = s.Normalize()
	if problems := s.Problems(); len(problems) > 0 {
		return Shape{}, errors.New(problems[0].Text)
	}
	return s, nil
}

// State is where a registered secret is in its life.
type State string

// The states.
const (
	// Proposed secrets were added from a branch and are not on main yet.
	Proposed State = "proposed"
	// Active secrets are declared on main.
	Active State = "active"
	// Retired secrets were removed on main: readable, no longer writable.
	Retired State = "retired"
)

// Registered is the server's copy of a project's shape.
type Registered struct {
	// Commit is what main was at when it was last applied, if known.
	Commit       string                      `json:"commit,omitempty"`
	Environments map[string]Environment      `json:"environments"`
	Secrets      map[string]RegisteredSecret `json:"secrets"`
}

// RegisteredSecret is a declaration and its state.
type RegisteredSecret struct {
	Secret
	State State `json:"state"`
	// RenamedTo is set on an old name, which is retired and reads as the
	// secret with this name. That one is never an old name itself.
	RenamedTo string `json:"renamed_to,omitempty"`
}

// Changes names the secrets an apply touched.
type Changes struct {
	Added   []string `json:"added"`
	Changed []string `json:"changed"`
	Retired []string `json:"retired"`
	// StillRetired are declared in what was applied, which may not bring them
	// back.
	StillRetired []string `json:"still_retired"`
	// Renamed has the old name of each secret that got a new one. The current
	// values of the old name belong to the new one from now on.
	Renamed map[string]string `json:"renamed"`
}

// Any reports whether a secret was touched.
func (c Changes) Any() bool { return len(c.Added)+len(c.Changed)+len(c.Retired)+len(c.Renamed) > 0 }

// Apply merges s, which must be normalized and without problems, into r and
// returns the result. r itself is not changed.
//
// Without full it only adds: what s lacks stays as it is, and what s declares
// differently is ErrConflict. With full, s is what main declares: it replaces
// declarations, and an active secret it lacks is retired. A proposed one stays,
// because it belongs to a branch that main does not have yet. Only full renames.
func (r Registered) Apply(s Shape, commit string, full bool) (Registered, Changes, error) {
	next := Registered{Commit: r.Commit, Environments: map[string]Environment{}, Secrets: map[string]RegisteredSecret{}}
	changes := Changes{Added: []string{}, Changed: []string{}, Retired: []string{}, StillRetired: []string{}, Renamed: map[string]string{}}
	maps.Copy(next.Secrets, r.Secrets)
	if full {
		next.Commit = commit
	} else {
		maps.Copy(next.Environments, r.Environments)
	}
	for name, env := range s.Environments {
		if old, ok := next.Environments[name]; ok && old != env {
			return Registered{}, Changes{}, fmt.Errorf("environment %s: %w", name, ErrConflict)
		}
		next.Environments[name] = env
	}
	for _, name := range slices.Sorted(maps.Keys(s.Secrets)) {
		secret := s.Secrets[name]
		old, exists := r.Secrets[name]
		changed := exists && !old.Same(secret)
		if full {
			from, err := r.renames(s, name, secret)
			if err != nil {
				return Registered{}, Changes{}, fmt.Errorf("secret %s: %w", name, err)
			}
			if from != "" {
				changes.Renamed[name] = from
			}
		}
		switch {
		case !exists:
			state := Proposed
			if full {
				state = Active
			}
			next.Secrets[name] = RegisteredSecret{Secret: secret, State: state}
			if changes.Renamed[name] == "" {
				changes.Added = append(changes.Added, name)
			}
		case full:
			next.Secrets[name] = RegisteredSecret{Secret: secret, State: Active}
			if changes.Renamed[name] == "" && (changed || old.State == Retired) {
				changes.Changed = append(changes.Changed, name)
			}
		case old.State == Retired:
			changes.StillRetired = append(changes.StillRetired, name)
		case changed:
			return Registered{}, Changes{}, fmt.Errorf("secret %s: %w", name, ErrConflict)
		}
	}
	for name, from := range changes.Renamed {
		for old, secret := range next.Secrets {
			if old == from || old != name && secret.RenamedTo == from {
				next.Secrets[old] = RegisteredSecret{secret.Secret, Retired, name}
			}
		}
	}
	if full {
		for _, name := range slices.Sorted(maps.Keys(r.Secrets)) {
			if _, ok := s.Secrets[name]; !ok && next.Secrets[name].State == Active {
				next.Secrets[name] = RegisteredSecret{Secret: r.Secrets[name].Secret, State: Retired}
				changes.Retired = append(changes.Retired, name)
			}
		}
	}
	return next, changes, nil
}

// renames returns the name whose values secret name takes over when main
// declares it as s does, or "" for none.
func (r Registered) renames(s Shape, name string, secret Secret) (string, error) {
	old, exists := r.Secrets[name]
	from := ""
	if source, ok := r.Secrets[secret.RenamedFrom]; ok && (!exists || old.State != Active || old.RenamedFrom != secret.RenamedFrom) {
		from = secret.RenamedFrom
		if source.RenamedTo != "" {
			from = source.RenamedTo
		}
	}
	if from == "" || from == name {
		// Main goes back to an old name.
		from = old.RenamedTo
	}
	if _, declared := s.Secrets[from]; declared {
		return "", ErrOldName
	}
	return from, nil
}

// Resolve returns the name that has the values of secret, which is secret
// itself unless it was renamed. pending is set for a new name that main has not
// applied: whoever proposed it may not be allowed to read the old one.
func (r Registered) Resolve(secret string) (name string, pending bool) {
	s := r.Secrets[secret]
	if s.RenamedTo != "" {
		return s.RenamedTo, false
	}
	if from, ok := r.Secrets[s.RenamedFrom]; ok && s.State == Proposed {
		if from.RenamedTo != "" {
			return from.RenamedTo, true
		}
		return s.RenamedFrom, true
	}
	return secret, false
}

// Prune removes the retired secrets, except those in read and those that a kept
// name stands for. It returns what is left and both lists of names.
func (r Registered) Prune(read map[string]bool) (next Registered, pruned, kept []string) {
	keep := map[string]bool{}
	for name, secret := range r.Secrets {
		if secret.State != Retired {
			continue
		}
		if read[name] {
			keep[name], keep[secret.RenamedTo] = true, true
		}
	}
	next = r
	next.Secrets = map[string]RegisteredSecret{}
	for _, name := range slices.Sorted(maps.Keys(r.Secrets)) {
		switch secret := r.Secrets[name]; {
		case secret.State != Retired:
			next.Secrets[name] = secret
		case keep[name]:
			next.Secrets[name] = secret
			kept = append(kept, name)
		default:
			pruned = append(pruned, name)
		}
	}
	return next, pruned, kept
}

// Writable returns the declaration of a secret that may be written in env.
func (r Registered) Writable(secret, env string) (Secret, error) {
	declared, ok := r.Secrets[secret]
	if _, known := r.Environments[env]; !ok || !known {
		return Secret{}, ErrUndeclared
	}
	if declared.RenamedTo != "" {
		return Secret{}, ErrRenamed
	}
	if declared.State == Retired {
		return Secret{}, ErrRetired
	}
	if _, pending := r.Resolve(secret); pending {
		return Secret{}, ErrRenamePending
	}
	if _, ok := declared.NotApplicable[env]; ok {
		return Secret{}, ErrNotApplicable
	}
	return declared.Secret, nil
}

// Status says whether a declared secret has its value in one environment.
type Status string

// The statuses.
const (
	StatusSet           Status = "set"
	StatusUnset         Status = "unset"
	StatusIncomplete    Status = "incomplete"
	StatusExpiring      Status = "expiring" // or expired
	StatusStale         Status = "stale"    // its rotation is overdue
	StatusNotApplicable Status = "n/a"
)

// Statuses lists every Status.
func Statuses() []Status {
	return []Status{StatusSet, StatusUnset, StatusIncomplete, StatusExpiring, StatusStale, StatusNotApplicable}
}

// ExpiringWithin is how long before its expiry date a value counts as expiring.
const ExpiringWithin = 30 * 24 * time.Hour

// Value is what a status needs to know about a current version. It says nothing
// about the content.
type Value struct {
	Fields  int // how many of the declared fields it has
	Created time.Time
	Expires time.Time // zero for never
}

// Status returns the status of a declared secret in env, given its current
// version, or nil when there is none. due is when an expiring value expires, or
// when a stale one should have been rotated.
func (r Registered) Status(secret, env string, value *Value, now time.Time) (status Status, due time.Time) {
	declared := r.Secrets[secret]
	if _, ok := declared.NotApplicable[env]; ok {
		return StatusNotApplicable, due
	}
	switch {
	case value == nil:
		return StatusUnset, due
	case value.Fields < len(declared.Fields):
		return StatusIncomplete, due
	case !value.Expires.IsZero() && value.Expires.Before(now.Add(ExpiringWithin)):
		return StatusExpiring, value.Expires
	}
	if every, ok := ParsePeriod(declared.Rotate); ok && now.After(value.Created.Add(every)) {
		return StatusStale, value.Created.Add(every)
	}
	return StatusSet, due
}
