package shape_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
)

func parse(t *testing.T, raw string) shape.Shape {
	t.Helper()
	s, err := shape.Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func apply(t *testing.T, r shape.Registered, s shape.Shape, full bool) (shape.Registered, shape.Changes) {
	t.Helper()
	next, changes, err := r.Apply(s, "", full)
	if err != nil {
		t.Fatal(err)
	}
	return next, changes
}

const (
	both     = `{"environments":{"dev":{},"prod":{"protected":true}},"secrets":{"db":{"fields":{"url":"url"}},"mail":{}}}`
	onlyDB   = `{"environments":{"dev":{}},"secrets":{"db":{"fields":{"url":"url"}}}}`
	otherDB  = `{"environments":{"dev":{}},"secrets":{"db":{"fields":{"url":"string"}}}}`
	onlyMail = `{"environments":{"dev":{}},"secrets":{"mail":{"required":true,"fields":{"value":"string"}}}}`
)

func TestApply(t *testing.T) {
	// From a branch: proposed, and nothing is ever taken away.
	added, changes := apply(t, shape.Registered{}, parse(t, both), false)
	if !slices.Equal(changes.Added, []string{"db", "mail"}) || added.Secrets["db"].State != shape.Proposed {
		t.Errorf("add = %+v, %+v", added, changes)
	}
	same, changes := apply(t, added, parse(t, onlyDB), false)
	if len(same.Secrets) != 2 || len(same.Environments) != 2 || same.Secrets["mail"].State != shape.Proposed || changes.Any() {
		t.Errorf("an add that lacks a secret = %+v, %+v", same, changes)
	}
	// Defaults written out are the same declaration.
	if _, changes := apply(t, added, parse(t, onlyMail), false); changes.Any() {
		t.Errorf("the same declaration, spelled out = %+v", changes)
	}
	if _, _, err := added.Apply(parse(t, otherDB), "", false); !errors.Is(err, shape.ErrConflict) {
		t.Errorf("another declaration of a proposed name = %v, want ErrConflict", err)
	}

	// From main: what another branch proposed stays a proposal.
	main, _ := apply(t, added, parse(t, onlyDB), true)
	if main.Secrets["db"].State != shape.Active || main.Secrets["mail"].State != shape.Proposed || len(main.Environments) != 1 {
		t.Errorf("full = %+v", main)
	}
	main, _ = apply(t, main, parse(t, both), true)
	retired, changes := apply(t, main, parse(t, onlyDB), true)
	if retired.Secrets["mail"].State != shape.Retired || !slices.Equal(changes.Retired, []string{"mail"}) {
		t.Errorf("full without a secret = %+v, %+v", retired, changes)
	}
	if _, err := retired.Writable("mail", "dev"); !errors.Is(err, shape.ErrRetired) {
		t.Errorf("a retired secret = %v, want ErrRetired", err)
	}
	// A stale branch does not bring it back. Main does.
	stale, changes := apply(t, retired, parse(t, both), false)
	if stale.Secrets["mail"].State != shape.Retired || !slices.Equal(changes.StillRetired, []string{"mail"}) {
		t.Errorf("an add of a retired secret = %+v, %+v", stale, changes)
	}
	if again, _ := apply(t, retired, parse(t, both), true); again.Secrets["mail"].State != shape.Active {
		t.Errorf("full with a retired secret = %+v", again)
	}
	if changed, changes := apply(t, main, parse(t, otherDB), true); changed.Secrets["db"].Fields["url"] != shape.String || !slices.Equal(changes.Changed, []string{"db"}) {
		t.Errorf("full with another declaration = %+v, %+v", changed, changes)
	}
	unprotected := parse(t, strings.Replace(both, `"protected":true`, "", 1))
	if _, _, err := main.Apply(unprotected, "", false); !errors.Is(err, shape.ErrConflict) {
		t.Errorf("an add that unprotects prod = %v, want ErrConflict", err)
	}
}

func TestWritable(t *testing.T) {
	r, _ := apply(t, shape.Registered{}, parse(t, `{"environments":{"dev":{},"prod":{}},"secrets":{"a":{"not_applicable":{"dev":"no use"}}}}`), true)
	for _, tt := range []struct {
		secret, env string
		want        error
	}{
		{"a", "prod", nil},
		{"a", "dev", shape.ErrNotApplicable},
		{"a", "qa", shape.ErrUndeclared},
		{"b", "prod", shape.ErrUndeclared},
	} {
		if _, err := r.Writable(tt.secret, tt.env); !errors.Is(err, tt.want) {
			t.Errorf("%s/%s = %v, want %v", tt.secret, tt.env, err, tt.want)
		}
	}
	if _, err := (shape.Registered{}).Writable("a", "dev"); !errors.Is(err, shape.ErrUndeclared) {
		t.Errorf("a project with no shape = %v", err)
	}
	if got, _ := r.Status("a", "dev", nil, time.Now()); got != shape.StatusNotApplicable {
		t.Errorf("status in dev = %s", got)
	}
}

func TestTypes(t *testing.T) {
	const pem = "-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n"
	for _, tt := range []struct {
		kind  shape.Type
		value string
		want  bool
	}{
		{shape.String, "", true},
		{shape.URL, "https://example.com", true},
		{shape.URL, "postgres://u:p%ss@a:1,b:2/db?x=y", true},
		{shape.URL, "sqlite:///var/x", true},
		{shape.URL, "localhost:3000", false},
		{shape.URL, "https://", false},
		{shape.URL, "https://a b", false},
		{shape.URL, "https://a\n", false},
		{shape.PEM, pem, true},
		{shape.PEM, "a note\n" + pem + pem, true},
		{shape.PEM, pem + "-----BEGIN KEY-----\nAAAA\n", false},
		{shape.PEM, "AAAA", false},
		{shape.JSON, `{"a":1}`, true},
		{shape.JSON, `{"a":1`, false},
		{shape.JSON, ``, false},
		{shape.Base64, "aGk=\naGlo", false},
		{shape.Base64, "aGlo\naGk=\n", true},
		{shape.Base64, "a-_", false},
		{shape.Base64, "", false},
	} {
		if got := tt.kind.Accepts([]byte(tt.value)); got != tt.want {
			t.Errorf("%s accepts %q = %v, want %v", tt.kind, tt.value, got, tt.want)
		}
	}
	secret := parse(t, both).Secrets["db"]
	err := secret.Check(map[string]redact.Value{"url": redact.New([]byte("marker-value"))})
	if wrong, ok := errors.AsType[*shape.TypeError](err); !ok || wrong.Type != shape.URL || strings.Contains(err.Error(), "marker") {
		t.Errorf("a wrong value = %v", err)
	}
	if err := secret.Check(map[string]redact.Value{"nope": {}}); !errors.Is(err, shape.ErrUndeclared) {
		t.Errorf("an undeclared field = %v", err)
	}
}

func TestDecodeRefuses(t *testing.T) {
	for name, raw := range map[string]string{
		"not JSON":            `x`,
		"unknown key":         `{"environments":{"dev":{}},"secrets":{"a":{"nope":1}}}`,
		"no environments":     `{"secrets":{}}`,
		"environment name":    `{"environments":{"DEV":{}}}`,
		"secret name":         `{"environments":{"dev":{}},"secrets":{"A/b":{}}}`,
		"field name":          `{"environments":{"dev":{}},"secrets":{"a":{"fields":{"a b":"string"}}}}`,
		"type":                `{"environments":{"dev":{}},"secrets":{"a":{"fields":{"a":"int"}}}}`,
		"rotate":              `{"environments":{"dev":{}},"secrets":{"a":{"rotate":"monthly"}}}`,
		"expiry":              `{"environments":{"dev":{}},"secrets":{"a":{"expiry":"maybe"}}}`,
		"generate":            `{"environments":{"dev":{}},"secrets":{"a":{"generate":"uuid"}}}`,
		"generated pem":       `{"environments":{"dev":{}},"secrets":{"a":{"generate":"random","fields":{"a":"pem"}}}}`,
		"no reason":           `{"environments":{"dev":{}},"secrets":{"a":{"not_applicable":{"dev":" "}}}}`,
		"unknown environment": `{"environments":{"dev":{}},"secrets":{"a":{"not_applicable":{"prod":"x"}}}}`,
	} {
		if _, err := shape.Decode([]byte(raw)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestRegisteredSurvivesJSON(t *testing.T) {
	r, _ := apply(t, shape.Registered{}, parse(t, both), true)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back shape.Registered
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if _, changes := apply(t, back, parse(t, both), true); changes.Any() {
		t.Errorf("after a round trip = %+v from %s", changes, raw)
	}
}
