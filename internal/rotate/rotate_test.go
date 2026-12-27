package rotate

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

func TestSettings(t *testing.T) {
	for _, c := range []struct {
		settings Settings
		mistake  string
	}{
		{Settings{With: "random"}, ""},
		{Settings{With: "random", Grace: "2d", Length: 32, Alphabet: "0123456789abcdef"}, ""},
		{Settings{With: "external"}, ""},
		{Settings{With: "external", Grace: "1d"}, "external takes no other settings"},
		{Settings{}, "is not a rotator"},
		{Settings{With: "webhook"}, "use one of random, postgres, digitalocean-spaces, external"},
		{Settings{With: "postgres", Admin: "infra/pg/prod", Roles: [2]string{"quark_a", "quark-b"}}, ""},
		{Settings{With: "postgres", Roles: [2]string{"quark_a", "quark_b"}}, "admin: name the secret"},
		{Settings{With: "postgres", Admin: "postgres://u:p@h/db", Roles: [2]string{"quark_a", "quark_b"}}, "admin: name the secret"},
		{Settings{With: "postgres", Admin: "infra/pg/prod"}, "roles: name two different"},
		{Settings{With: "postgres", Admin: "infra/pg/prod", Roles: [2]string{"quark_a", "quark_a"}}, "roles: name two different"},
		{Settings{With: "postgres", Admin: "infra/pg/prod", Roles: [2]string{"quark_a", `b" SUPERUSER`}}, "roles: name two different"},
		{Settings{With: "postgres", Admin: "infra/pg/prod", Roles: [2]string{"quark_a", "quark_b"}, Length: 30}, "takes only"},
		{Settings{With: "random", Admin: "infra/pg/prod"}, "random takes only"},
		{Settings{With: "random", Grace: "soon"}, "grace"},
		{Settings{With: "random", Length: 21}, "128 random bits"},
		{Settings{With: "random", Length: -1}, "128 random bits"},
		{Settings{With: "random", Length: 5000}, "4096"},
		{Settings{With: "random", Alphabet: "a"}, "128 random bits"},
		{Settings{With: "random", Alphabet: "aab"}, "alphabet"},
		{Settings{With: "random", Alphabet: "abc é"}, "alphabet"},
		{Settings{With: "random", Token: "fob/token/main"}, "random takes only"},
		{Settings{With: "external", Buckets: map[string]string{"a-bucket": "read"}}, "external takes no other settings"},
		{spacesSettings(nil), ""},
		{spacesSettings(func(s *Settings) { s.Buckets["other"] = "read" }), ""},
		{spacesSettings(func(s *Settings) { s.Buckets, s.FullAccess = nil, true }), ""},
		{spacesSettings(func(s *Settings) { s.Grace = "soon" }), "grace"},
		{spacesSettings(func(s *Settings) { s.Token = "dop_v1_x" }), "token"},
		{spacesSettings(func(s *Settings) { s.Region = "nyc3.example.com/" }), "region"},
		{spacesSettings(func(s *Settings) { s.Region = "" }), "region"},
		{spacesSettings(func(s *Settings) { s.Buckets = nil }), "full_access"},
		{spacesSettings(func(s *Settings) { s.FullAccess = true }), "not both"},
		{spacesSettings(func(s *Settings) { s.Buckets["a-bucket"] = "fullaccess" }), "read or readwrite"},
		{spacesSettings(func(s *Settings) { s.Buckets["a-bucket"] = "" }), "read or readwrite"},
		{spacesSettings(func(s *Settings) { s.Buckets["../account"] = "read" }), "name of a bucket"},
		{spacesSettings(func(s *Settings) { s.Length = 30 }), "digitalocean-spaces takes only"},
	} {
		got, err := c.settings.Complete()
		if c.mistake == "" && err != nil || c.mistake != "" && (err == nil || !strings.Contains(err.Error(), c.mistake)) {
			t.Errorf("%+v: %v, want %q", c.settings, err, c.mistake)
		}
		if err == nil && got.Automatic() && (got.Grace == "" || got.With == KindRandom && (got.Length == 0 || got.Alphabet == "")) {
			t.Errorf("%+v is not complete", got)
		}
	}
}

func TestRandomValues(t *testing.T) {
	s, err := Settings{With: KindRandom, Length: 100, Alphabet: "ab-"}.Complete()
	if err != nil {
		t.Fatal(err)
	}
	old := Fields{"token": redact.New([]byte("old"))}
	seen := map[string]bool{}
	for range 50 {
		made, err := random{}.Create(t.Context(), Job{Settings: s, Old: old})
		if err != nil {
			t.Fatal(err)
		}
		got := string(made["token"].Reveal())
		if len(made) != 1 || len(got) != 100 || strings.Trim(got, "ab-") != "" || seen[got] || !strings.Contains(got, "a") || !strings.Contains(got, "b") || !strings.Contains(got, "-") {
			t.Errorf("made %q", got)
		}
		seen[got] = true
	}
	if _, err := (random{}).Create(t.Context(), Job{Settings: s, Old: Fields{"user": {}, "password": {}}}); !errors.Is(err, ErrUnsuitable) {
		t.Errorf("two fields = %v", err)
	}
}

// TestRandomRotation is the whole way of a random value, by hand and by schedule.
func TestRandomRotation(t *testing.T) {
	site := newSite(t)
	ctx := t.Context()
	declared, err := shape.Decode([]byte(`{"environments":{"prod":{}},"secrets":{
		"key":{"rotate":"1d"},"pair":{"fields":{"user":"string","password":"string"}},"link":{"fields":{"value":"url"}},
		"dated":{"expiry":"required"},"unset":{},"mine":{"rotate":"1d"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := site.ApplyShape(ctx, "app", declared, "", true); err != nil {
		t.Fatal(err)
	}
	at := func(secret string) store.Address {
		return store.Address{Project: "app", Secret: secret, Environment: "prod"}
	}
	settings, err := Settings{With: KindRandom}.Complete()
	if err != nil {
		t.Fatal(err)
	}
	secrets := map[store.Address]Settings{at("mine"): {With: KindExternal}}
	for _, name := range []string{"key", "pair", "link", "dated", "unset", "gone"} {
		secrets[at(name)] = settings
	}
	put := func(secret, field, value string, expires time.Time) {
		t.Helper()
		if _, err := site.Put(ctx, at(secret), Fields{field: redact.New([]byte(value))}, expires, store.AnyVersion); err != nil {
			t.Fatal(err)
		}
	}
	put("key", "value", "old", time.Time{})
	put("pair", "password", "old", time.Time{})
	put("link", "value", "https://example.com", time.Time{})
	put("dated", "value", "old", time.Now().Add(time.Hour))
	put("mine", "value", "old", time.Time{})
	for name, want := range map[string]error{
		"pair": ErrUnsuitable, "link": ErrUnsuitable, "dated": store.ErrNoExpiry, "unset": store.ErrNotFound, "gone": shape.ErrUndeclared,
		"mine": ErrNoRotator, "other": ErrNoRotator, "key": nil,
	} {
		if _, err := Start(ctx, site.Store, secrets, at(name)); !errors.Is(err, want) {
			t.Errorf("Start of %s = %v, want %v", name, err, want)
		}
	}
	c := &credential{site, at("key"), &provider{}, settings}
	a := c.server("a", nil)
	a.Secrets, a.Rotators = secrets, Rotators(a.Store, nil, nil)
	site.exec(`UPDATE secret_versions SET created_at = now() - interval '2 days' WHERE secret = 'mine'`)
	c.finish(a)
	v, err := site.Get(ctx, at("key"))
	if err != nil || v.Number != 2 || len(value(v.Fields)) != 43 {
		t.Errorf("version %d has %d characters, %v", v.Number, len(value(v.Fields)), err)
	}
	if v, err := site.Get(ctx, at("mine")); err != nil || v.Number != 1 {
		t.Errorf("Fob rotated an external secret: %d, %v", v.Number, err)
	}
	if len(a.troubles) != 0 {
		t.Errorf("failures: %v", a.troubles)
	}
}
