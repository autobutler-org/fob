package policy_test

import (
	"testing"

	"github.com/autobutler-org/fob/internal/policy"
	"github.com/autobutler-org/fob/internal/store"
)

func TestCan(t *testing.T) {
	role := policy.Role{Allow: []policy.Rule{
		{Project: "*", Env: []string{"dev"}, Can: policy.Write},
		{Project: "quark", Env: []string{"staging", "prod"}, Can: policy.Check},
		{Project: "quark", Env: []string{"prod"}, Secrets: []string{"dsn"}, Can: policy.Read},
	}}
	tests := []struct {
		address string
		a       store.Address
		most    policy.Verb // 0: nothing
	}{
		{"any project in dev", store.Address{Project: "other", Secret: "db", Environment: "dev"}, policy.Write},
		{"quark prod", store.Address{Project: "quark", Secret: "db", Environment: "prod"}, policy.Check},
		{"a named secret", store.Address{Project: "quark", Secret: "dsn", Environment: "prod"}, policy.Read},
		{"another project's prod", store.Address{Project: "other", Secret: "db", Environment: "prod"}, 0},
		{"an environment nobody listed", store.Address{Project: "quark", Secret: "db", Environment: "new"}, 0},
	}
	for _, tt := range tests {
		for _, verb := range []policy.Verb{policy.Check, policy.Read, policy.Write} {
			if got, want := role.Can(verb, tt.a), verb <= tt.most; got != want {
				t.Errorf("%s: Can(%d) = %v, want %v", tt.address, verb, got, want)
			}
		}
	}
	if (policy.Role{}).Can(policy.Check, tests[0].a) {
		t.Error("a role with no rules allows something")
	}
}

func TestMatches(t *testing.T) {
	role := policy.Role{Issuer: "github", Claims: map[string]policy.Values{"ref": {"refs/heads/main", "refs/heads/next"}, "repository_id": {"1"}}}
	tests := []struct {
		name   string
		claims map[string]any
		want   bool
	}{
		{"every claim", map[string]any{"ref": "refs/heads/next", "repository_id": "1", "more": "x"}, true},
		{"another value", map[string]any{"ref": "refs/heads/other", "repository_id": "1"}, false},
		{"a longer value", map[string]any{"ref": "refs/heads/main2", "repository_id": "1"}, false},
		{"another case", map[string]any{"ref": "refs/heads/Main", "repository_id": "1"}, false},
		{"a missing claim", map[string]any{"ref": "refs/heads/main"}, false},
		{"a number", map[string]any{"ref": "refs/heads/main", "repository_id": 1.0}, false},
		{"a list", map[string]any{"ref": []any{"refs/heads/main"}, "repository_id": "1"}, false},
	}
	for _, tt := range tests {
		if got := role.Matches("github", tt.claims); got != tt.want {
			t.Errorf("%s: Matches = %v", tt.name, got)
		}
	}
	if role.Matches("other", tests[0].claims) {
		t.Error("a role matched another issuer's claims")
	}
	if (policy.Role{}).Matches("", nil) || (policy.Role{Issuer: "github"}).Matches("github", nil) {
		t.Error("a role with no claims matched")
	}
}
