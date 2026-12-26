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

func TestMayShape(t *testing.T) {
	role := policy.Role{Allow: []policy.Rule{{Project: "a", Shape: policy.Add}, {Project: "b", Shape: policy.Full}}}
	for _, tt := range []struct {
		grant   policy.Grant
		project string
		want    bool
	}{{policy.Add, "a", true}, {policy.Full, "a", false}, {policy.Add, "b", true}, {policy.Full, "b", true}, {policy.Add, "c", false}} {
		if got := role.MayShape(tt.grant, tt.project); got != tt.want {
			t.Errorf("MayShape(%d, %s) = %v", tt.grant, tt.project, got)
		}
	}
	if role.Can(policy.Check, store.Address{Project: "a", Secret: "s", Environment: "dev"}) {
		t.Error("a grant on the shape allows seeing secrets")
	}
}
