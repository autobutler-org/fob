package manifest_test

import (
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/manifest"
)

func TestStarter(t *testing.T) {
	names := []string{"DATABASE_URL", "database_url", "_DATABASE_URL", "NO", "Y", "_", "_1", "NULL", strings.Repeat("LONG", 30), strings.Repeat("LONG", 31)}
	var variables []manifest.Import
	for _, name := range names {
		variables = append(variables, manifest.Import{Name: name, Optional: name == "NO"})
	}
	for _, project := range []string{"demo", "123", "no", "1.5"} {
		m, err := manifest.Parse("fob.yaml", manifest.Starter(project, variables))
		if err != nil {
			t.Fatal(err)
		}
		if m.Project != project || m.DefaultEnv != manifest.StarterEnv || !m.Environments["prod"].Protected || len(m.Warnings) > 0 {
			t.Errorf("%+v", m)
		}
		if len(m.Env) != len(names) || len(m.Secrets) != len(names) {
			t.Errorf("%d variables and %d secrets, want %d", len(m.Env), len(m.Secrets), len(names))
		}
		if got := m.Env["DATABASE_URL"].Secret.Secret; got != "database-url" {
			t.Errorf("the secret is %q", got)
		}
		if required := m.Secrets["no"].Required; required == nil || *required {
			t.Error("an optional variable is required")
		}
	}
	if m, err := manifest.Parse("fob.yaml", manifest.Starter("demo", nil)); err != nil || len(m.Secrets) > 0 {
		t.Errorf("empty = %+v, %v", m, err)
	}
}

func TestProjectName(t *testing.T) {
	for dir, want := range map[string]string{"My App": "my-app", "quark": "quark", ".config": "config", "日本": "", "a" + strings.Repeat("b", 80): "a" + strings.Repeat("b", 62)} {
		if got := manifest.ProjectName(dir); got != want {
			t.Errorf("ProjectName(%q) = %q, want %q", dir, got, want)
		}
	}
}
