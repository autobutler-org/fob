package manifest

import (
	"fmt"
	"strings"

	"github.com/autobutler-org/fob/internal/shape"
	"go.yaml.in/yaml/v3"
)

// StarterEnv is the environment that a new manifest uses by default.
const StarterEnv = "dev"

// Import is a variable for a new manifest. It has no field for a value, so none
// can get into the file.
type Import struct {
	Name string
	// Optional is set if the application did without it until now.
	Optional bool
}

// Starter returns the text of a new manifest, in which each variable is a secret
// of its own.
func Starter(project string, variables []Import) []byte {
	var secrets, env strings.Builder
	taken := map[string]bool{}
	for _, v := range variables {
		name := secretName(v.Name, taken)
		declaration := "{}"
		if v.Optional {
			declaration = "{required: false}"
		}
		fmt.Fprintf(&secrets, "  %s: %s\n", text(name), declaration)
		fmt.Fprintf(&env, "  %s: %s\n", text(v.Name), text(name))
	}
	var b strings.Builder
	fmt.Fprintf(&b, `# yaml-language-server: $schema=https://raw.githubusercontent.com/autobutler-org/fob/main/schema/fob.schema.json
version: 1
project: %s
default_env: %s

environments:
  %s: {}
  prod: {protected: true}
`, text(project), StarterEnv, StarterEnv)
	if len(variables) > 0 {
		fmt.Fprintf(&b, "\nsecrets:\n%s\n# For what is not a secret, use a literal: LOG_LEVEL: {value: info}\nenv:\n%s", secrets.String(), env.String())
	}
	return []byte(b.String())
}

// text returns s as YAML, in quotes where some reader needs them.
func text(s string) string {
	out, _ := yaml.Marshal(s) // a string always works
	return strings.TrimSpace(string(out))
}

// secretName makes a secret's name from a variable's, one that is not taken.
func secretName(variable string, taken map[string]bool) string {
	base := strings.Trim(strings.ReplaceAll(strings.ToLower(variable), "_", "-"), "-")
	if base == "" {
		base = "secret"
	}
	base = base[:min(len(base), 58)] // leaves room for a number
	name := base
	for i := 2; taken[name]; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	taken[name] = true
	return name
}

// ProjectName makes a project's name from a directory's. It is empty if there
// is none in it.
func ProjectName(dir string) string {
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(dir))
	name = strings.Trim(name, "-._")
	if name = name[:min(len(name), 63)]; !shape.ValidName(name) {
		return ""
	}
	return name
}
