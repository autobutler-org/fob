package manifest_test

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/shape"
)

var placed = regexp.MustCompile(`^fob\.yaml:[0-9]+: `)

// FuzzParse checks that whatever is in a stranger's fob.yaml, it is refused
// with a line, or sets no variable and names no path that it must not.
func FuzzParse(f *testing.F) {
	f.Add([]byte(example))
	for _, r := range refused {
		f.Add([]byte(strings.Replace(example, r.from, r.to, 1)))
	}
	for _, text := range []string{"", "# only a comment\n", "---\n", "--- \n...\n", "&a [*a]", "? {a: b}\n: c\n", "a: !!binary x", "\ufeffversion: 1", "a: &x {b: *x}"} {
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := manifest.Parse("fob.yaml", raw)
		if err != nil {
			if !placed.MatchString(err.Error()) {
				t.Errorf("the error has no line: %q", err)
			}
			return
		}
		if !shape.ValidName(m.Project) || len(m.Problems()) > 0 {
			t.Errorf("accepted the project %q with %v", m.Project, m.Problems())
		}
		for name := range m.Env {
			if manifest.Reserved(name) {
				t.Errorf("accepted the variable %q", name)
			}
		}
		for path, file := range m.Files {
			if !filepath.IsLocal(path) || manifest.Reserved(file.Env) {
				t.Errorf("accepted the file %q with the variable %q", path, file.Env)
			}
		}
		if m.Dotenv != "" && !filepath.IsLocal(m.Dotenv) {
			t.Errorf("accepted dotenv: %q", m.Dotenv)
		}
	})
}
