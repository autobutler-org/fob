package dotenv

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// corpus has values with a safe form, by the name of a variable.
func corpus() map[string]string {
	values := map[string]string{}
	add := func(value string) { values[fmt.Sprintf("CORPUS_%d", len(values))] = value }
	for _, value := range []string{
		"", "plain", "two words", "  spaces around\t", "#not a comment", "a #b", "it's", `say "hi"`, `{"a": "b"}`, "p$ss", "$HOME", "$$", "$(id)", "`id`",
		`C:\new\table`, `a\nb`, "tab\there", "line\nbreak", "\n", "x\nB=c\nexport D=e\n", "-----BEGIN KEY-----\nabc+/=\n-----END KEY-----\n", "it's\ntwo # lines",
		"postgres://u:p%40@h:5432/db?a=1&b=2", "é😀\u2028", "\ufeff", "!!", "a=b", "~", "%d", ";&|<>*?[]", "\x01\x1b\x7f", "${open", "null", "01",
	} {
		add(value)
	}
	parts := []string{"\\", "'", `"`, "$", "{", "}", "`", "#", " ", "!", "\n", "n", "A", "=", "\t", "é", "(", ")", ":", "export ", "%", "~", "0", "x", ","}
	random := rand.New(rand.NewPCG(1, 2))
	for len(values) < 2000 {
		var b strings.Builder
		for range random.IntN(10) {
			b.WriteString(parts[random.IntN(len(parts))])
		}
		if _, ok := Quote(b.String()); ok {
			add(b.String())
		}
	}
	return values
}

func file(t *testing.T, values map[string]string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("# A comment.\n")
	for name, value := range values {
		quoted, ok := Quote(value)
		if !ok {
			t.Fatalf("%q has no safe form", value)
		}
		fmt.Fprintf(&b, "%s=%s\n", name, quoted)
	}
	return b.String()
}

func TestQuoteRefuses(t *testing.T) {
	for _, value := range []string{"a\rb", "a\x00b", "\xff", `it's $5`, `'"`, `a\\b'`, "a ${B} 'c'", `\'`, "'`"} {
		if got, ok := Quote(value); ok {
			t.Errorf("Quote(%q) = %s", value, got)
		}
	}
	// Refused in one form only.
	for value, want := range map[string]string{`a\\b`: "", `a\`: "", "${A}": "", "it's": `"it's"`} {
		if got, _ := Quote(value); got != want {
			t.Errorf("Quote(%q) = %s, want %s", value, got, want)
		}
	}
}

// TestReadersAgree runs the real readers. `make test/dotenv` installs those that
// are libraries, sets FOB_DOTENV_READERS to where they are, and needs them all.
func TestReadersAgree(t *testing.T) {
	values, dir := corpus(), t.TempDir()
	path := filepath.Join(dir, "x.env")
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(path, file(t, values))
	write(filepath.Join(dir, "compose.yaml"), "services: {a: {image: x, env_file: [x.env]}}\n")
	installed := os.Getenv("FOB_DOTENV_READERS")
	object := func(out []byte) (got map[string]string, err error) { return got, json.Unmarshal(out, &got) }
	for name, reader := range map[string]struct {
		library bool
		args    []string
		decode  func([]byte) (map[string]string, error)
	}{
		"bash": {args: []string{"bash", "-c", `set -a; . "$1"; compgen -v CORPUS_ | while read -r n; do printf '%s=%s\0' "$n" "${!n}"; done`, "x", path}, decode: func(out []byte) (map[string]string, error) {
			got := map[string]string{}
			for entry := range strings.SplitSeq(string(out), "\x00") {
				if name, value, ok := strings.Cut(entry, "="); ok {
					got[name] = value
				}
			}
			return got, nil
		}},
		"node --env-file": {args: []string{"node", "-e", `console.log(JSON.stringify(require("util").parseEnv(require("fs").readFileSync(process.argv[1], "utf8"))))`, path}, decode: object},
		"dotenv for Node": {library: true, args: []string{"node", "-e", `console.log(JSON.stringify(require(process.argv[1]).parse(require("fs").readFileSync(process.argv[2]))))`, filepath.Join(installed, "node_modules", "dotenv"), path}, decode: object},
		"python-dotenv":   {library: true, args: []string{"python3", "-c", `import json, sys; sys.path.insert(0, sys.argv[1]); import dotenv; print(json.dumps(dotenv.dotenv_values(sys.argv[2])))`, filepath.Join(installed, "python"), path}, decode: object},
		"Docker Compose": {args: []string{"docker", "compose", "-f", filepath.Join(dir, "compose.yaml"), "config", "--format", "json"}, decode: func(out []byte) (map[string]string, error) {
			var got struct {
				Services map[string]struct{ Environment map[string]string }
			}
			err := json.Unmarshal(out, &got)
			for name, value := range got.Services["a"].Environment {
				got.Services["a"].Environment[name] = strings.ReplaceAll(value, "$$", "$") // as config escapes it
			}
			return got.Services["a"].Environment, err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if installed == "" && reader.library {
				t.Skip("run `make test/dotenv` for this one")
			}
			out, err := exec.CommandContext(t.Context(), reader.args[0], reader.args[1:]...).Output()
			if err != nil && installed == "" {
				t.Skipf("%s does not work here: %v", reader.args[0], err)
			}
			if err != nil {
				t.Fatalf("%v: %v", reader.args[0], err)
			}
			got, err := reader.decode(out)
			if err != nil {
				t.Fatal(err)
			}
			for name, want := range values {
				if value, ok := got[name]; !ok || value != want {
					t.Errorf("%q is read as %q", want, value)
				}
			}
			if len(got) != len(values) {
				t.Errorf("%d variables, want %d", len(got), len(values))
			}
		})
	}
	t.Run("fob", func(t *testing.T) {
		got, err := Parse([]byte(file(t, values)))
		if err != nil || len(got) != len(values) {
			t.Fatalf("%d variables, want %d: %v", len(got), len(values), err)
		}
		for _, v := range got {
			if v.Ambiguous || string(v.Value.Reveal()) != values[v.Name] {
				t.Errorf("%q is read as %q", values[v.Name], v.Value.Reveal())
			}
		}
	})
}

func TestParse(t *testing.T) {
	const text = "\ufeff# comment\r\n\r\nA=1\r\nexport B = two words # comment\nC=\nD=\"a\\nb\" # c\nE='x\ny'\nF=\"it's\"\nA=last\nURL=https://h/?a=1&b=2"
	got, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, v := range got {
		fmt.Fprintf(&b, "%d %s=%q %v\n", v.Line, v.Name, v.Value.Reveal(), v.Ambiguous)
	}
	const want = "4 B=\"two words\" false\n5 C=\"\" false\n6 D=\"a\\nb\" false\n7 E=\"x\\ny\" false\n9 F=\"it's\" false\n10 A=\"last\" false\n11 URL=\"https://h/?a=1&b=2\" false\n"
	if b.String() != want {
		t.Errorf("got:\n%swant:\n%s", b.String(), want)
	}

	for _, value := range []string{"a$b", "${A}", "a#b", "#a", " # a", "it's", `a\b`, "`id`", "~/x", `"a\"b"`, `"a\\b"`, `"$A"`, `'a\\b'`, `'a\'`, "'${A}'", `"open`, "'a'b", "a\rb"} {
		got, err := Parse([]byte("V=" + value + "\nW=1\n"))
		if err != nil || len(got) != 2 || !got[0].Ambiguous || len(got[0].Value.Reveal()) != 0 || got[1].Ambiguous {
			t.Errorf("%s = %+v, %v", value, got, err)
		}
	}
	for text, want := range map[string]string{"A=1\ncanary": "line 2: ", "canary-x=1": "line 1: ", "\xff": "UTF-8"} {
		if _, err := Parse([]byte(text)); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "canary") {
			t.Errorf("Parse(%q) = %v", text, err)
		}
	}
}
