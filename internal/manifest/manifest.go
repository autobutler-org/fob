// Package manifest reads fob.yaml, the one file in a repo that declares the
// secrets it needs and how the application receives them. Parsing is strict,
// and every mistake is reported with its file and line. It reads only the bytes
// it is given: it opens no file, asks no server and holds no secret's value.
//
// schema/fob.schema.json describes the same format to editors.
package manifest

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/shape"
	"go.yaml.in/yaml/v3"
)

// Name is what the file is called.
const Name = "fob.yaml"

// Manifest is a parsed fob.yaml.
type Manifest struct {
	Version     int    `yaml:"version"`
	Project     string `yaml:"project"`
	Server      string `yaml:"server"`
	DefaultEnv  string `yaml:"default_env"`
	shape.Shape `yaml:",inline"`
	// Env is how the application receives secrets, by variable name.
	Env map[string]Variable `yaml:"env"`
	// Dotenv is the file the variables are written to on request.
	Dotenv string `yaml:"dotenv"`
	// Files are written for the application, by path.
	Files  map[string]File `yaml:"files"`
	Render Render          `yaml:"render"`

	// Warnings are not errors, each with its file and line.
	Warnings []string `yaml:"-"`
}

// Variable is one entry of env: a reference to a secret, or a literal.
type Variable struct {
	// Secret is empty for a literal.
	Secret Reference
	// Value is a literal for every environment, and Values one for each.
	Value  string
	Values map[string]string

	raw string // the reference as written
}

// Reference names one field of a secret, or a whole one when Field is empty.
// It never names an environment.
type Reference struct{ Project, Secret, Field string }

// File is one entry of files: a secret or a filled-in template.
type File struct {
	Secret   string `yaml:"secret"`
	Template string `yaml:"template"`
	// Mode is octal. Only the owner may have access.
	Mode string `yaml:"mode"`
	// Env is a variable to set to the file's path.
	Env string `yaml:"env"`
	// Format is "json" for every field of the secret as one JSON object.
	Format string `yaml:"format"`
	// Decode is "base64" to write the bytes that the value encodes.
	Decode string `yaml:"decode"`

	// Reference is Secret, parsed.
	Reference Reference `yaml:"-"`
}

// Render says where deployment files go. {env} stands for the environment.
type Render struct {
	Kubernetes string `yaml:"kubernetes"`
	Systemd    string `yaml:"systemd"`
}

var (
	variablePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	modePattern     = regexp.MustCompile(`^0?[4-7]00$`)
	// yaml11Bool matches the plain words that some YAML readers take for true
	// or false.
	yaml11Bool = regexp.MustCompile(`^(?i:y|yes|n|no|on|off|true|false)$`)

	syntaxLine  = regexp.MustCompile(`^yaml: line (\d+): (.*)$`)
	typeLine    = regexp.MustCompile(`^line (\d+): (.*)$`)
	unknownKey  = regexp.MustCompile(`^field (\S+) not found in type \S+$`)
	wrongLayout = regexp.MustCompile(`(?s)^cannot unmarshal !!(\S+) .*$`)
)

// reservedPrefixes and reservedNames are variables that change which code a
// program loads, or where fob keeps a login and what it trusts. A manifest may
// come from a stranger's repo, so it cannot set them. They are matched without
// regard to case, because zsh ties path to PATH.
var (
	reservedPrefixes = []string{"LD_", "DYLD_", "GIT_", "BASH_FUNC_", "FOB_", "ACTIONS_", "NPM_CONFIG_", "CORECLR_"}
	reservedNames    = []string{
		"PATH", "FPATH", "CDPATH", "MODULE_PATH", "HOME", "XDG_CONFIG_HOME", "SHELL",
		"ENV", "BASH_ENV", "ZDOTDIR", "IFS", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND", "PROMPT", "PS0", "PS1", "PS2", "PS4", "RPROMPT", "RPS1",
		"EDITOR", "VISUAL", "PAGER", "MANPAGER", "LESSOPEN", "LESSCLOSE", "BROWSER",
		"NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONSTARTUP", "PYTHONWARNINGS", "PYTHONBREAKPOINT",
		"PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB", "RUBYOPT", "RUBYLIB", "BUNDLE_GEMFILE", "GEM_HOME", "GEM_PATH", "PHPRC", "PHP_INI_SCAN_DIR",
		"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH", "MAVEN_OPTS", "GRADLE_OPTS", "DOTNET_STARTUP_HOOKS",
		"GOFLAGS", "GOTOOLCHAIN", "GOROOT", "GOENV", "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "CARGO_HOME", "MAKEFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "GCONV_PATH", "OPENSSL_CONF", "LUA_INIT", "ERL_AFLAGS", "ERL_FLAGS", "ERL_ZFLAGS", "SSH_ASKPASS", "SSL_CERT_FILE", "SSL_CERT_DIR",
	}
)

// Reserved reports whether name is a variable that a manifest may not set.
func Reserved(name string) bool {
	name = strings.ToUpper(name)
	return slices.Contains(reservedNames, name) || slices.ContainsFunc(reservedPrefixes, func(p string) bool { return strings.HasPrefix(name, p) })
}

// variable checks the name of a variable that where sets.
func (p *parser) variable(line int, where, name string) {
	switch {
	case !variablePattern.MatchString(name):
		p.fail(line, "%s: %q is not a variable name: use letters, digits and underscores", where, name)
	case Reserved(name):
		p.fail(line, "%s: %s is not for fob.yaml to set, because it changes what code runs or whom a login goes to: use another name", where, name)
	}
}

// problem is one mistake or warning, by line.
type problem struct {
	line int
	text string
}

type parser struct {
	file     string
	lines    map[string]int // by the path of keys that leads to a node
	problems []problem
	warnings []problem
}

func (p *parser) fail(line int, format string, args ...any) {
	p.problems = append(p.problems, problem{line, fmt.Sprintf(format, args...)})
}

// at is where the last of keys is, or the nearest thing around it.
func (p *parser) at(keys ...string) int {
	for ; len(keys) > 0; keys = keys[:len(keys)-1] {
		if line, ok := p.lines[join(keys)]; ok {
			return line
		}
	}
	return 1
}

func join(keys []string) string { return strings.Join(keys, "\x00") }

func (p *parser) render(list []problem) []string {
	slices.SortStableFunc(list, func(a, b problem) int { return cmp.Compare(a.line, b.line) })
	out := make([]string, len(list))
	for i, f := range list {
		out[i] = fmt.Sprintf("%s:%d: %s", p.file, f.line, f.text)
	}
	return out
}

func (p *parser) err() error {
	if len(p.problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(p.render(p.problems), "\n"))
}

// Parse reads a manifest. file is its name for errors, which list every
// mistake found, one on each line.
func Parse(file string, raw []byte) (Manifest, error) {
	p := &parser{file: file, lines: map[string]int{}}
	m, err := p.parse(raw)
	if err != nil {
		return Manifest{}, err
	}
	m.Warnings = p.render(p.warnings)
	return m, nil
}

func (p *parser) parse(raw []byte) (Manifest, error) {
	// First as plain nodes, for what decoding into structs would let through.
	var doc, second yaml.Node
	nodes := yaml.NewDecoder(bytes.NewReader(raw))
	if err := nodes.Decode(&doc); errors.Is(err, io.EOF) {
		p.fail(1, "the file is empty: it needs version, project and environments")
		return Manifest{}, p.err()
	} else if err != nil {
		p.yamlError(err)
		return Manifest{}, p.err()
	}
	if err := nodes.Decode(&second); err == nil {
		p.fail(second.Line, "a second YAML document starts here: keep one")
	} else if !errors.Is(err, io.EOF) {
		p.yamlError(err)
	}
	p.walk(doc.Content[0], nil)
	if err := p.err(); err != nil {
		return Manifest{}, err
	}

	var m Manifest
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		p.yamlError(err)
		return Manifest{}, p.err()
	}
	m.Shape = m.Normalize()
	p.check(&m)
	return m, p.err()
}

// yamlError reports what the YAML package found, in its line and our words.
func (p *parser) yamlError(err error) {
	texts := []string{err.Error()}
	if wrong, ok := errors.AsType[*yaml.TypeError](err); ok {
		texts = wrong.Errors
	}
	for _, text := range texts {
		line := 1
		for _, pattern := range []*regexp.Regexp{syntaxLine, typeLine} {
			if found := pattern.FindStringSubmatch(text); found != nil {
				line, _ = strconv.Atoi(found[1])
				text = found[2]
			}
		}
		text = unknownKey.ReplaceAllString(text, `unknown key "$1"`)
		text = wrongLayout.ReplaceAllString(text, `a $1 does not belong here: see docs/manifest.md for what does`)
		p.fail(line, "%s", text)
	}
}

// walk notes the line of every key and refuses what YAML readers disagree on:
// duplicate keys, aliases, and plain scalars that are not text to all of them.
func (p *parser) walk(n *yaml.Node, keys []string) {
	switch n.Kind {
	case yaml.MappingNode:
		seen := map[string]int{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if key.Kind != yaml.ScalarNode {
				p.fail(key.Line, "this key is not a plain word")
				continue
			}
			p.scalar(key, "!!str")
			if first, ok := seen[key.Value]; ok {
				p.fail(key.Line, "duplicate key %q: it is on line %d already", key.Value, first)
				continue
			}
			seen[key.Value] = key.Line
			below := append(slices.Clone(keys), key.Value)
			p.lines[join(below)] = key.Line
			p.walk(value, below)
		}
	case yaml.SequenceNode:
		p.fail(n.Line, "a list does not belong here: nothing in this file is one")
	case yaml.AliasNode:
		p.fail(n.Line, "aliases are not supported: write the value out")
	case yaml.ScalarNode:
		p.scalar(n, wantTag(keys))
	}
}

// wantTag is the YAML type of the scalar at keys. All but a few are text.
func wantTag(keys []string) string {
	switch {
	case len(keys) == 1 && keys[0] == "version":
		return "!!int"
	case len(keys) == 3 && keys[0] == "environments" && keys[2] == "protected",
		len(keys) == 3 && keys[0] == "secrets" && keys[2] == "required":
		return "!!bool"
	}
	return "!!str"
}

func (p *parser) scalar(n *yaml.Node, want string) {
	got := n.ShortTag()
	plain := n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle|yaml.TaggedStyle) == 0
	switch {
	case got == "!!null":
		p.fail(n.Line, "a value is missing here")
	case want == "!!bool" && got != want:
		p.fail(n.Line, "use true or false, without quotes")
	case want == "!!int" && got != want:
		p.fail(n.Line, "use a number, without quotes")
	case want == "!!str" && (got != want || plain && yaml11Bool.MatchString(n.Value)):
		p.fail(n.Line, "%s is not text in every YAML reader: write it in quotes, as %q", n.Value, n.Value)
	}
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (v *Variable) UnmarshalYAML(n *yaml.Node) error {
	wrong := func(line int, text string) error {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: %s", line, text)}}
	}
	if n.Kind == yaml.ScalarNode {
		v.raw = n.Value
		if v.raw == "" {
			return wrong(n.Line, "an empty reference: use SECRET#FIELD, or {value: \"\"} for an empty literal")
		}
		return nil
	}
	if len(n.Content) != 2 || n.Content[0].Value != "value" {
		return wrong(n.Line, "use SECRET#FIELD for a secret, or {value: TEXT} for a literal")
	}
	value := n.Content[1]
	if value.Kind == yaml.ScalarNode {
		v.Value = value.Value
		return nil
	}
	v.Values = map[string]string{}
	for i := 0; i+1 < len(value.Content); i += 2 {
		if value.Content[i+1].Kind != yaml.ScalarNode {
			return wrong(value.Content[i+1].Line, "use text for each environment's value")
		}
		v.Values[value.Content[i].Value] = value.Content[i+1].Value
	}
	return nil
}

// check reports every mistake that needs more than one line to see.
func (p *parser) check(m *Manifest) {
	if m.Version != 1 {
		p.fail(p.at("version"), "version: this fob reads version 1: set version: 1")
	}
	if !shape.ValidName(m.Project) {
		p.fail(p.at("project"), "project: %q is not a name: use 1 to 63 lowercase letters, digits, dots, dashes or underscores", m.Project)
	}
	if _, err := client.Origin(m.Server); m.Server != "" && err != nil {
		p.fail(p.at("server"), "server: use an https:// URL with only a host and port, such as https://fob.example.com")
	}
	if env, ok := m.Environments[m.DefaultEnv]; m.DefaultEnv != "" && !ok {
		p.fail(p.at("default_env"), "default_env: %q is not one of the environments", m.DefaultEnv)
	} else if env.Protected {
		p.fail(p.at("default_env"), "default_env: %s is protected, so it must be named each time: use another", m.DefaultEnv)
	}
	for _, found := range m.Problems() {
		p.fail(p.at(found.Path...), "%s", found.Text)
	}

	used := map[string]bool{}
	setBy := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(m.Env)) {
		v, line := m.Env[name], p.at("env", name)
		p.variable(line, "env", name)
		setBy[name] = "env"
		switch {
		case v.raw != "":
			ref, secret := p.reference(m, line, name, v.raw)
			used[ref.Secret] = used[ref.Secret] || ref.Project == m.Project
			if ref.Field == "" && ref.Secret != "" {
				ref.Field = shape.ValueField
				if secret != nil && secret.Fields[shape.ValueField] == "" {
					p.fail(line, "%s: name a field of %s: %s", name, ref.Secret, fieldNames(ref.Secret, *secret))
				}
			}
			v.Secret = ref
			m.Env[name] = v
		case v.Values != nil:
			p.literal(m, name, v)
		}
	}
	for _, file := range slices.Sorted(maps.Keys(m.Files)) {
		f := m.Files[file]
		p.checkFile(m, file, &f, used)
		if f.Env != "" {
			line := p.at("files", file, "env")
			p.variable(line, file, f.Env)
			if other, taken := setBy[f.Env]; taken {
				p.fail(line, "%s: %s is set by %s already: use another variable", file, f.Env, other)
			}
			setBy[f.Env] = file
		}
		m.Files[file] = f
	}
	if m.Dotenv != "" && !localPath(m.Dotenv) {
		p.fail(p.at("dotenv"), "dotenv: %s", pathRule)
	}
	if _, taken := m.Files[m.Dotenv]; taken {
		p.fail(p.at("dotenv"), "dotenv: %s is an entry of files already: use another path", m.Dotenv)
	}
	for _, r := range []struct{ key, path string }{{"kubernetes", m.Render.Kubernetes}, {"systemd", m.Render.Systemd}} {
		if r.path == "" {
			continue
		}
		if filled := strings.ReplaceAll(r.path, "{env}", "env"); filled == r.path || strings.ContainsAny(filled, "{}") || !localPath(filled) {
			p.fail(p.at("render", r.key), "render: %s: use a path inside this directory that has {env} in it, so that each environment gets a file of its own", r.key)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(m.Secrets)) {
		// Templates name variables, so a secret only they use is in env too.
		if !used[name] {
			p.warnings = append(p.warnings, problem{p.at("secrets", name), "nothing in env or files uses " + name})
		}
	}
}

// literal checks a value given for each environment.
func (p *parser) literal(m *Manifest, name string, v Variable) {
	line := p.at("env", name, "value")
	var missing []string
	for _, env := range slices.Sorted(maps.Keys(m.Environments)) {
		if _, ok := v.Values[env]; !ok {
			missing = append(missing, env)
		}
	}
	if len(missing) > 0 {
		p.fail(line, "%s: give a value for every environment; missing: %s", name, strings.Join(missing, ", "))
	}
	for _, env := range slices.Sorted(maps.Keys(v.Values)) {
		if _, ok := m.Environments[env]; !ok {
			p.fail(p.at("env", name, "value", env), "%s: %q is not one of the environments", name, env)
		}
	}
}

// reference reads [PROJECT/]SECRET[#FIELD]. It returns the declaration of a
// secret of this project, and nil for another project's or after a mistake.
func (p *parser) reference(m *Manifest, line int, where, raw string) (Reference, *shape.Secret) {
	address, field, hasField := strings.Cut(raw, "#")
	parts := strings.Split(address, "/")
	if last := parts[len(parts)-1]; len(parts) > 1 {
		if _, isEnv := m.Environments[last]; isEnv || len(parts) > 2 {
			p.fail(line, "%s: a reference names no environment, because each environment gets the same ones: use SECRET#FIELD, or PROJECT/SECRET#FIELD", where)
			return Reference{}, nil
		}
	}
	ref := Reference{m.Project, parts[len(parts)-1], field}
	if len(parts) == 2 {
		ref.Project = parts[0]
	}
	if !shape.ValidName(ref.Secret) || !shape.ValidName(ref.Project) || hasField && !shape.ValidField(field) {
		p.fail(line, "%s: %q is not a reference: use SECRET#FIELD, or PROJECT/SECRET#FIELD", where, raw)
		return Reference{}, nil
	}
	if ref.Project != m.Project {
		return ref, nil
	}
	secret, ok := m.Secrets[ref.Secret]
	if !ok {
		p.fail(line, "%s: there is no secret %q: declare it under secrets", where, ref.Secret)
		return Reference{}, nil
	}
	if _, ok := secret.Fields[field]; hasField && !ok {
		p.fail(line, "%s: %s has no field %q: use one of %s, or declare it", where, ref.Secret, field, fieldNames(ref.Secret, secret))
	}
	return ref, &secret
}

func fieldNames(name string, s shape.Secret) string {
	fields := slices.Sorted(maps.Keys(s.Fields))
	for i, field := range fields {
		fields[i] = name + "#" + field
	}
	return strings.Join(fields, ", ")
}

// checkFile checks one entry of files and parses its reference.
func (p *parser) checkFile(m *Manifest, file string, f *File, used map[string]bool) {
	line := p.at("files", file)
	if !localPath(file) {
		p.fail(line, "files: %s", pathRule)
	}
	if (f.Secret == "") == (f.Template == "") {
		p.fail(line, "%s: use either secret or template", file)
		return
	}
	if f.Mode != "" && !modePattern.MatchString(f.Mode) {
		p.fail(p.at("files", file, "mode"), `%s: mode: only the owner may have access: use "0600" or "0400"`, file)
	}
	if f.Format != "" && f.Format != "json" {
		p.fail(p.at("files", file, "format"), "%s: format: use json, or leave it out", file)
	}
	if f.Decode != "" && f.Decode != "base64" {
		p.fail(p.at("files", file, "decode"), "%s: decode: use base64, or leave it out", file)
	}
	if f.Template != "" {
		if !localPath(f.Template) {
			p.fail(p.at("files", file, "template"), "%s: template: %s", file, pathRule)
		}
		if f.Format != "" || f.Decode != "" {
			p.fail(line, "%s: format and decode are for a secret and not for a template", file)
		}
		return
	}
	line = p.at("files", file, "secret")
	ref, secret := p.reference(m, line, file, f.Secret)
	used[ref.Secret] = used[ref.Secret] || ref.Project == m.Project
	if f.Format != "" {
		if ref.Field != "" || f.Decode != "" {
			p.fail(line, "%s: format: json writes a whole secret: leave out #%s and decode", file, ref.Field)
		}
	} else if ref.Field == "" && ref.Secret != "" {
		ref.Field = shape.ValueField
		if secret != nil && secret.Fields[shape.ValueField] == "" {
			p.fail(line, "%s: name a field of %s (%s), or use format: json for all of them", file, ref.Secret, fieldNames(ref.Secret, *secret))
		}
	}
	if f.Decode != "" && secret != nil {
		if kind, ok := secret.Fields[ref.Field]; ok && kind != shape.Base64 {
			p.fail(p.at("files", file, "decode"), "%s: decode: %s#%s is a %s: declare it as base64", file, ref.Secret, ref.Field, kind)
		}
	}
	f.Reference = ref
}

const pathRule = "use a path inside this directory, with forward slashes and no .."

func localPath(name string) bool {
	return name != "." && path.Clean(name) == name && filepath.IsLocal(filepath.FromSlash(name)) && !strings.Contains(name, `\`)
}
