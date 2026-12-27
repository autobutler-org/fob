// Package delivery works out what an application receives in one environment:
// the variables and files that fob.yaml declares, with the values a server
// holds. It also says what a manifest asks for, so that a person can approve
// it, and which environment is meant. It prints nothing, asks nobody and starts
// nothing, and its errors never hold a value.
package delivery

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

// Environment returns the environment to use: the one of the --env flag, or
// else fromShell, or else the manifest's default. Only the flag may name one
// that the manifest protects.
func Environment(m manifest.Manifest, flag, fromShell string) (string, error) {
	env, source := flag, "--env"
	if env == "" {
		env, source = fromShell, "FOB_ENV"
	}
	if env == "" {
		env, source = m.DefaultEnv, "default_env"
	}
	names := strings.Join(slices.Sorted(maps.Keys(m.Environments)), ", ")
	if env == "" {
		return "", fmt.Errorf("no environment: pass --env with one of %s, or set FOB_ENV", names)
	}
	about, ok := m.Environments[env]
	if !ok {
		return "", fmt.Errorf("%s: %q is not one of the environments in fob.yaml: use one of %s", source, env, names)
	}
	if about.Protected && flag == "" {
		return "", ErrProtected(env)
	}
	return env, nil
}

// ErrProtected says that env has to be named on the command line.
func ErrProtected(env string) error {
	return fmt.Errorf("%s is a protected environment, so it must be named each time: pass --env %s", env, env)
}

// Need is one secret that a manifest uses.
type Need struct{ Project, Secret string }

func (n Need) in(env string) store.Address {
	return store.Address{Project: n.Project, Secret: n.Secret, Environment: env}
}

func needOf(ref manifest.Reference) Need { return Need{ref.Project, ref.Secret} }

// Needs returns the secrets that the variables of m need in env, and those that
// its files need if files is set. Each is there once, in order.
func Needs(m manifest.Manifest, env string, files bool) []Need {
	needs := map[Need]bool{}
	add := func(ref manifest.Reference) {
		if ref.Secret == "" {
			return // a literal, or a template
		}
		if ref.Project == m.Project && m.Secrets[ref.Secret].NotApplicable[env] != "" {
			return
		}
		needs[needOf(ref)] = true
	}
	for _, v := range m.Env {
		add(v.Secret)
	}
	if files {
		for _, f := range m.Files {
			add(f.Reference)
		}
	}
	return slices.SortedFunc(maps.Keys(needs), compareNeeds)
}

func compareNeeds(a, b Need) int {
	return cmp.Or(cmp.Compare(a.Project, b.Project), cmp.Compare(a.Secret, b.Secret))
}

// Server is what this package asks a server for.
type Server interface {
	Shape(ctx context.Context, project string) (client.Shape, error)
	Get(ctx context.Context, a store.Address, version int64) (client.Secret, error)
}

// Shapes returns the registered shape of every project in needs, by project.
func Shapes(ctx context.Context, s Server, needs []Need) (map[string]client.Shape, error) {
	shapes := map[string]client.Shape{}
	for _, need := range needs {
		if _, ok := shapes[need.Project]; ok {
			continue
		}
		registered, err := s.Shape(ctx, need.Project)
		if client.IsStatus(err, http.StatusForbidden) || client.IsStatus(err, http.StatusNotFound) {
			return nil, fmt.Errorf("the project %s has no registered shape that your role may see: run `fob shape apply` in its repo, or ask whoever keeps the server config", need.Project)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", need.Project, err)
		}
		shapes[need.Project] = registered
	}
	return shapes, nil
}

// Protected reports whether any of the registered shapes protects env. A
// manifest cannot be believed about that: whoever wrote it can leave it out.
func Protected(shapes map[string]client.Shape, env string) bool {
	for _, s := range shapes {
		if s.Environments[env].Protected {
			return true
		}
	}
	return false
}

// Values holds the fields of secrets. One that has no value here, and needs
// none, is not in it.
type Values map[Need]map[string]redact.Value

// Read reads what needs names in env. If anything that is required is missing,
// the error lists all of it with the commands that fix it.
//
// ponytail: one request after another. Send some at once if a manifest with
// many secrets is slow to start.
func Read(ctx context.Context, s Server, m manifest.Manifest, env string, needs []Need, shapes map[string]client.Shape) (Values, error) {
	values, problems := Values{}, []string{}
	for _, need := range needs {
		registered, known := shapes[need.Project].Secrets[need.Secret]
		// A repo decides about its own secrets, and another project about its.
		declared := registered.Secret
		if need.Project == m.Project {
			declared = m.Secrets[need.Secret]
		} else if declared.NotApplicable[env] != "" {
			continue
		}
		optional := declared.Required != nil && !*declared.Required
		a := need.in(env)
		problem := func(why string, fixes ...string) {
			problems = append(problems, fmt.Sprintf("  %s: %s", a, why))
			for _, fix := range fixes {
				problems = append(problems, "    "+fix)
			}
		}
		status, visible := registered.Values[env]
		switch {
		case !known && optional, status == shape.StatusUnset && optional:
			continue
		case !known && need.Project != m.Project:
			problem("not in that project's registered shape, or your role may not see it: run `fob shape apply` in its repo, or ask whoever keeps the server config")
			continue
		case !known:
			problem("not in the registered shape, or your role may not see it", append([]string{"fob shape apply"}, setCommands(a, declared, nil)...)...)
			continue
		case !visible:
			problem("your role may not use this environment, or it is not in the registered shape: ask whoever keeps the server config")
			continue
		case status == shape.StatusUnset:
			problem("unset", setCommands(a, declared, nil)...)
			continue
		case status == shape.StatusNotApplicable:
			problem("the registered shape marks it not_applicable, and fob.yaml does not", "fob shape apply")
			continue
		}
		secret, err := s.Get(ctx, a, 0)
		switch {
		case client.IsStatus(err, http.StatusNotFound): // deleted just now
			if !optional {
				problem("unset", setCommands(a, declared, nil)...)
			}
			continue
		case client.IsStatus(err, http.StatusForbidden):
			problem("your role may not read it: ask whoever keeps the server config")
			continue
		case err != nil:
			return nil, fmt.Errorf("%s: %w", a, err)
		}
		if missing := setCommands(a, declared, secret.Fields); len(missing) > 0 {
			for field := range declared.Fields {
				if _, ok := registered.Fields[field]; !ok {
					missing = append([]string{"fob shape apply"}, missing...)
					break
				}
			}
			problem("incomplete", missing...)
			continue
		}
		values[need] = make(map[string]redact.Value, len(secret.Fields))
		for field, value := range secret.Fields {
			values[need][field] = redact.New([]byte(value))
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("secrets are missing in %s. Run these, or ask someone who may:\n%s", env, strings.Join(problems, "\n"))
	}
	return values, nil
}

// setCommands returns the commands that write the declared fields that have
// does not hold.
func setCommands(a store.Address, declared shape.Secret, have map[string]string) []string {
	var commands []string
	for _, field := range slices.Sorted(maps.Keys(declared.Fields)) {
		if _, ok := have[field]; ok {
			continue
		}
		command := "fob set " + a.String()
		if field != shape.ValueField || len(declared.Fields) > 1 {
			command += "#" + field
		}
		if declared.ExpiryRequired() {
			command += " --expires DATE"
		}
		commands = append(commands, command)
	}
	return commands
}

// Variable is one to set.
type Variable struct {
	Name  string
	Value redact.Value
}

// File is one to write.
type File struct {
	Path    string
	Mode    fs.FileMode
	Content redact.Value
	// Env is a variable to set to where the file is, or empty.
	Env string
}

// Delivery is what an application receives.
type Delivery struct {
	Variables []Variable
	Files     []File
	// Unset are variables that must not be there, because what they stand for
	// has no value in this environment.
	Unset []string
	// Replaced are variables that the shell has with another value than the
	// secret's.
	Replaced []string
}

// Build puts values where m says. lookup finds a variable of the shell: it goes
// before a literal, and never before a secret. root is the manifest's
// directory, for templates.
func Build(m manifest.Manifest, env string, values Values, root fs.FS, lookup func(string) (string, bool)) (Delivery, error) {
	var d Delivery
	received := map[string]redact.Value{}
	for _, name := range slices.Sorted(maps.Keys(m.Env)) {
		v := m.Env[name]
		inShell, isSet := lookup(name)
		if v.Secret.Secret == "" {
			if isSet {
				received[name] = redact.New([]byte(inShell))
				continue
			}
			text := v.Value
			if v.Values != nil {
				text = v.Values[env]
			}
			received[name] = redact.New([]byte(text))
			d.Variables = append(d.Variables, Variable{name, received[name]})
			continue
		}
		value, ok := values[needOf(v.Secret)][v.Secret.Field]
		if _, delivered := values[needOf(v.Secret)]; delivered && !ok {
			return Delivery{}, noField(name, v.Secret)
		}
		if isSet && (!ok || inShell != string(value.Reveal())) {
			d.Replaced = append(d.Replaced, name)
		}
		received[name] = value
		if !ok {
			d.Unset = append(d.Unset, name)
			continue
		}
		d.Variables = append(d.Variables, Variable{name, value})
	}
	for _, v := range d.Variables {
		if bytes.IndexByte(v.Value.Reveal(), 0) >= 0 {
			return Delivery{}, fmt.Errorf("the value of %s has a NUL byte in it, which no variable can hold: use an entry of files for it", v.Name)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(m.Files)) {
		f := m.Files[path]
		content, ok, err := contentOf(f, values, root, received)
		if err != nil {
			return Delivery{}, fmt.Errorf("%s: %w", Shown(path), err)
		}
		if !ok {
			if f.Env != "" {
				d.Unset = append(d.Unset, f.Env)
			}
			continue
		}
		mode := uint64(0o600)
		if f.Mode != "" {
			if mode, err = strconv.ParseUint(f.Mode, 8, 32); err != nil {
				return Delivery{}, fmt.Errorf("%s: mode: %w", Shown(path), err)
			}
		}
		d.Files = append(d.Files, File{path, fs.FileMode(mode), redact.New(content), f.Env})
	}
	slices.Sort(d.Unset)
	return d, nil
}

func noField(name string, ref manifest.Reference) error {
	return fmt.Errorf("%s: %s/%s has no field %q: use one that the project %s declares", name, ref.Project, ref.Secret, ref.Field, ref.Project)
}

// contentOf returns what to write for f. ok is false if its secret has no value
// and needs none.
func contentOf(f manifest.File, values Values, root fs.FS, received map[string]redact.Value) (content []byte, ok bool, err error) {
	if f.Template != "" {
		text, err := fs.ReadFile(root, f.Template)
		if err != nil {
			return nil, false, fmt.Errorf("read the template (check that it is there, and no link to somewhere outside this directory): %w", err)
		}
		content, err = Fill(f.Template, text, received)
		return content, err == nil, err
	}
	fields, ok := values[needOf(f.Reference)]
	if !ok {
		return nil, false, nil
	}
	if f.Format == "json" {
		plain := make(map[string]string, len(fields))
		for name, value := range fields {
			plain[name] = string(value.Reveal())
		}
		var out bytes.Buffer
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(false)
		if enc.Encode(plain) != nil {
			return nil, false, errors.New("the secret does not fit in JSON")
		}
		return out.Bytes(), true, nil
	}
	value, ok := fields[f.Reference.Field]
	if !ok {
		return nil, false, noField("secret", f.Reference)
	}
	if f.Decode == "base64" {
		decoded, err := base64.StdEncoding.DecodeString(string(value.Reveal()))
		if err != nil {
			return nil, false, errors.New("the value is not base64: declare its field as base64, and set it again")
		}
		return decoded, true, nil
	}
	return value.Reveal(), true, nil
}

var placeholder = regexp.MustCompile(`\{\{\s*\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}`)

// Fill replaces every {{ .NAME }} in text with what the application receives as
// NAME, and with nothing for a variable that is unset. There is no other
// syntax. The error has the template's file and line.
func Fill(file string, text []byte, received map[string]redact.Value) ([]byte, error) {
	var out bytes.Buffer
	fail := func(at int, format string, args ...any) ([]byte, error) {
		return nil, fmt.Errorf("%s:%d: %s", Shown(file), 1+bytes.Count(text[:at], []byte("\n")), fmt.Sprintf(format, args...))
	}
	done := 0
	for _, found := range append(placeholder.FindAllSubmatchIndex(text, -1), []int{len(text), len(text), len(text), len(text)}) {
		between := text[done:found[0]]
		if i := bytes.Index(between, []byte("{{")); i >= 0 {
			return fail(done+i, "a template has only {{ .NAME }}, for the names in env: use that, without functions")
		}
		out.Write(between)
		done = found[1]
		if found[0] == len(text) {
			break
		}
		name := string(text[found[2]:found[3]])
		value, ok := received[name]
		if !ok {
			return fail(found[0], "there is no variable %s: add it to env in fob.yaml", name)
		}
		out.Write(value.Reveal())
	}
	return out.Bytes(), nil
}

// Variables returns the names that a template uses.
func Variables(text []byte) []string {
	var names []string
	for _, found := range placeholder.FindAllSubmatch(text, -1) {
		names = append(names, string(found[1]))
	}
	return names
}

// shellSpecial are variables that a shell does not simply keep. Setting one can
// run code that is in the value (bash works out OPTIND as arithmetic), end the
// script, or do nothing. TestNoOtherShellSpecials looks for more.
var shellSpecial = []string{
	"OPTIND", "OPTARG", "OPTERR", "RANDOM", "SRANDOM", "SECONDS", "EPOCHSECONDS", "EPOCHREALTIME", "HISTCMD", "LINENO", "UID", "EUID", "GID", "EGID", "PPID", "USERNAME", "TTYIDLE", "ERRNO",
	"DIRSTACK", "FUNCNAME", "GROUPS", "PIPESTATUS", "PROMPT2", "PROMPT3", "PROMPT4", "RPROMPT2", "RPS2", "SPROMPT", "PS3", "POSTEDIT", "PWD", "OLDPWD", "SHLVL", "_",
	"POSIXLY_CORRECT", "FUNCNEST", "HISTSIZE", "HISTFILESIZE", "HISTFILE", "SAVEHIST", "MAILCHECK", "COLUMNS", "LINES", "LISTMAX", "KEYTIMEOUT", "BAUD", "LOGCHECK", "NULLCMD", "READNULLCMD", "TMOUT", "TERM", "TERMINFO", "TERMINFO_DIRS", "TRY_BLOCK_ERROR", "TRY_BLOCK_INTERRUPT", "MBEGIN", "MEND",
	"argv", "status", "pipestatus", "signals", "options", "commands", "functions", "aliases", "galiases", "saliases", "builtins", "reswords", "patchars", "parameters", "modules", "history", "historywords",
	"jobdirs", "jobtexts", "jobstates", "nameddirs", "userdirs", "usergroups", "funcstack", "functrace", "funcsourcetrace", "funcfiletrace", "functions_source", "zsh_eval_context", "module_path", "mailpath", "manpath", "psvar", "watch", "histchars",
	"prompt", "keymaps", "widgets", "terminfo", "termcap", "fignore", "KEYBOARD_HACK", "HISTCHARS", "ARGC",
}

// ShellSpecial reports whether an export of name does something else in sh,
// bash or zsh than set it.
func ShellSpecial(name string) bool {
	return slices.Contains(shellSpecial, name) || strings.HasPrefix(name, "BASH") || strings.HasPrefix(name, "ZSH_") || strings.HasPrefix(name, "zsh_") || strings.HasPrefix(name, "dis_")
}

// Quote returns value as one word for a POSIX shell, bash or zsh. No shell can
// hold a NUL byte, and Build refuses one.
func Quote(value string) string { return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'" }
