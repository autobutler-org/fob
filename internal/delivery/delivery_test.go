package delivery_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/autobutler-org/fob/internal/client"
	"github.com/autobutler-org/fob/internal/delivery"
	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/autobutler-org/fob/internal/store"
)

const demo = `version: 1
project: demo
default_env: dev
environments: {dev: {}, prod: {protected: true}}
secrets:
  db: {fields: {url: url, password: string}}
  cert: {expiry: required, fields: {pem: pem, der: base64}}
  key: {}
  extra: {required: false}
  sentry: {not_applicable: {dev: no}}
env:
  DB_URL: db#url
  KEY: key
  EXTRA: extra
  SENTRY: sentry
  SHARED: shared/pay#key
  LEVEL: {value: info}
  URL: {value: {dev: http://localhost, prod: https://example.com}}
files:
  a/cert.der: {secret: cert#der, decode: base64, mode: "0400", env: CERT_FILE}
  db.json: {secret: db, format: json}
  extra.txt: {secret: extra, env: EXTRA_FILE}
  app.toml: {template: app.tmpl}
`

func parse(t *testing.T, text string) manifest.Manifest {
	t.Helper()
	m, err := manifest.Parse("fob.yaml", []byte(strings.Replace(text, "{dev: no}", "{dev: not here}", 1)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// server is a delivery.Server that holds values by address.
type server struct {
	shapes map[string]shape.Registered
	values map[string]map[string]string
	denied []string
	reads  []string
}

func (s *server) Shape(_ context.Context, project string) (client.Shape, error) {
	registered, ok := s.shapes[project]
	if !ok {
		return client.Shape{}, &client.Error{Status: http.StatusForbidden, Message: "denied"}
	}
	out := client.Shape{Project: project, Environments: registered.Environments, Secrets: map[string]client.ShapeSecret{}}
	for name, secret := range registered.Secrets {
		statuses := map[string]shape.Status{}
		for env := range registered.Environments {
			var current *shape.Value
			if fields, ok := s.values[project+"/"+name+"/"+env]; ok {
				current = &shape.Value{Fields: len(fields)}
			}
			statuses[env], _ = registered.Status(name, env, current, time.Now())
		}
		out.Secrets[name] = client.ShapeSecret{RegisteredSecret: secret, Values: statuses}
	}
	return out, nil
}

func (s *server) Get(_ context.Context, a store.Address, _ int64) (client.Secret, error) {
	s.reads = append(s.reads, a.String())
	if slices.Contains(s.denied, a.String()) {
		return client.Secret{}, &client.Error{Status: http.StatusForbidden, Message: "denied"}
	}
	fields, ok := s.values[a.String()]
	if !ok {
		return client.Secret{}, &client.Error{Status: http.StatusNotFound, Message: "unset"}
	}
	return client.Secret{Fields: fields}, nil
}

func newServer(t *testing.T, m manifest.Manifest) *server {
	t.Helper()
	register := func(s shape.Shape) shape.Registered {
		r, _, err := shape.Registered{}.Apply(s.Normalize(), "", true)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	return &server{
		shapes: map[string]shape.Registered{
			"demo": register(m.Shape),
			"shared": register(shape.Shape{
				Environments: map[string]shape.Environment{"dev": {}, "prod": {Protected: true}},
				Secrets:      map[string]shape.Secret{"pay": {Fields: map[string]shape.Type{"key": shape.String}}},
			}),
		},
		values: map[string]map[string]string{
			"demo/db/dev":    {"url": "postgres://x", "password": "p<&>"},
			"demo/cert/dev":  {"pem": "x", "der": "AAE="},
			"demo/key/dev":   {"value": "k"},
			"shared/pay/dev": {"key": "pay"},
		},
	}
}

func deliver(t *testing.T, m manifest.Manifest, s *server, shell map[string]string) (delivery.Delivery, error) {
	t.Helper()
	needs := delivery.Needs(m, "dev", true)
	shapes, err := delivery.Shapes(t.Context(), s, needs)
	if err != nil {
		return delivery.Delivery{}, err
	}
	values, err := delivery.Read(t.Context(), s, m, "dev", needs, shapes)
	if err != nil {
		return delivery.Delivery{}, err
	}
	templates := fstest.MapFS{"app.tmpl": {Data: []byte("url = {{ .DB_URL }}{{.EXTRA}}\nlevel = {{.LEVEL}}\n")}}
	return delivery.Build(m, "dev", values, templates, func(name string) (string, bool) { v, ok := shell[name]; return v, ok })
}

func TestDeliver(t *testing.T) {
	m := parse(t, demo)
	s := newServer(t, m)
	d, err := deliver(t, m, s, map[string]string{"LEVEL": "debug", "DB_URL": "stale", "KEY": "k", "SENTRY": "stale"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, v := range d.Variables {
		got[v.Name] = string(v.Value.Reveal())
	}
	for name, want := range map[string]string{"DB_URL": "postgres://x", "KEY": "k", "SHARED": "pay", "URL": "http://localhost"} {
		if got[name] != want {
			t.Errorf("%s = %q, want %q", name, got[name], want)
		}
	}
	if len(got) != 4 {
		t.Errorf("variables = %v: the shell's LEVEL stands, and EXTRA and SENTRY are unset", got)
	}
	if !slices.Equal(d.Unset, []string{"EXTRA", "EXTRA_FILE", "SENTRY"}) {
		t.Errorf("unset = %v", d.Unset)
	}
	if !slices.Equal(d.Replaced, []string{"DB_URL", "SENTRY"}) {
		t.Errorf("replaced = %v", d.Replaced)
	}
	files := map[string]string{}
	for _, f := range d.Files {
		files[f.Path] = string(f.Content.Reveal())
		if want := map[bool]uint32{true: 0o400, false: 0o600}[f.Path == "a/cert.der"]; uint32(f.Mode) != want {
			t.Errorf("%s has mode %o", f.Path, f.Mode)
		}
	}
	for path, want := range map[string]string{"a/cert.der": "\x00\x01", "db.json": `{"password":"p<&>","url":"postgres://x"}` + "\n", "app.toml": "url = postgres://x\nlevel = debug\n"} {
		if files[path] != want {
			t.Errorf("%s = %q, want %q", path, files[path], want)
		}
	}
	if len(files) != 3 {
		t.Errorf("files = %v", files)
	}
	if slices.Contains(s.reads, "demo/sentry/dev") {
		t.Error("a secret that is not applicable was read")
	}
}

func TestEverythingMissingIsListed(t *testing.T) {
	m := parse(t, demo)
	s := newServer(t, m)
	delete(s.values, "demo/key/dev")
	delete(s.values, "demo/cert/dev")
	s.values["demo/db/dev"] = map[string]string{"url": "hunter2"}
	s.denied = []string{"shared/pay/dev"}
	_, err := deliver(t, m, s, nil)
	if err == nil {
		t.Fatal("it was delivered")
	}
	for _, want := range []string{"fob set demo/key/dev\n", "fob set demo/cert/dev#der --expires DATE\n", "fob set demo/cert/dev#pem --expires DATE\n", "fob set demo/db/dev#password\n", "shared/pay/dev"} {
		if !strings.Contains(err.Error()+"\n", want) {
			t.Errorf("no %q in:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "extra") {
		t.Errorf("err = %v", err)
	}

	s = newServer(t, m)
	registered := s.shapes["demo"]
	delete(registered.Secrets, "key")
	if _, err := deliver(t, m, s, nil); err == nil || !strings.Contains(err.Error(), "fob shape apply") {
		t.Errorf("an unregistered secret = %v", err)
	}
	// A field that is not registered yet cannot be set yet.
	s = newServer(t, m)
	s.values["demo/db/dev"] = map[string]string{"url": "x"}
	db := s.shapes["demo"].Secrets["db"]
	db.Fields = map[string]shape.Type{"url": shape.URL}
	s.shapes["demo"].Secrets["db"] = db
	if _, err := deliver(t, m, s, nil); err == nil || !strings.Contains(err.Error(), "fob shape apply\n    fob set demo/db/dev#password") {
		t.Errorf("an unregistered field = %v", err)
	}
	// This repo's shape cannot register another project's secret.
	s = newServer(t, m)
	delete(s.shapes["shared"].Secrets, "pay")
	if _, err := deliver(t, m, s, nil); err == nil || strings.Contains(err.Error(), "    fob shape apply") || !strings.Contains(err.Error(), "shared/pay/dev") {
		t.Errorf("another project's unregistered secret = %v", err)
	}
	delete(s.shapes, "demo")
	if _, err := deliver(t, m, s, nil); err == nil || !strings.Contains(err.Error(), "fob shape apply") {
		t.Errorf("an unregistered project = %v", err)
	}
}

func TestAnotherProjectDecidesAboutItsSecret(t *testing.T) {
	m := parse(t, demo)
	s := newServer(t, m)
	delete(s.values, "shared/pay/dev")
	secret := s.shapes["shared"].Secrets["pay"]
	secret.NotApplicable = map[string]string{"dev": "x"}
	s.shapes["shared"].Secrets["pay"] = secret
	d, err := deliver(t, m, s, nil)
	if err != nil || !slices.Contains(d.Unset, "SHARED") {
		t.Errorf("%v, unset %v", err, d.Unset)
	}
}

func TestEnvironment(t *testing.T) {
	m := parse(t, demo)
	bare := m
	bare.DefaultEnv = ""
	for _, tt := range []struct {
		m                     manifest.Manifest
		flag, fromShell, want string
	}{
		{m, "", "", "dev"},
		{m, "prod", "dev", "prod"},
		{bare, "", "dev", "dev"},
		{m, "", "prod", ""},
		{bare, "", "", ""},
		{m, "qa", "", ""},
		{m, "", "qa", ""},
	} {
		got, err := delivery.Environment(tt.m, tt.flag, tt.fromShell)
		if got != tt.want || (err == nil) != (tt.want != "") {
			t.Errorf("--env %q, FOB_ENV %q = %q, %v; want %q", tt.flag, tt.fromShell, got, err, tt.want)
		}
	}
}

// TestProtectedElsewhere: a manifest cannot say that an environment is not
// protected when a project it reads from says that it is.
func TestProtectedElsewhere(t *testing.T) {
	m := parse(t, demo)
	s := newServer(t, m)
	shapes, err := delivery.Shapes(t.Context(), s, delivery.Needs(m, "dev", true))
	if err != nil {
		t.Fatal(err)
	}
	if delivery.Protected(shapes, "dev") || !delivery.Protected(shapes, "prod") {
		t.Error("protection does not come from the registered shapes")
	}
}

func TestTemplatesHaveNoLogic(t *testing.T) {
	m := parse(t, demo)
	s := newServer(t, m)
	needs := delivery.Needs(m, "dev", true)
	shapes, err := delivery.Shapes(t.Context(), s, needs)
	if err != nil {
		t.Fatal(err)
	}
	values, err := delivery.Read(t.Context(), s, m, "dev", needs, shapes)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"\n{{ .NOPE }}", "\n{{ env \"HOME\" }}", "\n{{ template \"x\" }}", "\n{{ .DB_URL | printf }}", "\n{{"} {
		_, err := delivery.Build(m, "dev", values, fstest.MapFS{"app.tmpl": {Data: []byte(text)}}, func(string) (string, bool) { return "", false })
		if err == nil || !strings.Contains(err.Error(), "app.tmpl:2: ") {
			t.Errorf("%q = %v", text, err)
		}
	}
	if _, err := delivery.Build(m, "dev", values, fstest.MapFS{}, func(string) (string, bool) { return "", false }); err == nil {
		t.Error("a missing template was accepted")
	}
}

func TestNULIsRefusedByName(t *testing.T) {
	m := parse(t, demo)
	s := newServer(t, m)
	s.values["demo/key/dev"] = map[string]string{"value": "hunter2\x00"}
	if _, err := deliver(t, m, s, nil); err == nil || !strings.Contains(err.Error(), "KEY") || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("err = %v", err)
	}
}

// corpus is what quoting has to survive.
var corpus = []string{
	"", "plain", " ", " lead and trail ", "'", "''", "'a'b'", `"`, `"x"`, "$HOME", "${HOME}", "$(id)", "`id`", `\`, `\\`, `\n`, `\'`, `a\`,
	"one\ntwo", "\n", "\n\n", "trail\n", "\r\n", "\t", "!x", "!!", "*", "~", "#x", "; id", "& id", "| id", "a=b", "%s%n", "é ☃ \u202e", "\x01\x7f",
	`'"$HOME"'` + "\n`id`\\\n", "-n", "--", "{a,b}", "[a]", "<x>", "\xff\xfe",
}

func TestQuoteInEveryShell(t *testing.T) {
	var script strings.Builder
	for _, value := range corpus {
		script.WriteString("export V=" + delivery.Quote(value) + "\nprintf '%s\\0' \"$V\"\n")
	}
	want := strings.Join(corpus, "\x00") + "\x00"
	for _, shell := range [][]string{{"sh"}, {"dash"}, {"bash"}, {"bash", "--posix"}, {"zsh", "-f"}, {"zsh", "-f", "-o", "RC_QUOTES"}} {
		if _, err := exec.LookPath(shell[0]); err != nil {
			t.Logf("no %s here", shell[0])
			continue
		}
		// As $(...) gives it to eval.
		args := append(slices.Clone(shell[1:]), "-c", `eval "$1"`, "x", script.String())
		out, err := exec.CommandContext(t.Context(), shell[0], args...).Output()
		if err != nil || string(out) != want {
			t.Errorf("%v: %v\n got %q\nwant %q", shell, err, out, want)
		}
	}
}

// TestShellSpecials: each of these runs code, fails or is not kept when a shell
// sets it, however it is quoted.
func TestShellSpecials(t *testing.T) {
	for _, name := range []string{"OPTIND", "RANDOM", "SRANDOM", "SECONDS", "HISTCMD", "LINENO", "UID", "USERNAME", "PROMPT4", "argv", "status", "commands"} {
		if !delivery.ShellSpecial(name) {
			t.Errorf("%s can be exported", name)
		}
	}
	for _, name := range []string{"STATUS", "COMMANDS", "DATABASE_URL", "PROMPT_TEMPLATE", "username"} {
		if delivery.ShellSpecial(name) {
			t.Errorf("%s cannot be exported", name)
		}
	}
}

// TestNoOtherShellSpecials asks each shell here for its own special variables.
func TestNoOtherShellSpecials(t *testing.T) {
	for _, shell := range []string{"/bin/bash", "bash", "zsh"} {
		path, err := exec.LookPath(shell)
		if err != nil {
			t.Logf("no %s here", shell)
			continue
		}
		list := `compgen -v`
		if shell == "zsh" {
			list = `zmodload zsh/parameter; print -l ${(k)parameters}`
		}
		names, err := exec.CommandContext(t.Context(), path, "-c", list).Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range strings.Fields(string(names)) {
			if _, inherited := os.LookupEnv(name); inherited || !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(name) {
				continue
			}
			if _, err := manifest.Parse("fob.yaml", []byte("version: 1\nproject: x\nenvironments: {dev: {}}\nenv: {\""+name+"\": {value: x}}\n")); err != nil || delivery.ShellSpecial(name) {
				continue
			}
			const value = "x[$(echo ran >&2; echo 0)]"
			cmd := exec.CommandContext(t.Context(), path, "-c", `eval "$1"; printf %s "$`+name+`"`, "x", "export "+name+"="+delivery.Quote(value))
			var errOut strings.Builder
			cmd.Stderr = &errOut
			if out, err := cmd.Output(); err != nil || string(out) != value || errOut.Len() > 0 {
				t.Errorf("%s: %s = %.40q %v %s", shell, name, out, err, errOut.String())
			}
		}
	}
}

func TestFacts(t *testing.T) {
	m := parse(t, demo)
	facts := delivery.Facts(m, "https://fob.example.com")
	text := strings.Join(facts, "\n")
	for _, want := range []string{"https://fob.example.com", "demo", "demo/db#url", "shared/pay#key", "a/cert.der", "app.tmpl", "LEVEL", "CERT_FILE"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %s in:\n%s", want, text)
		}
	}
	same := parse(t, strings.Replace(demo, "secrets:\n", "# a comment\nsecrets:\n", 1))
	if diff := delivery.Diff(facts, delivery.Facts(same, "https://fob.example.com")); len(diff) != 0 {
		t.Errorf("a change of wording = %v", diff)
	}
	for name, change := range map[string][2]string{
		"variable": {"KEY: key", "KEY: extra"}, "literal": {"value: info", "value: debug"}, "literal in prod": {"https://example.com", "https://example.org"}, "default": {"default_env: dev\n", ""}, "file": {"db.json:", "app.json:"}, "project": {"shared/pay", "other/pay"}, "secret": {"  key: {}", "  key: {}\n  more: {}"},
	} {
		if diff := delivery.Diff(facts, delivery.Facts(parse(t, strings.Replace(demo, change[0], change[1], 1)), "https://fob.example.com")); len(diff) == 0 {
			t.Errorf("a changed %s went unnoticed", name)
		}
	}
	if diff := delivery.Diff(facts, delivery.Facts(m, "https://evil.example.com")); !slices.Equal(diff, []string{"- server    https://fob.example.com", "+ server    https://evil.example.com"}) {
		t.Errorf("another server = %q", diff)
	}
	sly := parse(t, strings.Replace(demo, "db.json:", `"x\e[2Jy\u202e":`, 1))
	if text := strings.Join(delivery.Facts(sly, ""), "\n"); strings.ContainsAny(text, "\x1b\u202e") {
		t.Errorf("a file name can draw on the terminal: %q", text)
	}
}

func TestOtherErrorsEndTheRead(t *testing.T) {
	m := parse(t, demo)
	s := newServer(t, m)
	failure := errors.New("no route to host")
	if _, err := delivery.Shapes(t.Context(), broken{s, failure}, delivery.Needs(m, "dev", true)); !errors.Is(err, failure) {
		t.Errorf("err = %v", err)
	}
}

type broken struct {
	*server
	err error
}

func (b broken) Shape(context.Context, string) (client.Shape, error) { return client.Shape{}, b.err }
