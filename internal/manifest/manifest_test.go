package manifest_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/shape"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

func TestParse(t *testing.T) {
	m, err := manifest.Parse("fob.yaml", []byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Warnings) != 0 {
		t.Errorf("warnings = %v", m.Warnings)
	}
	if m.Project != "quark" || !m.Environments["prod"].Protected || len(m.Secrets) != 5 || m.Secrets["session-key"].Fields["value"] != shape.String {
		t.Errorf("parsed as %+v", m)
	}
	for name, want := range map[string]manifest.Reference{
		"DATABASE_URL": {"quark", "db", "url"}, "SESSION_KEY": {"quark", "session-key", "value"}, "PAYMENTS_KEY": {"shared", "payments", "key"}, "LOG_LEVEL": {},
	} {
		if got := m.Env[name].Secret; got != want {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
	if m.Env["LOG_LEVEL"].Value != "info" || m.Env["PUBLIC_URL"].Values["prod"] != "https://example.com" {
		t.Errorf("literals = %+v", m.Env)
	}
	if got := m.Files[".fob/service-account.json"].Reference; got != (manifest.Reference{Project: "quark", Secret: "play-store"}) {
		t.Errorf("a whole secret = %+v", got)
	}

	unused, err := manifest.Parse("fob.yaml", []byte(strings.Replace(example, "  SENTRY_DSN: sentry#dsn\n", "", 1)))
	if want := lineOf(t, example, "  sentry:"); err != nil || len(unused.Warnings) != 1 || !strings.HasPrefix(unused.Warnings[0], fmt.Sprintf("fob.yaml:%d: ", want)) {
		t.Errorf("an unused secret = %v, %v; want a warning on line %d", unused.Warnings, err, want)
	}
}

func lineOf(t *testing.T, text, part string) int {
	t.Helper()
	before, _, ok := strings.Cut(text, part)
	if !ok {
		t.Fatalf("no %q in\n%s", part, text)
	}
	return strings.Count(before, "\n") + 1
}

// refused lists edits that make example wrong. The mistake is on the line that
// holds at, or else to. The JSON Schema refuses it as well when schema is set;
// the rest needs more than one place at a time to see, or YAML's own text.
var refused = []struct {
	name, from, to, at, want string
	schema                   bool
}{
	{"unknown key", "dotenv: .env", "dot_env: .env", "", `unknown key "dot_env"`, true},
	{"unknown key in a secret", "    rotate: 30d", "    rotates: 30d", "", `unknown key "rotates"`, true},
	{"unknown key in an environment", "staging: {}", "staging: {protect: x}", "", `unknown key "protect"`, true},
	{"unknown key in a file", "    format: json", "    formats: json", "", `unknown key "formats"`, true},
	{"unknown key in a variable", "LOG_LEVEL: {value: info}", "LOG_LEVEL: {values: info}", "", "{value: TEXT}", true},
	{"duplicate key", "  staging: {}", "  staging: {}\n  staging: {}\n", "", "duplicate key", false},
	{"duplicate top key", "dotenv: .env", "dotenv: .env\nproject: quark", "project: quark\n\nfiles", `duplicate key "project"`, false},
	{"unquoted NO", "{value: info}", "{value: NO}", "", `write it in quotes, as "NO"`, false},
	{"unquoted NO by environment", "dev: http://localhost:3000", "dev: NO", "", "in quotes", false},
	{"unquoted NO as a key", "  staging: {}", "  no: {}", "", "in quotes", false},
	{"number", "{value: info}", "{value: 3000}", "", "in quotes", true},
	{"boolean", "{value: info}", "{value: true}", "", "in quotes", true},
	{"date", "{value: info}", "{value: 2027-01-01}", "", "in quotes", false},
	{"no value", "owner: platform", "owner:", "", "a value is missing", true},
	{"unquoted mode", `mode: "0600"`, "mode: 0600", "", "in quotes", true},
	{"quoted boolean", "required: false", `required: "false"`, "", "use true or false", true},
	{"boolean no", "required: false", "required: no", "", "use true or false", true},
	{"list", "dotenv: .env", "dotenv: [.env]", "", "a list does not belong here", true},
	{"text for a mapping", "  staging: {}", "  staging: x", "", "does not belong here", true},
	{"alias", "sentry#dsn\n", "&a sentry#dsn\n  OTHER: *a\n", "*a", "aliases", false},
	{"merge key", "  staging: {}", "  staging: {<<: {protected: true}}", "", "in quotes", false},
	{"syntax", "dotenv: .env", "dotenv: 'x", "", "", false},
	{"second document", "render:", "---\nrender:", "", "second YAML document", false},

	{"version", "version: 1", "version: 2", "", "version 1", true},
	{"project name", "project: quark", "project: Quark", "", "not a name", true},
	{"server", "https://fob.example.com", "http://fob.example.com", "", "https://", true},
	{"default environment", "default_env: dev", "default_env: qa", "", "not one of the environments", false},
	{"protected default", "default_env: dev", "default_env: prod", "", "protected", false},
	{"environment name", "  staging: {}", "  STAGING: {}", "", "not a name", true},
	{"secret name", "  session-key:\n", "  Session:\n", "", "not a name", true},
	{"type", "username: string", "username: text", "", "not a type", true},
	{"rotate", "rotate: 30d", "rotate: monthly", "", "30d", true},
	{"expiry", "expiry: required", "expiry: optional", "", "use required", true},
	{"generate", "generate: random", "generate: uuid", "", "use random", true},
	{"renamed from a declared secret", "    generate: random", "    generate: random\n    renamed_from: db", "    renamed_from", "still declared", false},
	{"renamed from no name", "    generate: random", "    renamed_from: Old Key", "    renamed_from", "is not a name", true},
	{"same value without a reason", "    generate: random", `    same_value_ok: " "`, "    same_value_ok", "needs a reason", true},
	{"permanent preview", "  staging: {}", "  staging: {}\n  preview-1: {}", "  preview-1", "fob env create", true},
	{"not applicable without a reason", "{dev: errors are not reported from laptops}", `{dev: ""}`, "", "needs a reason", true},
	{"not applicable with nothing", "{dev: errors are not reported from laptops}", "{dev: }", "", "a value is missing", true},
	{"not applicable elsewhere", "{dev: errors", "{qa: errors", "", "not one of the environments", false},

	{"reference with an environment", "db#url", "db/prod#url", "", "names no environment", false},
	{"whole address", "db#url", "quark/db/prod#url", "", "names no environment", true},
	{"undeclared secret", "db#url", "database#url", "", `no secret "database"`, false},
	{"undeclared field", "db#url", "db#uri", "", `no field "uri"`, false},
	{"no field named", "db#url", "db", "DATABASE_URL: db", "db#password", false},
	{"empty field", "db#url", `"db#"`, "", "not a reference", true},
	{"empty reference", "DATABASE_URL: db#url", `DATABASE_URL: ""`, "", "empty reference", true},
	{"variable that finds programs", "DATABASE_URL:", "PATH:", "", "not for fob.yaml to set", false},
	{"variable that zsh ties to PATH", "DATABASE_URL:", "path:", "", "not for fob.yaml to set", false},
	{"variable that loads a library", "DATABASE_URL:", "LD_PRELOAD:", "", "not for fob.yaml to set", false},
	{"variable that loads node code", "DATABASE_URL:", "NODE_OPTIONS:", "", "not for fob.yaml to set", false},
	{"variable that bash runs", "LOG_LEVEL:", "BASH_ENV:", "", "not for fob.yaml to set", false},
	{"variable that make reads", "LOG_LEVEL:", "GNUMAKEFLAGS:", "", "not for fob.yaml to set", false},
	{"variable that npm reads", "LOG_LEVEL:", "npm_config_node_options:", "", "not for fob.yaml to set", false},
	{"variable that git reads", "LOG_LEVEL:", "GIT_SSH_COMMAND:", "", "not for fob.yaml to set", false},
	{"variable that fob reads", "LOG_LEVEL:", "FOB_SERVER:", "", "not for fob.yaml to set", false},
	{"file variable that loads code", "env: TLS_KEY_FILE", "env: DYLD_INSERT_LIBRARIES", "", "not for fob.yaml to set", false},
	{"variable name", "DATABASE_URL:", "DATABASE-URL:", "", "not a variable name", true},
	{"missing environment in a literal", "      staging: https://staging.example.com\n", "", "    value:\n", "missing: staging", false},
	{"unknown environment in a literal", "      staging: https", "      qa: x\n      staging: https", "qa: x", "not one of the environments", false},

	{"file outside", ".fob/tls.key:", "../tls.key:", "", "inside this directory", false},
	{"absolute file", ".fob/tls.key:", "/etc/tls.key:", "", "inside this directory", true},
	{"open mode", `"0600"`, `"0644"`, "", "only the owner", true},
	{"secret and template", "secret: tls#key\n", "secret: tls#key\n    template: x\n", "  .fob/tls.key:", "either secret or template", true},
	{"field with format", "secret: play-store", "secret: play-store#client_email", "", "whole secret", false},
	{"decode of text", "secret: tls#keystore", "secret: tls#key", "decode: base64", "declare it as base64", false},
	{"variable set twice", "env: TLS_KEY_FILE", "env: DATABASE_URL", "", "set by env already", false},
	{"render without env", "deploy/{env}/fob.conf", "deploy/fob.conf", "", "{env}", true},
	{"dotenv outside", "dotenv: .env", "dotenv: a/../../.env", "", "inside this directory", false},
}

func TestParseRefuses(t *testing.T) {
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			raw := strings.Replace(example, tt.from, tt.to, 1)
			if raw == example {
				t.Fatalf("no %q in the example", tt.from)
			}
			at := tt.at
			if at == "" {
				at = strings.TrimSpace(strings.TrimPrefix(tt.to, "---\n"))
			}
			line := lineOf(t, raw, at)
			switch tt.name {
			case "duplicate key":
				line++ // the second of the two
			case "second document":
				line-- // where it starts
			}
			_, err := manifest.Parse("app/fob.yaml", []byte(raw))
			if err == nil {
				t.Fatal("it was accepted")
			}
			prefix := fmt.Sprintf("app/fob.yaml:%d: ", line)
			if tt.name == "syntax" {
				prefix = "app/fob.yaml:" // YAML says where it noticed
			}
			if !strings.Contains("\n"+err.Error(), "\n"+prefix) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v\nwant %s…%s", err, prefix, tt.want)
			}
		})
	}
	for _, raw := range []string{"", "# nothing\n", "[]", "x", "version: 1\n"} {
		if _, err := manifest.Parse("fob.yaml", []byte(raw)); err == nil || !strings.HasPrefix(err.Error(), "fob.yaml:") {
			t.Errorf("%q = %v", raw, err)
		}
	}
}

func TestEveryMistakeIsListed(t *testing.T) {
	raw := strings.NewReplacer("rotate: 30d", "rotate: x", "db#url", "db/dev#url", "\"0600\"", "\"0644\"").Replace(example)
	_, err := manifest.Parse("fob.yaml", []byte(raw))
	if err == nil || strings.Count(err.Error(), "\n") != 2 {
		t.Errorf("err = %v, want three lines", err)
	}
}

// TestSchema keeps the published JSON Schema in step with the parser.
func TestSchema(t *testing.T) {
	raw, err := os.ReadFile("../../schema/fob.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("fob.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("fob.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	validate := func(text string) error {
		var v any
		if err := yaml.Unmarshal([]byte(text), &v); err != nil {
			return err
		}
		asJSON, err := json.Marshal(v)
		if err != nil {
			return err
		}
		instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(asJSON))
		if err != nil {
			return err
		}
		return schema.Validate(instance)
	}
	if err := validate(example); err != nil {
		t.Errorf("the schema refuses the example: %v", err)
	}
	for _, tt := range refused {
		if tt.schema && validate(strings.Replace(example, tt.from, tt.to, 1)) == nil {
			t.Errorf("the schema accepts: %s", tt.name)
		}
	}
}

// TestDocumentedExample parses the example of docs/manifest.md.
func TestDocumentedExample(t *testing.T) {
	raw, err := os.ReadFile("../../docs/manifest.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(raw), "```yaml\n")
	text, _, ok := strings.Cut(rest, "```")
	if !ok {
		t.Fatal("no example")
	}
	if m, err := manifest.Parse("docs/manifest.md", []byte(text)); err != nil || len(m.Warnings) != 0 {
		t.Errorf("%v, warnings %v", err, m.Warnings)
	}
}
