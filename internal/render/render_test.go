package render_test

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/autobutler-org/fob/internal/manifest"
	"github.com/autobutler-org/fob/internal/render"
	"go.yaml.in/yaml/v3"
)

const demo = `version: 1
project: my_app
environments: {dev: {}, prod: {protected: true}}
secrets:
  db: {fields: {url: url, password: string}}
  cert: {fields: {der: base64}}
  sentry: {not_applicable: {dev: not from laptops}}
env:
  DB_URL: db#url
  SENTRY: sentry
  SHARED: shared/pay#key
  LEVEL: {value: "no"}
  BRACES: {value: "{{ .x }}"}
  URL: {value: {dev: http://localhost, prod: https://example.com}}
files:
  conf/cert.der: {secret: cert#der, decode: base64, env: CERT_FILE}
  conf/db.json: {secret: db, format: json}
  conf/app.toml: {template: app.tmpl}
render:
  kubernetes: deploy/{env}/secret.yaml
  systemd: deploy/{env}/fob.conf
`

var root = fstest.MapFS{"app.tmpl": {Data: []byte("url = \"{{ .DB_URL }}\"\nlevel = {{.LEVEL}} {{ .BRACES }}\nsentry = {{ .SENTRY }}\n")}}

func files(t *testing.T, text, env string) map[string]string {
	t.Helper()
	m, err := manifest.Parse("fob.yaml", []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	list, err := render.Files(m, []byte(text), env, root)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range list {
		out[f.Path] = string(f.Content)
		if !render.Generated(f.Content) {
			t.Errorf("%s does not say that it is generated", f.Path)
		}
	}
	return out
}

type externalSecret struct {
	Kind     string
	Metadata struct {
		Name        string
		Annotations map[string]string
	}
	Spec struct {
		RefreshInterval string `yaml:"refreshInterval"`
		Target          struct {
			Name           string
			DeletionPolicy string `yaml:"deletionPolicy"`
			Template       struct {
				MergePolicy string `yaml:"mergePolicy"`
				Data        map[string]string
			}
		}
		Data []struct {
			SecretKey string `yaml:"secretKey"`
			RemoteRef struct {
				Key, Property    string
				DecodingStrategy string `yaml:"decodingStrategy"`
			} `yaml:"remoteRef"`
		}
	}
}

func (e externalSecret) refs() string {
	var out []string
	for _, d := range e.Spec.Data {
		out = append(out, strings.TrimSpace(d.SecretKey+"="+d.RemoteRef.Key+"#"+d.RemoteRef.Property+" "+d.RemoteRef.DecodingStrategy))
	}
	return strings.Join(out, ", ")
}

func decode(t *testing.T, text string) []externalSecret {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(text))
	var out []externalSecret
	for {
		var one externalSecret
		if dec.Decode(&one) != nil {
			return out
		}
		out = append(out, one)
	}
}

func TestKubernetes(t *testing.T) {
	all := decode(t, files(t, demo, "prod")["deploy/prod/secret.yaml"])
	if len(all) != 2 {
		t.Fatalf("%d objects", len(all))
	}
	env, mounted := all[0], all[1]
	if env.Kind != "ExternalSecret" || env.Metadata.Name != "my-app-env" || env.Spec.Target.Name != "my-app-env" || mounted.Metadata.Name != "my-app-files" || env.Spec.RefreshInterval != "5m" || !strings.HasPrefix(env.Metadata.Annotations["fob.autobutler.org/manifest"], "sha256:") {
		t.Errorf("objects = %+v", all)
	}
	if got, want := env.refs(), "DB_URL=my_app/db/prod#url, SENTRY=my_app/sentry/prod#value, SHARED=shared/pay/prod#key"; got != want {
		t.Errorf("variables come from %s, want %s", got, want)
	}
	for name, want := range map[string]string{
		"DB_URL": "{{ .DB_URL }}", "LEVEL": "no", "BRACES": `{{ "{{" }} .x }}`, "URL": "https://example.com", "CERT_FILE": "/run/fob-files/cert.der",
	} {
		if got := env.Spec.Target.Template.Data[name]; got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if env.Spec.Target.DeletionPolicy != "" || env.Spec.Target.Template.MergePolicy != "" {
		t.Errorf("a missing secret would be skipped: %+v", env.Spec.Target)
	}
	if got, want := mounted.refs(), "DB_URL=my_app/db/prod#url, SENTRY=my_app/sentry/prod#value, cert.der=my_app/cert/prod#der Base64, db.json=my_app/db/prod#"; got != want {
		t.Errorf("files come from %s, want %s", got, want)
	}
	if got, want := mounted.Spec.Target.Template.Data["app.toml"], "url = \"{{ .DB_URL }}\"\nlevel = no {{ \"{{\" }} .x }}\nsentry = {{ .SENTRY }}\n"; got != want {
		t.Errorf("the template = %q, want %q", got, want)
	}
	if _, ok := mounted.Spec.Target.Template.Data["DB_URL"]; ok {
		t.Error("a variable is mounted as a file")
	}

	// Not applicable: left out, and nothing in a template.
	all = decode(t, files(t, demo, "dev")["deploy/dev/secret.yaml"])
	if strings.Contains(all[0].refs()+all[1].refs(), "SENTRY") || strings.Contains(all[1].Spec.Target.Template.Data["app.toml"], "SENTRY") || all[0].Spec.Target.Template.Data["URL"] != "http://localhost" {
		t.Errorf("dev = %+v", all)
	}
}

// TestOptional: without an optional secret the rest is delivered, and without a
// required one nothing is.
func TestOptional(t *testing.T) {
	text := strings.NewReplacer("cert: {", "cert: {required: false, ", "sentry: {", "sentry: {required: false, ").Replace(demo)
	all := decode(t, files(t, text, "prod")["deploy/prod/secret.yaml"])
	for _, one := range all {
		if one.Spec.Target.DeletionPolicy != "Merge" || one.Spec.Target.Template.MergePolicy != "Merge" {
			t.Errorf("target = %+v", one.Spec.Target)
		}
	}
	if data := all[0].Spec.Target.Template.Data; data["DB_URL"] != "{{ .DB_URL }}" || data["SENTRY"] != "" {
		t.Errorf("variables = %+v", data)
	}
	data := all[1].Spec.Target.Template.Data
	if _, ok := data["cert.der"]; ok || !strings.Contains(data["db.json"], "fail") || !strings.Contains(data["app.toml"], `sentry = {{ index . "SENTRY" }}`) {
		t.Errorf("files = %+v", data)
	}
}

// TestOnlyLiterals: the operator would never make a Secret that needs nothing.
func TestOnlyLiterals(t *testing.T) {
	text := "version: 1\nproject: demo\nenvironments: {dev: {}}\nenv: {A: {value: \"{{ x }}\"}}\nfiles: {app.toml: {template: app.tmpl}}\nrender: {kubernetes: \"{env}.yaml\"}\n"
	m, err := manifest.Parse("fob.yaml", []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	list, err := render.Files(m, []byte(text), "dev", fstest.MapFS{"app.tmpl": {Data: []byte("a = {{ .A }}\n")}})
	if err != nil {
		t.Fatal(err)
	}
	got := string(list[0].Content)
	if strings.Contains(got, "ExternalSecret") || strings.Count(got, "kind: Secret\n") != 2 || !strings.Contains(got, "A: '{{ x }}'") || !strings.Contains(got, "a = {{ x }}") {
		t.Errorf("rendered %s", got)
	}
}

func TestSystemd(t *testing.T) {
	got := files(t, demo, "prod")["deploy/prod/fob.conf"]
	if !strings.Contains(got, "\n[Service]\nExecStart=\nExecStart=fob run --env prod -- $FOB_EXEC\n") || !strings.Contains(got, "sha256:") {
		t.Errorf("the drop-in = %s", got)
	}
}

func TestEveryChangeShows(t *testing.T) {
	before, after := files(t, demo, "prod"), files(t, demo+"# a comment\n", "prod")
	for path := range before {
		if before[path] == after[path] {
			t.Errorf("%s does not change with fob.yaml", path)
		}
	}
}

func TestRefused(t *testing.T) {
	for name, tt := range map[string]struct{ from, to, want string }{
		"nowhere":       {"render:\n  kubernetes: deploy/{env}/secret.yaml\n  systemd: deploy/{env}/fob.conf\n", "", "render"},
		"one path":      {"deploy/{env}/fob.conf", "deploy/{env}/secret.yaml", "same"},
		"one name":      {"conf/db.json: ", "other/cert.der: ", "cert.der"},
		"a file as one": {"conf/db.json: ", "conf/DB_URL: ", "DB_URL"},
		"a bad key":     {"conf/db.json: ", "conf/d b.json: ", "d b.json"},
		"in git":        {"deploy/{env}/fob.conf", ".git/{env}", ".git"},
		"no template":   {"app.tmpl", "gone.tmpl", "gone.tmpl"},
		"a file's twin": {"conf/app.toml: ", "conf/x/cert.der: ", "cert.der"},
	} {
		t.Run(name, func(t *testing.T) {
			text := strings.Replace(demo, tt.from, tt.to, 1)
			m, err := manifest.Parse("fob.yaml", []byte(text))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := render.Files(m, []byte(text), "prod", root); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q in it", err, tt.want)
			}
		})
	}
}
