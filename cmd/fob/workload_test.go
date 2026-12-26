package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/autobutler-org/fob/internal/hybridtls/tlstest"
	test "github.com/autobutler-org/fob/internal/workload/workloadtest"
)

// workloadConfig is what installation's config gets for these tests.
func workloadConfig(jobs, pods string) string {
	return `
issuers:
  github: {url: "https://token.actions.githubusercontent.com", audience: "` + test.Audience + `", repository_owner_id: "7890", keys_file: "` + jobs + `"}
  cluster: {kubernetes: external, url: "https://cluster.example.com", audience: "` + test.Audience + `", keys_file: "` + pods + `"}
projects:
  demo:
    github:
      repository_id: "123456"
      environments: {production: prod}
    kubernetes:
      issuer: cluster
      service_account: app
      namespaces: {demo: prod}
`
}

func TestWorkloadLogin(t *testing.T) {
	jobs, pods := test.RSA(t, "job"), test.RSA(t, "pod")
	in := install(t, workloadConfig(test.WriteJWKS(t, jobs), test.WriteJWKS(t, pods)))
	fob(t, 0, in.login(t, "operators"), "live", "set", "demo/db/prod")

	// A pod.
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(pods.Sign(t, test.Kubernetes("https://cluster.example.com", "demo", "app"))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pod := at(t.TempDir(), in.env)
	out, _ := fob(t, 0, pod, "", "login", "--issuer", "cluster", "--role", "demo/workload/prod", "--token-file", file)
	if !strings.Contains(out, "as demo/workload/prod until") {
		t.Errorf("login = %q", out)
	}
	if out, _ := fob(t, 0, pod, "", "get", "demo/db/prod"); out != "live\n" {
		t.Errorf("get = %q", out)
	}
	fob(t, 1, pod, "x", "set", "demo/db/prod")
	fob(t, 1, pod, "", "login", "--issuer", "cluster", "--role", "demo/deploy/prod", "--token-file", file)
	fob(t, 1, pod, "", "login", "--issuer", "cluster", "--role", "demo/workload/prod", "--token-file", "/nowhere")

	// A GitHub Actions job.
	cert, key := tlstest.Write(t, t.TempDir())
	github := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer request-token" || r.URL.Query().Get("api-version") != "2" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		claims := test.With(test.GitHub("https://token.actions.githubusercontent.com"), map[string]any{"aud": r.URL.Query().Get("audience")})
		_ = json.NewEncoder(w).Encode(map[string]string{"value": jobs.Sign(t, claims)})
	}))
	github.TLS = loadTLS(t, cert, key)
	github.StartTLS()
	defer github.Close()
	both := filepath.Join(t.TempDir(), "both.crt")
	var bundle []byte
	for _, path := range []string{cert, strings.TrimPrefix(in.env[1], "FOB_CA_FILE=")} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		bundle = append(bundle, raw...)
	}
	if err := os.WriteFile(both, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	outside := at(t.TempDir(), []string{in.env[0], "FOB_CA_FILE=" + both})
	job := slices.Concat(outside, []string{"ACTIONS_ID_TOKEN_REQUEST_URL=" + github.URL + "/token?api-version=2", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=request-token"})
	fob(t, 0, job, "", "login", "--role", "demo/deploy/prod", "--audience", test.Audience)
	if out, _ := fob(t, 0, job, "", "get", "demo/db/prod"); out != "live\n" {
		t.Errorf("get = %q", out)
	}
	if out, _ := fob(t, 0, job, "", "whoami"); !strings.Contains(out, "acme/app run 42, by github") {
		t.Errorf("whoami = %q", out)
	}
	// The server's address is the default, and here it is not the audience.
	fob(t, 1, job, "", "login", "--role", "demo/deploy/prod")
	if _, errOut := fob(t, 1, outside, "", "login", "--role", "demo/deploy/prod"); !strings.Contains(errOut, "id-token: write") {
		t.Errorf("no permission: %s", errOut)
	}
	fob(t, 1, slices.Concat(outside, []string{"ACTIONS_ID_TOKEN_REQUEST_URL=http://127.0.0.1:1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=x"}), "", "login", "--role", "demo/deploy/prod")

	for _, args := range [][]string{{"--issuer", "cluster"}, {"--role", "x", "sam"}, {"--role", "x", "--setup"}, {"--role", "x", "--token-file", file, "--audience", "x"}} {
		fob(t, 2, pod, "", append([]string{"login"}, args...)...)
	}

	out, _ = fob(t, 0, nil, "", "doctor", "--config", in.config)
	if !strings.Contains(out, "ok    keys of the issuer cluster") {
		t.Errorf("doctor = %s", out)
	}
}

func TestDoctorRoles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := "tls: {cert: /x, key: /x}\ndatabase: {url_file: /x}\nroot_keys: [/x]\ndevelopment: true\n" + workloadConfig("/x", "/x") + `
roles:
  developers: {people: [dana], allow: [{project: "*", env: [dev], can: write}]}
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	golden(t, "doctor_roles", strings.ReplaceAll(transcript(t.Context(), "doctor", "--roles", "--config", path), path, "CONFIG"))
}
