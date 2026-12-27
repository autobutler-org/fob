// Package e2e tests Fob against the software that it says it works with: the
// External Secrets operator in a kind cluster, and systemd, which runs in the
// cluster's node. It holds tests only, and they skip unless FOB_TEST_KIND is set:
// use `make test/deploy`.
package e2e

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/autobutler-org/fob/internal/hybridtls/tlstest"
)

const (
	externalSecrets = "3.0.0" // the chart, and the operator's version
	audience        = "https://fob.example.com"
	refresh         = 15 * time.Second
	configDir       = "/etc/fob" // in the node
	repoDir         = "/srv/demo"
)

const demoManifest = `version: 1
project: demo
environments: {prod: {protected: true}}
secrets:
  db: {owner: sam}
  extra: {required: false}
env:
  DB: db
  EXTRA: extra
  GREETING: {value: "{{ hello }}"}
files:
  config.toml: {template: config.tmpl, env: CONFIG}
render:
  kubernetes: deploy/{env}/secret.yaml
  systemd: deploy/{env}/fob.conf
`

// cluster is a kind cluster with one node.
type cluster struct {
	t                *testing.T
	node, kubeconfig string
}

// try runs a command and returns its standard output.
func (c cluster) try(stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(c.t.Context(), name, args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+c.kubeconfig)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %w\n%s%s", name, strings.Join(args, " "), err, out.String(), errOut.String())
	}
	return out.String(), nil
}

func (c cluster) run(stdin, name string, args ...string) string {
	c.t.Helper()
	out, err := c.try(stdin, name, args...)
	if err != nil {
		c.t.Fatal(err)
	}
	return out
}

func (c cluster) kubectl(args ...string) string {
	c.t.Helper()
	return c.run("", "kubectl", args...)
}

func (c cluster) apply(objects string) {
	c.t.Helper()
	c.run(objects, "kubectl", "apply", "-f", "-")
}

// onNode returns the arguments of docker for a command in the node, which is a
// client of Fob with the login of the role keeper.
func (c cluster) onNode(command ...string) []string {
	return append([]string{
		"exec", "-i", "-w", repoDir, "-e", "FOB_SERVER=https://127.0.0.1:8443", "-e", "FOB_CA_FILE=" + configDir + "/tls.crt",
		"-e", "XDG_CONFIG_HOME=/root/.config", c.node,
	}, command...)
}

func (c cluster) write(path, content string) {
	c.t.Helper()
	c.run(content, "docker", c.onNode("sh", "-c", `mkdir -p "$(dirname "$1")" && cat > "$1"`, "sh", path)...)
}

func (c cluster) fob(stdin string, args ...string) string {
	c.t.Helper()
	return c.run(stdin, "docker", c.onNode(append([]string{"fob"}, args...)...)...)
}

// refused runs a fob command that has to exit 1.
func (c cluster) refused(want string, args ...string) {
	c.t.Helper()
	_, err := c.try("", "docker", c.onNode(append([]string{"fob"}, args...)...)...)
	if err == nil || !strings.Contains(err.Error(), "exit status 1\n") || !strings.Contains(err.Error(), want) {
		c.t.Fatalf("fob %v = %v, want exit 1 and %q", args, err, want)
	}
}

// eventually waits until get returns want.
func (c cluster) eventually(what string, within time.Duration, want string, get func() (string, error)) {
	c.t.Helper()
	var got string
	var err error
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(time.Second) {
		if got, err = get(); err == nil && got == want {
			return
		}
	}
	c.t.Fatalf("%s = %q, %v after %s, want %q", what, got, err, within, want)
}

func (c cluster) key(object, key string) func() (string, error) {
	return func() (string, error) {
		return c.try("", "kubectl", "-n", "demo", "get", "secret", object, "-o", `go-template={{ with index .data "`+key+`" }}{{ . | base64decode }}{{ end }}`)
	}
}

// deployRendered renders and applies the operator's file, with a refresh that a
// test can wait for.
func (c cluster) deployRendered() {
	c.t.Helper()
	c.fob("", "render")
	c.fob("", "render", "--check")
	text := c.run("", "docker", c.onNode("cat", "deploy/prod/secret.yaml")...)
	faster := strings.ReplaceAll(text, "refreshInterval: 5m", "refreshInterval: "+refresh.String())
	if faster == text {
		c.t.Fatalf("no refreshInterval in %s", text)
	}
	c.apply(faster)
}

func newCluster(t *testing.T) cluster {
	if os.Getenv("FOB_TEST_KIND") == "" {
		t.Skip("needs Docker, helm and kubectl: run `make test/deploy`")
	}
	for _, tool := range []string{"docker", "helm", "kubectl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("install %s, then run this again: %v", tool, err)
		}
	}
	name := fmt.Sprintf("fob-e2e-%d", os.Getpid())
	c := cluster{t, name + "-control-plane", filepath.Join(t.TempDir(), "kubeconfig")}
	t.Cleanup(func() {
		if out, err := exec.Command("go", "tool", "kind", "delete", "cluster", "--name", name, "--kubeconfig", c.kubeconfig).CombinedOutput(); err != nil {
			t.Errorf("delete the cluster with `go tool kind delete cluster --name %s`: %v\n%s", name, err, out)
		}
	})
	c.run("", "go", "tool", "kind", "create", "cluster", "--name", name, "--kubeconfig", c.kubeconfig, "--wait", "3m")
	return c
}

// startFob runs Fob in the cluster, with a Postgres of its own in the same pod. The
// pod has the node's network, so the node reaches it on loopback.
func (c cluster) startFob() {
	c.t.Helper()
	dir := c.t.TempDir()
	binary := filepath.Join(dir, "fob")
	build := exec.CommandContext(c.t.Context(), "go", "build", "-o", binary, "../cmd/fob")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		c.t.Fatalf("build fob: %v\n%s", err, out)
	}
	c.run("", "docker", "exec", c.node, "mkdir", "-p", repoDir, configDir)
	c.run("", "docker", "cp", binary, c.node+":/usr/local/bin/fob")
	cert, key := tlstest.Write(c.t, dir, "fob.fob.svc")
	for path, from := range map[string]string{"tls.crt": cert, "tls.key": key} {
		content, err := os.ReadFile(from)
		if err != nil {
			c.t.Fatal(err)
		}
		c.write(configDir+"/"+path, string(content))
	}
	c.write(configDir+"/database-url", "postgres://fob:fob@127.0.0.1:5432/fob?sslmode=disable\n")
	hostKey := strings.TrimSpace(c.run("", "docker", c.onNode("fob", "host-key", "create", configDir+"/host.key")...))
	c.write(configDir+"/config.yaml", `
listen: ":8443"
tls: {cert: /etc/fob/tls.crt, key: /etc/fob/tls.key}
database: {url_file: /etc/fob/database-url}
root_keys: [/run/fob/root.key]
development: true
issuers:
  cluster: {kubernetes: in-cluster, audience: "`+audience+`"}
  web1: {host_key: "`+hostKey+`", audience: "`+audience+`"}
projects:
  demo:
    kubernetes: {issuer: cluster, service_account: app, namespaces: {demo: prod}}
roles:
  keeper:
    issuer: web1
    allow:
      - {project: demo, env: [prod], can: write}
      - {project: demo, shape: full}
  demo-web1:
    issuer: web1
    allow: [{project: demo, env: [prod], can: read}]
`)
	c.apply(`
apiVersion: v1
kind: Namespace
metadata: {name: fob}
---
apiVersion: v1
kind: Service
metadata: {name: fob, namespace: fob}
spec:
  selector: {app: fob}
  ports: [{port: 8443}]
---
apiVersion: v1
kind: Pod
metadata: {name: fob, namespace: fob, labels: {app: fob}}
spec:
  hostNetwork: true
  volumes:
    - {name: bin, hostPath: {path: /usr/local/bin/fob}}
    - {name: config, hostPath: {path: /etc/fob}}
    - {name: run, emptyDir: {}}
  initContainers:
    - name: postgres
      image: postgres:18
      restartPolicy: Always
      env:
        - {name: POSTGRES_USER, value: fob}
        - {name: POSTGRES_PASSWORD, value: fob}
      startupProbe:
        exec: {command: [pg_isready, -h, 127.0.0.1, -U, fob]}
        periodSeconds: 2
        failureThreshold: 60
    - name: prepare
      image: postgres:18
      command: [sh, -ec, "FOB_DATABASE_URL=$(cat /etc/fob/database-url); export FOB_DATABASE_URL; fob migrate; fob keys init --root-key-file /run/fob/root.key"]
      volumeMounts: &mounts
        - {name: bin, mountPath: /usr/local/bin/fob, readOnly: true}
        - {name: config, mountPath: /etc/fob, readOnly: true}
        - {name: run, mountPath: /run/fob}
  containers:
    - name: fob
      image: postgres:18
      command: [fob, serve, --config, /etc/fob/config.yaml]
      readinessProbe: {tcpSocket: {port: 8443}, periodSeconds: 2}
      volumeMounts: *mounts
`)
	c.kubectl("-n", "fob", "wait", "--for=condition=Ready", "pod/fob", "--timeout=4m")
	c.fob("", "login", "--role", "keeper", "--issuer", "web1", "--audience", audience, "--host-key-file", configDir+"/host.key")
}

func (c cluster) startOperator() {
	c.t.Helper()
	c.run("", "helm", "install", "external-secrets", "external-secrets", "--repo", "https://charts.external-secrets.io", "--version", externalSecrets,
		"--namespace", "external-secrets", "--create-namespace", "--set", "webhook.create=false", "--set", "certController.create=false", "--wait", "--timeout", "4m")
	ca := c.run("", "docker", c.onNode("cat", configDir+"/tls.crt")...)
	c.apply(`
apiVersion: v1
kind: Namespace
metadata: {name: demo}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: app, namespace: demo}
---
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: {name: fob, namespace: demo}
spec:
  provider:
    vault:
      server: https://fob.fob.svc:8443
      path: secret
      version: v2
      caBundle: ` + base64.StdEncoding.EncodeToString([]byte(ca)) + `
      auth:
        kubernetes:
          mountPath: cluster
          role: demo/workload/prod
          serviceAccountRef: {name: app, audiences: ["` + audience + `"]}
`)
	c.kubectl("config", "set-context", "--current", "--namespace", "demo")
}

// deployApp deploys an application that needs variables from the rendered Secret.
func (c cluster) deployApp(variables ...string) {
	c.t.Helper()
	var env strings.Builder
	for _, name := range variables {
		fmt.Fprintf(&env, "            - {name: %s, valueFrom: {secretKeyRef: {name: demo-env, key: %s}}}\n", name, name)
	}
	c.apply(`
apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
spec:
  selector: {matchLabels: {app: app}}
  template:
    metadata: {labels: {app: app}}
    spec:
      serviceAccountName: app
      terminationGracePeriodSeconds: 1
      volumes: [{name: files, secret: {secretName: demo-files}}]
      containers:
        - name: app
          image: postgres:18
          command: [sleep, infinity]
          volumeMounts: [{name: files, mountPath: /run/fob-files, readOnly: true}]
          env:
` + env.String())
}

func TestKind(t *testing.T) {
	c := newCluster(t)
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		c.t = t
		for _, args := range [][]string{
			{"get", "pods,externalsecrets,secretstores", "-A", "-o", "wide"},
			{"-n", "demo", "describe", "externalsecrets,secretstores,pods"},
			{"-n", "fob", "logs", "fob", "--all-containers", "--tail", "60"},
			{"-n", "external-secrets", "logs", "deploy/external-secrets", "--tail", "40"},
		} {
			out, _ := exec.Command("kubectl", append([]string{"--kubeconfig", c.kubeconfig}, args...)...).CombinedOutput()
			t.Logf("kubectl %s\n%s", strings.Join(args, " "), out)
		}
		out, _ := exec.Command("docker", "exec", c.node, "journalctl", "-u", "demo", "--no-pager", "-n", "40").CombinedOutput()
		t.Logf("journal\n%s", out)
	})
	c.startFob()
	c.startOperator()

	c.write(repoDir+"/fob.yaml", demoManifest)
	c.write(repoDir+"/config.tmpl", "db = \"{{ .DB }}\"\n")
	c.fob("", "shape", "apply")
	c.refused("demo/db/prod: unset", "check", "--env", "prod")
	c.fob("first-value", "set", "demo/db/prod")
	c.fob("", "check", "--env", "prod")

	// A value reaches a pod, with the login of its service account.
	c.deployRendered()
	c.deployApp("DB", "GREETING", "CONFIG")
	c.kubectl("rollout", "status", "deployment/app", "--timeout=2m")
	if got := c.kubectl("exec", "deployment/app", "--", "sh", "-c", `echo "$DB"; echo "$GREETING"; cat "$CONFIG"`); got != "first-value\n{{ hello }}\ndb = \"first-value\"\n" {
		t.Errorf("the pod has %q", got)
	}
	if got := c.kubectl("get", "secrets", "-o", "name"); got != "secret/demo-env\nsecret/demo-files\n" {
		t.Errorf("the secrets of the namespace, where no login should be: %s", got)
	}
	log := c.kubectl("-n", "fob", "logs", "fob")
	for _, action := range []string{"login", "read", "session.show", "logout"} {
		if !strings.Contains(log, `"action":"`+action+`","result":"ok"`) {
			t.Errorf("the operator made no successful request for %s", action)
		}
	}
	if strings.Contains(log, "first-value") {
		t.Error("the server logged a value")
	}

	// A changed one reaches the Kubernetes Secret at the next refresh.
	c.fob("second-value", "set", "demo/db/prod")
	c.eventually("the changed value", 2*refresh, "second-value", c.key("demo-env", "DB"))
	c.eventually("the changed file", refresh, "db = \"second-value\"\n", c.key("demo-files", "config.toml"))

	// A deployment that needs a secret nobody has set. The check says so. For who
	// deploys all the same, the new pod does not start and the old one stays.
	c.write(repoDir+"/fob.yaml", strings.NewReplacer("  extra: {", "  new: {}\n  extra: {", "  EXTRA:", "  NEW: new\n  EXTRA:").Replace(demoManifest))
	c.refused("is out of date", "render", "--check")
	c.fob("", "shape", "apply")
	c.refused("demo/new/prod: unset", "check", "--env", "prod")
	c.deployRendered()
	c.deployApp("DB", "GREETING", "CONFIG", "NEW")
	c.eventually("why the new pod waits", 2*time.Minute, "CreateContainerConfigError", func() (string, error) {
		return c.try("", "kubectl", "get", "pods", "-o", "jsonpath={.items[*].status.containerStatuses[*].state.waiting.reason}")
	})
	if got := c.kubectl("get", "deployment/app", "-o", "jsonpath={.status.availableReplicas}"); got != "1" {
		t.Errorf("%q old pods are left, want 1", got)
	}
	if got, err := c.key("demo-env", "DB")(); err != nil || got != "second-value" {
		t.Errorf("the Secret of the old pod now has %q, %v", got, err)
	}
	c.fob("new-value", "set", "demo/new/prod")
	c.fob("", "check", "--env", "prod")
	c.kubectl("rollout", "status", "deployment/app", "--timeout=4m")

	c.systemd()
}

// systemd starts a service from the rendered drop-in, with the host's own login.
func (c cluster) systemd() {
	c.t.Helper()
	c.write("/usr/local/bin/demo-app", "#!/bin/sh\nset -e\nprintf '%s %s %s' \"$DB\" \"$NEW\" \"$1\" > /run/demo/result\ncat \"$CONFIG\" >> /run/demo/result\nexec sleep infinity\n")
	c.run("", "docker", "exec", c.node, "chmod", "755", "/usr/local/bin/demo-app")
	c.write("/etc/systemd/system/demo.service", `[Service]
WorkingDirectory=`+repoDir+`
RuntimeDirectory=demo
Environment=XDG_CONFIG_HOME=/run/demo FOB_SERVER=https://127.0.0.1:8443 FOB_CA_FILE=`+configDir+`/tls.crt
Environment="FOB_EXEC=/usr/local/bin/demo-app serve"
ExecStartPre=fob login --role demo-web1 --issuer web1 --audience `+audience+` --host-key-file `+configDir+`/host.key
ExecStart=/bin/false
`)
	c.run("", "docker", c.onNode("install", "-D", "-m", "644", "deploy/prod/fob.conf", "/etc/systemd/system/demo.service.d/fob.conf")...)
	c.run("", "docker", "exec", c.node, "systemctl", "daemon-reload")
	c.run("", "docker", "exec", c.node, "systemctl", "start", "demo")
	c.eventually("what the service received", 30*time.Second, "second-value new-value servedb = \"second-value\"\n", func() (string, error) {
		return c.try("", "docker", "exec", c.node, "cat", "/run/demo/result")
	})
	c.run("", "docker", "exec", c.node, "systemctl", "stop", "demo")
}
