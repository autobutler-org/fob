#!/usr/bin/env bash
# Installs the previous release in kind and, under constant reads and writes,
# scales it, kills pods and upgrades it to this checkout. No client command may
# fail. `make test/kind` runs this.
set -euo pipefail
cd "$(dirname "$0")/../.."

for tool in docker kind helm kubectl openssl curl go; do
	command -v "$tool" >/dev/null || { echo "$tool is not installed. Install it, then run \`make test/kind\` again."; exit 1; }
done
docker info >/dev/null 2>&1 || { echo "Docker is not running. Start Docker Desktop (or the docker daemon), then run \`make test/kind\` again."; exit 1; }

readonly cluster=fob-test registry=fob-test-registry probe=fob-test-probe
readonly work=$PWD/build/kind
arch=$(docker version --format '{{.Server.Arch}}')
readonly arch
rm -rf "$work"
mkdir -p "$work"/{tls,load}
export KUBECONFIG=$work/kubeconfig

step() { printf '\n== %s\n' "$*"; }
clean_up() {
	local code=$?
	touch "$work/stop"
	wait || true
	if [[ $code != 0 ]] && kubectl get nodes >/dev/null 2>&1; then
		echo "== What the cluster looks like"
		kubectl get pods --output wide || true
		kubectl get events --sort-by .lastTimestamp | tail -30 || true
		# The audit log is left out: nothing in it helps, and it is long.
		kubectl logs --selector app.kubernetes.io/name=fob --all-containers --prefix --tail 200 | grep -v '"msg":"audit"' | tail -60 || true
	fi
	if [[ -z ${KEEP_CLUSTER:-} ]]; then
		kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
		docker rm --force --volumes "$registry" "$probe" >/dev/null 2>&1 || true
	fi
	exit "$code"
}
trap clean_up EXIT

# image SOURCE VERSION pushes the image of a checkout and prints its digest.
image() {
	(cd "$1" && "${MAKE:-make}" --silent build/image VERSION="$2" IMAGE="localhost:15000/fob:$2" ARCH="$arch" >&2)
	docker push --quiet "localhost:15000/fob:$2" >&2
	docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "localhost:15000/fob:$2" | sed -n 's/^localhost:15000\/fob@//p' | head -1
}

step "Build the previous release and this one"
docker run --detach --name "$registry" --publish 127.0.0.1:15000:5000 registry:3 >/dev/null
# Without a release yet, the last commit before the chart stands in for one.
previous=$(git tag --list 'v*' --sort=-v:refname --merged HEAD | head -1)
previous=${previous:-8900b6a8e716f41da03c2dbec1648f86f26b8fc5}
echo "The previous release is $previous."
mkdir -p "$work/previous"
git archive "$previous" | tar -x -C "$work/previous"
if [[ ! -d $work/previous/charts ]]; then
	cp -R charts "$work/previous/charts"
fi
if ! grep -q '^build/image:' "$work/previous/Makefile"; then
	cp Makefile Dockerfile .dockerignore "$work/previous/"
fi
old_digest=$(image "$work/previous" v0.0.0-previous)
new_digest=$(image . v0.0.0-next)
"${MAKE:-make}" --silent build EXE="$work/fob"
readonly fob=$work/fob

step "Create the cluster"
kind create cluster --name "$cluster" --config packaging/kind/cluster.yaml --wait 120s
for node in $(kind get nodes --name "$cluster"); do
	docker exec "$node" mkdir -p /etc/containerd/certs.d/localhost:15000
	docker exec --interactive "$node" cp /dev/stdin /etc/containerd/certs.d/localhost:15000/hosts.toml <<<"[host.\"http://$registry:5000\"]"
done
docker network connect kind "$registry"
kubectl create namespace fob >/dev/null
kubectl config set-context --current --namespace fob >/dev/null

step "Start Postgres and make the secrets"
certificate() { # NAME SUBJECT_ALT_NAMES
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -addext "subjectAltName=$2" \
		-keyout "$work/tls/$1.key" -out "$work/tls/$1.csr" 2>/dev/null
	openssl x509 -req -in "$work/tls/$1.csr" -CA "$work/tls/ca.crt" -CAkey "$work/tls/ca.key" -days 30 -copy_extensions copy \
		-out "$work/tls/$1.crt" 2>/dev/null
	kubectl create secret tls "$1-tls" --cert "$work/tls/$1.crt" --key "$work/tls/$1.key"
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=fob test" \
	-keyout "$work/tls/ca.key" -out "$work/tls/ca.crt" 2>/dev/null
certificate postgres DNS:postgres
certificate fob "IP:127.0.0.1,DNS:$cluster-control-plane"
umask 077
openssl rand 32 >"$work/root.key"
for role in owner server; do openssl rand -hex 24 | tr -d '\n' >"$work/$role"; done
database() { # SECRET USER PASSWORD_FILE
	printf 'postgres://%s:%s@postgres:5432/fob?sslmode=verify-full&sslrootcert=/run/fob/database/ca.crt' "$2" "$(<"$work/$3")" >"$work/$1.url"
	kubectl create secret generic "$1" --from-file "url=$work/$1.url" --from-file "ca.crt=$work/tls/ca.crt"
}
database fob-database fob_server server
database fob-owner-database fob owner
kubectl create secret generic fob-root-key --from-file "root.key=$work/root.key"
kubectl create secret generic postgres-passwords --from-file "owner=$work/owner"
printf "CREATE ROLE fob_server LOGIN PASSWORD '%s';\n" "$(<"$work/server")" >"$work/roles.sql"
kubectl create configmap postgres-roles --from-file "roles.sql=$work/roles.sql"
kubectl apply --filename packaging/kind/postgres.yaml
kubectl rollout status deployment/postgres --timeout 180s

release() { # COMMAND CHART DIGEST ARGUMENTS...
	local command=$1 chart=$2 digest=$3
	shift 3
	helm "$command" fob "$chart" --wait --timeout 5m --values packaging/kind/values.yaml --set "image.digest=$digest" "$@" >"$work/helm.log" ||
		{ cat "$work/helm.log"; return 1; }
}
doctor() {
	helm test fob --timeout 2m >"$work/helm.log" 2>&1 || { cat "$work/helm.log"; kubectl logs fob-doctor; return 1; }
	kubectl logs fob-doctor
}

step "Install $previous"
release install "$work/previous/charts/fob" "$old_digest"
doctor
if [[ -n $(kubectl get persistentvolumeclaims,statefulsets --output name) ]]; then
	echo "The chart made a persistent volume."
	exit 1
fi

step "Reach it from outside, with TLS that ends inside Fob"
export FOB_SERVER=https://127.0.0.1:18443 FOB_CA_FILE=$work/tls/ca.crt XDG_CONFIG_HOME=$work/config
kubectl create token default --audience https://fob.example.com >"$work/token"
"$fob" login --issuer cluster --role load-test --token-file "$work/token"
"$fob" doctor
(cd packaging/kind && "$fob" shape apply)

step "Probe it as Prometheus would"
# kind's node ports are on IPv4 only.
{
	grep -v '# With a private authority' packaging/monitoring/blackbox.yaml
	echo '      tls_config: {ca_file: /etc/blackbox/ca.crt}'
	echo '      preferred_ip_protocol: ip4'
} >"$work/tls/blackbox.yaml"
chmod 644 "$work/tls/blackbox.yaml" "$work/tls/ca.crt"
docker run --detach --name "$probe" --network kind --publish 127.0.0.1:19115:9115 \
	--volume "$work/tls/blackbox.yaml:/etc/blackbox/blackbox.yaml:ro" --volume "$work/tls/ca.crt:/etc/blackbox/ca.crt:ro" \
	prom/blackbox-exporter:v0.30.0@sha256:a4b19cef2800d1ab47dd77f7feb9cd9295d45419b0354339f45c912358b5286e --config.file /etc/blackbox/blackbox.yaml >/dev/null
for _ in {1..20}; do
	probed=$(curl --silent "http://127.0.0.1:19115/probe?module=fob&target=https://$cluster-control-plane:30443/v1/fob/health" || true)
	if grep -q '^probe_success 1$' <<<"$probed"; then break; fi
	sleep 1
done
grep -q '^probe_success 1$' <<<"$probed" || { echo "The outside probe fails."; docker logs "$probe"; exit 1; }
# The probe saw the certificate that only Fob's pods have the key of.
fingerprint=$(openssl x509 -in "$work/tls/fob.crt" -noout -fingerprint -sha256 | sed 's/.*=//; s/://g' | tr '[:upper:]' '[:lower:]')
grep -q "fingerprint_sha256=\"$fingerprint\"" <<<"$probed" || { echo "Something else than Fob ends TLS."; exit 1; }

step "Read and write all the time"
# Each writes its own secret and reads it back, and one more only reads.
load() {
	local name=$1 done=0 got
	while [[ ! -e $work/stop ]]; do
		if [[ $name != reader ]]; then
			printf '%s-%d' "$name" "$done" | "$fob" set "load/$name/dev" >/dev/null 2>"$work/load/$name.err" ||
				{ echo "$(date -u +%T) set after $done: $(<"$work/load/$name.err")" >>"$work/load/failures"; }
		fi
		got=$("$fob" get "load/${name/reader/first}/dev" 2>"$work/load/$name.err") ||
			{ echo "$(date -u +%T) $name get after $done: $(<"$work/load/$name.err")" >>"$work/load/failures"; }
		if [[ $name != reader && $got != "$name-$done" ]]; then
			echo "$(date -u +%T) $name read something else than it wrote after $done" >>"$work/load/failures"
		fi
		done=$((done + 1))
		echo "$done" >"$work/load/$name.count"
	done
}
printf 'first-0' | "$fob" set load/first/dev >/dev/null
for name in first second reader; do load "$name" & done
quiet() { # WHAT: fails if a command did
	sleep 3
	if [[ -e $work/load/failures ]]; then
		echo "Client commands failed by the time of: $1"
		cat "$work/load/failures"
		exit 1
	fi
	echo "$1: $(cat "$work"/load/*.count | paste -sd+ - | bc) rounds, and none failed."
}
quiet "Before any change"

kubectl scale deployment/fob --replicas 4
kubectl rollout status deployment/fob --timeout 180s
quiet "From two to four replicas"

pod() { kubectl get pods --selector app.kubernetes.io/component=server --output name | head -1; }
kubectl delete "$(pod)"
kubectl rollout status deployment/fob --timeout 180s
quiet "After a pod was stopped"
kubectl delete "$(pod)" --grace-period 0 --force 2>/dev/null
kubectl rollout status deployment/fob --timeout 180s
quiet "After a pod was killed"

step "Upgrade to this checkout"
release upgrade charts/fob "$new_digest" --set replicas=4
quiet "After the upgrade"
touch "$work/stop"
wait
for name in first second reader; do
	if [[ $(<"$work/load/$name.count") -lt 20 ]]; then
		echo "$name ran too few commands to prove anything."
		exit 1
	fi
done

step "Check the new release"
doctor
newest() { kubectl get pods --selector app.kubernetes.io/component=server --sort-by .metadata.creationTimestamp --output name | tail -1; }
for _ in {1..30}; do
	# The oldest pods may still be on their way out.
	replicas=$(kubectl get --request-timeout 5s --raw "/api/v1/namespaces/fob/$(newest | sed 's/^pod/pods/'):9090/proxy/metrics" | awk '/^fob_replicas\{/ { print $2 }') || true
	[[ $replicas == 4 ]] && break
	sleep 2
done
if [[ $replicas != 4 ]]; then
	echo "fob.replicas is $replicas, want 4."
	exit 1
fi
echo "The chart works."
