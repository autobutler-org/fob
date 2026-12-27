#!/usr/bin/env bash
# Checks what the chart renders. `make test/chart` runs this, and test/kind
# checks that it works.
set -euo pipefail
cd "$(dirname "$0")/../.."
command -v helm >/dev/null || { echo "helm is not installed. Install it (https://helm.sh), then run \`make test/chart\` again."; exit 1; }

digest=sha256:$(printf '1%.0s' {1..64})
readonly digest
fail() { echo "FAIL: $*"; exit 1; }
render() { helm template fob charts/fob --kube-version 1.35.0 "$@"; }

helm lint --quiet charts/fob --set "image.digest=$digest"
all=$(render --set "image.digest=$digest")
images=$(sed -n 's/^ *image: //p' <<<"$all" | sort -u)
[[ $images == "ghcr.io/autobutler-org/fob@$digest" ]] || fail "the images are not GHCR's by digest: $images"
! grep -riq larder charts/fob || fail "the chart names Larder"
! grep -Eq 'kind: (PersistentVolumeClaim|StatefulSet)|volumeClaimTemplates|hostPath' <<<"$all" || fail "the chart has a volume that lasts"
for kind in Deployment PodDisruptionBudget Service NetworkPolicy Job; do
	grep -q "^kind: $kind\$" <<<"$all" || fail "the chart has no $kind"
done
grep -q '^  replicas: 2$' <<<"$all" || fail "it does not start two servers"
grep -q 'helm.sh/hook: pre-install,pre-upgrade' <<<"$all" || fail "nothing migrates the database"

message=$(render 2>&1 || true)
[[ $message == *"image.digest is required"* ]] || fail "no digest: $message"
! render --set "image.digest=latest" >/dev/null 2>&1 || fail "a tag was accepted as the digest"
! render --set "image.digest=$digest" --set replica=3 >/dev/null 2>&1 || fail "a misspelled value was accepted"

# The pods get a token of the cluster only when they need one.
token=$(render --set "image.digest=$digest" --show-only templates/deployment.yaml | grep -c 'automountServiceAccountToken: true' || true)
[[ $token == 0 ]] || fail "the servers have a token that they do not need"
token=$(render --set "image.digest=$digest" --set config.issuers.here.kubernetes=in-cluster --show-only templates/deployment.yaml | grep -c 'automountServiceAccountToken: true' || true)
[[ $token == 1 ]] || fail "the servers cannot read the keys of their own cluster"

# What a server is given is a config that it accepts, but for the recovery keys.
config=$(mktemp)
trap 'rm -f "$config"' EXIT
render --set "image.digest=$digest" --set config.development=true --show-only templates/config.yaml |
	awk '/config.yaml: \|/ { on = 1; next } on && /^---/ { exit } on { sub(/^    /, ""); print }' >"$config"
go run ./cmd/fob doctor --roles --config "$config" >/dev/null || fail "a server does not accept the config"

rm -rf build/fob-1.2.3.tgz
"${MAKE:-make}" --silent release/chart VERSION=v1.2.3 DIGEST="$digest" >/dev/null
released=$(helm template fob build/fob-1.2.3.tgz --kube-version 1.35.0)
grep -q "ghcr.io/autobutler-org/fob@$digest" <<<"$released" || fail "a released chart has no digest"
echo "The chart renders what it should."
