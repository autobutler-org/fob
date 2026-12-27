#!/usr/bin/env bash
# Runs install.sh with a stub in place of gh. `make test/action` runs this.
set -euo pipefail
cd "$(dirname "$0")/../.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work"/{bin,release}
case "$(uname -s)/$(uname -m)" in
Linux/x86_64) file=fob-linux-amd64 ;;
Linux/aarch64) file=fob-linux-arm64 ;;
*) file=fob-darwin-arm64 ;;
esac
CGO_ENABLED=0 go build -ldflags '-X main.version=v0.1.0' -o "$work/release/$file" ./cmd/fob
checksums() { (cd "$work/release" && openssl dgst -sha256 -r "$file" | sed 's/ \*/  /' >SHA256SUMS); }
checksums
cat >"$work/bin/gh" <<'SH'
#!/bin/sh
echo "gh $*" >>"$WORK/calls"
case "$1 $2" in
"release download") cp "$WORK/release/"* . ;;
"attestation verify") [ -z "$FORGED" ] ;;
esac
SH
chmod +x "$work/bin/gh"

run() { # VERSION
	rm -rf "$work/runner"
	mkdir "$work/runner"
	: >"$work/path"
	: >"$work/calls"
	WORK=$work FORGED=${FORGED:-} PATH=$work/bin:$PATH FOB_VERSION=$1 RUNNER_TEMP=$work/runner GITHUB_PATH=$work/path \
		packaging/action/install.sh >"$work/out" 2>&1
}
fail() { echo "FAIL: $*"; cat "$work/out"; exit 1; }
refused() { # WHY TEXT
	[[ ! -s $work/path ]] || fail "$1: it was installed"
	grep -q "$2" "$work/out" || fail "$1: the error does not say \"$2\""
}

run v0.1.0 || fail "a good release"
[[ $("$(<"$work/path")/fob" version) == "fob v0.1.0 "* ]] || fail "it is not on the path"
grep -q -- '--signer-workflow autobutler-org/fob/.github/workflows/release.yml --source-ref refs/tags/v0.1.0' "$work/calls" || fail "it does not check who signed"
for version in '' latest main v1 'v0.1.0;id'; do
	! run "$version" || fail "the version \"$version\" was accepted"
	refused "the version \"$version\"" "Set version"
	[[ ! -s $work/calls ]] || fail "the version \"$version\" was asked for"
done
! FORGED=1 run v0.1.0 || fail "a forged file was accepted"
refused "a forged file" "no attestation"
echo changed >>"$work/release/$file"
! run v0.1.0 || fail "a changed file was accepted"
refused "a changed file" "does not match"
echo "The action works."
