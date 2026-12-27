#!/usr/bin/env bash
# Installs the release FOB_VERSION for the jobs of a GitHub workflow. action.yml
# runs this.
set -euo pipefail

if [[ ! ${FOB_VERSION:-} =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
	echo "::error::Set version to a release of fob, such as v0.1.0. A branch or \"latest\" would not be pinned."
	exit 1
fi
if ! command -v gh >/dev/null; then
	echo "::error::The runner has no GitHub CLI. Install it (https://cli.github.com) in an earlier step."
	exit 1
fi
case "$(uname -s)/$(uname -m)" in
Linux/x86_64) file=fob-linux-amd64 ;;
Linux/aarch64) file=fob-linux-arm64 ;;
Darwin/arm64) file=fob-darwin-arm64 ;;
*)
	echo "::error::There is no fob for $(uname -s) on $(uname -m). Use a Linux or an Apple silicon runner."
	exit 1
	;;
esac

directory=$RUNNER_TEMP/fob-$FOB_VERSION
mkdir -p "$directory/bin"
cd "$directory"
gh release download "$FOB_VERSION" --repo autobutler-org/fob --pattern "$file" --pattern SHA256SUMS --clobber
# The checksum finds a broken download. The attestation finds a file that the
# release workflow did not build from that tag.
grep " $file\$" SHA256SUMS | { sha256sum --check --strict 2>/dev/null || shasum --algorithm 256 --check --strict; } ||
	{ echo "::error::$file does not match its checksum. Run the job again, and if it still fails, report it."; exit 1; }
gh attestation verify "$file" --repo autobutler-org/fob \
	--signer-workflow autobutler-org/fob/.github/workflows/release.yml --source-ref "refs/tags/$FOB_VERSION" ||
	{ echo "::error::$file has no attestation of fob's release workflow. Do not use it, and report it."; exit 1; }
install -m 755 "$file" bin/fob
echo "$directory/bin" >>"$GITHUB_PATH"
bin/fob version
