#!/usr/bin/env bash
# Runs in the virtual machines of test.sh, as root: `install TPM`, `after-reboot`
# and `rebuild TPM`, where TPM says whether the first machine has one.
set -euo pipefail
seal=''

# What a guide downloads comes from this checkout, since there is no such release.
mkdir -p /root/bin
cat >/root/bin/curl <<'SH'
#!/bin/sh
for url; do :; done
cp "/root/share/release/${url##*/}" .
SH
cat >/root/bin/gh <<'SH'
#!/bin/sh
[ "$1 $2 $3" = "attestation verify SHA256SUMS" ] && [ -f "$3" ]
SH
chmod 755 /root/bin/curl /root/bin/gh
export PATH=/root/bin:$PATH DEBIAN_FRONTEND=noninteractive HOME=/root
export FOB_CA_FILE=/root/share/tls.crt FOB_SERVER=https://fob.example.com:8443
grep -q fob.example.com /etc/hosts || echo '127.0.0.1 fob.example.com' >>/etc/hosts

# follow GUIDE HEADING runs the sh blocks under a heading as they are.
follow() {
	local commands
	commands=$(awk -v heading="$2" '
		!code && /^#+ / { here = ($0 ~ "^#+ " heading "$") }
		/^```/ { if (code) { code = 0 } else { code = 1; run = here && $0 == "```sh" }; next }
		code && run' "/root/share/docs/$1")
	if [[ -z $commands ]]; then
		echo "docs/$1 has no commands under $2."
		exit 1
	fi
	echo "-- $1: $2"
	eval "$commands"
}

own_certificate() { export TLS_CERT=/root/share/tls.crt TLS_KEY=/root/share/tls.key; }

fail() { echo "FAIL: $*"; exit 1; }

# as_person approves the fob.yaml in this directory, as someone at a terminal.
as_person() { printf 'y\n' | script --quiet --return --command 'fob trust' /dev/null >/dev/null; }

operator() { FOB_TOKEN=$(fob admin token --config /etc/fob/config.yaml --role operators 2>/dev/null) "$@"; }

# hidden checks that nobody but root and the service itself reaches the root key.
hidden() {
	local key=/run/credentials/fob.service/root.key
	[[ $(stat --format %s "$key") == 32 ]] || fail "the root key is not where the config says"
	! runuser -u nobody -- cat "$key" >/dev/null 2>&1 || fail "another user can read the root key"
	! systemd-run --quiet --wait --pipe --property DynamicUser=yes cat "$key" >/dev/null 2>&1 || fail "another service can read the root key"
	[[ $(systemctl show fob.service --property MainPID --value) -gt 0 ]] || fail "the service does not run"
	[[ $(stat --format %U "/proc/$(systemctl show fob.service --property MainPID --value)") != root ]] || fail "the service runs as root"
	# In no file on a disk, and not in the journal.
	journalctl --unit fob.service --unit fob-migrate.service --output cat >/tmp/journal
	python3 - "$key" <<'PY' || fail "the root key is in a file"
import base64, os, sys
key = open(sys.argv[1], "rb").read()
forms = [key, key.hex().encode(), base64.b64encode(key)]
for top in ("/etc", "/var", "/tmp", "/root", "/home", "/usr/local", "/dev/shm"):
    for directory, _, files in os.walk(top):
        for name in files:
            path = os.path.join(directory, name)
            if not os.path.isfile(path) or os.path.islink(path) or os.path.getsize(path) > 1 << 28:
                continue
            with open(path, "rb") as f:
                content = f.read()
            if any(form in content for form in forms):
                sys.exit(path + " has the root key")
PY
	rm /tmp/journal
	# 0 is the best and 100 the worst.
	systemd-analyze security --no-pager --threshold=20 fob.service >/tmp/security || { cat /tmp/security; fail "the service is not confined enough"; }
	tail -1 /tmp/security
}

mkdir -p /root/repo /root/kept
cat >/root/repo/fob.yaml <<'YAML'
version: 1
project: demo
environments: {prod: {protected: true}}
secrets: {db: {}}
env: {DB: db}
YAML

case $1 in
install)
	follow linux.md Settings
	own_certificate
	apt-get update --quiet=2
	follow linux.md "Install the release"
	follow linux.md "Set up Postgres" >/dev/null
	follow linux.md "Store the credentials"
	[[ $2 == no || $seal == host+tpm2 ]] || { systemd-creds has-tpm2 || true; fail "the TPM2 was not used"; }
	follow linux.md "Create the root key"
	follow linux.md "Create the recovery keys"
	follow linux.md "Write the config"
	follow linux.md Start >/tmp/start || { cat /tmp/start; journalctl --no-pager --lines 40 --unit fob-migrate.service --unit fob.service; fail "it did not start"; }
	grep -E '^(ok|note|FAIL)' /tmp/start
	hidden
	cd /root/repo
	operator as_person
	operator fob shape apply
	printf 'kept through it all' | operator fob set demo/db/prod
	follow linux.md "Make a backup"
	cp /root/fob-*.age /root/kept/backup.age
	grep '^AGE-SECRET-KEY' /dev/shm/recovery-keys/2.txt >/root/kept/recovery.txt
	cp /etc/fob/config.yaml /root/kept/
	cp /etc/fob/credentials/root.key /root/kept/sealed-root-key
	;;
after-reboot)
	for _ in {1..30}; do fob doctor >/dev/null 2>&1 && break; sleep 1; done
	[[ $(operator fob get demo/db/prod) == "kept through it all" ]] || fail "the secret is gone after a reboot"
	hidden
	;;
rebuild)
	! systemd-creds decrypt --name root.key /root/kept/sealed-root-key - >/dev/null 2>&1 || fail "another machine opens the sealed root key"
	follow linux.md Settings
	own_certificate
	apt-get update --quiet=2
	follow linux.md "Install the release"
	follow linux.md "Set up Postgres" >/dev/null
	follow linux.md "Store the credentials"
	[[ $seal == host ]] || fail "this machine was meant to have no TPM2"
	cp /root/kept/config.yaml /etc/fob/config.yaml
	cp /root/kept/backup.age /root/kept/recovery.txt /dev/shm/
	follow from-nothing.md Restore
	follow from-nothing.md "Start again" || { journalctl --no-pager --lines 40 --unit fob-migrate.service --unit fob.service; fail "it did not start"; }
	[[ $(operator fob get demo/db/prod) == "kept through it all" ]] || fail "the secret did not come back"
	hidden
	;;
esac
