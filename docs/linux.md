# Fob on one Linux machine

This installs a released `fob` as a hardened systemd service, with Postgres beside it. You need systemd 254 or newer
(Debian 13, Ubuntu 24.04), a name for the server, and a certificate for that name. Run everything as root, in one
shell.

A test runs the commands on this page in a virtual machine, once with a TPM2 and once without.

## Settings

```sh
FOB_VERSION=v0.1.0                       # a release from https://github.com/autobutler-org/fob/releases
FOB_HOST=fob.example.com
TLS_CERT=/etc/ssl/fob/fullchain.pem      # yours; the authority's certificates go after the server's
TLS_KEY=/etc/ssl/fob/privkey.pem
```

## Install the release

`gh attestation verify` proves that the files were built from this repository by its release workflow. It needs the
[GitHub CLI](https://cli.github.com), logged in to any account.

```sh
release="$(mktemp -d)"
cd "$release"
fob_binary="fob-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
for file in SHA256SUMS "$fob_binary" fob-packaging.tar.gz; do
  curl --fail --silent --show-error --location --remote-name \
    "https://github.com/autobutler-org/fob/releases/download/$FOB_VERSION/$file"
done
gh attestation verify SHA256SUMS --repo autobutler-org/fob \
  --signer-workflow autobutler-org/fob/.github/workflows/release.yml --source-ref "refs/tags/$FOB_VERSION"
sha256sum --check --strict --ignore-missing SHA256SUMS
install -m 755 "$fob_binary" /usr/local/bin/fob
tar -xzf fob-packaging.tar.gz
install -m 644 packaging/systemd/*.service /etc/systemd/system/
systemctl daemon-reload
```

## Set up Postgres

Version 17 or newer. The servers get a role of their own, which cannot change the audit log.

```sh
apt-get install --yes postgresql
owner_password="$(openssl rand -hex 24)"
server_password="$(openssl rand -hex 24)"
(cd / && runuser -u postgres -- psql --quiet --set ON_ERROR_STOP=1) <<SQL
CREATE ROLE fob LOGIN PASSWORD '$owner_password';
CREATE ROLE fob_server LOGIN PASSWORD '$server_password';
CREATE DATABASE fob OWNER fob;
SQL
```

For a Postgres on another machine, make the same roles there, use its address in the next step, and
`sslmode=verify-full` in place of `sslmode=disable`.

## Store the credentials

systemd keeps them encrypted in `/etc/fob/credentials` and decrypts them into memory for the service alone. With a TPM2
they open only on this machine. Without one, the key is in `/var/lib/systemd/credential.secret`, so **anyone who has a
copy of the whole disk can open them**. Encrypt the disk as well.

systemd uses a TPM2 only if the machine starts with UEFI and the TPM2 libraries are there. `tpm2-tools` brings them.

```sh
umask 077
apt-get install --yes tpm2-tools
if systemd-creds has-tpm2 --quiet; then seal=host+tpm2; else seal=host; fi
echo "The credentials will be sealed with: $seal"
install -d -m 700 /etc/fob/credentials
seal() { systemd-creds encrypt --quiet --with-key="$seal" - "/etc/fob/credentials/$1"; }
printf 'postgres://fob:%s@127.0.0.1/fob?sslmode=disable' "$owner_password" | seal owner-database-url
printf 'postgres://fob_server:%s@127.0.0.1/fob?sslmode=disable' "$server_password" | seal database-url
seal tls.key < "$TLS_KEY"
install -m 644 "$TLS_CERT" /etc/fob/tls.crt
```

## Create the root key

It goes straight into a credential and is never a plain file. **It opens on this machine only.** Your copy of it is in
Fob's [backups](recovery.md).

```sh
openssl rand 32 | seal root.key
```

## Create the recovery keys

Do this on another machine that you trust, if you have one. Print the files or write them to offline media, keep each
in a different place, and delete them here.

```sh
install -d -m 700 /dev/shm/recovery-keys
fob keys recovery > /dev/shm/recovery-keys/1.txt
fob keys recovery > /dev/shm/recovery-keys/2.txt
```

## Write the config

It has no secrets. **Keep a copy in a Git repository**: you need it to rebuild the machine.
[server.md](server.md) has every setting, and [recovery.md](recovery.md) says how to send backups to a bucket.

```sh
public_half() { sed -n 's/^# public key: //p' "/dev/shm/recovery-keys/$1.txt"; }
cat > /etc/fob/config.yaml <<YAML
listen: ":8443"
metrics_listen: "127.0.0.1:9090"
tls:
  cert: /run/credentials/fob.service/tls.crt
  key: /run/credentials/fob.service/tls.key
database: {url_file: /run/credentials/fob.service/database-url}
root_keys: [/run/credentials/fob.service/root.key]
root_key_group_readable: true   # how systemd shows it: the service's user may read it, and no other
recovery_recipients:
  - $(public_half 1)
  - $(public_half 2)
roles:
  administrators: {people: [sam], accounts: true}
  operators:
    people: [sam]
    allow:
      - {project: "*", shape: full}
      - {project: "*", env: [dev, staging, prod, previews], can: write}
YAML
chmod 644 /etc/fob/config.yaml
```

## Start

```sh
systemctl start fob-migrate.service
systemctl enable --now fob.service
for _ in $(seq 30); do ss --listening --tcp --numeric | grep --quiet ':8443 ' && break; sleep 1; done
fob doctor --config /etc/fob/config.yaml
```

Make the first administrator, and then log in from your own machine with `FOB_SERVER=https://fob.example.com:8443`:

```sh
fob admin bootstrap sam
```

## Make a backup

Do it now: until there is one, the root key exists only here. Copy the file to another machine or provider. A
[bucket](recovery.md#set-up) does this every hour.

```sh
fob backup --config /etc/fob/config.yaml --output "/root/fob-$(date +%F).age"
```

Check that you can [start from nothing](from-nothing.md) with it before you store anything that matters.

## Afterwards

**Commands with `--config`** read the credentials of the running service in `/run/credentials/fob.service`, so they work
as root while it runs. If it does not start, look at `journalctl --unit fob.service`.

**Upgrade.** Make a backup, then set `FOB_VERSION` and repeat [Install the release](#install-the-release), and:

```text
systemctl start fob-migrate.service
systemctl restart fob.service
fob doctor --config /etc/fob/config.yaml
```

**A new certificate.** Write `/etc/fob/tls.crt`, seal the key as above, and restart the service. `fob` commands try
again while it is away. Do this from your ACME client's hook.

**Port 443.** The service may not bind a port below 1024. Forward it in the firewall, or run
`systemctl edit fob.service`, add `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`
and `PrivateUsers=no` under `[Service]`, and change `listen`.

**`seal` says `host` on a machine that has a TPM2?** `systemd-creds has-tpm2` shows what is missing.

**A TPM2 that was cleared or replaced**, or a disk that moved to another machine, cannot open the credentials. Rebuild
from a backup.
