# fob

A small, self-hosted secret store, meant to replace HashiCorp Vault. One binary, `fob`, is both the server and the CLI.

- The same shape of secrets in development, staging and production, with different values
- One file in a repository that declares the secrets it needs, for local development and deployed environments
- OIDC login mapping for GitHub Actions workflows and Kubernetes service accounts
- Scheduled rotation, and alerts for secrets that are about to expire
- Arbitrary metadata on every secret
- An audit log of every access, which shows when someone has edited it
- Hourly backups, encrypted to recovery keys that you keep offline
- A stateless server: run as many replicas as you need, with Postgres holding all the state

**Fob is under construction. Do not keep real secrets in it.** The
[issues](https://github.com/autobutler-org/fob/issues) hold the build order, and
[docs/design.md](docs/design.md) says where the design is.

## Use

```sh
export FOB_SERVER=https://fob.example.com FOB_PROJECT=quark

fob login --setup sam           # the first time, with the code an operator gave you
fob login sam                   # after that; fob passwd changes the password

fob init --from .env            # or fob init: writes fob.yaml, and stores the values on the server
fob shape apply                 # registers the secrets that fob.yaml declares
fob status                      # which secrets are set in which environments
fob env create preview-482 --from dev --ttl 7d   # a temporary environment
fob set db/dev                  # asks for the value, or reads it from standard input
fob run -- npm start            # with the variables and files that fob.yaml declares
eval "$(fob export)"            # or in the shell you are in, or an .envrc for direnv
fob sync                        # writes .env and other files, for tools that need them
fob check --env prod            # before a deployment: is everything it needs there
fob render                      # writes files for External Secrets and systemd
fob get db/dev
fob get db/prod#password        # one field of a secret that has several
fob history db/dev
fob rollback db/dev
fob rotate session-key/prod     # replaces it now; the servers do so on a schedule
fob doctor
```

`fob trust` approves a repo's `fob.yaml` for your login, and `fob completion bash` or `zsh` prints shell completion.

A GitHub Actions job or a Kubernetes pod logs in with no stored password: `fob login --role quark/deploy/prod`.
A Linux host logs in with a key that never leaves it: `fob host-key create` makes one.

[docs/manifest.md](docs/manifest.md) describes `fob.yaml`, [docs/server.md](docs/server.md) says how to run a server, [docs/keys.md](docs/keys.md) how to keep its keys,
[docs/linux.md](docs/linux.md) and [docs/digitalocean.md](docs/digitalocean.md) install one on a Linux machine and on Kubernetes,
[docs/from-nothing.md](docs/from-nothing.md) brings one back when everything else is gone,
[docs/recovery.md](docs/recovery.md) says how to back it up and restore it, [docs/rotation.md](docs/rotation.md) how to rotate secrets, [docs/postgres.md](docs/postgres.md) how to rotate a Postgres credential, [docs/audit.md](docs/audit.md) what the audit log records, and [docs/observability.md](docs/observability.md) what a server reports.

## What the post-quantum claim covers

**Covered.** Fob requires hybrid post-quantum key exchange for client connections, uses AES-256 at rest, and encrypts
backups to hybrid post-quantum recovery keys.

**Not covered.** OIDC token, host token and certificate signatures are classical, as are any provider APIs that do not
support hybrid TLS. The connection from Fob to Postgres uses whatever key exchange the Postgres server supports. Secret
values, custom metadata and shapes are encrypted before they are sent to Postgres; names, dates, version numbers, who last read
a secret and how many fields a version has are not.

Encryption at rest is symmetric, so it has nothing for a quantum computer to break with Shor's algorithm. Fob does not
add a post-quantum algorithm there, because it would protect nothing.

## Development

You need Go and GNU Make 3.82 or newer (`brew install make` on macOS, then `gmake`). The pinned Go toolchain downloads
itself.

```sh
make setup
make build
./build/fob --help
make check
```

The database tests need Docker: `make serve/postgres`, then `make test/db`. `make test/deploy` tests External Secrets and
systemd in a cluster of its own, and needs helm and kubectl too.

`make help` lists every target. [AGENTS.md](AGENTS.md) has the conventions.
