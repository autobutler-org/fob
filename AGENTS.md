# `AGENTS.md`

These instructions tell coding agents and contributors how to work in this repository. [`CLAUDE.md`](CLAUDE.md)
imports this file, so this is the one place to edit.

fob is a small, self-hosted secret store: one Go binary that is both the server and the CLI. The plan is in the epic,
[#1](https://github.com/autobutler-org/fob/issues/1), and [docs/design.md](docs/design.md) says where the design is.

## Layout

```text
cmd/fob/            the binary: the command table (commands.go) that dispatch and all usage text come from, each
                    subcommand, exit codes; testdata/ holds the golden help output
internal/           business logic, one package per concern; no package needs HTTP or CLI context
internal/redact/    the type that carries secret values, tokens and keys, and never prints them
internal/envelope/  AES-256-GCM sealing bound to a place, and root key files; no SQL
internal/config/    the server's config file: strict YAML, no secrets in it; expands projects to roles and refuses unsafe
                    ones
internal/shape/     what a project declares: checking and merging shapes, and whether a value may be written; no YAML, no SQL
internal/manifest/  the strict fob.yaml parser, with file and line in every error; schema/fob.schema.json is kept in step by a test
internal/delivery/  what an application receives in one environment: values, files, templates and quoting; and what a person approves;
                    also whether a deployment would find all of it
internal/dotenv/    reads and writes .env files, using only what bash, Node, python-dotenv and Docker Compose read alike
internal/localfiles/ writes and deletes the files of `fob sync` in a working copy: confinement, git checks, replacing in one step
internal/render/    the files of fob render: an ExternalSecret and a systemd drop-in; no server, writes nothing itself
internal/policy/    what a role may do; no SQL, no HTTP
internal/hybridtls/ the one TLS configuration, for both ends; tlstest/ writes certificates for tests
internal/password/  Argon2id, how many run at once, and which passwords are acceptable
internal/account/   logging in and changing a password: counts the attempt, checks, then asks the store to act
internal/hostkey/   a Linux host's Ed25519 key: its file, its public part, and the tokens it signs
internal/workload/  logging in GitHub Actions jobs, Kubernetes pods and Linux hosts: issuers, their keys, and a
                    token's claims; workloadtest/ is an issuer for tests
internal/alert/     which alerts about secrets are due, and the calls to the webhook and the heartbeat address; no clock of its own
internal/rotate/    replaces credentials: takes each rotation from one saved state to the next, and the rotators (postgres.go connects to
                    the databases of applications); the state is in store; rotatetest/ is a DigitalOcean for tests
internal/telemetry/ OpenTelemetry setup, instruments and the HTTP middleware; takes fixed words, never a name or an error
internal/backup/    recovery keys, the encrypted archive, uploading it to S3, and restoring it; testdata/ has a backup of each schema version
internal/server/    HTTP routes, listeners, health and shutdown; asks policy, calls store
internal/client/    the CLI's side of the API; no telemetry
internal/db/        pgx pool, embedded numbered migrations (migrations/), sqlc output (generated); no rules, no plaintext
internal/db/dbtest/ a Postgres schema per test, and pools that stand in for servers
internal/store/     encrypted secret versions and metadata, compare-and-set, sessions, accounts, login limits, the audit log and its seals,
                    previews, last reads, pruning, comparing values, leases on background work, and changing the KEK and root key
sql/queries/        the SQL sqlc compiles into internal/db
charts/fob/         the Helm chart; Dockerfile is its image, and release.yml puts the image's digest into it
packaging/          systemd/ (the units), monitoring/ (dashboard, rules, probe), action/ (the script of action.yml), and their
                    tests; kind/ and chart/ test the chart
action.yml          the GitHub Action that installs a pinned release
compose.yaml        the development Postgres, on loopback
e2e/                External Secrets and systemd against a real Fob in kind; skips unless run by make test/deploy
docs/               postgres.md (setting up a Postgres credential for rotation; tests run its SQL); manifest.md (fob.yaml, the shape, status, checks, deployment files, deploy order and previews); audit.md (what the audit log records, detects and does not); keys.md (the key hierarchy and how to change keys); recovery.md (backups, recovery keys and restoring); rotation.md (the states of a rotation, and writing an external one); linux.md, digitalocean.md and from-nothing.md (guides; packaging/systemd/test.sh runs the `sh` blocks of the first and the last); server.md (config, roles, API); observability.md (every
                    metric, checked by a test); design.md points to the design
.github/workflows/  ci.yml (build for every target, race tests, test-db on Postgres 17 and 18, test-restore, test-dotenv, test-deploy, make check, govulncheck, packaging, kind, systemd), fuzz.yml (every Sunday: `make test/fuzz`, ten minutes for each target), release.yml (on a tag: binaries, image, chart and their attestations), pr-title.yml (title and
                    attribution; re-runs on edits), auto-assign-author.yml
```

## Use Makefile targets (always)

Use the Makefile targets, not ad-hoc commands. `make help` lists them. If an action needs to be repeatable, add a
target with a `## ` comment.

- The Go version is pinned once, on the `go` line of `go.mod`. The Makefile reads it into `GOTOOLCHAIN`.
- Dev tools are `tool` directives in `go.mod` and run as `go tool <name>`. Do not install them globally or pin them
  anywhere else.
- `.golangci.yml` enables only linters that have an autofix. Run `make format`, `make tidy` and `make check` before
  pushing, and commit whatever the first two changed.

## The server is stateless

Any replica may serve any request, and replicas come and go. Do not add a local data directory, a file lock, a leader
that must stay up, or memory that another replica would need. State belongs in Postgres.

Two rules in `internal/store` keep servers from crossing each other. Keep them when you add a write:

- Every write locks the `store` row `FOR SHARE` first, and every key change locks it `FOR UPDATE` first. Then lock the
  project's `shapes` row (`FOR SHARE` for a write, `FOR UPDATE` for an apply), then the `secrets` row,
  then the `rotations` row. Always in that order.
  Recording a read is the one exception: it has a table of its own, so that reads never wait for writes.
- Every read gets the wrapped KEK in the same statement as the row it wraps.

Everything a caller asks for goes through `store.Do`, `Start` or `Record`, which write its entry of the audit log in the
same transaction. Nothing may leave the server or the CLI before they succeed. A new table needs a grant in
`internal/db/grant.go`.

Work in the background (`internal/server/work.go`) runs on every server. Each kind has a row in `jobs`, and a server claims
it for a while with `store.Claim`. The work ends before its lease does, and must do no harm when it is done twice. Whatever
it saves checks the lease as the last step of the same transaction, with `Lease.hold`, and it asks `Holds` right before a
call to another service. A new kind goes into `store.WorkKinds`, a migration, and `jobs()`, which is also what the heartbeat
goes by.

Migrations are forward only. A server of the previous release may still be running when one is applied, so a migration
must not break it: add first, remove in a later release. One that removes something also sets
`schema_support.oldest_server` to the first version that does without, so that older servers refuse to start.

A new table goes into `backedUp` or `leftOut` in `internal/db/dump.go`. After adding a migration, run
`make test/backup-fixture` and commit the file: later releases must be able to restore it.

A rotation (`internal/rotate`) saves each state before the outside calls that belong to it, and every change of it goes through
`Store.change`. A call can come after another server went on, so a `Rotator` never removes anything in `Create`, and
`revoking` is committed before the first `Revoke`. What changes something that may be in use, such as a role's password, goes into
`Enable`, which comes after the new credential is saved. `TestStoppedAtEveryStep` stops a server around every call and commit.

## Secrets

- Never print, log or put in an error a secret value, token or key.
- `fob` never takes a secret value as a command argument. It would land in shell history.
- Cryptography comes from the Go standard library. Do not write primitives.

- Telemetry and API errors never carry a secret's name, field, project, environment or identity, or an error's text. The
  API answers errors with fixed text from `internal/server/respond.go`. The exceptions are `fob.secret.states` and
  `fob.secret.expiry.min`, which have environments that the server config names. Messages to the alert webhook name
  secrets and owners, and never a value.
- A new route goes into `routes()` in `internal/server/api.go`, with the word the audit log has for it. `TestCanaries`
  and `TestEveryRequestHasOneEntry` then drive it; give it a marker for every new input.
- The copy of the audit log on standard output has names in it, so it goes through `Unexported()` and nothing else does.
- Whether an environment is a preview is decided by its name (`shape.IsPreview`), and where a renamed secret's values are
  by the encrypted shape. Never decide access by a plain row in the database: it is not authenticated.
- Never compare values, or let an answer depend on it, for a caller who may not write the protected environment.
- A caller who may not see a secret gets the same answer whether or not it exists.

## Go conventions

- Respect `.golangci.yml` and the formatters it enables. Where a `//nolint` is unavoidable, name the linter and give a
  reason.
- Handlers and `main` only parse input, call a service function, and shape the output.
- Each command is an entry in the command table in `cmd/fob/commands.go`: it defines its flags on a standard `flag`
  FlagSet (no cobra, no viper) and returns an exit code: `0` success, `2` usage error, `1` runtime failure. Usage text
  is generated from the table. Error text says what to do next.
- Every package has a package doc comment that says what it does and what it does not do.
- Wrap errors with context: `fmt.Errorf("...: %w", err)`. Sentinel errors are matched with `errors.Is`.
- No new mutable package-level state. Prefer immutable values passed down.

## Tests

Write the test first, watch it fail, write the least code that passes, then refactor. Tests sit beside the code and use
the standard `testing` package only.

`make test/dotenv` checks `.env` files with the programs and libraries that read them. Without it, only the readers that
are installed run.

`make test/fuzz` fuzzes the parsers of untrusted input: manifests, the server config, shapes, tokens, and the API's
requests and answers (`fuzz_test.go` in each package). `make test` runs only their seeds, and those of the API's requests
and of session tokens need Postgres. Give a new parser a target; `fuzz.yml` finds it. Commit an input that failed, from
`testdata/fuzz`, with the fix.

`make test/restore` restores a backup in a container without a network.

`make test/kind` installs the chart in kind and upgrades it under load. `make test/systemd` follows the Linux guides in
virtual machines. `make test/chart`, `make test/action` and `make test/rules` are quick. Run what covers your change.

Database tests skip without Postgres. Run `make serve/postgres`, then `make test/db`. Test anything that touches shared
rows with two stores on one database.

## Pull requests and commits

- **Title:** `<issue number>: <lowercase imperative subject>`, for example `12: add claim lease`.
- **Body:** includes `Closes #N` and lists the commands actually run.
- **Branch:** `<issue number>_short-description`.
- **Commits:** signed off (`git commit -s`).
- **No AI attribution** in a commit, pull request, comment, or issue. `pr-title.yml` rejects it.

Write plainly, in American spelling. Update the docs in the same pull request as the code they describe.

## Scope

- Build what the issue asks for. No flags, config keys, packages, or abstractions nobody requested.
- Never start, stop, or restart a server yourself. Tests are fine to run.
