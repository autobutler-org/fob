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
docs/               design.md points to the design
.github/workflows/  ci.yml (build for every target, race tests, make check, govulncheck), pr-title.yml (title and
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

## Secrets

- Never print, log or put in an error a secret value, token or key.
- `fob` never takes a secret value as a command argument. It would land in shell history.
- Cryptography comes from the Go standard library. Do not write primitives.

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
