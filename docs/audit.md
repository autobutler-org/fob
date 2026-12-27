# The audit log

Every request to one of the API's routes leaves one entry: logins, denials, reads, checks, writes, deletes, shape changes and
administration. The entry is written in the same transaction as what it describes. **If it cannot be written, the request
fails and returns nothing.** The commands that work where the server runs, `fob admin`, `fob keys`, `fob audit`,
`fob backup`, `fob restore` and `fob rotate`, leave one too when they succeed. Health checks, metrics and unknown addresses leave none,
and neither does most of the work a server does by itself, such as deleting an expired preview environment or the
hourly backup. Each step of a [rotation](rotation.md) does leave one. `fob keys recovery` touches no store.

```sh
fob audit --config /etc/fob/config.yaml             # the newest 100 entries, newest first
fob audit --config /etc/fob/config.yaml --limit 5000 --json
fob audit --config /etc/fob/config.yaml --verify    # exits 1 and names the first problem
```

`fob audit` needs the config, the database and the root key, so only someone who controls a server can run it.

## An entry

| Field | Meaning |
| --- | --- |
| `id`, `time` | A number that grows, and Postgres's clock. A gap between numbers means nothing: a transaction that failed used it up |
| `action` | `login`, `logout`, `session.show`; `read`, `check`, `list`, `deploy.check` (`fob check`: one entry for each project it asks about, without the secrets' names), `write`, `delete`, `destroy`, `metadata.write`; `shape.read`, `shape.apply`, `shape.prune`; `env.list`, `env.create`, `env.copy` (`env create --copy`), `env.delete`; `password.change`; `user.*` and `session.*` for administration; `key.*`, `audit.read`, `audit.verify`, `backup.create`, `backup.restore`; `rotation.start`, `rotation.show`, `rotation.abort`, `rotation.resume`, and by the servers `rotation.` with the state that a rotation is in now, and `rotation.revoke` before the old credential is revoked |
| `result`, `reason` | `ok`; or `denied`, `rejected`, `throttled` or `fault`, and why |
| `method` | `password`, `github`, `kubernetes`, `host`, `admin` for a command where the server runs or its token, `server` for what a server did by itself, `none` without a valid login |
| `subject` | A username; `acme/app run 812`, the repository and run ID of a GitHub job; `system:serviceaccount:quark:app`, a pod's service account; `web1 key ID` for a Linux host |
| `role`, `session` | The role, or all of a person's, and the ID of the session, which is not its token |
| `address` | Where the client connected from. Behind a load balancer this needs `proxy_protocol`, see [server.md](server.md) |
| `project`, `secret`, `environment`, `version` | What it was about |
| `target` | The account or session an administrator acted on; for `env.create` and `env.copy`, the environment it follows; for a `read` or `check` by another name after a rename, the secret that has the value |
| `trace_id` | The request's OpenTelemetry trace, also when nothing is exported |

An entry never has a value, a field's name, a password, a code or a token. A username that has no account is left out,
because people sometimes type their password there.

## The copy

Each server also prints its entries to standard output, one JSON line each with `"msg":"audit"`, after the transaction. Collect them
somewhere that the people who run Postgres cannot change. A server that is killed, or loses its database or its client, in the middle of a
commit may not print an entry that is in the database. The copy is not sent through OpenTelemetry, and turning telemetry off changes nothing in
the log.

## What is detected

Each entry has an HMAC under a key that Postgres never sees. About every 10 seconds one of the servers puts the new
entries in a seal: an HMAC over them and the seal before. A signed row says which seal is the last. Requests never wait
for this. `fob audit --verify` finds:

- an entry that was changed, or that Fob did not write
- an entry that was removed after it was sealed
- a seal that was changed, removed, moved or added, including the last one

It does not find:

- **An entry that was removed before it was sealed.** That leaves only a gap in the numbers, as a failed transaction does.
  Compare with the copy. `fob.audit.unsealed.age` says how long entries wait.
- **Older rows put back.** Someone who can write to the database, and who kept a copy of the `audit_state` row, can put it back
  and remove or replace what was sealed since. A server's own database role is enough for that. Nothing inside a
  database can prove that it is the newest version of itself, so compare the copy: every entry in it that has not expired
  must be in the log.
- A log that someone removed together with its key. Servers then say that the store has no audit key. After the first
  upgrade that is a sign of tampering, and `fob keys init` would begin an empty log.
- Anything done by someone who has the root key and can write to the database. They can make valid entries.

Nothing checks the whole log by itself: run `fob audit --verify` on a schedule. Sealing goes on after an entry or a seal
was changed, so later entries are protected.

Servers that connect with [a database role of their own](server.md#the-servers-database-role) can add, seal and expire
entries and cannot change what one says.

## Retention

Seals older than `audit_retention_days`, 365 unless the config says otherwise, are deleted with their entries. The signed row then says which seal was the
last to expire, so the rest still verifies and `--verify` prints how far back the log goes. A server checks what it is about
to delete. If that was tampered with, it keeps it and logs an error. All servers should have the same setting: the
shortest one counts.
