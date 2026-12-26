# Observability

`fob serve` sends OpenTelemetry traces, metrics and logs, set up only with the standard `OTEL_*` variables:

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318
```

- A signal is exported only when an endpoint or an exporter is set for it. Without one nothing is sent and nothing
  warns about it.
- JSON logs always go to standard output, and Prometheus metrics are always at `/metrics` on `metrics_listen`. In that
  format, dots become underscores and the unit is added to the name.
- A slow or dead collector does not delay requests. Data is dropped when the queue is full.
- A caller's `traceparent` is continued. Baggage and `tracestate` are ignored.
- The CLI sends nothing, even when these variables are set.

No secret value, secret name, field, project, user or URL is ever in a trace, metric or log. The one exception is the copy
of the audit log on standard output, whose lines have `"msg":"audit"`. It names people and secrets, never values, and is
not sent through OpenTelemetry. See [audit.md](audit.md). An environment is in
`fob.secret.states` only, and only by a name from the server config.

## Metrics

A test fails when the server exports a metric or an attribute that is not in this table.

| Metric | Type | Unit | Attributes | Meaning |
| --- | --- | --- | --- | --- |
| `http.server.request.duration` | histogram | s | `http.request.method`, `http.route`, `http.response.status_code`, `url.scheme`, `error.type` | Time to answer a request. The route is a template, or `other` |
| `http.server.active_requests` | up-down counter | {request} | `http.request.method`, `url.scheme` | Requests in progress |
| `fob.operation.duration` | histogram | s | `fob.operation`, `fob.outcome` | Time an operation takes |
| `fob.operations` | counter | {operation} | `fob.operation`, `fob.auth.method`, `fob.outcome`, `error.type` | Operations by how they ended |
| `fob.auth.denials` | counter | {denial} | `fob.auth.method`, `fob.denial.reason` | Requests refused for want of a login or a grant |
| `fob.password.hash.wait.duration` | histogram | s | `fob.outcome` | Time spent waiting for one of the four passwords hashed at a time |
| `fob.secret.states` | gauge | {secret} | `fob.environment`, `fob.secret.state` | Declared secrets that are not retired, read from Postgres. Every server reports the same numbers, so take the maximum over servers and not the sum. Absent while Postgres is down |
| `fob.provider.request.duration` | histogram | s | `fob.provider`, `fob.outcome` | Time to get the signing keys of an issuer, discovery included, or to upload a backup |
| `fob.backup.last_success` | gauge | s | none | When the last backup that was uploaded was taken, as a Unix time. Every server reports the same, so take the maximum. Absent before the first one |
| `fob.audit.write.failures` | counter | {failure} | none | Entries that could not be written to the audit log. The request got an error and did nothing |
| `fob.audit.unsealed.age` | gauge | s | none | Age of the oldest audit entry that is in no seal, 0 if there is none. Every server reports the same, so take the maximum |
| `fob.ready` | gauge | 1 | none | 1 once the root key has opened the store |
| `db.client.operation.duration` | histogram | s | `db.system.name`, `db.operation.name`, `error.type` | Time of one query, by its fixed name |
| `db.client.connection.count` | up-down counter | {connection} | `db.client.connection.pool.name`, `db.client.connection.state` | Database connections |
| `db.client.connection.max` | up-down counter | {connection} | `db.client.connection.pool.name` | The most connections one server opens |
| `db.client.connection.pending_requests` | up-down counter | {request} | `db.client.connection.pool.name` | Requests waiting for a connection |
| `db.client.connection.wait_time` | histogram | s | `db.client.connection.pool.name` | Time spent getting a connection |
| `db.client.connection.timeouts` | counter | {timeout} | `db.client.connection.pool.name` | Requests that gave up waiting for a connection |
| `go.memory.used` | up-down counter | By | `go.memory.type` | Memory used by the Go runtime |
| `go.memory.limit` | up-down counter | By | none | Go's memory limit, if one is set |
| `go.memory.allocated` | counter | By | none | Memory allocated to the heap |
| `go.memory.allocations` | counter | {allocation} | none | Allocations to the heap |
| `go.memory.gc.goal` | up-down counter | By | none | Heap size that ends the next collection |
| `go.goroutine.count` | up-down counter | {goroutine} | none | Goroutines |
| `go.processor.limit` | up-down counter | {thread} | none | Threads that can run Go code at once |
| `go.config.gogc` | up-down counter | % | none | The GOGC setting |

| Attribute | Values |
| --- | --- |
| `fob.operation` | `read`, `write`, `check` (names, history and metadata, and `fob check`), `session`, `login`, `account`, `shape`, `environment` |
| `fob.outcome` | `ok`; `denied` (401 and 403); `rejected` (another client mistake, an unset secret, or a `fob check` that found a required one unset, incomplete, expired or unreadable); `throttled`; `fault` (ours) |
| `fob.auth.method` | `none`, `admin`, `password`, `github`, `kubernetes`, `host` |
| `fob.provider` | `github`, `kubernetes`, `s3` (the storage for backups) |
| `fob.denial.reason` | `no_token`, `bad_token`, `bad_login`, `not_allowed`; for the token of a job, a pod or a host, `bad_jwt` (malformed, signature, algorithm, issuer, audience, or a host's that is made for too long), `expired_jwt`, `unknown_key`, `bad_claims` (it cannot take the role) |
| `fob.environment` | An environment that a role in the server config names; `previews` for all preview environments together; `other` for the rest together |
| `fob.secret.state` | `set`, `unset`, `incomplete` (some declared fields have no value), `expiring` (within 30 days, or expired), `stale` (its rotation is overdue), `n/a` (marked `not_applicable`) |
| `error.type` | On a request, set only for a fault: `database_unavailable`, `decrypt`, `root_key`, `session_key`, `audit`, `issuer_unavailable`, `stopping`, `internal`, `panic`. On a query: `canceled`, `timeout`, `database`, `connection` |

## Alerts

Only `fault` counts against availability, so bad requests cannot use up an error budget. A dead server reports nothing:
probe `/v1/fob/health` from outside as well.

Alert when `fob.backup.last_success` is more than two hours old, or absent on a server that should make
[backups](recovery.md). Each failure logs `the backup failed and will be tried again` with an `error_type`: `storage`,
`storage_credentials` (the secret is missing or lacks a field), `schema_newer` (upgrade this server), or one of those above.

Other work in the background has no metric yet. It logs `background work failed` with an `error_type`, and warns when a
protected value is the same as in another environment, without saying which.

A rise in `fob.auth.denials` is a security signal and not a failure. `db.client.connection.pending_requests` staying
above zero means the pool is full.

Alert on any `fob.audit.write.failures`, and on `fob.audit.unsealed.age` over a minute: no server can seal the audit log.
A server that comes across tampering logs the error `the audit log was tampered with`. Alert on that too, and run
[`fob audit --verify`](audit.md) on a schedule, because servers do not check the whole log.

## Health endpoints

| Path | Answers 200 when |
| --- | --- |
| `/healthz` | The process runs |
| `/readyz` | The server is not stopping. It does not look at Postgres: every server would leave the load balancer at once |
| `/v1/fob/health` | Postgres answered within the last second or so |
