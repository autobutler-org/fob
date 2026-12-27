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
not sent through OpenTelemetry. See [audit.md](audit.md). An environment is only in `fob.secret.states` and
`fob.secret.expiry.min`, and only by a name from the server config. The [messages about secrets](#messages-about-secrets)
name secrets and owners too, and go to nobody but the webhook that you set.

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
| `fob.secret.expiry.min` | gauge | s | `fob.environment` | Time until the first value or certificate in an environment expires, below 0 once one has. Previews are left out. Every server reports the same, so take the minimum. Absent where nothing expires |
| `fob.scheduler.last_success` | gauge | s | `fob.work` | When work of each kind was last done with success, as a Unix time. Every server reports the same, so take the maximum. Absent for a kind that never was |
| `fob.lease.lost` | counter | {lease} | `fob.work` | Work that a server could not save, because its lease was over and another one may have begun. Nothing breaks, but a server was paused or very slow |
| `fob.provider.request.duration` | histogram | s | `fob.provider`, `fob.outcome` | Time to get the signing keys of an issuer, discovery included, to upload a backup, to call the webhook or the heartbeat address, to make, try, list or delete an access key, or for one connection to a Postgres server whose credential is rotated |
| `fob.backup.last_success` | gauge | s | none | When the last backup that was uploaded was taken, as a Unix time. Every server reports the same, so take the maximum. Absent before the first one |
| `fob.rotation.due` | gauge | {rotation} | none | [Rotations](rotation.md) that wait: due, begun and not in their grace period yet, past it, or failed and not cleaned up. Those of `external` rotators are not counted. Every server reports the same, so take the maximum. Absent while Postgres is down |
| `fob.rotation.lag` | gauge | s | none | How long the first of those has waited, 0 if there is none. Every server reports the same, so take the maximum |
| `fob.rotation.runs` | counter | {rotation} | `fob.rotator`, `fob.rotation.result` | Rotations that ended |
| `fob.audit.write.failures` | counter | {failure} | none | Entries that could not be written to the audit log. The request got an error and did nothing |
| `fob.audit.unsealed.age` | gauge | s | none | Age of the oldest audit entry that is in no seal, 0 if there is none. Every server reports the same, so take the maximum |
| `fob.replicas` | gauge | {server} | none | Servers that run on this database. One that was killed counts for another minute. Every server reports the same, so take the maximum |
| `fob.replica.configs` | gauge | {config} | none | Different server configs among them. More than 1 for longer than a rollout means that some servers did not get the new config. Take the maximum |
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
| `fob.operation` | `read`, `write`, `check` (names, history and metadata, and `fob check`), `session`, `login`, `account`, `shape`, `environment`, `rotation` |
| `fob.outcome` | `ok`; `denied` (401 and 403); `rejected` (another client mistake, an unset secret, or a `fob check` that found a required one unset, incomplete, expired or unreadable); `throttled`; `fault` (ours) |
| `fob.auth.method` | `none`, `admin`, `password`, `github`, `kubernetes`, `host` |
| `fob.provider` | `github`, `kubernetes`, `s3` (the storage for backups), `webhook`, `heartbeat`, `postgres` (one whose credential is rotated), `digitalocean` (its API and Spaces, for [rotations](rotation.md#access-keys-for-digitalocean-spaces); while a new key does not work yet, each try is a `fault`) |
| `fob.work` | `expire-previews`, `compare-values`, `backup`, `alerts`, `heartbeat`, `rotate`, `seal-audit` |
| `fob.rotator` | `random`, `postgres`, `digitalocean` |
| `fob.rotation.result` | `done`, `failed`, `aborted` |
| `fob.denial.reason` | `no_token`, `bad_token`, `bad_login`, `not_allowed`; for the token of a job, a pod or a host, `bad_jwt` (malformed, signature, algorithm, issuer, audience, or a host's that is made for too long), `expired_jwt`, `unknown_key`, `bad_claims` (it cannot take the role) |
| `fob.environment` | An environment that a role in the server config names; `previews` for all preview environments together; `other` for the rest together |
| `fob.secret.state` | `set`, `unset`, `incomplete` (some declared fields have no value), `expiring` (within 30 days, or expired), `stale` (its rotation is overdue), `n/a` (marked `not_applicable`) |
| `error.type` | On a request, set only for a fault: `database_unavailable`, `decrypt`, `root_key`, `session_key`, `audit`, `issuer_unavailable`, `stopping`, `internal`, `panic`. On a query: `canceled`, `timeout`, `database`, `connection` |

## Objectives

| Objective | Over 30 days | Counts |
| --- | --- | --- |
| Availability | 99.9% of operations do not end in a `fault` | `ok` and `fault` |
| Latency | 99% end within 0.1 s | `read`, `write`, `check` and `session` that ended `ok`. A login hashes a password, which is slow on purpose |

What was `denied`, `rejected` or `throttled` is on neither side of the availability objective. Bad requests cannot use up the
budget, and a flood of them cannot hide a fault.

## Dashboard, alerts and the outside probe

[packaging/monitoring](../packaging/monitoring) has them, and each release has them in `fob-packaging.tar.gz`:

| File | Use |
| --- | --- |
| `dashboard.json` | Import it into Grafana. Latency, traffic, errors and saturation, with the state of the servers |
| `rules.yaml` | Prometheus rules: both objectives, alerts on how fast their budgets burn, and the alerts below |
| `blackbox.yaml` | A module for the blackbox exporter, 0.27 or newer, which probes `/v1/fob/health` |
| `prometheus.yaml` | An example of the scrape jobs. The rules expect the probe's job to be called `fob-probe` |

A dead server reports nothing by itself, so **run the probe somewhere else than Fob**. The probe also warns 14 days before the
certificate expires.

An alert pages when the budget of a month would be gone within five days, and makes a ticket when it would not last the month.
`make test/rules` tests the rules, and a test fails when the dashboard or a rule uses a metric that is not in the table
above.

`fob.replicas` and `fob.replica.configs` come from a list in Postgres that each server renews every 15 seconds. `fob
doctor --config` reads the same list and says which servers differ. A server that cannot renew its entry logs `the list of
servers was not updated` and goes on.

## Alerts

Alert when `fob.backup.last_success` is more than two hours old, or absent on a server that should make
[backups](recovery.md). Each failure logs `the backup failed and will be tried again` with an `error_type`: `storage`,
`storage_credentials` (the secret is missing or lacks a field), `schema_newer` (upgrade this server), or one of those above.

The other kinds of background work log `background work failed and will be tried again` with the kind as `work`, and an
`error_type`: `delivery` (the webhook or the heartbeat address did not answer with a 2xx status), `alerts_address` (the
secret with the address is missing or is not an `https://` URL), `work_overdue` (no heartbeat, because other work is late),
`lease_lost`, or one of those above. The log also warns when a protected value is the same as in another environment,
without saying which.

Alert when `fob.rotation.lag` is over a few hours: a rotation waits an hour for a backup, and each failure logs `a rotation
failed and will be tried again` with an `error_type`: `rotator` (the new credential could not be made, tried or revoked),
`rotator_token` (the token for the provider's API is missing, was refused, or lacks a scope), `no_rotator` (upgrade this
server), `unsuitable` (the secret is not one that its rotator can do), `in_use` (something is still connected with the
credential that is to be disabled or changed), `rotator_admin` (the secret that `admin` names is not set),
`rotator_privileges` (a `GRANT` is missing), `own_store` (it is aimed at Fob's own database), or one of those above. `fob doctor
--config` says more about the last three than a log may.
Alert on a rise of `fob.rotation.runs` with the result `failed` too.

Alert when `fob.secret.expiry.min` is under a few days. It and `fob.scheduler.last_success` come straight from Postgres,
so they go on when the webhook is broken.

A rise in `fob.auth.denials` is a security signal and not a failure. `db.client.connection.pending_requests` staying
above zero means the pool is full.

Alert on any `fob.audit.write.failures`, and on `fob.audit.unsealed.age` over a minute: no server can seal the audit log.
A server that comes across tampering logs the error `the audit log was tampered with`. Alert on that too, and run
[`fob audit --verify`](audit.md) on a schedule, because servers do not check the whole log.

## Messages about secrets

Fob can tell people itself. Two addresses go into the server config, each as the name of a secret in Fob that has the URL in
its field `value`, because whoever knows such a URL can use it:

```yaml
alerts:
  webhook: fob/alerts-webhook/main     # gets the messages
  heartbeat: fob/heartbeat-url/main    # is called once a minute while all is well
```

```sh
fob set fob/alerts-webhook/main      # asks for the value
fob set fob/heartbeat-url/main
fob doctor --config /etc/fob/config.yaml
```

Declare both secrets in a `fob.yaml` first, as for the [credentials of the backups](recovery.md#set-up). A URL must start
with `https://`. Redirects are not followed.

The webhook gets a POST with `{"text": "..."}`, which is what Slack's incoming webhooks take. A message has a line for each
secret with its name, environment, date and owner, and never a value. What is due together comes in one message. There is a
line:

- 30, 14, 7 and 1 days before the `expires_at` of a value, before the end of the first certificate in it, and before its
  rotation is due by `rotate`. If a rotation comes more often than that, only the shorter warnings are sent.
- Once a day after that date, until there is a new version or a later date.
- For a secret that the servers [rotate themselves](rotation.md), none of those about its rotation until it is a day late. There
  is one line when a rotation fails, and one a day while one cannot go on. When that is because something still uses the old
  credential, the first comes at once.
- Once a day for each of those secrets that has no `owner` in `fob.yaml`.
- Once a day for each protected value that is the [same in another environment](manifest.md#the-same-value-in-two-environments).

Preview environments and retired secrets are left out. If the webhook fails, the message is sent again within minutes. If a
server dies just after it sent one, that message can come twice.

**The heartbeat is how you learn that Fob has stopped.** Use a service that raises an alarm when the calls stop, such as
Healthchecks.io or a dead man's switch of your own, and let it wait five minutes. The call is a GET, once a minute from one
of the servers. It is made only if every kind of work was done lately: the previews, the alerts, the rotations, sealing the audit
log, the daily comparison and the hourly backup. So one that hangs or fails stops the heartbeat, though every server is healthy.
`fob.scheduler.last_success` then shows which.

## Health endpoints

| Path | Answers 200 when |
| --- | --- |
| `/healthz` | The process runs |
| `/readyz` | The server is not stopping. It does not look at Postgres: every server would leave the load balancer at once |
| `/v1/fob/health` | Postgres answered within the last second or so |
