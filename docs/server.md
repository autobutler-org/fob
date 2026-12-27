# Running a server

A server keeps nothing. Run as many as you like on one Postgres (17 or newer) with the same config and root key.

[linux.md](linux.md) sets one up as a systemd service, [digitalocean.md](digitalocean.md) in Kubernetes, and
[from-nothing.md](from-nothing.md) brings one back from a backup. This page is the reference. In short:

```sh
export FOB_DATABASE_URL="$(cat /run/fob/database-url)"
fob migrate
fob keys init --root-key-file /run/fob/root.key
fob doctor --config /etc/fob/config.yaml
fob serve --config /etc/fob/config.yaml
```

## Config

A key Fob does not know is an error. Paths are absolute. The file holds no secrets.

```yaml
listen: ":8443"                    # default
metrics_listen: "127.0.0.1:9090"   # default; /metrics has no login, so keep it internal
tls:
  cert: /run/fob/tls.crt           # read again when the files change
  key: /run/fob/tls.key
database:
  url_file: /run/fob/database-url  # one line; read again for each new connection
  pool: 10                         # default; the most connections for requests, at least 2
proxy_protocol: [10.0.0.0/8]       # default none; load balancers whose PROXY header is believed
root_keys: [/run/fob/root.key]     # a second one only while changing it, see keys.md
root_key_group_readable: false     # default; true for how Kubernetes mounts files with an fsGroup
audit_retention_days: 365          # default; how long the audit log is kept
recovery_recipients: [age1pq1..., age1pq1...]   # at least two, from `fob keys recovery`; see recovery.md
backup:                            # default none; where the hourly backups go, see recovery.md
  bucket: {endpoint: https://nyc3.digitaloceanspaces.com, name: example-fob-backup, secret: fob/backup/main}
alerts:                            # default none; secrets that have the URLs to call, see observability.md
  webhook: fob/alerts-webhook/main
  heartbeat: fob/heartbeat-url/main
rotators:                          # default none; who replaces a value that is older than its rotate, see rotation.md
  quark/session-key/prod: {with: random, grace: 24h}
  quark/db/prod: {with: postgres, admin: infra/postgres-admin/prod, roles: [quark_a, quark_b]}   # see postgres.md
  quark/uploads/prod: {with: digitalocean-spaces, token: fob/digitalocean/main, region: nyc3, buckets: {example-uploads: readwrite}}
  quark/payments/prod: {with: external}
development: false                 # default; true allows a server with no recovery keys, for no real secrets
roles:
  administrators: {people: [sam], accounts: true}
  developers:
    people: [dana]
    allow:
      - {project: "*", env: [dev, previews], can: write}
      - {project: quark, env: [prod], secrets: [db], can: check}
      - {project: "*", shape: add}
  ci-main:
    allow: [{project: quark, shape: full}]
```

The database URL needs `sslmode=verify-full`. One on the same machine can have `sslmode=disable` instead.

Each server opens up to four more connections than `pool`: one for sealing [the audit log](audit.md) and three for the other
work in the background, so that requests never wait for either.

So Postgres has to allow (servers + 1) × (`pool` + 4) connections: a rollout has one more server for a while. `fob doctor
--config` compares this with the limits of Postgres, less what others use.

`fob doctor --config` also checks what the servers that run now have in common, the certificate, the keys, each issuer,
the clock, the age of the last backup and the roles of each `postgres` rotator, and says how to fix what it finds.

## The servers' database role

Give the servers a Postgres role of their own, which cannot change what the audit log says. The role that migrates owns
the tables, so it could.

```sh
createuser --pwprompt fob_server    # as someone who may create roles
fob migrate --server-role fob_server
```

Put the URL with `fob_server` in `database.url_file`, and keep the owner's URL for `fob migrate` and `fob keys`. `fob
doctor --config` prints a note while the servers can still change the log.

## Upgrades

0. **From a release without backups:** make two [recovery keys](recovery.md#set-up) and add `recovery_recipients` to the
   config, or `development: true`. Without either, this release does not start.
1. `fob migrate`, with `--server-role` if the servers have one. Servers of the previous release keep running.
2. `fob keys init --root-key-file /run/fob/root.key`. It makes the keys that the new release adds, and otherwise does
   nothing. **A server from before the audit log needs this**: the new one does not start without the log's key.
3. Restart the servers one at a time. What the old ones do until then is not in the audit log.

Skip no step: a server does not start on a schema that is older than it needs, and says to run `fob migrate`. It starts on
a newer one, so that servers of the previous release can restart during an upgrade, until a later release removes something
that it uses. Then it says to upgrade `fob`.

After step 2, do not run `fob keys reroot` from the older release: it leaves out the keys it does not know, and the servers
could not open the store. If that happened, run it again to go back to the old root key.

Every refused request is written to the audit log, also those of strangers without a token. They use at most a quarter of a
server's connections, but they do use space. Limit the rate of requests in front of the servers, and watch the free
space of the database: **when an entry cannot be written, nothing is served.**

## Roles

| `can` | Allows |
| --- | --- |
| `check` | Seeing that a secret exists, its history and its metadata, never a value |
| `read` | `check`, and reading values |
| `write` | `read`, and writing, deleting, and starting or aborting a [rotation](rotation.md) |

| `shape` | Allows, on the whole project |
| --- | --- |
| `add` | Seeing every declaration in the project's [shape](manifest.md) and adding secrets to it. It takes nothing away |
| `full` | `add`, and changing and retiring secrets. Give it only to what runs on the main branch |

A `shape` rule has only `project` beside it, and it shows and changes no values.

What no rule allows is denied. Environments are listed by name, so a new one starts closed. `previews` stands for all
[preview environments](manifest.md#preview-environments), and nothing else covers them. Roles come only from this
file: someone who can write to the database cannot give themselves one. Restart the servers after changing it.

A role is for people, or for the workloads of an issuer: [jobs and pods](#github-actions-and-kubernetes), or
[a Linux host](#linux-hosts). `people` lists the usernames that hold a role, and a person has everything all their roles
allow. `accounts: true` allows the `fob user` and `fob session` commands. Someone who can reset a password can log in as
its owner, so **`accounts` is worth every role any person holds**.

Someone who may not see a secret gets the same answer whether or not it exists.

## People

```sh
fob admin bootstrap sam         # where the server runs: the first administrator, or a way back in
fob user add dana               # anyone with accounts: true; prints a code for dana
fob login --setup dana          # dana chooses a password with the code
```

A setup code works once, for 24 hours. A password has 15 to 128 characters and must not contain the username. There is
no second factor: **whoever learns a password can do what its owner can until it is changed.** Keep Fob off the public
internet.

A login lasts 8 hours. Changing or resetting a password, or disabling an account, ends its sessions on every server at
once. An account is never deleted and its username is never used again.

Failed logins are counted in Postgres before the password is checked, over all servers:

| Failures | Limit |
| --- | --- |
| Of one account from one address | 5, then a delay that doubles from 1 second to 15 minutes |
| Of one account | 100 an hour |
| From one address | 30 in 15 minutes |

These let someone hold up another person's login on purpose. `fob user unlock` lifts it, and open sessions go on. An
IPv6 address counts as its /64.

**Behind a load balancer, set `proxy_protocol`** and turn on the PROXY protocol there. Otherwise everyone shares the
balancer's address, and its limit. Every client in a listed network can claim any address, so list only the balancer.

A server hashes at most four passwords at a time, 64 MiB each, and logins use at most half of its database connections,
so a flood of them does not hold up reads. More have to wait, and get a 503 after two seconds.

## GitHub Actions and Kubernetes

Jobs and pods log in with the token their platform signs for them, so there is no Fob password to store. An issuer says
whose tokens to believe, and a project maps GitHub environments and Kubernetes namespaces to Fob environments:

```yaml
issuers:
  github:                                              # projects use this name
    url: https://token.actions.githubusercontent.com   # the exact iss of its tokens
    audience: https://fob.example.com                  # use this server's address
    repository_owner_id: "7890"                        # for every role of this issuer
  cluster:
    kubernetes: in-cluster                             # the cluster this server runs in
    audience: https://fob.example.com
  other:
    kubernetes: external                               # any other cluster
    url: https://kubernetes.default.svc.cluster.local
    audience: https://fob.example.com
    keys_file: /etc/fob/other.jwks                     # when the server cannot reach url
projects:
  quark:
    github:
      repository_id: "123456"                          # both IDs: gh api repos/OWNER/NAME --jq '.id, .owner.id'
      environments: {staging: staging, production: prod}   # GitHub name: Fob name
      refs: [refs/heads/main]                          # default
    kubernetes:
      issuer: cluster
      service_account: quark
      namespaces: {quark-staging: staging, quark: prod}
```

A project stands for these roles. `fob doctor --roles` prints them in full.

| Role | Who can take it | Allows |
| --- | --- | --- |
| `quark/deploy/prod` | A job in a GitHub environment mapped to `prod`, on one of `refs`, started by `push` or `workflow_dispatch` | `read` in `prod` |
| `quark/main` | Any job on one of `refs`, started the same ways | `check` in every environment the project maps, and `shape: full` |
| `quark/pull-request` | A `pull_request` job | `check` in every environment the project maps |
| `quark/workload/prod` | The service account in a namespace mapped to `prod` | `read` in `prod` |

A job logs in and then uses Fob as a person does. The action installs the release you name, after checking that it was
built from this repository:

```yaml
permissions: {id-token: write}
environment: production
env: {FOB_SERVER: https://fob.example.com}
steps:
  - uses: autobutler-org/fob@v0.1.0                    # better: the commit of the release
    with: {version: v0.1.0}
  - run: fob login --role quark/deploy/prod
  - run: fob run --env prod -- make deploy
```

A pod needs a projected service account token with Fob's audience, and somewhere to keep the login (`XDG_CONFIG_HOME`):

```sh
fob login --issuer cluster --role quark/workload/prod --token-file /var/run/secrets/fob/token
```

The API is Vault's: `POST /v1/auth/ISSUER/login` with a `role` and a `jwt`. A session lasts 15 minutes, so a job or a
pod can keep access for that long after it is gone, on top of what is left of its token.

These roles read only their own project. If `quark` uses a secret of the project `shared`, write a role for its pods by
hand, with a rule for each: `fob check` fails until every role that `quark` can run with may read it.

### External Secrets

The Vault provider of the [External Secrets](https://external-secrets.io) operator reads Fob, with the login of the
application's own service account. Nothing of Fob's is stored in the cluster. One `SecretStore` for each namespace goes
with the files of [`fob render`](manifest.md#deployment-files):

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: {name: fob, namespace: quark}
spec:
  provider:
    vault:
      server: https://fob.example.com
      path: secret
      version: v2
      caBundle: LS0tLS1CRUdJTi...                      # base64 of a PEM file, for a private authority
      auth:
        kubernetes:
          mountPath: cluster                           # the issuer's name in the server config
          role: quark/workload/prod
          serviceAccountRef:
            name: quark
            audiences: [https://fob.example.com]       # the issuer's audience
```

The operator logs in, reads, and ends its session again each time. `make test/deploy` tests this with version 3.0.0.

### Roles of your own

A role of your own names an issuer and `claims` in place of `people`. Every claim must match, exactly; a list means any
one of its values, and there are no patterns:

```yaml
roles:
  release:
    issuer: github
    claims: {repository_id: "123456", event_name: push, ref: [refs/heads/main, refs/heads/next]}
    allow: [{project: quark, env: [prod], can: write}]
```

The server does not start with a role that lets in more than it seems to:

- its issuer has no `audience`
- for GitHub, `claims` lack `repository_id`, an owner ID, `event_name`, or all of `environment`, `ref` and
  `job_workflow_ref` (a role that only checks, or adds to the shape, may name just the event `pull_request`)
- for GitHub, it reads or writes, or has `shape: full`, and lists `pull_request`, `pull_request_target`, `issue_comment` or `workflow_run`.
  `allow_untrusted_events: true` allows that, and then **whoever can cause the event may get the values** or
  retire secrets
- for Kubernetes, `claims` lack an exact `sub`

GitHub's `sub` is never needed. It has several formats, and a repository can change its own.

**Keys.** Each server gets an issuer's keys at the first login and again every hour, so a key the issuer has withdrawn
stops working within the hour if the issuer can be reached. A token signed with an unknown key makes it ask again, at
most once a minute. While no keys were ever fetched, logins get a 503 and it asks every ten seconds. Clusters can have
the same `iss`; the name in the config says whose keys count. For `keys_file`, use the output of
`kubectl get --raw /openid/v1/jwks`, and replace the file when that cluster's keys change; no restart is needed.

**Limits.** After 30 refused logins in 15 minutes for one role from one address, more get a 429. Logins that succeed do
not count.

## Linux hosts

A host has no platform to sign for it, so it signs its own tokens with an Ed25519 key. Make the key on the host. It
prints the public part, which is not a secret:

```sh
fob host-key create /etc/fob/host.key
```

Put that in the server config as an issuer named after the host, name it in a role, and restart the servers:

```yaml
issuers:
  web1:
    host_key: 3q2+7w...=                               # what fob host-key create printed
    audience: https://fob.example.com
roles:
  quark-web1:
    issuer: web1                                       # no claims: the key says which host it is
    allow: [{project: quark, env: [prod], can: read}]
```

The host then logs in, as the owner of the key file:

```sh
fob login --role quark-web1 --issuer web1 --host-key-file /etc/fob/host.key
fob get quark/db/prod
```

A token lasts 5 minutes, and the server refuses one that is made for longer or more than a minute in the future, so keep
the host's clock right. The session lasts 15 minutes. **Whoever can read the key file can log in as the host.** To shut
a host out, remove its issuer and its roles, or replace `host_key`, and restart the servers: that ends its open sessions
as well. The limits on refused logins are those of jobs and pods.

## Sessions without a login

`fob admin token --role developers` prints a session token. It needs the config, the database and the root key, so only
someone who already controls the server can run it. A session lasts an hour unless `--ttl` says otherwise, up to 24
hours. The database is asked about it on every request, so a revoked session ends everywhere at once.

## TLS

Fob ends TLS itself. It accepts only TLS 1.3 with hybrid post-quantum key exchange, and there is no option to allow
less. A proxy in front must pass TCP through. Older clients fail in the handshake.

## API

The secret routes follow Vault's KV v2 API: `/v1/secret/data/PROJECT/SECRET/ENV` and `/v1/secret/metadata/...`, with the
token in `X-Vault-Token` or `Authorization: Bearer`. Values are strings. Nothing else of Vault's API is promised.

`DELETE` on `data` leaves the versions, and `fob rollback` brings the last one back. `DELETE` on `metadata` erases them
all. Both use up a version number, so a write whose `cas` is from before the removal conflicts. Take `cas` from
`latest_version` in the metadata. A `cas` below 0 gets a 400, and a write without one always happens. The numbers of a
preview environment start over when it is deleted and made again.

`GET` and `PUT` on `/v1/fob/projects/PROJECT/shape` read and apply a project's [shape](manifest.md), with the status of
each secret by environment. `POST` on `.../shape/prune` deletes what is retired and no longer read. `GET` and `POST` on
`/v1/fob/projects/PROJECT/environments`, and `DELETE` on `.../environments/NAME`, are for
[preview environments](manifest.md#preview-environments). `GET`, `POST` and `DELETE` on
`/v1/fob/rotations/PROJECT/SECRET/ENV` show, start and abort a [rotation](rotation.md). An old name of a renamed secret reads as the new one, and a
write to it gets a 422. A write that does not
follow the shape gets a 422 that says what to do and never names the secret or repeats the value. **A project with no
shape accepts no values**, so after an upgrade from a release without shapes, run `fob shape apply` for each project. What
was stored before stays readable.

A write can carry `expires_at`, a time in the future as RFC 3339 has it. It is stored in the metadata under that name. For
a secret with `expiry: required`, a write without it is refused, and so is metadata without it.

`POST /v1/fob/check` is `fob check`. It takes `project`, `environment`, the names in `secrets`, and in `deploys` the project
that is deployed if that is another one. For each secret the answer has its status, what is missing, when it expires, and
`unreadable_by`: those of the `workloads` that may not read it. A secret that the caller may not check is `denied`, whether
or not it exists, and one that the shape does not have is `undeclared`. The answer is a 200 also when something is wrong.
It names roles of the server config, to anyone who may check something of the project in that environment.

Every value read is recorded with who read it, at most once a minute for each secret. A value that cannot be recorded is
not returned.

Every server looks once a minute for work that is due: deleting preview environments whose time is up, the daily
comparison of [protected values](manifest.md#the-same-value-in-two-environments), the hourly [backup](recovery.md),
[rotations](rotation.md), and [alerts and the heartbeat](observability.md#messages-about-secrets). No server is in charge. One of them claims each piece
in Postgres for a limited time, and if it dies another does the work when that time is over. A server that was paused for
longer than that can save nothing afterwards.

While Postgres is down the answer is 503 with `Retry-After`, and service returns by itself. `fob` tries again for 30
seconds. When a connection is refused or lost it tries again for 6 seconds, but not a request that could then happen twice.

At SIGTERM the server finishes the requests in progress, for up to 30 seconds.
