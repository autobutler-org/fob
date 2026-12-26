# Running a server

A server keeps nothing. Run as many as you like on one Postgres (17 or newer) with the same config and root key.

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
  pool: 10                         # default; the most connections one server opens, at least 2
proxy_protocol: [10.0.0.0/8]       # default none; load balancers whose PROXY header is believed
root_keys: [/run/fob/root.key]     # a second one only while changing it, see keys.md
root_key_group_readable: false     # default; true for how Kubernetes mounts files with an fsGroup
roles:
  administrators: {people: [sam], accounts: true}
  developers:
    people: [dana]
    allow:
      - {project: "*", env: [dev], can: write}
      - {project: quark, env: [prod], secrets: [db], can: check}
      - {project: "*", shape: add}
  ci-main:
    allow: [{project: quark, shape: full}]
```

The database URL needs `sslmode=verify-full`. One on the same machine can have `sslmode=disable` instead.

## Roles

| `can` | Allows |
| --- | --- |
| `check` | Seeing that a secret exists, its history and its metadata, never a value |
| `read` | `check`, and reading values |
| `write` | `read`, and writing and deleting |

| `shape` | Allows, on the whole project |
| --- | --- |
| `add` | Seeing every declaration in the project's [shape](manifest.md) and adding secrets to it. It takes nothing away |
| `full` | `add`, and changing and retiring secrets. Give it only to what runs on the main branch |

A `shape` rule has only `project` beside it, and it shows and changes no values.

What no rule allows is denied. Environments are listed by name, so a new one starts closed. Roles come only from this
file: someone who can write to the database cannot give themselves one. Restart the servers after changing it.

`people` lists the usernames that hold a role, and a person has everything all their roles allow. `accounts: true`
allows the `fob user` and `fob session` commands. Someone who can reset a password can log in as its owner, so
**`accounts` is worth every role any person holds**.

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
`latest_version` in the metadata.

`GET` and `PUT` on `/v1/fob/projects/PROJECT/shape` read and apply a project's [shape](manifest.md). A write that does not
follow the shape gets a 422 that says what to do and never names the secret or repeats the value. **A project with no
shape accepts no values**, so after an upgrade from a release without shapes, run `fob shape apply` for each project. What
was stored before stays readable.

A write can carry `expires_at`, a time in the future as RFC 3339 has it. It is stored in the metadata under that name. For
a secret with `expiry: required`, a write without it is refused, and so is metadata without it.

While Postgres is down the answer is 503 with `Retry-After`, and service returns by itself. `fob` tries again for 30
seconds.

At SIGTERM the server finishes the requests in progress, for up to 30 seconds.
