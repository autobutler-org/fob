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
  pool: 10                         # default; the most connections one server opens
root_keys: [/run/fob/root.key]     # a second one only while changing it, see keys.md
root_key_group_readable: false     # default; true for how Kubernetes mounts files with an fsGroup
roles:
  developers:
    allow:
      - {project: "*", env: [dev], can: write}
      - {project: quark, env: [prod], secrets: [db], can: check}
```

The database URL needs `sslmode=verify-full`. One on the same machine can have `sslmode=disable` instead.

## Roles

| `can` | Allows |
| --- | --- |
| `check` | Seeing that a secret exists, its history and its metadata, never a value |
| `read` | `check`, and reading values |
| `write` | `read`, and writing and deleting |

What no rule allows is denied. Environments are listed by name, so a new one starts closed. Roles come only from this
file: someone who can write to the database cannot give themselves one. Restart the servers after changing it.

Someone who may not see a secret gets the same answer whether or not it exists.

## Logging in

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

While Postgres is down the answer is 503 with `Retry-After`, and service returns by itself. `fob` tries again for 30
seconds.

At SIGTERM the server finishes the requests in progress, for up to 30 seconds.
