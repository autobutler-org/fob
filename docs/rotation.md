# Rotation

`rotate` in [`fob.yaml`](manifest.md) says how old a value may get, and the server config says who replaces it:

```yaml
rotators:
  quark/session-key/prod: {with: random, grace: 24h}
  quark/db/prod: {with: postgres, admin: infra/postgres-admin/prod, roles: [quark_a, quark_b]}
  quark/uploads/prod: {with: digitalocean-spaces, token: fob/digitalocean/main, region: nyc3, buckets: {example-uploads: readwrite}}
  quark/payments/prod: {with: external}
```

| `with` | Who replaces the value |
| --- | --- |
| `random` | The servers write a new random value. For keys that only your own services check, such as one that signs sessions |
| `postgres` | The servers alternate between two login roles of a Postgres server, see [postgres.md](postgres.md) |
| `digitalocean-spaces` | The servers make a new access key for DigitalOcean Spaces and delete the old one, see [below](#access-keys-for-digitalocean-spaces) |
| `external` | A workflow or a person, see [below](#an-external-rotation). The servers only tell you when it is late |

A secret with no rotator is treated like an `external` one. Restart the servers after changing the config, and check it with
`fob doctor --config`. A renamed secret needs its new name there.

| Setting of `random` | |
| --- | --- |
| `grace` | How long the old value stays valid, in hours or days. Default `24h` |
| `length` | Number of characters, up to 4096. Default 43 |
| `alphabet` | The characters to choose from. Default letters and digits |

| Setting of `postgres` | |
| --- | --- |
| `grace` | As above |
| `admin` | The secret in Fob that has the URL of a role which may change the two roles, as `PROJECT/SECRET/ENV` |
| `roles` | The two login roles |

A random value must have at least 128 random bits, and is for a secret with one field of type `string`.

Whatever the rotator, the secret needs a value to begin with, and no `expiry: required`. Nothing is rotated in preview environments. The servers need a [backup bucket](recovery.md#set-up), unless
the config says `development: true`: an old credential is given up only once a backup has the new one.

## What happens

When a value is older than `rotate`, or someone runs `fob rotate`, one of the servers takes the rotation through these
states. Each is saved before the next step begins, so if that server dies, another goes on where it stopped.

| State | Current version | What comes next |
| --- | --- | --- |
| `planned` | old | Make the new credential |
| `created` | old | Try the new credential |
| `verified` | old | Make its version the current one |
| `published` | new | Wait for a backup that has it. They are taken hourly |
| `draining` | new | Wait for `grace` to pass, try the new credential again, then revoke the old one |
| `done` | new | |
| `failed` | old | Remove the new credential |

- **The settings are those of the beginning.** A change of the config counts from the next rotation on.
- **Something that fails is tried again**, after a minute at first and after an hour at most. If that goes on for a day before
  the new version is published, the rotation fails, the old version stays, and the [webhook](observability.md#messages-about-secrets)
  gets a message with the owner. The next try is a day later. After publishing, it is tried until it works, with a message a day.
- **A credential that is in use is not revoked**, where Fob can tell: for `postgres` that is a role with open sessions. The webhook
  gets a message at once and then every day, and it can still be aborted.
- **One rotation at a time** for each secret in each environment. Until it is over, the value cannot be written or deleted, and
  the secret cannot be renamed or pruned.
- For 30 days after the end, a server looks once a day for credentials that the rotation left behind, and removes them.

## Services need both versions

Until the rotation is `done`, some services have the old value and some the new one. Reading without a number gives
the new one, and each can be read by its number:

```sh
fob history quark/session-key/prod
fob get quark/session-key/prod --version 4
```

A service that only sends the value has to read it again within `grace`: restart it, or let it ask Fob. A service that checks what
others send has to accept both versions for that long, and sign with the new one.

A `random` value is known only to Fob and to your services, so there is nobody to revoke it with. When the rotation is `done`, its
version is marked `revoked`, and **your services must stop accepting it**. It can still be read by its number.

## Access keys for DigitalOcean Spaces

The secret has the two halves of one key, in these fields and no other. They are always read together, from one version:

```yaml
# fob.yaml
secrets:
  uploads:
    owner: platform team
    rotate: 30d
    fields: {access_key_id: string, secret_access_key: string}
```

| Setting of `digitalocean-spaces` | |
| --- | --- |
| `token` | The `PROJECT/SECRET/ENV` in Fob that has the DigitalOcean token, in the field `value` |
| `region` | Where the buckets are, such as `nyc3`. One key is for buckets in one region |
| `buckets` | What a key may do in each bucket: `read` or `readwrite` |
| `full_access` | `true`, in place of `buckets`, for a key that can do everything in every bucket of the account |
| `grace` | How long the old key stays valid, in hours or days. Default `24h` |

1. Make a personal access token at DigitalOcean with custom scopes, and no more than these:

   | Scope | For |
   | --- | --- |
   | `spaces_key:create_credentials` | Making a key and seeing its secret half |
   | `spaces_key:read` | Finding keys that a rotation left behind |
   | `spaces_key:delete` | Deleting the old key |
   | `spaces:read`, `regions:read`, `sizes:read`, `actions:read` | Nothing here, but DigitalOcean demands them with the others |

   **This token can make a key for every bucket of the account, and delete every key.** There are no scopes for one bucket. So keep
   it in a project of its own, where no application's role can read it.
2. Store it, with the date on which it ends, so that Fob warns before: `fob set fob/digitalocean/main --expires 2027-03-01`.
3. Store a key that works now in the secret itself, one that nothing else uses: **the first rotation deletes it.**
4. Restart the servers with the new config, and check with `fob doctor --config`, which looks for the token but does not try it. The
   servers must reach `api.digitalocean.com` and `REGION.digitaloceanspaces.com` on port 443. Then try it: `fob rotate quark/uploads/prod`.

A new key is called `fob-` and a random ID that belongs to the rotation. Fob deletes keys with exactly that name, and the key of the
version that it replaces. It never deletes any other.

- **What is tried:** the new key asks for each bucket, or for the list of all with `full_access`. It writes nothing, so a missing right
  to write is not noticed. A new key takes a moment to work: it gets 20 seconds, and then the next try.
- **A bucket policy** (`PutBucketPolicy`) and a key for single buckets exclude each other at DigitalOcean. Such a bucket needs
  `full_access`.
- **The bucket of Fob's own backups** can have this too: its secret has the same fields. If the new key cannot write there, no backup
  is made and the old key stays.
- Without a token that works, the log has the `error_type` `rotator_token`. After the token was renamed or moved, a rotation in progress still
  looks for it at the old place.

## By hand

```sh
fob rotate quark/session-key/prod             # start now, without waiting until it is due
fob rotate --status quark/session-key/prod
fob rotate --abort quark/session-key/prod
```

Starting and aborting need `write`, and `--status` needs `check`. `--abort` makes the old version current again and removes the new
credential. If services could already get the new one, it works for another `grace`, so that they can read the old one again. Once the old one is being revoked there is nothing to go back to, and it is refused. After an abort the schedule
waits for a day.

After a [restore](recovery.md) nothing is rotated until someone runs `fob rotate --resume --config /etc/fob/config.yaml` where
the server runs.

## An external rotation

For a credential of another service, write a scheduled workflow that makes a new one and stores it with `fob set`. Declare how
old it may get, with some room, so that you hear about a run that did not happen:

```yaml
# fob.yaml: the workflow runs every month
secrets:
  payments:
    owner: platform team
    rotate: 40d
    fields: {id: string, key: string}
```

When the value is older than that, `fob status` shows it as `stale`, and the webhook gets a message every day. A new version
from the workflow ends both.

Give the workflow a role that can write this one secret. A GitHub environment of its own keeps other jobs out:

```yaml
# server config
rotators:
  quark/payments/prod: {with: external}
roles:
  quark-rotate-payments:
    issuer: github
    claims: {repository_id: "123456", environment: rotate-payments, ref: refs/heads/main, event_name: [schedule, workflow_dispatch]}
    allow: [{project: quark, env: [prod], secrets: [payments], can: write}]
```

```yaml
# .github/workflows/rotate-payments.yml
on:
  schedule: [{cron: "17 4 1 * *"}]
  workflow_dispatch:
permissions: {id-token: write, contents: read}
concurrency: {group: rotate-payments}   # never two at a time
jobs:
  rotate:
    runs-on: ubuntu-latest
    environment: rotate-payments
    env: {FOB_SERVER: https://fob.example.com}
    steps:
      - uses: actions/checkout@v6
      # install fob here
      - run: fob login --role quark-rotate-payments
      - run: ./scripts/rotate-payments.sh
```

The script can be killed anywhere, and the next run has to put that right. This order does so without keeping any
state. `payments` stands for the service's own command or API:

```sh
#!/usr/bin/env bash
set -euo pipefail
secret=quark/payments/prod

# 1. Fob has the key that counts. Revoke every other one that this workflow made: the one
#    before it, whose grace period was the time since the last run, and any that a run
#    left behind when it died.
current="$(fob get "$secret#id")"
payments keys list --label fob-rotation | while read -r id; do
  if [ "$id" != "$current" ]; then payments keys revoke "$id"; fi
done

# 2. Make a new key, and keep it out of the log.
new="$(payments keys create --label fob-rotation --json)"   # {"id": "...", "key": "..."}
echo "::add-mask::$(jq -r .key <<<"$new")"

# 3. Use it for real before anyone depends on it.
PAYMENTS_KEY="$(jq -r .key <<<"$new")" payments account show >/dev/null

# 4. Only now store it. The old key works until the next run.
jq '{id, key}' <<<"$new" | fob set --json "$secret"
```

- **Never revoke the old key in the run that replaces it.** Services still use it, and no backup has the new one yet.
- Before you run it again by hand, make sure that every service has the new key: step 1 revokes the one before.
- The first key was made by hand, without the label. Revoke it yourself after the first run.
- Never put a value into an argument. `fob set` reads it from standard input.
- If the service tells when a key ends, add `--expires`, and Fob warns before that date too.
- GitHub turns off the schedule of a public repository after 60 days without activity. The message about the overdue value
  is how you notice.
