# Backups and recovery

A Fob backup has everything that is needed to start again: the database's rows and the root key, in one file. The file is
encrypted to your **recovery keys**, so whoever steals it learns only its size and date.

**A backup together with one recovery key opens everything.** Keep the two apart.

These backups are for losing the database, the root key or the provider. For ordinary failures use Postgres's own
point-in-time recovery as well: it loses less, but it does not have the root key.

## Set up

1. Make at least two recovery keys. This needs no server and no network, so do it on a machine you trust:

   ```sh
   fob keys recovery
   ```

   It prints a public and a private half, once. Print both lines or write them to offline media, and keep each key in a
   different place. Any one of them can restore, so one lost key is no harm.

2. Put the public halves in the server config, with a bucket in S3-compatible storage:

   ```yaml
   recovery_recipients: [age1pq1..., age1pq1...]
   backup:
     bucket:
       endpoint: https://nyc3.digitaloceanspaces.com   # without the bucket's name
       name: example-fob-backup
       region: us-east-1                               # default
       secret: fob/backup/main                         # the credentials, in Fob itself
   ```

3. Store the bucket's credentials in the secret you named. Its project needs a `fob.yaml` that declares them:

   ```yaml
   version: 1
   project: fob
   environments: {main: {protected: true}}
   secrets:
     backup:
       fields: {access_key_id: string, secret_access_key: string}
   ```

   ```sh
   fob shape apply
   fob set fob/backup/main#access_key_id       # each asks for its value
   fob set fob/backup/main#secret_access_key
   ```

   Give the credentials the right to write to this one bucket and nothing else.

4. Restart the servers, then check:

   ```sh
   fob doctor --config /etc/fob/config.yaml
   fob backup --config /etc/fob/config.yaml
   ```

A server does not start with fewer than two recovery keys, or with a classical age key (`age1...` without `pq`), which a
quantum computer could break. `development: true` in the config allows both, for a server with no real secrets.

Turn on versioning in the bucket, so that a stolen credential cannot replace old backups, and a lifecycle rule that deletes
old ones: Fob never deletes any. Keep a second copy with another provider.

## What the servers do

Every hour one of the servers takes a backup and uploads it as `fob-TIME-RANDOM.age`. Postgres hands out a lease, so there is
one backup however many servers run. If that server dies, another tries within half an hour. After a failure the next try is in
five minutes, and the log says `the backup failed`.

A backup is one moment of the store: the other servers go on writing, and nothing in the file is half done. A migration
waits until the rows are copied. The encrypted file is on local disk, without a name, until it is uploaded, so the
servers' temporary directory (`TMPDIR`) needs room for it. One file can have up to 5 GB.

**Alert when `fob.backup.last_success` is more than two hours old**, see [observability.md](observability.md).

`fob backup` makes one at once, for example before an upgrade. `fob backup --output backup.age` writes a file and
uploads nothing. Both leave an entry in the audit log; the hourly ones do not.

## Restore

[from-nothing.md](from-nothing.md) has the whole way back on a new machine. These are the steps in general.

You need the backup file, one recovery key, an **empty** Postgres database, and a `fob` that is not older than the one that made
the backup. There must be no server running on the new database, and `fob migrate` must not have run on it.

1. **Stop every server on the old store**, if any still runs.
2. Fetch the newest backup from the bucket with any S3 client. Take it from a place you trust: whoever knows the public
   keys can make a file that opens.
3. Write the private half of a recovery key, the line that starts with `AGE-SECRET-KEY-PQ-1`, to a file.
4. Restore:

   ```sh
   umask 077
   export FOB_DATABASE_URL='postgres://fob:...@db.example.com/fob?sslmode=verify-full'
   fob restore --identity recovery.txt --root-key-file root.key fob-20261226T120000Z-k3v9qp2m.age
   ```

   It creates the schema that the backup had, loads the rows, and applies later migrations, in one transaction. If it fails,
   the database is still empty and you can try again.
5. If the servers have a database role of their own, run `fob migrate --server-role fob_server`.
6. Give the servers the new `root.key` and the database's URL, and start them. Check with
   `fob doctor --config /etc/fob/config.yaml` and `fob audit --verify`.
7. Delete the recovery key from the machine. If anyone else could have read it, make another, replace it in the config, and
   delete the backups that it opens.
8. When nothing runs on the old store any more, end the pause of rotation: `fob rotate --resume`.

What is different afterwards:

- **No old session works.** Everyone logs in again, with the password they had at the time of the backup. Setup codes
  that were not used yet stop working: `fob user reset` makes another. Counts of failed logins start again.
- **Rotation is paused** until `fob rotate --resume`, so that the copy cannot replace credentials that the original store
  still uses. This release has no rotation yet; the pause is for the release that does.
- What was written after the backup is gone. That includes a disabled account or a changed password, so do those again.
- The audit log ends at the backup and goes on from there. New entries use numbers again that lost entries had: tell them
  apart by their time when you compare with [the copy](audit.md#the-copy).

**Practice this every three months**, into a throwaway database, with each recovery key in turn.

## Without Fob

The file is a standard [age](https://age-encryption.org) file, version 1.3 or later of the tool, with a zip inside:

```sh
age --decrypt --identity recovery.txt --output backup.zip fob-20261226T120000Z-k3v9qp2m.age
unzip backup.zip
```

| File | Content |
| --- | --- |
| `manifest.json` | The version of the format and of the schema, and when the backup was taken |
| `root.key` | The root key file, as in `root_keys` |
| `tables/NAME.copy` | The rows of a table, as Postgres's `COPY ... WITH (HEADER)` writes them |

Names, dates and the audit log are plain text there. Values are still encrypted, under the root key beside them:
[keys.md](keys.md) and `internal/envelope` say how. Sessions, failed logins, leases and the list of servers are left out.

## Replace a recovery key

Make another with `fob keys recovery`, replace it in `recovery_recipients`, and restart the servers. Backups made before that
still open with the old keys, so keep those as long as you keep the backups. If someone has an old key and may have a
backup as well, treat it as [a copy of the root key and the database](keys.md#if-someone-copied-the-root-key-and-the-database).
