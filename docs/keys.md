# Keys

```text
root key       32 random bytes in a file, never in the database
 ├─ session key random; in the store row, encrypted by the root key; authenticates sessions
 ├─ audit key   random; in the store row, encrypted by the root key; authenticates the audit log
 └─ KEK        random, one at a time; in the store row, encrypted by the root key
     ├─ password hashes
     ├─ each project's shape
     ├─ the plan of each rotation: its random ID, its rotator and its settings
     ├─ data key   random, one per secret version; encrypted by the KEK
     │   └─ the version's fields
     └─ each secret's metadata
```

Everything is AES-256-GCM with random nonces. Fob encrypts before it talks to Postgres, so the database, its log and its
backups hold only ciphertext, plus what is not encrypted: names of secrets, projects, environments and people, version
numbers, states, dates (also of when a certificate ends), how many fields a version has, which alerts were sent, the state and dates
of each [rotation](rotation.md), and
[the audit log](audit.md). The length of a ciphertext gives away the length of the values in it.

Each ciphertext is bound to the store, its purpose, project, secret, environment, version and wrapping key. One copied
to any other place does not open. Someone who can edit the database can still do this without being detected:

- delete rows, or put back an old copy of rows that belong together
- make another version of a secret the current one, because a version's state is not authenticated
- change dates and field counts, and delete the counts of failed logins
- change the state and dates of a rotation, so that the old credential is revoked early, or never
- keep an alert from being sent, by changing the record of those that were

A setup code and a session are not stored, only an HMAC of each under the session key. A session's row is authenticated
with the session key and the secret half of its token, which is never stored. Someone who can only write to the database
cannot create a session, change its role or extend it.

```text
recovery keys  two or more age keys with ML-KEM-768 and X25519; their private halves are kept offline
 └─ each backup: the rows and the root key together
```

[recovery.md](recovery.md) is about those. No server ever has their private halves.

## Set up

```sh
export FOB_DATABASE_URL='postgres://fob:...@db.example.com/fob?sslmode=verify-full'
fob migrate
fob keys init --root-key-file root.key
```

The URL must have `sslmode=verify-full`. A database on the same machine can have `sslmode=disable` instead.

`fob keys init` is safe to repeat. Run it again after an upgrade that says the store has no session key or no audit key.

**Back up the root key file away from the database.** Without it nothing can be read, and only a
[Fob backup](recovery.md) and a recovery key can bring it back.

The file must be readable only by its owner. Kubernetes mounts a secret group-readable for a pod with an `fsGroup`;
`--root-key-group-readable`, or `root_key_group_readable: true` in the server config, accepts that. A file everyone can
read is always refused.

## Change the KEK

`fob keys rotate --root-key-file root.key` replaces the KEK and rewraps every data key, all metadata, the shapes, the plans
of rotations and the password hashes in one transaction. Servers keep reading, and writes wait until it finishes. Killing it changes nothing.

## Change the root key

1. `fob keys reroot --root-key-file root.key --new-root-key-file new.key` writes `new.key` and changes nothing else.
2. Give every server both files and restart them one at a time.
3. Run the same command with `--servers-have-both`.
4. Remove the old key from every server. Keep it for as long as you keep database backups made under it. Fob's
   own [backups](recovery.md) have their root key inside.

A server that does not hold the new key cannot read anything after step 3. It recovers once it is given the key.

## Replace the session key

`fob keys new-session-key --root-key-file root.key` ends every session and makes a new key for the next ones. Servers
keep running, and everyone has to log in again. Setup codes that were not used yet stop working: `fob user reset` makes
another.

## The audit key

It is never replaced, because older entries of [the audit log](audit.md) could not be checked without it. Changing the
root key encrypts it again.

## If someone copied the root key and the database

They can read every secret in the copy, and no change of keys takes that back. They also have the audit key: if they can
write to the database as well, they can change the audit log so that it still verifies. Compare it with the copy in the
servers' output. With the session key from the copy they
could also make sessions of their own for as long as that key is in use. In this order:

1. Change the root key, as above.
2. `fob keys rotate`, with the new root key.
3. `fob keys new-session-key`, with the new root key. Before step 1 it would not help: the old root key opens the new
   session key too.
4. `fob user reset` for everyone. The copy has the password hashes, which can be guessed at without any limit.
5. Replace the secrets themselves.
