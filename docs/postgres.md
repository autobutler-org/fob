# Rotating a Postgres credential

Changing the password of a user breaks every client that still has the old one. So the `postgres` rotator alternates between
two login roles, which make their tables for a third role. While one is in use, the other gets a new password. Both work
until the grace period ends, and then the old one is disabled.

The Postgres server has to be version 16 or newer. Before that, a role that may change these two may change every other one.

**Fob never rotates the credential of its own database.** It refuses one that holds a Fob store, and `fob doctor --config`
says so too. Change that one by hand.

## Set up the roles

Connect with `psql` to the database of the application, as an administrator, such as `doadmin` on DigitalOcean:

```sql
CREATE ROLE quark_owner NOLOGIN;                       -- owns everything the application makes
CREATE ROLE quark_a LOGIN IN ROLE quark_owner;
CREATE ROLE quark_b NOLOGIN IN ROLE quark_owner;       -- Fob turns it on when it is its turn
ALTER ROLE quark_a SET role = quark_owner;             -- so that each works as the owner once it is logged in
ALTER ROLE quark_b SET role = quark_owner;
GRANT CREATE ON DATABASE quark TO quark_owner;
GRANT CREATE, USAGE ON SCHEMA public TO quark_owner;

CREATE ROLE fob_rotator LOGIN CREATEROLE;              -- what Fob changes the other two with
GRANT quark_a, quark_b TO fob_rotator WITH ADMIN OPTION;
```

Then give two of them a password. `\password` asks for it and sends only a hash, so that it is in no history and no log:

```text
\password quark_a
\password fob_rotator
```

If the application has tables already, give them to the common owner, or the new roles cannot use them. `quark` is the role that
owns them now. The administrator has to be a member of both, and the first line keeps the application working until it logs in as
`quark_a`:

```text
GRANT quark_owner TO quark;
GRANT quark, quark_owner TO CURRENT_USER;
REASSIGN OWNED BY quark TO quark_owner;
```

What it makes until then belongs to `quark`. So run the last line again once it uses `quark_a`, and then `DROP ROLE quark`.

`fob_rotator` can take any role that it was given `WITH ADMIN OPTION`, and make new ones. Give it to Fob only, and use one for each
database server.

## Set up Fob

Declare the secret with a field `url`. The fields `username` and `password` are optional, and are kept the same as those in the
URL. **The user changes with each rotation**, so an application has to read the whole URL, or both fields. The credential
of `fob_rotator` goes into a project that only operators can read:

```yaml
# fob.yaml of the application
secrets:
  db:
    owner: platform team
    rotate: 30d
    fields: {url: url, username: string, password: string}
```

```yaml
# fob.yaml of the project infra
secrets:
  postgres-admin:
    owner: platform team
    fields: {url: url, ca: pem}   # ca only if the certificate is from a private authority
```

```yaml
# server config
rotators:
  quark/db/prod: {with: postgres, admin: infra/postgres-admin/prod, roles: [quark_a, quark_b], grace: 24h}
```

Store both, with the URL of `quark_a` in `quark/db/prod`. Then restart the servers and check the setup:

```sh
fob set --json infra/postgres-admin/prod < admin.json   # {"url": "postgres://fob_rotator:...@HOST:5432/quark", "ca": "-----BEGIN..."}
fob set --json quark/db/prod < db.json                  # {"url": "postgres://quark_a:...@HOST:5432/quark", "username": "quark_a", "password": "..."}
fob doctor --config /etc/fob/config.yaml
```

Delete the two files afterwards. If a privilege is missing, `fob doctor` prints the exact `GRANT` for it.

- **Fob always checks the certificate**, as with `sslmode=verify-full`, even if the URL asks for less. The one exception is
  `sslmode=disable` for a server on the same machine. A path in `sslrootcert` is one on the application's machine, so Fob uses the
  field `ca` instead, or the authorities of its own system.
- The servers of Fob connect to the hosts in both URLs, and to the database of the application in both cases. Both have to lead to
  the same Postgres server, and the current URL has to work when a rotation begins. Parameters that only a driver knows, such as
  Prisma's `schema`, are left alone.
- Connect to Postgres itself, not to a pool that belongs to one user, such as the connection pools of DigitalOcean.

## What happens

The [states](rotation.md#what-happens) are those of every rotation:

1. Fob makes a password and saves it, before Postgres hears of it. If a server dies after that, another one sets the same
   password again.
2. It sets the password on the idle role. Only a SCRAM verifier is sent, so the password is in no log of Postgres.
3. It logs in with the new URL and checks that it becomes the common owner. Then the new version is the current one.
4. Once a backup has the new version and the grace period is over, it logs in again, and disables the old role: `NOLOGIN`,
   and no password.

**A role that still has sessions is not disabled.** The webhook gets a message with the owner at once and then every day, `fob
rotate --status` says it too, and `fob rotate --abort` can still go back. Restart whatever has the old URL, and the rotation goes
on within the hour. This finds them:

```sql
SELECT application_name, client_addr, backend_start FROM pg_stat_activity WHERE usename IN ('quark_a', 'quark_b');
```

Fob sees the sessions of the server that it connects to. Those on a read replica do not count. After an abort, the new role is
disabled in the same way: once `grace` is over and its sessions are gone.

## Try it on a DigitalOcean managed database

A managed database has no superuser, so try the setup once on a small one before you rely on it. Use Fob with `development: true` on
your own machine, or a test installation.

1. Create a managed Postgres of the smallest size, version 16 or newer, and add your address to its trusted sources. Download its
   CA certificate as `ca.crt`.
2. As `doadmin`, `CREATE DATABASE quark;`, connect to it, and set up the roles as above:
   `psql "host=HOST port=25060 user=doadmin dbname=quark sslmode=verify-full sslrootcert=ca.crt"`
3. Set up Fob as above with `grace: 1h` and port 25060. After `read -rs ADMIN_URL && export ADMIN_URL`,
   `jq -n --rawfile ca ca.crt '{url: env.ADMIN_URL, ca: $ca}'` makes the JSON with the certificate. `fob doctor --config` has to be content with the roles.
4. In a second `psql`, log in with the URL of `quark_a`, make a table, and stay connected.
5. `fob rotate quark/db/prod`, and watch `fob rotate --status quark/db/prod`. Within some minutes it is `draining`, and `fob get
   quark/db/prod#url` has `quark_b`. Log in with that one, and use and drop the table.
6. After the hour, the status says that something is still connected. Leave the second `psql`. The next try ends the rotation, and
   `quark_a` can no longer log in.
7. Rotate once more, to see it go back to `quark_a`. Then delete the database.
