# Design

The design and the research behind it are maintained in the private planning repository, so there is one copy to keep
current:

- [fob/design.md](https://github.com/autobutler-org/quark-project/blob/main/fob/design.md)
- [fob/research.md](https://github.com/autobutler-org/quark-project/blob/main/fob/research.md)

Two decisions shape everything here:

- **The server is stateless.** Any replica can serve any request, and replicas can be added or removed at any time.
  It keeps nothing on local disk: the encrypted file of a [backup](recovery.md) is there only while it is uploaded. In
  memory it keeps only what any other replica can get for itself, such as the public keys of issuers and the last answer
  of the health check. Limits that must hold over all replicas, such as those on failed logins, are counted in Postgres.
  How many passwords are hashed at a time is a limit of each replica.
- **Postgres is the only storage backend** and holds all the state. It is not trusted with plaintext: values are encrypted
  before they reach it, under a root key that is in a file and never in the database. See [keys.md](keys.md).
