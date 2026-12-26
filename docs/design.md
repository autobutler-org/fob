# Design

The design and the research behind it are maintained in the private planning repository, so there is one copy to keep
current:

- [fob/design.md](https://github.com/autobutler-org/quark-project/blob/main/fob/design.md)
- [fob/research.md](https://github.com/autobutler-org/quark-project/blob/main/fob/research.md)

Two decisions shape everything here:

- **The server is stateless.** Any replica can serve any request, and replicas can be added or removed at any time.
  Nothing is kept on local disk or only in memory.
- **Postgres is the only storage backend** and holds all the state.
