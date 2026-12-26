package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// rootKeyFlags defines the flags that name the store's root key and returns
// what loads a key file under them.
func rootKeyFlags(fs *flag.FlagSet) (path *string, load func(string) (envelope.RootKey, error)) {
	path = fs.String("root-key-file", "", "the store's root key `file`: 32 random bytes that only its owner can read (required)")
	group := fs.Bool("root-key-group-readable", false, "accept a root key file its group can read, as Kubernetes mounts a secret for a pod with an fsGroup")
	return path, func(p string) (envelope.RootKey, error) { return envelope.LoadRootKey(p, *group) }
}

func keysInitCommand() command {
	const name = "keys init"
	return command{
		name:    name,
		summary: "Create the store, and its root key if there is none yet.",
		about: `Create the store in a migrated database. If the root key file does not exist, a
new random key is written to it first.

Back the root key file up away from the database. Without it, nothing in the
store can ever be read. Repeating this command is safe.`,
		env: databaseEnv,
		setup: func(fs *flag.FlagSet) runner {
			path, load := rootKeyFlags(fs)
			return func(ctx context.Context, _ []string, s streams) int {
				if *path == "" {
					return usageError(s, name, "missing --root-key-file")
				}
				return withDatabase(ctx, s, name, func(pool *pgxpool.Pool) error {
					root, err := load(*path)
					generated := errors.Is(err, os.ErrNotExist)
					if generated {
						// Written before the database, so a crash can leave an
						// unused key but never a store whose key is lost.
						root, err = envelope.CreateRootKey(*path)
					}
					if err != nil {
						return err
					}
					created, err := store.Init(ctx, pool, root)
					if generated && errors.Is(err, store.ErrWrongRootKey) {
						// The store is under another key, so this one opens nothing.
						return errors.Join(err, os.Remove(*path))
					}
					if err != nil {
						return err
					}
					if generated {
						fmt.Fprintf(s.out, "Wrote a new root key to %s. Back it up away from the database.\n", *path)
					}
					if created {
						fmt.Fprintln(s.out, "Created the store.")
					} else {
						fmt.Fprintln(s.out, "The store already exists under this root key. Nothing to do.")
					}
					return nil
				})
			}
		},
	}
}

func keysRotateCommand() command {
	const name = "keys rotate"
	return command{
		name:    name,
		summary: "Replace the key-encryption key and rewrap everything under it.",
		about: `Replace the key-encryption key, and re-encrypt every data key and all metadata
under the new one, in one transaction. Servers keep reading while it runs, and
their writes wait for it.

This does not help once someone has copied both the root key and the database.
Replace the secrets themselves in that case.`,
		env: databaseEnv,
		setup: func(fs *flag.FlagSet) runner {
			path, load := rootKeyFlags(fs)
			return func(ctx context.Context, _ []string, s streams) int {
				if *path == "" {
					return usageError(s, name, "missing --root-key-file")
				}
				return withDatabase(ctx, s, name, func(pool *pgxpool.Pool) error {
					root, err := load(*path)
					if err != nil {
						return err
					}
					st, err := store.Open(ctx, pool, root)
					if err != nil {
						return err
					}
					var versions int
					err = st.Do(ctx, store.Operator("key.rotate"), func(st *store.Store) (err error) {
						versions, err = st.RotateKEK(ctx)
						return err
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(s.out, "Replaced the key-encryption key and rewrapped %d versions.\n", versions)
					return nil
				})
			}
		},
	}
}

func keysNewSessionKeyCommand() command {
	const name = "keys new-session-key"
	return command{
		name:    name,
		summary: "End every session and replace the key that authenticates them.",
		about: `End every session and replace the key that authenticates them. Do this when
someone may have copied the root key and the database: with both, they can make
sessions of their own. Change the root key first, with 'fob keys reroot', or
they can read the new session key as well.

Servers keep running, and everyone has to log in again. Setup codes that were not
used yet stop working.`,
		env: databaseEnv,
		setup: func(fs *flag.FlagSet) runner {
			path, load := rootKeyFlags(fs)
			return func(ctx context.Context, _ []string, s streams) int {
				if *path == "" {
					return usageError(s, name, "missing --root-key-file")
				}
				return withDatabase(ctx, s, name, func(pool *pgxpool.Pool) error {
					root, err := load(*path)
					if err != nil {
						return err
					}
					st, err := store.Open(ctx, pool, root)
					if err != nil {
						return err
					}
					var ended int64
					err = st.Do(ctx, store.Operator("key.new-session-key"), func(st *store.Store) (err error) {
						ended, err = st.ReplaceSessionKey(ctx)
						return err
					})
					if err != nil {
						return err
					}
					fmt.Fprintf(s.out, "Replaced the session key and ended %d sessions.\n", ended)
					return nil
				})
			}
		},
	}
}

func keysRerootCommand() command {
	const name = "keys reroot"
	return command{
		name:    name,
		summary: "Put the store under a new root key.",
		about: `Change the root key while servers keep running:

  1. Run this command. If the new root key file does not exist, it is written
     and nothing else happens.
  2. Give every server both root key files and restart them one at a time.
  3. Run this command again with --servers-have-both. The store changes over.
  4. Remove the old root key from every server. Keep it as long as you keep
     backups made under it.

A server that lacks the new key cannot read anything after step 3. Repeating a
step is safe.`,
		env: databaseEnv,
		setup: func(fs *flag.FlagSet) runner {
			path, load := rootKeyFlags(fs)
			newPath := fs.String("new-root-key-file", "", "the new root key `file` (required)")
			ready := fs.Bool("servers-have-both", false, "confirm that every running server holds both root keys")
			return func(ctx context.Context, _ []string, s streams) int {
				if *path == "" {
					return usageError(s, name, "missing --root-key-file")
				}
				if *newPath == "" {
					return usageError(s, name, "missing --new-root-key-file")
				}
				return withDatabase(ctx, s, name, func(pool *pgxpool.Pool) error {
					oldRoot, err := load(*path)
					if err != nil {
						return err
					}
					newRoot, err := load(*newPath)
					if errors.Is(err, os.ErrNotExist) {
						if *ready {
							return fmt.Errorf("there is no key at %s, so no server can hold it yet: run this without --servers-have-both first", *newPath)
						}
						if newRoot, err = envelope.CreateRootKey(*newPath); err == nil {
							fmt.Fprintf(s.out, "Wrote a new root key to %s. Back it up away from the database.\n", *newPath)
						}
					}
					if err != nil {
						return err
					}
					st, err := store.Open(ctx, pool, oldRoot, newRoot)
					if err != nil {
						return err
					}
					if !*ready {
						fmt.Fprintf(s.out, "The store is unchanged. Give every server both root keys and restart them, then run this again with --servers-have-both.\n")
						return nil
					}
					var changed bool
					err = st.Do(ctx, store.Operator("key.reroot"), func(st *store.Store) (err error) {
						changed, err = st.Reroot(ctx, newRoot.ID)
						return err
					})
					if err != nil {
						return err
					}
					if changed {
						fmt.Fprintln(s.out, "The store is under the new root key. Remove the old one from every server.")
					} else {
						fmt.Fprintln(s.out, "The store was already under the new root key. Nothing to do.")
					}
					return nil
				})
			}
		},
	}
}
