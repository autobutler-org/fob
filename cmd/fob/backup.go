package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"filippo.io/age"
	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/config"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func backupCommand() command {
	const name = "backup"
	return command{
		name:    name,
		summary: "Back up the whole store now, from where the server runs.",
		about: `Make a backup and upload it to the bucket in the server config, as the servers do
every hour. It has the database and the root key, encrypted to the recovery keys
in the config, so only someone with one of those can open it. It uses the
database and the root key directly.

With --output, write it to a new file and upload nothing.

docs/recovery.md says how to set up backups and how to restore one.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			output := fs.String("output", "", "write the backup to this new `file` in place of the bucket")
			return func(ctx context.Context, _ []string, s streams) int {
				return withStore(ctx, s, name, *path, func(cfg config.Config, st *store.Store) error {
					recipients, err := cfg.Recipients()
					if err != nil {
						return err
					}
					record := func(ctx context.Context) error { return st.Record(ctx, store.Operator("backup.create")) }
					if *output != "" {
						taken, err := writeBackup(ctx, st, recipients, *output, record)
						if err != nil {
							return err
						}
						fmt.Fprintf(s.out, "Wrote the backup of %s to %s.\n", taken.UTC().Format(time.RFC3339), *output)
						return nil
					}
					bucket, ok := cfg.Backup.Destination()
					if !ok {
						return errors.New("the server config has no bucket: set backup.bucket in it, or pass --output to write a file")
					}
					done, err := backup.Upload(ctx, st, recipients, bucket, record, func(context.Context, time.Duration, bool) {})
					if err != nil {
						return err
					}
					if err := st.RecordBackup(ctx, done.Taken); err != nil {
						return err
					}
					fmt.Fprintf(s.out, "Uploaded the backup of %s as %s, %d bytes.\n", done.Taken.UTC().Format(time.RFC3339), done.Name, done.Size)
					return nil
				})
			}
		},
	}
}

// writeBackup leaves no file behind when it fails.
func writeBackup(ctx context.Context, st *store.Store, recipients []age.Recipient, path string, record func(context.Context) error) (taken time.Time, err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return time.Time{}, fmt.Errorf("%s exists already: use another name", path)
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("create the backup file: %w", err)
	}
	taken, err = backup.Write(ctx, st, recipients, f)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = record(ctx)
	}
	if err != nil {
		return time.Time{}, errors.Join(err, os.Remove(path))
	}
	return taken, nil
}

func restoreCommand() command {
	const name = "restore"
	return command{
		name: name, args: "<file>",
		summary: "Restore a backup into an empty database.",
		about: `Load a backup file into an empty database, write out its root key, and bring the
schema up to this release. It needs the file, one recovery key and the database,
and no server and no other network access. Do not run 'fob migrate' first. If it
fails, the database is still empty.

Everyone has to log in again afterwards, and rotation is paused until
'fob rotate --resume'. docs/recovery.md is the whole guide.`,
		env: databaseEnv,
		setup: func(fs *flag.FlagSet) runner {
			identity := fs.String("identity", "", "the `file` with a recovery key, as 'fob keys recovery' printed it (required)")
			rootKey := fs.String("root-key-file", "", "the new `file` to write the store's root key to (required)")
			return func(ctx context.Context, args []string, s streams) int {
				if *identity == "" {
					return usageError(s, name, "missing --identity")
				}
				if *rootKey == "" {
					return usageError(s, name, "missing --root-key-file")
				}
				return withDatabase(ctx, s, name, func(pool *pgxpool.Pool) error {
					identities, err := readIdentities(*identity)
					if err != nil {
						return err
					}
					f, err := os.Open(args[0])
					if err != nil {
						return fmt.Errorf("open the backup: %w", err)
					}
					defer f.Close()
					info, err := f.Stat()
					if err != nil {
						return fmt.Errorf("open the backup: %w", err)
					}
					taken, err := backup.Restore(ctx, pool, identities, f, info.Size(), *rootKey)
					if err != nil {
						return err
					}
					fmt.Fprintf(s.out, `Restored the backup of %s. The root key is in %s.

Rotation is paused. Once no other server runs on the original store, run
'fob rotate --resume'. If the servers have a database role of their own, run
'fob migrate --server-role ROLE' before you start them.
`, taken.UTC().Format(time.RFC3339), *rootKey)
					return nil
				})
			}
		},
	}
}

func readIdentities(path string) ([]age.Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open the recovery key: %w", err)
	}
	defer f.Close()
	identities, err := age.ParseIdentities(f)
	if err != nil {
		// The error of age is left out, because it can quote the key.
		return nil, fmt.Errorf("%s does not hold a recovery key: it needs the line that starts with AGE-SECRET-KEY-, so check that you copied all of it", path)
	}
	return identities, nil
}

func rotateCommand() command {
	const name = "rotate"
	return command{
		name:    name,
		summary: "End the pause of rotation after a restore.",
		about: `A restored store does not rotate credentials, so that it cannot replace those that
the original store still uses. With --resume, end that pause, once no server
runs on the original any more. It uses the database and the root key directly.

This release does not rotate anything by itself yet.`,
		setup: func(fs *flag.FlagSet) runner {
			path := configFlag(fs)
			resume := fs.Bool("resume", false, "let the servers rotate again (required)")
			return func(ctx context.Context, _ []string, s streams) int {
				if !*resume {
					return usageError(s, name, "missing --resume")
				}
				return withStore(ctx, s, name, *path, func(_ config.Config, st *store.Store) error {
					var paused bool
					err := st.Do(ctx, store.Operator("rotation.resume"), func(st *store.Store) (err error) {
						paused, err = st.ResumeRotation(ctx)
						return err
					})
					if err != nil {
						return err
					}
					if paused {
						fmt.Fprintln(s.out, "Rotation is no longer paused.")
					} else {
						fmt.Fprintln(s.out, "Rotation was not paused. Nothing to do.")
					}
					return nil
				})
			}
		},
	}
}

func keysRecoveryCommand() command {
	const name = "keys recovery"
	return command{
		name:    name,
		summary: "Create a recovery key, which can restore a backup.",
		about: `Create an age key pair with ML-KEM-768 and X25519, and print it once. Fob keeps no
copy. The public half goes into recovery_recipients in the server config. The
private half opens every backup made after that, so keep it offline, and away
from the backups.

Make at least two, each printed on its own, and keep them in different places:
any one of them can restore. It needs no server, database or network.`,
		setup: func(*flag.FlagSet) runner {
			return func(_ context.Context, _ []string, s streams) int {
				public, private, err := backup.NewRecoveryKey()
				if err != nil {
					return fail(s, name, err)
				}
				fmt.Fprintf(s.out, "# public key: %s\n%s\n", public, private.Reveal())
				fmt.Fprint(s.err, `
Add the public key, which starts with age1pq1, to recovery_recipients in the
server config. Keep both lines offline: the private key is not shown again.
`)
				return 0
			}
		},
	}
}
