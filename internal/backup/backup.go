// Package backup writes the whole store to one encrypted archive, uploads it to
// S3-compatible storage, and restores it into an empty database.
//
// An archive is an age file encrypted to every recovery key. Inside is a zip:
// manifest.json, root.key, and a file for each table with the text of Postgres's
// COPY. The standard age and unzip tools open it without Fob. The values in the
// tables are still encrypted, under the root key beside them.
//
// It does not decide when a backup is due, or who may make one. internal/db has
// the list of tables.
package backup

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"filippo.io/age"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/envelope"
	"github.com/autobutler-org/fob/internal/redact"
	"github.com/autobutler-org/fob/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// format is the version of the archive's layout.
const format = "fob-backup/1"

const (
	manifestFile = "manifest.json"
	rootKeyFile  = "root.key"
)

func tableFile(table string) string { return "tables/" + table + ".copy" }

type manifest struct {
	Format string `json:"format"`
	// Schema is the version of the schema that the tables have.
	Schema  int       `json:"schema_version"`
	TakenAt time.Time `json:"taken_at"`
}

// ErrNoRecipients is returned for a backup that nobody could open.
var ErrNoRecipients = errors.New("there is no recovery key to encrypt to: make two with `fob keys recovery` and list their public keys under recovery_recipients in the server config")

// Write writes a backup of st to w, encrypted to recipients. It returns when it
// was taken, by the database's clock.
func Write(ctx context.Context, st *store.Store, recipients []age.Recipient, w io.Writer) (taken time.Time, err error) {
	if len(recipients) == 0 {
		return time.Time{}, ErrNoRecipients
	}
	err = st.Snapshot(ctx, func(snapshot store.Snapshot) error {
		taken = snapshot.Taken
		sealed, err := age.Encrypt(w, recipients...)
		if err != nil {
			return err
		}
		archive := zip.NewWriter(sealed)
		about, err := archive.Create(manifestFile)
		if err != nil {
			return err
		}
		if err := json.NewEncoder(about).Encode(manifest{format, snapshot.Schema, taken.UTC()}); err != nil {
			return err
		}
		root, err := archive.Create(rootKeyFile)
		if err != nil {
			return err
		}
		if _, err := root.Write(snapshot.Root.Key.Reveal()); err != nil {
			return err
		}
		if err := db.CopyOut(ctx, snapshot.Tx, func(table string) (io.Writer, error) { return archive.Create(tableFile(table)) }); err != nil {
			return err
		}
		if err := archive.Close(); err != nil {
			return err
		}
		return sealed.Close()
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("back up: %w", err)
	}
	return taken, nil
}

// Restore loads the archive in src, which is size bytes long, into the empty
// database of pool, and writes its root key to rootKeyPath. It returns when the
// backup was taken.
//
// It is one transaction. If it fails the database is as it was, and so is the
// file, unless it is the commit that fails: that can have worked, so then the
// key stays, and trying again accepts it.
func Restore(ctx context.Context, pool *pgxpool.Pool, identities []age.Identity, src io.ReaderAt, size int64, rootKeyPath string) (taken time.Time, err error) {
	fail := func(err error) (time.Time, error) { return time.Time{}, fmt.Errorf("restore: %w", err) }
	about, root, files, err := open(identities, src, size)
	if err != nil {
		return fail(err)
	}
	loaded, created := false, false
	err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := db.Restore(ctx, tx, about.Schema, func(table string) (io.ReadCloser, error) { return files.Open(tableFile(table)) }); err != nil {
			return err
		}
		if err := store.Adopt(ctx, tx, root); err != nil {
			return err
		}
		if created, err = envelope.KeepRootKey(rootKeyPath, root); err != nil {
			return err
		}
		loaded = true
		return nil
	})
	if err != nil {
		if created && !loaded {
			err = errors.Join(err, os.Remove(rootKeyPath))
		}
		return fail(err)
	}
	return about.TakenAt, nil
}

// open decrypts the outer layer of an archive.
func open(identities []age.Identity, src io.ReaderAt, size int64) (about manifest, root envelope.RootKey, files *zip.Reader, err error) {
	plain, plainSize, err := age.DecryptReaderAt(src, size, identities...)
	if _, wrong := errors.AsType[*age.NoIdentityMatchError](err); wrong {
		return about, root, nil, errors.New("this recovery key does not open this backup: use one that was in recovery_recipients when it was made")
	}
	if err != nil {
		return about, root, nil, fmt.Errorf("this is not a whole backup file: fetch it again, or use another: %w", err)
	}
	if files, err = zip.NewReader(plain, plainSize); err != nil {
		return about, root, nil, fmt.Errorf("read the archive: %w", err)
	}
	raw, err := readSmall(files, manifestFile)
	if err != nil {
		return about, root, nil, err
	}
	if err := json.Unmarshal(raw, &about); err != nil {
		return about, root, nil, fmt.Errorf("read %s: %w", manifestFile, err)
	}
	if about.Format != format {
		return about, root, nil, fmt.Errorf("the archive has the format %q, and this fob reads %q: use the release that made it", about.Format, format)
	}
	key, err := readSmall(files, rootKeyFile)
	if err != nil {
		return about, root, nil, err
	}
	root, err = envelope.ParseRootKey(redact.New(key))
	return about, root, files, err
}

func readSmall(files *zip.Reader, name string) ([]byte, error) {
	f, err := files.Open(name)
	if err != nil {
		return nil, fmt.Errorf("the archive has no %s: %w", name, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	return raw, nil
}
