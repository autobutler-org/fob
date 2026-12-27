package backup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/autobutler-org/fob/internal/store"
)

// ErrNoCredentials is returned when the secret with the bucket's credentials
// cannot be read, or lacks a field.
var ErrNoCredentials = errors.New("no credentials for the backup bucket: store the fields " + FieldKeyID + " and " + FieldSecretKey + " in the secret that backup.bucket.secret names")

// The fields of a secret that has the credentials for a bucket.
const (
	FieldKeyID     = "access_key_id"
	FieldSecretKey = "secret_access_key"
)

// Uploaded is a backup that is in the bucket.
type Uploaded struct {
	Name  string
	Size  int64
	Taken time.Time
}

func readCredentials(ctx context.Context, st *store.Store, bucket Bucket) (Credentials, error) {
	secret, err := st.Get(ctx, bucket.Secret)
	if errors.Is(err, store.ErrNotFound) {
		return Credentials{}, ErrNoCredentials
	}
	if err != nil {
		return Credentials{}, err
	}
	login := Credentials{secret.Fields[FieldKeyID], secret.Fields[FieldSecretKey]}
	if len(login.KeyID.Reveal()) == 0 || len(login.SecretKey.Reveal()) == 0 {
		return Credentials{}, ErrNoCredentials
	}
	return login, nil
}

// CheckCredentials reports whether the store has credentials for bucket. It
// does not try them.
func CheckCredentials(ctx context.Context, st *store.Store, bucket Bucket) error {
	_, err := readCredentials(ctx, st, bucket)
	return err
}

// Upload makes a backup of st and puts it in bucket. It calls allow when the
// backup is ready and before any of it leaves, and stops if that fails. It calls
// observe with how long the upload took and whether it worked. The caller records
// the backup.
func Upload(ctx context.Context, st *store.Store, recipients []age.Recipient, bucket Bucket, allow func(context.Context) error, observe func(context.Context, time.Duration, bool)) (Uploaded, error) {
	login, err := readCredentials(ctx, st, bucket)
	if err != nil {
		return Uploaded{}, err
	}

	// The archive goes to a file first: the snapshot then lasts no longer than
	// it takes to copy, and S3 wants to know the size. Only what is encrypted
	// already is written, and the file has no name.
	file, err := os.CreateTemp("", "fob-backup-")
	if err != nil {
		return Uploaded{}, fmt.Errorf("make a temporary file (set TMPDIR to a directory with room for a backup): %w", err)
	}
	defer file.Close()
	if err := os.Remove(file.Name()); err != nil {
		return Uploaded{}, fmt.Errorf("unlink the temporary file: %w", err)
	}
	sum := sha256.New()
	taken, err := Write(ctx, st, recipients, io.MultiWriter(file, sum))
	if err != nil {
		return Uploaded{}, err
	}
	info, err := file.Stat()
	if err != nil {
		return Uploaded{}, fmt.Errorf("measure the backup: %w", err)
	}
	if err := allow(ctx); err != nil {
		return Uploaded{}, err
	}
	// The end is random, so that no backup replaces another.
	name := fmt.Sprintf("fob-%s-%s.age", taken.UTC().Format("20060102T150405Z"), strings.ToLower(rand.Text()[:8]))
	start := time.Now()
	err = bucket.put(ctx, login, name, file, info.Size(), sum.Sum(nil))
	observe(ctx, time.Since(start), err == nil)
	if err != nil {
		return Uploaded{}, err
	}
	return Uploaded{name, info.Size(), taken}, nil
}
