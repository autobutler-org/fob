package server

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"time"

	"filippo.io/age"
	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/db"
	"github.com/autobutler-org/fob/internal/store"
)

// backupTimeout ends a backup before the lease does.
const backupTimeout = store.BackupLease - 5*time.Minute

// backups is where the hourly backups go and who can open them.
type backups struct {
	enabled    bool
	bucket     backup.Bucket
	recipients []age.Recipient
}

// backUp makes the hourly backup if it is due and no other server has the lease.
// It logs a size and fixed words only.
func (s *Server) backUp(ctx context.Context, log *slog.Logger) {
	if !s.backups.enabled {
		return
	}
	limited, cancel := context.WithTimeout(ctx, backupTimeout)
	defer cancel()
	claimed, err := s.store.ClaimBackup(limited)
	if claimed {
		var done backup.Uploaded
		if done, err = s.upload(limited); err == nil {
			log.Info("uploaded a backup", "bytes", done.Size)
			return
		}
		// Also when this server is stopping, so that another can take over.
		release, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
		defer cancel()
		_ = s.store.PostponeBackup(release) // or else the lease runs out
	}
	if err != nil && ctx.Err() == nil {
		log.Error("the backup failed and will be tried again", "error_type", backupError(ctx, err))
	}
}

func (s *Server) upload(ctx context.Context) (backup.Uploaded, error) {
	allow := func(context.Context) error { return nil } // like other work of a server, it has no entry in the audit log
	return backup.Upload(ctx, s.store, s.backups.recipients, s.backups.bucket, allow, func(ctx context.Context, took time.Duration, ok bool) {
		s.telemetry.ProviderRequest(ctx, "s3", took, ok)
	})
}

// backupError maps an error to a fixed word.
func backupError(ctx context.Context, err error) string {
	switch {
	case errors.Is(err, backup.ErrStorage):
		return "storage"
	case errors.Is(err, backup.ErrNoCredentials):
		return "storage_credentials"
	case errors.Is(err, db.ErrSchemaNew):
		return "schema_newer"
	}
	return cmp.Or(answerFor(ctx, err).reason, "internal")
}
