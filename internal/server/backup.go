package server

import (
	"context"

	"filippo.io/age"
	"github.com/autobutler-org/fob/internal/backup"
	"github.com/autobutler-org/fob/internal/store"
)

// backups is where the hourly backups go and who can open them.
type backups struct {
	enabled    bool
	bucket     backup.Bucket
	recipients []age.Recipient
}

func (s *Server) upload(ctx context.Context, st *store.Store) (backup.Uploaded, error) {
	allow := func(context.Context) error { return nil } // like other work of a server, it has no entry in the audit log
	return backup.Upload(ctx, st, s.backups.recipients, s.backups.bucket, allow, s.observe("s3"))
}
