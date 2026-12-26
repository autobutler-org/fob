-- Work that takes long, or that calls another service, holds a lease in place
-- of a lock. A server that dies leaves the lease to run out.
ALTER TABLE jobs ADD COLUMN leased_until timestamptz NOT NULL DEFAULT 'epoch';
-- ran_at is when the last backup that was uploaded was taken.
INSERT INTO jobs (name) VALUES ('backup');

-- Set by a restore, so that the copy does not replace credentials that a store
-- which is still running uses.
ALTER TABLE store ADD COLUMN rotation_paused boolean NOT NULL DEFAULT false;
