-- name: InitStore :execrows
INSERT INTO store (id, kek_id, wrapped_kek, root_id) VALUES (@id, @kek_id, @wrapped_kek, @root_id)
ON CONFLICT DO NOTHING;

-- name: ReadStore :one
SELECT * FROM store;

-- name: LockStoreForWrite :one
-- Held until the write commits, so no key change can happen in between. A write
-- that waited here for a key change gets the new key, because Postgres reads the
-- row again once it has the lock.
SELECT * FROM store FOR SHARE;

-- name: LockStoreForKeyChange :one
SELECT * FROM store FOR UPDATE;

-- name: SetKEK :exec
UPDATE store SET kek_id = @kek_id, wrapped_kek = @wrapped_kek, root_id = @root_id;

-- name: EnsureSecret :exec
INSERT INTO secrets (project, secret, environment) VALUES (@project, @secret, @environment)
ON CONFLICT DO NOTHING;

-- name: LockSecret :one
SELECT latest_version, metadata_revision FROM secrets
WHERE project = @project AND secret = @secret AND environment = @environment
FOR UPDATE;

-- name: SetLatestVersion :exec
UPDATE secrets SET latest_version = @latest_version
WHERE project = @project AND secret = @secret AND environment = @environment;

-- name: DemoteCurrent :exec
UPDATE secret_versions SET state = 'previous'
WHERE project = @project AND secret = @secret AND environment = @environment AND state = 'current';

-- name: InsertCurrentVersion :one
INSERT INTO secret_versions (project, secret, environment, version, state, kek_id, wrapped_key, fields)
VALUES (@project, @secret, @environment, @version, 'current', @kek_id, @wrapped_key, @fields)
RETURNING created_at;

-- name: ReadVersion :one
-- One statement, so the KEK and the row it wraps come from one snapshot, even
-- while another server changes the KEK. Version 0 means the current one.
SELECT sqlc.embed(store), sqlc.embed(v)
FROM store, secret_versions v
WHERE v.project = @project AND v.secret = @secret AND v.environment = @environment
  AND CASE WHEN @version::bigint = 0 THEN v.state = 'current' ELSE v.version = @version::bigint END;

-- name: SetMetadata :exec
UPDATE secrets SET metadata = @metadata, metadata_revision = @metadata_revision
WHERE project = @project AND secret = @secret AND environment = @environment;

-- name: ReadMetadata :one
SELECT sqlc.embed(store), s.metadata, s.metadata_revision
FROM store, secrets s
WHERE s.project = @project AND s.secret = @secret AND s.environment = @environment;

-- name: ListWrappedKeys :many
SELECT project, secret, environment, version, kek_id, wrapped_key FROM secret_versions;

-- name: RewrapKey :batchexec
UPDATE secret_versions SET kek_id = @kek_id, wrapped_key = @wrapped_key
WHERE project = @project AND secret = @secret AND environment = @environment AND version = @version;

-- name: ListMetadata :many
SELECT project, secret, environment, metadata, metadata_revision FROM secrets WHERE metadata IS NOT NULL;

-- name: ReencryptMetadata :batchexec
UPDATE secrets SET metadata = @metadata
WHERE project = @project AND secret = @secret AND environment = @environment;
