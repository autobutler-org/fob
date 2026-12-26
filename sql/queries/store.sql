-- name: InitStore :execrows
INSERT INTO store (id, kek_id, wrapped_kek, root_id)
VALUES (@id, @kek_id, @wrapped_kek, @root_id)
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
SELECT latest_version, metadata, metadata_revision FROM secrets
WHERE project = @project AND secret = @secret AND environment = @environment
FOR UPDATE;

-- name: SetLatestVersion :exec
UPDATE secrets SET latest_version = @latest_version
WHERE project = @project AND secret = @secret AND environment = @environment;

-- name: DemoteCurrent :execrows
UPDATE secret_versions SET state = 'previous'
WHERE project = @project AND secret = @secret AND environment = @environment AND state = 'current';

-- name: InsertCurrentVersion :exec
-- A copy passes created_at, since the value is as old as it was.
INSERT INTO secret_versions (project, secret, environment, version, state, kek_id, wrapped_key, fields, field_count, created_at)
VALUES (@project, @secret, @environment, @version, 'current', @kek_id, @wrapped_key, @fields, @field_count::integer, coalesce(sqlc.narg(created_at)::timestamptz, now()));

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
SELECT project, secret, environment, version, kek_id, wrapped_key FROM secret_versions WHERE state <> 'destroyed';

-- name: RewrapKey :batchexec
UPDATE secret_versions SET kek_id = @kek_id, wrapped_key = @wrapped_key
WHERE project = @project AND secret = @secret AND environment = @environment AND version = @version;

-- name: ListMetadata :many
SELECT project, secret, environment, metadata, metadata_revision FROM secrets WHERE metadata IS NOT NULL;

-- name: ReencryptMetadata :batchexec
UPDATE secrets SET metadata = @metadata
WHERE project = @project AND secret = @secret AND environment = @environment;

-- name: SkipVersion :exec
-- Uses up a version number for a removal, so that a write checked against the
-- number before it conflicts.
UPDATE secrets SET latest_version = latest_version + 1
WHERE project = @project AND secret = @secret AND environment = @environment;

-- name: SetSessionKey :exec
UPDATE store SET wrapped_session_key = @wrapped_session_key;

-- name: ListVersions :many
-- latest_version comes from the same snapshot, so a write that is checked
-- against it cannot miss a removal that this list does not show.
SELECT v.version, v.state, v.created_at, s.latest_version
FROM secret_versions v JOIN secrets s USING (project, secret, environment)
WHERE s.project = @project AND s.secret = @secret AND s.environment = @environment
ORDER BY v.version;

-- name: ListSecrets :many
SELECT s.secret, s.environment FROM secrets s
WHERE s.project = @project
  AND EXISTS (SELECT FROM secret_versions v WHERE v.project = s.project AND v.secret = s.secret
              AND v.environment = s.environment AND v.state = 'current')
ORDER BY s.secret, s.environment;

-- name: DestroyVersions :execrows
-- What is left says only that the versions existed, so their numbers are never
-- used again.
UPDATE secret_versions SET state = 'destroyed', wrapped_key = '', fields = ''
WHERE project = @project AND secret = @secret AND environment = @environment AND state <> 'destroyed';

-- name: DestroyMetadata :exec
UPDATE secrets SET metadata = NULL, metadata_revision = metadata_revision + 1
WHERE project = @project AND secret = @secret AND environment = @environment;
