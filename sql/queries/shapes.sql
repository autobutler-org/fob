-- name: EnsureShape :exec
INSERT INTO shapes (project) VALUES (@project) ON CONFLICT DO NOTHING;

-- name: LockShapeForWrite :one
-- Held until the write commits. Taken after the store row and before the
-- secret's, like every lock on this table.
SELECT revision, shape FROM shapes WHERE project = @project FOR SHARE;

-- name: LockShapeForChange :one
SELECT revision, shape FROM shapes WHERE project = @project FOR UPDATE;

-- name: SetShape :exec
UPDATE shapes SET revision = @revision, shape = @shape, updated_at = now() WHERE project = @project;

-- name: ReadShapes :many
-- With the KEK in the same statement. An empty project means all of them.
SELECT sqlc.embed(store), sqlc.embed(s) FROM store, shapes s
WHERE @project::text = '' OR s.project = @project::text;

-- name: DescribeCurrent :many
-- What a status needs of each current version, with the KEK that the metadata
-- is under. An empty project means all of them.
SELECT sqlc.embed(store), v.project, v.secret, v.environment, v.version, coalesce(v.field_count, 0)::integer AS field_count, v.created_at,
       v.certificate_ends,
       s.metadata, s.metadata_revision
FROM store, secret_versions v JOIN secrets s USING (project, secret, environment)
WHERE v.state = 'current' AND (@project::text = '' OR v.project = @project::text);

-- name: ListCurrent :many
SELECT * FROM secret_versions
WHERE project = @project AND secret = ANY(@secrets::text[]) AND state = 'current';

-- name: SetFieldCount :exec
UPDATE secret_versions SET field_count = @field_count::integer
WHERE project = @project AND secret = @secret AND environment = @environment AND version = @version;

-- name: ReencryptShape :batchexec
UPDATE shapes SET shape = @shape WHERE project = @project;
