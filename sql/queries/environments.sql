-- name: InsertPreview :one
-- Returns no row when there is one already. The caller holds the project's
-- shape FOR UPDATE, as for every change here.
INSERT INTO previews (project, environment, source, expires_at)
VALUES (@project, @environment, @source, now() + make_interval(secs => @seconds::double precision))
ON CONFLICT DO NOTHING
RETURNING expires_at;

-- name: ReadPreview :one
SELECT * FROM previews WHERE project = @project AND environment = @environment;

-- name: ListPreviews :many
-- An empty project means all of them.
SELECT * FROM previews WHERE @project::text = '' OR project = @project::text;

-- name: ListExpiredPreviews :many
SELECT project, environment FROM previews WHERE expires_at <= now() ORDER BY expires_at;

-- name: DeletePreview :execrows
DELETE FROM previews WHERE project = @project AND environment = @environment AND (NOT @only_expired::boolean OR expires_at <= now());

-- name: DeleteVersionsOf :exec
DELETE FROM secret_versions WHERE project = @project AND environment = @environment;

-- name: DeleteSecretsOf :exec
DELETE FROM secrets WHERE project = @project AND environment = @environment;

-- name: DeleteReadsOf :exec
DELETE FROM secret_reads WHERE project = @project AND environment = @environment;

-- name: RecordRead :exec
-- At most once a minute for each secret, so that reading one often costs
-- little.
INSERT INTO secret_reads (project, secret, environment, reader)
SELECT @project, @secret, @environment, @reader
WHERE NOT EXISTS (SELECT FROM secret_reads r WHERE r.project = @project AND r.secret = @secret AND r.environment = @environment
                  AND r.read_at > now() - interval '1 minute')
ON CONFLICT (project, secret, environment) DO UPDATE SET reader = excluded.reader, read_at = excluded.read_at;

-- name: ListRecentReads :many
-- The last read of each secret that was read in the last 7 days.
SELECT DISTINCT ON (secret) secret, environment, reader, read_at FROM secret_reads
WHERE project = @project AND read_at > now() - interval '7 days'
ORDER BY secret, read_at DESC;

-- name: PruneVersions :exec
UPDATE secret_versions SET state = 'destroyed', wrapped_key = '', fields = ''
WHERE project = @project AND secret = ANY(@secrets::text[]) AND state <> 'destroyed';

-- name: PruneSecrets :exec
UPDATE secrets SET metadata = NULL, metadata_revision = metadata_revision + 1, latest_version = latest_version + 1
WHERE project = @project AND secret = ANY(@secrets::text[]);

-- name: PruneReads :exec
DELETE FROM secret_reads WHERE project = @project AND secret = ANY(@secrets::text[]);

-- name: ClaimDailyJob :execrows
-- One server gets the row, and no other until it commits. If it dies, the day
-- is still to do.
UPDATE jobs SET ran_at = now() WHERE name IN (
    SELECT j.name FROM jobs j WHERE j.name = @name AND j.ran_at <= now() - interval '1 day' FOR UPDATE SKIP LOCKED);
