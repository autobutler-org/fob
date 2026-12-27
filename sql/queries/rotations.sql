-- name: IsRotating :one
-- Whether a rotation is under way that a write would get in the way of. One that
-- failed is not: the version it was to replace is current again.
SELECT EXISTS (SELECT FROM rotations WHERE project = @project AND secret = @secret AND environment = @environment
               AND finished_at IS NULL AND state <> 'failed');

-- name: ListRotating :many
-- The secrets with a rotation that is not finished, failed ones included.
SELECT DISTINCT secret FROM rotations WHERE project = @project AND finished_at IS NULL;

-- name: ReadLastRotationNumber :one
-- The caller has locked the secret, so nobody else is about to add one.
SELECT coalesce(max(number), 0)::bigint AS number, (count(*) FILTER (WHERE finished_at IS NULL))::bigint AS unfinished FROM rotations
WHERE project = @project AND secret = @secret AND environment = @environment;

-- name: InsertRotation :one
INSERT INTO rotations (project, secret, environment, number, plan, state, old_version)
VALUES (@project, @secret, @environment, @number, @plan, 'planned', @old_version)
RETURNING *;

-- name: LockRotation :one
SELECT sqlc.embed(r), now()::timestamptz AS now FROM rotations r
WHERE project = @project AND secret = @secret AND environment = @environment AND number = @number
FOR UPDATE;

-- name: SaveRotation :one
UPDATE rotations SET state = @state, new_version = @new_version, revoking = @revoking, reason = @reason, failures = @failures,
    failing_since = @failing_since, backup_after = @backup_after, drain_until = @drain_until, next_at = @next_at, finished_at = @finished_at
WHERE project = @project AND secret = @secret AND environment = @environment AND number = @number
RETURNING *;

-- name: ListRotationWork :many
-- Orphans are looked for until 30 days after the end.
SELECT sqlc.embed(store), sqlc.embed(r) FROM store, rotations r
WHERE r.next_at <= now() AND (r.finished_at IS NULL OR r.finished_at > now() - interval '30 days')
ORDER BY r.finished_at IS NOT NULL, r.next_at;

-- name: ListLastRotations :many
-- The last rotation of each secret in each environment.
SELECT DISTINCT ON (r.project, r.secret, r.environment) sqlc.embed(store), sqlc.embed(r) FROM store, rotations r
ORDER BY r.project, r.secret, r.environment, r.number DESC;

-- name: ReadLastRotation :one
SELECT sqlc.embed(store), sqlc.embed(r) FROM store, rotations r
WHERE r.project = @project AND r.secret = @secret AND r.environment = @environment
ORDER BY r.number DESC LIMIT 1;

-- name: ListRotationPlans :many
SELECT project, secret, environment, number, plan FROM rotations;

-- name: ReencryptRotation :batchexec
UPDATE rotations SET plan = @plan
WHERE project = @project AND secret = @secret AND environment = @environment AND number = @number;

-- name: SetVersionState :execrows
UPDATE secret_versions SET state = @state
WHERE project = @project AND secret = @secret AND environment = @environment AND version = @version AND state <> 'destroyed';
