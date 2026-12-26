-- name: ClaimBackup :execrows
-- Gives one server half an hour for the hourly backup. A second one waits for
-- the row, and then finds the lease.
UPDATE jobs SET leased_until = now() + interval '30 minutes'
WHERE name = 'backup' AND ran_at <= now() - interval '1 hour' AND leased_until <= now();

-- name: PostponeBackup :exec
UPDATE jobs SET leased_until = now() + interval '5 minutes' WHERE name = 'backup';

-- name: RecordBackup :exec
UPDATE jobs SET ran_at = greatest(ran_at, @taken) WHERE name = 'backup';

-- name: ReadLastBackup :one
SELECT ran_at FROM jobs WHERE name = 'backup';

-- name: SetRotationPaused :execrows
UPDATE store SET rotation_paused = @paused::boolean WHERE rotation_paused <> @paused::boolean;
