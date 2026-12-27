-- name: RecordBackup :exec
UPDATE jobs SET ran_at = greatest(ran_at, @taken) WHERE name = 'backup';

-- name: ReadLastBackup :one
SELECT ran_at FROM jobs WHERE name = 'backup';

-- name: SetRotationPaused :execrows
UPDATE store SET rotation_paused = @paused::boolean WHERE rotation_paused <> @paused::boolean;
