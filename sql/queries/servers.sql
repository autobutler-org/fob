-- name: Beat :exec
INSERT INTO servers (id, version, config) VALUES (@id, @version, @config)
ON CONFLICT (id) DO UPDATE SET version = excluded.version, config = excluded.config, seen_at = now();

-- name: ForgetServer :exec
DELETE FROM servers WHERE id = @id;

-- name: ForgetStaleServers :exec
-- What servers left that had no time to say goodbye. Skips rows that another
-- server is deleting, so two of these cannot deadlock.
DELETE FROM servers WHERE id IN (SELECT id FROM servers WHERE seen_at < now() - interval '1 hour' FOR UPDATE SKIP LOCKED);

-- name: ListServers :many
-- Those that run now. One that was killed is listed for up to a minute.
SELECT id, version, config FROM servers WHERE seen_at > now() - interval '1 minute' ORDER BY id;

-- name: ReadClock :one
SELECT clock_timestamp()::timestamptz AS now;

-- name: ReadOldestServer :one
SELECT oldest_server FROM schema_support;
