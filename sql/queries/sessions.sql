-- name: ReadStoreAndClock :one
-- Every server uses the database's clock for expiry, so they agree on it.
SELECT sqlc.embed(store), now()::timestamptz AS now FROM store;

-- name: InsertSession :exec
INSERT INTO sessions (id, method, identity, role, created_at, expires_at, mac)
VALUES (@id, @method, @identity, @role, @created_at, @expires_at, @mac);

-- name: ReadSession :one
SELECT sqlc.embed(store), sqlc.embed(sessions) FROM store, sessions
WHERE sessions.id = @id AND sessions.expires_at > now();

-- name: DeleteSession :execrows
DELETE FROM sessions WHERE id = @id;

-- name: DeleteExpiredSessions :exec
-- Skips rows another server is deleting, so two of these cannot deadlock.
DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE expires_at <= now() FOR UPDATE SKIP LOCKED);

-- name: DeleteAllSessions :execrows
DELETE FROM sessions;
