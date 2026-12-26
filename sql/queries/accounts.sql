-- name: AddAccount :execrows
INSERT INTO accounts (username) VALUES (@username) ON CONFLICT DO NOTHING;

-- name: ReadAccount :one
SELECT sqlc.embed(store), sqlc.embed(accounts) FROM store, accounts WHERE username = @username;

-- name: LockAccount :one
SELECT sqlc.embed(accounts), clock_timestamp()::timestamptz AS now FROM accounts WHERE username = @username FOR UPDATE;

-- name: SetPassword :exec
-- A setup code never outlives the setting of a password.
UPDATE accounts SET password = @password, revision = @revision, setup_mac = NULL, setup_expires_at = NULL
WHERE username = @username;

-- name: SetSetupCode :exec
UPDATE accounts SET password = NULL, revision = revision + 1, setup_mac = @setup_mac, setup_expires_at = @setup_expires_at
WHERE username = @username;

-- name: DisableAccount :execrows
UPDATE accounts SET disabled = true, password = NULL, revision = revision + 1, setup_mac = NULL, setup_expires_at = NULL
WHERE username = @username;

-- name: ListAccounts :many
SELECT username, disabled, (password IS NOT NULL)::boolean AS has_password, created_at FROM accounts ORDER BY username;

-- name: ListPasswords :many
SELECT username, password, revision FROM accounts WHERE password IS NOT NULL;

-- name: ReencryptPassword :batchexec
UPDATE accounts SET password = @password WHERE username = @username;

-- name: LockLimit :one
-- Makes the row if there is none, and locks it. The clock is read after the
-- wait for the lock.
INSERT INTO login_limits (key, account) VALUES (@key, @account)
ON CONFLICT (key) DO UPDATE SET key = excluded.key
RETURNING failures, since, next_at, clock_timestamp()::timestamptz AS now;

-- name: SetLimit :exec
UPDATE login_limits SET failures = @failures, since = @since, next_at = @next_at WHERE key = @key;

-- name: RefundLimit :exec
UPDATE login_limits SET failures = greatest(failures - 1, 0), next_at = 'epoch' WHERE key = @key;

-- name: DeleteLimit :exec
DELETE FROM login_limits WHERE key = @key;

-- name: DeleteLimitsOf :exec
-- In the order logins lock them.
DELETE FROM login_limits WHERE key IN (SELECT l.key FROM login_limits l WHERE l.account = @account ORDER BY l.key FOR UPDATE);

-- name: DeleteOldLimits :exec
DELETE FROM login_limits WHERE key IN (SELECT l.key FROM login_limits l WHERE l.since < now() - interval '1 day' FOR UPDATE SKIP LOCKED);

-- name: ReadLimit :one
SELECT failures, since, now()::timestamptz AS now FROM login_limits WHERE key = @key;

-- name: CountFailure :exec
-- Starts over once the window that began with the first failure has passed.
INSERT INTO login_limits (key, failures) VALUES (@key, 1)
ON CONFLICT (key) DO UPDATE SET
    failures = CASE WHEN login_limits.since <= now() - make_interval(secs => @seconds::float8) THEN 1 ELSE login_limits.failures + 1 END,
    since = CASE WHEN login_limits.since <= now() - make_interval(secs => @seconds::float8) THEN now() ELSE login_limits.since END;
