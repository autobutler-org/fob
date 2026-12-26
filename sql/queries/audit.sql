-- name: BeginAuditEntry :one
-- What an entry needs before its MAC can be computed. An entry whose number is
-- lower than another's can still be committed after it.
SELECT sqlc.embed(store), clock_timestamp()::timestamptz AS now, nextval('audit_entries_id_seq')::bigint AS id FROM store;

-- name: InsertAuditEntry :exec
INSERT INTO audit_entries (id, at, action, result, reason, method, subject, role, session, address, project, secret, environment, version, target, trace, mac)
VALUES (@id, @at, @action, @result, @reason, @method, @subject, @role, @session, @address, @project, @secret, @environment, @version, @target, @trace, @mac);

-- name: HasAccount :one
SELECT EXISTS (SELECT FROM accounts WHERE username = @username);

-- name: InitAuditState :execrows
INSERT INTO audit_state (sealed, sealed_at, sealed_mac, expired, expired_at, expired_mac, mac)
VALUES (0, @at, '', 0, @at, '', @mac) ON CONFLICT DO NOTHING;

-- name: SetAuditKey :exec
UPDATE store SET wrapped_audit_key = @wrapped_audit_key;

-- name: LimitTransaction :exec
-- Postgres ends the transaction when the time is over, even if the server that
-- began it is gone without a word, so its locks cannot outlive it by more.
SELECT set_config('transaction_timeout', '30s', true);

-- name: LeaseAuditState :one
-- The lease on sealing. No row means that another server has it.
SELECT sqlc.embed(store), sqlc.embed(audit_state), clock_timestamp()::timestamptz AS now FROM store, audit_state
FOR UPDATE OF audit_state SKIP LOCKED;

-- name: ReadAuditState :one
SELECT sqlc.embed(store), sqlc.embed(audit_state) FROM store, audit_state;

-- name: SetAuditState :exec
UPDATE audit_state SET sealed = @sealed, sealed_at = @sealed_at, sealed_mac = @sealed_mac,
    expired = @expired, expired_at = @expired_at, expired_mac = @expired_mac, mac = @mac;

-- name: SealEntries :many
-- Whatever is committed and in no seal. An entry that is committed later, with
-- a lower number, goes into a later seal.
UPDATE audit_entries SET seal = @seal::bigint
WHERE id IN (SELECT e.id FROM audit_entries e WHERE e.seal IS NULL ORDER BY e.id LIMIT @most::integer)
RETURNING id, mac;

-- name: InsertSeal :exec
INSERT INTO audit_seals (number, at, entries, mac) VALUES (@number, @at, @entries, @mac);

-- name: ListSeals :many
SELECT * FROM audit_seals WHERE number > @after ORDER BY number LIMIT @most::integer;

-- name: ListSealedEntries :many
SELECT * FROM audit_entries WHERE seal BETWEEN @first::bigint AND @last::bigint ORDER BY seal, id;

-- name: ListUnsealedEntries :many
SELECT * FROM audit_entries WHERE seal IS NULL AND id > @after ORDER BY id LIMIT @most::integer;

-- name: FindStraySeal :one
-- A seal outside the chain.
SELECT number FROM audit_seals WHERE number <= @expired OR number > @sealed ORDER BY number LIMIT 1;

-- name: FindStrayEntry :one
-- An entry that names a seal outside the chain.
SELECT id FROM audit_entries WHERE seal <= @expired::bigint OR seal > @sealed::bigint ORDER BY id LIMIT 1;

-- name: DeleteSealedEntries :exec
DELETE FROM audit_entries WHERE seal BETWEEN @first::bigint AND @last::bigint;

-- name: DeleteSeals :exec
DELETE FROM audit_seals WHERE number BETWEEN @first::bigint AND @last::bigint;

-- name: ListAuditEntries :many
-- The newest ones, newest first.
SELECT * FROM audit_entries ORDER BY id DESC LIMIT @most::integer;

-- name: UnsealedAge :one
SELECT coalesce((SELECT extract(epoch FROM clock_timestamp() - e.at) FROM audit_entries e WHERE e.seal IS NULL ORDER BY e.id LIMIT 1), 0)::float8 AS seconds;
