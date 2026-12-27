-- name: ClaimWork :one
-- Gives one server the lease. The others skip the row while it is claimed, and
-- find the lease afterwards.
UPDATE jobs SET leased_until = now() + make_interval(secs => @lease::double precision), fence = fence + 1
WHERE name IN (
    SELECT j.name FROM jobs j
    WHERE j.name = @name AND j.ran_at <= now() - make_interval(secs => @every::double precision) AND j.leased_until <= now()
    FOR UPDATE SKIP LOCKED)
RETURNING fence, now()::timestamptz AS now;

-- name: HoldLease :execrows
-- Keeps others from claiming the work until the transaction ends. It says when
-- the lease is over by the clock and not by when the transaction began.
SELECT FROM jobs WHERE name = @name AND fence = @fence AND leased_until > clock_timestamp() FOR UPDATE;

-- name: FinishWork :execrows
UPDATE jobs SET ran_at = greatest(ran_at, @at), leased_until = now()
WHERE name = @name AND fence = @fence AND leased_until > clock_timestamp();

-- name: PostponeWork :execrows
-- Takes the lease from its holder as well, by the fence.
UPDATE jobs SET leased_until = now() + make_interval(secs => @wait::double precision), fence = fence + 1
WHERE name = @name AND fence = @fence;

-- name: RecordWork :exec
-- For work that holds a lock of its own. At most twice a minute.
UPDATE jobs SET ran_at = now() WHERE name = @name AND ran_at < now() - interval '30 seconds';

-- name: ListWork :many
SELECT name, ran_at, now()::timestamptz AS now FROM jobs;

-- name: ListUninspected :many
SELECT sqlc.embed(store), sqlc.embed(v) FROM store, secret_versions v
WHERE v.state = 'current' AND v.certificate_ends IS NULL;

-- name: SetCertificateEnds :exec
UPDATE secret_versions SET certificate_ends = @ends::timestamptz
WHERE project = @project AND secret = @secret AND environment = @environment AND version = @version;

-- name: ListAlerts :many
SELECT * FROM alerts;

-- name: SaveSentAlert :exec
INSERT INTO alerts (project, secret, environment, kind, version, stage, sent_at)
VALUES (@project, @secret, @environment, @kind, @version, @stage, @sent_at)
ON CONFLICT (project, secret, environment, kind) DO UPDATE
SET version = excluded.version, stage = excluded.stage, sent_at = excluded.sent_at, pending = false;

-- name: DeleteAlert :exec
DELETE FROM alerts WHERE project = @project AND secret = @secret AND environment = @environment AND kind = @kind;

-- name: SavePendingAlert :exec
-- Keeps when the last one was sent.
INSERT INTO alerts (project, secret, environment, kind, version, pending)
VALUES (@project, @secret, @environment, @kind, @version, true)
ON CONFLICT (project, secret, environment, kind) DO UPDATE SET version = excluded.version, pending = true;
