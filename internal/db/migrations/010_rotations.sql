-- One row per rotation of a secret in one environment. store.Rotation says what
-- a server does in each state.
CREATE TABLE rotations (
    project       text        NOT NULL,
    secret        text        NOT NULL,
    environment   text        NOT NULL,
    number        bigint      NOT NULL CHECK (number > 0),
    -- Its random ID, its rotator and the settings it began with, as JSON
    -- encrypted under the KEK and bound to the four columns above. Written once.
    plan          bytea       NOT NULL,
    state         text        NOT NULL CHECK (state IN ('planned', 'created', 'verified', 'published', 'draining', 'done', 'failed')),
    old_version   bigint      NOT NULL,
    -- 0 until there is one.
    new_version   bigint      NOT NULL DEFAULT 0,
    -- Set before the old credential is first revoked. No abort after that.
    revoking      boolean     NOT NULL DEFAULT false,
    -- Why it failed: 'aborted', or the state in which it did.
    reason        text        NOT NULL DEFAULT '',
    -- How often the current state's work failed in a row, and since when.
    failures      integer     NOT NULL DEFAULT 0,
    failing_since timestamptz,
    started_at    timestamptz NOT NULL DEFAULT now(),
    -- A moment after the new version was committed. A backup from later has it.
    backup_after  timestamptz,
    drain_until   timestamptz,
    -- When a server has something to do for it, and once it is finished, when to
    -- look for orphans again.
    next_at       timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz,
    PRIMARY KEY (project, secret, environment, number)
);
CREATE UNIQUE INDEX rotations_one_at_a_time ON rotations (project, secret, environment) WHERE finished_at IS NULL;
CREATE INDEX rotations_next_at ON rotations (next_at);

INSERT INTO jobs (name) VALUES ('rotate');
