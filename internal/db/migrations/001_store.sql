-- The one row that identifies this store and holds its current key-encryption
-- key, wrapped by the root key named in root_id. Writers lock it FOR SHARE and
-- key changes lock it FOR UPDATE, which is what keeps a key change and a write
-- on another server from crossing.
CREATE TABLE store (
    singleton   boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    id          text        NOT NULL,
    kek_id      text        NOT NULL,
    wrapped_kek bytea       NOT NULL,
    root_id     text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- One row per secret in one environment. metadata is encrypted under the KEK
-- and NULL until it is first set.
CREATE TABLE secrets (
    project           text        NOT NULL,
    secret            text        NOT NULL,
    environment       text        NOT NULL,
    latest_version    bigint      NOT NULL DEFAULT 0,
    metadata          bytea,
    metadata_revision bigint      NOT NULL DEFAULT 0,
    created_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project, secret, environment)
);

CREATE TABLE secret_versions (
    project     text        NOT NULL,
    secret      text        NOT NULL,
    environment text        NOT NULL,
    version     bigint      NOT NULL CHECK (version > 0),
    state       text        NOT NULL CHECK (state IN ('pending', 'current', 'previous', 'revoked', 'destroyed')),
    -- The key that wraps wrapped_key. It always equals store.kek_id.
    kek_id      text        NOT NULL,
    wrapped_key bytea       NOT NULL,
    fields      bytea       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project, secret, environment, version),
    FOREIGN KEY (project, secret, environment) REFERENCES secrets
);

CREATE UNIQUE INDEX secret_versions_one_current ON secret_versions (project, secret, environment) WHERE state = 'current';
