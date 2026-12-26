-- The key that signs sessions, wrapped by the root key. NULL in a store made
-- before sessions existed, until `fob keys init` is run again.
ALTER TABLE store ADD COLUMN wrapped_session_key bytea;

-- One row per login. mac covers the secret half of the token and every other
-- column that decides what the session may do, so a row written or changed by
-- someone who has the database but not the root key is refused.
CREATE TABLE sessions (
    id         text        PRIMARY KEY,
    method     text        NOT NULL,
    identity   text        NOT NULL,
    role       text        NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    mac        bytea       NOT NULL
);
CREATE INDEX sessions_expires_at ON sessions (expires_at);
