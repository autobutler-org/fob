-- One row per person. Rows are never deleted and usernames never reused, so a
-- new person cannot inherit an old person's roles, which are in the server
-- config.
CREATE TABLE accounts (
    username         text        PRIMARY KEY,
    -- The Argon2id hash, encrypted under the KEK and bound to the username and
    -- revision. NULL until the person has set a password.
    password         bytea,
    -- Goes up with every change of password, so a login that checked the old
    -- one cannot finish afterwards.
    revision         bigint      NOT NULL DEFAULT 0,
    disabled         boolean     NOT NULL DEFAULT false,
    -- A MAC of the one-time setup code, NULL when there is none to use.
    setup_mac        bytea,
    setup_expires_at timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now()
);

-- Failed logins, counted before the password is checked. key and account are
-- keyed hashes: people sometimes type a password as their username.
CREATE TABLE login_limits (
    key      bytea       PRIMARY KEY,
    account  bytea, -- NULL for a count of one address over all accounts
    failures integer     NOT NULL DEFAULT 0,
    since    timestamptz NOT NULL DEFAULT now(),
    next_at  timestamptz NOT NULL DEFAULT 'epoch'
);
CREATE INDEX login_limits_account ON login_limits (account);
CREATE INDEX login_limits_since ON login_limits (since);
CREATE INDEX sessions_identity ON sessions (identity);
