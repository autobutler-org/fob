-- The servers that run now, so that `fob doctor` and the metrics can tell when
-- they differ. A server writes its row again every few seconds, and nothing
-- depends on one: it holds no state that another server needs.
CREATE TABLE servers (
    id      text PRIMARY KEY,
    version text NOT NULL,
    -- A digest of the config file, never what it says.
    config  text NOT NULL,
    seen_at timestamptz NOT NULL DEFAULT now()
);

-- The oldest schema version whose servers can still use this schema. Servers of
-- the previous release run on during a rollout, so a migration leaves it alone
-- unless it removes something. One that does sets it to the first version that
-- no longer needs what is gone.
CREATE TABLE schema_support (
    one           boolean PRIMARY KEY DEFAULT true CHECK (one),
    oldest_server integer NOT NULL
);
INSERT INTO schema_support (oldest_server) VALUES (1);
