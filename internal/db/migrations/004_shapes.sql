-- The registered copy of each project's fob.yaml shape, as JSON encrypted under
-- the KEK and bound to the project and revision. Every write of a secret locks
-- its project's row FOR SHARE, and an apply locks it FOR UPDATE, so no value is
-- written under a shape that has just changed.
CREATE TABLE shapes (
    project    text        PRIMARY KEY,
    revision   bigint      NOT NULL DEFAULT 0,
    shape      bytea       NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- How many of the fields declared for the secret this version has, so that
-- counting incomplete secrets decrypts none. NULL in a version written before
-- shapes existed, until a shape first declares its secret.
ALTER TABLE secret_versions ADD COLUMN field_count integer;
