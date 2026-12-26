-- Temporary environments, made by `fob env create`. Their names start with
-- preview-, which is what decides who may use them; a row here only says that
-- one exists, which environment's not_applicable markers it follows, and when
-- to delete it.
CREATE TABLE previews (
    project     text        NOT NULL,
    environment text        NOT NULL,
    source      text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    PRIMARY KEY (project, environment)
);
CREATE INDEX previews_expires_at ON previews (expires_at);

-- Who last read a value, by the name they asked for. It has a table of its own
-- so that a read never waits for a write or a key change.
CREATE TABLE secret_reads (
    project     text        NOT NULL,
    secret      text        NOT NULL,
    environment text        NOT NULL,
    reader      text        NOT NULL,
    read_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project, secret, environment)
);
-- Nobody knows when these were last read, so none may be pruned yet.
INSERT INTO secret_reads (project, secret, environment, reader)
SELECT project, secret, environment, 'someone, before reads were recorded' FROM secrets;

-- Work that one server at a time does, once in a while.
CREATE TABLE jobs (
    name   text        PRIMARY KEY,
    ran_at timestamptz NOT NULL DEFAULT 'epoch'
);
INSERT INTO jobs (name) VALUES ('compare-values');
