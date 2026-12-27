-- Goes up with every claim. A server whose lease ran out has an old one, and
-- can save nothing with it.
ALTER TABLE jobs ADD COLUMN fence bigint NOT NULL DEFAULT 0;
-- ran_at is when work of this kind was last done with success.
INSERT INTO jobs (name) VALUES ('expire-previews'), ('alerts'), ('heartbeat'), ('seal-audit');

-- When the first of the certificates in a version ends, or 'epoch' if it has
-- none. NULL until a server has looked.
ALTER TABLE secret_versions ADD COLUMN certificate_ends timestamptz;

-- The last alert of each kind about a secret in one environment.
CREATE TABLE alerts (
    project     text        NOT NULL,
    secret      text        NOT NULL,
    environment text        NOT NULL,
    kind        text        NOT NULL,
    -- The version it was about, and which of the alerts about that one.
    version     bigint      NOT NULL,
    stage       integer     NOT NULL DEFAULT 0,
    -- Set by work that found something for the next message.
    pending     boolean     NOT NULL DEFAULT false,
    sent_at     timestamptz NOT NULL DEFAULT 'epoch',
    PRIMARY KEY (project, secret, environment, kind)
);
