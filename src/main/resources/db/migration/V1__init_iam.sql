CREATE TABLE iam_clients (
    id            VARCHAR(64)  PRIMARY KEY,
    display_name  VARCHAR(120) NOT NULL,
    secret_hash   TEXT         NOT NULL,
    status        VARCHAR(16)  NOT NULL,
    token_version BIGINT       NOT NULL,
    version       BIGINT       NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ  NOT NULL,
    updated_at    TIMESTAMPTZ  NOT NULL
);

CREATE TABLE iam_client_roles (
    client_id VARCHAR(64) NOT NULL REFERENCES iam_clients(id) ON DELETE CASCADE,
    role      VARCHAR(32) NOT NULL,
    PRIMARY KEY (client_id, role)
);

CREATE TABLE iam_audit_events (
    id          UUID         PRIMARY KEY,
    action      VARCHAR(32)  NOT NULL,
    client_id   VARCHAR(64),
    actor       VARCHAR(120) NOT NULL,
    outcome     VARCHAR(16)  NOT NULL,
    detail      VARCHAR(255) NOT NULL,
    metadata    JSONB        NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ  NOT NULL
);

CREATE INDEX idx_iam_audit_events_occurred_id ON iam_audit_events (occurred_at DESC, id DESC);
CREATE INDEX idx_iam_audit_events_client_occurred ON iam_audit_events (client_id, occurred_at DESC);
