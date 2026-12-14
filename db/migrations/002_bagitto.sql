-- HK 2026 — Bagitto schema additions
-- Applied automatically on a fresh database by TimescaleDB (migrations dir).

ALTER TABLE custody ADD COLUMN IF NOT EXISTS required_difficulty integer NOT NULL DEFAULT 6;
ALTER TABLE custody ADD COLUMN IF NOT EXISTS archive_sha256 text;
ALTER TABLE custody ADD COLUMN IF NOT EXISTS archive_size bigint;
ALTER TABLE custody ADD COLUMN IF NOT EXISTS archive_etag text;
ALTER TABLE custody ADD COLUMN IF NOT EXISTS archive_last_modified timestamptz;
ALTER TABLE custody ADD COLUMN IF NOT EXISTS merkle_leaves jsonb NOT NULL DEFAULT '[]'::jsonb;

-- Encrypted personal payload per event, kept only for the Hot retention window.
-- Never contains clear PII: ciphertext is AES-GCM with the per-subject data key.
CREATE TABLE IF NOT EXISTS event_private (
    batch_id        uuid        NOT NULL,
    log_id          uuid        NOT NULL,
    subject_pseudo  text        NOT NULL,
    received_at     timestamptz NOT NULL DEFAULT now(),
    nonce           bytea       NOT NULL,
    ciphertext      bytea       NOT NULL,
    PRIMARY KEY (batch_id, log_id)
);
CREATE INDEX IF NOT EXISTS event_private_subject  ON event_private (subject_pseudo, received_at DESC);
CREATE INDEX IF NOT EXISTS event_private_received ON event_private (received_at);

-- Durable staging area for archive objects not yet acknowledged by all nodes.
-- Deleted once N1/N2/N3 have the object (or kept while a node is down).
CREATE TABLE IF NOT EXISTS archive_pending (
    batch_id        uuid        PRIMARY KEY,
    object_key      text        NOT NULL,
    object_bytes    bytea       NOT NULL,
    archive_sha256  text        NOT NULL,
    size_bytes      bigint      NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS archive_pending_created ON archive_pending (created_at);

-- One job per (batch, node).  Pending jobs are retried with backoff.
CREATE TABLE IF NOT EXISTS replication_jobs (
    id              bigserial   PRIMARY KEY,
    batch_id        uuid        NOT NULL,
    node            text        NOT NULL CHECK (node IN ('n1', 'n2', 'n3')),
    status          text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done')),
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (batch_id, node)
);
CREATE INDEX IF NOT EXISTS replication_jobs_due   ON replication_jobs (status, next_attempt_at);
CREATE INDEX IF NOT EXISTS replication_jobs_batch ON replication_jobs (batch_id);

-- Non-PII proof that a subject's data key was destroyed.
CREATE TABLE IF NOT EXISTS erasure_receipts (
    id              bigserial   PRIMARY KEY,
    subject_pseudo  text        NOT NULL,
    key_ref         text        NOT NULL,
    destroyed_at    timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS erasure_receipts_subject ON erasure_receipts (subject_pseudo);

CREATE INDEX IF NOT EXISTS custody_received_at  ON custody (received_at DESC);
CREATE INDEX IF NOT EXISTS custody_payload_hash ON custody (payload_hash);
CREATE INDEX IF NOT EXISTS custody_current_hash ON custody (current_hash);
