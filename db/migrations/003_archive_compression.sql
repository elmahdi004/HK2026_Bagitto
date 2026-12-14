-- HK 2026 — archive staging compression
-- The canonical archive object is JSON and compresses ~4-6x.  Storing the
-- compressed bytes in the durable outbox cuts Hot DB WAL/TOAST work; the
-- replicator decompresses before the idempotent MinIO PUT and verifies the
-- original SHA-256 (custody.archive_sha256).
ALTER TABLE archive_pending
    ADD COLUMN IF NOT EXISTS compressed boolean NOT NULL DEFAULT false;
