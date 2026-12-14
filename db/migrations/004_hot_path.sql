-- HK 2026 — Bagitto hot-path performance
-- Two changes, both invisible to the public API:
--   * the encrypted per-subject payloads live in the WORM archive; the Hot
--     table no longer duplicates them event by event (forensics decrypts from
--     the archive, which is the authoritative copy);
--   * `events` only keeps the indexes the forensic queries actually use.
-- Merkle leaves are stored packed as 32-byte digests (16 KiB for 500 events)
-- instead of hex strings inside JSONB (~34 KiB + JSON parse cost per insert).

ALTER TABLE custody ADD COLUMN IF NOT EXISTS merkle_leaves_bytes bytea;

-- Backfill existing links once; new links are written by the ingest path.
UPDATE custody c
SET merkle_leaves_bytes = packed.bytes
FROM (
    SELECT batch_id, decode(string_agg(value, ''), 'hex') AS bytes
    FROM custody, jsonb_array_elements_text(merkle_leaves) AS value
    WHERE jsonb_array_length(merkle_leaves) > 0
    GROUP BY batch_id
) AS packed
WHERE c.batch_id = packed.batch_id AND c.merkle_leaves_bytes IS NULL;

-- `action` and `event_type` are returned by searches but never filtered on.
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
