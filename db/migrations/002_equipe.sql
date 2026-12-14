-- HK 2026 — extensions du schéma fourni.
-- Appliqué au premier démarrage (dossier db/migrations monté dans initdb).
-- L'API recrée aussi ces objets au démarrage pour les volumes déjà existants.

-- Manifeste Merkle de chaque lot : petite métadonnée sans donnée personnelle.
-- Il est conservé en base pour pouvoir recopier N2/N3 après une panne et pour
-- servir les preuves forensiques même si N1 est momentanément indisponible.
CREATE TABLE IF NOT EXISTS batch_manifests (
    batch_id       uuid        PRIMARY KEY REFERENCES custody(batch_id) ON DELETE CASCADE,
    merkle_root    text        NOT NULL,
    payload_hash   text        NOT NULL,
    object_sha256  text        NOT NULL,
    manifest_bytes bytea       NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- Inventaire local des objets réellement écrits dans chaque MinIO : permet à
-- /storage/status et aux métriques de répondre sans lister des milliers
-- d'objets à chaque requête.
CREATE TABLE IF NOT EXISTS storage_objects (
    node        text        NOT NULL,
    object_key  text        NOT NULL,
    kind        text        NOT NULL,        -- object | manifest
    batch_id    uuid,
    size_bytes  bigint      NOT NULL,
    sha256      text        NOT NULL,
    version_id  text,
    written_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (node, object_key)
);

-- Accélère la recherche des lots dont une copie manque (panne N2, reprise).
CREATE INDEX IF NOT EXISTS storage_objects_batch_idx ON storage_objects (batch_id, node, kind);
ALTER TABLE custody ADD COLUMN IF NOT EXISTS storage_complete boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS custody_storage_pending_idx ON custody (received_at DESC)
    WHERE storage_complete = false;
CREATE INDEX IF NOT EXISTS custody_storage_gin ON custody USING gin (storage);
CREATE INDEX IF NOT EXISTS custody_last_verified_idx ON custody (last_verified_at);
CREATE INDEX IF NOT EXISTS custody_received_idx ON custody (received_at DESC);
CREATE INDEX IF NOT EXISTS incidents_open_idx ON integrity_incidents (status, object_key);
CREATE INDEX IF NOT EXISTS audit_lookup_idx ON audit_log (action, result, at DESC);
CREATE INDEX IF NOT EXISTS rejections_cause_idx ON rejections (cause, at DESC);
