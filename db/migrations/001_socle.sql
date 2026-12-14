-- HK 2026 : schéma de départ fourni par l'organisation.
-- Exécuté automatiquement par TimescaleDB au PREMIER démarrage (volume vide).
-- Ajoutez vos changements dans 002_*.sql, 003_*.sql... (ordre alphabétique) ;
-- pour les appliquer en local : docker compose down -v puis docker compose up -d.
-- Les tableaux de bord Grafana fournis lisent les tables custody, rejections,
-- audit_log et integrity_incidents : gardez leurs colonnes (vous pouvez en ajouter).

CREATE EXTENSION IF NOT EXISTS timescaledb;

-- Hot : un événement accepté par ligne, DÉJÀ minimisé, pseudonymisé et masqué.
CREATE TABLE IF NOT EXISTS events (
    received_at     timestamptz NOT NULL DEFAULT now(),
    log_id          uuid        NOT NULL,
    batch_id        uuid        NOT NULL,
    event_ts        timestamptz NOT NULL,
    source_type     text        NOT NULL,
    source_node     text,
    src_ip_pseudo   text,
    dst_ip_pseudo   text,
    subject_pseudo  text,
    actor_pseudo    text,
    action          text,
    status          integer,
    event_type      text,
    content_masked  text,
    leaf_index      integer     NOT NULL,
    leaf_hash       text        NOT NULL
);
SELECT create_hypertable('events', 'received_at', if_not_exists => TRUE, chunk_time_interval => INTERVAL '1 hour');
SELECT add_retention_policy('events', INTERVAL '24 hours', if_not_exists => TRUE);
CREATE INDEX IF NOT EXISTS events_log_id     ON events (log_id);
CREATE INDEX IF NOT EXISTS events_batch      ON events (batch_id);
CREATE INDEX IF NOT EXISTS events_src_ip     ON events (src_ip_pseudo, received_at DESC);
CREATE INDEX IF NOT EXISTS events_subject    ON events (subject_pseudo, received_at DESC);
CREATE INDEX IF NOT EXISTS events_action     ON events (action, received_at DESC);
CREATE INDEX IF NOT EXISTS events_event_type ON events (event_type, received_at DESC);

-- Chaîne de garde : un maillon par lot accepté.
-- batch_id UNIQUE = détection du rejeu ; previous_hash UNIQUE = aucune branche possible.
CREATE TABLE IF NOT EXISTS custody (
    seq              bigserial   PRIMARY KEY,
    batch_id         uuid        NOT NULL UNIQUE,
    source_module    text        NOT NULL,
    key_fingerprint  text        NOT NULL,
    created_at       text        NOT NULL,          -- valeur exacte de l'enveloppe
    received_at      timestamptz NOT NULL DEFAULT now(),
    event_count      integer     NOT NULL,
    payload_hash     text        NOT NULL,
    merkle_root      text        NOT NULL,
    previous_hash    text        NOT NULL UNIQUE,
    current_hash     text        NOT NULL UNIQUE,
    signature_valid  boolean     NOT NULL,
    pow_nonce        bigint      NOT NULL,
    pow_difficulty   integer     NOT NULL,
    pow_validated_at timestamptz NOT NULL DEFAULT now(),
    storage          jsonb       NOT NULL DEFAULT '{}'::jsonb,  -- {"n1": {"key", "version_id", "sha256"}, "n2": ..., "n3": ...}
    integrity_status text        NOT NULL DEFAULT 'pending',     -- pending | valid | corrupt | restored | failed
    last_verified_at timestamptz
);

-- Preuves minimales des lots refusés (jamais le contenu du lot).
CREATE TABLE IF NOT EXISTS rejections (
    id            bigserial   PRIMARY KEY,
    at            timestamptz NOT NULL DEFAULT now(),
    batch_id      text,
    sender_pseudo text        NOT NULL,   -- HMAC(HK_HMAC_KEY, source_module|ip), 16 caractères hex
    cause         text        NOT NULL,   -- structure | pow | hash | key | signature | clock | replay
    http_code     integer     NOT NULL
);
CREATE INDEX IF NOT EXISTS rejections_at ON rejections (at DESC);

-- Journal d'audit chaîné : accès forensiques, refus, exports, effacements, incidents.
CREATE TABLE IF NOT EXISTS audit_log (
    seq           bigserial   PRIMARY KEY,
    at            timestamptz NOT NULL DEFAULT now(),
    action        text        NOT NULL,   -- forensic_search | forensic_denied | export | erase | integrity_incident | restore ...
    role          text,
    case_id       text,
    reason        text,
    result        text        NOT NULL,   -- allowed | denied | success | failed
    details       jsonb       NOT NULL DEFAULT '{}'::jsonb,  -- jamais de donnée personnelle en clair
    previous_hash text        NOT NULL,
    current_hash  text        NOT NULL UNIQUE
);

-- Incidents d'intégrité (détection puis réparation).
CREATE TABLE IF NOT EXISTS integrity_incidents (
    id              bigserial   PRIMARY KEY,
    detected_at     timestamptz NOT NULL DEFAULT now(),
    batch_id        uuid,
    node            text        NOT NULL,
    object_key      text        NOT NULL,
    expected_sha256 text        NOT NULL,
    found_sha256    text,
    status          text        NOT NULL DEFAULT 'open',  -- open | restored | failed
    resolved_at     timestamptz
);

-- Clés de données par sujet (chiffrées par HK_MASTER_KEY) pour le crypto-effacement.
CREATE TABLE IF NOT EXISTS subject_keys (
    subject_pseudo text        PRIMARY KEY,
    wrapped_key    bytea,                   -- NULL après effacement
    created_at     timestamptz NOT NULL DEFAULT now(),
    destroyed_at   timestamptz
);
