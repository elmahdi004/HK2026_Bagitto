"""API HK 2026 — « Chronique de confiance », équipe chronos.

Un seul service FastAPI porte tout le cycle de vie :

- réception des lots signés (7 contrôles dans l'ordre imposé) ;
- nettoyage (secrets masqués, pseudonymes HMAC, chiffrement AES-GCM par sujet) ;
- écriture durable en base chaude (transaction unique : `custody` + `events` + manifeste) ;
- réplication vers les trois MinIO en tâche de fond (N1/N2/N3 + rattrapage) ;
- vérificateur d'intégrité (SHA-256 attendu depuis la base/manifeste, jamais depuis N1),
  réparation automatique depuis N2 et vérification des deux chaînes (garde + audit) ;
- recherche forensique contrôlée avec preuve Merkle et journal d'audit chaîné ;
- crypto-effacement par destruction de la clé de données du sujet.

Aucune valeur de configuration n'est codée en dur : tout vient de l'environnement
injecté par le jury (voir `config.py`).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from typing import Any

try:  # accélérateur JSON (roue fournie) ; repli stdlib pour les tests hors image
    import orjson
except ImportError:  # pragma: no cover
    orjson = None

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from psycopg import errors as pg_errors
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from . import hklib
from .archive import ArchiveBundle, build_archive, iso_z
from .config import Settings
from .metrics import init_label_sets, metrics
from .minio_store import BUCKET, NODES, MinioStore
from .privacy import (
    decrypt_for_subject,
    derive_kek,
    new_subject_key,
    redact_secrets,
    unwrap_subject_key,
    wrap_subject_key,
)
from .validation import StructureError, canonical_events, parse_datetime, validate_batch

MAX_PAGE_SIZE = 100
MAX_PAGE = 50
VERIFY_SAMPLE = 24
VERIFY_WORKERS = 8
REPLICATION_WORKERS = 6
REPLICATION_LIMIT = 200
REPLICATION_MAX_PAYLOADS = 800
# Regroupement des écritures chaudes : un seul commit et un seul COPY pour
# plusieurs lots arrivés ensemble, sans changer l'ordre de la chaîne de garde.
WRITE_GROUP_MAX = 16
# Si la file de réplication est saturée, les octets sont déposés sur ce disque
# local avant d'être oubliés de la mémoire : un redémarrage de N1 ne peut plus
# laisser un lot durable en base sans aucune copie reconstructible.
REPLICATION_SPOOL_DIR = Path("/tmp/hk-repl-spool")

# Extension du schéma fourni. La migration 002 le crée sur un volume neuf ;
# l'API le rejoue au démarrage pour les volumes déjà existants.
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS batch_manifests (
    batch_id       uuid        PRIMARY KEY REFERENCES custody(batch_id) ON DELETE CASCADE,
    merkle_root    text        NOT NULL,
    payload_hash   text        NOT NULL,
    object_sha256  text        NOT NULL,
    manifest_bytes bytea       NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS storage_objects (
    node        text        NOT NULL,
    object_key  text        NOT NULL,
    kind        text        NOT NULL,
    batch_id    uuid,
    size_bytes  bigint      NOT NULL,
    sha256      text        NOT NULL,
    version_id  text,
    written_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (node, object_key)
);
CREATE INDEX IF NOT EXISTS storage_objects_batch_idx ON storage_objects (batch_id, node, kind);
ALTER TABLE custody ADD COLUMN IF NOT EXISTS storage_complete boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS custody_storage_pending_idx ON custody (received_at DESC)
    WHERE storage_complete = false;
CREATE INDEX IF NOT EXISTS custody_last_verified_idx ON custody (last_verified_at);
CREATE INDEX IF NOT EXISTS custody_received_idx ON custody (received_at DESC);
CREATE INDEX IF NOT EXISTS incidents_open_idx ON integrity_incidents (status, object_key);
CREATE INDEX IF NOT EXISTS audit_lookup_idx ON audit_log (action, result, at DESC);
CREATE INDEX IF NOT EXISTS rejections_cause_idx ON rejections (cause, at DESC);
-- Index d'écriture inutiles pour les requêtes réellement servies : chacun
-- ajoutait ~5 ms au COPY de 500 événements, soit ~15 % du budget d'ingestion.
DROP INDEX IF EXISTS events_subject;
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
DROP INDEX IF EXISTS events_log_id;
DROP INDEX IF EXISTS custody_storage_gin;
"""

COPY_EVENTS_SQL = (
    "COPY events (received_at, log_id, batch_id, event_ts, source_type, source_node,"
    " src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo, action, status,"
    " event_type, content_masked, leaf_index, leaf_hash) FROM STDIN"
)

AUDIT_ACTIONS = (
    "forensic_search",
    "forensic_decrypt",
    "export",
    "erase",
    "integrity_incident",
    "restore",
    "integrity_verify",
    "audit_access",
)


class ReplayDetected(Exception):
    """Le lot a déjà été accepté (contrainte UNIQUE sur custody.batch_id)."""


class CopyBufferFailed(Exception):
    """Le tampon COPY a été refusé : repli sur l'écriture ligne par ligne."""


class WriteItem:
    """Un lot en attente d'écriture chaude (file de group commit)."""

    __slots__ = ("batch", "bundle", "received_at", "future", "queued_at")

    def __init__(self, batch: dict[str, Any], bundle: ArchiveBundle,
                 received_at: datetime, future: asyncio.Future[tuple[int, str]],
                 queued_at: float) -> None:
        self.batch = batch
        self.bundle = bundle
        self.received_at = received_at
        self.future = future
        self.queued_at = queued_at


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def audit_at_text(value: datetime) -> str:
    """Horodatage canonique du journal : toujours UTC, toujours 6 décimales."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def audit_hash(previous_hash: str, action: str, at: datetime, role: str | None,
               case_id: str | None, reason: str | None, result: str,
               details: dict[str, Any]) -> str:
    """Maillon d'audit : SHA-256(previous_hash || canonical_json(contenu))."""
    payload = {
        "action": action,
        "at": audit_at_text(at),
        "case_id": case_id,
        "details": details,
        "reason": reason,
        "result": result,
        "role": role,
    }
    return hashlib.sha256(previous_hash.encode("utf-8") + hklib.canonical_json(payload)).hexdigest()


def _int_param(request: Request, name: str, default: int, minimum: int) -> int:
    raw = request.query_params.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return max(value, minimum)


def _bearer_ok(request: Request, token: str) -> bool:
    header = request.headers.get("authorization", "")
    match = re.fullmatch(r"Bearer\s+(.+)", header.strip(), flags=re.IGNORECASE)
    if not match or not token:
        return False
    return hmac.compare_digest(match.group(1).strip(), token)


def _header_equals(request: Request, name: str, expected: str) -> bool:
    value = request.headers.get(name, "")
    if not value or not expected:
        return False
    return hmac.compare_digest(value, expected)


def _approvals_ok(request: Request, settings: Settings) -> bool:
    return (
        _header_equals(request, "x-hk-approval-a", settings.approval_a)
        and _header_equals(request, "x-hk-approval-b", settings.approval_b)
    )


def _approvals_attempted(request: Request) -> bool:
    return bool(request.headers.get("x-hk-approval-a") or request.headers.get("x-hk-approval-b"))


def _sender_pseudo(settings: Settings, source_module: str | None, client_ip: str) -> str:
    return hklib.pseudonym(settings.hmac_key, f"{source_module or 'inconnu'}|{client_ip}")


def _error(code: int, cause: str, detail: str, batch_id: str | None = None) -> JSONResponse:
    body: dict[str, Any] = {"error": cause, "detail": detail}
    if batch_id:
        body["batch_id"] = batch_id
    return JSONResponse(body, status_code=code)


async def ensure_schema(app: FastAPI) -> None:
    async with app.state.db.connection(timeout=30) as conn:
        for statement in SCHEMA_SQL.split(";"):
            if statement.strip():
                await conn.execute(statement)


async def _db_ready(app: FastAPI, timeout_s: int = 90) -> None:
    deadline = time.monotonic() + timeout_s
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                await conn.execute("SELECT 1")
            return
        except Exception as exc:  # noqa: BLE001 - la base peut encore démarrer
            last_error = exc
            await asyncio.sleep(1)
    raise RuntimeError(f"base chaude indisponible: {type(last_error).__name__}")


async def write_audit(app: FastAPI, action: str, result: str, *, role: str | None = None,
                      case_id: str | None = None, reason: str | None = None,
                      details: dict[str, Any] | None = None) -> str:
    """Ajoute un maillon au journal d'audit et met à jour la métrique associée.

    Le verrou sérialise l'ajout : deux lignes ne peuvent pas partager le même
    `previous_hash`. Le hash est calculé depuis la tête réellement lue en base.
    """
    payload = details or {}
    clean_reason = redact_secrets(reason)[0] if reason else None
    async with app.state.audit_lock:
        at = utcnow()
        async with app.state.db.connection(timeout=10) as conn:
            async with conn.transaction():
                cur = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                row = await cur.fetchone()
                previous = row["current_hash"] if row else hklib.GENESIS_HASH
                current = audit_hash(previous, action, at, role, case_id, clean_reason, result, payload)
                await conn.execute(
                    "INSERT INTO audit_log (at, action, role, case_id, reason, result, details,"
                    " previous_hash, current_hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (at, action, role, case_id, clean_reason, result, Jsonb(payload), previous, current),
                )
    metrics.audit_entries.labels(action=action, result=result).inc()
    return current


async def load_subject_keys(app: FastAPI, pseudos: list[str]) -> dict[str, bytes | None]:
    """Charge (ou crée) la clé de données de chaque sujet, chiffrée par HK_MASTER_KEY.

    Un sujet déjà effacé garde `wrapped_key = NULL` : on ne recrée jamais de clé
    pour lui. Les nouveaux événements le concernant sont chiffrés avec une clé
    éphémère jamais conservée, donc illisibles pour toujours.
    """
    unique = sorted({p for p in pseudos if p})
    cache: dict[str, bytes | None] = app.state.key_cache
    missing = [p for p in unique if p not in cache]
    if not missing:
        return {p: cache[p] for p in unique}

    kek = app.state.kek
    async with app.state.key_lock:
        missing = [p for p in unique if p not in cache]
        if not missing:
            return {p: cache[p] for p in unique}
        async with app.state.db.connection(timeout=10) as conn:
            async with conn.transaction():
                cur = await conn.execute(
                    "SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                    (missing,),
                )
                found = {row["subject_pseudo"]: row["wrapped_key"] for row in await cur.fetchall()}
                for pseudo in missing:
                    if pseudo in found:
                        wrapped = found[pseudo]
                        cache[pseudo] = unwrap_subject_key(kek, bytes(wrapped), pseudo) if wrapped is not None else None
                        continue
                    key = new_subject_key()
                    wrapped = wrap_subject_key(kek, key, pseudo)
                    cur = await conn.execute(
                        "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s)"
                        " ON CONFLICT (subject_pseudo) DO NOTHING",
                        (pseudo, wrapped),
                    )
                    if cur.rowcount:
                        cache[pseudo] = key
                    else:
                        cur = await conn.execute(
                            "SELECT wrapped_key FROM subject_keys WHERE subject_pseudo = %s", (pseudo,)
                        )
                        other = await cur.fetchone()
                        value = other["wrapped_key"] if other else None
                        cache[pseudo] = unwrap_subject_key(kek, bytes(value), pseudo) if value is not None else None
    return {p: cache.get(p) for p in unique}


async def record_rejection(app: FastAPI, *, code: int, cause: str, detail: str,
                           batch_id: str | None, source_module: str | None,
                           client_ip: str) -> JSONResponse:
    """Preuve minimale d'un refus : jamais le contenu du lot."""
    metrics.rejections.labels(cause=cause).inc()
    metrics.batches.labels(result="rejected").inc()
    settings: Settings = app.state.settings
    sender = _sender_pseudo(settings, source_module, client_ip)
    try:
        async with app.state.db.connection(timeout=5) as conn:
            await conn.execute(
                "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code)"
                " VALUES (%s, %s, %s, %s)",
                (batch_id, sender, cause, code),
            )
    except Exception:  # noqa: BLE001 - le code HTTP imposé reste prioritaire
        pass
    return _error(code, cause, detail, batch_id)


async def store_inventory(app: FastAPI, rows: list[tuple[Any, ...]]) -> None:
    """Enregistre des objets réellement écrits (inventaire local par nœud)."""
    if not rows:
        return
    try:
        async with app.state.db.connection(timeout=5) as conn:
            async with conn.cursor() as cur:
                await cur.executemany(
                    "INSERT INTO storage_objects (node, object_key, kind, batch_id, size_bytes,"
                    " sha256, version_id, written_at) VALUES (%s, %s, %s, %s, %s, %s, %s, now())"
                    " ON CONFLICT (node, object_key) DO UPDATE SET size_bytes = EXCLUDED.size_bytes,"
                    " sha256 = EXCLUDED.sha256, version_id = EXCLUDED.version_id, written_at = now()",
                    rows,
                )
    except Exception:  # noqa: BLE001 - l'inventaire est reconstructible par réconciliation
        pass


async def merge_storage(app: FastAPI, batch_id: str, node: str, entry: dict[str, Any]) -> None:
    try:
        async with app.state.db.connection(timeout=5) as conn:
            await conn.execute(
                "UPDATE custody SET storage = coalesce(storage, '{}'::jsonb) || %s::jsonb"
                " WHERE batch_id = %s",
                (json.dumps({node: entry}), batch_id),
            )
    except Exception:  # noqa: BLE001
        pass


def object_key(batch_id: str) -> str:
    return f"batches/{batch_id}.json"


def manifest_key(batch_id: str) -> str:
    return f"manifests/{batch_id}.json"


async def write_payload(app: FastAPI, node: str, *, batch_id: str,
                        object_bytes: bytes | None, manifest_bytes: bytes,
                        object_sha: str, need_object: bool,
                        need_manifest: bool) -> tuple[list[tuple[Any, ...]], dict[str, Any] | None]:
    """Écrit sur un nœud ce qui manque : l'objet, puis son manifeste (N2/N3).

    N1 ne reçoit que l'objet (le manifeste exigé par le sujet vit sur N2/N3) ;
    cela divise par deux le nombre d'écritures du nœud chaud.
    """
    rows: list[tuple[Any, ...]] = []
    object_entry: dict[str, Any] | None = None
    key = object_key(batch_id)
    if need_object and object_bytes is not None:
        try:
            version = await app.state.store.put(node, key, object_bytes, timeout=3.0)
            rows.append((node, key, "object", batch_id, len(object_bytes), object_sha, version))
            object_entry = {"key": key, "version_id": version, "sha256": object_sha}
            metrics.replication_writes.labels(node=node, result="ok").inc()
        except Exception:  # noqa: BLE001
            metrics.replication_writes.labels(node=node, result="failed").inc()
    if need_manifest:
        mkey = manifest_key(batch_id)
        try:
            msha = hashlib.sha256(manifest_bytes).hexdigest()
            mversion = await app.state.store.put(node, mkey, manifest_bytes, timeout=3.0)
            rows.append((node, mkey, "manifest", batch_id, len(manifest_bytes), msha, mversion))
            metrics.replication_writes.labels(node=node, result="ok").inc()
        except Exception:  # noqa: BLE001
            metrics.replication_writes.labels(node=node, result="failed").inc()
    return rows, object_entry


async def load_replication_context(app: FastAPI, batch_id: str) -> tuple[dict[str, Any] | None, dict[str, set[str]]]:
    """Manifeste attendu + inventaire des copies déjà écrites, en une connexion."""
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            "SELECT object_sha256, manifest_bytes FROM batch_manifests WHERE batch_id = %s",
            (batch_id,),
        )
        manifest = await cur.fetchone()
        if manifest is None:
            return None, {}
        cur = await conn.execute(
            "SELECT node, kind FROM storage_objects WHERE batch_id = %s", (batch_id,)
        )
        state: dict[str, set[str]] = {}
        for row in await cur.fetchall():
            state.setdefault(row["node"], set()).add(row["kind"])
    return manifest, state


async def save_storage_progress(app: FastAPI, batch_id: str, rows: list[tuple[Any, ...]],
                                entries: dict[str, dict[str, Any]], complete: bool) -> None:
    """Un seul aller-retour base pour l'inventaire, l'état JSON et le drapeau."""
    if not rows and not entries and not complete:
        return
    try:
        async with app.state.db.connection(timeout=5) as conn:
            async with conn.transaction():
                if rows:
                    async with conn.cursor() as cur:
                        await cur.executemany(
                            "INSERT INTO storage_objects (node, object_key, kind, batch_id, size_bytes,"
                            " sha256, version_id, written_at) VALUES (%s, %s, %s, %s, %s, %s, %s, now())"
                            " ON CONFLICT (node, object_key) DO UPDATE SET size_bytes = EXCLUDED.size_bytes,"
                            " sha256 = EXCLUDED.sha256, version_id = EXCLUDED.version_id, written_at = now()",
                            rows,
                        )
                if entries:
                    await conn.execute(
                        "UPDATE custody SET storage = coalesce(storage, '{}'::jsonb) || %s::jsonb"
                        " WHERE batch_id = %s",
                        (json.dumps(entries), batch_id),
                    )
                if complete:
                    await conn.execute(
                        "UPDATE custody SET storage_complete = true"
                        " WHERE batch_id = %s AND storage_complete = false",
                        (batch_id,),
                    )
    except Exception:  # noqa: BLE001 - la réconciliation reconstruira l'inventaire
        pass


def storage_is_complete(state: dict[str, set[str]]) -> bool:
    for node in NODES:
        if "object" not in state.get(node, set()):
            return False
        if node in ("n2", "n3") and "manifest" not in state.get(node, set()):
            return False
    return True


async def replicate_batch(app: FastAPI, batch_id: str,
                          payload: tuple[bytes, bytes, str] | None = None) -> None:
    """Complète les copies manquantes d'un lot sur N1/N2/N3 et leurs manifestes.

    Le chemin nominal utilise les octets déjà en mémoire (aucun GET) ; après un
    redémarrage, la réconciliation relit l'objet sain depuis un autre nœud.
    """
    manifest_started = time.perf_counter()
    manifest_cpu = time.thread_time()
    manifest, state = await load_replication_context(app, batch_id)
    metrics.replication_stage.labels(stage="context").observe(time.perf_counter() - manifest_started)
    metrics.replication_stage_cpu.labels(stage="context").observe(time.thread_time() - manifest_cpu)
    if manifest is None:
        return
    expected_sha = manifest["object_sha256"]
    manifest_bytes = bytes(manifest["manifest_bytes"])
    if storage_is_complete(state):
        clear_replication_spool(app, batch_id)
        await save_storage_progress(app, batch_id, [], {}, True)
        return

    def missing(node: str) -> tuple[bool, bool]:
        have = state.get(node, set())
        return "object" not in have, node in ("n2", "n3") and "manifest" not in have

    targets = [node for node in NODES if any(missing(node))]
    object_bytes = payload[0] if payload is not None else None
    if object_bytes is None:
        spooled = await read_replication_spool(app, batch_id)
        if spooled is not None and hashlib.sha256(spooled[0]).hexdigest() == expected_sha:
            object_bytes, manifest_bytes = spooled
        else:
            clear_replication_spool(app, batch_id)
    if object_bytes is None and any(missing(node)[0] for node in targets):
        object_bytes = await read_expected_object(app, batch_id, expected_sha)
        if object_bytes is None:
            return

    async def write_one(node: str) -> tuple[str, list[tuple[Any, ...]], dict[str, Any] | None]:
        if not app.state.storage_health.get(node, True):
            return node, [], None
        need_object, need_manifest = missing(node)
        rows, entry = await write_payload(
            app, node,
            batch_id=batch_id,
            object_bytes=object_bytes,
            manifest_bytes=manifest_bytes,
            object_sha=expected_sha,
            need_object=need_object,
            need_manifest=need_manifest,
        )
        return node, rows, entry

    results = await asyncio.gather(*(write_one(node) for node in targets))
    rows: list[tuple[Any, ...]] = []
    entries: dict[str, dict[str, Any]] = {}
    have_state = {node: set(state.get(node, set())) for node in NODES}
    for node, node_rows, entry in results:
        rows.extend(node_rows)
        if entry is not None:
            entries[node] = entry
        for row in node_rows:
            have_state.setdefault(node, set()).add(row[2])
    complete = storage_is_complete(have_state)
    progress_started = time.perf_counter()
    progress_cpu = time.thread_time()
    await save_storage_progress(app, batch_id, rows, entries, complete)
    metrics.replication_stage.labels(stage="progress").observe(time.perf_counter() - progress_started)
    metrics.replication_stage_cpu.labels(stage="progress").observe(time.thread_time() - progress_cpu)
    if complete:
        clear_replication_spool(app, batch_id)


def replication_spool_paths(app: FastAPI, batch_id: str) -> tuple[Path, Path]:
    base = app.state.repl_spool / batch_id
    return base.with_suffix(".obj"), base.with_suffix(".man")


def store_replication_spool(app: FastAPI, batch_id: str,
                            payload: tuple[bytes, bytes, str]) -> None:
    """Filet de sécurité hors mémoire : octets d'origine avant l'oubli.

    Le chemin nominal (file non saturée) ne touche jamais le disque. En cas de
    panne prolongée d'un nœud, l'écriture de 300 Ko reste rare et bornée.
    """
    try:
        obj_path, man_path = replication_spool_paths(app, batch_id)
        app.state.repl_spool.mkdir(parents=True, exist_ok=True)
        obj_path.write_bytes(payload[0])
        man_path.write_bytes(payload[1])
    except OSError:
        pass


async def read_replication_spool(app: FastAPI, batch_id: str) -> tuple[bytes, bytes] | None:
    obj_path, man_path = replication_spool_paths(app, batch_id)
    try:
        return await asyncio.to_thread(obj_path.read_bytes), await asyncio.to_thread(man_path.read_bytes)
    except OSError:
        return None


def clear_replication_spool(app: FastAPI, batch_id: str) -> None:
    for path in replication_spool_paths(app, batch_id):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def schedule_replication(app: FastAPI, batch_id: str,
                         payload: tuple[bytes, bytes, str] | None = None) -> None:
    if batch_id in app.state.repl_queued:
        return
    app.state.repl_queued.add(batch_id)
    if payload is not None and app.state.repl_queue.qsize() >= REPLICATION_MAX_PAYLOADS:
        store_replication_spool(app, batch_id, payload)
        payload = None
    app.state.repl_queue.put_nowait((batch_id, payload))


async def replication_worker(app: FastAPI) -> None:
    while True:
        batch_id, payload = await app.state.repl_queue.get()
        try:
            await replicate_batch(app, batch_id, payload)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - réessayé par la réconciliation
            pass
        finally:
            app.state.repl_queued.discard(batch_id)
            app.state.repl_queue.task_done()


async def load_manifest_row(app: FastAPI, batch_id: str) -> dict[str, Any] | None:
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            "SELECT batch_id, merkle_root, payload_hash, object_sha256, manifest_bytes"
            " FROM batch_manifests WHERE batch_id = %s",
            (batch_id,),
        )
        return await cur.fetchone()


async def inventory_state(app: FastAPI, batch_id: str) -> dict[str, set[str]]:
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            "SELECT node, kind FROM storage_objects WHERE batch_id = %s", (batch_id,)
        )
        state: dict[str, set[str]] = {}
        for row in await cur.fetchall():
            state.setdefault(row["node"], set()).add(row["kind"])
        return state


async def read_expected_object(app: FastAPI, batch_id: str, expected_sha: str,
                               exclude: str | None = None) -> bytes | None:
    """Lit l'objet depuis un nœud sain et vérifie son empreinte avant de le répliquer."""
    key = object_key(batch_id)
    for node in NODES:
        if node == exclude:
            continue
        try:
            data = await app.state.store.get(node, key, timeout=3.0)
        except Exception:  # noqa: BLE001
            continue
        if data is not None and hashlib.sha256(data).hexdigest() == expected_sha:
            return data
    return None


async def reconcile_loop(app: FastAPI) -> None:
    """Recopie les lots incomplets (panne d'un nœud, écriture N1 ratée, reprise)."""
    await asyncio.sleep(2)
    while True:
        try:
            async with app.state.db.connection(timeout=5) as conn:
                cur = await conn.execute(
                    "SELECT batch_id FROM custody WHERE NOT storage_complete"
                    " ORDER BY received_at DESC LIMIT %s",
                    (REPLICATION_LIMIT,),
                )
                rows = await cur.fetchall()
            for row in rows:
                schedule_replication(app, str(row["batch_id"]))
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(3)


async def replication_metrics_loop(app: FastAPI) -> None:
    """Retard et objets en attente par nœud (tableau de bord F)."""
    while True:
        try:
            async with app.state.db.connection(timeout=5) as conn:
                for node in NODES:
                    cur = await conn.execute(
                        "SELECT count(*) AS pending, min(c.received_at) AS oldest FROM custody c"
                        " WHERE NOT EXISTS (SELECT 1 FROM storage_objects so WHERE so.node = %s"
                        " AND so.batch_id = c.batch_id AND so.kind = 'object')",
                        (node,),
                    )
                    row = await cur.fetchone()
                    pending = int(row["pending"] or 0)
                    metrics.replication_pending.labels(node=node).set(pending)
                    if pending and row["oldest"] is not None:
                        lag = max(0.0, (utcnow() - row["oldest"]).total_seconds())
                    else:
                        lag = 0.0
                    metrics.replication_lag.labels(node=node).set(lag)
                    app.state.repl_stats[node] = {"pending": pending, "lag": lag}
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(2)


async def storage_watch(app: FastAPI) -> None:
    """Disponibilité des trois MinIO toutes les 5 s (hk_storage_healthy)."""
    while True:
        try:
            results = await asyncio.gather(
                *(app.state.store.bucket_ok(node, timeout=2.0) for node in NODES)
            )
            for node, ok in zip(NODES, results):
                app.state.storage_health[node] = bool(ok)
                metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(5)


async def pow_decay_loop(app: FastAPI) -> None:
    """Fait glisser la fenêtre PoW même sans requête (difficulté 6/8 bits)."""
    while True:
        window_total = await prune_pow_window(app)
        metrics.pow_window_events.set(window_total)
        metrics.pow_difficulty.set(8 if window_total > 20000 else 6)
        await asyncio.sleep(0.25)


async def prune_pow_window(app: FastAPI) -> int:
    async with app.state.pow_lock:
        cutoff = time.monotonic() - 1.0
        window: deque[tuple[float, int]] = app.state.pow_window
        while window and window[0][0] < cutoff:
            window.popleft()
        return sum(count for _, count in window)


async def register_pow_window(app: FastAPI, event_count: int) -> int:
    """Ajoute le lot reçu à la fenêtre et renvoie la difficulté exigée.

    Conformément au sujet, la fenêtre compte les événements *reçus* (lot courant
    compris), même si leur preuve de travail est invalide : une montée à
    50 000 événements/s doit publier 8 bits en moins de 2 s.
    """
    async with app.state.pow_lock:
        now = time.monotonic()
        cutoff = now - 1.0
        window: deque[tuple[float, int]] = app.state.pow_window
        while window and window[0][0] < cutoff:
            window.popleft()
        total = sum(count for _, count in window) + event_count
        window.append((now, event_count))
    metrics.pow_window_events.set(total)
    required = 8 if total > 20000 else 6
    metrics.pow_difficulty.set(required)
    return required


async def db_watch(app: FastAPI) -> None:
    """Toutes les 5 s : compteurs de synthèse lus directement en base."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody) AS links,"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL) AS active,"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL) AS erased,"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open') AS open_incidents"
                )
                row = await cur.fetchone()
            metrics.custody_chain_length.set(int(row["links"]))
            metrics.privacy_subjects.labels(state="active").set(int(row["active"]))
            metrics.privacy_subjects.labels(state="erased").set(int(row["erased"]))
            metrics.integrity_incidents_open.set(int(row["open_incidents"]))
            pool_stats = app.state.db.get_stats()
            metrics.pool_size.set(int(pool_stats.get("pool_size", 0)))
            metrics.pool_idle.set(int(pool_stats.get("pool_available", 0)))
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(5)


async def analyze_loop(app: FastAPI) -> None:
    """Rafraîchit les statistiques de `events` pour `approximate_row_count`.

    TimescaleDB renvoie 0 tant que les chunks récents n'ont pas été analysés :
    le tableau de bord de synthèse lirait alors « 0 événement ». Un ANALYZE
    périodique garde la mesure véridique sous charge. Une passe complète coûte
    quelques secondes sur un gros volume : on l'espace à 120 s ; l'exporteur
    complète l'estimation avec la somme exacte de `custody.event_count`.
    """
    await asyncio.sleep(10)
    while True:
        try:
            async with app.state.db.connection(timeout=15) as conn:
                await conn.execute("ANALYZE events")
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(120)


async def verify_custody_chain(app: FastAPI) -> bool:
    """Recalcule toute la chaîne de garde depuis GENESIS."""
    async with app.state.db.connection(timeout=15) as conn:
        cur = await conn.execute(
            "SELECT batch_id, source_module, created_at, payload_hash, merkle_root,"
            " previous_hash, current_hash, pow_nonce, pow_difficulty FROM custody ORDER BY seq"
        )
        rows = await cur.fetchall()
    previous = hklib.GENESIS_HASH
    valid = True
    for row in rows:
        expected = hklib.custody_hash(
            previous,
            str(row["batch_id"]),
            row["payload_hash"],
            row["merkle_root"],
            row["created_at"],
            row["source_module"],
            int(row["pow_nonce"]),
            int(row["pow_difficulty"]),
        )
        if row["previous_hash"] != previous or row["current_hash"] != expected:
            valid = False
            break
        previous = row["current_hash"]
    app.state.chain_valid["custody"] = valid
    metrics.chain_valid.labels(chain="custody").set(1 if valid else 0)
    return valid


async def verify_audit_chain(app: FastAPI) -> bool:
    """Recalcule le journal d'audit : même formule que write_audit."""
    async with app.state.db.connection(timeout=15) as conn:
        cur = await conn.execute(
            "SELECT at, action, role, case_id, reason, result, details, previous_hash,"
            " current_hash FROM audit_log ORDER BY seq"
        )
        rows = await cur.fetchall()
    previous = hklib.GENESIS_HASH
    valid = True
    for row in rows:
        expected = audit_hash(
            previous,
            row["action"],
            row["at"],
            row["role"],
            row["case_id"],
            row["reason"],
            row["result"],
            row["details"] or {},
        )
        if row["previous_hash"] != previous or row["current_hash"] != expected:
            valid = False
            break
        previous = row["current_hash"]
    app.state.chain_valid["audit"] = valid
    metrics.chain_valid.labels(chain="audit").set(1 if valid else 0)
    return valid


async def open_integrity_incident(app: FastAPI, *, batch_id: str, key: str,
                                  expected: str, found: str | None) -> bool:
    """Ouvre un incident unique (pas de doublon à chaque passage). Renvoie True si nouveau."""
    try:
        async with app.state.db.connection(timeout=5) as conn:
            async with conn.transaction():
                cur = await conn.execute(
                    "SELECT id FROM integrity_incidents WHERE batch_id = %s AND node = 'n1'"
                    " AND status = 'open' ORDER BY id DESC LIMIT 1",
                    (batch_id,),
                )
                existing = await cur.fetchone()
                if existing is not None:
                    return False
                await conn.execute(
                    "INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256,"
                    " found_sha256, status) VALUES (%s, 'n1', %s, %s, %s, 'open')",
                    (batch_id, key, expected, found),
                )
                await conn.execute(
                    "UPDATE custody SET integrity_status = 'corrupt' WHERE batch_id = %s", (batch_id,)
                )
    except Exception:  # noqa: BLE001 - réessayé au prochain passage
        return False
    metrics.integrity_incidents.inc()
    await write_audit(
        app,
        "integrity_incident",
        "failed",
        role="system",
        details={
            "batch_id": batch_id,
            "node": "n1",
            "object_key": key,
            "expected_sha256": expected,
            "found_sha256": found,
        },
    )
    return True


async def repair_from_n2(app: FastAPI, *, batch_id: str, expected: str, found: str | None) -> bool:
    """Recopie l'objet sain depuis N2 vers N1 et clôt l'incident."""
    key = object_key(batch_id)
    try:
        data = await app.state.store.get("n2", key, timeout=3.0)
    except Exception:  # noqa: BLE001
        return False
    if data is None or hashlib.sha256(data).hexdigest() != expected:
        return False
    try:
        version = await app.state.store.put("n1", key, data, timeout=3.0)
    except Exception:  # noqa: BLE001
        return False
    await store_inventory(
        app, [("n1", key, "object", batch_id, len(data), expected, version)]
    )
    await merge_storage(app, batch_id, "n1", {"key": key, "version_id": version, "sha256": expected})
    try:
        async with app.state.db.connection(timeout=5) as conn:
            async with conn.transaction():
                await conn.execute(
                    "UPDATE integrity_incidents SET status = 'restored', resolved_at = now(),"
                    " found_sha256 = coalesce(found_sha256, %s) WHERE batch_id = %s"
                    " AND node = 'n1' AND status = 'open'",
                    (found, batch_id),
                )
                await conn.execute(
                    "UPDATE custody SET integrity_status = 'restored', last_verified_at = now()"
                    " WHERE batch_id = %s",
                    (batch_id,),
                )
    except Exception:  # noqa: BLE001
        return False
    metrics.restorations.labels(source="n2", target="n1").inc()
    metrics.replication_writes.labels(node="n1", result="ok").inc()
    await write_audit(
        app,
        "restore",
        "success",
        role="system",
        details={"batch_id": batch_id, "source": "n2", "target": "n1", "object_key": key},
    )
    return True


async def verification_batch_ids(app: FastAPI, full: bool) -> list[str]:
    async with app.state.db.connection(timeout=10) as conn:
        if full:
            cur = await conn.execute("SELECT batch_id FROM custody ORDER BY seq")
            return [str(row["batch_id"]) for row in await cur.fetchall()]
        cur = await conn.execute(
            "(SELECT c.batch_id FROM custody c WHERE c.last_verified_at IS NULL"
            " ORDER BY c.received_at ASC LIMIT %s)"
            " UNION (SELECT c.batch_id FROM custody c ORDER BY c.received_at DESC LIMIT %s)"
            " UNION (SELECT i.batch_id FROM integrity_incidents i WHERE i.status = 'open'"
            " AND i.batch_id IS NOT NULL)",
            (VERIFY_SAMPLE // 2, VERIFY_SAMPLE),
        )
        return [str(row["batch_id"]) for row in await cur.fetchall()]


async def verify_integrity_pass(app: FastAPI, *, full: bool = False) -> dict[str, Any]:
    """Un passage du vérificateur : lectures N1, incidents, réparation, chaînes."""
    started = time.perf_counter()
    detected = 0
    restored = 0
    verified = 0
    async with app.state.verify_lock:
        batch_ids = await verification_batch_ids(app, full)
        rows: list[dict[str, Any]] = []
        if batch_ids:
            async with app.state.db.connection(timeout=10) as conn:
                cur = await conn.execute(
                    "SELECT c.batch_id, c.storage, m.object_sha256 FROM custody c"
                    " JOIN batch_manifests m ON m.batch_id = c.batch_id"
                    " WHERE c.batch_id = ANY(%s)",
                    (batch_ids,),
                )
                rows = await cur.fetchall()

        corrupt: list[tuple[str, str, str | None]] = []
        if rows and app.state.storage_health.get("n1", True):
            semaphore = asyncio.Semaphore(VERIFY_WORKERS)

            async def read_one(row: dict[str, Any]) -> tuple[dict[str, Any], bytes | None]:
                async with semaphore:
                    try:
                        data = await app.state.store.get("n1", object_key(str(row["batch_id"])), timeout=3.0)
                    except Exception:  # noqa: BLE001
                        data = None
                    return row, data

            reads = await asyncio.gather(*(read_one(row) for row in rows))
            valid_ids: list[str] = []
            for row, data in reads:
                batch_id = str(row["batch_id"])
                expected = row["object_sha256"]
                found = hashlib.sha256(data).hexdigest() if data is not None else None
                if data is not None:
                    verified += 1
                if found == expected:
                    valid_ids.append(batch_id)
                else:
                    corrupt.append((batch_id, expected, found))
            if valid_ids:
                try:
                    async with app.state.db.connection(timeout=10) as conn:
                        async with conn.cursor() as cur:
                            await cur.executemany(
                                "UPDATE custody SET integrity_status = 'valid', last_verified_at = now()"
                                " WHERE batch_id = %s",
                                [(batch_id,) for batch_id in valid_ids],
                            )
                except Exception:  # noqa: BLE001
                    pass

        for batch_id, expected, found in corrupt:
            key = object_key(batch_id)
            if await open_integrity_incident(
                app, batch_id=batch_id, key=key, expected=expected, found=found
            ):
                detected += 1
            if await repair_from_n2(app, batch_id=batch_id, expected=expected, found=found):
                restored += 1

        custody_ok = await verify_custody_chain(app)
        audit_ok = await verify_audit_chain(app)

    elapsed = time.perf_counter() - started
    app.state.last_verification_at = utcnow()
    app.state.verified_total += verified
    app.state.last_pass = {
        "at": app.state.last_verification_at,
        "duration_seconds": elapsed,
        "objects_checked": len(rows),
        "objects_verified": verified,
        "incidents_detected": detected,
        "restorations": restored,
        "chain_valid": {"custody": custody_ok, "audit": audit_ok},
    }
    metrics.integrity_objects_verified.inc(verified)
    metrics.integrity_last_verification.set(time.time())
    metrics.integrity_verification_seconds.observe(elapsed)
    return app.state.last_pass


async def integrity_loop(app: FastAPI) -> None:
    await asyncio.sleep(1)
    while True:
        try:
            await verify_integrity_pass(app)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(app.state.settings.integrity_interval_s)


async def build_bundle(app: FastAPI, batch: dict[str, Any], received_at: datetime,
                       canonical_event_bytes: list[bytes]) -> ArchiveBundle:
    settings: Settings = app.state.settings
    logs: list[dict[str, Any]] = batch["logs"]
    started = time.perf_counter()
    pseudo_cache = {
        event["subject_id"]: hklib.pseudonym(settings.hmac_key, event["subject_id"])
        for event in logs
    }
    keys_cpu_started = time.thread_time()
    keys = await load_subject_keys(app, list(pseudo_cache.values()))
    metrics.ingestion_stage.labels(stage="keys").observe(time.perf_counter() - started)
    metrics.ingestion_cpu.labels(stage="keys").observe(time.thread_time() - keys_cpu_started)
    archive_started = time.perf_counter()

    def _build():
        metrics.ingestion_stage.labels(stage="archive_queue").observe(time.perf_counter() - archive_started)
        run_started = time.perf_counter()
        run_cpu_started = time.thread_time()
        result = build_archive(
            batch=batch,
            canonical_event_bytes=canonical_event_bytes,
            received_at=received_at,
            key_fingerprint=settings.generator_key_fingerprint,
            subject_keys=keys,
            hmac_key=settings.hmac_key,
            pseudo_cache=pseudo_cache,
        )
        metrics.ingestion_stage.labels(stage="archive_run").observe(time.perf_counter() - run_started)
        metrics.ingestion_cpu.labels(stage="archive").observe(time.thread_time() - run_cpu_started)
        return result

    bundle = await asyncio.get_running_loop().run_in_executor(app.state.archive_pool, _build)
    metrics.ingestion_stage.labels(stage="archive").observe(time.perf_counter() - archive_started)
    return bundle


async def append_batch(app: FastAPI, batch: dict[str, Any], bundle: ArchiveBundle,
                       received_at: datetime) -> tuple[int, str]:
    """Confie le lot au writer unique et attend son maillon de garde.

    Les lots qui arrivent pendant qu'un groupe est en cours d'écriture sont
    regroupés : une seule transaction, un seul COPY et un seul commit. L'ordre
    de la chaîne reste celui de la file, donc aucune branche n'est possible.
    """
    loop = asyncio.get_running_loop()
    future: asyncio.Future[tuple[int, str]] = loop.create_future()
    item = WriteItem(batch, bundle, received_at, future, time.perf_counter())
    await app.state.write_queue.put(item)
    return await future


async def write_worker(app: FastAPI) -> None:
    """Consomme la file d'écriture et regroupe les lots présents."""
    queue: asyncio.Queue[WriteItem] = app.state.write_queue
    while True:
        first = await queue.get()
        group = [first]
        while len(group) < WRITE_GROUP_MAX:
            try:
                group.append(queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        await _commit_group(app, group)


async def _commit_group(app: FastAPI, group: list[WriteItem]) -> None:
    """Écrit un groupe ; en cas de rejeu ou de COPY refusé, reprend lot par lot."""
    try:
        results = await _write_group(app, group, copy_rows=False)
    except (CopyBufferFailed, pg_errors.UniqueViolation):
        # Seul un cas exceptionnel (rejeu, format COPY inattendu) justifie de
        # perdre le bénéfice du groupe. Chaque lot garde alors sa propre
        # transaction et son propre code d'erreur.
        for item in group:
            try:
                result = await _write_one_with_retries(app, item)
            except BaseException as exc:  # noqa: BLE001 - transmis au handler
                if not item.future.done():
                    item.future.set_exception(exc)
            else:
                if not item.future.done():
                    item.future.set_result(result)
        return
    except BaseException as exc:  # noqa: BLE001 - jamais de 500 nu
        for item in group:
            if not item.future.done():
                item.future.set_exception(exc)
        return
    for item, result in zip(group, results):
        if not item.future.done():
            item.future.set_result(result)


async def _write_one_with_retries(app: FastAPI, item: WriteItem) -> tuple[int, str]:
    copy_rows = False
    for attempt in range(4):
        try:
            results = await _write_group(app, [item], copy_rows=copy_rows)
            return results[0]
        except CopyBufferFailed:
            if attempt == 3:
                raise
            copy_rows = True
        except pg_errors.UniqueViolation as exc:
            constraint = getattr(exc.diag, "constraint_name", "") or ""
            if "batch_id" in constraint:
                raise ReplayDetected from exc
            if attempt == 3:
                raise
            await asyncio.sleep(0.01 * (attempt + 1))
    raise RuntimeError("impossible d'ajouter le maillon")


async def _write_group(app: FastAPI, group: list[WriteItem],
                       *, copy_rows: bool) -> list[tuple[int, str]]:
    """Transaction unique : maillons de garde + événements + manifestes.

    Le verrou sérialise la queue de chaîne ; la contrainte UNIQUE sur
    `previous_hash` reste la ceinture de sécurité ultime.
    """
    lock_started = time.perf_counter()
    async with app.state.write_lock:
        locked_at = time.perf_counter()
        for item in group:
            metrics.ingestion_stage.labels(stage="db_lock_wait").observe(
                locked_at - item.queued_at
            )
        conn_started = time.perf_counter()
        async with app.state.db.connection(timeout=30) as conn:
            conn_wait = time.perf_counter() - conn_started
            for _ in group:
                metrics.ingestion_stage.labels(stage="db_conn_wait").observe(conn_wait)
            try:
                mark = time.perf_counter()
                cur = await conn.execute(
                    "SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1"
                )
                head = await cur.fetchone()
                head_elapsed = time.perf_counter() - mark
                for _ in group:
                    metrics.ingestion_stage.labels(stage="db_head").observe(head_elapsed)
                previous = head["current_hash"] if head else hklib.GENESIS_HASH
                results: list[tuple[int, str]] = []
                for item in group:
                    batch = item.batch
                    bundle = item.bundle
                    mark = time.perf_counter()
                    current = hklib.custody_hash(
                        previous,
                        batch["batch_id"],
                        batch["payload_hash"],
                        bundle.merkle_root,
                        batch["created_at"],
                        batch["source_module"],
                        int(batch["pow_nonce"]),
                        int(batch["pow_difficulty"]),
                    )
                    cur = await conn.execute(
                        "INSERT INTO custody (batch_id, source_module, key_fingerprint, created_at,"
                        " received_at, event_count, payload_hash, merkle_root, previous_hash,"
                        " current_hash, signature_valid, pow_nonce, pow_difficulty,"
                        " pow_validated_at, storage, integrity_status)"
                        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s, now(),"
                        " '{}'::jsonb, 'pending') RETURNING seq",
                        (
                            batch["batch_id"],
                            batch["source_module"],
                            app.state.settings.generator_key_fingerprint,
                            batch["created_at"],
                            item.received_at,
                            bundle.event_count,
                            batch["payload_hash"],
                            bundle.merkle_root,
                            previous,
                            current,
                            int(batch["pow_nonce"]),
                            int(batch["pow_difficulty"]),
                        ),
                    )
                    seq = int((await cur.fetchone())["seq"])
                    metrics.ingestion_stage.labels(stage="db_custody").observe(
                        time.perf_counter() - mark
                    )
                    results.append((seq, current))
                    previous = current

                mark = time.perf_counter()
                try:
                    async with conn.cursor() as copy_cursor:
                        async with copy_cursor.copy(COPY_EVENTS_SQL) as copy:
                            if copy_rows:
                                for item in group:
                                    for row in item.bundle.rows:
                                        await copy.write_row(row)
                            elif len(group) == 1:
                                await copy.write(group[0].bundle.copy_bytes)
                            else:
                                await copy.write(b"".join(
                                    item.bundle.copy_bytes for item in group
                                ))
                except Exception as exc:
                    if copy_rows:
                        raise
                    # Format texte inattendu : la transaction est annulée
                    # puis rejouée avec l'adaptation psycopg ligne à ligne.
                    raise CopyBufferFailed from exc
                metrics.ingestion_stage.labels(stage="db_copy").observe(
                    time.perf_counter() - mark
                )

                mark = time.perf_counter()
                for item in group:
                    batch = item.batch
                    bundle = item.bundle
                    await conn.execute(
                        "INSERT INTO batch_manifests (batch_id, merkle_root, payload_hash,"
                        " object_sha256, manifest_bytes, created_at)"
                        " VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (batch_id) DO NOTHING",
                        (
                            batch["batch_id"],
                            bundle.merkle_root,
                            batch["payload_hash"],
                            bundle.object_sha256,
                            bundle.manifest_bytes,
                            item.received_at,
                        ),
                    )
                metrics.ingestion_stage.labels(stage="db_manifest").observe(
                    time.perf_counter() - mark
                )
            except BaseException:
                await conn.rollback()
                raise
            mark = time.perf_counter()
            await conn.commit()
            metrics.ingestion_stage.labels(stage="db_commit").observe(
                time.perf_counter() - mark
            )
            return results


async def load_manifest_json(app: FastAPI, batch_id: str,
                             cache: dict[str, dict[str, Any] | None]) -> dict[str, Any] | None:
    if batch_id in cache:
        return cache[batch_id]
    row = await load_manifest_row(app, batch_id)
    if row is None:
        cache[batch_id] = None
        return None
    try:
        value = json.loads(bytes(row["manifest_bytes"]))
    except (ValueError, TypeError):
        value = None
    cache[batch_id] = value if isinstance(value, dict) else None
    return cache[batch_id]


async def merkle_proof_for(app: FastAPI, *, batch_id: str, leaf_index: int, leaf_hash: str,
                           merkle_root: str,
                           cache: dict[str, dict[str, Any] | None]) -> tuple[list[dict[str, str]], bool]:
    manifest = await load_manifest_json(app, batch_id, cache)
    leaves: list[bytes] = []
    if manifest is not None:
        try:
            leaves = [bytes.fromhex(value) for value in manifest.get("merkle_leaves", [])]
        except (ValueError, TypeError):
            leaves = []
    if not leaves:
        try:
            async with app.state.db.connection(timeout=5) as conn:
                cur = await conn.execute(
                    "SELECT leaf_hash FROM events WHERE batch_id = %s ORDER BY leaf_index",
                    (batch_id,),
                )
                leaves = [bytes.fromhex(row["leaf_hash"]) for row in await cur.fetchall()]
        except Exception:  # noqa: BLE001
            leaves = []
    if not leaves or leaf_index < 0 or leaf_index >= len(leaves):
        return [], False
    siblings = hklib.merkle_proof(leaves, leaf_index)
    valid = hklib.verify_merkle_proof(leaf_hash, siblings, merkle_root)
    return siblings, valid


def custody_row_valid(app: FastAPI, row: dict[str, Any]) -> bool:
    """Validité du maillon : auto-cohérence + lien avec son prédécesseur + chaîne globale."""
    if not app.state.chain_valid.get("custody", False):
        return False
    expected = hklib.custody_hash(
        row["previous_hash"],
        str(row["batch_id"]),
        row["payload_hash"],
        row["merkle_root"],
        row["created_at"],
        row["source_module"],
        int(row["pow_nonce"]),
        int(row["pow_difficulty"]),
    )
    parent = row.get("parent_hash") or hklib.GENESIS_HASH
    return expected == row["current_hash"] and parent == row["previous_hash"]


async def read_archive(app: FastAPI, batch_id: str) -> dict[str, Any] | None:
    key = object_key(batch_id)
    # Une écriture vient de partir en tâche de fond : laisser une courte chance
    # aux trois nœuds avant de conclure qu'aucune copie n'est encore lisible.
    for attempt in range(3):
        for node in ("n2", "n3", "n1"):
            try:
                data = await app.state.store.get(node, key, timeout=2.5)
            except Exception:  # noqa: BLE001
                continue
            if data is None:
                continue
            try:
                value = json.loads(data)
            except (ValueError, TypeError):
                continue
            if isinstance(value, dict):
                return value
        if attempt < 2:
            await asyncio.sleep(0.1)
    return None


async def decrypt_event(app: FastAPI, *, batch_id: str, log_id: str,
                        subject_pseudo: str) -> dict[str, Any] | None:
    """Déchiffre les champs personnels d'un événement archivé (approbations requises)."""
    archive = await read_archive(app, batch_id)
    if archive is None:
        return None
    target = None
    for item in archive.get("logs", []):
        if item.get("log_id") == log_id:
            target = item
            break
    if target is None:
        return None
    keys = await load_subject_keys(app, [subject_pseudo])
    key = keys.get(subject_pseudo)
    if key is None:
        return None
    return decrypt_for_subject(key, target.get("payload", ""), f"{batch_id}:{log_id}")


async def check_hot(app: FastAPI) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        ok = await app.state.store.bucket_ok(node, timeout=2.0)
        app.state.storage_health[node] = bool(ok)
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {
            "status": "healthy" if ok else "unhealthy",
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
        }
    except Exception as exc:  # noqa: BLE001
        app.state.storage_health[node] = False
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.db = AsyncConnectionPool(
        settings.db_dsn,
        min_size=2,
        max_size=12,
        open=False,
        kwargs={"row_factory": dict_row},
    )
    await app.state.db.open(wait=False)
    await _db_ready(app)
    await ensure_schema(app)

    app.state.store = MinioStore(settings.minio_user, settings.minio_password)
    # Chemin chaud isolé des threads réseau : une vérification d'intégrité ou
    # un PUT MinIO lent ne retarde plus la construction d'une archive.
    app.state.archive_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="archive")
    app.state.kek = derive_kek(settings.master_key)
    app.state.write_lock = asyncio.Lock()
    app.state.audit_lock = asyncio.Lock()
    app.state.key_lock = asyncio.Lock()
    app.state.pow_lock = asyncio.Lock()
    app.state.verify_lock = asyncio.Lock()
    app.state.key_cache = {}
    app.state.pow_window = deque()
    app.state.write_queue = asyncio.Queue()
    app.state.repl_queue = asyncio.Queue()
    app.state.repl_queued = set()
    app.state.repl_spool = REPLICATION_SPOOL_DIR
    app.state.storage_health = {node: True for node in NODES}
    app.state.storage_checked = set()
    app.state.repl_stats = {node: {"pending": 0, "lag": 0.0} for node in NODES}
    app.state.chain_valid = {"custody": False, "audit": False}
    app.state.last_verification_at = None
    app.state.verified_total = 0
    app.state.last_pass = None

    init_label_sets(settings.team_slug)
    tasks = [
        asyncio.create_task(write_worker(app)),
        asyncio.create_task(storage_watch(app)),
        asyncio.create_task(db_watch(app)),
        asyncio.create_task(analyze_loop(app)),
        asyncio.create_task(pow_decay_loop(app)),
        asyncio.create_task(reconcile_loop(app)),
        asyncio.create_task(replication_metrics_loop(app)),
        asyncio.create_task(integrity_loop(app)),
    ]
    tasks += [asyncio.create_task(replication_worker(app)) for _ in range(REPLICATION_WORKERS)]
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        app.state.archive_pool.shutdown(wait=False, cancel_futures=True)
        app.state.store.close()
        await app.state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance (chronos)", lifespan=lifespan)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte chaque requête par gabarit de route, méthode et code HTTP."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


@app.get("/health")
async def health(request: Request):
    hot = await check_hot(request.app)
    nodes = await asyncio.gather(*(check_minio(request.app, node) for node in NODES))
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(dep["status"] == "healthy" for dep in dependencies.values()):
        status = "healthy"
    else:
        status = "degraded"
    body = {
        "status": status,
        "timestamp": iso_z(utcnow()),
        "dependencies": dependencies,
    }
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    app = request.app
    settings: Settings = app.state.settings
    started = time.perf_counter()
    cpu_started = time.thread_time()
    client_ip = request.client.host if request.client else "inconnu"

    try:
        raw_body = await request.body()
        batch = orjson.loads(raw_body) if orjson is not None else json.loads(raw_body)
    except (ValueError, UnicodeDecodeError):
        return await record_rejection(
            app, code=422, cause="structure", detail="corps JSON invalide",
            batch_id=None, source_module=None, client_ip=client_ip,
        )

    source_module = batch.get("source_module") if isinstance(batch, dict) else None
    source_module = source_module if isinstance(source_module, str) else None
    batch_id = batch.get("batch_id") if isinstance(batch, dict) else None
    batch_id = batch_id if isinstance(batch_id, str) else None
    logs = batch.get("logs") if isinstance(batch, dict) else None
    received_events = len(logs) if isinstance(logs, list) else 0
    metrics.logs_received.inc(received_events)

    # Comptage anti-abus à la réception : la fenêtre glissante doit basculer à
    # 8 bits en moins de 2 s même si les contrôles coûteux (structure, PoW)
    # saturent la boucle d'événements.
    required = await register_pow_window(app, received_events)

    # 1. structure
    try:
        validate_batch(batch)
    except StructureError as exc:
        return await record_rejection(
            app, code=422, cause="structure", detail=str(exc)[:300],
            batch_id=batch_id, source_module=source_module, client_ip=client_ip,
        )

    logs = batch["logs"]
    event_count = len(logs)

    # 2. preuve de travail (difficulté exigée par le serveur)
    if not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], int(batch["pow_nonce"]), required):
        metrics.pow_validations.labels(result="rejected").inc()
        response = await record_rejection(
            app, code=429, cause="pow",
            detail=f"preuve de travail insuffisante : {required} bits exigés",
            batch_id=batch_id, source_module=source_module, client_ip=client_ip,
        )
        response.headers["Retry-After"] = "1"
        return response
    metrics.pow_validations.labels(result="accepted").inc()

    # 3. hash du tableau canonique (sérialisé une seule fois, réutilisé ensuite)
    canonical_payload, canonical_event_bytes = canonical_events(logs)
    if hklib.sha256_hex(canonical_payload) != batch["payload_hash"]:
        return await record_rejection(
            app, code=422, cause="hash", detail="payload_hash ne correspond pas aux logs",
            batch_id=batch_id, source_module=source_module, client_ip=client_ip,
        )

    # 4. empreinte de la clé
    try:
        fingerprint = hklib.key_fingerprint(batch["public_key"])
    except Exception:  # noqa: BLE001 - Base64/DER illisible = clé refusée
        fingerprint = ""
    if not settings.generator_key_fingerprint or fingerprint != settings.generator_key_fingerprint:
        return await record_rejection(
            app, code=403, cause="key", detail="clé publique non autorisée",
            batch_id=batch_id, source_module=source_module, client_ip=client_ip,
        )
    try:
        public_key = hklib.load_public_key(batch["public_key"])
    except Exception:  # noqa: BLE001
        return await record_rejection(
            app, code=403, cause="key", detail="clé publique illisible",
            batch_id=batch_id, source_module=source_module, client_ip=client_ip,
        )

    # 5. signature ECDSA avec la clé autorisée
    if not hklib.verify_signature(public_key, logs, batch["signature"], message=canonical_payload):
        return await record_rejection(
            app, code=403, cause="signature", detail="signature ECDSA invalide",
            batch_id=batch_id, source_module=source_module, client_ip=client_ip,
        )

    # 6. fraîcheur
    try:
        created_at = parse_datetime(batch["created_at"])
    except (ValueError, TypeError):
        return await record_rejection(
            app, code=422, cause="clock", detail="created_at illisible",
            batch_id=batch_id, source_module=source_module, client_ip=client_ip,
        )
    if abs((utcnow() - created_at).total_seconds()) > 120:
        return await record_rejection(
            app, code=422, cause="clock", detail="created_at hors de la fenêtre de 120 s",
            batch_id=batch_id, source_module=source_module, client_ip=client_ip,
        )

    # 7. rejeu : la contrainte UNIQUE sur custody.batch_id tranche à l'insertion
    #    (aucun aller-retour base supplémentaire sur le chemin chaud).

    received_at = utcnow()
    metrics.ingestion_stage.labels(stage="checks").observe(time.perf_counter() - started)
    metrics.ingestion_cpu.labels(stage="checks").observe(time.thread_time() - cpu_started)
    try:
        bundle = await build_bundle(app, batch, received_at, canonical_event_bytes)
        db_started = time.perf_counter()
        db_cpu_started = time.thread_time()
        seq, current = await append_batch(app, batch, bundle, received_at)
        metrics.ingestion_stage.labels(stage="db").observe(time.perf_counter() - db_started)
        metrics.ingestion_cpu.labels(stage="db").observe(time.thread_time() - db_cpu_started)
    except ReplayDetected:
        return await record_rejection(
            app, code=409, cause="replay", detail="lot déjà accepté",
            batch_id=batch_id, source_module=source_module, client_ip=client_ip,
        )
    except Exception:  # noqa: BLE001 - jamais de contenu dans la réponse
        return JSONResponse(
            {"error": "storage", "detail": "base chaude momentanément indisponible"}, status_code=503
        )

    elapsed = time.perf_counter() - started
    metrics.ingestion_cpu.labels(stage="total").observe(time.thread_time() - cpu_started)
    metrics.logs_accepted.inc(event_count)
    metrics.batches.labels(result="accepted").inc()
    metrics.ingestion_seconds.observe(elapsed)
    for kind, count in bundle.redactions.items():
        if count:
            metrics.secret_redactions.labels(kind=kind).inc(count)

    # Stockage : tout part en tâche de fond. Le lot est déjà durable en base
    # (une seule transaction) ; N1/N2/N3 sont écrits et vérifiés en moins de 5 s
    # par les réplicateurs, sans jamais bloquer la réponse 202.
    schedule_replication(
        app, batch_id, (bundle.object_bytes, bundle.manifest_bytes, bundle.object_sha256)
    )

    return JSONResponse(
        {
            "status": "accepted",
            "batch_id": batch_id,
            "event_count": event_count,
            "custody_seq": seq,
            "current_hash": current,
            "required_pow_difficulty": required,
        },
        status_code=202,
    )


@app.get("/storage/status")
async def storage_status(request: Request):
    app = request.app
    checks = await asyncio.gather(*(check_minio(app, node) for node in NODES))
    inventory = {node: {"count": 0, "size": 0} for node in NODES}
    try:
        async with app.state.db.connection(timeout=5) as conn:
            cur = await conn.execute(
                "SELECT node, count(*) AS total, coalesce(sum(size_bytes), 0) AS size"
                " FROM storage_objects GROUP BY node"
            )
            for row in await cur.fetchall():
                if row["node"] in inventory:
                    inventory[row["node"]] = {"count": int(row["total"]), "size": int(row["size"])}
    except Exception:  # noqa: BLE001
        pass

    nodes: dict[str, Any] = {}
    for node, check in zip(NODES, checks):
        count = inventory[node]["count"]
        size = inventory[node]["size"]
        stats = app.state.repl_stats.get(node, {"pending": 0, "lag": 0.0})
        nodes[node] = {
            "healthy": check["status"] == "healthy",
            "object_count": int(count),
            "size_bytes": int(size),
            "replication_lag_seconds": round(float(stats.get("lag", 0.0)), 3),
            "object_lock_mode": "COMPLIANCE" if node in ("n2", "n3") else None,
        }
    return JSONResponse({"timestamp": iso_z(utcnow()), "nodes": nodes})


def pass_json(payload: dict[str, Any] | None) -> dict[str, Any] | None:
    if not payload:
        return None
    result = dict(payload)
    if isinstance(result.get("at"), datetime):
        result["at"] = iso_z(result["at"])
    return result


@app.get("/integrity/status")
async def integrity_status(request: Request):
    app = request.app
    incidents = {"open": 0, "restored": 0, "failed": 0, "total": 0}
    custody_status: dict[str, int] = {}
    recent: list[dict[str, Any]] = []
    try:
        async with app.state.db.connection(timeout=5) as conn:
            cur = await conn.execute(
                "SELECT status, count(*) AS total FROM integrity_incidents GROUP BY status"
            )
            for row in await cur.fetchall():
                incidents[row["status"]] = int(row["total"])
                incidents["total"] += int(row["total"])
            cur = await conn.execute(
                "SELECT integrity_status, count(*) AS total FROM custody GROUP BY integrity_status"
            )
            for row in await cur.fetchall():
                custody_status[row["integrity_status"]] = int(row["total"])
            cur = await conn.execute(
                "SELECT id, detected_at, batch_id, node, object_key, expected_sha256,"
                " found_sha256, status, resolved_at FROM integrity_incidents"
                " ORDER BY id DESC LIMIT 10"
            )
            for row in await cur.fetchall():
                recent.append(
                    {
                        "id": int(row["id"]),
                        "detected_at": iso_z(row["detected_at"]),
                        "batch_id": str(row["batch_id"]) if row["batch_id"] else None,
                        "node": row["node"],
                        "object_key": row["object_key"],
                        "expected_sha256": row["expected_sha256"],
                        "found_sha256": row["found_sha256"],
                        "status": row["status"],
                        "resolved_at": iso_z(row["resolved_at"]) if row["resolved_at"] else None,
                    }
                )
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": "database", "detail": type(exc).__name__}, status_code=503)

    last = app.state.last_verification_at
    body = {
        "timestamp": iso_z(utcnow()),
        "interval_seconds": app.state.settings.integrity_interval_s,
        "last_verification_at": iso_z(last) if last else None,
        "last_verification_age_seconds": round((utcnow() - last).total_seconds(), 3) if last else None,
        "objects_verified_total": app.state.verified_total,
        "incidents": incidents,
        "restorations_total": incidents["restored"],
        "custody_status": custody_status,
        "chain_valid": dict(app.state.chain_valid),
        "last_pass": pass_json(app.state.last_pass),
        "recent_incidents": recent,
    }
    return JSONResponse(body)


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    app = request.app
    if not _bearer_ok(request, app.state.settings.jury_token):
        await write_audit(app, "integrity_verify", "denied", role="jury",
                          details={"failure": "bearer"})
        return JSONResponse({"error": "forbidden", "detail": "jeton jury requis"}, status_code=403)
    try:
        result = await verify_integrity_pass(app, full=True)
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "integrity", "detail": "vérification impossible"}, status_code=503)
    await write_audit(
        app,
        "integrity_verify",
        "allowed",
        role="jury",
        details={
            "objects_checked": result.get("objects_checked", 0),
            "incidents_detected": result.get("incidents_detected", 0),
            "restorations": result.get("restorations", 0),
        },
    )
    return JSONResponse({"status": "done", **pass_json(result)})


def _masked_content(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "log_id": str(row["log_id"]),
        "timestamp": iso_z(row["event_ts"]),
        "source_type": row["source_type"],
        "source_node": row["source_node"],
        "src_ip_pseudo": row["src_ip_pseudo"],
        "dst_ip_pseudo": row["dst_ip_pseudo"],
        "subject_pseudo": row["subject_pseudo"],
        "actor_pseudo": row["actor_pseudo"],
        "action": row["action"],
        "status": row["status"],
        "event_type": row["event_type"],
        "free_text": row["content_masked"],
        "masked": True,
    }


def _decrypted_content(row: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "log_id": str(row["log_id"]),
        "timestamp": iso_z(row["event_ts"]),
        "source_type": row["source_type"],
        "source_node": row["source_node"],
        "src_ip": payload.get("src_ip"),
        "dst_ip": payload.get("dst_ip"),
        "subject_id": payload.get("subject_id"),
        "actor": payload.get("actor"),
        "action": row["action"],
        "status": row["status"],
        "event_type": row["event_type"],
        "free_text": payload.get("free_text", row["content_masked"]),
        "masked": False,
    }


async def decryption_for_row(app: FastAPI, row: dict[str, Any],
                             archive_cache: dict[str, dict[str, Any] | None]) -> dict[str, Any] | None:
    batch_id = str(row["batch_id"])
    if batch_id not in archive_cache:
        archive_cache[batch_id] = await read_archive(app, batch_id)
    archive = archive_cache[batch_id]
    if archive is None:
        return None
    target = None
    for item in archive.get("logs", []):
        if item.get("log_id") == str(row["log_id"]):
            target = item
            break
    if target is None:
        return None
    pseudo = row["subject_pseudo"]
    keys = await load_subject_keys(app, [pseudo])
    key = keys.get(pseudo)
    if key is None:
        return None
    return decrypt_for_subject(key, target.get("payload", ""), f"{batch_id}:{row['log_id']}")


@app.get("/forensics/search")
async def forensics_search(request: Request):
    app = request.app
    settings: Settings = app.state.settings
    role = request.headers.get("x-hk-role")
    case_id = (request.headers.get("x-hk-case-id") or "").strip()
    reason = (request.headers.get("x-hk-reason") or "").strip()
    query = (request.query_params.get("q") or "").strip()

    async def deny(code: int, why: str, detail: str, *, counter: str = "denied") -> JSONResponse:
        metrics.forensic_access.labels(result=counter).inc()
        metrics.forensic_denials.labels(reason=why).inc()
        await write_audit(
            app,
            "forensic_search",
            "denied",
            role=role,
            case_id=case_id or None,
            details={"failure": why, "query_sha256": hashlib.sha256(query.encode()).hexdigest()[:32]},
        )
        return JSONResponse({"error": why, "detail": detail}, status_code=code)

    if role != "investigator":
        return await deny(403, "role", "en-tête X-HK-Role: investigator requis")
    if not case_id:
        return await deny(403, "case", "en-tête X-HK-Case-ID non vide requis")
    if not (20 <= len(reason) <= 300):
        return await deny(403, "reason", "en-tête X-HK-Reason de 20 à 300 caractères requis")

    page = _int_param(request, "page", 1, 1)
    raw_size = request.query_params.get("page_size", request.query_params.get("limit", "50"))
    try:
        page_size = int(raw_size)
    except (TypeError, ValueError):
        page_size = 50
    page_size = max(1, page_size)
    if page_size > MAX_PAGE_SIZE or page > MAX_PAGE or (page - 1) * page_size + page_size > MAX_PAGE_SIZE * MAX_PAGE:
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="export").inc()
        await write_audit(
            app,
            "export",
            "denied",
            role=role,
            case_id=case_id,
            details={
                "page": page,
                "page_size": page_size,
                "limit_page_size": MAX_PAGE_SIZE,
                "limit_pages": MAX_PAGE,
                "query_sha256": hashlib.sha256(query.encode()).hexdigest()[:32],
            },
        )
        return JSONResponse(
            {"error": "export", "detail": f"export limité à {MAX_PAGE_SIZE} résultats par page"
                                          f" et {MAX_PAGE} pages"},
            status_code=429,
        )

    if not query or len(query) > 128:
        return JSONResponse({"error": "query", "detail": "q requis (128 caractères au plus)"}, status_code=422)

    q = query.lower()
    where = (
        "(e.log_id::text = %(q)s OR e.batch_id::text = %(q)s"
        " OR e.src_ip_pseudo = %(q)s OR e.dst_ip_pseudo = %(q)s OR e.leaf_hash = %(q)s"
        " OR e.batch_id IN (SELECT batch_id FROM custody WHERE current_hash = %(q)s)"
        " OR e.batch_id IN (SELECT batch_id FROM batch_manifests"
        " WHERE object_sha256 = %(q)s OR merkle_root = %(q)s))"
    )
    select_sql = (
        "SELECT e.log_id, e.batch_id, e.event_ts, e.source_type, e.source_node,"
        " e.src_ip_pseudo, e.dst_ip_pseudo, e.subject_pseudo, e.actor_pseudo,"
        " e.action, e.status, e.event_type, e.content_masked, e.leaf_index, e.leaf_hash,"
        " c.source_module, c.received_at, c.signature_valid, c.integrity_status,"
        " c.previous_hash, c.current_hash, c.payload_hash, c.merkle_root,"
        " c.created_at AS custody_created_at, c.pow_nonce, c.pow_difficulty, c.storage,"
        " (SELECT c2.current_hash FROM custody c2 WHERE c2.seq < c.seq"
        "  ORDER BY c2.seq DESC LIMIT 1) AS parent_hash"
        " FROM events e JOIN custody c ON c.batch_id = e.batch_id"
        f" WHERE {where} ORDER BY e.event_ts DESC, e.log_id LIMIT %(limit)s OFFSET %(offset)s"
    )
    params = {"q": q, "limit": page_size, "offset": (page - 1) * page_size}
    try:
        async with app.state.db.connection(timeout=10) as conn:
            cur = await conn.execute(f"SELECT count(*) AS total FROM events e WHERE {where}", {"q": q})
            total = int((await cur.fetchone())["total"])
            cur = await conn.execute(select_sql, params)
            rows = await cur.fetchall()
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": "database", "detail": type(exc).__name__}, status_code=503)

    approvals_ok = _approvals_ok(request, settings)
    approvals_attempted = _approvals_attempted(request)
    if approvals_attempted and not approvals_ok:
        metrics.forensic_denials.labels(reason="approval").inc()
        await write_audit(
            app,
            "forensic_decrypt",
            "denied",
            role=role,
            case_id=case_id,
            reason=reason,
            details={"failure": "approval", "query_sha256": hashlib.sha256(query.encode()).hexdigest()[:32]},
        )

    manifest_cache: dict[str, dict[str, Any] | None] = {}
    archive_cache: dict[str, dict[str, Any] | None] = {}
    results: list[dict[str, Any]] = []
    any_decrypted = False
    for row in rows:
        batch_id = str(row["batch_id"])
        chain_row = dict(row)
        chain_row["created_at"] = row["custody_created_at"]
        chain_valid = custody_row_valid(app, chain_row)
        siblings, proof_valid = await merkle_proof_for(
            app,
            batch_id=batch_id,
            leaf_index=int(row["leaf_index"]),
            leaf_hash=row["leaf_hash"],
            merkle_root=row["merkle_root"],
            cache=manifest_cache,
        )
        content = _masked_content(row)
        decrypted = False
        if approvals_ok:
            payload = await decryption_for_row(app, row, archive_cache)
            if payload is not None:
                content = _decrypted_content(row, payload)
                decrypted = True
                any_decrypted = True
        storage = row["storage"] if isinstance(row["storage"], dict) else {}
        nodes = [node for node in NODES if node in storage]
        results.append(
            {
                "log": {
                    "log_id": str(row["log_id"]),
                    "content": json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                },
                "merkle_proof": {
                    "leaf_hash": row["leaf_hash"],
                    "siblings": siblings,
                    "root": row["merkle_root"],
                    "valid": bool(proof_valid),
                },
                "custody": {
                    "batch_id": batch_id,
                    "source_module": row["source_module"],
                    "received_at": iso_z(row["received_at"]),
                    "storage_nodes": nodes,
                    "chain_valid": bool(chain_valid),
                    "signature_valid": bool(row["signature_valid"]),
                    "integrity_status": row["integrity_status"],
                },
                "decrypted": decrypted,
            }
        )

    metrics.forensic_access.labels(result="allowed").inc()
    await write_audit(
        app,
        "forensic_search",
        "allowed",
        role=role,
        case_id=case_id,
        reason=reason,
        details={
            "query_sha256": hashlib.sha256(query.encode()).hexdigest()[:32],
            "page": page,
            "page_size": page_size,
            "total": total,
            "returned": len(results),
            "decrypted": any_decrypted,
        },
    )
    if any_decrypted:
        await write_audit(
            app,
            "forensic_decrypt",
            "allowed",
            role=role,
            case_id=case_id,
            reason=reason,
            details={"query_sha256": hashlib.sha256(query.encode()).hexdigest()[:32],
                     "count": sum(1 for item in results if item["decrypted"])},
        )

    if not results:
        return JSONResponse(
            {
                "query": query,
                "results": [],
                "page": page,
                "page_size": page_size,
                "total": total,
                "detail": "aucun résultat pour cette requête ou cette page",
            },
            status_code=404,
        )

    first = results[0]
    return JSONResponse(
        {
            "query": query,
            "log": first["log"],
            "merkle_proof": first["merkle_proof"],
            "custody": first["custody"],
            "results": results,
            "page": page,
            "page_size": page_size,
            "total": total,
            "masked": not any_decrypted,
            "decrypted": any_decrypted,
        }
    )


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(request: Request, subject_id: str):
    app = request.app
    settings: Settings = app.state.settings
    pseudo = hklib.pseudonym(settings.hmac_key, subject_id)
    authorized = _bearer_ok(request, settings.jury_token) and _approvals_ok(request, settings)
    if not authorized:
        metrics.privacy_erasure.labels(result="failed").inc()
        await write_audit(
            app,
            "erase",
            "failed",
            role="jury",
            details={"subject_pseudo": pseudo, "failure": "authorization"},
        )
        return JSONResponse(
            {"error": "forbidden", "detail": "jeton jury et deux approbations requis"},
            status_code=403,
        )

    destroyed_at = utcnow()
    key_reference = hashlib.sha256(f"{pseudo}:{destroyed_at.isoformat()}".encode()).hexdigest()[:16]
    try:
        async with app.state.db.connection(timeout=10) as conn:
            async with conn.transaction():
                cur = await conn.execute(
                    "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
                    (pseudo,),
                )
                row = await cur.fetchone()
                if row is None:
                    await conn.execute(
                        "INSERT INTO subject_keys (subject_pseudo, wrapped_key, destroyed_at)"
                        " VALUES (%s, NULL, %s)",
                        (pseudo, destroyed_at),
                    )
                else:
                    if row["destroyed_at"] is not None:
                        destroyed_at = row["destroyed_at"]
                    if row["wrapped_key"] is not None:
                        key_reference = hashlib.sha256(bytes(row["wrapped_key"])).hexdigest()[:16]
                    await conn.execute(
                        "UPDATE subject_keys SET wrapped_key = NULL, destroyed_at = coalesce(destroyed_at, %s)"
                        " WHERE subject_pseudo = %s",
                        (destroyed_at, pseudo),
                    )
    except Exception as exc:  # noqa: BLE001
        metrics.privacy_erasure.labels(result="failed").inc()
        return JSONResponse({"error": "database", "detail": type(exc).__name__}, status_code=503)

    app.state.key_cache[pseudo] = None
    metrics.privacy_erasure.labels(result="success").inc()
    await write_audit(
        app,
        "erase",
        "success",
        role="jury",
        details={"subject_pseudo": pseudo, "key_reference": key_reference},
    )
    return JSONResponse(
        {
            "status": "erased",
            "subject_pseudo": pseudo,
            "destroyed_at": iso_z(destroyed_at),
            "key_reference": key_reference,
            "message": "clé de données détruite ; les archives restent prouvables mais illisibles",
        }
    )


@app.get("/privacy/status/{subject_id}")
async def privacy_status(request: Request, subject_id: str):
    app = request.app
    pseudo = hklib.pseudonym(app.state.settings.hmac_key, subject_id)
    try:
        async with app.state.db.connection(timeout=5) as conn:
            cur = await conn.execute(
                "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s",
                (pseudo,),
            )
            row = await cur.fetchone()
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": "database", "detail": type(exc).__name__}, status_code=503)
    if row is None:
        status = "unknown"
    elif row["destroyed_at"] is not None:
        status = "erased"
    else:
        status = "active"
    return JSONResponse(
        {
            "subject_pseudo": pseudo,
            "status": status,
            "erased": status == "erased",
            "destroyed_at": iso_z(row["destroyed_at"]) if row and row["destroyed_at"] else None,
        }
    )


@app.get("/audit/access")
async def audit_access(request: Request):
    app = request.app
    role = request.headers.get("x-hk-role")
    if role != "investigator":
        await write_audit(app, "audit_access", "denied", role=role, details={"failure": "role"})
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="role").inc()
        return JSONResponse({"error": "role", "detail": "en-tête X-HK-Role: investigator requis"},
                            status_code=403)

    page = _int_param(request, "page", 1, 1)
    raw_size = request.query_params.get("page_size", request.query_params.get("limit", "50"))
    try:
        page_size = int(raw_size)
    except (TypeError, ValueError):
        page_size = 50
    page_size = max(1, page_size)
    if page_size > MAX_PAGE_SIZE or page > MAX_PAGE:
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="export").inc()
        await write_audit(
            app, "export", "denied", role=role,
            details={"page": page, "page_size": page_size, "route": "audit_access"},
        )
        return JSONResponse(
            {"error": "export", "detail": f"{MAX_PAGE_SIZE} lignes par page au plus"}, status_code=429
        )

    clauses: list[str] = []
    filter_params: dict[str, Any] = {}
    params: dict[str, Any] = {"limit": page_size, "offset": (page - 1) * page_size}
    action = request.query_params.get("action")
    result = request.query_params.get("result")
    case_id = request.query_params.get("case_id")
    if action:
        clauses.append("action = %(action)s")
        filter_params["action"] = action
    if result:
        clauses.append("result = %(result)s")
        filter_params["result"] = result
    if case_id:
        clauses.append("case_id = %(case_id)s")
        filter_params["case_id"] = case_id
    params.update(filter_params)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    try:
        async with app.state.db.connection(timeout=10) as conn:
            cur = await conn.execute(f"SELECT count(*) AS total FROM audit_log{where}", filter_params)
            total = int((await cur.fetchone())["total"])
            cur = await conn.execute(
                "SELECT seq, at, action, role, case_id, reason, result, details, previous_hash,"
                f" current_hash FROM audit_log{where} ORDER BY seq DESC LIMIT %(limit)s OFFSET %(offset)s",
                params,
            )
            rows = await cur.fetchall()
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": "database", "detail": type(exc).__name__}, status_code=503)

    entries = [
        {
            "seq": int(row["seq"]),
            "at": iso_z(row["at"]),
            "action": row["action"],
            "role": row["role"],
            "case_id": row["case_id"],
            "reason": row["reason"],
            "result": row["result"],
            "details": row["details"],
            "previous_hash": row["previous_hash"],
            "current_hash": row["current_hash"],
        }
        for row in rows
    ]
    await write_audit(
        app,
        "audit_access",
        "allowed",
        role=role,
        case_id=case_id or None,
        details={"page": page, "page_size": page_size, "returned": len(entries), "total": total},
    )
    return JSONResponse(
        {
            "entries": entries,
            "page": page,
            "page_size": page_size,
            "total": total,
            "chain_valid": bool(app.state.chain_valid.get("audit", False)),
        }
    )

