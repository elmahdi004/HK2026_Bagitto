"""Database helpers: rejections, audit chain, custody chain, bulk writes."""

from __future__ import annotations

import hashlib
import zlib
from datetime import datetime, timezone
from typing import Any

from psycopg.types.json import Jsonb

from . import hklib
from .config import AUDIT_LOCK_ID, Settings
from .metrics import metrics

GENESIS = "0" * 64


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def sender_pseudonym(settings: Settings, source_module: str | None, client_ip: str | None) -> str:
    material = f"{source_module or 'unknown'}|{client_ip or 'unknown'}"
    return hklib.pseudonym(settings.hmac_key, material, 16)


async def insert_rejection(
    conn,
    settings: Settings,
    *,
    batch_id: str | None,
    source_module: str | None,
    client_ip: str | None,
    cause: str,
    http_code: int,
) -> None:
    await conn.execute(
        "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) "
        "VALUES (%s, %s, %s, %s)",
        (
            batch_id,
            sender_pseudonym(settings, source_module, client_ip),
            cause,
            int(http_code),
        ),
    )


async def record_rejection(
    pool,
    settings: Settings,
    *,
    batch_id: str | None,
    source_module: str | None,
    client_ip: str | None,
    cause: str,
    http_code: int,
) -> bool:
    """Persist exactly one rejection row.  Returns True when committed.

    The caller increments ``hk_rejections_total`` only on success, so the D
    dashboard's API-vs-database comparison stays exact.  A rejection is never
    allowed to become a 500: on transient DB failure the original HTTP code is
    still returned, and the metric is not incremented.
    """
    row = (
        batch_id,
        sender_pseudonym(settings, source_module, client_ip),
        cause,
        int(http_code),
    )
    for attempt in range(2):
        try:
            async with pool.connection(timeout=2) as conn:
                await conn.execute(
                    "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) "
                    "VALUES (%s, %s, %s, %s)",
                    row,
                )
            return True
        except Exception:  # noqa: BLE001 - never turn a rejection into a 5xx
            if attempt:
                return False
    return False


async def append_audit(
    conn,
    *,
    action: str,
    result: str,
    role: str | None = None,
    case_id: str | None = None,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
) -> str:
    """Append one link to the audit chain.

    Documented formula (README): `current = SHA256(previous_hash + canonical_json(payload))`
    where payload = {action, role, case_id, reason, result, details}.  `at` and
    `seq` are ordering metadata and are not part of the payload, so the chain is
    recomputable from the row fields alone.
    """
    payload = {
        "action": action,
        "role": role,
        "case_id": case_id,
        "reason": reason,
        "result": result,
        "details": details or {},
    }
    content = hklib.canonical_json(payload)
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_ID,))
    cur = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
    row = await cur.fetchone()
    previous = row[0] if row else GENESIS
    current = hashlib.sha256(previous.encode("utf-8") + content).hexdigest()
    await conn.execute(
        "INSERT INTO audit_log "
        "(action, role, case_id, reason, result, details, previous_hash, current_hash) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        (action, role, case_id, reason, result, Jsonb(details or {}), previous, current),
    )
    # The counter is incremented by the caller only after the transaction
    # commits, so the API-vs-DB audit comparison in dashboard G is exact.
    return current


def audit_counter(action: str, result: str) -> None:
    metrics.audit_entries.labels(action=action, result=result).inc()


async def audit(
    pool,
    *,
    action: str,
    result: str,
    role: str | None = None,
    case_id: str | None = None,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
) -> bool:
    try:
        async with pool.connection() as conn:
            async with conn.transaction():
                await append_audit(
                    conn,
                    action=action,
                    result=result,
                    role=role,
                    case_id=case_id,
                    reason=reason,
                    details=details,
                )
        audit_counter(action, result)
        return True
    except Exception:  # noqa: BLE001 - auditing must not break the response path
        return False


async def recompute_custody_chain(conn) -> tuple[bool, int]:
    cur = await conn.execute(
        "SELECT previous_hash, batch_id, payload_hash, merkle_root, created_at, "
        "source_module, pow_nonce, pow_difficulty, current_hash "
        "FROM custody ORDER BY seq ASC"
    )
    rows = await cur.fetchall()
    previous = GENESIS
    for row in rows:
        (stored_previous, batch_id, payload_hash, merkle_root, created_at,
         source_module, pow_nonce, pow_difficulty, stored_current) = row
        if stored_previous != previous:
            return False, len(rows)
        expected = hklib.custody_hash(
            previous,
            str(batch_id),
            payload_hash,
            merkle_root,
            created_at,
            source_module,
            int(pow_nonce),
            int(pow_difficulty),
        )
        if expected != stored_current:
            return False, len(rows)
        previous = stored_current
    return True, len(rows)


async def recompute_audit_chain(conn) -> tuple[bool, int]:
    cur = await conn.execute(
        "SELECT action, role, case_id, reason, result, details, previous_hash, current_hash "
        "FROM audit_log ORDER BY seq ASC"
    )
    rows = await cur.fetchall()
    previous = GENESIS
    for row in rows:
        action, role, case_id, reason, result, details, stored_previous, stored_current = row
        if stored_previous != previous:
            return False, len(rows)
        payload = {
            "action": action,
            "role": role,
            "case_id": case_id,
            "reason": reason,
            "result": result,
            "details": details or {},
        }
        content = hklib.canonical_json(payload)
        expected = hashlib.sha256(previous.encode("utf-8") + content).hexdigest()
        if expected != stored_current:
            return False, len(rows)
        previous = stored_current
    return True, len(rows)


async def insert_events_bulk(conn, rows: list[tuple]) -> None:
    """COPY the batch into events.

    Measured on the target image, COPY costs ~11 ms for a 500-event batch
    against ~31 ms for a 16-array ``unnest`` INSERT; the gap is psycopg's
    parameter encoding of thousands of array elements.  COPY keeps the Hot
    transaction short, which is what lets the custody lock sustain the target
    ingest rate.
    """
    if not rows:
        return
    sql = (
        "COPY events (received_at, log_id, batch_id, event_ts, source_type, "
        "source_node, src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo, "
        "action, status, event_type, content_masked, leaf_index, leaf_hash) FROM STDIN"
    )
    async with conn.cursor() as cur:
        async with cur.copy(sql) as copy:
            for row in rows:
                await copy.write_row(row)


async def insert_private_bulk(conn, rows: list[tuple]) -> None:
    if not rows:
        return
    types = ("uuid", "uuid", "text", "timestamptz", "bytea", "bytea")
    casts = ", ".join(f"%s::{kind}[]" for kind in types)
    sql = (
        "INSERT INTO event_private "
        "(batch_id, log_id, subject_pseudo, received_at, nonce, ciphertext) "
        f"SELECT * FROM unnest({casts})"
    )
    await conn.execute(sql, [list(column) for column in zip(*rows)])


async def insert_custody(conn, values: dict[str, Any]) -> None:
    # Merkle leaves are packed as raw 32-byte digests in a bytea column: a
    # 500-event batch costs 16 KiB instead of ~34 KiB of JSONB plus its parse
    # and TOAST work.  `merkle_leaves` (JSONB) stays in the schema for the
    # provided tooling, but the Hot path no longer materializes it.
    await conn.execute(
        "INSERT INTO custody "
        "(batch_id, source_module, key_fingerprint, created_at, received_at, event_count, "
        "payload_hash, merkle_root, previous_hash, current_hash, signature_valid, pow_nonce, "
        "pow_difficulty, required_difficulty, storage, integrity_status, archive_sha256, "
        "archive_size, merkle_leaves_bytes) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (
            values["batch_id"],
            values["source_module"],
            values["key_fingerprint"],
            values["created_at"],
            values["received_at"],
            values["event_count"],
            values["payload_hash"],
            values["merkle_root"],
            values["previous_hash"],
            values["current_hash"],
            True,
            values["pow_nonce"],
            values["pow_difficulty"],
            values["required_difficulty"],
            Jsonb({}),
            "pending",
            values["archive_sha256"],
            values["archive_size"],
            values["leaves_bytes"],
        ),
    )


async def insert_archive_pending(
    conn,
    *,
    batch_id,
    object_key: str,
    object_bytes: bytes,
    archive_sha256: str,
    size_bytes: int,
    created_at: datetime,
) -> None:
    raw = bytes(object_bytes)
    packed = zlib.compress(raw, 1)
    if len(packed) >= len(raw):
        packed, is_compressed = raw, False
    else:
        is_compressed = True
    await conn.execute(
        "INSERT INTO archive_pending "
        "(batch_id, object_key, object_bytes, archive_sha256, size_bytes, created_at, compressed) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
        (
            batch_id,
            object_key,
            packed,
            archive_sha256,
            size_bytes,
            created_at,
            is_compressed,
        ),
    )


async def insert_replication_jobs(conn, batch_id, created_at: datetime, nodes=("n1", "n2", "n3")) -> None:
    values = ",".join(["(%s, %s, 'pending', %s)"] * len(nodes))
    params: list[Any] = []
    for node in nodes:
        params.extend((batch_id, node, created_at))
    await conn.execute(
        "INSERT INTO replication_jobs (batch_id, node, status, next_attempt_at) "
        f"VALUES {values}",
        params,
    )


async def cleanup_retention(pool, settings: Settings) -> None:
    """Delete Hot-window private payloads and prune old completed jobs."""
    try:
        async with pool.connection() as conn:
            await conn.execute(
                "DELETE FROM event_private WHERE received_at < now() - (%s * interval '1 hour')",
                (int(settings.hot_retention_hours),),
            )
            await conn.execute(
                "DELETE FROM replication_jobs WHERE status = 'done' "
                "AND updated_at < now() - interval '1 hour'"
            )
            await conn.execute(
                "DELETE FROM archive_pending WHERE created_at < now() - interval '1 day' "
                "AND NOT EXISTS (SELECT 1 FROM replication_jobs j "
                "WHERE j.batch_id = archive_pending.batch_id AND j.status <> 'done')"
            )
    except Exception:  # noqa: BLE001
        pass


async def subject_erasure_state(conn, subject_pseudo: str) -> tuple[bool, datetime | None]:
    cur = await conn.execute(
        "SELECT destroyed_at, wrapped_key FROM subject_keys WHERE subject_pseudo = %s",
        (subject_pseudo,),
    )
    row = await cur.fetchone()
    if not row:
        return False, None
    destroyed_at, wrapped = row
    return (wrapped is None or destroyed_at is not None), destroyed_at
