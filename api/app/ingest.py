"""Strict ingest pipeline: the seven checks, then one durable Hot commit.

The hot path deliberately stops at the PostgreSQL commit.  Mounting MinIO here
would couple p99 latency to three object stores and would leave side effects on
partial failures; archives are written by the durable outbox worker instead.

Refusal path: exactly one ``rejections`` row, no ``events``/``custody`` row and
no MinIO call.  The rejection counter is incremented only once the row is
committed, because the D dashboard compares API counters with database rows.
"""

from __future__ import annotations

import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any

import hashlib
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from psycopg.errors import UniqueViolation

from . import hklib
from .archive import archive_object_key, build_archive_object
from .config import (
    CLOCK_SKEW_SECONDS,
    CUSTODY_LOCK_ID,
    MAX_BODY_BYTES,
    POW_HIGH_BITS,
    POW_LOW_BITS,
    POW_NORMAL_MAX_EVENTS,
    POW_WINDOW_SECONDS,
)
from .crypto import (
    b64,
    pseudonym,
    redact_text,
    redaction_counts_valid,
)
from .db import (
    GENESIS,
    insert_archive_pending,
    insert_custody,
    insert_events_bulk,
    insert_replication_jobs,
    record_rejection,
    utcnow,
)
from .metrics import metrics
from .schemas import StructureError, is_uuid, loads_json, validate_batch

router = APIRouter()


class PowWindow:
    """Sliding 1 s window shared by all concurrent requests in this worker."""

    def __init__(self) -> None:
        self._items: deque[tuple[float, int]] = deque()
        self._total = 0
        self._lock = None

    def _lock_or_create(self):
        # asyncio.Lock must be created inside the running loop in some Python
        # versions; keep creation lazy and stable.
        if self._lock is None:
            import asyncio

            self._lock = asyncio.Lock()
        return self._lock

    def _prune(self, now: float) -> None:
        cutoff = now - POW_WINDOW_SECONDS
        while self._items and self._items[0][0] < cutoff:
            _, count = self._items.popleft()
            self._total -= count
        if self._total < 0:
            self._total = 0

    @property
    def total(self) -> int:
        return self._total

    @staticmethod
    def required_for(total: int) -> int:
        return POW_HIGH_BITS if total > POW_NORMAL_MAX_EVENTS else POW_LOW_BITS

    async def register(self, count: int) -> int:
        lock = self._lock_or_create()
        async with lock:
            now = time.monotonic()
            self._prune(now)
            self._items.append((now, int(count)))
            self._total += int(count)
            required = self.required_for(self._total)
            metrics.pow_window_events.set(self._total)
            metrics.pow_difficulty.set(required)
            return required

    async def decay(self) -> None:
        lock = self._lock_or_create()
        async with lock:
            now = time.monotonic()
            self._prune(now)
            required = self.required_for(self._total)
            metrics.pow_window_events.set(self._total)
            metrics.pow_difficulty.set(required)


async def pow_decay_task(app) -> None:
    import asyncio

    while True:
        try:
            await app.state.pow_window.decay()
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(0.2)


async def _read_limited(request: Request) -> bytes | None:
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_BODY_BYTES:
                return None
        except ValueError:
            return None
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_BODY_BYTES:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _meta(data: Any) -> tuple[str | None, str | None, list[Any] | None]:
    if not isinstance(data, dict):
        return None, None, None
    batch_id = data.get("batch_id")
    batch_text = batch_id[:64] if isinstance(batch_id, str) else None
    module = data.get("source_module")
    module_text = module[:64] if isinstance(module, str) else None
    logs = data.get("logs")
    return batch_text, module_text, logs if isinstance(logs, list) else None


def _verify_canonical(public_key, payload_bytes: bytes, signature_b64: str) -> bool:
    import base64
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        public_key.verify(
            base64.b64decode(signature_b64, validate=True),
            payload_bytes,
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except (InvalidSignature, ValueError):
        return False


async def _refuse(
    app,
    request: Request,
    *,
    cause: str,
    code: int,
    batch_id: str | None,
    source_module: str | None,
    detail: str,
) -> JSONResponse:
    client_ip = request.client.host if request.client else "unknown"
    persisted = await record_rejection(
        app.state.db,
        app.state.settings,
        batch_id=batch_id,
        source_module=source_module,
        client_ip=client_ip,
        cause=cause,
        http_code=code,
    )
    if persisted:
        metrics.rejections.labels(cause=cause).inc()
    metrics.batches.labels(result="rejected").inc()
    return JSONResponse(
        {"detail": detail, "cause": cause, "batch_id": batch_id},
        status_code=code,
    )


class _Replay(Exception):
    """A batch already exists; raise to roll back the current transaction."""


@router.post("/ingest/batch")
async def ingest_batch(request: Request):
    started = time.perf_counter()
    app = request.app
    settings = app.state.settings
    stage_times: dict[str, float] = {}
    last_mark = started

    def lap(name: str) -> None:
        nonlocal last_mark
        now = time.perf_counter()
        stage_times[name] = now - last_mark
        last_mark = now

    body = await _read_limited(request)
    if body is None:
        return await _refuse(
            app, request, cause="structure", code=422,
            batch_id=None, source_module=None, detail="corps trop volumineux ou illisible",
        )
    try:
        payload = loads_json(body)
    except StructureError:
        return await _refuse(
            app, request, cause="structure", code=422,
            batch_id=None, source_module=None, detail="JSON invalide",
        )

    lap("body")
    batch_text, module_text, raw_logs = _meta(payload)
    if raw_logs is not None:
        metrics.logs_received.inc(len(raw_logs))

    try:
        parsed = validate_batch(payload)
    except StructureError:
        return await _refuse(
            app, request, cause="structure", code=422,
            batch_id=batch_text, source_module=module_text, detail="structure du lot non conforme",
        )

    lap("validate")

    # 2. Proof of work, with the difficulty required by the server.  The current
    #    batch is included in the 1 s window, before the check.
    required = await app.state.pow_window.register(len(parsed.logs))
    if not hklib.pow_ok(
        parsed.pow_challenge,
        parsed.payload_hash,
        parsed.pow_nonce,
        required,
    ):
        metrics.pow_validations.labels(result="rejected").inc()
        return await _refuse(
            app, request, cause="pow", code=429,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail=f"preuve de travail insuffisante ({required} bits exigés)",
        )
    metrics.pow_validations.labels(result="accepted").inc()

    lap("pow")

    # 3. Hash of the canonical received logs array.  The same canonical bytes
    #    feed the signature check and the Merkle leaves below, so the logs are
    #    serialized once instead of four times.
    canonical_logs = [hklib.canonical_json(event) for event in parsed.logs]
    payload_bytes = b"[" + b",".join(canonical_logs) + b"]"
    actual_hash = hklib.sha256_hex(payload_bytes)
    if actual_hash != parsed.payload_hash:
        return await _refuse(
            app, request, cause="hash", code=422,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail="payload_hash ne correspond pas au contenu",
        )

    lap("hash")

    # 4. Key fingerprint is the only authority; the envelope key is not.
    try:
        fingerprint = hklib.key_fingerprint(parsed.public_key)
    except Exception:  # noqa: BLE001
        fingerprint = ""
    if fingerprint != settings.generator_key_fingerprint:
        return await _refuse(
            app, request, cause="key", code=403,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail="clé publique non autorisée",
        )

    # 5. ECDSA P-256/SHA-256 over the canonical logs array.
    try:
        public_key = hklib.load_public_key(parsed.public_key)
        signature_ok = _verify_canonical(public_key, payload_bytes, parsed.signature)
    except Exception:  # noqa: BLE001
        signature_ok = False
    if not signature_ok:
        return await _refuse(
            app, request, cause="signature", code=403,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail="signature invalide",
        )

    lap("signature")

    # 6. Freshness: 120 s in the past or in the future.
    now = datetime.now(timezone.utc)
    skew = abs((now - parsed.created_at).total_seconds())
    if skew > CLOCK_SKEW_SECONDS:
        return await _refuse(
            app, request, cause="clock", code=422,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail="horodatage du lot hors tolérance",
        )

    lap("clock")

    # 7. Replay is decided authoritatively under the custody lock below.  Doing
    #    no preliminary read saves a full database round-trip on every accepted
    #    batch; a duplicate rolls back its COPY instead of leaving any trace.

    # --- accepted path: minimise, pseudonymise, redact, encrypt, chain ---------
    received_at = utcnow()
    leaves_bytes = [hashlib.sha256(item).digest() for item in canonical_logs]
    leaves = [leaf.hex() for leaf in leaves_bytes]
    leaves_packed = b"".join(leaves_bytes)
    root = hklib.merkle_root(leaves_bytes)

    pseudo_by_subject = {
        event["subject_id"]: pseudonym(settings, event["subject_id"])
        for event in parsed.logs
    }
    pseudos = set(pseudo_by_subject.values())
    try:
        async with app.state.db.connection(timeout=5) as conn:
            from .crypto import load_or_create_subject_keys

            keys = await load_or_create_subject_keys(conn, settings, pseudos)
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "base momentanément indisponible"}, status_code=503)

    lap("subject_keys")

    from .crypto import data_key_reference, encrypt_private

    # 80 subjects per batch: hash each data key once, not once per event.
    key_refs = {key: data_key_reference(key) for key in keys.values() if key is not None}

    redaction_counts = {"token": 0, "password": 0, "cookie": 0, "key": 0}
    event_rows: list[tuple] = []
    archive_events: list[dict[str, Any]] = []
    # IPs and actors repeat heavily inside a batch (a few dozen distinct
    # values for 500 events).  Caching turns 1 500 HMACs into ~150.
    pseudo_cache: dict[str, str] = {}
    for index, event in enumerate(parsed.logs):
        subject_pseudo = pseudo_by_subject[event["subject_id"]]
        masked_text, counts_text = redact_text(event["free_text"])
        masked_action, counts_action = redact_text(event["action"])
        for kind, value in counts_text.items():
            redaction_counts[kind] += int(value)
        for kind, value in counts_action.items():
            redaction_counts[kind] += int(value)

        def cached_pseudonym(value: str) -> str:
            inner = pseudo_cache.get(value)
            if inner is None:
                inner = pseudonym(settings, value)
                pseudo_cache[value] = inner
            return inner

        src_pseudo = cached_pseudonym(event["src_ip"])
        dst_pseudo = cached_pseudonym(event["dst_ip"])
        actor_pseudo = cached_pseudonym(event["actor"])
        data_key = keys.get(subject_pseudo)
        envelope = None
        if data_key is not None:
            payload_private = {
                "src_ip": event["src_ip"],
                "dst_ip": event["dst_ip"],
                "subject_id": event["subject_id"],
                "actor": event["actor"],
                "free_text": masked_text,
                "action": masked_action,
            }
            nonce, ciphertext = encrypt_private(data_key, str(event["log_id"]), payload_private)
            envelope = {
                "nonce": b64(nonce),
                "ciphertext": b64(ciphertext),
                "key_ref": key_refs[data_key],
                "alg": "AES-256-GCM",
            }

        leaf_hash = leaves[index]
        event_rows.append((
            received_at,
            uuid.UUID(event["log_id"]),
            parsed.batch_id,
            datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).astimezone(timezone.utc),
            event["source_type"],
            event["source_node"],
            src_pseudo,
            dst_pseudo,
            subject_pseudo,
            actor_pseudo,
            masked_action,
            int(event["status"]),
            event["event_type"],
            masked_text,
            index,
            leaf_hash,
        ))
        archive_events.append({
            "log_id": str(event["log_id"]),
            "timestamp": event["timestamp"],
            "source_type": event["source_type"],
            "source_node": event["source_node"],
            "status": int(event["status"]),
            "event_type": event["event_type"],
            "action": masked_action,
            "content": masked_text,
            "subject_pseudo": subject_pseudo,
            "src_ip_pseudo": src_pseudo,
            "dst_ip_pseudo": dst_pseudo,
            "actor_pseudo": actor_pseudo,
            "leaf_index": index,
            "leaf_hash": leaf_hash,
            "private": envelope,
            "erased": envelope is None,
        })

    lap("prepare")

    replay = False
    try:
        async with app.state.db.connection(timeout=8) as conn:
            lap("db_pool_wait")
            async with conn.transaction():
                lap("db_tx_begin")
                # COPY first: rows stay invisible until commit, and the
                # serialised chain section shrinks by the bulk-insert time.
                await insert_events_bulk(conn, event_rows)
                lap("db_events")
                await conn.execute("SELECT pg_advisory_xact_lock(%s)", (CUSTODY_LOCK_ID,))
                lap("db_lock")
                cur = await conn.execute(
                    "SELECT 1 FROM custody WHERE batch_id = %s", (str(parsed.batch_id),)
                )
                if await cur.fetchone() is not None:
                    raise _Replay
                else:
                    cur = await conn.execute(
                        "SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1"
                    )
                    row = await cur.fetchone()
                    previous_hash = row[0] if row else GENESIS
                    current_hash = hklib.custody_hash(
                        previous_hash,
                        str(parsed.batch_id),
                        parsed.payload_hash,
                        root,
                        parsed.created_at_raw,
                        parsed.source_module,
                        parsed.pow_nonce,
                        parsed.pow_difficulty,
                    )
                    object_bytes, archive_sha = build_archive_object(
                        batch_id=str(parsed.batch_id),
                        created_at_raw=parsed.created_at_raw,
                        source_module=parsed.source_module,
                        payload_hash=parsed.payload_hash,
                        merkle_root=root,
                        event_count=len(parsed.logs),
                        received_at=received_at,
                        key_fingerprint=fingerprint,
                        pow_nonce=parsed.pow_nonce,
                        pow_difficulty=parsed.pow_difficulty,
                        required_difficulty=required,
                        previous_hash=previous_hash,
                        current_hash=current_hash,
                        leaves=leaves,
                        events=archive_events,
                    )
                    lap("archive_build")
                    await insert_custody(conn, {
                        "batch_id": parsed.batch_id,
                        "source_module": parsed.source_module,
                        "key_fingerprint": fingerprint,
                        "created_at": parsed.created_at_raw,
                        "received_at": received_at,
                        "event_count": len(parsed.logs),
                        "payload_hash": parsed.payload_hash,
                        "merkle_root": root,
                        "previous_hash": previous_hash,
                        "current_hash": current_hash,
                        "pow_nonce": parsed.pow_nonce,
                        "pow_difficulty": parsed.pow_difficulty,
                        "required_difficulty": required,
                        "archive_sha256": archive_sha,
                        "archive_size": len(object_bytes),
                        "leaves_bytes": leaves_packed,
                    })
                    await insert_archive_pending(
                        conn,
                        batch_id=parsed.batch_id,
                        object_key=archive_object_key(str(parsed.batch_id)),
                        object_bytes=object_bytes,
                        archive_sha256=archive_sha,
                        size_bytes=len(object_bytes),
                        created_at=received_at,
                    )
                    await insert_replication_jobs(conn, parsed.batch_id, received_at)
            lap("db_commit")
    except (_Replay, UniqueViolation):
        replay = True
    except Exception:  # noqa: BLE001 - never leak SQL details to the client
        return JSONResponse({"detail": "base momentanément indisponible"}, status_code=503)

    if replay:
        return await _refuse(
            app, request, cause="replay", code=409,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail="lot déjà accepté",
        )

    elapsed = time.perf_counter() - started
    metrics.ingestion_seconds.observe(elapsed)
    for stage, seconds in stage_times.items():
        metrics.ingest_stage_seconds.labels(stage=stage).observe(seconds)
    metrics.logs_accepted.inc(len(parsed.logs))
    metrics.batches.labels(result="accepted").inc()
    for kind, value in redaction_counts_valid(redaction_counts).items():
        if value:
            metrics.secret_redactions.labels(kind=kind).inc(value)
    return JSONResponse(
        {
            "status": "accepted",
            "batch_id": str(parsed.batch_id),
            "events": len(parsed.logs),
            "merkle_root": root,
            "required_difficulty": required,
            "ingestion_ms": round(elapsed * 1000, 2),
        },
        status_code=202,
    )
