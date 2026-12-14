"""Archive layout, MinIO helpers and the durable asynchronous replicator.

Design choice (documented in README): one JSON object per accepted batch per
node, under ``batches/<batch_id>.json``.  The object embeds the cleaned batch and
its manifest, so N1/N2/N3 always hold the same number of objects (the F trial
compares object counts) while the manifest still exposes the Merkle leaves,
root, payload hash and a verifiable hash of the cleaned batch.

The Hot commit is the end of the request.  Bytes are staged in
``archive_pending`` and three ``replication_jobs`` are committed atomically with
the custody link/events.  The worker below retries each node independently, with
idempotent PUTs so a write is never duplicated after a lost DB update.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import zlib
from datetime import datetime, timezone
from typing import Any

from minio.error import S3Error

from . import hklib
from .config import (
    ARCHIVE_PREFIX,
    BUCKET,
    NODES,
    Settings,
)
from .metrics import metrics

MAX_JOB_BATCH = 60
MAX_HEAD_SWEEP = 600


def archive_object_key(batch_id: str) -> str:
    return f"{ARCHIVE_PREFIX}{batch_id}.json"


def object_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_archive_object(
    *,
    batch_id: str,
    created_at_raw: str,
    source_module: str,
    payload_hash: str,
    merkle_root: str,
    event_count: int,
    received_at: datetime,
    key_fingerprint: str,
    pow_nonce: int,
    pow_difficulty: int,
    required_difficulty: int,
    previous_hash: str,
    current_hash: str,
    leaves: list[str],
    events: list[dict[str, Any]],
) -> tuple[bytes, str]:
    """Return the exact bytes written to every node and their SHA-256.

    Nothing personal is in clear here: PII only appears inside AES-GCM
    ciphertext, and free-text/action were redacted before this function is
    called.  Leaves are over the raw received events, as required by the
    contract; they are one-way hashes and do not reveal the payload.
    """
    batch_doc = {
        "batch_id": batch_id,
        "created_at": created_at_raw,
        "source_module": source_module,
        "payload_hash": payload_hash,
        "merkle_root": merkle_root,
        "event_count": event_count,
        "received_at": received_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "key_fingerprint": key_fingerprint,
        "pow_nonce": pow_nonce,
        "pow_difficulty": pow_difficulty,
        "required_difficulty": required_difficulty,
        "previous_hash": previous_hash,
        "current_hash": current_hash,
        "logs": events,
    }
    batch_bytes = hklib.canonical_json(batch_doc)
    batch_sha = hklib.sha256_hex(batch_bytes)
    manifest = {
        "format": "hk2026.manifest.v1",
        "object_key": archive_object_key(batch_id),
        "batch_id": batch_id,
        "source_module": source_module,
        "created_at": created_at_raw,
        "received_at": batch_doc["received_at"],
        "event_count": event_count,
        "payload_hash": payload_hash,
        "merkle_root": merkle_root,
        "leaves": leaves,
        "batch_sha256": batch_sha,
        "key_fingerprint": key_fingerprint,
        "pow_nonce": pow_nonce,
        "pow_difficulty": pow_difficulty,
        "required_difficulty": required_difficulty,
        "previous_hash": previous_hash,
        "current_hash": current_hash,
        "redaction": "irreversible-before-storage",
    }
    manifest_bytes = hklib.canonical_json(manifest)
    # Keys of the envelope are sorted ("batch", "format", "manifest"), so the
    # canonical envelope is exactly the concatenation of the two fragments.
    # This avoids a second ~500 KB serialization on the hot path.
    data = (
        b'{"batch":' + batch_bytes
        + b',"format":"hk2026.archive.v1","manifest":' + manifest_bytes + b"}"
    )
    return data, object_sha256(data)


def private_envelope(data_key: bytes | None, log_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    if data_key is None:
        return None
    from .crypto import b64, encrypt_private

    nonce, ciphertext = encrypt_private(data_key, log_id, payload)
    return {
        "nonce": b64(nonce),
        "ciphertext": b64(ciphertext),
        "key_ref": hashlib.sha256(data_key).hexdigest()[:32],
        "alg": "AES-256-GCM",
    }


# --- MinIO helpers ------------------------------------------------------------

def _norm_etag(value: str | None) -> str:
    return (value or "").strip().strip('"')


def put_bytes(client, key: str, data: bytes, sha256: str, batch_id: str) -> dict[str, Any]:
    result = client.put_object(
        BUCKET,
        key,
        io.BytesIO(data),
        length=len(data),
        content_type="application/json",
        metadata={"sha256": sha256, "batch-id": batch_id},
    )
    return {
        "key": key,
        "etag": _norm_etag(getattr(result, "etag", None)),
        "version_id": getattr(result, "version_id", None),
        "size": len(data),
        "sha256": sha256,
        "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def get_bytes(client, key: str) -> bytes:
    response = client.get_object(BUCKET, key)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


def stat_etag(client, key: str) -> str | None:
    try:
        stat = client.stat_object(BUCKET, key)
        return _norm_etag(getattr(stat, "etag", None))
    except S3Error as exc:
        if exc.code in ("NoSuchKey", "NoSuchObject", "NotFound"):
            return None
        raise
    except Exception:  # noqa: BLE001 - caller treats network errors as "unknown"
        return None


def stat_sha256_metadata(client, key: str) -> str | None:
    try:
        stat = client.stat_object(BUCKET, key)
        metadata = {str(k).lower(): str(v) for k, v in (stat.metadata or {}).items()}
        return metadata.get("x-amz-meta-sha256") or metadata.get("sha256")
    except Exception:  # noqa: BLE001
        return None


def bucket_stats(client) -> tuple[int, int]:
    count = 0
    size = 0
    for item in client.list_objects(BUCKET, prefix=ARCHIVE_PREFIX, recursive=True):
        count += 1
        size += int(getattr(item, "size", 0) or 0)
    return count, size


# --- asynchronous replicator --------------------------------------------------

class ArchiveWorker:
    """Copy each staged object to N1/N2/N3, grouped by batch.

    One batch has three jobs and one staged payload.  Fetching/decompressing
    the payload once and marking all three jobs in a single transaction cuts
    the replicator's DB/CPU cost by roughly 3x compared with the naive
    per-job loop, which matters while the jury ingests at 15 000 events/s.
    """

    def __init__(self, app) -> None:
        self.app = app
        self.settings: Settings = app.state.settings
        self.running = True
        self._last_metrics = 0.0

    async def run(self) -> None:
        while self.running:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - background loop must survive
                pass
            await asyncio.sleep(0.25)

    async def stop(self) -> None:
        self.running = False

    async def tick(self) -> None:
        import time

        now = time.monotonic()
        if now - self._last_metrics >= 1.0:
            # Publish queue state BEFORE any slow MinIO call: when a node is
            # down, Grafana must show the pending copies immediately.
            await update_replication_metrics(self.app)
            self._last_metrics = now
        batches = await self._due_batches()
        if batches:
            semaphore = asyncio.Semaphore(6)

            async def limited(batch: dict[str, Any]) -> None:
                async with semaphore:
                    await self._process_batch(batch)

            await asyncio.gather(*(limited(batch) for batch in batches), return_exceptions=True)
            await update_replication_metrics(self.app)
            self._last_metrics = time.monotonic()

    async def _due_batches(self) -> list[dict[str, Any]]:
        try:
            async with self.app.state.db.connection(timeout=3) as conn:
                cur = await conn.execute(
                    "SELECT batch_id::text FROM replication_jobs "
                    "WHERE status = 'pending' AND next_attempt_at <= now() "
                    "GROUP BY batch_id ORDER BY min(next_attempt_at) ASC LIMIT %s",
                    (MAX_JOB_BATCH,),
                )
                batch_ids = [row[0] for row in await cur.fetchall()]
                if not batch_ids:
                    return []
                cur = await conn.execute(
                    "SELECT id, batch_id::text, node, attempts FROM replication_jobs "
                    "WHERE batch_id = ANY(%s::uuid[]) AND status = 'pending'",
                    (batch_ids,),
                )
                job_rows = await cur.fetchall()
                cur = await conn.execute(
                    "SELECT batch_id::text, object_key, object_bytes, archive_sha256, "
                    "       size_bytes, compressed FROM archive_pending "
                    "WHERE batch_id = ANY(%s::uuid[])",
                    (batch_ids,),
                )
                blob_rows = {row[0]: row for row in await cur.fetchall()}
        except Exception:  # noqa: BLE001
            return []

        jobs_by_batch: dict[str, list[dict[str, Any]]] = {batch_id: [] for batch_id in batch_ids}
        for row in job_rows:
            jobs_by_batch.setdefault(row[1], []).append(
                {"id": row[0], "batch_id": row[1], "node": row[2], "attempts": int(row[3])}
            )

        batches: list[dict[str, Any]] = []
        for batch_id in batch_ids:
            blob = blob_rows.get(batch_id)
            jobs = jobs_by_batch.get(batch_id) or []
            if blob is None or not jobs:
                continue
            raw = bytes(blob[2])
            batches.append(
                {
                    "batch_id": batch_id,
                    "jobs": jobs,
                    "key": blob[1],
                    "data": zlib.decompress(raw) if blob[5] else raw,
                    "sha256": blob[3],
                    "size": int(blob[4]),
                }
            )
        return batches

    async def _process_batch(self, batch: dict[str, Any]) -> None:
        outcomes = await asyncio.gather(
            *(self._process_node(batch, job) for job in batch["jobs"]),
            return_exceptions=True,
        )
        done: list[dict[str, Any]] = []
        failed: list[tuple[dict[str, Any], str]] = []
        for outcome in outcomes:
            if isinstance(outcome, BaseException) or outcome is None:
                continue
            job, info, error = outcome
            if info is not None:
                done.append({"job": job, "info": info})
            else:
                failed.append((job, error or "Error"))
        if not done and not failed:
            return
        try:
            async with self.app.state.db.connection(timeout=4) as conn:
                async with conn.transaction():
                    if done:
                        await conn.execute(
                            "UPDATE replication_jobs SET status = 'done', attempts = attempts + 1, "
                            "updated_at = now(), last_error = NULL WHERE id = ANY(%s)",
                            ([entry["job"]["id"] for entry in done],),
                        )
                        storage = {
                            entry["job"]["node"]: entry["info"]
                            for entry in done
                        }
                        first_etag = next(
                            (entry["info"].get("etag") or None for entry in done), None
                        )
                        await conn.execute(
                            "UPDATE custody SET "
                            "storage = coalesce(storage, '{}'::jsonb) || %s::jsonb, "
                            "archive_etag = COALESCE(NULLIF(archive_etag, ''), %s), "
                            "archive_last_modified = now() WHERE batch_id = %s",
                            (
                                json.dumps(storage, ensure_ascii=False, separators=(",", ":")),
                                first_etag,
                                batch["batch_id"],
                            ),
                        )
                    for job, error in failed:
                        delay = min(5, 2 ** min(job["attempts"], 3))
                        await conn.execute(
                            "UPDATE replication_jobs SET attempts = attempts + 1, "
                            "next_attempt_at = now() + (%s * interval '1 second'), "
                            "updated_at = now(), last_error = %s WHERE id = %s",
                            (delay, error[:120], job["id"]),
                        )
                    # The staged bytes are only needed while a copy is pending.
                    await conn.execute(
                        "DELETE FROM archive_pending p WHERE p.batch_id = %s "
                        "AND NOT EXISTS (SELECT 1 FROM replication_jobs j "
                        "                WHERE j.batch_id = p.batch_id AND j.status = 'pending')",
                        (batch["batch_id"],),
                    )
        except Exception:  # noqa: BLE001 - objects are there; a retry will re-mark them
            pass

    async def _process_node(
        self, batch: dict[str, Any], job: dict[str, Any]
    ) -> tuple[dict[str, Any], dict[str, Any] | None, str | None]:
        node = job["node"]
        client = self.app.state.minio[node]
        try:
            info = await asyncio.wait_for(
                asyncio.to_thread(self._ensure_object, client, batch, job), timeout=4
            )
        except Exception as exc:  # noqa: BLE001
            metrics.replication_writes.labels(node=node, result="failed").inc()
            return job, None, type(exc).__name__
        metrics.replication_writes.labels(node=node, result="ok").inc()
        return job, info, None

    def _ensure_object(self, client, batch: dict[str, Any], job: dict[str, Any]) -> dict[str, Any]:
        # Idempotent: after a lost DB update, do not create a second version
        # (which would change the object count the F trial compares across
        # nodes).  The pre-check is only needed on retries.
        if job["attempts"] > 0 and stat_sha256_metadata(client, batch["key"]) == batch["sha256"]:
            return {
                "key": batch["key"],
                "etag": stat_etag(client, batch["key"]) or "",
                "version_id": None,
                "size": batch["size"],
                "sha256": batch["sha256"],
                "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "existing": True,
            }
        return put_bytes(client, batch["key"], batch["data"], batch["sha256"], batch["batch_id"])


async def update_replication_metrics(app) -> None:
    try:
        async with app.state.db.connection(timeout=2) as conn:
            cur = await conn.execute(
                "SELECT node, count(*), "
                "coalesce(EXTRACT(EPOCH FROM now() - min(created_at)), 0) "
                "FROM replication_jobs WHERE status = 'pending' GROUP BY node"
            )
            rows = await cur.fetchall()
    except Exception:  # noqa: BLE001
        return
    pending = {node: 0 for node in NODES}
    lag = {node: 0.0 for node in NODES}
    for node, count, age in rows:
        if node in pending:
            pending[node] = int(count)
            lag[node] = float(age or 0)
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(pending[node])
        metrics.replication_lag.labels(node=node).set(lag[node])


async def refresh_storage_stats(app, *, full: bool = True) -> None:
    """Health + object/size counters cached in app.state.storage_stats."""
    stats = dict(getattr(app.state, "storage_stats", {}))

    async def one(node: str) -> None:
        client = app.state.minio[node]
        healthy = False
        try:
            healthy = bool(await asyncio.wait_for(asyncio.to_thread(client.bucket_exists, BUCKET), timeout=2))
        except Exception:  # noqa: BLE001
            healthy = False
        metrics.storage_healthy.labels(node=node).set(1 if healthy else 0)
        entry = dict(stats.get(node, {}))
        entry["healthy"] = healthy
        entry.setdefault("object_count", 0)
        entry.setdefault("size_bytes", 0)
        entry["last_sync_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        if healthy and full:
            try:
                count, size = await asyncio.wait_for(asyncio.to_thread(bucket_stats, client), timeout=4)
                entry["object_count"] = count
                entry["size_bytes"] = size
            except Exception:  # noqa: BLE001
                pass
        stats[node] = entry

    await asyncio.gather(*(one(node) for node in NODES), return_exceptions=True)
    app.state.storage_stats = stats


async def storage_watch(app) -> None:
    full = True
    ticks = 0
    while True:
        try:
            await refresh_storage_stats(app, full=full)
        except Exception:  # noqa: BLE001
            pass
        ticks += 1
        full = ticks % 3 == 0
        await asyncio.sleep(5)


def storage_snapshot(app) -> dict[str, Any]:
    from .db import utcnow

    stats = getattr(app.state, "storage_stats", {})
    settings: Settings = app.state.settings
    retention_until = None
    try:
        from datetime import timedelta

        retention_until = (utcnow() + timedelta(days=int(settings.worm_retention_days))).isoformat().replace("+00:00", "Z")
    except Exception:  # noqa: BLE001
        retention_until = None
    nodes: dict[str, Any] = {}
    # Replication lag is refreshed by the archive loop; read the live gauges.
    from prometheus_client import REGISTRY

    def gauge(name: str, labels: dict[str, str]) -> float:
        try:
            value = REGISTRY.get_sample_value(name, labels)
            return float(value or 0)
        except Exception:  # noqa: BLE001
            return 0.0

    for node in NODES:
        entry = stats.get(node, {})
        healthy = bool(entry.get("healthy", False))
        node_data = {
            "healthy": healthy,
            "object_count": int(entry.get("object_count", 0)),
            "size_bytes": int(entry.get("size_bytes", 0)),
            "replication_lag_seconds": round(gauge("hk_replication_lag_seconds", {"node": node}), 3),
            "last_sync_at": entry.get("last_sync_at"),
            "object_lock_mode": "COMPLIANCE" if node in ("n2", "n3") else None,
            "retention_until": retention_until if node in ("n2", "n3") else None,
        }
        nodes[node] = node_data
    return {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "nodes": nodes,
    }
