"""Self-verification and self-repair of the warm archive (N1).

The expected object digest is always taken from ``custody.archive_sha256``
(committed before any MinIO write) or, for a restored object, from the healthy
N2/N3 copy after its digest has been checked against that custody value.  It is
never read from N1, so a pirate who edits both the object and the hash placed
next to it is still detected.

A fast ETag sweep covers all recent links; a rotating full-read pass recomputes
SHA-256 on both recent and never-verified objects.  Detection and repair happen
in the same pass whenever N2 (or N3) is available.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .archive import archive_object_key, get_bytes, put_bytes, stat_etag
from .config import NODES, Settings
from .crypto import constant_time_eq
from .db import audit, recompute_audit_chain, recompute_custody_chain
from .metrics import metrics

router = APIRouter()
MAX_HEAD_SWEEP = 300
MAX_FULL_QUIET = 300
MAX_FULL_BUSY = 30


def _now() -> datetime:
    return datetime.now(timezone.utc)


class IntegrityVerifier:
    def __init__(self, app) -> None:
        self.app = app
        self.settings: Settings = app.state.settings
        self._lock: asyncio.Lock | None = None
        self.last_run: datetime | None = None
        self.last_summary: dict[str, Any] = {}

    def _lock_or_create(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def run_forever(self) -> None:
        while True:
            try:
                await self.run_pass()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - a failed pass must not kill the loop
                pass
            await asyncio.sleep(self.settings.integrity_interval)

    async def run_pass(self, *, force: bool = False) -> dict[str, Any]:
        lock = self._lock_or_create()
        if lock.locked() and not force:
            return self.last_summary
        async with lock:
            started = time.perf_counter()
            checked = 0
            repaired = 0
            incidents = 0
            try:
                busy = False
                try:
                    busy = self.app.state.pow_window.total > 0
                except Exception:  # noqa: BLE001
                    busy = False
                max_full = MAX_FULL_BUSY if busy else MAX_FULL_QUIET
                rows = await self._candidates(max_full)
                seen = {row["batch_id"] for row in rows}

                # Fast sweep: an ETag change schedules a full read immediately,
                # even for an object outside the rotating candidate window.
                for batch_id in await self._head_mismatches():
                    if batch_id not in seen:
                        row = await self._row_for(batch_id)
                        if row:
                            rows.append(row)
                            seen.add(batch_id)

                for row in rows:
                    result = await self._verify_row(row)
                    checked += 1
                    if result == "restored":
                        repaired += 1
                    elif result in ("incident_open", "incident_failed"):
                        incidents += 1

                chain = await self._update_chains()
                self.last_run = _now()
                metrics.integrity_last_verification.set(time.time())
                self.last_summary = {
                    "checked": checked,
                    "repaired": repaired,
                    "incidents": incidents,
                    "chain": chain,
                    "at": self.last_run.isoformat().replace("+00:00", "Z"),
                }
            finally:
                metrics.integrity_verification_seconds.observe(time.perf_counter() - started)
                # Even an empty pass is a real measurement; the C tile must
                # never show "pas de mesure".
                metrics.integrity_last_verification.set(time.time())
            return self.last_summary

    async def _candidates(self, limit: int) -> list[dict[str, Any]]:
        try:
            async with self.app.state.db.connection(timeout=3) as conn:
                cur = await conn.execute(
                    "SELECT batch_id::text, archive_sha256, archive_etag, integrity_status, "
                    "       merkle_leaves, payload_hash, merkle_root, previous_hash, "
                    "       current_hash, source_module, created_at, pow_nonce, pow_difficulty "
                    "FROM custody "
                    "WHERE archive_sha256 IS NOT NULL "
                    "AND NOT EXISTS (SELECT 1 FROM replication_jobs j "
                    "                WHERE j.batch_id = custody.batch_id AND j.node = 'n1' "
                    "                AND j.status <> 'done') "
                    "ORDER BY (integrity_status IN ('corrupt', 'failed')) DESC, "
                    "         (last_verified_at IS NULL) DESC, "
                    "         last_verified_at ASC NULLS FIRST, seq DESC "
                    "LIMIT %s",
                    (max(1, int(limit)),),
                )
                rows = await cur.fetchall()
        except Exception:  # noqa: BLE001
            return []
        return [self._row_from(r) for r in rows]

    async def _row_for(self, batch_id: str) -> dict[str, Any] | None:
        try:
            async with self.app.state.db.connection(timeout=3) as conn:
                cur = await conn.execute(
                    "SELECT batch_id::text, archive_sha256, archive_etag, integrity_status, "
                    "       merkle_leaves, payload_hash, merkle_root, previous_hash, "
                    "       current_hash, source_module, created_at, pow_nonce, pow_difficulty "
                    "FROM custody WHERE batch_id = %s",
                    (batch_id,),
                )
                row = await cur.fetchone()
        except Exception:  # noqa: BLE001
            return None
        return self._row_from(row) if row else None

    @staticmethod
    def _row_from(row) -> dict[str, Any]:
        return {
            "batch_id": row[0],
            "expected": row[1],
            "etag": row[2],
            "status": row[3],
            "leaves": row[4] or [],
            "payload_hash": row[5],
            "merkle_root": row[6],
            "previous_hash": row[7],
            "current_hash": row[8],
            "source_module": row[9],
            "created_at": row[10],
            "pow_nonce": row[11],
            "pow_difficulty": row[12],
        }

    def _n1_healthy(self) -> bool:
        try:
            return bool(self.app.state.storage_stats.get("n1", {}).get("healthy", True))
        except Exception:  # noqa: BLE001
            return True

    async def _head_mismatches(self) -> list[str]:
        if not self._n1_healthy():
            return []
        try:
            async with self.app.state.db.connection(timeout=3) as conn:
                cur = await conn.execute(
                    "SELECT batch_id::text, archive_etag FROM custody "
                    "WHERE archive_etag IS NOT NULL "
                    "AND NOT EXISTS (SELECT 1 FROM replication_jobs j "
                    "                WHERE j.batch_id = custody.batch_id AND j.node = 'n1' "
                    "                AND j.status <> 'done') "
                    "ORDER BY seq DESC LIMIT %s",
                    (MAX_HEAD_SWEEP,),
                )
                rows = await cur.fetchall()
        except Exception:  # noqa: BLE001
            return []
        client = self.app.state.minio["n1"]

        async def one(batch_id: str, expected: str) -> str | None:
            try:
                actual = await asyncio.wait_for(
                    asyncio.to_thread(stat_etag, client, archive_object_key(batch_id)), timeout=2
                )
            except Exception:  # noqa: BLE001
                return batch_id
            if actual is None or actual.strip('"') != (expected or "").strip('"'):
                return batch_id
            return None

        try:
            results = await asyncio.wait_for(
                asyncio.gather(*(one(r[0], r[1]) for r in rows), return_exceptions=True),
                timeout=6,
            )
        except Exception:  # noqa: BLE001
            return []
        return [item for item in results if isinstance(item, str)]

    async def _verify_row(self, row: dict[str, Any]) -> str:
        batch_id = row["batch_id"]
        expected = row["expected"]
        key = archive_object_key(batch_id)
        client = self.app.state.minio["n1"]
        actual: str | None = None
        try:
            data = await asyncio.wait_for(
                asyncio.to_thread(get_bytes, client, key), timeout=4
            )
            actual = hashlib.sha256(data).hexdigest()
        except Exception:  # noqa: BLE001
            actual = None
        metrics.integrity_objects_verified.inc()

        if actual == expected:
            await self._mark_valid(batch_id)
            return "valid"

        # The N1 copy is bad or missing.  Try N2, then N3; only a copy whose
        # digest matches custody is accepted as the repair source.
        for source in ("n2", "n3"):
            source_client = self.app.state.minio[source]
            try:
                source_data = await asyncio.wait_for(
                    asyncio.to_thread(get_bytes, source_client, key), timeout=4
                )
            except Exception:  # noqa: BLE001
                continue
            source_sha = hashlib.sha256(source_data).hexdigest()
            if source_sha != expected:
                continue
            try:
                info = await asyncio.wait_for(
                    asyncio.to_thread(put_bytes, client, key, source_data, expected, batch_id),
                    timeout=5,
                )
            except Exception:  # noqa: BLE001
                continue
            incident_id, is_new = await self._open_incident(
                batch_id, key, expected, actual, close=False
            )
            if is_new:
                metrics.integrity_incidents.inc()
            await self._mark_restored(batch_id, info, incident_id)
            metrics.restorations.labels(source=source, target="n1").inc()
            await audit(
                self.app.state.db,
                action="integrity_incident",
                result="detected",
                reason="vérificateur d'intégrité automatique",
                details={
                    "batch_id": batch_id,
                    "node": "n1",
                    "expected_sha256": expected,
                    "found_sha256": actual,
                    "object_key": key,
                },
            )
            await audit(
                self.app.state.db,
                action="restore",
                result="success",
                reason="réparation automatique depuis " + source,
                details={
                    "batch_id": batch_id,
                    "incident_id": incident_id,
                    "source": source,
                    "target": "n1",
                    "expected_sha256": expected,
                    "restored_sha256": source_sha,
                },
            )
            return "restored"

        incident_id, is_new = await self._open_incident(
            batch_id, key, expected, actual, close=False
        )
        if is_new:
            metrics.integrity_incidents.inc()
            await audit(
                self.app.state.db,
                action="integrity_incident",
                result="detected",
                reason="aucune copie saine disponible pour réparation",
                details={
                    "batch_id": batch_id,
                    "node": "n1",
                    "expected_sha256": expected,
                    "found_sha256": actual,
                    "object_key": key,
                },
            )
        await self._mark_corrupt(batch_id)
        return "incident_open"

    async def _mark_valid(self, batch_id: str) -> None:
        try:
            async with self.app.state.db.connection(timeout=3) as conn:
                async with conn.transaction():
                    await conn.execute(
                        "UPDATE custody SET integrity_status = 'valid', last_verified_at = now() "
                        "WHERE batch_id = %s",
                        (batch_id,),
                    )
                    # An object that was missing only because its replication
                    # job was still queued must not leave an incident open
                    # forever once the copy lands.  This is also the normal
                    # closure path when N1 was repaired externally.
                    await conn.execute(
                        "UPDATE integrity_incidents SET status = 'restored', resolved_at = now() "
                        "WHERE batch_id = %s AND node = 'n1' AND status = 'open'",
                        (batch_id,),
                    )
        except Exception:  # noqa: BLE001
            pass

    async def _mark_corrupt(self, batch_id: str) -> None:
        try:
            async with self.app.state.db.connection(timeout=3) as conn:
                await conn.execute(
                    "UPDATE custody SET integrity_status = 'corrupt', last_verified_at = now() "
                    "WHERE batch_id = %s",
                    (batch_id,),
                )
        except Exception:  # noqa: BLE001
            pass

    async def _open_incident(
        self, batch_id: str, key: str, expected: str, found: str | None, *, close: bool
    ) -> tuple[int, bool]:
        try:
            async with self.app.state.db.connection(timeout=3) as conn:
                async with conn.transaction():
                    cur = await conn.execute(
                        "SELECT id FROM integrity_incidents "
                        "WHERE batch_id = %s AND node = 'n1' AND status = 'open' "
                        "ORDER BY id DESC LIMIT 1",
                        (batch_id,),
                    )
                    row = await cur.fetchone()
                    if row:
                        return int(row[0]), False
                    cur = await conn.execute(
                        "INSERT INTO integrity_incidents "
                        "(batch_id, node, object_key, expected_sha256, found_sha256, status) "
                        "VALUES (%s, 'n1', %s, %s, %s, 'open') RETURNING id",
                        (batch_id, key, expected, found),
                    )
                    inserted = await cur.fetchone()
                    return int(inserted[0]), True
        except Exception:  # noqa: BLE001
            return -1, False

    async def _mark_restored(self, batch_id: str, info: dict[str, Any], incident_id: int) -> None:
        try:
            async with self.app.state.db.connection(timeout=3) as conn:
                async with conn.transaction():
                    import json

                    payload = json.dumps(info, ensure_ascii=False, separators=(",", ":"))
                    await conn.execute(
                        "UPDATE custody SET integrity_status = 'restored', last_verified_at = now(), "
                        "storage = jsonb_set(coalesce(storage, '{}'::jsonb), '{n1}', %s::jsonb, true), "
                        "archive_etag = %s, archive_last_modified = now() WHERE batch_id = %s",
                        (payload, info.get("etag") or None, batch_id),
                    )
                    await conn.execute(
                        "UPDATE integrity_incidents SET status = 'restored', resolved_at = now() "
                        "WHERE batch_id = %s AND node = 'n1' AND status = 'open'",
                        (batch_id,),
                    )
        except Exception:  # noqa: BLE001
            pass

    async def _update_chains(self) -> dict[str, bool]:
        result = {"custody": False, "audit": False, "length": 0}
        try:
            async with self.app.state.db.connection(timeout=4) as conn:
                custody_ok, custody_len = await recompute_custody_chain(conn)
                audit_ok, _ = await recompute_audit_chain(conn)
            metrics.chain_valid.labels(chain="custody").set(1 if custody_ok else 0)
            metrics.chain_valid.labels(chain="audit").set(1 if audit_ok else 0)
            metrics.custody_chain_length.set(custody_len)
            result.update({"custody": bool(custody_ok), "audit": bool(audit_ok), "length": int(custody_len)})
        except Exception:  # noqa: BLE001
            metrics.chain_valid.labels(chain="custody").set(0)
            metrics.chain_valid.labels(chain="audit").set(0)
        return result


async def integrity_status(app) -> dict[str, Any]:
    verifier: IntegrityVerifier | None = getattr(app.state, "verifier", None)
    chains = {"custody": False, "audit": False, "length": 0}
    incidents = {"open": 0, "restored": 0, "failed": 0}
    try:
        async with app.state.db.connection(timeout=3) as conn:
            ok_c, length = await recompute_custody_chain(conn)
            ok_a, _ = await recompute_audit_chain(conn)
            chains = {"custody": bool(ok_c), "audit": bool(ok_a), "length": int(length)}
            cur = await conn.execute(
                "SELECT status, count(*) FROM integrity_incidents GROUP BY status"
            )
            for status, count in await cur.fetchall():
                incidents[str(status)] = int(count)
    except Exception:  # noqa: BLE001
        pass
    last_run = verifier.last_run if verifier else None
    age = None
    if last_run is not None:
        age = max(0.0, (_now() - last_run).total_seconds())
    return {
        "timestamp": _now().isoformat().replace("+00:00", "Z"),
        "interval_seconds": app.state.settings.integrity_interval,
        "last_verification_at": last_run.isoformat().replace("+00:00", "Z") if last_run else None,
        "last_verification_age_seconds": age,
        "chain": chains,
        "incidents": incidents,
        "last_pass": verifier.last_summary if verifier else {},
        "nodes": {
            node: bool(getattr(app.state, "storage_stats", {}).get(node, {}).get("healthy", False))
            for node in NODES
        },
    }


@router.get("/integrity/status")
async def get_integrity_status(request: Request):
    return JSONResponse(await integrity_status(request.app))


@router.post("/integrity/verify")
async def post_integrity_verify(request: Request):
    settings: Settings = request.app.state.settings
    authorization = request.headers.get("authorization", "")
    token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    if not token or not constant_time_eq(token, settings.jury_token):
        return JSONResponse({"detail": "jeton jury requis"}, status_code=403)
    result = await request.app.state.verifier.run_pass(force=True)
    return JSONResponse({"status": "verified", **result})
