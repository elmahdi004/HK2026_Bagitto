"""Forensic search with purpose binding, audit chain readout and crypto-erasure.

Security model
--------------
* A search needs three headers: ``X-HK-Role: investigator``, a non-empty
  ``X-HK-Case-ID`` and a 20-300 character ``X-HK-Reason``.  Every refusal is a
  row in ``audit_log`` and increments the denial counters used by dashboard G.
* Results are masked by default.  Clear PII is only decrypted when both
  ``X-HK-Approval-A/B`` match the jury's secrets; a partial or wrong set never
  unlocks anything and is audited as a denied decryption.
* The page is capped at 100 results and a query matching more than 1 000 rows
  is refused as a mass export.  A whole batch can therefore be inspected, but
  the archive cannot be dumped through this endpoint.
* Erasure destroys the per-subject data key (``subject_keys.wrapped_key`` set to
  NULL).  WORM objects, Merkle roots and the custody chain are never touched;
  ciphertext already archived simply becomes undecryptable everywhere.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from . import hklib
from .archive import archive_object_key, get_bytes
from .config import (
    FORENSIC_LIMIT_DEFAULT,
    FORENSIC_LIMIT_MAX,
    FORENSIC_TOTAL_MAX,
    NODES,
    REASON_MAX_LEN,
    REASON_MIN_LEN,
    Settings,
)
from .crypto import (
    constant_time_eq,
    data_key_reference,
    decrypt_private,
    invalidate_subject_key_cache,
    key_reference,
    load_subject_keys,
    pseudonym,
    redact_text,
)
from .db import audit, recompute_custody_chain
from .metrics import metrics

router = APIRouter()

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
EXPORT_MARKERS = {"*", "%", "_", "all", "any", "tout", "tous"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _query_kind(query: str) -> str | None:
    if UUID_RE.fullmatch(query):
        return "uuid"
    if HEX64_RE.fullmatch(query):
        return "hash"
    if HEX16_RE.fullmatch(query):
        return "pseudonym"
    return None


def _query_hash(query: str) -> str:
    return hashlib.sha256(query.encode("utf-8")).hexdigest()[:32]


def _identity(request: Request) -> tuple[str, str, str]:
    role = (request.headers.get("x-hk-role") or "").strip()[:64]
    case_id = (request.headers.get("x-hk-case-id") or "").strip()[:128]
    reason = (request.headers.get("x-hk-reason") or "").strip()[:REASON_MAX_LEN + 1]
    return role, case_id, reason


def _safe_reason(reason: str) -> str:
    """The justification is operator metadata: keep it, but never store a secret."""
    try:
        return redact_text(reason)[0][:REASON_MAX_LEN]
    except Exception:  # noqa: BLE001
        return "justification fournie"


def _approval_state(request: Request, settings: Settings) -> tuple[bool, bool]:
    supplied_a = request.headers.get("x-hk-approval-a")
    supplied_b = request.headers.get("x-hk-approval-b")
    requested = bool(supplied_a or supplied_b)
    configured = bool(settings.approval_a) and bool(settings.approval_b)
    granted = (
        configured
        and constant_time_eq(supplied_a, settings.approval_a)
        and constant_time_eq(supplied_b, settings.approval_b)
    )
    return requested, bool(granted)


async def _deny(
    app,
    *,
    action: str,
    reason_kind: str,
    role: str | None,
    case_id: str | None,
    detail: str,
    audit_reason: str,
    details: dict[str, Any] | None = None,
    status_code: int = 403,
) -> JSONResponse:
    """One refusal = one audit row + the counters dashboard G reads."""
    metrics.forensic_access.labels(result="denied").inc()
    metrics.forensic_denials.labels(reason=reason_kind).inc()
    await audit(
        app.state.db,
        action=action,
        result="denied",
        role=role,
        case_id=case_id or None,
        reason=audit_reason,
        details={"motif": reason_kind, **(details or {})},
    )
    return JSONResponse(
        {"detail": detail, "cause": reason_kind},
        status_code=status_code,
    )


# --- proof helpers -----------------------------------------------------------

def _merkle_proof(leaves_data: Any, index: int, leaf_hash: str, root: str) -> dict[str, Any]:
    try:
        if isinstance(leaves_data, (bytes, bytearray, memoryview)):
            packed = bytes(leaves_data)
            leaves = [packed[offset: offset + 32] for offset in range(0, len(packed), 32)]
        else:
            leaves = [bytes.fromhex(item) for item in (leaves_data or [])]
    except (TypeError, ValueError):
        leaves = []
    siblings: list[dict[str, str]] = []
    valid = False
    if leaves and 0 <= index < len(leaves):
        try:
            siblings = hklib.merkle_proof(leaves, index)
            valid = hklib.verify_merkle_proof(leaf_hash, siblings, root)
        except Exception:  # noqa: BLE001 - a malformed legacy row must not crash search
            siblings = []
            valid = False
    return {
        "leaf_hash": leaf_hash,
        "siblings": siblings,
        "root": root,
        "valid": bool(valid),
    }


def _custody_view(row: dict[str, Any], *, chain_valid: bool, erased: bool) -> dict[str, Any]:
    storage = row.get("storage") or {}
    nodes = [node for node in NODES if isinstance(storage, dict) and node in storage]
    status = "erased" if erased else str(row.get("integrity_status") or "pending")
    if status not in {"pending", "valid", "corrupt", "restored", "failed", "erased"}:
        status = "pending"
    return {
        "batch_id": row["batch_id"],
        "source_module": row.get("source_module") or "",
        "received_at": _iso(row.get("received_at")),
        "storage_nodes": nodes,
        "chain_valid": bool(chain_valid),
        "signature_valid": bool(row.get("signature_valid", True)),
        "integrity_status": status,
        "event_count": int(row.get("event_count") or 0),
        "payload_hash": row.get("payload_hash"),
        "merkle_root": row.get("merkle_root"),
        "previous_hash": row.get("previous_hash"),
        "current_hash": row.get("current_hash"),
        "archive_sha256": row.get("archive_sha256"),
        "pow_nonce": row.get("pow_nonce"),
        "pow_difficulty": row.get("pow_difficulty"),
        "required_difficulty": row.get("required_difficulty"),
        "storage": storage if isinstance(storage, dict) else {},
    }


async def _chain_valid(app) -> bool:
    """Cached full recomputation, refreshed at most every two seconds."""
    now = time.monotonic()
    cache = getattr(app.state, "custody_chain_cache", None)
    if cache is not None and now - cache[0] < 2.0:
        return bool(cache[1])
    try:
        async with app.state.db.connection(timeout=3) as conn:
            ok, _ = await recompute_custody_chain(conn)
    except Exception:  # noqa: BLE001
        return False
    app.state.custody_chain_cache = (now, bool(ok))
    metrics.chain_valid.labels(chain="custody").set(1 if ok else 0)
    return bool(ok)


# --- hot search --------------------------------------------------------------

def _where(kind: str, query: str) -> tuple[str, tuple[Any, ...]]:
    if kind == "uuid":
        return "(e.log_id = %s::uuid OR e.batch_id = %s::uuid)", (query, query)
    if kind == "hash":
        return (
            "(e.leaf_hash = %s OR c.payload_hash = %s OR c.merkle_root = %s "
            "OR c.current_hash = %s OR c.previous_hash = %s OR c.archive_sha256 = %s)",
            (query, query, query, query, query, query),
        )
    if kind == "pseudonym":
        return (
            "(e.src_ip_pseudo = %s OR e.dst_ip_pseudo = %s "
            "OR e.subject_pseudo = %s OR e.actor_pseudo = %s)",
            (query, query, query, query),
        )
    raise ValueError("unsupported query kind")


HOT_COLUMNS = (
    "e.log_id::text, e.batch_id::text, e.event_ts, e.source_type, e.source_node, "
    "e.src_ip_pseudo, e.dst_ip_pseudo, e.subject_pseudo, e.actor_pseudo, "
    "e.action, e.status, e.event_type, e.content_masked, e.leaf_index, e.leaf_hash, "
    "c.seq, c.source_module, c.received_at, c.event_count, c.payload_hash, "
    "c.merkle_root, c.merkle_leaves_bytes AS merkle_leaves, c.previous_hash, c.current_hash, c.signature_valid, "
    "c.integrity_status, c.storage, c.archive_sha256, c.pow_nonce, c.pow_difficulty, "
    "c.required_difficulty"
)


def _hot_row(row) -> dict[str, Any]:
    return {
        "log_id": row[0],
        "batch_id": row[1],
        "event_ts": row[2],
        "source_type": row[3],
        "source_node": row[4],
        "src_ip_pseudo": row[5],
        "dst_ip_pseudo": row[6],
        "subject_pseudo": row[7],
        "actor_pseudo": row[8],
        "action": row[9],
        "status": row[10],
        "event_type": row[11],
        "content_masked": row[12],
        "leaf_index": int(row[13]),
        "leaf_hash": row[14],
        "source_module": row[16],
        "received_at": row[17],
        "event_count": int(row[18] or 0),
        "payload_hash": row[19],
        "merkle_root": row[20],
        "merkle_leaves": row[21] or [],
        "previous_hash": row[22],
        "current_hash": row[23],
        "signature_valid": bool(row[24]),
        "integrity_status": row[25],
        "storage": row[26] or {},
        "archive_sha256": row[27],
        "pow_nonce": row[28],
        "pow_difficulty": row[29],
        "required_difficulty": row[30],
        "source": "hot",
    }


async def _hot_search(app, kind: str, query: str, limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
    where, args = _where(kind, query)
    count_sql = (
        "SELECT count(*) FROM ("
        " SELECT 1 FROM events e JOIN custody c ON c.batch_id = e.batch_id"
        f" WHERE {where} LIMIT {FORENSIC_TOTAL_MAX + 1}"
        ") probe"
    )
    data_sql = (
        f"SELECT {HOT_COLUMNS} FROM events e JOIN custody c ON c.batch_id = e.batch_id"
        f" WHERE {where} ORDER BY c.seq DESC, e.leaf_index ASC LIMIT %s OFFSET %s"
    )
    async with app.state.db.connection(timeout=4) as conn:
        cur = await conn.execute(count_sql, args)
        (total,) = await cur.fetchone()
        cur = await conn.execute(data_sql, (*args, int(limit), int(offset)))
        rows = await cur.fetchall()
    return [_hot_row(row) for row in rows], int(total)


# --- archive fallback --------------------------------------------------------

CUSTODY_COLUMNS = (
    "batch_id::text, source_module, received_at, event_count, payload_hash, "
    "merkle_root, merkle_leaves_bytes AS merkle_leaves, previous_hash, current_hash, signature_valid, "
    "integrity_status, storage, archive_sha256, pow_nonce, pow_difficulty, "
    "required_difficulty"
)


def _custody_row(row) -> dict[str, Any]:
    return {
        "batch_id": row[0],
        "source_module": row[1],
        "received_at": row[2],
        "event_count": int(row[3] or 0),
        "payload_hash": row[4],
        "merkle_root": row[5],
        "merkle_leaves": row[6] or [],
        "previous_hash": row[7],
        "current_hash": row[8],
        "signature_valid": bool(row[9]),
        "integrity_status": row[10],
        "storage": row[11] or {},
        "archive_sha256": row[12],
        "pow_nonce": row[13],
        "pow_difficulty": row[14],
        "required_difficulty": row[15],
    }


async def _archive_batch(app, batch_id: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Read and hash-check the WORM object for a batch, from the first good node."""
    try:
        async with app.state.db.connection(timeout=3) as conn:
            cur = await conn.execute(
                f"SELECT {CUSTODY_COLUMNS} FROM custody WHERE batch_id = %s::uuid",
                (batch_id,),
            )
            row = await cur.fetchone()
    except Exception:  # noqa: BLE001
        return None
    if row is None:
        return None
    custody = _custody_row(row)
    expected = custody.get("archive_sha256")
    for node in NODES:
        try:
            data = await asyncio.wait_for(
                asyncio.to_thread(get_bytes, app.state.minio[node], archive_object_key(batch_id)),
                timeout=4,
            )
        except Exception:  # noqa: BLE001
            continue
        if expected and hashlib.sha256(data).hexdigest() != expected:
            continue
        try:
            envelope = json.loads(data.decode("utf-8"))
        except Exception:  # noqa: BLE001
            continue
        return custody, envelope
    return None


def _archive_result(custody: dict[str, Any], log: dict[str, Any]) -> dict[str, Any]:
    log_id = str(log.get("log_id"))
    return {
        "log_id": log_id,
        "batch_id": custody["batch_id"],
        "event_ts": log.get("timestamp"),
        "source_type": log.get("source_type"),
        "source_node": log.get("source_node"),
        "src_ip_pseudo": log.get("src_ip_pseudo"),
        "dst_ip_pseudo": log.get("dst_ip_pseudo"),
        "subject_pseudo": log.get("subject_pseudo"),
        "actor_pseudo": log.get("actor_pseudo"),
        "action": log.get("action"),
        "status": log.get("status"),
        "event_type": log.get("event_type"),
        "content_masked": log.get("content"),
        "leaf_index": int(log.get("leaf_index") or 0),
        "leaf_hash": log.get("leaf_hash") or "",
        "source_module": custody.get("source_module"),
        "received_at": custody.get("received_at"),
        "event_count": custody.get("event_count"),
        "payload_hash": custody.get("payload_hash"),
        "merkle_root": custody.get("merkle_root"),
        "merkle_leaves": custody.get("merkle_leaves") or [],
        "previous_hash": custody.get("previous_hash"),
        "current_hash": custody.get("current_hash"),
        "signature_valid": custody.get("signature_valid"),
        "integrity_status": custody.get("integrity_status"),
        "storage": custody.get("storage") or {},
        "archive_sha256": custody.get("archive_sha256"),
        "pow_nonce": custody.get("pow_nonce"),
        "pow_difficulty": custody.get("pow_difficulty"),
        "required_difficulty": custody.get("required_difficulty"),
        "source": "archive",
        "archive_private": log.get("private"),
        "archive_erased": bool(log.get("erased")),
    }


# --- content and decryption --------------------------------------------------

def _masked_document(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "log_id": item["log_id"],
        "batch_id": item["batch_id"],
        "timestamp": item["event_ts"].isoformat().replace("+00:00", "Z")
        if isinstance(item["event_ts"], datetime)
        else str(item["event_ts"]),
        "source_type": item["source_type"],
        "source_node": item["source_node"],
        "src_ip": item["src_ip_pseudo"],
        "dst_ip": item["dst_ip_pseudo"],
        "subject_id": item["subject_pseudo"],
        "actor": item["actor_pseudo"],
        "action": item["action"],
        "status": item["status"],
        "free_text": item["content_masked"],
        "event_type": item["event_type"],
        "pii": "masked",
    }


def _content(doc: dict[str, Any]) -> str:
    return hklib.canonical_json(doc).decode("utf-8")


async def _private_envelopes(app, items: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    """Locate the AES-GCM envelope for Hot results.

    Encrypted personal fields live once, in the WORM archive (the contract
    requires archived personal data to be encrypted under the per-subject key).
    The Hot table keeps only minimized pseudonyms, so a decryption reads the
    archive object and checks its SHA-256 against ``custody.archive_sha256``
    before trusting it.  Rows written by older versions are still found in the
    legacy ``event_private`` table.
    """
    pairs = [(item["batch_id"], item["log_id"]) for item in items]
    if not pairs:
        return {}
    originals: dict[tuple[str, str], dict[str, Any]] = {}
    placeholders = ",".join(["(%s::uuid,%s::uuid)"] * len(pairs))
    params = [value for pair in pairs for value in pair]
    try:
        async with app.state.db.connection(timeout=3) as conn:
            cur = await conn.execute(
                "SELECT batch_id::text, log_id::text, nonce, ciphertext FROM event_private "
                f"WHERE (batch_id, log_id) IN ({placeholders})",
                params,
            )
            rows = await cur.fetchall()
    except Exception:  # noqa: BLE001
        rows = []
    for row in rows:
        originals[(row[0], row[1])] = {"nonce": bytes(row[2]), "ciphertext": bytes(row[3])}

    missing = sorted({item["batch_id"] for item in items if (item["batch_id"], item["log_id"]) not in originals})
    if not missing:
        return originals
    semaphore = asyncio.Semaphore(6)

    async def one(batch_id: str) -> dict[str, dict[str, Any]]:
        async with semaphore:
            loaded = await _archive_batch(app, batch_id)
        if loaded is None:
            return {}
        _, envelope = loaded
        found: dict[str, dict[str, Any]] = {}
        for log in (envelope.get("batch") or {}).get("logs") or []:
            private = log.get("private")
            if not private:
                continue
            try:
                found[str(log.get("log_id"))] = {
                    "nonce": base64.b64decode(private.get("nonce") or ""),
                    "ciphertext": base64.b64decode(private.get("ciphertext") or ""),
                }
            except Exception:  # noqa: BLE001
                continue
        return found

    loaded_batches = await asyncio.gather(*(one(batch_id) for batch_id in missing), return_exceptions=True)
    for batch_id, found in zip(missing, loaded_batches):
        if not isinstance(found, dict):
            continue
        for log_id, envelope in found.items():
            originals[(batch_id, log_id)] = envelope
    return originals


async def _subject_states(app, pseudos: set[str]) -> dict[str, bool]:
    if not pseudos:
        return {}
    try:
        async with app.state.db.connection(timeout=3) as conn:
            cur = await conn.execute(
                "SELECT subject_pseudo, (wrapped_key IS NULL AND destroyed_at IS NOT NULL) "
                "FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                (sorted(pseudos),),
            )
            rows = await cur.fetchall()
        return {row[0]: bool(row[1]) for row in rows}
    except Exception:  # noqa: BLE001
        return {}


async def _subject_keys(app, pseudos: set[str]) -> dict[str, bytes | None]:
    try:
        async with app.state.db.connection(timeout=3) as conn:
            return await load_subject_keys(conn, app.state.settings, pseudos)
    except Exception:  # noqa: BLE001
        return {}


# --- routes ------------------------------------------------------------------

@router.get("/forensics/search")
async def forensics_search(request: Request):
    app = request.app
    settings: Settings = app.state.settings
    role, case_id, reason = _identity(request)
    query = (request.query_params.get("q") or "").strip()

    if role != "investigator":
        return await _deny(
            app, action="forensic_denied", reason_kind="role",
            role=role or None, case_id=case_id,
            detail="en-tête X-HK-Role: investigator requis",
            audit_reason="refus: rôle non autorisé",
            details={"path": "/forensics/search"},
        )
    if not case_id:
        return await _deny(
            app, action="forensic_denied", reason_kind="case",
            role=role, case_id=None,
            detail="en-tête X-HK-Case-ID non vide requis",
            audit_reason="refus: numéro de dossier absent",
            details={"path": "/forensics/search"},
        )
    if not (REASON_MIN_LEN <= len(reason) <= REASON_MAX_LEN):
        return await _deny(
            app, action="forensic_denied", reason_kind="reason",
            role=role, case_id=case_id,
            detail=f"en-tête X-HK-Reason: {REASON_MIN_LEN} à {REASON_MAX_LEN} caractères requis",
            audit_reason="refus: justification absente ou hors bornes",
            details={"path": "/forensics/search", "reason_length": len(reason)},
        )

    try:
        limit = int(request.query_params.get("limit", FORENSIC_LIMIT_DEFAULT))
        offset = int(request.query_params.get("offset", 0))
    except (TypeError, ValueError):
        return JSONResponse({"detail": "limit/offset invalides"}, status_code=422)
    if limit < 1 or offset < 0:
        return JSONResponse({"detail": "limit/offset invalides"}, status_code=422)
    if limit > FORENSIC_LIMIT_MAX or offset + limit > FORENSIC_TOTAL_MAX:
        return await _deny(
            app, action="forensic_denied", reason_kind="export",
            role=role, case_id=case_id,
            detail=f"export massif refusé (maximum {FORENSIC_LIMIT_MAX} par page, "
                   f"{FORENSIC_TOTAL_MAX} par requête)",
            audit_reason="refus: export massif",
            details={"path": "/forensics/search", "limit": limit, "offset": offset,
                     "query_hash": _query_hash(query)},
        )
    if not query or len(query) > 256:
        return JSONResponse({"detail": "paramètre q requis (256 caractères au plus)"}, status_code=422)
    if query.lower() in EXPORT_MARKERS:
        return await _deny(
            app, action="forensic_denied", reason_kind="export",
            role=role, case_id=case_id,
            detail="export massif refusé: requête trop large",
            audit_reason="refus: export massif",
            details={"path": "/forensics/search", "query_hash": _query_hash(query)},
        )

    kind = _query_kind(query)
    if kind is None:
        return JSONResponse(
            {"detail": "q doit être un log_id, un batch_id, un pseudonyme hexadécimal "
                       "ou un hash SHA-256"},
            status_code=422,
        )

    try:
        items, total = await _hot_search(app, kind, query, limit, offset)
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "base momentanément indisponible"}, status_code=503)

    if total > FORENSIC_TOTAL_MAX:
        return await _deny(
            app, action="forensic_denied", reason_kind="export",
            role=role, case_id=case_id,
            detail=f"export massif refusé ({total} résultats, maximum {FORENSIC_TOTAL_MAX})",
            audit_reason="refus: export massif",
            details={"path": "/forensics/search", "matches": total + 1,
                     "query_hash": _query_hash(query)},
        )

    # Batches older than the 24 h Hot retention have no events rows; the WORM
    # archive still holds the masked batch and its embedded manifest.
    if not items and kind == "uuid":
        loaded = await _archive_batch(app, query)
        if loaded is not None:
            custody, envelope = loaded
            logs = (envelope.get("batch") or {}).get("logs") or []
            for log in logs:
                items.append(_archive_result(custody, log))
            total = len(items)
            if total > FORENSIC_TOTAL_MAX:
                return await _deny(
                    app, action="forensic_denied", reason_kind="export",
                    role=role, case_id=case_id,
                    detail="export massif refusé",
                    audit_reason="refus: export massif",
                    details={"path": "/forensics/search", "matches": total,
                             "query_hash": _query_hash(query)},
                )
            items = items[offset: offset + limit]

    if total == 0 or not items:
        await audit(
            app.state.db,
            action="forensic_search",
            result="allowed",
            role=role,
            case_id=case_id,
            reason=_safe_reason(reason),
            details={"path": "/forensics/search", "query_kind": kind,
                     "query_hash": _query_hash(query), "matches": 0, "returned": 0},
        )
        metrics.forensic_access.labels(result="allowed").inc()
        return JSONResponse(
            {"detail": "aucun résultat", "query": query, "matches": 0},
            status_code=404,
        )

    requested, granted = _approval_state(request, settings)
    states = await _subject_states(app, {item["subject_pseudo"] for item in items if item.get("subject_pseudo")})
    for item in items:
        item["erased"] = bool(item.get("archive_erased")) or states.get(item.get("subject_pseudo"), False)

    envelopes: dict[tuple[str, str], dict[str, Any]] = {}
    hot_items = [item for item in items if item["source"] == "hot"]
    if hot_items:
        envelopes = await _private_envelopes(app, hot_items)

    keys: dict[str, bytes | None] = {}
    if granted:
        keys = await _subject_keys(app, {item["subject_pseudo"] for item in items if item.get("subject_pseudo")})

    warnings: list[str] = []
    decrypted_any = False
    for item in items:
        masked = _masked_document(item)
        content = _content(masked)
        decrypted = False
        decryption_reason: str | None = None
        if requested and not granted:
            decryption_reason = "approval"
        elif granted:
            envelope = envelopes.get((item["batch_id"], item["log_id"]))
            if envelope is None and item.get("archive_private"):
                try:
                    raw = item["archive_private"]
                    envelope = {
                        "nonce": base64.b64decode(raw.get("nonce") or ""),
                        "ciphertext": base64.b64decode(raw.get("ciphertext") or ""),
                    }
                except Exception:  # noqa: BLE001
                    envelope = None
            data_key = keys.get(item.get("subject_pseudo") or "")
            if item["erased"]:
                decryption_reason = "erased"
            elif data_key is None:
                decryption_reason = "unavailable"
            elif envelope is None:
                decryption_reason = "expired"
            else:
                try:
                    payload = decrypt_private(
                        data_key, item["log_id"], envelope["nonce"], envelope["ciphertext"]
                    )
                    payload["pii"] = "clear"
                    content = _content(payload)
                    decrypted = True
                    decrypted_any = True
                except Exception:  # noqa: BLE001
                    decryption_reason = "key_destroyed_or_invalid"
        item["decrypted"] = decrypted
        item["decryption_reason"] = decryption_reason

        chain_ok = await _chain_valid(app)
        proof = _merkle_proof(
            item.get("merkle_leaves"),
            int(item.get("leaf_index") or 0),
            item.get("leaf_hash") or "",
            item.get("merkle_root") or "",
        )
        view = _custody_view(item, chain_valid=chain_ok, erased=bool(item["erased"]))
        log = {
            "log_id": item["log_id"],
            "content": content,
            "batch_id": item["batch_id"],
            "timestamp": _iso(item["event_ts"]) if isinstance(item["event_ts"], datetime)
            else item["event_ts"],
            "source_type": item["source_type"],
            "source_node": item["source_node"],
            "subject_pseudo": item["subject_pseudo"],
            "pii": "clear" if decrypted else "masked",
            "decrypted": decrypted,
            "erased": bool(item["erased"]),
            "source": item["source"],
        }
        item["response"] = {
            "query": query,
            "log": log,
            "merkle_proof": proof,
            "custody": view,
            "decryption": {
                "requested": requested,
                "granted": granted,
                "decrypted": decrypted,
                "reason": decryption_reason,
            },
        }

    # Decryption attempts are always audited, including a partial approval set.
    if requested and not granted:
        metrics.forensic_denials.labels(reason="approval").inc()
        await audit(
            app.state.db,
            action="forensic_decrypt",
            result="denied",
            role=role,
            case_id=case_id,
            reason="refus: approbations incomplètes ou invalides",
            details={"path": "/forensics/search", "query_hash": _query_hash(query),
                     "provided_a": bool(request.headers.get("x-hk-approval-a")),
                     "provided_b": bool(request.headers.get("x-hk-approval-b"))},
        )
    elif granted:
        await audit(
            app.state.db,
            action="forensic_decrypt",
            result="allowed" if decrypted_any else "denied",
            role=role,
            case_id=case_id,
            reason=_safe_reason(reason),
            details={"path": "/forensics/search", "query_hash": _query_hash(query),
                     "returned": len(items), "decrypted": sum(1 for item in items if item["decrypted"]),
                     "erased": sum(1 for item in items if item["erased"])},
        )

    await audit(
        app.state.db,
        action="forensic_search",
        result="allowed",
        role=role,
        case_id=case_id,
        reason=_safe_reason(reason),
        details={"path": "/forensics/search", "query_kind": kind,
                 "query_hash": _query_hash(query), "matches": total,
                 "returned": len(items), "decrypted": bool(decrypted_any),
                 "limit": limit, "offset": offset},
    )
    metrics.forensic_access.labels(result="allowed").inc()

    results = [item["response"] for item in items]
    first = results[0]
    reason_counts: dict[str, int] = {}
    for item in items:
        reason = item.get("decryption_reason")
        if reason:
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
    aggregate_reason = max(reason_counts, key=reason_counts.get) if reason_counts else None
    return JSONResponse(
        {
            "query": query,
            "log": first["log"],
            "merkle_proof": first["merkle_proof"],
            "custody": first["custody"],
            "results": results,
            "pagination": {
                "limit": limit,
                "offset": offset,
                "returned": len(results),
                "total": total,
                "has_more": offset + len(results) < total,
            },
            "decryption": {
                "requested": requested,
                "granted": granted,
                "decrypted": decrypted_any,
                "reason": aggregate_reason,
            },
            "warnings": warnings,
        }
    )


@router.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    app = request.app
    settings: Settings = app.state.settings
    role, case_id, reason = _identity(request)

    subject_id = (subject_id or "").strip()
    if not (1 <= len(subject_id) <= 128):
        return JSONResponse({"detail": "identifiant de sujet invalide"}, status_code=422)

    authorization = request.headers.get("authorization", "")
    token_ok = (
        bool(settings.jury_token)
        and authorization.lower().startswith("bearer ")
        and constant_time_eq(authorization[7:].strip(), settings.jury_token)
    )
    requested, granted = _approval_state(request, settings)
    if not token_ok or not granted:
        metrics.privacy_erasure.labels(result="failed").inc()
        if requested and not granted:
            metrics.forensic_denials.labels(reason="approval").inc()
        await audit(
            app.state.db,
            action="erase",
            result="failed",
            role=role or "jury",
            case_id=case_id or None,
            reason="refus: authentification ou approbations invalides",
            details={"path": "/privacy/erase", "token_ok": token_ok,
                     "approval_a": bool(request.headers.get("x-hk-approval-a")),
                     "approval_b": bool(request.headers.get("x-hk-approval-b"))},
        )
        return JSONResponse(
            {"detail": "jeton jury et deux approbations requis", "cause": "approval"},
            status_code=403,
        )

    subject_pseudo = pseudonym(settings, subject_id, 16)
    key_ref: str | None = None
    destroyed_at: datetime | None = None
    receipt_id: int | None = None
    already = False
    deleted_private = 0
    try:
        async with app.state.db.connection(timeout=6) as conn:
            async with conn.transaction():
                cur = await conn.execute(
                    "SELECT wrapped_key, destroyed_at FROM subject_keys "
                    "WHERE subject_pseudo = %s FOR UPDATE",
                    (subject_pseudo,),
                )
                row = await cur.fetchone()
                if row is not None and row[0] is not None:
                    key_ref = key_reference(bytes(row[0]))
                    cur = await conn.execute(
                        "UPDATE subject_keys SET wrapped_key = NULL, destroyed_at = now() "
                        "WHERE subject_pseudo = %s RETURNING destroyed_at",
                        (subject_pseudo,),
                    )
                    destroyed_at = (await cur.fetchone())[0]
                    cur = await conn.execute(
                        "INSERT INTO erasure_receipts (subject_pseudo, key_ref, destroyed_at) "
                        "VALUES (%s, %s, %s) RETURNING id",
                        (subject_pseudo, key_ref, destroyed_at),
                    )
                    receipt_id = int((await cur.fetchone())[0])
                    cur = await conn.execute(
                        "DELETE FROM event_private WHERE subject_pseudo = %s",
                        (subject_pseudo,),
                    )
                    deleted_private = max(0, int(cur.rowcount or 0))
                elif row is not None:
                    already = True
                    destroyed_at = row[1]
                    cur = await conn.execute(
                        "SELECT id, key_ref FROM erasure_receipts "
                        "WHERE subject_pseudo = %s ORDER BY id DESC LIMIT 1",
                        (subject_pseudo,),
                    )
                    receipt = await cur.fetchone()
                    if receipt is not None:
                        receipt_id, key_ref = int(receipt[0]), receipt[1]
                    else:
                        key_ref = data_key_reference(subject_pseudo.encode("utf-8"))
                else:
                    # Tombstone: future events for this subject stay unreadable.
                    cur = await conn.execute(
                        "INSERT INTO subject_keys (subject_pseudo, wrapped_key, destroyed_at) "
                        "VALUES (%s, NULL, now()) RETURNING destroyed_at",
                        (subject_pseudo,),
                    )
                    destroyed_at = (await cur.fetchone())[0]
                    key_ref = data_key_reference(subject_pseudo.encode("utf-8"))
                    cur = await conn.execute(
                        "INSERT INTO erasure_receipts (subject_pseudo, key_ref, destroyed_at) "
                        "VALUES (%s, %s, %s) RETURNING id",
                        (subject_pseudo, key_ref, destroyed_at),
                    )
                    receipt_id = int((await cur.fetchone())[0])
    except Exception:  # noqa: BLE001
        metrics.privacy_erasure.labels(result="failed").inc()
        await audit(
            app.state.db,
            action="erase",
            result="failed",
            role=role or "jury",
            case_id=case_id or None,
            reason="échec technique du crypto-effacement",
            details={"path": "/privacy/erase", "subject_pseudo": subject_pseudo},
        )
        return JSONResponse({"detail": "crypto-effacement indisponible"}, status_code=503)

    invalidate_subject_key_cache(subject_pseudo)
    metrics.privacy_erasure.labels(result="success").inc()
    await audit(
        app.state.db,
        action="erase",
        result="success",
        role=role or "jury",
        case_id=case_id or None,
        reason=_safe_reason(reason) if REASON_MIN_LEN <= len(reason) <= REASON_MAX_LEN
        else "crypto-effacement demandé par le jury",
        details={
            "path": "/privacy/erase",
            "subject_pseudo": subject_pseudo,
            "key_ref": key_ref,
            "already_erased": already,
            "private_rows_deleted": deleted_private,
        },
    )
    return JSONResponse(
        {
            "status": "erased",
            "subject_pseudo": subject_pseudo,
            "key_ref": key_ref,
            "destroyed_at": _iso(destroyed_at),
            "receipt_id": receipt_id,
            "already_erased": already,
            "private_rows_deleted": deleted_private,
        }
    )


@router.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    app = request.app
    settings: Settings = app.state.settings
    subject_id = (subject_id or "").strip()
    if not (1 <= len(subject_id) <= 128):
        return JSONResponse({"detail": "identifiant de sujet invalide"}, status_code=422)
    subject_pseudo = pseudonym(settings, subject_id, 16)
    erased = False
    destroyed_at = None
    try:
        async with app.state.db.connection(timeout=3) as conn:
            cur = await conn.execute(
                "SELECT wrapped_key IS NULL AND destroyed_at IS NOT NULL, destroyed_at "
                "FROM subject_keys WHERE subject_pseudo = %s",
                (subject_pseudo,),
            )
            row = await cur.fetchone()
            if row is not None:
                erased, destroyed_at = bool(row[0]), row[1]
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "base momentanément indisponible"}, status_code=503)
    # Deliberately minimal: erasure state and date only.  The audit trail holds
    # the consultable receipt (key reference, approvals, operator) without
    # re-exposing key material or receipt internals here.
    return JSONResponse(
        {
            "subject_pseudo": subject_pseudo,
            "erased": erased,
            "destroyed_at": _iso(destroyed_at),
        }
    )


@router.get("/audit/access")
async def audit_access(request: Request):
    app = request.app
    role, case_id, reason = _identity(request)
    if role != "investigator":
        return await _deny(
            app, action="audit_access", reason_kind="role",
            role=role or None, case_id=case_id,
            detail="en-tête X-HK-Role: investigator requis",
            audit_reason="refus: rôle non autorisé",
            details={"path": "/audit/access"},
        )
    if case_id and len(case_id) > 128:
        return await _deny(
            app, action="audit_access", reason_kind="case",
            role=role, case_id=None,
            detail="en-tête X-HK-Case-ID trop long",
            audit_reason="refus: numéro de dossier invalide",
            details={"path": "/audit/access"},
        )
    if reason and not (REASON_MIN_LEN <= len(reason) <= REASON_MAX_LEN):
        return await _deny(
            app, action="audit_access", reason_kind="reason",
            role=role, case_id=case_id,
            detail=f"en-tête X-HK-Reason: {REASON_MIN_LEN} à {REASON_MAX_LEN} caractères",
            audit_reason="refus: justification hors bornes",
            details={"path": "/audit/access", "reason_length": len(reason)},
        )

    params = request.query_params
    clauses: list[str] = ["TRUE"]
    args: list[Any] = []
    action_filter = (params.get("action") or "").strip()
    result_filter = (params.get("result") or "").strip()
    case_filter = (params.get("case_id") or "").strip()
    if action_filter:
        clauses.append("action = %s")
        args.append(action_filter[:64])
    if result_filter:
        clauses.append("result = %s")
        args.append(result_filter[:32])
    if case_filter:
        clauses.append("case_id = %s")
        args.append(case_filter[:128])
    since = (params.get("since") or "").strip()
    until = (params.get("until") or "").strip()
    try:
        if since:
            clauses.append("at >= %s")
            args.append(datetime.fromisoformat(since.replace("Z", "+00:00")))
        if until:
            clauses.append("at <= %s")
            args.append(datetime.fromisoformat(until.replace("Z", "+00:00")))
    except ValueError:
        return JSONResponse({"detail": "since/until ISO-8601 invalides"}, status_code=422)
    try:
        limit = int(params.get("limit", 50))
        offset = int(params.get("offset", 0))
    except (TypeError, ValueError):
        return JSONResponse({"detail": "limit/offset invalides"}, status_code=422)
    if limit < 1 or offset < 0:
        return JSONResponse({"detail": "limit/offset invalides"}, status_code=422)
    limit = min(limit, FORENSIC_LIMIT_MAX)
    where = " AND ".join(clauses)
    try:
        async with app.state.db.connection(timeout=4) as conn:
            cur = await conn.execute(f"SELECT count(*) FROM audit_log WHERE {where}", args)
            total = int((await cur.fetchone())[0])
            cur = await conn.execute(
                "SELECT seq, at, action, role, case_id, reason, result, details, "
                "previous_hash, current_hash FROM audit_log "
                f"WHERE {where} ORDER BY seq DESC LIMIT %s OFFSET %s",
                (*args, limit, offset),
            )
            rows = await cur.fetchall()
            cur = await conn.execute("SELECT count(*) FROM audit_log")
            audit_total = int((await cur.fetchone())[0])
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "base momentanément indisponible"}, status_code=503)

    entries = [
        {
            "seq": int(row[0]),
            "at": _iso(row[1]),
            "action": row[2],
            "role": row[3],
            "case_id": row[4],
            "reason": row[5],
            "result": row[6],
            "details": row[7] or {},
            "previous_hash": row[8],
            "current_hash": row[9],
        }
        for row in rows
    ]
    metrics.chain_valid.labels(chain="audit").set(1 if _audit_chain_ok(entries) else 0)
    await audit(
        app.state.db,
        action="audit_access",
        result="allowed",
        role=role,
        case_id=case_id or None,
        reason=_safe_reason(reason) if reason else "consultation du journal d'audit",
        details={"path": "/audit/access", "returned": len(entries),
                 "total": total, "limit": limit, "offset": offset,
                 "filter_action": action_filter or None,
                 "filter_result": result_filter or None},
    )
    return JSONResponse(
        {
            "timestamp": _iso(_now()),
            "entries": entries,
            "pagination": {
                "limit": limit,
                "offset": offset,
                "returned": len(entries),
                "total": total,
                "has_more": offset + len(entries) < total,
            },
            "audit_log_rows": audit_total,
        }
    )


def _audit_chain_ok(entries: list[dict[str, Any]]) -> bool:
    """Quick local recheck of the page, from the oldest link in the page.

    The authoritative full recomputation is done by the integrity verifier every
    10 s and exposed as ``hk_chain_valid{chain="audit"}``.  This page-level check
    only guards against returning a page whose links are obviously broken.
    """
    if not entries:
        return True
    ordered = sorted(entries, key=lambda entry: entry["seq"])
    previous = ordered[0]["previous_hash"]
    for entry in ordered:
        if entry["previous_hash"] != previous:
            return False
        payload = {
            "action": entry["action"],
            "role": entry["role"],
            "case_id": entry["case_id"],
            "reason": entry["reason"],
            "result": entry["result"],
            "details": entry["details"] or {},
        }
        expected = hashlib.sha256(
            previous.encode("utf-8") + hklib.canonical_json(payload)
        ).hexdigest()
        if expected != entry["current_hash"]:
            return False
        previous = entry["current_hash"]
    return True
