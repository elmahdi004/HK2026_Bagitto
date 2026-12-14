"""Strict validation of the public batch and event contracts.

The kit schemas use additionalProperties=false, so a validator that only checks
required keys is not enough.  This module implements the exact subset needed by
the contract and returns a parsed envelope for the rest of the pipeline.
"""

from __future__ import annotations

import base64
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .config import MAX_BATCH_EVENTS

BATCH_KEYS = {
    "batch_id",
    "created_at",
    "source_module",
    "public_key",
    "payload_hash",
    "signature",
    "pow_challenge",
    "pow_nonce",
    "pow_difficulty",
    "logs",
}
EVENT_KEYS = {
    "log_id",
    "timestamp",
    "source_type",
    "source_node",
    "src_ip",
    "dst_ip",
    "subject_id",
    "actor",
    "action",
    "status",
    "free_text",
    "event_type",
}
EVENT_TYPES = {"normal", "ddos", "brute_force", "sqli", "secret_leak"}
SOURCE_TYPES = {"http", "ssh", "db"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX16 = re.compile(r"^[0-9a-f]{16}$")
B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


class StructureError(ValueError):
    """The batch does not conform to the JSON schema."""


@dataclass(frozen=True)
class ParsedBatch:
    raw: dict[str, Any]
    batch_id: uuid.UUID
    created_at_raw: str
    created_at: datetime
    source_module: str
    public_key: str
    payload_hash: str
    signature: str
    pow_challenge: str
    pow_nonce: int
    pow_difficulty: int
    logs: list[dict[str, Any]]


def _reject_constant(value: str) -> Any:
    raise StructureError(f"constante JSON non finie: {value}")


def loads_json(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StructureError("corps non UTF-8") from exc
    try:
        return json.loads(text, parse_constant=_reject_constant)
    except StructureError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise StructureError("JSON invalide") from exc


def _type(value: Any, expected: type, name: str) -> None:
    if expected is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise StructureError(f"{name}: entier attendu")
        return
    if not isinstance(value, expected):
        raise StructureError(f"{name}: type attendu {expected.__name__}")


def _str(value: Any, name: str, minimum: int, maximum: int) -> str:
    _type(value, str, name)
    if not (minimum <= len(value) <= maximum):
        raise StructureError(f"{name}: longueur hors contrat")
    return value


def _uuid(value: Any, name: str) -> uuid.UUID:
    text = _str(value, name, 36, 36)
    try:
        parsed = uuid.UUID(text)
    except (ValueError, AttributeError) as exc:
        raise StructureError(f"{name}: UUID invalide") from exc
    return parsed


def _datetime(value: Any, name: str) -> datetime:
    text = _str(value, name, 20, 64)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise StructureError(f"{name}: date ISO-8601 invalide") from exc
    if parsed.tzinfo is None:
        raise StructureError(f"{name}: fuseau horaire obligatoire")
    return parsed.astimezone(timezone.utc)


def _b64(value: Any, name: str, minimum: int, maximum: int) -> str:
    text = _str(value, name, minimum, maximum)
    if not B64.fullmatch(text):
        raise StructureError(f"{name}: Base64 invalide")
    try:
        base64.b64decode(text, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise StructureError(f"{name}: Base64 invalide") from exc
    return text


def validate_event(event: Any, index: int) -> None:
    prefix = f"logs[{index}]"
    if not isinstance(event, dict):
        raise StructureError(f"{prefix}: objet attendu")
    if set(event) != EVENT_KEYS:
        raise StructureError(f"{prefix}: clés non conformes")

    _uuid(event["log_id"], f"{prefix}.log_id")
    _datetime(event["timestamp"], f"{prefix}.timestamp")
    if event["source_type"] not in SOURCE_TYPES:
        raise StructureError(f"{prefix}.source_type: valeur inconnue")
    _str(event["source_node"], f"{prefix}.source_node", 1, 64)
    _str(event["src_ip"], f"{prefix}.src_ip", 2, 45)
    _str(event["dst_ip"], f"{prefix}.dst_ip", 2, 45)
    _str(event["subject_id"], f"{prefix}.subject_id", 1, 128)
    _str(event["actor"], f"{prefix}.actor", 1, 128)
    _str(event["action"], f"{prefix}.action", 1, 512)
    _type(event["status"], int, f"{prefix}.status")
    if not (0 <= event["status"] <= 599):
        raise StructureError(f"{prefix}.status: hors bornes")
    _str(event["free_text"], f"{prefix}.free_text", 0, 4096)
    if event["event_type"] not in EVENT_TYPES:
        raise StructureError(f"{prefix}.event_type: valeur inconnue")


def validate_batch(payload: Any) -> ParsedBatch:
    if not isinstance(payload, dict):
        raise StructureError("lot: objet attendu")
    if set(payload) != BATCH_KEYS:
        raise StructureError("lot: clés non conformes")

    batch_id = _uuid(payload["batch_id"], "batch_id")
    created_at_raw = _str(payload["created_at"], "created_at", 20, 64)
    created_at = _datetime(payload["created_at"], "created_at")
    source_module = _str(payload["source_module"], "source_module", 1, 64)
    public_key = _b64(payload["public_key"], "public_key", 80, 1024)
    payload_hash = payload["payload_hash"]
    _type(payload_hash, str, "payload_hash")
    if not HEX64.fullmatch(payload_hash):
        raise StructureError("payload_hash: SHA-256 hexadécimal minuscule attendu")
    signature = _b64(payload["signature"], "signature", 80, 256)
    pow_challenge = _str(payload["pow_challenge"], "pow_challenge", 8, 128)
    _type(payload["pow_nonce"], int, "pow_nonce")
    if payload["pow_nonce"] < 0:
        raise StructureError("pow_nonce: négatif")
    _type(payload["pow_difficulty"], int, "pow_difficulty")
    if payload["pow_difficulty"] not in (6, 8):
        raise StructureError("pow_difficulty: 6 ou 8 attendu")
    logs = payload["logs"]
    if not isinstance(logs, list):
        raise StructureError("logs: tableau attendu")
    if not (1 <= len(logs) <= MAX_BATCH_EVENTS):
        raise StructureError("logs: 1 à 500 événements attendus")
    for index, event in enumerate(logs):
        validate_event(event, index)

    return ParsedBatch(
        raw=payload,
        batch_id=batch_id,
        created_at_raw=created_at_raw,
        created_at=created_at,
        source_module=source_module,
        public_key=public_key,
        payload_hash=payload_hash,
        signature=signature,
        pow_challenge=pow_challenge,
        pow_nonce=payload["pow_nonce"],
        pow_difficulty=payload["pow_difficulty"],
        logs=logs,
    )


def is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except (ValueError, AttributeError):
        return False


def is_hex64(value: str) -> bool:
    return bool(HEX64.fullmatch(value))


def is_hex16(value: str) -> bool:
    return bool(HEX16.fullmatch(value))


def is_ip_literal(value: str) -> bool:
    """Cheap check for an IPv4/IPv6 literal; used only to help investigators."""
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
