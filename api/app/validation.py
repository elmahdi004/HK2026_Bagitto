"""Validation stricte de l'enveloppe et des événements (contrôle n°1).

Reproduit exactement `KIT/contracts/batch.schema.json` et `event.schema.json`
en Python pur : pas de dépendance, pas de latence inutile. Tout écart -> 422
« structure » ; rien d'autre n'est interprété.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

BATCH_FIELDS = {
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
EVENT_FIELDS = {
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
SOURCE_TYPES = {"http", "ssh", "db"}
EVENT_TYPES = {"normal", "ddos", "brute_force", "sqli", "secret_leak"}


class StructureError(ValueError):
    """Le lot ne respecte pas le schéma JSON."""


@lru_cache(maxsize=8192)
def parse_datetime(value: str) -> datetime:
    """ISO-8601 avec fuseau obligatoire, ramené en UTC.

    Les lots du générateur réutilisent quelques secondes de base : ce cache
    évite de reparser deux fois le même horodatage (contrôle puis archive).
    """
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("fuseau horaire absent")
    return parsed.astimezone(timezone.utc)


def _check_uuid(value: Any, field: str) -> None:
    if not isinstance(value, str):
        raise StructureError(f"{field}: chaîne attendue")
    try:
        uuid.UUID(value)
    except (ValueError, AttributeError) as exc:
        raise StructureError(f"{field}: UUID invalide") from exc


def _check_str(value: Any, field: str, min_len: int, max_len: int) -> None:
    if not isinstance(value, str) or not (min_len <= len(value) <= max_len):
        raise StructureError(f"{field}: chaîne {min_len}..{max_len} attendue")


def _check_int(value: Any, field: str, minimum: int, maximum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not (minimum <= value <= maximum):
        raise StructureError(f"{field}: entier {minimum}..{maximum} attendu")


def validate_event(event: Any, index: int) -> None:
    if not isinstance(event, dict):
        raise StructureError(f"logs[{index}]: objet attendu")
    if len(event) != len(EVENT_FIELDS) or event.keys() != EVENT_FIELDS:
        extra = set(event) - EVENT_FIELDS
        missing = EVENT_FIELDS - set(event)
        if extra:
            raise StructureError(f"logs[{index}]: champs inconnus {sorted(extra)}")
        if missing:
            raise StructureError(f"logs[{index}]: champs manquants {sorted(missing)}")

    _check_uuid(event["log_id"], f"logs[{index}].log_id")
    _check_str(event["timestamp"], f"logs[{index}].timestamp", 1, 64)
    try:
        parse_datetime(event["timestamp"])
    except (ValueError, TypeError) as exc:
        raise StructureError(f"logs[{index}].timestamp: date-heure invalide") from exc
    if event["source_type"] not in SOURCE_TYPES:
        raise StructureError(f"logs[{index}].source_type: valeur invalide")
    _check_str(event["source_node"], f"logs[{index}].source_node", 1, 64)
    _check_str(event["src_ip"], f"logs[{index}].src_ip", 2, 45)
    _check_str(event["dst_ip"], f"logs[{index}].dst_ip", 2, 45)
    _check_str(event["subject_id"], f"logs[{index}].subject_id", 1, 128)
    _check_str(event["actor"], f"logs[{index}].actor", 1, 128)
    _check_str(event["action"], f"logs[{index}].action", 1, 512)
    _check_int(event["status"], f"logs[{index}].status", 0, 599)
    if not isinstance(event["free_text"], str) or len(event["free_text"]) > 4096:
        raise StructureError(f"logs[{index}].free_text: chaîne <= 4096 attendue")
    if event["event_type"] not in EVENT_TYPES:
        raise StructureError(f"logs[{index}].event_type: valeur invalide")


def validate_batch(batch: Any) -> None:
    if not isinstance(batch, dict):
        raise StructureError("objet JSON attendu")
    if len(batch) != len(BATCH_FIELDS) or batch.keys() != BATCH_FIELDS:
        extra = set(batch) - BATCH_FIELDS
        missing = BATCH_FIELDS - set(batch)
        if extra:
            raise StructureError(f"champs inconnus: {sorted(extra)}")
        if missing:
            raise StructureError(f"champs manquants: {sorted(missing)}")

    _check_uuid(batch["batch_id"], "batch_id")
    _check_str(batch["created_at"], "created_at", 1, 64)
    try:
        parse_datetime(batch["created_at"])
    except (ValueError, TypeError) as exc:
        raise StructureError("created_at: date-heure invalide") from exc
    _check_str(batch["source_module"], "source_module", 1, 64)
    _check_str(batch["public_key"], "public_key", 80, 1024)
    if not B64_RE.fullmatch(batch["public_key"]):
        raise StructureError("public_key: Base64 attendu")
    if not isinstance(batch["payload_hash"], str) or not HEX64_RE.fullmatch(batch["payload_hash"]):
        raise StructureError("payload_hash: 64 hexadécimaux minuscules attendus")
    _check_str(batch["signature"], "signature", 80, 256)
    if not B64_RE.fullmatch(batch["signature"]):
        raise StructureError("signature: Base64 attendu")
    _check_str(batch["pow_challenge"], "pow_challenge", 8, 128)
    _check_int(batch["pow_nonce"], "pow_nonce", 0, 2**63 - 1)
    if batch["pow_difficulty"] not in (6, 8):
        raise StructureError("pow_difficulty: 6 ou 8 attendu")
    logs = batch["logs"]
    if not isinstance(logs, list) or not (1 <= len(logs) <= 500):
        raise StructureError("logs: tableau de 1 à 500 événements attendu")
    for index, event in enumerate(logs):
        validate_event(event, index)


def canonical_events(logs: list[dict[str, Any]]) -> tuple[bytes, list[bytes]]:
    """Octets canoniques du tableau et de chaque événement (une seule sérialisation).

    `canonical_json(logs)` est exactement `[` + jointure des canoniques + `]`
    (la sérialisation JSON d'un tableau n'insère que des virgules).
    """
    from . import hklib  # import local : évite un cycle au chargement

    event_bytes = [hklib.canonical_event(event) for event in logs]
    return b"[" + b",".join(event_bytes) + b"]", event_bytes
