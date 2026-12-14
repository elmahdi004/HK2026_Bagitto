"""Construction de l'objet archivé et de son manifeste Merkle.

L'objet ne contient JAMAIS le lot reçu en clair : les quatre champs personnels
(`src_ip`, `dst_ip`, `subject_id`, `actor`) et le texte libre sont chiffrés avec
la clé du sujet ; les index ne contiennent que des pseudonymes HMAC. Les
feuilles Merkle portent, elles, sur le lot REÇU (avant nettoyage) : elles
prouvent l'appartenance d'un événement au lot signé, et restent valides après
un crypto-effacement (ce ne sont que des empreintes).
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import hklib
from .privacy import encrypt_for_subject, redact_secrets
from .validation import parse_datetime

try:  # accélérateur JSON (roue fournie) ; repli stdlib pour les tests hors image
    import orjson
except ImportError:  # pragma: no cover
    orjson = None


def _json_bytes(value: Any) -> bytes:
    """Sérialisation compacte de l'archive (ordre des clés indifférent)."""
    if orjson is not None:
        return orjson.dumps(value, option=orjson.OPT_SORT_KEYS)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class ArchiveBundle:
    object_bytes: bytes
    manifest_bytes: bytes
    merkle_root: str
    leaves_hex: list[str]
    object_sha256: str
    rows: list[tuple[Any, ...]]
    redactions: dict[str, int]
    event_count: int
    copy_bytes: bytes = b""


def _copy_field(value: Any) -> str:
    """Représentation texte d'une valeur pour `COPY ... FROM STDIN`.

    psycopg écrivait chaque ligne par un aller-retour Python (500 `await` par
    lot, ~30 ms de CPU) ; un tampon unique construit hors de la boucle
    d'événements ramène ce coût à quelques millisecondes.
    """
    if value is None:
        return r"\N"
    if isinstance(value, str):
        if "\\" in value or "\t" in value or "\n" in value or "\r" in value:
            value = (value.replace("\\", "\\\\").replace("\t", "\\t")
                          .replace("\n", "\\n").replace("\r", "\\r"))
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat(sep=" ")
    return str(value)


def copy_buffer(rows: list[tuple[Any, ...]]) -> bytes:
    if not rows:
        return b""
    if len(rows[0]) != 16:
        return ("\n".join("\t".join(_copy_field(value) for value in row) for row in rows)
                + "\n").encode("utf-8")

    # Chemin spécialisé du schéma `events` : les UUID, pseudonymes et hash sont
    # sûrs ; seuls les champs textuels libres sont échappés. Les valeurs très
    # répétées d'un lot (pseudonymes, action, contenu) ne sont échappées qu'une
    # fois grâce au cache local.
    escaped: dict[str | None, str] = {}

    def text(value: str | None) -> str:
        cached = escaped.get(value)
        if cached is None:
            if value is None:
                cached = r"\N"
            elif "\\" in value or "\t" in value or "\n" in value or "\r" in value:
                cached = (value.replace("\\", "\\\\").replace("\t", "\\t")
                          .replace("\n", "\\n").replace("\r", "\\r"))
            else:
                cached = value
            escaped[value] = cached
        return cached

    out: list[str] = []
    append = out.append
    first_received = rows[0][0]
    received_text = str(first_received)
    for row in rows:
        (received_at, log_id, batch_id, event_ts, source_type, source_node,
         src_ip, dst_ip, subject, actor, action, status, event_type, content,
         leaf_index, leaf_hash) = row
        append(
            f"{received_text if received_at is first_received else received_at}"
            f"\t{log_id}\t{batch_id}\t{event_ts}"
            f"\t{text(source_type)}\t{text(source_node)}"
            f"\t{src_ip}\t{dst_ip}\t{subject}\t{actor}"
            f"\t{text(action)}\t{status}\t{text(event_type)}"
            f"\t{text(content)}\t{leaf_index}\t{leaf_hash}"
        )
    return ("\n".join(out) + "\n").encode("utf-8")


def iso_z(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_archive(
    *,
    batch: dict[str, Any],
    canonical_event_bytes: list[bytes],
    received_at: datetime,
    key_fingerprint: str,
    subject_keys: dict[str, bytes | None],
    hmac_key: str,
    pseudo_cache: dict[str, str] | None = None,
) -> ArchiveBundle:
    batch_id = batch["batch_id"]
    logs: list[dict[str, Any]] = batch["logs"]

    leaves = [hashlib.sha256(raw).digest() for raw in canonical_event_bytes]
    leaves_hex = [leaf.hex() for leaf in leaves]
    merkle_root = hklib.merkle_root(leaves)

    stored_logs: list[dict[str, Any]] = []
    rows: list[tuple[Any, ...]] = []
    redactions = {"token": 0, "password": 0, "cookie": 0, "key": 0}
    # Les pools (sujets, acteurs, IP) sont petits : mettre en cache évite de
    # recalculer le même HMAC des centaines de fois dans un lot de 500.
    cache = dict(pseudo_cache or {})
    fast_pseudonym = hklib.pseudonym_factory(hmac_key)
    cipher_cache: dict[bytes, AESGCM] = {}
    # Les 500 événements d'un lot ne contiennent que quelques textes distincts
    # (actions, messages types). Mettre le nettoyage en cache évite de repasser
    # 10 expressions régulières sur 1 000 chaînes identiques au fil du lot.
    redaction_cache: dict[str, tuple[str, dict[str, int]]] = {}

    def redact(text_value: str) -> tuple[str, dict[str, int]]:
        result = redaction_cache.get(text_value)
        if result is None:
            result = redact_secrets(text_value)
            redaction_cache[text_value] = result
        return result

    def pseudo(value: str) -> str:
        cached = cache.get(value)
        if cached is None:
            cached = fast_pseudonym(value)
            cache[value] = cached
        return cached

    for index, event in enumerate(logs):
        log_id = event["log_id"]
        subject_id = event["subject_id"]
        subject_pseudo = pseudo(subject_id)
        src_pseudo = pseudo(event["src_ip"])
        dst_pseudo = pseudo(event["dst_ip"])
        actor_pseudo = pseudo(event["actor"])
        subject_key = subject_keys.get(subject_pseudo)
        if subject_key is None:  # sujet effacé : clé jetable, jamais conservée
            subject_key = os.urandom(32)
            cipher = AESGCM(subject_key)
        else:
            cipher = cipher_cache.get(subject_key)
            if cipher is None:
                cipher = AESGCM(subject_key)
                cipher_cache[subject_key] = cipher

        redacted_text, counts = redact(event["free_text"])
        action_text, action_counts = redact(event["action"])
        for kind, value in counts.items():
            redactions[kind] += value
        for kind, value in action_counts.items():
            redactions[kind] += value

        sensitive = {
            "src_ip": event["src_ip"],
            "dst_ip": event["dst_ip"],
            "subject_id": subject_id,
            "actor": event["actor"],
            "free_text": redacted_text,
        }
        encrypted = encrypt_for_subject(subject_key, sensitive, f"{batch_id}:{log_id}", cipher=cipher)

        stored_logs.append(
            {
                "log_id": log_id,
                "timestamp": event["timestamp"],
                "source_type": event["source_type"],
                "source_node": event["source_node"],
                "src_ip_pseudo": src_pseudo,
                "dst_ip_pseudo": dst_pseudo,
                "subject_pseudo": subject_pseudo,
                "actor_pseudo": actor_pseudo,
                "action": action_text,
                "status": event["status"],
                "event_type": event["event_type"],
                "payload": encrypted,
            }
        )

        rows.append(
            (
                received_at,
                log_id,
                batch_id,
                parse_datetime(event["timestamp"]),
                event["source_type"],
                event["source_node"],
                src_pseudo,
                dst_pseudo,
                subject_pseudo,
                actor_pseudo,
                action_text,
                event["status"],
                event["event_type"],
                redacted_text,
                index,
                leaves_hex[index],
            )
        )

    archive = {
        "format": "HK2026-ARCHIVE/1.0",
        "batch_id": batch_id,
        "created_at": batch["created_at"],
        "received_at": iso_z(received_at),
        "source_module": batch["source_module"],
        "key_fingerprint": key_fingerprint,
        "public_key": batch["public_key"],
        "payload_hash": batch["payload_hash"],
        "signature": batch["signature"],
        "pow_challenge": batch["pow_challenge"],
        "pow_nonce": batch["pow_nonce"],
        "pow_difficulty": batch["pow_difficulty"],
        "merkle_root": merkle_root,
        "event_count": len(logs),
        "logs": stored_logs,
    }
    object_bytes = _json_bytes(archive)
    object_sha256 = hashlib.sha256(object_bytes).hexdigest()

    manifest = {
        "format": "HK2026-MANIFEST/1.0",
        "batch_id": batch_id,
        "created_at": batch["created_at"],
        "received_at": iso_z(received_at),
        "event_count": len(logs),
        "merkle_leaves": leaves_hex,
        "merkle_root": merkle_root,
        "payload_hash": batch["payload_hash"],
        "object_key": f"batches/{batch_id}.json",
        "object_sha256": object_sha256,
    }
    manifest_bytes = _json_bytes(manifest)

    return ArchiveBundle(
        object_bytes=object_bytes,
        manifest_bytes=manifest_bytes,
        merkle_root=merkle_root,
        leaves_hex=leaves_hex,
        object_sha256=object_sha256,
        rows=rows,
        redactions=redactions,
        event_count=len(logs),
        copy_bytes=copy_buffer(rows),
    )
