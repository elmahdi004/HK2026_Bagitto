"""Bibliothèque de référence HK 2026, fournie par l'organisation.

Fonctions pures, conformes à SUJET.md et vérifiées contre
KIT/test-vectors (voir api/tests/test_hklib.py). Utilisez-les telles quelles :
elles font seulement les calculs communs (canonicalisation, signature, preuve de
travail, Merkle, chaîne de garde, pseudonyme). Tout le reste (ordre des contrôles,
stockage, vie privée, réparation...) est à vous.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

try:  # accélérateur JSON fourni dans l'image ; repli stdlib hors image
    import orjson
except ImportError:  # pragma: no cover
    orjson = None

GENESIS_HASH = "0" * 64


def canonical_json(value: Any) -> bytes:
    """JSON UTF-8, clés triées, séparateurs `,` et `:` sans espace, accents non échappés."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def canonical_event(event: dict[str, Any]) -> bytes:
    """Octets canoniques d'un événement du schéma HK 2026.

    `orjson` produit exactement les mêmes octets que `canonical_json` sur le
    schéma fermé des événements (clés ASCII, valeurs texte/int, pas de flottant) ;
    le test de non-régression le vérifie sur un corpus aléatoire. Le chemin
    d'audit continue d'utiliser la version stdlib, qui gère tous les types.
    """
    if orjson is not None:
        return orjson.dumps(event, option=orjson.OPT_SORT_KEYS)
    return canonical_json(event)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def payload_hash(logs: list[dict[str, Any]]) -> str:
    """SHA-256 hexadécimal du tableau `logs` canonique (à comparer au `payload_hash` annoncé)."""
    return sha256_hex(canonical_json(logs))


# --- clé publique et signature ------------------------------------------------

def key_fingerprint(public_key_b64: str) -> str:
    """Empreinte d'une clé : SHA-256 hexadécimal minuscule des octets DER SubjectPublicKeyInfo."""
    return sha256_hex(base64.b64decode(public_key_b64, validate=True))


def load_public_key(public_key_b64: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_der_public_key(base64.b64decode(public_key_b64, validate=True))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("clé publique non P-256")
    return key


def verify_signature(public_key: ec.EllipticCurvePublicKey, logs: list[dict[str, Any]], signature_b64: str,
                     message: bytes | None = None) -> bool:
    """ECDSA P-256/SHA-256, signature DER en Base64, sur les octets du tableau `logs` canonique.

    `message` permet de réutiliser la sérialisation déjà calculée pour le
    contrôle du `payload_hash` (un lot de 500 événements n'est pas re-sérialisé).
    """
    try:
        public_key.verify(
            base64.b64decode(signature_b64, validate=True),
            canonical_json(logs) if message is None else message,
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except (InvalidSignature, ValueError):
        return False


# --- preuve de travail --------------------------------------------------------

def pow_digest(challenge: str, announced_payload_hash: str, nonce: int) -> bytes:
    return hashlib.sha256(f"{challenge}:{announced_payload_hash}:{nonce}".encode("utf-8")).digest()


def leading_zero_bits(digest: bytes) -> int:
    count = 0
    for byte in digest:
        if byte == 0:
            count += 8
            continue
        return count + 8 - byte.bit_length()
    return count


def pow_ok(challenge: str, announced_payload_hash: str, nonce: int, required_bits: int) -> bool:
    """Vrai si le digest recalculé a au moins `required_bits` bits de tête à zéro.

    `required_bits` est la difficulté exigée par le SERVEUR (6 ou 8), jamais celle annoncée par le client.
    """
    return leading_zero_bits(pow_digest(challenge, announced_payload_hash, nonce)) >= required_bits


# --- Merkle -------------------------------------------------------------------

def merkle_leaves(logs: list[dict[str, Any]]) -> list[bytes]:
    return [hashlib.sha256(canonical_json(event)).digest() for event in logs]


def _next_level(level: list[bytes]) -> list[bytes]:
    if len(level) % 2:
        level = level + [level[-1]]
    return [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]


def merkle_root(leaves: list[bytes]) -> str:
    if not leaves:
        raise ValueError("au moins une feuille")
    level = list(leaves)
    while len(level) > 1:
        level = _next_level(level)
    return level[0].hex()


def merkle_proof(leaves: list[bytes], index: int) -> list[dict[str, str]]:
    """Frères de la feuille `index`, du bas vers le haut ; `position` = place du frère (left/right)."""
    siblings: list[dict[str, str]] = []
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level = level + [level[-1]]
        if index % 2:
            siblings.append({"position": "left", "hash": level[index - 1].hex()})
        else:
            siblings.append({"position": "right", "hash": level[index + 1].hex()})
        level = _next_level(level)
        index //= 2
    return siblings


def verify_merkle_proof(leaf_hex: str, siblings: list[dict[str, str]], root_hex: str) -> bool:
    current = bytes.fromhex(leaf_hex)
    for sibling in siblings:
        other = bytes.fromhex(sibling["hash"])
        current = hashlib.sha256(other + current if sibling["position"] == "left" else current + other).digest()
    return current.hex() == root_hex


# --- chaîne de garde ----------------------------------------------------------

def custody_hash(previous_hash: str, batch_id: str, payload_hash: str, merkle_root: str,
                 created_at: str, source_module: str, pow_nonce: int, pow_difficulty: int) -> str:
    """SHA-256 de `previous:batch_id:payload_hash:merkle_root:created_at:source_module:pow_nonce:pow_difficulty`."""
    text = ":".join([previous_hash, batch_id, payload_hash, merkle_root, created_at, source_module,
                     str(pow_nonce), str(pow_difficulty)])
    return sha256_hex(text.encode("utf-8"))


# --- pseudonymisation ---------------------------------------------------------

def pseudonym(hmac_key: str, value: str, length: int = 16) -> str:
    """HMAC-SHA256(clé, valeur) tronqué ; jamais un simple SHA-256 devinable."""
    return hmac.new(hmac_key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()[:length]


def pseudonym_factory(hmac_key: str):
    """Version précalculée de `pseudonym`, pour les lots de 500 événements.

    HMAC-SHA256 est SHA256(opad || SHA256(ipad || message)) une fois les tampons
    de clé calculés : on évite 2 000 constructions d'objets HMAC par lot tout en
    produisant exactement les mêmes 16 caractères hexadécimaux.
    """
    key = hmac_key.encode("utf-8")
    if len(key) > 64:
        key = hashlib.sha256(key).digest()
    key = key.ljust(64, b"\x00")
    ipad = bytes(byte ^ 0x36 for byte in key)
    opad = bytes(byte ^ 0x5C for byte in key)

    def _pseudonym(value: str, length: int = 16) -> str:
        inner = hashlib.sha256(ipad + value.encode("utf-8")).digest()
        return hashlib.sha256(opad + inner).hexdigest()[:length]

    return _pseudonym
