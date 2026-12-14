"""Nettoyage (secrets), pseudonymisation et chiffrement par sujet.

- `redact_secrets` remplace les secrets AVANT toute écriture (base, archives,
  logs applicatifs) et indique le nombre de remplacements par famille ;
- `wrap_subject_key` / `unwrap_subject_key` protègent les clés de données avec
  `HK_MASTER_KEY` (AES-256-GCM, AAD = pseudonyme du sujet) ;
- `encrypt_for_subject` / `decrypt_for_subject` chiffrent les données
  personnelles avec la clé du sujet (AES-256-GCM, AAD = lot + log).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:  # accélérateur JSON (roue fournie) ; repli stdlib pour les tests hors image
    import orjson
except ImportError:  # pragma: no cover
    orjson = None

# L'ordre compte : les motifs les plus spécifiques d'abord. Les valeurs qui
# commencent déjà par « [SECRET: » sont ignorées pour ne pas re-masquer nos
# propres marqueurs.
_NOT_PLACEHOLDER = r"(?!\[REDACTED:)"

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S | re.I),
    ),
    ("token", re.compile(r"(?i)\bbearer\s+" + _NOT_PLACEHOLDER + r"[A-Za-z0-9._~+/=-]{8,}")),
    (
        "token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"),
    ),
    ("cookie", re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*" + _NOT_PLACEHOLDER + r"[^\r\n]+")),
    (
        "password",
        re.compile(r"(?i)\b(?:password|passwd|pwd|passphrase)\s*[=:]\s*" + _NOT_PLACEHOLDER + r"[^\s;,]+"),
    ),
    (
        "key",
        re.compile(
            r"(?i)\b(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key)"
            r"\s*[=:]\s*" + _NOT_PLACEHOLDER + r"[^\s;,]+"
        ),
    ),
    (
        "token",
        re.compile(
            r"(?i)\b(?:access[_-]?token|refresh[_-]?token|auth[_-]?token|token|session[_-]?id|sessionid|jsessionid)"
            r"\s*[=:]\s*" + _NOT_PLACEHOLDER + r"[^\s;,]+"
        ),
    ),
    ("key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("password", re.compile(r"(?i)\bsecret\s*[=:]\s*" + _NOT_PLACEHOLDER + r"[^\s;,]+")),
)

KINDS = ("token", "password", "cookie", "key")

# Pour chaque motif, les sous-chaînes (en minuscules) qui doivent apparaître
# pour qu'il puisse correspondre. Un texte d'action ordinaire ne déclenche donc
# aucun des dix scans regex, même s'il contient un mot comme « token ».
_PATTERN_HINTS: tuple[tuple[str, ...], ...] = (
    ("begin",),
    ("bearer",),
    ("eyj",),
    ("cookie",),
    ("pass", "pwd"),
    ("key", "secret"),
    ("token", "session"),
    ("akia",),
    ("secret",),
)

# Pré-filtre bon marché : si aucun mot-clé déclencheur n'est présent, aucun des
# motifs ci-dessus ne peut correspondre. La très grande majorité des événements
# (et des champs `action`) ne contient aucun secret : on évite alors 10 passes
# d'expressions régulières par champ.
_SECRET_HINT = re.compile(
    r"(?i)bearer|cookie|password|passwd|pwd|passphrase|apikey|api[_-]?key|"
    r"access[_-]?key|secret|token|session|private[_-]?key|begin|akia|eyj"
)


def redact_secrets(text: str) -> tuple[str, dict[str, int]]:
    counts = {kind: 0 for kind in KINDS}
    if not _SECRET_HINT.search(text):
        return text, counts
    lower = text.lower()
    for (kind, pattern), hints in zip(SECRET_PATTERNS, _PATTERN_HINTS):
        if not any(hint in lower for hint in hints):
            continue
        text, found = pattern.subn(f"[REDACTED:{kind}]", text)
        if found:
            counts[kind] += found
            lower = text.lower()
    return text, counts


def derive_kek(master_key: str) -> bytes:
    """HK_MASTER_KEY est une chaîne arbitraire : on en dérive une clé 32 octets."""
    return hashlib.sha256(master_key.encode("utf-8")).digest()


def new_subject_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def wrap_subject_key(kek: bytes, subject_key: bytes, subject_pseudo: str) -> bytes:
    nonce = os.urandom(12)
    ciphertext = AESGCM(kek).encrypt(nonce, subject_key, subject_pseudo.encode("utf-8"))
    return nonce + ciphertext


def unwrap_subject_key(kek: bytes, wrapped: bytes, subject_pseudo: str) -> bytes | None:
    try:
        return AESGCM(kek).decrypt(wrapped[:12], wrapped[12:], subject_pseudo.encode("utf-8"))
    except (InvalidTag, ValueError):
        return None


def _plaintext(value: dict[str, Any]) -> bytes:
    if orjson is not None:
        return orjson.dumps(value, option=orjson.OPT_SORT_KEYS)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_for_subject(subject_key: bytes, value: dict[str, Any], aad: str,
                        cipher: AESGCM | None = None) -> str:
    nonce = os.urandom(12)
    aead = cipher if cipher is not None else AESGCM(subject_key)
    ciphertext = aead.encrypt(nonce, _plaintext(value), aad.encode("utf-8"))
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_for_subject(subject_key: bytes, blob_b64: str, aad: str) -> dict[str, Any] | None:
    try:
        raw = base64.b64decode(blob_b64, validate=True)
        plaintext = AESGCM(subject_key).decrypt(raw[:12], raw[12:], aad.encode("utf-8"))
        value = json.loads(plaintext)
        return value if isinstance(value, dict) else None
    except (InvalidTag, ValueError, TypeError):
        return None
