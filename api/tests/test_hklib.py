"""Vérifie la bibliothèque de référence contre les vecteurs officiels du kit.

Depuis votre dossier d'équipe :  python -m pytest api/tests -q
Si le kit n'est pas à côté de votre dossier, indiquez HK_KIT_VECTORS=<kit>/KIT/test-vectors.
"""

import json
import os
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib  # noqa: E402


def _vectors() -> Path:
    env = os.environ.get("HK_KIT_VECTORS")
    if env:
        return Path(env)
    for parent in Path(__file__).resolve().parents:
        for candidate in parent.glob("*/KIT/test-vectors"):
            return candidate
    pytest.skip("KIT/test-vectors introuvable : définir HK_KIT_VECTORS")


def load(name: str) -> dict:
    return json.loads((_vectors() / name).read_text(encoding="utf-8"))


def test_fast_pseudonym_matches_reference():
    ref = hklib.pseudonym
    for key in ("k" * 32, "clé-arbitraire", "x" * 100):
        fast = hklib.pseudonym_factory(key)
        for value in ("203.0.113.7", "subject-42", "", "é" * 30):
            assert fast(value) == ref(key, value)


def test_canonicalization():
    v = load("canonicalization.json")
    assert hklib.canonical_json(v["input"]).decode("utf-8") == v["canonical_utf8"]


def test_canonical_event_matches_stdlib():
    """L'accélérateur orjson doit produire exactement les octets signés par le générateur."""
    rng = random.Random(20261214)
    alphabet = "abcXYZ019 _-:/\\\"'\n\t\réàüñ€😀中"
    for _ in range(500):
        event = {
            "log_id": "123e4567-e89b-12d3-a456-426614174000",
            "timestamp": "2026-12-14T12:00:00Z",
            "source_type": rng.choice(("http", "ssh", "db")),
            "source_node": "".join(rng.choice(alphabet) for _ in range(rng.randrange(30))),
            "src_ip": "198.51.100.1",
            "dst_ip": "203.0.113.9",
            "subject_id": f"subject-{rng.randrange(999)}",
            "actor": f"user-{rng.randrange(99)}",
            "action": "".join(rng.choice(alphabet) for _ in range(rng.randrange(60))),
            "status": rng.randrange(600),
            "free_text": "".join(rng.choice(alphabet) for _ in range(rng.randrange(120))),
            "event_type": rng.choice(("normal", "ddos", "brute_force", "sqli", "secret_leak")),
        }
        assert hklib.canonical_event(event) == hklib.canonical_json(event)


def test_redaction_prefilter_keeps_both_families():
    from app.privacy import redact_secrets

    samples = {
        "token": "debug Authorization: Bearer HKDEV-token-0123456789",
        "cookie": "cookie: HKDEV-cookie-abcdef\n",
        "password": "password=HKDEV-pass-123\n",
        "key": "-----BEGIN PRIVATE KEY----- HKDEV-privkey-1 -----END PRIVATE KEY-----",
    }
    for kind, text in samples.items():
        redacted, counts = redact_secrets(text)
        assert "HKDEV" not in redacted, kind
        assert counts[kind] >= 1, (kind, counts)
    plain = "Opération locale terminée, rien à masquer"
    assert redact_secrets(plain) == (plain, {"token": 0, "password": 0, "cookie": 0, "key": 0})


def test_pow():
    v = load("pow.json")
    for level, bits in (("valid_6_bits", 6), ("valid_8_bits", 8)):
        case = v[level]
        assert hklib.pow_digest(v["challenge"], v["payload_hash"], case["nonce"]).hex() == case["digest_hex"]
        assert hklib.pow_ok(v["challenge"], v["payload_hash"], case["nonce"], bits)


def test_merkle():
    v = load("merkle.json")
    leaves = hklib.merkle_leaves(v["events"])
    assert [leaf.hex() for leaf in leaves] == v["leaves_hex"]
    assert hklib.merkle_root(leaves) == v["root_hex"]
    proof = v["proof"]
    assert hklib.merkle_proof(leaves, proof["event_index"]) == proof["siblings"]
    assert hklib.verify_merkle_proof(proof["leaf_hex"], proof["siblings"], v["root_hex"])


def test_custody():
    v = load("custody.json")
    assert hklib.custody_hash(**v["fields"]) == v["current_hash"]


def test_ecdsa():
    v = load("ecdsa-valid.json")
    key = hklib.load_public_key(v["public_key_spki_der_b64"])
    logs = json.loads(bytes.fromhex(v["signed_bytes_hex"]).decode("utf-8"))
    signature = next(v[k] for k in v if "signature" in k and k.endswith("b64"))
    assert hklib.verify_signature(key, logs, signature)
