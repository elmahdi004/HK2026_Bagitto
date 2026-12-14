"""Vérifie la bibliothèque de référence contre les vecteurs officiels du kit.

Depuis votre dossier d'équipe :  python -m pytest api/tests -q
Si le kit n'est pas à côté de votre dossier, indiquez HK_KIT_VECTORS=<kit>/KIT/test-vectors.
"""

import json
import os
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


def test_canonicalization():
    v = load("canonicalization.json")
    assert hklib.canonical_json(v["input"]).decode("utf-8") == v["canonical_utf8"]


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
