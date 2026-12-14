"""Forensic helpers: query typing, Merkle proofs and audit-chain verification."""

from __future__ import annotations

import hashlib

from app import hklib
from app.db import GENESIS
from app.forensics import _audit_chain_ok, _merkle_proof, _query_hash, _query_kind, _where


def test_query_kinds():
    assert _query_kind("8e7aa6e9-9f19-4504-99dd-251de5121482") == "uuid"
    assert _query_kind("a" * 64) == "hash"
    assert _query_kind("6b2ce2fad1326e0a") == "pseudonym"
    assert _query_kind("198.51.100.201") is None
    assert _query_kind("*") is None


def test_query_hash_is_stable_and_short():
    assert _query_hash("same") == _query_hash("same")
    assert _query_hash("same") != _query_hash("other")
    assert len(_query_hash("same")) == 32


def test_merkle_proof_valid_for_every_leaf():
    leaves = [hashlib.sha256(f"leaf-{i}".encode()).hexdigest() for i in range(5)]
    root = hklib.merkle_root([bytes.fromhex(leaf) for leaf in leaves])
    for index, leaf in enumerate(leaves):
        proof = _merkle_proof(leaves, index, leaf, root)
        assert proof["valid"] is True, index
        assert proof["leaf_hash"] == leaf
        assert proof["root"] == root
        assert proof["siblings"]


def test_merkle_proof_rejects_tampering():
    leaves = [hashlib.sha256(f"leaf-{i}".encode()).hexdigest() for i in range(4)]
    root = hklib.merkle_root([bytes.fromhex(leaf) for leaf in leaves])
    tampered = "f" * 64
    proof = _merkle_proof(leaves, 1, tampered, root)
    assert proof["valid"] is False


def _entry(previous: str, action: str, result: str, details: dict) -> dict:
    payload = {
        "action": action,
        "role": "investigator",
        "case_id": "CASE-1",
        "reason": "justification de test suffisamment longue",
        "result": result,
        "details": details,
    }
    current = hashlib.sha256(
        previous.encode("utf-8") + hklib.canonical_json(payload)
    ).hexdigest()
    return {
        "seq": 0,
        "action": action,
        "role": "investigator",
        "case_id": "CASE-1",
        "reason": "justification de test suffisamment longue",
        "result": result,
        "details": details,
        "previous_hash": previous,
        "current_hash": current,
    }


def _chain() -> list[dict]:
    entries = []
    previous = GENESIS
    for action, result in (
        ("forensic_search", "allowed"),
        ("forensic_search", "denied"),
        ("erase", "success"),
    ):
        entry = _entry(previous, action, result, {"n": len(entries)})
        entry["seq"] = len(entries) + 1
        entries.append(entry)
        previous = entry["current_hash"]
    return entries


def test_audit_chain_verifies():
    assert _audit_chain_ok(_chain()) is True
    assert _audit_chain_ok([]) is True


def test_audit_chain_detects_tampered_details():
    entries = _chain()
    entries[1]["details"] = {"n": 99}
    assert _audit_chain_ok(entries) is False


def test_audit_chain_detects_broken_link():
    entries = _chain()
    entries[2]["previous_hash"] = "0" * 64
    assert _audit_chain_ok(entries) is False


def test_where_is_parameterised():
    sql, params = _where("uuid", "8e7aa6e9-9f19-4504-99dd-251de5121482")
    assert "%s" in sql and params == (
        "8e7aa6e9-9f19-4504-99dd-251de5121482",
        "8e7aa6e9-9f19-4504-99dd-251de5121482",
    )
    sql, params = _where("hash", "a" * 64)
    assert sql.count("%s") == 6
    assert len(params) == 6
    sql, params = _where("pseudonym", "6b2ce2fad1326e0a")
    assert sql.count("%s") == 4
    assert len(params) == 4
