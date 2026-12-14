"""Archive object: deterministic bytes, embedded manifest, no clear secrets."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from app import hklib
from app.archive import archive_object_key, build_archive_object, object_sha256

BATCH_ID = "a27a3b49-55c2-4181-a0d1-df29015b93a6"
LEAVES = ["1" * 64, "2" * 64]
EVENTS = [
    {
        "log_id": "8e7aa6e9-9f19-4504-99dd-251de5121482",
        "timestamp": "2026-12-14T12:00:00Z",
        "source_type": "http",
        "source_node": "edge-1",
        "status": 200,
        "event_type": "normal",
        "action": "read_profile",
        "content": "Operation locale terminee",
        "subject_pseudo": "fd48de803be8b892",
        "src_ip_pseudo": "6b2ce2fad1326e0a",
        "dst_ip_pseudo": "c67ebdbf6a6fce19",
        "actor_pseudo": "d4588c15bb5f2431",
        "leaf_index": 0,
        "leaf_hash": LEAVES[0],
        "private": {"nonce": "AA==", "ciphertext": "BB==", "key_ref": "cc", "alg": "AES-256-GCM"},
        "erased": False,
    }
]
ARGS = dict(
    batch_id=BATCH_ID,
    created_at_raw="2026-12-14T12:00:00Z",
    source_module="unit-test",
    payload_hash="a" * 64,
    merkle_root="b" * 64,
    event_count=1,
    received_at=datetime(2026, 12, 14, 12, 0, 1, tzinfo=timezone.utc),
    key_fingerprint="f" * 64,
    pow_nonce=12345,
    pow_difficulty=6,
    required_difficulty=6,
    previous_hash="0" * 64,
    current_hash="c" * 64,
    leaves=LEAVES,
    events=EVENTS,
)


def test_object_key_layout():
    assert archive_object_key(BATCH_ID) == f"batches/{BATCH_ID}.json"


def test_object_is_deterministic():
    first, first_sha = build_archive_object(**ARGS)
    second, second_sha = build_archive_object(**ARGS)
    assert first == second
    assert first_sha == second_sha == object_sha256(first)


def test_manual_envelope_is_canonical_json():
    data, _ = build_archive_object(**ARGS)
    assert data == hklib.canonical_json(json.loads(data.decode("utf-8")))


def test_envelope_and_manifest_are_consistent():
    data, sha = build_archive_object(**ARGS)
    envelope = json.loads(data.decode("utf-8"))
    assert envelope["format"] == "hk2026.archive.v1"
    batch = envelope["batch"]
    manifest = envelope["manifest"]
    assert batch["batch_id"] == BATCH_ID
    assert batch["event_count"] == 1
    assert manifest["leaves"] == LEAVES
    assert manifest["merkle_root"] == "b" * 64
    assert manifest["batch_sha256"] == hklib.sha256_hex(hklib.canonical_json(batch))
    assert manifest["redaction"] == "irreversible-before-storage"
    assert sha == hashlib.sha256(data).hexdigest()


def test_object_carries_no_clear_secret():
    data, _ = build_archive_object(**ARGS)
    assert b"Bearer " not in data
    assert b"password=" not in data
    assert b"akIA" not in data


def test_object_hash_helper():
    assert object_sha256(b"abc") == hashlib.sha256(b"abc").hexdigest()
