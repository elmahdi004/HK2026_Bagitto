"""Shared fixtures for the Bagitto test-suite.

Only pytest is required: async code is exercised through ``asyncio.run`` so the
suite also runs on a machine that does not have pytest-asyncio installed.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings  # noqa: E402


@pytest.fixture()
def settings() -> Settings:
    return Settings(
        hmac_key="unit-test-hmac-key",
        master_key="unit-test-master-key",
        generator_key_fingerprint="f" * 64,
    )


def make_event(**overrides):
    event = {
        "log_id": "8e7aa6e9-9f19-4504-99dd-251de5121482",
        "timestamp": "2026-12-14T12:00:00Z",
        "source_type": "http",
        "source_node": "edge-1",
        "src_ip": "198.51.100.201",
        "dst_ip": "203.0.113.147",
        "subject_id": "subject-071",
        "actor": "user-007",
        "action": "read_profile",
        "status": 200,
        "free_text": "Operation locale terminee",
        "event_type": "normal",
    }
    event.update(overrides)
    return event


def make_batch(**overrides):
    batch = {
        "batch_id": "c0099eba-cd73-4e00-81a0-ba056ce9da66",
        "created_at": "2026-12-14T12:00:00Z",
        "source_module": "unit-test",
        "public_key": "A" * 120,
        "payload_hash": "a" * 64,
        "signature": "B" * 100,
        "pow_challenge": "challenge-0001",
        "pow_nonce": 12345,
        "pow_difficulty": 6,
        "logs": [make_event()],
    }
    batch.update(overrides)
    return batch
