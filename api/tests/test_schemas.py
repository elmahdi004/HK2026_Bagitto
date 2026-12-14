"""Strict contract validation: the seven-check pipeline depends on this module."""

from __future__ import annotations

import uuid

import pytest

from app.schemas import (
    StructureError,
    is_hex16,
    is_hex64,
    is_ip_literal,
    is_uuid,
    loads_json,
    validate_batch,
    validate_event,
)
from conftest import make_batch, make_event


def test_valid_batch_parses():
    parsed = validate_batch(make_batch())
    assert parsed.batch_id == uuid.UUID("c0099eba-cd73-4e00-81a0-ba056ce9da66")
    assert parsed.created_at.tzinfo is not None
    assert parsed.source_module == "unit-test"
    assert len(parsed.logs) == 1


def test_extra_batch_key_is_rejected():
    payload = make_batch()
    payload["unexpected"] = True
    with pytest.raises(StructureError):
        validate_batch(payload)


def test_missing_event_key_is_rejected():
    payload = make_batch()
    del payload["logs"][0]["free_text"]
    with pytest.raises(StructureError):
        validate_batch(payload)


def test_invalid_uuid_is_rejected():
    with pytest.raises(StructureError):
        validate_batch(make_batch(batch_id="not-a-uuid"))


def test_uppercase_payload_hash_is_rejected():
    with pytest.raises(StructureError):
        validate_batch(make_batch(payload_hash="A" * 64))


def test_naive_timestamp_is_rejected():
    with pytest.raises(StructureError):
        validate_event(make_event(timestamp="2026-12-14T12:00:00"), 0)


def test_boolean_status_is_rejected():
    # bool is an int subclass, so the validator must special-case it.
    with pytest.raises(StructureError):
        validate_event(make_event(status=True), 0)


def test_out_of_range_status_is_rejected():
    with pytest.raises(StructureError):
        validate_event(make_event(status=600), 0)


def test_too_many_events_are_rejected():
    logs = [make_event(log_id=str(uuid.uuid4())) for _ in range(501)]
    with pytest.raises(StructureError):
        validate_batch(make_batch(logs=logs))


def test_unknown_event_type_is_rejected():
    with pytest.raises(StructureError):
        validate_event(make_event(event_type="unknown"), 0)


def test_unknown_source_type_is_rejected():
    with pytest.raises(StructureError):
        validate_event(make_event(source_type="ftp"), 0)


def test_json_rejects_nan():
    with pytest.raises(StructureError):
        loads_json(b'{"value": NaN}')


def test_json_rejects_non_utf8():
    with pytest.raises(StructureError):
        loads_json(b"\xff\xfe")


def test_helpers():
    assert is_uuid("c0099eba-cd73-4e00-81a0-ba056ce9da66")
    assert not is_uuid("c0099eba")
    assert is_hex64("a" * 64) and not is_hex64("a" * 63)
    assert is_hex16("0f" * 8) and not is_hex16("0f" * 7)
    assert is_ip_literal("198.51.100.201")
    assert is_ip_literal("2001:db8::1")
    assert not is_ip_literal("subject-071")
