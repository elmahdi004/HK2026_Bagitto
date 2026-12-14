"""Privacy primitives: the stored text must never match the jury's detector."""

from __future__ import annotations

import os

import pytest
from cryptography.exceptions import InvalidTag

from app.crypto import (
    JURY_SECRET_SCAN_RE,
    constant_time_eq,
    data_key_reference,
    decrypt_private,
    encrypt_private,
    key_reference,
    pseudonym,
    redact_text,
    redaction_counts_valid,
    unwrap_data_key,
    wrap_data_key,
)

SECRET_SAMPLES = [
    ("Authorization: Bearer abcdefghijklmnop", "token"),
    ("login failed password=Hunter2!", "password"),
    ("config dump api_key=sk_live_123456", "key"),
    ("secret: topsecret-value", "password"),
    ("Cookie: session=abc123", "cookie"),
    ("url https://user:pass@example.com/path", "password"),
    ('json {"token": "abc12345"}', "token"),
    ("aws AKIAABCDEFGHIJKLMNOP", "key"),
    (
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
        "key",
    ),
    ("sessionid=deadbeefcafe", "cookie"),
]


def test_redaction_never_matches_jury_detector():
    for sample, kind in SECRET_SAMPLES:
        masked, counts = redact_text(sample)
        assert masked != sample, sample
        assert f"[REDACTED:{kind}]" in masked, (sample, masked)
        assert JURY_SECRET_SCAN_RE.search(masked) is None, (sample, masked)


def test_redaction_counts_are_typed():
    _, counts = redact_text("password=one api_key=two bearer abcdefghijklmnop")
    valid = redaction_counts_valid(counts)
    assert valid["password"] >= 1
    assert valid["key"] >= 1
    assert valid["token"] >= 1
    assert all(isinstance(value, int) and value >= 0 for value in valid.values())


def test_empty_text_is_unchanged():
    masked, counts = redact_text("")
    assert masked == ""
    assert sum(counts.values()) == 0


def test_benign_text_is_unchanged():
    text = "Operation locale terminee, aucune donnee sensible."
    masked, counts = redact_text(text)
    assert masked == text
    assert sum(counts.values()) == 0


def test_pseudonym_is_deterministic_and_hex(settings):
    first = pseudonym(settings, "subject-071")
    second = pseudonym(settings, "subject-071")
    assert first == second
    assert len(first) == 16
    int(first, 16)
    assert first != pseudonym(settings, "subject-072")


def test_envelope_key_round_trip(settings):
    data_key = os.urandom(32)
    wrapped = wrap_data_key(settings.master_bytes, data_key, "subject-pseudo")
    assert len(wrapped) == 12 + 32 + 16
    assert unwrap_data_key(settings.master_bytes, wrapped, "subject-pseudo") == data_key
    with pytest.raises(InvalidTag):
        unwrap_data_key(settings.master_bytes, wrapped, "other-pseudo")


def test_private_payload_round_trip(settings):
    data_key = os.urandom(32)
    log_id = "8e7aa6e9-9f19-4504-99dd-251de5121482"
    payload = {"subject_id": "subject-071", "src_ip": "198.51.100.201", "free_text": "x"}
    nonce, ciphertext = encrypt_private(data_key, log_id, payload)
    assert len(nonce) == 12
    assert decrypt_private(data_key, log_id, nonce, ciphertext) == payload
    with pytest.raises(InvalidTag):
        decrypt_private(data_key, "00000000-0000-4000-8000-000000000000", nonce, ciphertext)


def test_key_references_are_stable_and_short(settings):
    key = os.urandom(32)
    wrapped = wrap_data_key(settings.master_bytes, key, "subject-pseudo")
    assert key_reference(wrapped) == key_reference(wrapped)
    assert data_key_reference(key) == data_key_reference(key)
    assert len(key_reference(wrapped)) == 32
    assert key_reference(wrapped) != data_key_reference(key)


def test_constant_time_eq():
    assert constant_time_eq("abc", "abc")
    assert not constant_time_eq("abc", "abd")
    assert not constant_time_eq(None, "abc")
