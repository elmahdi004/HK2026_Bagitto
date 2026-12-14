"""Configuration and shared constants for the Bagitto HK 2026 API.

Every value the jury controls is read from the exact environment variable names
from .env.example.  No secret or key is hardcoded here.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
ARCHIVE_PREFIX = "batches/"

# PostgreSQL advisory lock keys: one writer per chain.
CUSTODY_LOCK_ID = 2026001
AUDIT_LOCK_ID = 2026002

# Hard limits from the contract / our documented privacy choices.
POW_WINDOW_SECONDS = 1.0
POW_NORMAL_MAX_EVENTS = 20_000
POW_LOW_BITS = 6
POW_HIGH_BITS = 8
CLOCK_SKEW_SECONDS = 120
MAX_BATCH_EVENTS = 500
MAX_BODY_BYTES = 4 * 1024 * 1024
FORENSIC_LIMIT_DEFAULT = 50
FORENSIC_LIMIT_MAX = 100
FORENSIC_TOTAL_MAX = 1_000
REASON_MIN_LEN = 20
REASON_MAX_LEN = 300

# Background cadences.
ARCHIVE_POLL_SECONDS = 0.25
INTEGRITY_FULL_READS_PER_PASS = 40
INTEGRITY_MAX_CANDIDATES = 2_000
RETENTION_CLEANUP_SECONDS = 3_600


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Settings:
    team_slug: str = field(default_factory=lambda: _env("HK_TEAM_SLUG", "bagitto"))
    generator_public_key_b64: str = field(default_factory=lambda: _env("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(
        default_factory=lambda: _env("HK_GENERATOR_KEY_FINGERPRINT", "").strip().lower()
    )
    jury_token: str = field(default_factory=lambda: _env("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: _env("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: _env("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: _env("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: _env("HK_MASTER_KEY", ""))
    db_name: str = field(default_factory=lambda: _env("HK_DB_NAME", "hk2026"))
    db_user: str = field(default_factory=lambda: _env("HK_DB_USER", "hk2026"))
    db_password: str = field(default_factory=lambda: _env("HK_DB_PASSWORD", ""))
    minio_user: str = field(default_factory=lambda: _env("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: _env("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: _env_int("HK_HOT_RETENTION_HOURS", 24))
    worm_retention_days: int = field(default_factory=lambda: _env_int("HK_WORM_RETENTION_DAYS", 365))
    integrity_interval_s: int = field(default_factory=lambda: _env_int("HK_INTEGRITY_INTERVAL_SECONDS", 10))
    public_port: int = field(default_factory=lambda: _env_int("HK_PUBLIC_PORT", 19443))

    @property
    def db_dsn(self) -> str:
        return (
            f"host=hot dbname={self.db_name} user={self.db_user} "
            f"password={self.db_password}"
        )

    @property
    def hmac_bytes(self) -> bytes:
        return self.hmac_key.encode("utf-8")

    @property
    def master_bytes(self) -> bytes:
        # The environment gives a passphrase; derive a fixed 32-byte AES key.
        return hashlib.sha256(self.master_key.encode("utf-8")).digest()

    @property
    def integrity_interval(self) -> int:
        # The contract says "10 au plus": clamp defensively.
        return max(1, min(int(self.integrity_interval_s), 10))
