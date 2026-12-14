"""Configuration HK 2026 : uniquement des noms de variables imposés par le jury.

Aucune valeur n'est codée en dur : tout vient de l'environnement injecté par
`docker compose` (voir `.env.example`). Les valeurs par défaut ne servent qu'au
développement local ; le jury fournit toujours les siennes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(
        default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").strip().lower()
    )
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(
        default_factory=lambda: (
            f"host=hot dbname={os.environ.get('HK_DB_NAME', 'hk2026')} "
            f"user={os.environ.get('HK_DB_USER', 'hk2026')} "
            f"password={os.environ.get('HK_DB_PASSWORD', '')}"
        )
    )
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    team_slug: str = field(default_factory=lambda: os.environ.get("HK_TEAM_SLUG", "inconnue"))
    hot_retention_hours: int = field(default_factory=lambda: _int_env("HK_HOT_RETENTION_HOURS", 24))
    worm_retention_days: int = field(default_factory=lambda: _int_env("HK_WORM_RETENTION_DAYS", 365))
    # Le sujet impose « 10 au plus » : on borne aussi le minimum pour éviter 0.
    integrity_interval_s: int = field(
        default_factory=lambda: min(10, max(1, _int_env("HK_INTEGRITY_INTERVAL_SECONDS", 10)))
    )
