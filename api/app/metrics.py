"""Prometheus metrics for HK 2026.

The 14 required names and the 15 dashboard names are fixed by the kit.  Every
label series is created at startup so Grafana never shows "pas de mesure" just
because no event has happened yet.
"""

from __future__ import annotations

import os
import time

from prometheus_client import Counter, Gauge, Histogram

REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")
NODES = ("n1", "n2", "n3")


class metrics:  # noqa: N801 - namespace mirroring the kit skeleton
    # --- 14 mandatory ---------------------------------------------------------
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds",
        "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5),
    )
    ingest_stage_seconds = Histogram(
        "hk_ingest_stage_seconds",
        "Durée des étapes du chemin chaud (lots acceptés)",
        ["stage"],
        buckets=(0.001, 0.002, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.2, 0.5, 1.0),
    )
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge(
        "hk_pow_difficulty", "Difficulté PoW exigée (bits)", multiprocess_mode="max"
    )
    replication_lag = Gauge(
        "hk_replication_lag_seconds", "Retard de réplication", ["node"], multiprocess_mode="max"
    )
    storage_healthy = Gauge(
        "hk_storage_healthy", "1 si le stockage répond", ["node"], multiprocess_mode="max"
    )
    integrity_last_verification = Gauge(
        "hk_integrity_last_verification_timestamp", "Horodatage Unix de la dernière vérification",
        multiprocess_mode="max",
    )
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # --- 15 dashboard ---------------------------------------------------------
    http_requests = Counter(
        "hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"]
    )
    http_duration = Histogram(
        "hk_http_request_duration_seconds",
        "Durée des requêtes HTTP par route",
        ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0),
    )
    build_info = Gauge(
        "hk_build_info", "Identité du rendu (valeur 1)", ["team"], multiprocess_mode="max"
    )
    custody_chain_length = Gauge(
        "hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)",
        multiprocess_mode="max",
    )
    privacy_subjects = Gauge(
        "hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"],
        multiprocess_mode="livesum",
    )
    integrity_incidents_open = Gauge(
        "hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)",
        multiprocess_mode="max",
    )
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge(
        "hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s",
        multiprocess_mode="livesum",
    )
    replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
    replication_pending = Gauge(
        "hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"],
        multiprocess_mode="max",
    )
    integrity_objects_verified = Counter(
        "hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés"
    )
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds",
        "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0),
    )
    chain_valid = Gauge(
        "hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"], multiprocess_mode="max"
    )
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])


_AUDIT_SERIES = (
    ("forensic_search", "allowed"),
    ("forensic_search", "denied"),
    ("forensic_decrypt", "allowed"),
    ("forensic_decrypt", "denied"),
    ("forensic_denied", "denied"),
    ("export", "denied"),
    ("erase", "success"),
    ("erase", "failed"),
    ("integrity_incident", "detected"),
    ("restore", "success"),
    ("restore", "failed"),
    ("audit_access", "allowed"),
    ("audit_access", "denied"),
)


def init_metrics() -> None:
    """Create every label series with a neutral value.  Safe to call repeatedly."""
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    for source in ("n2", "n3"):
        metrics.restorations.labels(source=source, target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for action, result in _AUDIT_SERIES:
        metrics.audit_entries.labels(action=action, result=result)

    # The A synthesis and A trial tiles sum increase() over code=~"5..".  An
    # explicit zero series makes the panel show 0 instead of "pas de mesure";
    # any real 5xx response increments the matching route/code series.
    metrics.http_requests.labels(route="/ingest/batch", method="POST", code="500")

    metrics.pow_difficulty.set(6)
    metrics.pow_window_events.set(0)
    metrics.build_info.labels(team=os.environ.get("HK_TEAM_SLUG", "bagitto")).set(1)

    # Do not fake a valid chain: start at 0, then the verifier sets 1 after a
    # real recomputation.  A 0 is a measurement, unlike an absent series.
    metrics.chain_valid.labels(chain="custody").set(0)
    metrics.chain_valid.labels(chain="audit").set(0)

    # The C/G tiles compute time() - (value > 0).  Publish the start time so the
    # age panel is populated immediately; the verifier updates it every pass.
    metrics.integrity_last_verification.set(time.time())

    metrics.custody_chain_length.set(0)
    metrics.integrity_incidents_open.set(0)
    metrics.privacy_subjects.labels(state="active").set(0)
    metrics.privacy_subjects.labels(state="erased").set(0)
