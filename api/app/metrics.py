"""Les métriques Prometheus HK 2026 : 14 obligatoires + 15 de tableau de bord.

Les noms sont contractuels (`KIT/contracts/metrics-*.txt`) : ne jamais les
renommer. Les séries à labels sont initialisées à zéro pour que Grafana affiche
les panneaux dès le démarrage, sans « pas de mesure ».
"""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram

NODES = ("n1", "n2", "n3")
REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


class metrics:  # noqa: N801 - espace de noms, comme dans le socle
    # --- 14 métriques obligatoires -------------------------------------------------
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds",
        "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5),
    )
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
    integrity_last_verification = Gauge(
        "hk_integrity_last_verification_timestamp", "Horodatage Unix de la dernière vérification"
    )
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # --- 15 métriques de tableau de bord ------------------------------------------
    # Alimentées par le socle :
    http_requests = Counter(
        "hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"]
    )
    http_duration = Histogram(
        "hk_http_request_duration_seconds",
        "Durée des requêtes HTTP par route",
        ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0),
    )
    build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")
    # Alimentées par nous :
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
    replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés")
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds",
        "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0),
    )
    chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])
    # Diagnostic interne (facultatif) : où passe le temps d'une réception.
    ingestion_stage = Histogram(
        "hk_ingestion_stage_seconds", "Durée des étapes internes d'ingestion", ["stage"],
        buckets=(0.001, 0.002, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.2, 0.5, 1.0),
    )
    pool_size = Gauge("hk_db_pool_size", "Connexions ouvertes dans le pool asynchrone")
    pool_idle = Gauge("hk_db_pool_idle", "Connexions inactives dans le pool asynchrone")
    ingestion_cpu = Histogram(
        "hk_ingestion_cpu_seconds", "Temps CPU (thread) des étapes d'ingestion", ["stage"],
        buckets=(0.001, 0.002, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.2, 0.5, 1.0),
    )
    replication_put = Histogram(
        "hk_replication_put_seconds", "Durée d'un PUT MinIO", ["node", "kind"],
        buckets=(0.001, 0.002, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.2, 0.5, 1.0),
    )
    replication_put_cpu = Histogram(
        "hk_replication_put_cpu_seconds", "Temps CPU (thread) d'un PUT MinIO", ["node", "kind"],
        buckets=(0.001, 0.002, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.2, 0.5, 1.0),
    )
    replication_stage = Histogram(
        "hk_replication_stage_seconds", "Durée des étapes de réplication", ["stage"],
        buckets=(0.001, 0.002, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.2, 0.5, 1.0),
    )
    replication_stage_cpu = Histogram(
        "hk_replication_stage_cpu_seconds", "Temps CPU des étapes de réplication", ["stage"],
        buckets=(0.001, 0.002, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.2, 0.5, 1.0),
    )


def init_label_sets(team: str) -> None:
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    metrics.pow_window_events.set(0)
    metrics.build_info.labels(team=team).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for stage in ("checks", "keys", "archive", "archive_queue", "archive_run",
                  "db", "db_lock_wait", "db_conn_wait", "db_head", "db_custody",
                  "db_copy", "db_manifest", "db_commit"):
        metrics.ingestion_stage.labels(stage=stage)
    for stage in ("checks", "keys", "archive", "db", "total"):
        metrics.ingestion_cpu.labels(stage=stage)
    for node in NODES:
        for kind in ("object", "manifest"):
            metrics.replication_put.labels(node=node, kind=kind)
            metrics.replication_put_cpu.labels(node=node, kind=kind)
    for stage in ("context", "progress", "total"):
        metrics.replication_stage.labels(stage=stage)
        metrics.replication_stage_cpu.labels(stage=stage)
    for state in ("active", "erased"):
        metrics.privacy_subjects.labels(state=state).set(0)
    for action in (
        "forensic_search", "forensic_decrypt", "export", "erase",
        "integrity_incident", "restore", "integrity_verify", "audit_access",
    ):
        for result in ("allowed", "denied", "success", "failed"):
            metrics.audit_entries.labels(action=action, result=result)
