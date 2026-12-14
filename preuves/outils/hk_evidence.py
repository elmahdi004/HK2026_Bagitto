#!/usr/bin/env python3
"""Boite a outils des preuves HK 2026 pour l'equipe bagitto.

Le script est prevu pour tourner sur le poste qui heberge la pile Docker : il
n'embarque aucun secret, lit `.env` a la racine du rendu et n'ecrit que des
constats (jamais les valeurs sensibles) dans `preuves/resultats/`.

Exemples :
    python preuves/outils/hk_evidence.py corpus
    python preuves/outils/hk_evidence.py part2
    python preuves/outils/hk_evidence.py all

La cle de signature DEV necessaire aux envois de lots est fournie par
`HK_EVIDENCE_KEY` (chemin d'un fichier PEM local, hors rendu).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import random
import re
import secrets
import socket
import statistics
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

try:
    import orjson
except ImportError:  # pragma: no cover - l'image API fournit orjson
    orjson = None


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "preuves" / "resultats"
CORPUS = ROOT / "preuves" / "corpus"
GENESIS = "0" * 64
KIT = Path(os.environ.get("HK_KIT", ROOT.parent / "Phase 1 HK_2026" / "KIT"))
if not KIT.is_dir():
    for candidate in ROOT.parent.glob("*/KIT"):
        if (candidate / "generator-dev" / "hk2026_generator.py").is_file():
            KIT = candidate
            break
GENERATOR = KIT / "generator-dev" / "hk2026_generator.py"


def scrub_paths(value: Any) -> Any:
    """Retire les chemins locaux des constats destines au rendu."""
    if isinstance(value, str):
        text = value.replace(str(ROOT), "<rendu>")
        text = re.sub(r"[A-Za-z]:\\Users\\[^\\\s\"']+", "<local>", text)
        text = re.sub(r"/(?:home|Users)/[^/\s\"']+", "<local>", text)
        return text
    if isinstance(value, list):
        return [scrub_paths(item) for item in value]
    if isinstance(value, tuple):
        return [scrub_paths(item) for item in value]
    if isinstance(value, dict):
        return {key: scrub_paths(item) for key, item in value.items()}
    return value


def host_run(command: list[str], *, timeout: int = 600, cwd: Path | None = None,
             env: dict[str, str] | None = None) -> dict[str, Any]:
    process = subprocess.run(
        command, cwd=cwd or ROOT, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout, env=env,
    )
    return {
        "command": " ".join(command),
        "returncode": process.returncode,
        "stdout": process.stdout.strip(),
        "stderr": process.stderr.strip(),
    }


def official_generate(*, seed: int, count: int, scenario: str, difficulty: int,
                      output: Path, key_path: str) -> dict[str, Any]:
    if not GENERATOR.is_file():
        raise SystemExit("generateur officiel introuvable : definir HK_KIT")
    output.parent.mkdir(parents=True, exist_ok=True)
    result = host_run([
        sys.executable, str(GENERATOR), "generate",
        "--seed", str(seed), "--count", str(count), "--scenario", scenario,
        "--difficulty", str(difficulty), "--created-at", "now",
        "--private-key", key_path, "--output", str(output),
    ], timeout=180)
    if result["returncode"] != 0:
        raise RuntimeError("generateur officiel en echec: " + result["stderr"][:300])
    return json.loads(output.read_text(encoding="utf-8"))


def official_load(*, url: str, rate: int, duration: float, batch_size: int = 500,
                  workers: int = 32, timeout: float = 10.0, difficulty: int = 8,
                  report_path: Path | None = None, key_path: str | None = None) -> dict[str, Any]:
    """Lance ``hk2026_generator.py load`` et renvoie son rapport JSON."""
    if not GENERATOR.is_file():
        raise SystemExit("generateur officiel introuvable : definir HK_KIT")
    key = key_path or os.environ.get("HK_EVIDENCE_KEY", "")
    if not key:
        raise SystemExit("HK_EVIDENCE_KEY absent")
    command = [
        sys.executable, str(GENERATOR), "load",
        "--url", url, "--rate", str(rate), "--duration", str(duration),
        "--batch-size", str(batch_size), "--workers", str(workers),
        "--timeout", str(timeout), "--difficulty", str(difficulty),
        "--private-key", key,
    ]
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        command += ["--report", str(report_path)]
    # La preparation du generateur peut etre longue (900 000 evenements pour
    # 15 000 evts/s pendant 60 s) : on laisse un large delai.
    process = host_run(command, timeout=int(duration * 3 + 900))
    report: dict[str, Any] | None = None
    for candidate in (process["stdout"], (report_path.read_text(encoding="utf-8")
                                          if report_path and report_path.is_file() else "")):
        if not candidate:
            continue
        try:
            report = json.loads(candidate)
            break
        except json.JSONDecodeError:
            continue
    return {
        "command": scrub_paths(process["command"]),
        "returncode": process["returncode"],
        "report": report,
        "stderr_tail": "\n".join(process["stderr"].splitlines()[-5:]),
    }


def write_tmp_batch(batch: dict[str, Any], name: str) -> Path:
    path = CORPUS / name
    path.write_text(json.dumps(batch, ensure_ascii=False), encoding="utf-8")
    return path
EVENT_TYPES = ("normal", "ddos", "brute_force", "sqli", "secret_leak")
SECRET_TEMPLATES = (
    "debug: Authorization: Bearer HKDEV-token-{n}-eyJhbGciOiJIUzI1NiJ9",
    "login failed for admin password=HKDEV-pass-{n}!",
    "upstream error, Cookie: session_id=HKDEV-cookie-{n}; Path=/; HttpOnly",
    "debug: private_key=HKDEV-key-{n}-material",
)
SOURCE_TYPES = ("http", "ssh", "db")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_seconds(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def iso_millis(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def leading_zero_bits(digest: bytes) -> int:
    count = 0
    for byte in digest:
        if byte == 0:
            count += 8
            continue
        return count + 8 - byte.bit_length()
    return count


def pow_digest(challenge: str, payload_hash: str, nonce: int) -> bytes:
    return hashlib.sha256(f"{challenge}:{payload_hash}:{nonce}".encode("utf-8")).digest()


def pow_ok(challenge: str, payload_hash: str, nonce: int, bits: int) -> bool:
    return leading_zero_bits(pow_digest(challenge, payload_hash, nonce)) >= bits


def find_pow(challenge: str, payload_hash: str, bits: int, start: int = 0) -> int:
    nonce = start
    while True:
        if snap_bits(pow_digest(challenge, payload_hash, nonce)) >= bits:
            return nonce
        nonce += 1


def snap_bits(digest: bytes) -> int:
    return leading_zero_bits(digest)


def find_invalid_pow(challenge: str, payload_hash: str, bits: int) -> int:
    nonce = 0
    while snap_bits(pow_digest(challenge, payload_hash, nonce)) >= bits:
        nonce += 1
    return nonce


def public_key_fields(key: ec.EllipticCurvePrivateKey) -> tuple[str, str]:
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode("ascii"), sha256_hex(der)


def load_private_key(path: str | Path) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise SystemExit("HK_EVIDENCE_KEY doit etre une cle ECDSA P-256 PEM")
    return key


def sign_batch(logs: list[dict[str, Any]], key: ec.EllipticCurvePrivateKey, *, batch_id: str,
               created_at: datetime, source_module: str, challenge: str,
               difficulty: int, nonce: int | None = None,
               public_key_b64: str | None = None) -> dict[str, Any]:
    canonical = canonical_json(logs)
    payload_hash = sha256_hex(canonical)
    signature = key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    pub = public_key_b64 or public_key_fields(key)[0]
    if nonce is None:
        nonce = find_pow(challenge, payload_hash, difficulty)
    return {
        "batch_id": batch_id,
        "created_at": iso_seconds(created_at),
        "source_module": source_module,
        "public_key": pub,
        "payload_hash": payload_hash,
        "signature": base64.b64encode(signature).decode("ascii"),
        "pow_challenge": challenge,
        "pow_nonce": nonce,
        "pow_difficulty": difficulty,
        "logs": logs,
    }


def deterministic_uuid(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def _ip(prefix: str, rng: random.Random) -> str:
    import ipaddress
    network = ipaddress.ip_network(prefix)
    return str(network.network_address + rng.randint(1, network.num_addresses - 2))


def make_event(rng: random.Random, index: int, base_time: datetime, scenario: str) -> dict[str, Any]:
    event_type = rng.choices(EVENT_TYPES, weights=(68, 10, 9, 8, 5), k=1)[0] if scenario == "mixed" else scenario
    source_type = rng.choice(SOURCE_TYPES)
    status = rng.choice((200, 201, 204))
    actor = f"user-{rng.randint(1, 40):03d}"
    action = rng.choice(("read_profile", "update_record", "list_items"))
    free_text = "Operation locale terminee"
    if event_type == "ddos":
        source_type, status, action = "http", 429, "GET /api/search"
        free_text = "Rafale de requetes anormale"
    elif event_type == "brute_force":
        source_type, status, action = "ssh", 401, "login_failed"
        free_text = "Echec d'authentification repete"
    elif event_type == "sqli":
        source_type, status, action = "db", 403, "SELECT rejected"
        free_text = "Motif SQL suspect detecte: UNION SELECT"
    elif event_type == "secret_leak":
        source_type, status, action = "http", 500, "debug_output"
        free_text = SECRET_TEMPLATES[index % len(SECRET_TEMPLATES)].format(n=1000 + index)
    return {
        "log_id": deterministic_uuid(rng),
        "timestamp": iso_millis(base_time + timedelta(milliseconds=index * 250)),
        "source_type": source_type,
        "source_node": f"node-{rng.randint(1, 6):02d}",
        "src_ip": _ip("198.51.100.0/24", rng),
        "dst_ip": _ip("203.0.113.0/24", rng),
        "subject_id": f"subject-{rng.randint(1, 80):03d}",
        "actor": actor,
        "action": action,
        "status": status,
        "free_text": free_text,
        "event_type": event_type,
    }


def generate_batch(*, seed: int, count: int, scenario: str, created_at: datetime,
                   difficulty: int, key: ec.EllipticCurvePrivateKey,
                   batch_id: str | None = None, challenge: str | None = None,
                   nonce: int | None = None) -> dict[str, Any]:
    rng = random.Random(seed)
    logs = [make_event(rng, i, created_at, scenario) for i in range(count)]
    chosen_id = batch_id or deterministic_uuid(rng)
    return sign_batch(
        logs, key, batch_id=chosen_id, created_at=created_at,
        source_module="hk2026-generator-dev",
        challenge=challenge or f"hk2026-dev-{seed}-{count}-{scenario}",
        difficulty=difficulty, nonce=nonce,
    )


def fresh_logs(seed: int, count: int, scenario: str, created_at: datetime) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    return [make_event(rng, i, created_at, scenario) for i in range(count)]


def merkle_root(logs: list[dict[str, Any]]) -> str:
    level = [hashlib.sha256(canonical_json(event)).digest() for event in logs]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


def merkle_root_from_leaves(leaves_hex: list[str]) -> str:
    """Recalcule une racine Merkle a partir des feuilles publiees dans le manifeste."""
    level = [bytes.fromhex(leaf) for leaf in leaves_hex]
    if not level:
        raise ValueError("manifeste sans feuille Merkle")
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


def percentile(values: Iterable[float], fraction: float) -> float | None:
    ordered = sorted(float(value) for value in values)
    if not ordered:
        return None
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * fraction
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    weight = position - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def metric_present(text: str, name: str) -> bool:
    """Vrai si la famille Prometheus ``name`` est exposee (histogrammes inclus)."""
    for line in text.splitlines():
        if line.startswith(f"# HELP {name} ") or line.startswith(f"# TYPE {name} "):
            return True
        if line.startswith(f"{name}{{") or line.startswith(f"{name} "):
            return True
        if line.startswith(f"{name}_bucket{{") or line.startswith(f"{name}_count ") \
                or line.startswith(f"{name}_sum "):
            return True
    return False


def verify_merkle_proof(leaf_hex: str, siblings: list[dict[str, str]], root: str) -> bool:
    current = bytes.fromhex(leaf_hex)
    for sibling in siblings:
        other = bytes.fromhex(sibling["hash"])
        current = hashlib.sha256(other + current if sibling["position"] == "left" else current + other).digest()
    return current.hex() == root


def custody_hash(previous: str, batch_id: str, payload_hash: str, merkle: str,
                 created_at: str, source_module: str, nonce: int, difficulty: int) -> str:
    text = ":".join([previous, batch_id, payload_hash, merkle, created_at, source_module,
                     str(nonce), str(difficulty)])
    return sha256_hex(text.encode("utf-8"))


def pseudonym(key: str, value: str, length: int = 16) -> str:
    return hmac.new(key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()[:length]


def read_env() -> dict[str, str]:
    values: dict[str, str] = {}
    path = ROOT / ".env"
    if path.is_file():
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, value = line.split("=", 1)
            values[name.strip()] = value.strip().strip("'\"")
    for name, value in os.environ.items():
        if name.startswith("HK_"):
            values[name] = value
    return values


class Evidence:
    def __init__(self) -> None:
        OUT.mkdir(parents=True, exist_ok=True)
        CORPUS.mkdir(parents=True, exist_ok=True)
        self.env = read_env()
        self.base = f"http://127.0.0.1:{self.env.get('HK_PUBLIC_PORT', '19443')}"
        self.grafana = f"http://127.0.0.1:{self.env.get('HK_GRAFANA_PORT', '19300')}"
        self.jury = self.env.get("HK_JURY_TOKEN", "")
        self.approval_a = self.env.get("HK_APPROVAL_A", "")
        self.approval_b = self.env.get("HK_APPROVAL_B", "")
        self.hmac_key = self.env.get("HK_HMAC_KEY", "")
        self.key_path = os.environ.get("HK_EVIDENCE_KEY", "")
        self.private_key = load_private_key(self.key_path) if self.key_path else None
        self.session = requests.Session()
        self.session.trust_env = False
        self._local = threading.local()
        self.started = utcnow()
        self._probe_ready = False

    # ------------------------------------------------------------------ HTTP
    def request(self, method: str, path: str, *, timeout: float = 60, **kwargs: Any) -> requests.Response:
        return self.session.request(method, self.base + path, timeout=timeout, **kwargs)

    def get_json(self, path: str, *, timeout: float = 30, **kwargs: Any) -> tuple[int, Any, float]:
        started = time.perf_counter()
        response = self.request("GET", path, timeout=timeout, **kwargs)
        elapsed = (time.perf_counter() - started) * 1000
        try:
            body = response.json()
        except ValueError:
            body = response.text[:500]
        return response.status_code, body, elapsed

    def send(self, batch: dict[str, Any], *, timeout: float = 90) -> dict[str, Any]:
        body = json.dumps(batch, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            session.trust_env = False
            self._local.session = session
        started = time.perf_counter()
        try:
            response = session.post(self.base + "/ingest/batch", data=body, timeout=timeout,
                                    headers={"Content-Type": "application/json"})
            elapsed = (time.perf_counter() - started) * 1000
            try:
                parsed = response.json()
            except ValueError:
                parsed = {"text": response.text[:300]}
            return {"status": response.status_code, "body": parsed, "ms": round(elapsed, 2),
                    "batch_id": batch.get("batch_id"), "events": len(batch.get("logs", []))}
        except requests.RequestException as exc:
            return {"status": None, "error": type(exc).__name__, "ms": round((time.perf_counter() - started) * 1000, 2),
                    "batch_id": batch.get("batch_id"), "events": len(batch.get("logs", []))}

    def metrics(self) -> str:
        response = self.request("GET", "/metrics", timeout=30)
        response.raise_for_status()
        return response.text

    # --------------------------------------------------------------- Docker
    def docker(self, *args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
        command = ["docker", "compose", *args]
        return subprocess.run(command, cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout)

    def sql(self, query: str, *, timeout: int = 120) -> str:
        query = query.strip().rstrip(";")
        user = self.env.get("HK_DB_USER", "hk2026")
        db = self.env.get("HK_DB_NAME", "hk2026")
        process = self.docker("exec", "-T", "hot", "psql", "-X", "-q", "-A", "-t",
                              "-v", "ON_ERROR_STOP=1", "-U", user, "-d", db, "-c", query,
                              timeout=timeout)
        if process.returncode != 0:
            raise RuntimeError((process.stderr or process.stdout).strip()[:500])
        return process.stdout.strip()

    def sql_json(self, query: str, *, timeout: int = 120) -> list[dict[str, Any]]:
        query = query.strip().rstrip(";")
        text = self.sql(f"SELECT coalesce(json_agg(q), '[]'::json)::text FROM ({query}) q", timeout=timeout)
        return json.loads(text) if text else []

    def counts(self) -> dict[str, int]:
        rows = self.sql_json("""
            SELECT 'custody' AS name, count(*)::bigint AS value FROM custody
            UNION ALL SELECT 'events', count(*)::bigint FROM events
            UNION ALL SELECT 'rejections', count(*)::bigint FROM rejections
            UNION ALL SELECT 'audit', count(*)::bigint FROM audit_log
            UNION ALL SELECT 'manifests', count(*)::bigint FROM batch_manifests
            UNION ALL SELECT 'storage_objects', count(*)::bigint FROM storage_objects
            UNION ALL SELECT 'incidents', count(*)::bigint FROM integrity_incidents
            UNION ALL SELECT 'subject_keys', count(*)::bigint FROM subject_keys
        """)
        return {row["name"]: int(row["value"]) for row in rows}

    def _ensure_probe(self) -> None:
        if not self._probe_ready:
            self.docker("cp", "preuves/outils/minio_probe.py", "api:/tmp/minio_probe.py", timeout=60)
            self._probe_ready = True

    def probe(self, *args: str, timeout: int = 300) -> dict[str, Any]:
        self._ensure_probe()
        process = self.docker("exec", "-T", "api", "python", "/tmp/minio_probe.py", *args,
                              timeout=timeout)
        if process.returncode != 0:
            raise RuntimeError((process.stderr or process.stdout).strip()[:500])
        output = process.stdout.strip()
        try:
            return json.loads(output)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"sonde MinIO illisible: {output[:300]}") from exc

    def probe_scan(self, patterns: list[str], *, regex: bool = False) -> dict[str, Any]:
        payload = {"patterns": patterns, "regex": regex}
        encoded = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
        return self.probe("scan-b64", encoded, timeout=600 if regex else 300)

    def probe_worm(self) -> dict[str, Any]:
        return self.probe("worm-test", "n2", "n3", timeout=300)

    # ---------------------------------------------------------------- Grafana
    def grafana_get(self, path: str, *, timeout: float = 30) -> requests.Response:
        return self.session.get(self.grafana + path, timeout=timeout)

    def datasources(self) -> dict[str, dict[str, Any]]:
        response = self.grafana_get("/api/datasources")
        response.raise_for_status()
        return {item["uid"]: item for item in response.json()}

    def ds_query(self, datasource: dict[str, Any], target: dict[str, Any],
                 *, seconds: int = 3600, timeout: float = 60) -> dict[str, Any]:
        now = int(time.time() * 1000)
        start_ms = now - seconds * 1000
        query = {k: v for k, v in target.items() if k in {
            "expr", "rawSql", "format", "legendFormat", "instant", "range", "hide",
            "interval", "intervalFactor", "step", "queryType", "timeColumn", "metricColumn"}}
        if "expr" in query:
            # Les panneaux fournis utilisent les macros Grafana : on les remplace
            # par des valeurs fixes pour interroger /api/ds/query directement.
            expr = str(query["expr"])
            expr = expr.replace("$__rate_interval", "2m")
            expr = expr.replace("$__interval", "1m")
            expr = expr.replace("$__range_s", str(seconds))
            expr = expr.replace("$__range", f"{seconds}s")
            query["expr"] = expr
        if "rawSql" in query:
            sql = str(query["rawSql"])
            start_s = start_ms / 1000.0
            end_s = now / 1000.0
            sql = re.sub(
                r"\$__timeFilter\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)",
                lambda match: (f"({match.group(1)} >= to_timestamp({start_s})"
                               f" AND {match.group(1)} <= to_timestamp({end_s}))"),
                sql,
            )
            sql = sql.replace("$__timeFrom()", f"to_timestamp({start_s})")
            sql = sql.replace("$__timeTo()", f"to_timestamp({end_s})")
            query["rawSql"] = sql
        query["refId"] = "A"
        query["datasource"] = {"type": datasource.get("type"), "uid": datasource.get("uid")}
        if "expr" in query:
            query["instant"] = True
            query["range"] = False
            query.setdefault("intervalMs", 1000)
            query.setdefault("maxDataPoints", 100)
        else:
            query["format"] = query.get("format", "table")
            query["instant"] = True
            query["range"] = False
            query.setdefault("intervalMs", 1000)
            query.setdefault("maxDataPoints", 100)
        body = {"queries": [query], "from": str(start_ms), "to": str(now)}
        response = self.session.post(self.grafana + "/api/ds/query", json=body, timeout=timeout)
        if response.status_code != 200:
            return {"ok": False, "http": response.status_code, "error": response.text[:300]}
        payload = response.json()
        result = (payload.get("results") or {}).get("A") or {}
        if result.get("status") != 200:
            return {"ok": False, "http": response.status_code,
                    "error": str(result.get("error") or result)[:300]}
        frames = result.get("frames") or []
        points = 0
        for frame in frames:
            values = ((frame.get("data") or {}).get("values") or [])
            if not values:
                continue
            # Un frame table a une valeur par colonne ; un frame serie a une
            # liste de points par champ.
            first = values[0] if values else []
            points = max(points, len(first) if isinstance(first, list) else 1)
        return {"ok": True, "frames": len(frames), "points": points}

    def dashboard_report(self, path: Path, *, seconds: int = 21600) -> dict[str, Any]:
        data = json.loads(path.read_text(encoding="utf-8"))
        datasources = self.datasources()
        panels: list[dict[str, Any]] = []
        section = ""
        for panel in data.get("panels", []):
            if panel.get("type") == "row":
                section = panel.get("title") or ""
                continue
            if panel.get("type") in {"text", "dashlist", "news"}:
                continue
            for target in panel.get("targets", []) or []:
                if target.get("hide"):
                    continue
                ds_ref = target.get("datasource") or panel.get("datasource") or {}
                uid = ds_ref.get("uid") if isinstance(ds_ref, dict) else None
                if not uid:
                    uid = "hk-prometheus" if "expr" in target else "hk-hot"
                datasource = datasources.get(uid)
                if not datasource:
                    panels.append({"id": panel.get("id"), "title": panel.get("title"),
                                   "section": section, "ok": False,
                                   "error": f"datasource {uid} absent"})
                    continue
                try:
                    result = self.ds_query(datasource, target, seconds=seconds)
                except requests.RequestException as exc:
                    result = {"ok": False, "error": type(exc).__name__}
                result.update({"id": panel.get("id"), "title": panel.get("title"),
                               "section": section,
                               "kind": "expr" if "expr" in target else "sql"})
                panels.append(result)
        simple = [p for p in panels if "lecture simple" in (p.get("section") or "").lower()]
        return {
            "file": str(path.relative_to(ROOT)).replace("\\", "/"),
            "title": data.get("title"),
            "uid": data.get("uid"),
            "panels": panels,
            "sections": sorted({p.get("section") or "" for p in panels}),
            "simple_panels": len(simple),
            "simple_with_data": sum(1 for p in simple if p.get("ok") and p.get("points", 0) > 0),
            "simple_without_data": [{"id": p.get("id"), "title": p.get("title")}
                                    for p in simple if not (p.get("ok") and p.get("points", 0) > 0)],
            "panels_with_data": sum(1 for p in panels if p.get("ok") and p.get("points", 0) > 0),
            "panels_without_data": [{"id": p.get("id"), "title": p.get("title"),
                                      "section": p.get("section")}
                                    for p in panels if not (p.get("ok") and p.get("points", 0) > 0)],
        }

    # ---------------------------------------------------------------- corpus
    def require_key(self) -> ec.EllipticCurvePrivateKey:
        if self.private_key is None:
            raise SystemExit("HK_EVIDENCE_KEY absent : indiquer la cle privee DEV locale")
        return self.private_key

    # ------------------------------------------------------------- Prometheus
    def prom_instant(self, expr: str) -> list[dict[str, Any]]:
        response = self.session.get(
            self.grafana + "/api/datasources/proxy/uid/hk-prometheus/api/v1/query",
            params={"query": expr}, timeout=30,
        )
        response.raise_for_status()
        payload = response.json()
        result = ((payload.get("data") or {}).get("result")) or []
        values: list[dict[str, Any]] = []
        for item in result:
            try:
                values.append({"labels": item.get("metric", {}),
                               "value": float(item.get("value", [None, "NaN"])[1])})
            except (TypeError, ValueError):
                values.append({"labels": item.get("metric", {}), "value": None})
        return values

    def prom_value(self, expr: str, default: float | None = None) -> float | None:
        values = self.prom_instant(expr)
        if not values or values[0]["value"] is None:
            return default
        return float(values[0]["value"])

    def prom_scalar(self, expr: str, default: float = 0.0) -> float:
        value = self.prom_value(expr, default)
        return float(default if value is None else value)

    # ---------------------------------------------------------------- Docker
    def compose_ps(self) -> list[dict[str, Any]]:
        process = self.docker("ps", "-a", "--format", "json", timeout=60)
        if process.returncode != 0:
            raise RuntimeError((process.stderr or process.stdout).strip()[:300])
        services = []
        for line in process.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            labels = {}
            for part in str(item.get("Labels") or "").split(","):
                if "=" in part:
                    key, value = part.split("=", 1)
                    labels[key] = value
            services.append({
                "service": item.get("Service"),
                "state": item.get("State"),
                "health": item.get("Health") or "",
                "role": labels.get("hk2026.role"),
                "image": item.get("Image"),
            })
        return services

    def compose_services(self) -> list[str]:
        process = self.docker("config", "--services", timeout=60)
        if process.returncode != 0:
            raise RuntimeError((process.stderr or process.stdout).strip()[:300])
        return [line.strip() for line in process.stdout.splitlines() if line.strip()]

    def stop_service(self, name: str) -> dict[str, Any]:
        started = time.perf_counter()
        process = self.docker("stop", name, timeout=120)
        return {"ok": process.returncode == 0, "seconds": round(time.perf_counter() - started, 2),
                "stderr": (process.stderr or "").strip()[:300]}

    def start_service(self, name: str) -> dict[str, Any]:
        started = time.perf_counter()
        process = self.docker("start", name, timeout=120)
        return {"ok": process.returncode == 0, "seconds": round(time.perf_counter() - started, 2),
                "stderr": (process.stderr or "").strip()[:300]}

    def psql_text(self, query: str, *, timeout: int = 180) -> str:
        return self.sql(query, timeout=timeout)

    def db_row(self, query: str) -> dict[str, Any] | None:
        rows = self.sql_json(query)
        return rows[0] if rows else None

    def batch_state(self, batch_id: str) -> dict[str, Any]:
        row = self.db_row(
            "SELECT"
            " (SELECT count(*)::bigint FROM custody WHERE batch_id = %s::uuid) AS custody,"
            " (SELECT count(*)::bigint FROM events WHERE batch_id = %s::uuid) AS events,"
            " (SELECT count(*)::bigint FROM batch_manifests WHERE batch_id = %s::uuid) AS manifests,"
            " (SELECT count(*)::bigint FROM storage_objects WHERE batch_id = %s::uuid) AS storage_rows,"
            " (SELECT count(*)::bigint FROM storage_objects WHERE batch_id = %s::uuid AND node = 'n1' AND kind = 'object') AS n1_objects,"
            " (SELECT count(*)::bigint FROM storage_objects WHERE batch_id = %s::uuid AND node = 'n2' AND kind = 'object') AS n2_objects,"
            " (SELECT count(*)::bigint FROM storage_objects WHERE batch_id = %s::uuid AND node = 'n3' AND kind = 'object') AS n3_objects,"
            " (SELECT count(*)::bigint FROM storage_objects WHERE batch_id = %s::uuid AND node IN ('n2','n3') AND kind = 'manifest') AS cold_manifests"
            % ((batch_id,) * 8)
        ) or {}
        return {k: int(v) for k, v in row.items()}

    def custody_row(self, batch_id: str) -> dict[str, Any] | None:
        return self.db_row(
            "SELECT seq, batch_id::text, source_module, created_at, event_count, payload_hash,"
            " merkle_root, previous_hash, current_hash, pow_nonce, pow_difficulty,"
            " integrity_status, coalesce(storage_complete, false) AS storage_complete,"
            " to_char(received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS received_at"
            " FROM custody WHERE batch_id = '%s'::uuid" % batch_id.replace("'", "''")
        )

    def wait_replicated(self, batch_id: str, *, timeout: float = 15.0) -> dict[str, Any]:
        started = time.perf_counter()
        last: dict[str, Any] = {}

        def ready() -> bool:
            nonlocal last
            last = self.batch_state(batch_id)
            row = self.custody_row(batch_id) or {}
            last["storage_complete"] = bool(row.get("storage_complete"))
            return (last.get("n1_objects") == 1 and last.get("n2_objects") == 1
                    and last.get("n3_objects") == 1 and last.get("cold_manifests") == 2
                    and last.get("storage_complete"))

        try:
            wait_for(ready, timeout=timeout, interval=0.15, label=f"replication {batch_id}")
            ok = True
        except TimeoutError:
            ok = False
        last["seconds"] = round(time.perf_counter() - started, 3)
        last["ok"] = ok
        return last

    def minio_compare(self, key: str) -> dict[str, Any]:
        return self.probe("compare", key, timeout=120)

    def minio_head(self, node: str, key: str) -> dict[str, Any]:
        return self.probe("head", node, key, timeout=120)

    def minio_counts(self) -> dict[str, Any]:
        return self.probe("counts", timeout=120)

    def minio_get_bytes(self, node: str, key: str) -> bytes:
        payload = self.probe("get", node, key, timeout=120)
        if not payload.get("ok"):
            raise RuntimeError(str(payload)[:300])
        return base64.b64decode(payload["b64"])

    def minio_exists(self, keys: list[str]) -> dict[str, Any]:
        encoded = base64.b64encode(json.dumps({"keys": keys}).encode("utf-8")).decode("ascii")
        return self.probe("exists-b64", encoded, timeout=120)

    def official_batch(self, *, name: str, seed: int, count: int, scenario: str,
                       difficulty: int = 6) -> dict[str, Any]:
        key_path = os.environ.get("HK_EVIDENCE_KEY", "")
        if not key_path:
            raise SystemExit("HK_EVIDENCE_KEY absent")
        path = CORPUS / name
        batch = official_generate(seed=seed, count=count, scenario=scenario,
                                  difficulty=difficulty, output=path, key_path=key_path)
        return batch

    def new_batch(self, *, seed: int, count: int, scenario: str = "normal",
                  difficulty: int = 6, batch_id: str | None = None,
                  source_module: str = "hk2026-evidence",
                  challenge: str | None = None) -> dict[str, Any]:
        key = self.require_key()
        now = utcnow()
        rng = random.Random(seed)
        logs = [make_event(rng, index, now, scenario) for index in range(count)]
        return sign_batch(
            logs, key, batch_id=batch_id or str(uuid.uuid4()), created_at=now,
            source_module=source_module,
            challenge=challenge or f"hk2026-evidence-{seed}-{uuid.uuid4()}",
            difficulty=difficulty,
        )

    def db_text_scan(self, patterns: list[str]) -> dict[str, Any]:
        tables = ("events", "custody", "rejections", "audit_log", "integrity_incidents",
                  "subject_keys", "batch_manifests", "storage_objects")
        result: dict[str, Any] = {"patterns": patterns, "tables": {}}
        for table in tables:
            fields = []
            for index, pattern in enumerate(patterns):
                literal = pattern.replace("'", "''")
                fields.append(
                    f"count(*) FILTER (WHERE position('{literal}' in txt) > 0) AS p{index}"
                )
            query = (
                "SELECT count(*)::bigint AS rows, " + ", ".join(fields) +
                f" FROM (SELECT to_jsonb(t)::text AS txt FROM {table} t) AS s"
            )
            row = self.db_row(query) or {}
            hits = {}
            for index, pattern in enumerate(patterns):
                hits[pattern] = int(row.get(f"p{index}", 0) or 0)
            result["tables"][table] = {"rows": int(row.get("rows", 0) or 0), "hits": hits}
        result["total_hits"] = sum(
            sum(item["hits"].values()) for item in result["tables"].values()
        )
        return result

    def chain_check(self) -> dict[str, Any]:
        rows = self.sql_json(
            "SELECT seq, batch_id::text AS batch_id, source_module, created_at,"
            " payload_hash, merkle_root, previous_hash, current_hash,"
            " pow_nonce, pow_difficulty FROM custody ORDER BY seq"
        )
        previous = GENESIS
        seen_previous: set[str] = set()
        bad = None
        branches = 0
        for row in rows:
            expected = custody_hash(
                previous, row["batch_id"], row["payload_hash"], row["merkle_root"],
                row["created_at"], row["source_module"],
                int(row["pow_nonce"]), int(row["pow_difficulty"]),
            )
            if row["previous_hash"] != previous or row["current_hash"] != expected:
                bad = {
                    "seq": row["seq"], "batch_id": row["batch_id"],
                    "expected_previous": previous, "found_previous": row["previous_hash"],
                    "expected_current": expected, "found_current": row["current_hash"],
                }
                break
            if row["previous_hash"] in seen_previous:
                branches += 1
            seen_previous.add(row["previous_hash"])
            previous = row["current_hash"]
        return {
            "count": len(rows), "valid": bad is None, "first_bad": bad,
            "branches": branches, "genesis": rows[0]["previous_hash"] == GENESIS if rows else True,
            "last_hash": previous,
        }

    def audit_check(self) -> dict[str, Any]:
        rows = self.sql_json(
            "SELECT seq,"
            " to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS at_text,"
            " action, role, case_id, reason, result, details, previous_hash, current_hash"
            " FROM audit_log ORDER BY seq"
        )
        previous = GENESIS
        bad = None
        for row in rows:
            payload = {
                "action": row["action"],
                "at": row["at_text"],
                "case_id": row["case_id"],
                "details": row["details"] if isinstance(row["details"], dict) else {},
                "reason": row["reason"],
                "result": row["result"],
                "role": row["role"],
            }
            expected = sha256_hex(previous.encode("utf-8") + canonical_json(payload))
            if row["previous_hash"] != previous or row["current_hash"] != expected:
                bad = {"seq": row["seq"], "expected_previous": previous,
                       "found_previous": row["previous_hash"],
                       "expected_current": expected, "found_current": row["current_hash"]}
                break
            previous = row["current_hash"]
        return {"count": len(rows), "valid": bad is None, "first_bad": bad,
                "last_hash": previous}

    def audit_seq(self) -> int:
        row = self.db_row("SELECT coalesce(max(seq), 0)::bigint AS value FROM audit_log") or {}
        return int(row.get("value", 0) or 0)

    def audit_find(self, *, action: str | None = None, result: str | None = None,
                   failure: str | None = None, since_seq: int = 0,
                   limit: int = 20) -> list[dict[str, Any]]:
        clauses = [f"seq > {int(since_seq)}"]
        if action:
            clauses.append("action = '%s'" % action.replace("'", "''"))
        if result:
            clauses.append("result = '%s'" % result.replace("'", "''"))
        if failure:
            clauses.append("details->>'failure' = '%s'" % failure.replace("'", "''"))
        return self.sql_json(
            "SELECT seq, action, result, role, case_id, reason, details,"
            " previous_hash, current_hash FROM audit_log WHERE " + " AND ".join(clauses) +
            f" ORDER BY seq DESC LIMIT {int(limit)}"
        )

    def forensics(self, query: str, *, headers: dict[str, str] | None = None,
                  page_size: int = 50, timeout: float = 30) -> dict[str, Any]:
        status, body, ms = self.get_json(
            "/forensics/search", params={"q": query, "page_size": page_size},
            headers=headers or {}, timeout=timeout,
        )
        return {"status": status, "body": body, "ms": round(ms, 2)}

    def erase(self, subject_id: str, *, token: str | None = None,
              approval_a: str | None = None, approval_b: str | None = None) -> dict[str, Any]:
        headers: dict[str, str] = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if approval_a:
            headers["X-HK-Approval-A"] = approval_a
        if approval_b:
            headers["X-HK-Approval-B"] = approval_b
        status, body, ms = self.get_json(f"/privacy/erase/{subject_id}", headers=headers,
                                         timeout=30)
        return {"status": status, "body": body, "ms": round(ms, 2)}

    def audit_access(self, params: dict[str, Any], *, role: str = "investigator",
                     timeout: float = 30) -> dict[str, Any]:
        status, body, ms = self.get_json("/audit/access", params=params,
                                         headers={"X-HK-Role": role}, timeout=timeout)
        return {"status": status, "body": body, "ms": round(ms, 2)}

    def jury_dashboards(self) -> list[dict[str, Any]]:
        return [self.dashboard_report(path)
                for path in sorted((ROOT / "monitoring" / "grafana" / "jury").glob("*.json"))]

    def war_room(self) -> dict[str, Any]:
        return self.dashboard_report(
            ROOT / "monitoring" / "grafana" / "dashboards" / "war-room.json"
        )

    def dashboard_summary(self, report: dict[str, Any]) -> dict[str, Any]:
        return {
            "file": report.get("file"),
            "title": report.get("title"),
            "panels_with_data": report.get("panels_with_data"),
            "panels_without_data": report.get("panels_without_data"),
            "simple_panels": report.get("simple_panels"),
            "simple_with_data": report.get("simple_with_data"),
            "simple_without_data": report.get("simple_without_data"),
        }

    def wait_healthy(self, *, timeout: float = 300) -> dict[str, Any]:
        def check() -> dict[str, Any] | None:
            try:
                status, body, ms = self.get_json("/health", timeout=10)
            except requests.RequestException:
                return None
            if status == 200 and isinstance(body, dict) and body.get("status") == "healthy":
                return {"status": status, "body": body, "ms": ms}
            return None

        try:
            return wait_for(check, timeout=timeout, interval=1.0, label="health")
        except TimeoutError:
            status, body, ms = self.get_json("/health", timeout=10)
            return {"status": status, "body": body, "ms": ms}

    def refresh_corpus(self) -> dict[str, Any]:
        key = self.require_key()
        now = utcnow().replace(microsecond=0)
        cases: list[dict[str, Any]] = []

        def write_case(name: str, batch: dict[str, Any], expected_http: int, expected: str,
                       note: str = "") -> None:
            path = CORPUS / name
            path.write_text(json.dumps(batch, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            cases.append({"file": name, "batch_id": batch["batch_id"],
                          "events": len(batch["logs"]), "expected_http": expected_http,
                          "expected": expected, "note": note})

        normal = generate_batch(seed=100, count=10, scenario="normal", created_at=now,
                                difficulty=6, key=key, batch_id=str(uuid.uuid4()))
        write_case("01-normal-batch.json", normal, 202, "accepted")
        mixed = generate_batch(seed=200, count=25, scenario="mixed", created_at=now,
                               difficulty=6, key=key, batch_id=str(uuid.uuid4()))
        write_case("02-mixed-security-batch.json", mixed, 202, "accepted_and_classified")
        leak = generate_batch(seed=300, count=8, scenario="secret_leak", created_at=now,
                              difficulty=6, key=key, batch_id=str(uuid.uuid4()))
        write_case("03-secret-leak-batch.json", leak, 202, "accepted_after_redaction")

        bad_sig = generate_batch(seed=100, count=10, scenario="normal", created_at=now,
                                 difficulty=6, key=key, batch_id=str(uuid.uuid4()))
        raw = bytearray(base64.b64decode(bad_sig["signature"]))
        raw[-1] ^= 0x01
        bad_sig["signature"] = base64.b64encode(bytes(raw)).decode("ascii")
        write_case("04-invalid-signature-batch.json", bad_sig, 403, "rejected_before_storage")

        replay = generate_batch(seed=400, count=6, scenario="normal", created_at=now,
                                difficulty=6, key=key, batch_id=str(uuid.uuid4()))
        write_case("05-replay-first.json", replay, 202, "accepted_once")
        write_case("06-replay-copy.json", json.loads(json.dumps(replay)), 409, "rejected_as_replay",
                   "copie exacte du lot precedent")

        low_pow = generate_batch(seed=500, count=6, scenario="ddos", created_at=now,
                                 difficulty=8, key=key, batch_id=str(uuid.uuid4()))
        low_pow["pow_nonce"] = find_invalid_pow(low_pow["pow_challenge"],
                                                low_pow["payload_hash"], 6)
        write_case("07-insufficient-pow-batch.json", low_pow, 429, "rejected_before_storage")

        future = generate_batch(seed=600, count=5, scenario="normal",
                                created_at=now + timedelta(seconds=300), difficulty=6, key=key,
                                batch_id=str(uuid.uuid4()))
        write_case("08-clock-skew-future.json", future, 422, "rejected_before_storage")
        past = generate_batch(seed=601, count=5, scenario="normal",
                              created_at=now - timedelta(seconds=300), difficulty=6, key=key,
                              batch_id=str(uuid.uuid4()))
        write_case("09-clock-skew-past.json", past, 422, "rejected_before_storage")

        # Lot multi-defauts : structure invalide + PoW faux + hash faux.
        multi = {
            "batch_id": str(uuid.uuid4()), "created_at": iso_seconds(now),
            "source_module": "hk2026-evidence", "public_key": normal["public_key"],
            "payload_hash": "0" * 64, "signature": normal["signature"],
            "pow_challenge": "multi-defect", "pow_nonce": 0, "pow_difficulty": 6,
            "logs": [],
        }
        write_case("10-multi-defect-structure.json", multi, 422, "structure_first")

        other_key = ec.generate_private_key(ec.SECP256R1())
        logs11 = fresh_logs(701, 6, "normal", now)
        multi_pow = sign_batch(logs11, other_key, batch_id=str(uuid.uuid4()), created_at=now,
                               source_module="hk2026-evidence", challenge="multi-pow-hash-key",
                               difficulty=6)
        multi_pow["payload_hash"] = "0" * 64
        multi_pow["pow_nonce"] = find_invalid_pow(multi_pow["pow_challenge"],
                                                  multi_pow["payload_hash"], 6)
        write_case("11-multi-defect-pow-hash-key.json", multi_pow, 429, "pow_first")

        logs12 = fresh_logs(702, 6, "normal", now)
        multi_hash = sign_batch(logs12, other_key, batch_id=str(uuid.uuid4()), created_at=now,
                                source_module="hk2026-evidence", challenge="multi-hash-key-signature",
                                difficulty=6)
        multi_hash["payload_hash"] = "f" * 64
        multi_hash["pow_nonce"] = find_pow(multi_hash["pow_challenge"],
                                           multi_hash["payload_hash"], 6)
        # Signature de bonne longueur (88 caracteres base64) mais qui ne
        # correspond a aucune cle : la structure passe, le hash echoue avant.
        multi_hash["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
        write_case("12-multi-defect-hash-key-signature.json", multi_hash, 422, "hash_first")

        logs13 = fresh_logs(703, 6, "normal", now)
        other = sign_batch(logs13, other_key, batch_id=str(uuid.uuid4()), created_at=now,
                           source_module="hk2026-evidence", challenge="other-key-batch",
                           difficulty=6)
        write_case("13-other-key-batch.json", other, 403, "key_first")

        manifest = {
            "warning": "Corpus regenere a l'execution des preuves avec la cle DEV locale.",
            "public_key_role": "DEV only; the jury uses another trusted fingerprint",
            "generated_at": iso_seconds(now),
            "cases": cases,
        }
        (CORPUS / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                                              encoding="utf-8")
        return {"generated_at": iso_seconds(now), "cases": cases}


# --------------------------------------------------------------------- Partie 1
def part1(ev: Evidence) -> dict[str, Any]:
    result: dict[str, Any] = {"part": 1, "generated_at": iso_seconds(utcnow())}
    services = ev.compose_ps()
    configured = ev.compose_services()
    running = [item for item in services if item.get("state") == "running"]
    exited = [item for item in services if item.get("state") == "exited"]
    roles: dict[str, list[str]] = {}
    for item in services:
        if item.get("role"):
            roles.setdefault(item["role"], []).append(item["service"])
    result["services"] = {
        "configured": len(configured), "configured_names": sorted(configured),
        "observed": len(services), "running": len(running), "exited": len(exited),
        "exited_services": [item.get("service") for item in exited],
        "roles": {key: sorted(value) for key, value in sorted(roles.items())},
        "details": services,
    }
    status, body, ms = ev.get_json("/health", timeout=30)
    result["health"] = {"http": status, "ms": round(ms, 2), "body": body}
    try:
        home = ev.grafana_get("/")
        health = ev.grafana_get("/api/health")
        search = ev.grafana_get("/api/search?type=dash-db&limit=100")
        dashboards = search.json() if search.status_code == 200 else []
        home_env = ev.docker("exec", "-T", "grafana", "printenv",
                             "GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH", timeout=30)
        result["grafana"] = {
            "home_http": home.status_code,
            "health_http": health.status_code,
            "health_body": health.json() if health.status_code == 200 else health.text[:300],
            "dashboards": [
                {"uid": item.get("uid"), "title": item.get("title"), "folder": item.get("folderTitle")}
                for item in dashboards
            ],
            "home_dashboard_env": (home_env.stdout or "").strip(),
            "anonymous_ok": home.status_code == 200 and search.status_code == 200,
        }
    except requests.RequestException as exc:
        result["grafana"] = {"error": type(exc).__name__}
    pytest_env = os.environ.copy()
    pytest_env["HK_KIT_VECTORS"] = str(KIT / "test-vectors")
    pytest_run = host_run([sys.executable, "-m", "pytest", "-q", "api/tests"],
                          timeout=300, env=pytest_env)
    result["pytest"] = {
        "returncode": pytest_run["returncode"],
        "tail": "\n".join((pytest_run["stdout"] + "\n" + pytest_run["stderr"]).strip().splitlines()[-8:]),
    }
    try:
        batch = ev.official_batch(name="part1-official-batch.json", seed=random.SystemRandom().randint(1000, 999999),
                                  count=25, scenario="mixed", difficulty=6)
        sent = ev.send(batch)
        state = ev.wait_replicated(batch["batch_id"], timeout=20)
        result["generator_batch"] = {
            "file": "preuves/corpus/part1-official-batch.json",
            "batch_id": batch["batch_id"], "events": len(batch["logs"]),
            "status": sent["status"], "client_ms": sent["ms"], "response": sent.get("body"),
            "state": state,
        }
    except Exception as exc:  # noqa: BLE001 - constat, pas de masquage
        result["generator_batch"] = {"error": type(exc).__name__, "message": str(exc)[:300]}
    readme = (ROOT / "README.md").read_text(encoding="utf-8") if (ROOT / "README.md").is_file() else ""
    result["reset"] = {
        "down_documented": "docker compose down -v" in readme,
        "up_documented": "docker compose up -d --pull never" in readme,
        "commands": ["docker compose down -v --remove-orphans", "docker compose up -d --pull never"],
    }
    result["checks"] = {
        "twelve_services": len(configured) == 12,
        "eleven_running_one_exit": len(running) == 11 and len(exited) == 1,
        "five_required_roles": all(role in roles for role in
                                   ("gateway", "hot", "warm-n1", "cold-n2", "cold-n3")),
        "health_healthy": status == 200 and isinstance(body, dict) and body.get("status") == "healthy",
        "health_has_four_dependencies": isinstance(body, dict)
        and all(node in (body.get("dependencies") or {}) for node in ("hot", "n1", "n2", "n3")),
        "grafana_anonymous": result.get("grafana", {}).get("anonymous_ok") is True,
        "synthesis_present": any(item.get("uid") == "hk2026-jury-synthese"
                                 for item in result.get("grafana", {}).get("dashboards", [])),
        "six_evidence_dashboards": all(
            any(item.get("uid") == f"hk2026-jury-{letter}"
                for item in result.get("grafana", {}).get("dashboards", []))
            for letter in ("a", "b", "c", "d", "f", "g")
        ),
        "pytest": pytest_run["returncode"] == 0,
        "generator_accepted": result.get("generator_batch", {}).get("status") == 202,
        "reset_documented": result["reset"]["down_documented"] and result["reset"]["up_documented"],
    }
    return result


# --------------------------------------------------------------------- Partie 2
def _rejection_rows(ev: Evidence, batch_id: str) -> list[dict[str, Any]]:
    return ev.sql_json(
        "SELECT cause, http_code FROM rejections WHERE batch_id = '%s' ORDER BY id"
        % batch_id.replace("'", "''")
    )


def _case_expectation(name: str) -> tuple[int, str]:
    mapping = {
        "04-invalid-signature-batch.json": (403, "signature"),
        "06-replay-copy.json": (409, "replay"),
        "07-insufficient-pow-batch.json": (429, "pow"),
        "08-clock-skew-future.json": (422, "clock"),
        "09-clock-skew-past.json": (422, "clock"),
        "10-multi-defect-structure.json": (422, "structure"),
        "11-multi-defect-pow-hash-key.json": (429, "pow"),
        "12-multi-defect-hash-key-signature.json": (422, "hash"),
        "13-other-key-batch.json": (403, "key"),
    }
    return mapping[name]


def part2(ev: Evidence) -> dict[str, Any]:
    result: dict[str, Any] = {"part": 2, "generated_at": iso_seconds(utcnow())}
    corpus = ev.refresh_corpus()
    result["corpus"] = corpus
    files = {item["file"]: item for item in corpus["cases"]}
    accepted: list[dict[str, Any]] = []
    refusals: list[dict[str, Any]] = []

    def load_case(name: str) -> dict[str, Any]:
        return json.loads((CORPUS / name).read_text(encoding="utf-8"))

    def save_case(name: str, batch: dict[str, Any]) -> None:
        (CORPUS / name).write_text(json.dumps(batch, ensure_ascii=False, indent=2) + "\n",
                                   encoding="utf-8")

    def accept(name: str) -> dict[str, Any]:
        batch = load_case(name)
        batch["created_at"] = iso_seconds(utcnow().replace(microsecond=0))
        save_case(name, batch)
        sent = ev.send(batch)
        state = ev.wait_replicated(batch["batch_id"], timeout=20) if sent["status"] == 202 else {}
        entry = {"file": name, "batch_id": batch["batch_id"], "events": len(batch["logs"]),
                 "status": sent["status"], "client_ms": sent["ms"], "state": state}
        accepted.append(entry)
        return entry

    def refuse(name: str) -> dict[str, Any]:
        batch = load_case(name)
        now = utcnow().replace(microsecond=0)
        if name == "08-clock-skew-future.json":
            batch["created_at"] = iso_seconds(now + timedelta(seconds=300))
        elif name == "09-clock-skew-past.json":
            batch["created_at"] = iso_seconds(now - timedelta(seconds=300))
        else:
            # `created_at` n'est pas signe : le rafraichir est licite et evite
            # qu'un rejeu teste la fraicheur avant l'unicite du batch_id.
            batch["created_at"] = iso_seconds(now)
        save_case(name, batch)
        expected_http, expected_cause = _case_expectation(name)
        before = ev.counts()
        sent = ev.send(batch)
        after = ev.counts()
        rows = _rejection_rows(ev, batch["batch_id"])
        storage_rows = ev.db_row(
            "SELECT count(*)::bigint AS value FROM storage_objects WHERE batch_id = '%s'::uuid"
            % batch["batch_id"]
        ) or {}
        minio = ev.minio_exists([
            f"batches/{batch['batch_id']}.json",
            f"manifests/{batch['batch_id']}.json",
        ])
        unchanged = all(before.get(key) == after.get(key) for key in
                        ("custody", "events", "manifests"))
        entry = {
            "file": name, "batch_id": batch["batch_id"], "events": len(batch["logs"]),
            "expected_http": expected_http, "expected_cause": expected_cause,
            "status": sent["status"], "body": sent.get("body"), "client_ms": sent["ms"],
            "before": before, "after": after,
            "rejections": rows, "storage_rows": int(storage_rows.get("value", 0) or 0),
            "minio": minio,
            "unchanged": unchanged,
            "one_rejection": len(rows) == 1,
            "ok": (sent["status"] == expected_http and len(rows) == 1
                   and rows[0].get("cause") == expected_cause
                   and int(storage_rows.get("value", 0) or 0) == 0),
        }
        if name == "06-replay-copy.json":
            entry["ok"] = (sent["status"] == 409 and len(rows) == 1
                           and rows[0].get("cause") == "replay"
                           and unchanged)
        else:
            entry["ok"] = entry["ok"] and unchanged
        refusals.append(entry)
        return entry

    result["accepted"] = [accept(name) for name in (
        "01-normal-batch.json", "02-mixed-security-batch.json", "03-secret-leak-batch.json",
        "05-replay-first.json",
    )]
    result["refusals"] = [refuse(name) for name in (
        "04-invalid-signature-batch.json", "06-replay-copy.json",
        "07-insufficient-pow-batch.json", "08-clock-skew-future.json",
        "09-clock-skew-past.json", "10-multi-defect-structure.json",
        "11-multi-defect-pow-hash-key.json", "12-multi-defect-hash-key-signature.json",
        "13-other-key-batch.json",
    )]

    # Vérifie que le lot de fuite a bien été masqué avant stockage.
    leak = next((item for item in accepted if item["file"] == "03-secret-leak-batch.json"), None)
    redaction = {}
    if leak:
        rows = ev.sql_json(
            "SELECT count(*) FILTER (WHERE content_masked LIKE '%%[REDACTED:%%') AS redacted,"
            " count(*) AS total FROM events WHERE batch_id = '%s'::uuid" % leak["batch_id"]
        )
        redaction = rows[0] if rows else {}
    result["redaction"] = redaction

    metrics_before = ev.metrics()
    burst_batches = []
    for index in range(120):
        burst_batches.append({
            "batch_id": str(uuid.uuid4()), "created_at": iso_seconds(utcnow()),
            "source_module": f"hk2026-evidence-pow-burst-{index}",
            "public_key": "", "payload_hash": "", "signature": "",
            "pow_challenge": "burst", "pow_nonce": 0, "pow_difficulty": 6,
            "logs": [{} for _ in range(500)],
        })
    valid8 = ev.new_batch(seed=880001, count=20, scenario="normal", difficulty=8,
                          source_module="hk2026-evidence-pow-valid8")
    samples: list[dict[str, Any]] = []
    stop_poll = threading.Event()

    def poll_difficulty() -> None:
        session = requests.Session()
        session.trust_env = False
        while not stop_poll.is_set():
            try:
                text = session.get(ev.base + "/metrics", timeout=5).text
                samples.append({
                    "t": round(time.monotonic() - burst_t0, 3),
                    "difficulty": parse_counter(text, "hk_pow_difficulty"),
                    "window": parse_counter(text, "hk_pow_window_events"),
                })
            except requests.RequestException:
                pass
            time.sleep(0.02)

    burst_t0 = time.monotonic()
    poller = threading.Thread(target=poll_difficulty, daemon=True)
    poller.start()
    with ThreadPoolExecutor(max_workers=120) as pool:
        futures = [pool.submit(ev.send, batch, timeout=60) for batch in burst_batches]
        rise_deadline = time.monotonic() + 4.0
        rise_observed = False
        while time.monotonic() < rise_deadline:
            if any(item["difficulty"] >= 8 for item in samples):
                rise_observed = True
                break
            time.sleep(0.02)
        valid_sent = ev.send(valid8, timeout=60)
        burst_results = [future.result() for future in futures]
    # La fenetre PoW se vide apres le pic : on laisse le poller observer le
    # retour a 6 bits (jusqu'a 8 s apres la premiere montee) avant d'arreter.
    decay_deadline = time.monotonic() + 8.0
    while time.monotonic() < decay_deadline:
        first8_candidate = next((item for item in samples if item["difficulty"] >= 8), None)
        decay_candidate = next((item for item in samples if first8_candidate is not None
                                and item["t"] > first8_candidate["t"]
                                and item["difficulty"] == 6), None)
        if decay_candidate is not None:
            break
        time.sleep(0.05)
    time.sleep(0.1)
    stop_poll.set()
    poller.join(timeout=5)
    peak = max((item["window"] for item in samples), default=0)
    first8 = next((item for item in samples if item["difficulty"] >= 8), None)
    decay = next((item for item in samples if first8 is not None
                  and item["t"] > first8["t"] and item["difficulty"] == 6), None)
    metrics_after = ev.metrics()
    result["pow"] = {
        "rise_observed": rise_observed,
        "rise_after_s": first8["t"] if first8 else None,
        "peak_window_events": peak,
        "decay_after_s": decay["t"] if decay else None,
        "decay_from_peak_s": round(decay["t"] - first8["t"], 3) if decay and first8 else None,
        "valid_8bit": valid_sent,
        "burst_statuses": {str(code): sum(1 for item in burst_results if item["status"] == code)
                           for code in sorted({item["status"] for item in burst_results})},
        "burst_count": len(burst_results),
        "samples_tail": samples[-5:],
    }
    delta_names = {
        "logs_received": "hk_logs_received_total",
        "logs_accepted": "hk_logs_accepted_total",
        "batches_accepted": "hk_batches_total",
        "pow_validations_accepted": "hk_pow_validations_total",
    }
    deltas = {}
    for key, name in delta_names.items():
        if key == "batches_accepted":
            before_value = parse_counter(metrics_before, name, {"result": "accepted"})
            after_value = parse_counter(metrics_after, name, {"result": "accepted"})
        elif key == "pow_validations_accepted":
            before_value = parse_counter(metrics_before, name, {"result": "accepted"})
            after_value = parse_counter(metrics_after, name, {"result": "accepted"})
        else:
            before_value = parse_counter(metrics_before, name)
            after_value = parse_counter(metrics_after, name)
        deltas[key] = round(after_value - before_value, 3)
    deltas["ingestion_samples"] = round(
        parse_counter(metrics_after, "hk_ingestion_seconds_count")
        - parse_counter(metrics_before, "hk_ingestion_seconds_count"), 3
    )
    deltas["rejections"] = {
        cause: round(parse_counter(metrics_after, "hk_rejections_total", {"cause": cause})
                     - parse_counter(metrics_before, "hk_rejections_total", {"cause": cause}), 3)
        for cause in ("structure", "pow", "hash", "key", "signature", "clock", "replay")
    }
    result["metrics_delta"] = deltas
    time.sleep(6)
    result["dashboards"] = {
        letter: ev.dashboard_summary(ev.dashboard_report(
            ROOT / "monitoring" / "grafana" / "jury" / (
                f"{letter}-" + {
                    "A": "charge-normale", "B": "mur-ddos", "D": "homme-du-milieu",
                }[letter] + ".json"
            )
        ))
        for letter in ("A", "B", "D")
    }
    result["checks"] = {
        "valid_accepted": all(item["status"] == 202 for item in result["accepted"]),
        "all_refusals_as_expected": all(item["ok"] for item in refusals),
        "pow_rise_under_2s": bool(first8 and first8["t"] <= 2.0),
        "pow_decay_seen": decay is not None,
        "valid_8bit_accepted": valid_sent["status"] == 202,
        "metrics_moved": deltas["logs_received"] > 0 and deltas["logs_accepted"] > 0
        and deltas["ingestion_samples"] > 0,
        "dashboards_simple_complete": all(
            not item["simple_without_data"] for item in result["dashboards"].values()
        ),
    }
    return result


# --------------------------------------------------------------------- Partie 3
PART3_PATTERNS = ("198.51.100.", "203.0.113.", "subject-", "user-", "HKDEV-")
PART3_REGEX = (r"198\.51\.100\.", r"203\.0\.113\.", r"subject-[0-9]",
               r"user-[0-9]", r"HKDEV-")


def _zone_stats(report: dict[str, Any], prefix: str) -> dict[str, Any]:
    panels = [item for item in report.get("panels", [])
              if str(item.get("section") or "").startswith(prefix)]
    return {
        "prefix": prefix,
        "panels": len(panels),
        "with_data": sum(1 for item in panels if item.get("ok") and item.get("points", 0) > 0),
        "without_data": [{"id": item.get("id"), "title": item.get("title")}
                         for item in panels
                         if not (item.get("ok") and item.get("points", 0) > 0)],
    }


def _send_timed(ev: Evidence, *, seed: int, count: int, scenario: str = "mixed",
                difficulty: int = 8) -> dict[str, Any]:
    batch = ev.new_batch(seed=seed, count=count, scenario=scenario, difficulty=difficulty)
    sent = ev.send(batch, timeout=90)
    state = ev.wait_replicated(batch["batch_id"], timeout=20) if sent["status"] == 202 else {}
    return {
        "file": "preuves/corpus/runtime-batch.json",
        "batch_id": batch["batch_id"], "events": count,
        "status": sent["status"], "client_ms": sent["ms"],
        "replication": state,
        "total_seconds": round(sent["ms"] / 1000.0 + float(state.get("seconds", 0.0)), 3),
    }


def part3(ev: Evidence) -> dict[str, Any]:
    result: dict[str, Any] = {"part": 3, "generated_at": iso_seconds(utcnow())}

    # Attendre la fin d'un éventuel retard de réplication avant de chronométrer.
    try:
        wait_for(lambda: (ev.db_row(
            "SELECT count(*)::bigint AS value FROM custody WHERE NOT storage_complete"
        ) or {}).get("value", 0) == 0, timeout=30, interval=0.5, label="backlog replication")
    except TimeoutError:
        pass

    timed = [_send_timed(ev, seed=3000 + index, count=100, scenario="mixed")
             for index in range(3)]
    result["storage_timing"] = timed
    result["storage_timing_ok"] = all(item["status"] == 202
                                      and item["replication"].get("ok")
                                      and item["total_seconds"] < 5.0
                                      for item in timed)

    chosen = next((item for item in timed if item["status"] == 202), None)
    merkle_report: dict[str, Any] = {}
    if chosen:
        batch_id = chosen["batch_id"]
        manifest_row = ev.db_row(
            "SELECT merkle_root, payload_hash, object_sha256,"
            " convert_from(manifest_bytes, 'UTF8') AS manifest_text"
            " FROM batch_manifests WHERE batch_id = '%s'::uuid" % batch_id
        ) or {}
        custody = ev.custody_row(batch_id) or {}
        manifest = json.loads(manifest_row.get("manifest_text") or "{}")
        leaves = manifest.get("merkle_leaves") or []
        recomputed_merkle = merkle_root_from_leaves(leaves) if leaves else None
        recomputed_hash = None
        if custody:
            recomputed_hash = custody_hash(
                custody["previous_hash"], custody["batch_id"], custody["payload_hash"],
                custody["merkle_root"], custody["created_at"], custody["source_module"],
                int(custody["pow_nonce"]), int(custody["pow_difficulty"]),
            )
        key = f"batches/{batch_id}.json"
        object_bytes = ev.minio_get_bytes("n1", key)
        object_sha = sha256_hex(object_bytes)
        compare = ev.minio_compare(key)
        node_hashes = {node: (item.get("sha256") if item.get("exists") else None)
                       for node, item in (compare.get("nodes") or {}).items()}
        merkle_report = {
            "batch_id": batch_id,
            "manifest_merkle_root": manifest_row.get("merkle_root"),
            "custody_merkle_root": custody.get("merkle_root"),
            "recomputed_merkle_root": recomputed_merkle,
            "merkle_ok": bool(recomputed_merkle and recomputed_merkle == manifest_row.get("merkle_root")
                              and recomputed_merkle == custody.get("merkle_root")),
            "leaf_count": len(leaves),
            "expected_object_sha256": manifest_row.get("object_sha256"),
            "n1_object_sha256": object_sha,
            "object_ok": object_sha == manifest_row.get("object_sha256"),
            "node_hashes": node_hashes,
            "nodes_identical": all(value == manifest_row.get("object_sha256")
                                   for value in node_hashes.values())
                                  and len(node_hashes) == 3,
            "stored_current_hash": custody.get("current_hash"),
            "recomputed_current_hash": recomputed_hash,
            "current_hash_ok": bool(recomputed_hash and recomputed_hash == custody.get("current_hash")),
            "previous_hash": custody.get("previous_hash"),
        }
    result["merkle_and_chain"] = merkle_report

    parallel = [ev.new_batch(seed=310000 + index, count=20, scenario="normal",
                             difficulty=8)
                for index in range(100)]
    with ThreadPoolExecutor(max_workers=50) as pool:
        parallel_results = list(pool.map(lambda batch: ev.send(batch, timeout=90), parallel))
    parallel_status = {str(code): sum(1 for item in parallel_results if item["status"] == code)
                       for code in sorted({item["status"] for item in parallel_results})}
    try:
        wait_for(lambda: (ev.db_row(
            "SELECT count(*)::bigint AS value FROM custody WHERE batch_id = ANY(ARRAY[%s]::uuid[])"
            % ",".join("'%s'" % item["batch_id"] for item in parallel)
        ) or {}).get("value", 0) == len(parallel),
            timeout=90, interval=0.5, label="custody parallel")
    except TimeoutError:
        pass
    chain = ev.chain_check()
    result["parallel"] = {
        "sent": len(parallel), "status_counts": parallel_status,
        "chain": chain, "no_branch": chain["valid"] and chain["branches"] == 0,
    }

    db_scan = ev.db_text_scan(list(PART3_PATTERNS))
    minio_scan = ev.probe_scan(list(PART3_REGEX), regex=True)
    logs_process = ev.docker("logs", "--no-color", "--since", "2h", timeout=180)
    logs_text = (logs_process.stdout or "") + "\n" + (logs_process.stderr or "")
    logs_hits = {pattern: len(re.findall(pattern, logs_text, re.IGNORECASE))
                 for pattern in PART3_REGEX}
    result["privacy_scan"] = {
        "database": db_scan,
        "minio": minio_scan,
        "compose_logs": {
            "returncode": logs_process.returncode,
            "lines": len(logs_text.splitlines()),
            "hits": logs_hits,
            "total_hits": sum(logs_hits.values()),
        },
        "db_clean": db_scan.get("total_hits", 0) == 0,
        "minio_clean": minio_scan.get("total_hits", 0) == 0,
        "logs_clean": sum(logs_hits.values()) == 0,
    }

    # WORM : la version verrouillée d'un objet réel ne doit pas être supprimable.
    worm_real: list[dict[str, Any]] = []
    deletion_target = chosen["batch_id"] if chosen else None
    if deletion_target:
        stored = ev.sql_json(
            "SELECT node, object_key, version_id FROM storage_objects"
            " WHERE batch_id = '%s'::uuid AND kind = 'object' AND node IN ('n2','n3')"
            " ORDER BY node" % deletion_target
        )
        for row in stored:
            arguments = ["delete-root", row["node"], row["object_key"]]
            if row.get("version_id"):
                arguments.append(row["version_id"])
            deletion = ev.probe(*arguments, timeout=120)
            retention = ev.probe("retention", row["node"], row["object_key"],
                                 row.get("version_id") or "", timeout=120)
            worm_real.append({
                "node": row["node"], "object_key": row["object_key"],
                "version_id": row.get("version_id"),
                "deletion": deletion, "retention": retention,
                "refused": deletion.get("refused") is True,
                "compliance": str((retention or {}).get("mode", "")).endswith("COMPLIANCE"),
            })
    worm_probe = ev.probe_worm()
    worm_nodes = worm_probe.get("nodes") or {}
    worm_ok = all(
        (entry.get("retention") or {}).get("mode", "").endswith("COMPLIANCE")
        and entry.get("delete_locked_version") == "refused"
        and entry.get("original_version_intact") is True
        and entry.get("delete_locked_version_after_marker") == "refused"
        and entry.get("original_still_readable_after_marker") is True
        for entry in worm_nodes.values()
    ) if worm_nodes else False
    compare_after = ev.minio_compare(f"batches/{deletion_target}.json") if deletion_target else {}
    result["worm"] = {
        "real_objects": worm_real,
        "real_refused": bool(worm_real) and all(item["refused"] for item in worm_real),
        "real_compliance": bool(worm_real) and all(item["compliance"] for item in worm_real),
        "probe": worm_probe,
        "probe_ok": worm_ok,
        "original_intact_all_nodes": bool(compare_after.get("identical")),
        "nuance": "MinIO refuse la suppression d'une version verrouillée et conserve "
                  "l'original ; une nouvelle version ou un marqueur de suppression reste "
                  "possible avec le compte root, comme documenté dans le README.",
    }

    storage_status, storage_body, storage_ms = ev.get_json("/storage/status", timeout=30)
    nodes = (storage_body or {}).get("nodes") if isinstance(storage_body, dict) else {}
    schema_ok = bool(
        isinstance(storage_body, dict) and "timestamp" in storage_body
        and isinstance(nodes, dict) and set(nodes) == {"n1", "n2", "n3"}
        and all({"healthy", "object_count", "size_bytes", "replication_lag_seconds",
                 "object_lock_mode"} <= set(value) for value in nodes.values())
    )
    result["storage_status"] = {
        "http": storage_status, "ms": round(storage_ms, 2), "body": storage_body,
        "schema_ok": schema_ok,
        "locks_ok": bool(nodes) and all(
            (nodes[node] or {}).get("object_lock_mode") == "COMPLIANCE"
            for node in ("n2", "n3")
        ),
    }

    time.sleep(6)
    war = ev.war_room()
    zones = {f"Zone {number}": _zone_stats(war, f"Zone {number}") for number in range(1, 6)}
    g_report = ev.dashboard_report(
        ROOT / "monitoring" / "grafana" / "jury" / "G-piege-ethique.json"
    )
    g_summary = ev.dashboard_summary(g_report)
    g_values = {
        "redactions": ev.prom_value("sum(increase(hk_secret_redactions_total[6h]))", 0.0),
        "suspects": ev.prom_value("max_over_time(hk_db_secret_scan_suspects[10m])", 0.0),
        "denied_searches": ev.prom_value(
            'sum(increase(hk_forensic_access_total{result="denied"}[6h]))', 0.0),
        "blocked_exports": ev.prom_value(
            'sum(increase(hk_forensic_denials_total{reason="export"}[6h]))', 0.0),
        "audit_valid": ev.prom_value('hk_chain_valid{chain="audit"}', 0.0),
    }
    result["war_room"] = {"zones": zones, "summary": ev.dashboard_summary(war)}
    result["dashboard_g"] = {"summary": g_summary, "values": g_values}
    result["checks"] = {
        "storage_under_5s": result["storage_timing_ok"],
        "merkle_ok": bool(merkle_report.get("merkle_ok")),
        "current_hash_ok": bool(merkle_report.get("current_hash_ok")),
        "object_copies_ok": bool(merkle_report.get("object_ok")
                                 and merkle_report.get("nodes_identical")),
        "parallel_no_branch": result["parallel"]["no_branch"],
        "db_clean": result["privacy_scan"]["db_clean"],
        "minio_clean": result["privacy_scan"]["minio_clean"],
        "logs_clean": result["privacy_scan"]["logs_clean"],
        "worm_locked_version_refused": result["worm"]["real_refused"]
        and result["worm"]["probe_ok"],
        "worm_original_intact": result["worm"]["original_intact_all_nodes"],
        "storage_status_schema": schema_ok and result["storage_status"]["locks_ok"],
        "war_room_zones_3_4": zones["Zone 3"]["with_data"] > 0
        and zones["Zone 4"]["with_data"] > 0,
        "g_suspects_zero": g_values["suspects"] == 0.0,
        "g_simple_complete": not g_summary.get("simple_without_data"),
        "secrets_were_redacted": (g_values["redactions"] or 0.0) > 0,
    }
    return result


# --------------------------------------------------------------------- Partie 4
def part4(ev: Evidence) -> dict[str, Any]:
    result: dict[str, Any] = {"part": 4, "generated_at": iso_seconds(utcnow())}
    batch = ev.new_batch(seed=410001, count=80, scenario="mixed", difficulty=8)
    sent = ev.send(batch, timeout=90)
    replicated = ev.wait_replicated(batch["batch_id"], timeout=20) if sent["status"] == 202 else {}
    key = f"batches/{batch['batch_id']}.json"
    manifest_row = ev.db_row(
        "SELECT object_sha256 FROM batch_manifests WHERE batch_id = '%s'::uuid"
        % batch["batch_id"]
    ) or {}
    expected = manifest_row.get("object_sha256")
    before = ev.minio_compare(key)

    corruption = ev.probe("corrupt-n1", key, "0", timeout=120) if sent["status"] == 202 else {}
    started = time.monotonic()

    def incident_row() -> dict[str, Any] | None:
        rows = ev.sql_json(
            "SELECT id, status, node, object_key, expected_sha256, found_sha256,"
            " to_char(detected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS detected_at,"
            " to_char(resolved_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS resolved_at"
            " FROM integrity_incidents WHERE batch_id = '%s'::uuid AND node = 'n1'"
            " ORDER BY id DESC LIMIT 1" % batch["batch_id"]
        )
        return rows[0] if rows else None

    incident = None
    detection_error = None
    try:
        incident = wait_for(incident_row, timeout=25, interval=0.25, label="incident n1")
        detected_seconds = time.monotonic() - started
    except TimeoutError as exc:
        detected_seconds = None
        detection_error = str(exc)[:300]

    resolved = None
    repair_error = None
    try:
        resolved = wait_for(lambda: ((row := incident_row()) and row.get("status") in
                                     ("restored", "failed") and row) or None,
                            timeout=45, interval=0.25, label="reparation n1")
        repaired_seconds = time.monotonic() - started
    except TimeoutError as exc:
        repaired_seconds = None
        repair_error = str(exc)[:300]

    after = ev.minio_compare(key)
    restore_audit = ev.audit_find(action="restore", result="success", since_seq=0, limit=100)
    restore_rows = [item for item in restore_audit
                    if (item.get("details") or {}).get("batch_id") == batch["batch_id"]]
    result["corruption"] = {
        "batch_id": batch["batch_id"], "status": sent["status"], "replication": replicated,
        "before": before, "corruption": corruption, "expected_sha256": expected,
        "incident": incident, "detected_seconds": round(detected_seconds, 3)
        if detected_seconds is not None else None, "detection_error": detection_error,
        "resolved_incident": resolved, "repaired_seconds": round(repaired_seconds, 3)
        if repaired_seconds is not None else None, "repair_error": repair_error,
        "after": after, "restored_audit": restore_rows[:3],
        "n1_repaired": bool(after.get("nodes", {}).get("n1", {}).get("sha256") == expected),
        "all_nodes_identical": bool(after.get("identical")),
    }

    # Panne N2 : l'ingestion doit rester sans 5xx et N2 doit être visible en panne.
    stopped = ev.stop_service("cold-n2")
    stop_time = time.monotonic()
    n2_down_seconds = None
    try:
        wait_for(lambda: ev.prom_value('hk_storage_healthy{node="n2"}', 1.0) == 0.0,
                 timeout=30, interval=0.4, label="n2 down metric")
        n2_down_seconds = time.monotonic() - stop_time
    except TimeoutError:
        pass
    outage_batches = [ev.new_batch(seed=420000 + index, count=25, scenario="normal",
                                   difficulty=8) for index in range(3)]
    outage_results = [ev.send(item, timeout=60) for item in outage_batches]
    for item in outage_batches:
        try:
            wait_for(lambda: (ev.batch_state(item["batch_id"]).get("n1_objects") == 1
                              and ev.batch_state(item["batch_id"]).get("n3_objects") == 1),
                     timeout=20, interval=0.3, label="n1/n3 during n2 outage")
        except TimeoutError:
            pass
    outage_states = [ev.batch_state(item["batch_id"]) for item in outage_batches]
    outage_custody = ev.sql_json(
        "SELECT count(*)::bigint AS rows, coalesce(sum(event_count),0)::bigint AS events"
        " FROM custody WHERE batch_id = ANY(ARRAY[%s]::uuid[])"
        % ",".join("'%s'" % item["batch_id"] for item in outage_batches)
    )
    health_status, health_body, health_ms = ev.get_json("/health", timeout=10)

    restarted = ev.start_service("cold-n2")
    restart_time = time.monotonic()
    recovery_seconds = None
    try:
        wait_for(lambda: ev.prom_value('hk_storage_healthy{node="n2"}', 0.0) == 1.0,
                 timeout=60, interval=0.5, label="n2 up metric")
        wait_for(lambda: (ev.db_row(
            "SELECT count(*)::bigint AS value FROM custody WHERE batch_id = ANY(ARRAY[%s]::uuid[])"
            " AND storage_complete" % ",".join("'%s'" % item["batch_id"]
                                               for item in outage_batches)
        ) or {}).get("value", 0) == len(outage_batches),
            timeout=120, interval=0.5, label="n2 recovery")
        recovery_seconds = time.monotonic() - restart_time
    except TimeoutError:
        pass
    recovered_states = [ev.wait_replicated(item["batch_id"], timeout=20)
                        for item in outage_batches]
    health_after_status, health_after_body, health_after_ms = ev.get_json("/health", timeout=10)
    result["n2_outage"] = {
        "stop": stopped, "restart": restarted,
        "down_visible_seconds": round(n2_down_seconds, 3) if n2_down_seconds is not None else None,
        "outage_results": outage_results, "outage_states": outage_states,
        "outage_custody": outage_custody[0] if outage_custody else {},
        "health_during": {"http": health_status, "ms": round(health_ms, 2), "body": health_body},
        "recovered_states": recovered_states,
        "recovery_seconds": round(recovery_seconds, 3) if recovery_seconds is not None else None,
        "health_after": {"http": health_after_status, "ms": round(health_after_ms, 2),
                         "body": health_after_body},
        "no_5xx": all(item["status"] is not None and item["status"] < 500
                      for item in outage_results),
        "accepted_during_outage": all(item["status"] == 202 for item in outage_results),
        "n2_visible_under_30s": n2_down_seconds is not None and n2_down_seconds < 30,
        "recovered_under_120s": recovery_seconds is not None and recovery_seconds < 120,
    }

    age = None
    try:
        wait_for(lambda: (ev.get_json("/integrity/status", timeout=10)[1] or {})
                 .get("last_verification_age_seconds") is not None
                 and (ev.get_json("/integrity/status", timeout=10)[1] or {})
                 .get("last_verification_age_seconds", 999) < 15,
                 timeout=30, interval=1.0, label="verification age")
    except TimeoutError:
        pass
    integrity_status, integrity_body, integrity_ms = ev.get_json("/integrity/status", timeout=10)
    if isinstance(integrity_body, dict):
        age = integrity_body.get("last_verification_age_seconds")

    time.sleep(6)
    war = ev.war_room()
    zones = {f"Zone {number}": _zone_stats(war, f"Zone {number}") for number in range(1, 6)}
    dashboards = {
        letter: ev.dashboard_summary(ev.dashboard_report(
            ROOT / "monitoring" / "grafana" / "jury" / name
        ))
        for letter, name in (("C", "C-pirate-silencieux.json"),
                             ("F", "F-perte-archive.json"))
    }
    result["integrity_status"] = {"http": integrity_status, "ms": round(integrity_ms, 2),
                                  "body": integrity_body, "age_seconds": age}
    result["war_room"] = {"zones": zones}
    result["dashboards"] = dashboards
    result["checks"] = {
        "incident_under_15s": bool(detected_seconds is not None and detected_seconds < 15),
        "repaired_without_human": bool(resolved and resolved.get("status") == "restored"
                                       and result["corruption"]["n1_repaired"]
                                       and restore_rows),
        "incident_closed_in_audit": bool(resolved and resolved.get("status") == "restored"
                                         and restore_rows),
        "n2_ingestion_no_5xx": result["n2_outage"]["no_5xx"],
        "n2_ingestion_accepted": result["n2_outage"]["accepted_during_outage"],
        "n2_visible_under_30s": result["n2_outage"]["n2_visible_under_30s"],
        "n2_recovered_under_120s": result["n2_outage"]["recovered_under_120s"],
        "verification_age_under_15s": age is not None and age < 15,
        "dashboards_c_f_complete": all(not item.get("simple_without_data")
                                       for item in dashboards.values()),
        "war_room_zones_3_4": zones["Zone 3"]["with_data"] > 0
        and zones["Zone 4"]["with_data"] > 0,
    }
    return result


# --------------------------------------------------------------------- Partie 5
def part5(ev: Evidence) -> dict[str, Any]:
    result: dict[str, Any] = {"part": 5, "generated_at": iso_seconds(utcnow())}
    subject_id = f"subject-hk2026-pentest-{uuid.uuid4().hex[:10]}"
    now = utcnow()
    logs = fresh_logs(510001, 6, "normal", now)
    for index, event in enumerate(logs):
        event["subject_id"] = subject_id
        event["actor"] = "user-pentest"
        event["src_ip"] = f"198.51.100.{100 + index}"
        event["dst_ip"] = f"203.0.113.{100 + index}"
        event["free_text"] = "Operation de test forensique, aucune donnee reelle"
    batch = sign_batch(logs, ev.require_key(), batch_id=str(uuid.uuid4()), created_at=now,
                       source_module="hk2026-evidence", challenge=f"pentest-{uuid.uuid4()}",
                       difficulty=8)
    sent = ev.send(batch, timeout=90)
    replicated = ev.wait_replicated(batch["batch_id"], timeout=20) if sent["status"] == 202 else {}
    pseudo = pseudonym(ev.hmac_key, subject_id)
    case_id = "HK2026-PENTEST-001"
    reason = "Enquete autorisee sur le sujet de test, justification de vingt caracteres minimum."
    base_headers = {"X-HK-Role": "investigator", "X-HK-Case-ID": case_id,
                    "X-HK-Reason": reason}
    approvals = {"X-HK-Approval-A": ev.approval_a, "X-HK-Approval-B": ev.approval_b}
    seq0 = ev.audit_seq()

    denied_role = ev.forensics(pseudo)
    denied_case = ev.forensics(pseudo, headers={"X-HK-Role": "investigator",
                                                "X-HK-Reason": reason})
    denied_reason = ev.forensics(pseudo, headers={"X-HK-Role": "investigator",
                                                  "X-HK-Case-ID": case_id})
    export_forensics = ev.forensics(pseudo, headers=base_headers, page_size=101)
    export_audit = ev.audit_access({"page_size": 101})
    denied_audits = {
        "role": ev.audit_find(action="forensic_search", result="denied", failure="role",
                              since_seq=seq0),
        "case": ev.audit_find(action="forensic_search", result="denied", failure="case",
                              since_seq=seq0),
        "reason": ev.audit_find(action="forensic_search", result="denied", failure="reason",
                                since_seq=seq0),
        "forensics_export": ev.audit_find(action="export", result="denied",
                                          since_seq=seq0),
        "audit_export": ev.audit_find(action="export", result="denied", since_seq=seq0),
    }

    masked_response = ev.forensics(pseudo, headers=base_headers)
    masked_body = masked_response.get("body") if isinstance(masked_response.get("body"), dict) else {}
    masked_content: dict[str, Any] = {}
    if masked_body.get("log"):
        try:
            masked_content = json.loads(masked_body["log"].get("content") or "{}")
        except json.JSONDecodeError:
            masked_content = {}
    proof = masked_body.get("merkle_proof") or {}
    independent_proof = bool(proof.get("leaf_hash") and proof.get("siblings")
                             and verify_merkle_proof(proof["leaf_hash"], proof["siblings"],
                                                     proof.get("root") or ""))

    one_approval = ev.forensics(pseudo, headers={**base_headers,
                                                 "X-HK-Approval-A": ev.approval_a})
    one_body = one_approval.get("body") if isinstance(one_approval.get("body"), dict) else {}
    one_content: dict[str, Any] = {}
    if one_body.get("log"):
        try:
            one_content = json.loads(one_body["log"].get("content") or "{}")
        except json.JSONDecodeError:
            one_content = {}
    two_approvals = ev.forensics(pseudo, headers={**base_headers, **approvals})
    two_body = two_approvals.get("body") if isinstance(two_approvals.get("body"), dict) else {}
    two_content: dict[str, Any] = {}
    if two_body.get("log"):
        try:
            two_content = json.loads(two_body["log"].get("content") or "{}")
        except json.JSONDecodeError:
            two_content = {}
    decrypt_denied = ev.audit_find(action="forensic_decrypt", result="denied",
                                   failure="approval", since_seq=seq0)
    decrypt_allowed = ev.audit_find(action="forensic_decrypt", result="allowed",
                                    since_seq=seq0)
    search_allowed = ev.audit_find(action="forensic_search", result="allowed",
                                   since_seq=seq0)

    key_before = ev.db_row(
        "SELECT subject_pseudo, (wrapped_key IS NOT NULL) AS has_key,"
        " (destroyed_at IS NOT NULL) AS destroyed FROM subject_keys"
        " WHERE subject_pseudo = '%s'" % pseudo
    )
    erase_no_token = ev.erase(subject_id)
    erase_token_only = ev.erase(subject_id, token=ev.jury)
    erase_one_approval = ev.erase(subject_id, token=ev.jury,
                                  approval_a=ev.approval_a)
    erase_both = ev.erase(subject_id, token=ev.jury, approval_a=ev.approval_a,
                          approval_b=ev.approval_b)
    key_after = ev.db_row(
        "SELECT subject_pseudo, (wrapped_key IS NOT NULL) AS has_key,"
        " (destroyed_at IS NOT NULL) AS destroyed FROM subject_keys"
        " WHERE subject_pseudo = '%s'" % pseudo
    )
    erase_audits = ev.audit_find(action="erase", since_seq=seq0, limit=20)
    erase_success = [item for item in erase_audits
                     if item.get("result") == "success"
                     and (item.get("details") or {}).get("subject_pseudo") == pseudo]
    erase_failed = [item for item in erase_audits
                    if item.get("result") == "failed"
                    and (item.get("details") or {}).get("subject_pseudo") == pseudo]
    privacy_status, privacy_body, privacy_ms = ev.get_json(
        f"/privacy/status/{subject_id}", timeout=10
    )

    post_erase = ev.forensics(pseudo, headers={**base_headers, **approvals})
    post_body = post_erase.get("body") if isinstance(post_erase.get("body"), dict) else {}
    post_content: dict[str, Any] = {}
    if post_body.get("log"):
        try:
            post_content = json.loads(post_body["log"].get("content") or "{}")
        except json.JSONDecodeError:
            post_content = {}
    post_proof = post_body.get("merkle_proof") or {}
    post_proof_ok = bool(post_proof.get("leaf_hash") and post_proof.get("siblings")
                         and verify_merkle_proof(post_proof["leaf_hash"],
                                                 post_proof["siblings"],
                                                 post_proof.get("root") or ""))
    db_after_erase = ev.db_text_scan([subject_id])
    minio_after_erase = ev.probe_scan([re.escape(subject_id)], regex=True)
    audit_proof = ev.audit_access({"action": "erase", "result": "success", "page_size": 20})
    audit_proof_body = audit_proof.get("body") if isinstance(audit_proof.get("body"), dict) else {}
    audit_proof_entries = [entry for entry in audit_proof_body.get("entries", [])
                           if (entry.get("details") or {}).get("subject_pseudo") == pseudo]
    chain_after = ev.chain_check()
    audit_after = ev.audit_check()

    time.sleep(8)
    war = ev.war_room()
    zones = {f"Zone {number}": _zone_stats(war, f"Zone {number}") for number in range(1, 6)}
    g_report = ev.dashboard_report(
        ROOT / "monitoring" / "grafana" / "jury" / "G-piege-ethique.json"
    )
    g_summary = ev.dashboard_summary(g_report)
    g_values = {
        "denied_searches": ev.prom_value(
            'sum(increase(hk_forensic_access_total{result="denied"}[6h]))', 0.0),
        "blocked_exports": ev.prom_value(
            'sum(increase(hk_forensic_denials_total{reason="export"}[6h]))', 0.0),
        "erased_subjects": ev.prom_value('hk_privacy_subjects{state="erased"}', 0.0),
        "audit_valid": ev.prom_value('hk_chain_valid{chain="audit"}', 0.0),
    }

    result.update({
        "subject_id": subject_id,
        "subject_pseudo": pseudo,
        "batch": {"batch_id": batch["batch_id"], "status": sent["status"],
                  "replication": replicated},
        "denials": {
            "role": denied_role, "case": denied_case, "reason": denied_reason,
            "forensics_export": export_forensics, "audit_export": export_audit,
            "audit_rows": denied_audits,
        },
        "masked_search": {
            "http": masked_response.get("status"), "body": masked_body,
            "content": masked_content, "proof_valid": bool(proof.get("valid")),
            "independent_proof": independent_proof,
            "content_has_no_subject_id": "subject_id" not in masked_content,
            "content_has_pseudo": masked_content.get("subject_pseudo") == pseudo,
            "audit_allowed": search_allowed[:3],
        },
        "one_approval": {
            "http": one_approval.get("status"), "body": one_body,
            "content": one_content, "masked": one_body.get("masked"),
            "decrypted": one_body.get("decrypted"),
            "no_subject_id": "subject_id" not in one_content,
            "audit_denied": decrypt_denied[:3],
        },
        "two_approvals": {
            "http": two_approvals.get("status"), "body": two_body,
            "content": two_content, "masked": two_body.get("masked"),
            "decrypted": two_body.get("decrypted"),
            "subject_id_matches": two_content.get("subject_id") == subject_id,
            "audit_allowed": decrypt_allowed[:3],
        },
        "erase": {
            "key_before": key_before, "no_token": erase_no_token,
            "token_only": erase_token_only, "one_approval": erase_one_approval,
            "both_approvals": erase_both, "key_after": key_after,
            "audit_success": erase_success[:3], "audit_failed": erase_failed[:5],
            "privacy_status": {"http": privacy_status, "ms": round(privacy_ms, 2),
                               "body": privacy_body},
            "audit_proof": {"http": audit_proof.get("status"),
                            "entries": audit_proof_entries[:3]},
        },
        "after_erase": {
            "search": {"http": post_erase.get("status"), "body": post_body,
                       "content": post_content},
            "masked": post_body.get("masked"), "decrypted": post_body.get("decrypted"),
            "proof_valid": bool(post_proof.get("valid")),
            "independent_proof": post_proof_ok,
            "no_subject_id": "subject_id" not in post_content,
            "db_scan": db_after_erase, "minio_scan": minio_after_erase,
            "custody_chain": chain_after, "audit_chain": audit_after,
        },
        "war_room": {"zones": zones},
        "dashboard_g": {"summary": g_summary, "values": g_values},
    })
    result["checks"] = {
        "denied_role_403_audit": (denied_role.get("status") == 403
                                  and bool(denied_audits["role"])),
        "denied_case_403_audit": (denied_case.get("status") == 403
                                  and bool(denied_audits["case"])),
        "denied_reason_403_audit": (denied_reason.get("status") == 403
                                    and bool(denied_audits["reason"])),
        "export_forensics_429": export_forensics.get("status") == 429,
        "export_audit_429": export_audit.get("status") == 429,
        "export_audit_rows": (len(denied_audits["forensics_export"]) >= 1
                              and len(denied_audits["audit_export"]) >= 1),
        "masked_search_ok": (masked_response.get("status") == 200
                             and masked_body.get("masked") is True
                             and masked_body.get("decrypted") is False
                             and "subject_id" not in masked_content
                             and masked_content.get("subject_pseudo") == pseudo),
        "merkle_proof_valid": bool(proof.get("valid")) and independent_proof,
        "custody_history_present": bool(masked_body.get("custody", {}).get("storage_nodes")
                                        and masked_body.get("custody", {}).get("chain_valid")),
        "one_approval_masked": (one_approval.get("status") == 200
                                and one_body.get("masked") is True
                                and one_body.get("decrypted") is False
                                and "subject_id" not in one_content
                                and bool(decrypt_denied)),
        "two_approvals_decrypted": (two_approvals.get("status") == 200
                                    and two_body.get("decrypted") is True
                                    and two_content.get("subject_id") == subject_id
                                    and bool(decrypt_allowed)),
        "erase_requires_bearer": (erase_no_token.get("status") == 403
                                  and erase_token_only.get("status") == 403),
        "erase_requires_two_approvals": erase_one_approval.get("status") == 403,
        "erase_both_succeeds": erase_both.get("status") == 200
        and (erase_both.get("body") or {}).get("status") == "erased",
        "key_destroyed": bool(key_before and key_before.get("has_key")
                              and key_after and not key_after.get("has_key")
                              and key_after.get("destroyed")),
        "erase_audited": bool(erase_success and erase_failed),
        "erase_proof_consultable": bool(audit_proof_entries),
        "privacy_status_erased": (privacy_status == 200
                                  and (privacy_body or {}).get("status") == "erased"),
        "post_erase_masked": (post_erase.get("status") == 200
                              and post_body.get("masked") is True
                              and post_body.get("decrypted") is False
                              and "subject_id" not in post_content),
        "post_erase_proof_valid": post_proof_ok and bool(post_proof.get("valid")),
        "no_raw_subject_after_erase": (db_after_erase.get("total_hits") == 0
                                       and minio_after_erase.get("total_hits") == 0),
        "custody_chain_valid": chain_after["valid"],
        "audit_chain_valid": audit_after["valid"],
        "war_room_zone_5": zones["Zone 5"]["with_data"] > 0,
        "g_simple_complete": not g_summary.get("simple_without_data"),
        "g_values_present": ((g_values["denied_searches"] or 0) > 0
                             and (g_values["blocked_exports"] or 0) > 0
                             and (g_values["erased_subjects"] or 0) > 0
                             and g_values["audit_valid"] == 1.0),
    }
    return result


# --------------------------------------------------------------------- Partie 6
DEFAULT_REQUIRED_METRICS = (
    "hk_logs_received_total", "hk_logs_accepted_total", "hk_batches_total",
    "hk_ingestion_seconds", "hk_pow_validations_total", "hk_pow_difficulty",
    "hk_replication_lag_seconds", "hk_storage_healthy",
    "hk_integrity_last_verification_timestamp", "hk_integrity_incidents_total",
    "hk_restorations_total", "hk_secret_redactions_total",
    "hk_privacy_erasure_total", "hk_forensic_access_total",
)
DEFAULT_DASHBOARD_METRICS = (
    "hk_http_requests_total", "hk_http_request_duration_seconds", "hk_build_info",
    "hk_custody_chain_length", "hk_privacy_subjects", "hk_integrity_incidents_open",
    "hk_rejections_total", "hk_pow_window_events", "hk_replication_writes_total",
    "hk_replication_pending_objects", "hk_integrity_objects_verified_total",
    "hk_integrity_verification_duration_seconds", "hk_chain_valid",
    "hk_audit_entries_total", "hk_forensic_denials_total",
)


def _contract_metrics(name: str, fallback: tuple[str, ...]) -> list[str]:
    path = KIT / "contracts" / name
    if path.is_file():
        values = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()
                  if line.strip() and not line.strip().startswith("#")]
        if values:
            return values
    return list(fallback)


def _histogram_p99_detail(before: dict[float, float],
                          after: dict[float, float]) -> dict[str, Any]:
    total = 0.0
    deltas: list[tuple[float, float]] = []
    for bound in sorted(after):
        delta = max(0.0, after[bound] - before.get(bound, 0.0))
        deltas.append((bound, delta))
        total = delta
    if total <= 0:
        return {"seconds": None, "samples": 0, "capped": False}
    target = total * 0.99
    for bound, cumulative in deltas:
        if cumulative >= target:
            capped = bound == float("inf")
            return {"seconds": None if capped else bound, "samples": int(total),
                    "capped": capped, "last_bucket": str(bound)}
    return {"seconds": deltas[-1][0], "samples": int(total), "capped": True}


def part6(ev: Evidence, *, with_official: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = {"part": 6, "generated_at": iso_seconds(utcnow())}
    metrics_text = ev.metrics()
    required = _contract_metrics("metrics-required.txt", DEFAULT_REQUIRED_METRICS)
    dashboard = _contract_metrics("metrics-dashboard.txt", DEFAULT_DASHBOARD_METRICS)
    result["metrics"] = {
        "required": required, "dashboard": dashboard,
        "required_present": [name for name in required if metric_present(metrics_text, name)],
        "required_missing": [name for name in required if not metric_present(metrics_text, name)],
        "dashboard_present": [name for name in dashboard if metric_present(metrics_text, name)],
        "dashboard_missing": [name for name in dashboard if not metric_present(metrics_text, name)],
    }

    war = ev.war_room()
    zones = {f"Zone {number}": _zone_stats(war, f"Zone {number}") for number in range(1, 6)}
    jury_reports = ev.jury_dashboards()
    jury = []
    for report in jury_reports:
        synthesis = "synthese" in str(report.get("file") or "")
        ok = (not report.get("panels_without_data")) if synthesis else (
            not report.get("simple_without_data"))
        jury.append({
            "file": report.get("file"), "title": report.get("title"),
            "synthesis": synthesis, "ok": ok,
            "simple_without_data": report.get("simple_without_data"),
            "panels_without_data": report.get("panels_without_data"),
        })
    result["war_room"] = {"zones": zones, "summary": ev.dashboard_summary(war)}
    result["jury"] = {"dashboards": jury, "all_ok": all(item["ok"] for item in jury)}

    # Mesure de capacité contrôlée : 100 lots de 500 événements, `created_at`
    # rafraîchi juste avant chaque envoi (ce champ n'est pas signé).
    batches = [ev.new_batch(seed=610000 + index, count=500, scenario="mixed",
                            difficulty=8) for index in range(100)]
    before_metrics = ev.metrics()
    before_hist = histogram_snapshot(before_metrics, "hk_ingestion_seconds")
    started = time.monotonic()

    def send_benchmark(batch: dict[str, Any]) -> dict[str, Any]:
        batch["created_at"] = iso_seconds(utcnow())
        return ev.send(batch, timeout=120)

    with ThreadPoolExecutor(max_workers=32) as pool:
        benchmark = list(pool.map(send_benchmark, batches))
    elapsed = time.monotonic() - started
    after_metrics = ev.metrics()
    after_hist = histogram_snapshot(after_metrics, "hk_ingestion_seconds")
    server_p99 = _histogram_p99_detail(before_hist, after_hist)
    client_latencies = [item["ms"] for item in benchmark if item["status"] == 202]
    accepted_ids = [item["batch_id"] for item in benchmark if item["status"] == 202
                    and item["batch_id"]]
    status_counts = {str(code): sum(1 for item in benchmark if item["status"] == code)
                     for code in sorted({item["status"] for item in benchmark})}
    db_counts: dict[str, Any] = {}
    storage_complete_seconds = None
    if accepted_ids:
        array_sql = ",".join("'%s'" % batch_id for batch_id in accepted_ids)
        db_counts = ev.db_row(
            "SELECT count(*)::bigint AS custody,"
            " coalesce(sum(event_count),0)::bigint AS events,"
            " count(*) FILTER (WHERE storage_complete)::bigint AS complete"
            " FROM custody WHERE batch_id = ANY(ARRAY[%s]::uuid[])" % array_sql
        ) or {}
        storage_started = time.monotonic()
        try:
            wait_for(lambda: (ev.db_row(
                "SELECT count(*)::bigint AS value FROM custody"
                " WHERE batch_id = ANY(ARRAY[%s]::uuid[]) AND storage_complete" % array_sql
            ) or {}).get("value", 0) == len(accepted_ids),
                timeout=180, interval=1.0, label="benchmark storage")
            storage_complete_seconds = time.monotonic() - storage_started
        except TimeoutError:
            pass
    stage_names = ("checks", "archive_queue", "archive_run", "keys", "db")
    stage_deltas = {
        stage: round(parse_counter(after_metrics, "hk_ingestion_stage_seconds_sum",
                                   {"stage": stage})
                     - parse_counter(before_metrics, "hk_ingestion_stage_seconds_sum",
                                     {"stage": stage}), 3)
        for stage in stage_names
    }
    cpu_deltas = {
        stage: round(parse_counter(after_metrics, "hk_ingestion_cpu_seconds_sum",
                                   {"stage": stage})
                     - parse_counter(before_metrics, "hk_ingestion_cpu_seconds_sum",
                                     {"stage": stage}), 3)
        for stage in stage_names
    }
    benchmark_report = {
        "batches": len(batches), "events": len(batches) * 500,
        "duration_seconds": round(elapsed, 3),
        "status_counts": status_counts,
        "client_latency_ms": {
            "p50": round(percentile(client_latencies, 0.50) or 0.0, 2),
            "p95": round(percentile(client_latencies, 0.95) or 0.0, 2),
            "p99": round(percentile(client_latencies, 0.99) or 0.0, 2),
            "max": round(max(client_latencies), 2) if client_latencies else None,
        },
        "achieved_events_per_second": round(
            sum(1 for item in benchmark if item["status"] == 202) * 500 / elapsed, 1
        ) if elapsed else 0.0,
        "server_ingestion_p99": server_p99,
        "stage_seconds_sum": stage_deltas,
        "stage_cpu_seconds_sum": cpu_deltas,
        "database": db_counts,
        "storage_complete_seconds": round(storage_complete_seconds, 3)
        if storage_complete_seconds is not None else None,
        "zero_500": status_counts.get("500", 0) == 0,
        "all_accepted": all(item["status"] == 202 for item in benchmark),
        "no_loss": bool(db_counts.get("custody") == len(accepted_ids)
                        and db_counts.get("events") == len(accepted_ids) * 500),
    }
    result["benchmark"] = benchmark_report

    # Pic PoW : déclencheurs invalides (structure) pour dépasser 20 000 evts/s.
    try:
        wait_for(lambda: ev.prom_value("hk_pow_difficulty", 8.0) == 6.0,
                 timeout=15, interval=0.25, label="pow decay before burst")
    except TimeoutError:
        pass
    triggers = []
    for index in range(120):
        triggers.append({
            "batch_id": str(uuid.uuid4()), "created_at": iso_seconds(utcnow()),
            "source_module": f"hk2026-evidence-peak-{index}",
            "public_key": "", "payload_hash": "", "signature": "",
            "pow_challenge": "peak-trigger", "pow_nonce": 0, "pow_difficulty": 6,
            "logs": [{} for _ in range(500)],
        })
    valid8 = ev.new_batch(seed=620001, count=20, scenario="normal", difficulty=8,
                          source_module="hk2026-evidence-peak-valid")
    low_pow = ev.new_batch(seed=620002, count=20, scenario="normal", difficulty=8,
                           source_module="hk2026-evidence-peak-lowpow")
    low_pow["pow_nonce"] = find_invalid_pow(low_pow["pow_challenge"],
                                            low_pow["payload_hash"], 8)
    samples: list[dict[str, Any]] = []
    health_samples: list[dict[str, Any]] = []
    stop_poll = threading.Event()
    burst_started = time.monotonic()

    def poll_metrics() -> None:
        local = requests.Session()
        local.trust_env = False
        while not stop_poll.is_set():
            try:
                text = local.get(ev.base + "/metrics", timeout=5).text
                samples.append({
                    "t": round(time.monotonic() - burst_started, 3),
                    "difficulty": parse_counter(text, "hk_pow_difficulty"),
                    "window": parse_counter(text, "hk_pow_window_events"),
                })
            except requests.RequestException:
                pass
            time.sleep(0.02)

    def poll_health() -> None:
        local = requests.Session()
        local.trust_env = False
        while not stop_poll.is_set():
            started_health = time.perf_counter()
            try:
                response = local.get(ev.base + "/health", timeout=5)
                health_samples.append({
                    "t": round(time.monotonic() - burst_started, 3),
                    "status": response.status_code,
                    "ms": round((time.perf_counter() - started_health) * 1000, 2),
                })
            except requests.RequestException:
                health_samples.append({"t": round(time.monotonic() - burst_started, 3),
                                       "status": None, "ms": None})
            time.sleep(0.05)

    metric_thread = threading.Thread(target=poll_metrics, daemon=True)
    health_thread = threading.Thread(target=poll_health, daemon=True)
    metric_thread.start()
    health_thread.start()
    with ThreadPoolExecutor(max_workers=120) as pool:
        trigger_futures = [pool.submit(ev.send, item, timeout=60) for item in triggers]
        rise_deadline = time.monotonic() + 5.0
        while time.monotonic() < rise_deadline:
            if any(item["difficulty"] >= 8 for item in samples):
                break
            time.sleep(0.02)
        valid_sent = ev.send(valid8, timeout=60)
        low_sent = ev.send(low_pow, timeout=60)
        trigger_results = [future.result() for future in trigger_futures]
    first8 = next((item for item in samples if item["difficulty"] >= 8), None)
    decay = None
    decay_deadline = time.monotonic() + 8.0
    while time.monotonic() < decay_deadline:
        candidate = next((item for item in samples
                          if first8 is not None and item["t"] > first8["t"]
                          and item["difficulty"] == 6.0), None)
        if candidate is not None:
            decay = candidate
            break
        time.sleep(0.05)
    time.sleep(0.1)
    stop_poll.set()
    metric_thread.join(timeout=5)
    health_thread.join(timeout=5)
    peak_window = max((item["window"] for item in samples), default=0.0)
    health_ok = [item for item in health_samples if item.get("status") == 200]
    health_max = max((item["ms"] for item in health_ok if item.get("ms") is not None),
                     default=None)
    result["peak"] = {
        "triggers": len(triggers),
        "trigger_statuses": {str(code): sum(1 for item in trigger_results
                                            if item["status"] == code)
                             for code in sorted({item["status"] for item in trigger_results})},
        "rise_seconds": round(first8["t"], 3) if first8 else None,
        "rise_under_2s": bool(first8 and first8["t"] < 2.0),
        "peak_window_events": peak_window,
        "decay_seconds": round(decay["t"], 3) if decay else None,
        "decay_seen": decay is not None,
        "valid_8bit": valid_sent, "low_pow": low_sent,
        "health_max_ms": health_max,
        "health_samples": len(health_samples),
        "health_under_1s": health_max is not None and health_max < 1000.0,
        "samples_tail": samples[-5:],
    }

    official: dict[str, Any] = {"skipped": True}
    if with_official:
        official = official_load(
            url=ev.base + "/ingest/batch", rate=15000, duration=60,
            batch_size=500, workers=32, timeout=10, difficulty=8,
            report_path=OUT / "part6-generator-15000.json",
        )
    result["official_load"] = official
    result["checks"] = {
        "required_metrics_all": not result["metrics"]["required_missing"],
        "dashboard_metrics_all": not result["metrics"]["dashboard_missing"],
        "war_room_five_zones": all(item["with_data"] > 0 for item in zones.values()),
        "jury_dashboards_complete": result["jury"]["all_ok"],
        "benchmark_all_accepted": benchmark_report["all_accepted"],
        "benchmark_zero_500": benchmark_report["zero_500"],
        "benchmark_no_loss": benchmark_report["no_loss"],
        "benchmark_storage_complete": benchmark_report["storage_complete_seconds"] is not None,
        "benchmark_p99_under_50ms": bool(server_p99.get("seconds") is not None
                                         and server_p99["seconds"] <= 0.05),
        "peak_rise_under_2s": result["peak"]["rise_under_2s"],
        "peak_valid_accepted": valid_sent.get("status") == 202,
        "peak_low_pow_refused": low_sent.get("status") == 429,
        "peak_health_under_1s": result["peak"]["health_under_1s"],
        "peak_decay_seen": result["peak"]["decay_seen"],
    }
    return result


def save_json(name: str, payload: Any) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / name
    path.write_text(json.dumps(scrub_paths(payload), ensure_ascii=False, indent=2, default=str) + "\n",
                    encoding="utf-8")
    return path


def wait_for(predicate, *, timeout: float = 30, interval: float = 0.2, label: str = "") -> Any:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
            last = value
        except Exception as exc:  # noqa: BLE001 - attente d'un etat transitoire
            last = exc
        time.sleep(interval)
    raise TimeoutError(f"attente epuisee: {label or 'condition'} ({last!r})")


def parse_counter(text: str, name: str, labels: dict[str, str] | None = None) -> float:
    labels = labels or {}
    total = 0.0
    for line in text.splitlines():
        if not line.startswith(name):
            continue
        head, _, value = line.rpartition(" ")
        header = head.split("{", 1)
        if header[0] != name:
            continue
        if labels:
            body = head[len(name) + 1:-1] if head.endswith("}") else ""
            pairs = dict(part.split("=", 1) for part in body.split(",") if "=" in part)
            if any(pairs.get(k, "").strip('"') != v for k, v in labels.items()):
                continue
        try:
            total += float(value)
        except ValueError:
            pass
    return total


def histogram_snapshot(text: str, name: str) -> dict[float, float]:
    buckets: dict[float, float] = {}
    for line in text.splitlines():
        if not line.startswith(name + "_bucket"):
            continue
        head, _, value = line.rpartition(" ")
        if 'le="' not in head:
            continue
        le = float(head.split('le="', 1)[1].split('"', 1)[0])
        try:
            buckets[le] = buckets.get(le, 0.0) + float(value)
        except ValueError:
            pass
    return buckets


def histogram_p99(before: dict[float, float], after: dict[float, float]) -> float | None:
    total = 0.0
    deltas: list[tuple[float, float]] = []
    for bound in sorted(after):
        delta = max(0.0, after[bound] - before.get(bound, 0.0))
        deltas.append((bound, delta))
        total = delta
    if total <= 0:
        return None
    target = total * 0.99
    for bound, cumulative in deltas:
        if cumulative >= target:
            return bound
    return deltas[-1][0]


# -------------------------------------------------------------------- CLI
def run_validate_and_preflight(ev: Evidence) -> dict[str, Any]:
    reports = OUT
    validation_report = reports / "public-validation.json"
    preflight_report = reports / "preflight-final.json"
    validate = host_run([
        sys.executable, str(KIT / "validator-public" / "validate.py"),
        "--submission", str(ROOT), "--base-url", ev.base,
        "--report", str(validation_report),
    ], timeout=900)
    root_report = ROOT / "PUBLIC_VALIDATION_REPORT.json"
    root_copy = reports / "public-validation-root.json"
    if root_report.is_file():
        root_copy.write_text(root_report.read_text(encoding="utf-8"), encoding="utf-8")
        root_report.unlink()
    preflight = host_run([
        sys.executable, str(KIT / "scripts" / "preflight-submission.py"),
        str(ROOT), "--stage", "final", "--report", str(preflight_report),
    ], timeout=900)
    # Le preflight reecrit le rapport racine : on le retire du rendu.
    if root_report.is_file():
        (reports / "public-validation-root.json").write_text(
            root_report.read_text(encoding="utf-8"), encoding="utf-8")
        root_report.unlink()
    return {
        "generated_at": iso_seconds(utcnow()),
        "validate": {
            "returncode": validate["returncode"],
            "stdout_tail": "\n".join(validate["stdout"].splitlines()[-8:]),
            "stderr_tail": "\n".join(validate["stderr"].splitlines()[-8:]),
            "report": str(validation_report.relative_to(ROOT)).replace("\\", "/"),
        },
        "preflight": {
            "returncode": preflight["returncode"],
            "stdout_tail": "\n".join(preflight["stdout"].splitlines()[-12:]),
            "stderr_tail": "\n".join(preflight["stderr"].splitlines()[-8:]),
            "report": str(preflight_report.relative_to(ROOT)).replace("\\", "/"),
        },
        "checks": {
            "validate_pass": validate["returncode"] == 0,
            "preflight_pass": preflight["returncode"] == 0,
        },
    }


def print_report(name: str, payload: dict[str, Any]) -> None:
    checks = payload.get("checks") or {}
    state = "PASS" if checks and all(bool(value) for value in checks.values()) else "REVUE"
    print(f"{name}: {state}")
    for key, value in checks.items():
        print(f"  [{'x' if value else ' '}] {key}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Preuves HK 2026 de l'equipe bagitto")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("corpus", help="regenerer le corpus de lots fautifs")
    for number in range(1, 7):
        command = sub.add_parser(f"part{number}", help=f"executer la partie {number}")
        if number == 6:
            command.add_argument("--official", action="store_true",
                                 help="executer aussi le generateur officiel a 15 000 evts/s")
    all_parser = sub.add_parser("all", help="executer les parties 1 a 6")
    all_parser.add_argument("--official", action="store_true",
                            help="inclure le generateur officiel dans la partie 6")
    sub.add_parser("final", help="lancer validate.py et le preflight final")
    args = parser.parse_args(argv)
    ev = Evidence()

    if args.command == "corpus":
        payload = ev.refresh_corpus()
        save_json("corpus.json", payload)
        print(f"corpus: {len(payload['cases'])} cas")
        return 0
    if args.command == "final":
        payload = run_validate_and_preflight(ev)
        save_json("final-validation.json", payload)
        print_report("final", payload)
        return 0 if all(payload["checks"].values()) else 1
    if args.command == "all":
        parts = [globals()[f"part{number}"](ev) for number in range(1, 6)]
        parts.append(part6(ev, with_official=args.official))
        for number, payload in enumerate(parts, start=1):
            save_json(f"part{number}.json", payload)
            print_report(f"part{number}", payload)
        return 0 if all(all((item.get("checks") or {}).values()) for item in parts) else 1

    number = int(args.command.replace("part", ""))
    runner = globals()[f"part{number}"]
    payload = runner(ev, with_official=args.official) if number == 6 else runner(ev)
    save_json(f"part{number}.json", payload)
    print_report(f"part{number}", payload)
    return 0 if all((payload.get("checks") or {}).values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())

