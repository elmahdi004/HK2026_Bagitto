#!/usr/bin/env python3
"""Sonde MinIO minimale, executee dans le conteneur API (hors archive de donnees).

Toutes les operations utilisent le compte root fourni par l'environnement.
Aucun secret n'est affiche. Les resultats sont du JSON sur stdout.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import sys
import time

from minio import Minio
from minio.error import S3Error

BUCKET = "logs"
HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


def client(node: str) -> Minio:
    return Minio(
        HOSTS[node],
        access_key=os.environ["HK_MINIO_ROOT_USER"],
        secret_key=os.environ["HK_MINIO_ROOT_PASSWORD"],
        secure=False,
    )


def err(exc: Exception) -> dict:
    if isinstance(exc, S3Error):
        return {"ok": False, "error": exc.code, "message": exc.message}
    return {"ok": False, "error": type(exc).__name__, "message": str(exc)[:300]}


def main() -> int:
    if len(sys.argv) < 2:
        print(json.dumps({"ok": False, "error": "commande manquante"}))
        return 2
    command = sys.argv[1]
    args = sys.argv[2:]

    if command == "counts":
        result = {}
        for node in HOSTS:
            cli = client(node)
            objects = list(cli.list_objects(BUCKET, recursive=True))
            manifests = sum(1 for item in objects if (item.object_name or "").startswith("manifests/"))
            payloads = sum(1 for item in objects if (item.object_name or "").startswith("batches/"))
            result[node] = {
                "objects": len(objects),
                "payloads": payloads,
                "manifests": manifests,
                "size_bytes": sum(int(item.size or 0) for item in objects),
            }
        print(json.dumps({"ok": True, "counts": result}))
        return 0

    if command == "head":
        node, key = args[0], args[1]
        cli = client(node)
        try:
            stat = cli.stat_object(BUCKET, key)
            print(json.dumps({
                "ok": True, "node": node, "key": key, "exists": True,
                "size": stat.size, "etag": stat.etag,
                "version_id": getattr(stat, "version_id", None),
            }))
        except S3Error as exc:
            if exc.code in {"NoSuchKey", "NoSuchObject", "NoSuchVersion"}:
                print(json.dumps({"ok": True, "node": node, "key": key, "exists": False}))
            else:
                print(json.dumps(err(exc)))
        return 0

    if command in {"get", "dump"}:
        node, key = args[0], args[1]
        cli = client(node)
        try:
            response = cli.get_object(BUCKET, key)
            try:
                data = response.read()
                version_id = response.getheader("x-amz-version-id") if hasattr(response, "getheader") else None
            finally:
                response.close()
                response.release_conn()
            print(json.dumps({
                "ok": True, "node": node, "key": key,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data), "version_id": version_id,
                "b64": base64.b64encode(data).decode("ascii"),
            }))
        except Exception as exc:  # noqa: BLE001
            print(json.dumps(err(exc)))
        return 0

    if command == "compare":
        key = args[0]
        out = {}
        for node in HOSTS:
            cli = client(node)
            try:
                response = cli.get_object(BUCKET, key)
                try:
                    data = response.read()
                finally:
                    response.close()
                    response.release_conn()
                out[node] = {"exists": True, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            except S3Error as exc:
                if exc.code in {"NoSuchKey", "NoSuchObject"}:
                    out[node] = {"exists": False}
                else:
                    out[node] = {"exists": False, "error": exc.code}
        hashes = {out[node].get("sha256") for node in out if out[node].get("exists")}
        print(json.dumps({"ok": True, "key": key, "nodes": out, "identical": len(hashes) == 1 and all(out[n].get("exists") for n in out)}))
        return 0

    if command == "corrupt-n1":
        key, offset_text = args[0], args[1]
        offset = int(offset_text)
        cli = client("n1")
        response = cli.get_object(BUCKET, key)
        try:
            original = response.read()
        finally:
            response.close()
            response.release_conn()
        # On modifie un octet au milieu de l'objet (jamais l'en-tete JSON seul).
        position = min(max(1, offset if offset > 0 else len(original) // 2), len(original) - 2)
        corrupted = bytearray(original)
        corrupted[position] ^= 0x01
        result = cli.put_object(BUCKET, key, io.BytesIO(bytes(corrupted)), length=len(corrupted),
                                content_type="application/json")
        print(json.dumps({
            "ok": True, "node": "n1", "key": key,
            "original_sha256": hashlib.sha256(original).hexdigest(),
            "corrupted_sha256": hashlib.sha256(bytes(corrupted)).hexdigest(),
            "position": position, "version_id": getattr(result, "version_id", None),
        }))
        return 0

    if command in {"scan", "scan-b64"}:
        if command == "scan-b64":
            raw_patterns = base64.b64decode(args[0]).decode("utf-8") if args else "[]"
        else:
            raw_patterns = sys.stdin.read() or "[]"
        payload = json.loads(raw_patterns)
        if isinstance(payload, dict):
            patterns = payload.get("patterns") or []
            use_regex = bool(payload.get("regex"))
        else:
            patterns = payload
            use_regex = False
        encoded = [p.encode("utf-8") for p in patterns if isinstance(p, str) and p]
        compiled = []
        if use_regex:
            import re as _re
            compiled = [_re.compile(p, _re.IGNORECASE | _re.DOTALL) for p in patterns
                        if isinstance(p, str) and p]
        result = {}
        total_objects = 0
        total_hits = 0
        for node in HOSTS:
            cli = client(node)
            objects = 0
            hits = 0
            hit_keys = []
            bytes_scanned = 0
            for item in cli.list_objects(BUCKET, recursive=True):
                objects += 1
                response = cli.get_object(BUCKET, item.object_name)
                try:
                    data = response.read()
                finally:
                    response.close()
                    response.release_conn()
                bytes_scanned += len(data)
                if compiled:
                    text = data.decode("utf-8", errors="replace")
                    matched = any(pattern.search(text) for pattern in compiled)
                else:
                    matched = any(token in data for token in encoded)
                if matched:
                    hits += 1
                    if len(hit_keys) < 5:
                        hit_keys.append(item.object_name)
            total_objects += objects
            total_hits += hits
            result[node] = {
                "objects_scanned": objects, "bytes_scanned": bytes_scanned,
                "hits": hits, "hit_keys": hit_keys,
            }
        print(json.dumps({"ok": True, "patterns": len(patterns), "regex": use_regex,
                          "total_objects": total_objects, "total_hits": total_hits,
                          "nodes": result}))
        return 0

    if command == "exists-b64":
        payload = json.loads(base64.b64decode(args[0]).decode("utf-8")) if args else {}
        keys = payload.get("keys") or []
        out: dict[str, dict[str, bool]] = {}
        for node in HOSTS:
            cli = client(node)
            found: dict[str, bool] = {}
            for key in keys:
                try:
                    cli.stat_object(BUCKET, key)
                    found[key] = True
                except S3Error as exc:
                    found[key] = exc.code not in {"NoSuchKey", "NoSuchObject", "NoSuchVersion"}
            out[node] = found
        print(json.dumps({"ok": True, "nodes": out}))
        return 0

    if command == "delete-root":
        node, key = args[0], args[1]
        version_id = args[2] if len(args) > 2 else None
        cli = client(node)
        try:
            if version_id:
                cli.remove_object(BUCKET, key, version_id=version_id)
            else:
                cli.remove_object(BUCKET, key)
            print(json.dumps({"ok": True, "refused": False, "node": node, "key": key,
                              "version_id": version_id, "detail": "suppression acceptee"}))
        except Exception as exc:  # noqa: BLE001
            payload = err(exc)
            payload.update({"refused": True, "node": node, "key": key, "version_id": version_id})
            print(json.dumps(payload))
        return 0

    if command == "overwrite-root":
        node, key = args[0], args[1]
        cli = client(node)
        payload = b'{"overwrite":"root-attempt"}'
        try:
            result = cli.put_object(BUCKET, key, io.BytesIO(payload), length=len(payload),
                                    content_type="application/json")
            print(json.dumps({"ok": True, "refused": False, "node": node, "key": key,
                              "version_id": getattr(result, "version_id", None),
                              "detail": "ecrasement accepte"}))
        except Exception as exc:  # noqa: BLE001
            payload = err(exc)
            payload.update({"refused": True, "node": node, "key": key})
            print(json.dumps(payload))
        return 0

    if command == "lock-config":
        node = args[0]
        cli = client(node)
        try:
            cfg = cli.get_object_lock_config(BUCKET)
            versioning = cli.get_bucket_versioning(BUCKET)
            duration = cfg.duration
            print(json.dumps({
                "ok": True, "node": node,
                "mode": str(cfg.mode),
                "days": duration[0] if isinstance(duration, tuple) else None,
                "unit": str(duration[1]) if isinstance(duration, tuple) and len(duration) > 1 else None,
                "versioning": str(getattr(versioning, "status", None)),
            }, default=str))
        except Exception as exc:  # noqa: BLE001
            print(json.dumps(err(exc)))
        return 0

    if command == "retention":
        node, key = args[0], args[1]
        version_id = args[2] if len(args) > 2 else None
        cli = client(node)
        try:
            stat = cli.stat_object(BUCKET, key, version_id=version_id)
            retention = cli.get_object_retention(BUCKET, key, version_id=version_id)
            print(json.dumps({
                "ok": True, "node": node, "key": key,
                "version_id": getattr(stat, "version_id", None),
                "mode": str(retention.mode),
                "retain_until": str(retention.retain_until_date),
            }, default=str))
        except Exception as exc:  # noqa: BLE001
            print(json.dumps(err(exc)))
        return 0

    if command == "worm-test":
        # Test honnete du verrou WORM sur N2/N3 avec le compte root.
        # MinIO/S3 ne peut pas refuser la creation d'une nouvelle version ni un
        # marqueur de suppression ; en revanche la version verrouillee doit
        # rester intacte et sa suppression doit etre refusee.
        nodes = args or ["n2", "n3"]
        report = {}
        for node in nodes:
            cli = client(node)
            key = f"probe/worm-{int(time.time() * 1000)}-{node}.json"
            original = b'{"probe":"worm-compliance","version":1}'
            overwrite = b'{"probe":"worm-compliance","version":2}'
            entry: dict = {"key": key}
            try:
                first = cli.put_object(BUCKET, key, io.BytesIO(original), length=len(original),
                                       content_type="application/json")
                entry["first_version"] = getattr(first, "version_id", None)
            except Exception as exc:  # noqa: BLE001
                entry.update(err(exc))
                report[node] = entry
                continue
            version1 = entry["first_version"]
            try:
                retention = cli.get_object_retention(BUCKET, key, version_id=version1)
                entry["retention"] = {"mode": str(retention.mode),
                                      "until": str(retention.retain_until_date)}
            except Exception as exc:  # noqa: BLE001
                entry["retention"] = err(exc)
            try:
                cli.remove_object(BUCKET, key, version_id=version1)
                entry["delete_locked_version"] = "accepted"
            except Exception as exc:  # noqa: BLE001
                payload = err(exc)
                entry["delete_locked_version"] = "refused"
                entry["delete_locked_version_error"] = payload.get("error")
            try:
                second = cli.put_object(BUCKET, key, io.BytesIO(overwrite), length=len(overwrite),
                                        content_type="application/json")
                entry["overwrite"] = "accepted_new_version"
                entry["second_version"] = getattr(second, "version_id", None)
            except Exception as exc:  # noqa: BLE001
                entry["overwrite"] = "refused"
                entry["overwrite_error"] = err(exc).get("error")
            try:
                response = cli.get_object(BUCKET, key, version_id=version1)
                try:
                    data = response.read()
                finally:
                    response.close()
                    response.release_conn()
                entry["original_version_intact"] = hashlib.sha256(data).hexdigest() == hashlib.sha256(original).hexdigest()
            except Exception as exc:  # noqa: BLE001
                entry["original_version_intact"] = False
                entry["original_version_error"] = err(exc).get("error")
            try:
                cli.remove_object(BUCKET, key)
                entry["delete_without_version"] = "delete_marker_created"
            except Exception as exc:  # noqa: BLE001
                entry["delete_without_version"] = "refused"
                entry["delete_without_version_error"] = err(exc).get("error")
            try:
                cli.remove_object(BUCKET, key, version_id=version1)
                entry["delete_locked_version_after_marker"] = "accepted"
            except Exception as exc:  # noqa: BLE001
                entry["delete_locked_version_after_marker"] = "refused"
                entry["delete_locked_version_after_marker_error"] = err(exc).get("error")
            try:
                response = cli.get_object(BUCKET, key, version_id=version1)
                try:
                    data = response.read()
                finally:
                    response.close()
                    response.release_conn()
                entry["original_still_readable_after_marker"] = hashlib.sha256(data).hexdigest() == hashlib.sha256(original).hexdigest()
            except Exception as exc:  # noqa: BLE001
                entry["original_still_readable_after_marker"] = False
                entry["read_after_marker_error"] = err(exc).get("error")
            report[node] = entry
        print(json.dumps({"ok": True, "nodes": report}))
        return 0

    print(json.dumps({"ok": False, "error": f"commande inconnue: {command}"}))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
