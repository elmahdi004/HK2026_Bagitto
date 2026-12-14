"""Accès asynchrones aux trois MinIO (N1 versionné, N2/N3 WORM).

Les clients `minio` sont synchrones : chaque opération réseau part dans un
thread dédié pour ne jamais bloquer la boucle asyncio. Toute erreur remonte à
l'appelant, qui décide de réessayer sans jamais transformer une panne de
stockage froid en erreur 5xx pour le client.
"""

from __future__ import annotations

import asyncio
import io
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from minio import Minio
from minio.error import S3Error

from .metrics import metrics

BUCKET = "logs"
MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
NODES = ("n1", "n2", "n3")


class MinioStore:
    def __init__(self, user: str, password: str) -> None:
        self.clients: dict[str, Minio] = {
            node: Minio(host, access_key=user, secret_key=password, secure=False)
            for node, host in MINIO_HOSTS.items()
        }
        # Pool dédié : les lectures du vérificateur ne doivent pas prendre les
        # threads dont les PUT de réplication ont besoin (et inversement).
        self.pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="minio")

    def close(self) -> None:
        self.pool.shutdown(wait=False, cancel_futures=True)

    async def _run(self, fn, timeout: float):
        loop = asyncio.get_running_loop()
        return await asyncio.wait_for(loop.run_in_executor(self.pool, fn), timeout=timeout)

    async def put(self, node: str, key: str, data: bytes, timeout: float = 4.0) -> str | None:
        client = self.clients[node]
        kind = "manifest" if key.startswith("manifests/") else "object"

        def _put() -> str | None:
            started = time.perf_counter()
            cpu_started = time.thread_time()
            try:
                result = client.put_object(
                    BUCKET, key, io.BytesIO(data), length=len(data),
                    content_type="application/json",
                )
                return result.version_id
            finally:
                metrics.replication_put.labels(node=node, kind=kind).observe(
                    time.perf_counter() - started
                )
                metrics.replication_put_cpu.labels(node=node, kind=kind).observe(
                    time.thread_time() - cpu_started
                )

        return await self._run(_put, timeout)

    async def get(self, node: str, key: str, timeout: float = 4.0) -> bytes | None:
        client = self.clients[node]

        def _get() -> bytes | None:
            try:
                response = client.get_object(BUCKET, key)
            except S3Error as exc:
                if exc.code in {"NoSuchKey", "NoSuchObject", "NoSuchBucket", "NoSuchVersion"}:
                    return None
                raise
            try:
                return response.read()
            finally:
                response.close()
                response.release_conn()

        return await self._run(_get, timeout)

    async def bucket_ok(self, node: str, timeout: float = 2.0) -> bool:
        client = self.clients[node]

        def _check() -> bool:
            try:
                return bool(client.bucket_exists(BUCKET))
            except Exception:  # noqa: BLE001 - une panne = indisponible
                return False

        try:
            return await self._run(_check, timeout)
        except Exception:  # noqa: BLE001
            return False

    def count_objects(self, node: str) -> tuple[int, int]:
        """Compte réel des objets et octets du bucket (appel bloquant, lancé en thread)."""
        client = self.clients[node]
        count = 0
        size = 0
        for item in client.list_objects(BUCKET, recursive=True):
            count += 1
            size += int(item.size or 0)
        return count, size


def node_of(result: Any) -> str:
    """Petit utilitaire de lisibilité pour les dictionnaires `storage`."""
    return str(result)
