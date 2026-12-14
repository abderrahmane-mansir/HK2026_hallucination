"""Service `worker`, séparé de l'API pour ne jamais la ralentir : copie les lots vers N1, N2 et N3,
et fait tourner le vérificateur d'intégrité (integrity.py).

Chaque nœud a son propre fil : si N2 tombe, N1 et N3 continuent, et les copies de N2
restent en file (table replication_queue) jusqu'à son retour.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import orjson
import urllib3
from minio import Minio
from prometheus_client import CollectorRegistry, Counter, Gauge, start_http_server
from psycopg_pool import ConnectionPool

from .integrity import Verifier
from .s3put import Putter

BUCKET = "logs"
HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
METRICS_PORT = 9101
WAITING = dict.fromkeys(HOSTS, 0)      # copies prêtes à partir, par nœud
log = logging.getLogger("hk.worker")

registry = CollectorRegistry()
LAG = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"], registry=registry)
WRITES = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"], registry=registry)
PENDING = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"], registry=registry)


def make_client(node: str) -> Minio:
    http = urllib3.PoolManager(timeout=urllib3.Timeout(connect=2, read=15), maxsize=8, retries=False)
    return Minio(HOSTS[node], access_key=os.environ["HK_MINIO_ROOT_USER"],
                 secret_key=os.environ["HK_MINIO_ROOT_PASSWORD"], secure=False, http_client=http)


def copy_one(putter: Putter, node: str, batch_id: str, data: bytes, manifest: bytes) -> dict:
    key = f"batches/{batch_id}.json"
    try:
        version, etag = putter.put(key, data)
        # N1 reçoit aussi le manifeste (même nombre d'objets partout), mais on ne s'y fie jamais.
        manifest_key = f"manifests/{batch_id}.json"
        manifest_version, _ = putter.put(manifest_key, manifest)
        info = {"key": key, "version_id": version, "etag": etag, "sha256": hashlib.sha256(data).hexdigest(),
                "manifest_key": manifest_key, "manifest_version_id": manifest_version}
    except Exception:
        WRITES.labels(node=node, result="failed").inc()
        raise
    WRITES.labels(node=node, result="ok").inc()
    return info


def replicate(node: str, db: ConnectionPool) -> None:
    putter = Putter(HOSTS[node], os.environ["HK_MINIO_ROOT_USER"], os.environ["HK_MINIO_ROOT_PASSWORD"], BUCKET)
    with ThreadPoolExecutor(max_workers=4) as pool:
        while True:
            try:
                with db.connection() as conn:
                    rows = conn.execute("SELECT q.id, q.batch_id::text, o.archive, o.manifest FROM"
                                        " (SELECT id, batch_id FROM replication_queue WHERE node = %s ORDER BY id LIMIT 16) q"
                                        " JOIN outbox o USING (batch_id) ORDER BY q.id", (node,), binary=True).fetchall()
                WAITING[node] = len(rows)
                if not rows:
                    time.sleep(0.1)
                    continue
                futures = [(row, pool.submit(copy_one, putter, node, *row[1:])) for row in rows]
                done, error = [], None
                for row, future in futures:
                    try:
                        done.append((row, future.result()))
                    except Exception as exc:  # noqa: BLE001
                        error = exc
                if done:
                    finish(db, node, done)
                if error is not None:
                    WAITING[node] = 0       # nœud en panne : la vérification peut reprendre
                    log.warning("%s : copie reportée (%s)", node, type(error).__name__)
                    time.sleep(2)
            except Exception as exc:  # noqa: BLE001 - la base peut redémarrer
                log.warning("%s : %s", node, type(exc).__name__)
                time.sleep(1)


def finish(db: ConnectionPool, node: str, done: list) -> None:
    """Note les copies réussies, puis efface l'archive en attente quand les trois nœuds l'ont."""
    ids, batches = [row[0] for row, _ in done], [row[1] for row, _ in done]
    infos = [orjson.dumps({node: info}).decode() for _, info in done]
    with db.connection() as conn:
        # Même ordre de verrouillage (batch_id) pour les trois nœuds : pas d'interblocage.
        conn.execute("SELECT 1 FROM custody WHERE batch_id = ANY(%s::uuid[]) ORDER BY batch_id FOR UPDATE", (batches,))
        conn.execute("UPDATE custody c SET storage = c.storage || v.info FROM unnest(%s::uuid[], %s::jsonb[])"
                     " AS v(batch_id, info) WHERE c.batch_id = v.batch_id", (batches, infos))
        conn.execute("DELETE FROM replication_queue WHERE id = ANY(%s)", (ids,))
        conn.execute("INSERT INTO node_state VALUES (%s, now())"
                     " ON CONFLICT (node) DO UPDATE SET last_sync_at = now()", (node,))
        conn.execute("DELETE FROM outbox o WHERE batch_id = ANY(%s::uuid[]) AND NOT EXISTS"
                     " (SELECT 1 FROM replication_queue q WHERE q.batch_id = o.batch_id)", (batches,))


def housekeeping(db: ConnectionPool) -> None:
    """Publie le retard et la file d'attente de chaque nœud."""
    while True:
        try:
            with db.connection() as conn:
                stats = {r[0]: r[1:] for r in conn.execute(
                    "SELECT node, count(*), EXTRACT(EPOCH FROM clock_timestamp() - min(created_at))::float8"
                    " FROM replication_queue GROUP BY node")}
            for node in HOSTS:
                count, age = stats.get(node, (0, 0.0))
                PENDING.labels(node=node).set(count)
                LAG.labels(node=node).set(max(age, 0.0))
        except Exception as exc:  # noqa: BLE001
            log.warning("entretien : %s", type(exc).__name__)
        time.sleep(1)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    for node in HOSTS:
        LAG.labels(node=node).set(0)
        PENDING.labels(node=node).set(0)
        for result in ("ok", "failed"):
            WRITES.labels(node=node, result=result)
    start_http_server(METRICS_PORT, registry=registry)
    dsn = (f"host=hot dbname={os.environ['HK_DB_NAME']} user={os.environ['HK_DB_USER']}"
           f" password={os.environ['HK_DB_PASSWORD']}")
    db = ConnectionPool(dsn, min_size=2, max_size=8, open=True)
    verifier = Verifier(db, make_client, registry, dsn, busy=lambda: max(WAITING.values()) > 4)
    for node in HOSTS:
        threading.Thread(target=replicate, args=(node, db), daemon=True, name=f"copie-{node}").start()
    threading.Thread(target=verifier.run, daemon=True, name="integrite").start()
    housekeeping(db)


if __name__ == "__main__":
    main()
