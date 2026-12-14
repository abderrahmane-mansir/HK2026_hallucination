"""Vérificateur d'intégrité (dans le worker) : relire N1, comparer, réparer depuis N2.

La référence est le hash de `custody`, confirmé par le manifeste verrouillé de N2 : jamais N1.
Un pirate qui change un objet N1 ET le hash posé à côté est donc quand même détecté.

Deux contrôles par passage :
  - l'empreinte (ETag) de TOUS les objets N1, obtenue par un simple listage, donc très rapide ;
  - la relecture complète, octet par octet, des objets récents puis des plus anciennement vérifiés.
"""

from __future__ import annotations

import hashlib
import io
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor

import orjson
import psycopg
from minio.error import S3Error
from prometheus_client import Counter, Gauge, Histogram
from urllib3.exceptions import HTTPError

from . import audit, hklib

log = logging.getLogger("hk.integrity")
BUCKET = "logs"
NEWEST = 200                # objets récents relus à chaque passage
ALWAYS = 20                 # relus même en pleine charge
READ_BUDGET_S = 4.0         # durée maximale des relectures : un passage reste court même avec des milliers d'objets
INTERVAL_S = min(float(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")), 8.0)


class Unreachable(Exception):
    """Le nœud ne répond pas : ce n'est pas une corruption."""


class Verifier:
    def __init__(self, db, make_client, registry, dsn: str, busy=lambda: False):
        self.db, self.dsn, self.busy = db, dsn, busy
        self.clients = {node: make_client(node) for node in ("n1", "n2", "n3")}
        self.pool = ThreadPoolExecutor(max_workers=4)
        self.next_listing = 0.0
        self.last_seen = Gauge("hk_integrity_last_verification_timestamp",
                               "Horodatage Unix de la dernière vérification", registry=registry)
        self.incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées", registry=registry)
        self.restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"], registry=registry)
        self.verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés", registry=registry)
        self.duration = Histogram("hk_integrity_verification_duration_seconds", "Durée d'un passage du vérificateur",
                                  buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0), registry=registry)
        self.chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"], registry=registry)
        self.restorations.labels(source="n2", target="n1")

    # --- boucle -------------------------------------------------------------------

    def run(self) -> None:
        while True:
            try:
                with psycopg.connect(self.dsn, autocommit=True) as listener:
                    listener.execute("LISTEN hk_verify")        # POST /integrity/verify réveille le vérificateur
                    trigger = "démarrage"
                    while True:
                        started = time.monotonic()
                        self.one_pass(trigger)
                        wait = max(0.2, INTERVAL_S - (time.monotonic() - started))
                        asked = list(listener.notifies(timeout=wait, stop_after=1))
                        trigger = "demande" if asked else "périodique"
            except Exception as exc:  # noqa: BLE001 - la base ou N1 peuvent redémarrer
                log.warning("vérification interrompue : %s", type(exc).__name__)
                time.sleep(2)

    def one_pass(self, trigger: str) -> None:
        with self.db.connection() as conn:
            started_at = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        start = time.perf_counter()
        checked, corrupt, restored = self.check_objects()
        custody_ok, audit_ok = self.check_chains()
        self.duration.observe(time.perf_counter() - start)
        with self.db.connection() as conn:
            conn.execute("INSERT INTO integrity_passes (started_at, finished_at, trigger, objects_verified, corrupt,"
                         " restored, custody_chain_valid, audit_chain_valid)"
                         " VALUES (%s, clock_timestamp(), %s, %s, %s, %s, %s, %s)",
                         (started_at, trigger, checked, corrupt, restored, custody_ok, audit_ok))
            conn.execute("DELETE FROM integrity_passes WHERE finished_at < now() - interval '1 day'")
        self.last_seen.set(time.time())

    # --- les chaînes --------------------------------------------------------------

    def check_chains(self) -> tuple[bool, bool]:
        with self.db.connection() as conn:
            links = conn.execute("SELECT batch_id::text, payload_hash, merkle_root, previous_hash, current_hash, created_at,"
                                 " source_module, pow_nonce, pow_difficulty FROM custody ORDER BY seq").fetchall()
            entries = conn.execute(f"SELECT {audit.COLUMNS} FROM audit_log ORDER BY seq").fetchall()
        expected, custody_ok = hklib.GENESIS_HASH, True
        for batch_id, payload, root, previous, current, created, module, nonce, difficulty in links:
            if previous != expected or current != hklib.custody_hash(
                    previous, batch_id, payload, root, created, module, nonce, difficulty):
                custody_ok = False
                break
            expected = current
        audit_ok = audit.chain_is_valid(entries)
        self.chain_valid.labels(chain="custody").set(custody_ok)
        self.chain_valid.labels(chain="audit").set(audit_ok)
        return custody_ok, audit_ok

    # --- les objets ---------------------------------------------------------------

    def check_objects(self) -> tuple[int, int, int]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "(SELECT batch_id::text, object_key, object_sha256 FROM custody WHERE storage ? 'n1' ORDER BY seq DESC LIMIT %s)"
                " UNION ALL (SELECT batch_id::text, object_key, object_sha256 FROM custody WHERE storage ? 'n1'"
                " ORDER BY last_verified_at NULLS FIRST LIMIT 600)", (NEWEST,)).fetchall()
            suspects = self.suspects_by_listing(conn)
        queue = list(dict.fromkeys(suspects + rows))             # suspects d'abord, sans doublon
        # Les copies passent d'abord : dès qu'il y en a en attente, on ne relit que les suspects et les objets les plus
        # récents. Le listage, lui, voit toujours tous les objets.
        deadline = time.monotonic() + READ_BUDGET_S
        urgent = len(suspects)

        def inspect(numbered):
            rank, (batch_id, key, sha) = numbered
            if rank >= urgent and (time.monotonic() > deadline or (rank >= urgent + ALWAYS and self.busy())):
                return None
            return (batch_id, key, sha), self.read_n1(key)

        healthy, damaged = [], []
        for result in self.pool.map(inspect, enumerate(queue)):
            if result is None:
                continue
            row, data = result
            found = hashlib.sha256(data).hexdigest() if data is not None else None
            (healthy if found == row[2] else damaged).append((row, found))
        self.verified.inc(len(healthy) + len(damaged))
        if healthy:
            with self.db.connection() as conn:
                conn.execute("UPDATE custody SET last_verified_at = now(), integrity_status ="
                             " CASE WHEN integrity_status = 'restored' THEN 'restored' ELSE 'valid' END"
                             " WHERE batch_id IN (SELECT batch_id FROM custody WHERE batch_id = ANY(%s::uuid[])"
                             " ORDER BY batch_id FOR UPDATE)", ([row[0] for row, _ in healthy],))
        restored = sum(self.repair(*row, found) for row, found in damaged)
        return len(healthy) + len(damaged), len(damaged), restored

    def suspects_by_listing(self, conn) -> list[tuple]:
        """Objets N1 absents ou dont l'ETag n'est plus celui que nous avons écrit."""
        if time.monotonic() < self.next_listing:
            return []
        start = time.monotonic()
        wanted = conn.execute("SELECT batch_id::text, object_key, object_sha256, storage->'n1'->>'etag' FROM custody"
                              " WHERE storage ? 'n1'").fetchall()
        seen = {o.object_name: (o.etag or "").strip('"')
                for o in self.clients["n1"].list_objects(BUCKET, prefix="batches/", recursive=True)}
        # Plus le listage est long, plus on l'espace (au moins un passage sur deux tant qu'il dure < 1,5 s).
        self.next_listing = time.monotonic() + 5 * (time.monotonic() - start)
        return [(batch_id, key, sha) for batch_id, key, sha, etag in wanted if seen.get(key) != etag]

    def read(self, node: str, key: str, version_id: str | None = None) -> bytes:
        response = self.clients[node].get_object(BUCKET, key, version_id=version_id)
        try:
            return response.read()
        finally:
            response.close()
            response.release_conn()

    def read_n1(self, key: str) -> bytes | None:
        """Contenu de l'objet, ou None s'il est absent ou illisible (MinIO refuse de servir un fichier altéré)."""
        for attempt in range(2):
            try:
                return self.read("n1", key)
            except S3Error as exc:
                if exc.code in ("NoSuchKey", "NoSuchVersion"):
                    return None
            except (HTTPError, OSError):
                pass
            time.sleep(0.2 * (attempt + 1))
        try:                                    # illisible : est-ce l'objet, ou tout le nœud ?
            if self.clients["n1"].bucket_exists(BUCKET):
                return None
        except Exception:  # noqa: BLE001
            pass
        raise Unreachable("n1")

    # --- la réparation --------------------------------------------------------------

    def healthy_copy(self, batch_id: str, key: str, sha: str) -> tuple[str, bytes] | None:
        """Copie saine de N2 (sinon N3), dans la version exacte écrite à l'origine, confirmée par son manifeste WORM."""
        with self.db.connection() as conn:
            storage = conn.execute("SELECT storage FROM custody WHERE batch_id = %s", (batch_id,)).fetchone()[0]
        for node in ("n2", "n3"):
            info = storage.get(node)
            if not info:
                continue
            try:
                data = self.read(node, key, info.get("version_id"))
                manifest = orjson.loads(self.read(node, info["manifest_key"], info.get("manifest_version_id")))
            except (S3Error, HTTPError, OSError, ValueError):
                continue
            if hashlib.sha256(data).hexdigest() == sha == manifest["object_sha256"]:
                return node, data
        return None

    def repair(self, batch_id: str, key: str, sha: str, found: str | None) -> bool:
        with self.db.connection() as conn:
            row = conn.execute("SELECT id FROM integrity_incidents WHERE object_key = %s AND status = 'open'", (key,)).fetchone()
            if row is None:
                row = conn.execute("INSERT INTO integrity_incidents (detected_at, batch_id, node, object_key, expected_sha256,"
                                   " found_sha256) VALUES (clock_timestamp(), %s, 'n1', %s, %s, %s) RETURNING id",
                                   (batch_id, key, sha, found)).fetchone()
                audit.append_sync(conn, "integrity_incident", "failed", {
                    "incident": row[0], "node": "n1", "object": key, "expected": sha, "found": found or "illisible"})
                self.incidents.inc()
                log.warning("N1 altéré : %s", key)
            conn.execute("UPDATE custody SET integrity_status = 'corrupt' WHERE batch_id = %s", (batch_id,))
        copy = self.healthy_copy(batch_id, key, sha)
        if copy is None:
            log.error("aucune copie saine joignable pour %s, nouvel essai au prochain passage", key)
            return False
        source, data = copy
        result = self.clients["n1"].put_object(BUCKET, key, io.BytesIO(data), len(data), content_type="application/json")
        if self.read_n1(key) != data:
            log.error("restauration de %s non confirmée", key)
            return False
        info = orjson.dumps({"version_id": result.version_id, "etag": result.etag.strip('"')}).decode()
        with self.db.connection() as conn:
            conn.execute("UPDATE integrity_incidents SET status = 'restored', resolved_at = clock_timestamp() WHERE id = %s", (row[0],))
            conn.execute("UPDATE custody SET integrity_status = 'restored', last_verified_at = now(),"
                         " storage = jsonb_set(storage, '{n1}', (storage->'n1') || %s::jsonb) WHERE batch_id = %s", (info, batch_id))
            audit.append_sync(conn, "restore", "success", {
                "incident": row[0], "source": source, "target": "n1", "object": key, "sha256": sha})
        self.restorations.labels(source=source, target="n1").inc()
        log.warning("N1 réparé depuis %s : %s", source.upper(), key)
        return True
