"""API HK 2026, équipe hallucination : configuration, métriques, santé et routes simples.

  ingest.py     réception d'un lot (7 contrôles, nettoyage, enregistrement)
  privacy.py    pseudonymes, masquage des secrets, clé par sujet
  worker.py     copies vers N1/N2/N3 (service séparé)
  integrity.py  détection des altérations et réparation (dans le worker)
  forensics.py  recherche, effacement, journal d'accès
  audit.py      journal d'audit chaîné
  hklib.py      calculs communs fournis par l'organisation
"""

from __future__ import annotations

import asyncio
import gc
import logging
import os
from pathlib import Path
from fastapi.staticfiles import StaticFiles
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from psycopg import Error as PsycopgError
from psycopg_pool import AsyncConnectionPool, PoolTimeout

from . import forensics
from .forensics import is_jury
from .ingest import Ingestor
from .worker import METRICS_PORT, make_client

log = logging.getLogger("hk.api")

BUCKET = "logs"
NODES = ("n1", "n2", "n3")


# --- configuration (noms imposés par le jury) -----------------------------------

@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: (
        f"host=hot dbname={os.environ.get('HK_DB_NAME', 'hk2026')} user={os.environ.get('HK_DB_USER', 'hk2026')} "
        f"password={os.environ.get('HK_DB_PASSWORD', '')}"))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")))


# --- les 14 métriques obligatoires (noms exacts, ne pas renommer) ----------------

class metrics:  # noqa: N801 - simple espace de noms
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds", "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5))
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
    # (hk_integrity_*, hk_restorations_total et hk_chain_valid : publiées par le worker, voir app/integrity.py)
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # --- métriques de tableau de bord (contracts/metrics-dashboard.txt) ---------------
    # Alimentées par le socle :
    http_requests = Counter("hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"])
    http_duration = Histogram(
        "hk_http_request_duration_seconds", "Durée des requêtes HTTP par route", ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0))
    build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")
    # À ALIMENTER par l'équipe :
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
    # (hk_replication_* : publiées par app/worker.py et ajoutées à /metrics)
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])


REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


def _init_label_sets() -> None:
    """Crée chaque série à 0 pour que Grafana affiche les panneaux dès le démarrage."""
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.storage_healthy.labels(node=node).set(0)
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    metrics.build_info.labels(team=os.environ.get("HK_TEAM_SLUG", "inconnue")).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    metrics.pow_window_events.set(0)


# --- dépendances --------------------------------------------------------------

async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=2)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        await sample_health(app)
        await asyncio.sleep(1)


async def db_watch(app: FastAPI) -> None:
    """Toutes les 5 s : quelques compteurs lus directement en base pour le tableau de bord."""
    worker_lines: dict | None = None        # lignes d'audit écrites par le worker (incidents, réparations)
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cur.fetchone()
                cur = await conn.execute("SELECT action, result, count(*) FROM audit_log WHERE role = 'system' GROUP BY 1, 2")
                lines = {(action, result): count for action, result, count in await cur.fetchall()}
            for (action, result), count in lines.items():
                new = count - (worker_lines or {}).get((action, result), 0)
                metrics.audit_entries.labels(action=action, result=result).inc(new if worker_lines is not None else 0)
            worker_lines = lines
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001 - la base peut redémarrer ; on réessaie
            pass
        await asyncio.sleep(5)


def worker_metrics() -> bytes:
    try:
        with urllib.request.urlopen(f"http://worker:{METRICS_PORT}/metrics", timeout=1) as response:
            return response.read()
    except OSError:
        return b""


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.db = AsyncConnectionPool(settings.db_dsn, min_size=2, max_size=10, open=False)
    await app.state.db.open(wait=False)
    app.state.minio = {node: make_client(node) for node in NODES}     # délais courts : un nœud en panne ne bloque rien
    app.state.metrics = metrics
    app.state.health_sample = None
    app.state.policies = {}
    app.state.node_cache = {}
    # Peu de fils : sinon ils épuisent ensemble le quota CPU du conteneur, qui est alors gelé par à-coups.
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=6))
    gc.freeze()
    gc.set_threshold(50_000, 20, 50)     # des milliers de petits objets par lot : moins de passages du GC
    _init_label_sets()
    app.state.ingestor = ingestor = Ingestor(settings, app.state.db, metrics)
    watchers = [asyncio.create_task(job) for job in (
        storage_watch(app), db_watch(app), ingestor.rejections.run(), ingestor.committer.run(), ingestor.difficulty_watch())]
    yield
    for watcher in watchers:
        watcher.cancel()
    await asyncio.gather(*watchers, return_exceptions=True)
    await app.state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)
app.include_router(forensics.router)
app.mount("/ui", StaticFiles(directory=Path(__file__).parent / "ui", html=True), name="veritas")


@app.get("/ui-config", include_in_schema=False)
async def ui_config():
    port = os.environ.get("HK_GRAFANA_PORT", "19300").rsplit(":", 1)[-1]
    return {"grafana_port": int(port) if port.isdecimal() else None}


class RequestMetrics:
    """Count responses without buffering or copying the ingestion body."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        start = time.perf_counter()
        code = 500

        async def forward(message):
            nonlocal code
            if message["type"] == "http.response.start":
                code = message["status"]
                if scope["path"].startswith(("/forensics/", "/audit/", "/privacy/")):
                    message.setdefault("headers", []).append((b"cache-control", b"no-store"))
            await send(message)

        try:
            await self.app(scope, receive, forward)
        finally:
            route = getattr(scope.get("route"), "path", "autre")
            metrics.http_requests.labels(route=route, method=scope["method"], code=str(code)).inc()
            metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


app.add_middleware(RequestMetrics)


async def sample_health(app):
    hot, *nodes = await asyncio.gather(check_hot(app), *(check_minio(app, node) for node in NODES))
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "dependencies": dependencies}
    app.state.health_sample = (time.monotonic(), body)


@app.get("/health")
async def health(request: Request):
    sample = request.app.state.health_sample
    if not sample or time.monotonic() - sample[0] > 4:
        body = {"status": "unhealthy", "timestamp": utc_iso(datetime.now(timezone.utc)),
                "dependencies": {n: {"status": "unhealthy", "detail": "no recent probe"}
                                 for n in ("hot", *NODES)}}
    else:
        body = sample[1]
    return JSONResponse(body, status_code=503 if body["status"] == "unhealthy" else 200,
                        headers={"Cache-Control": "no-store"})


@app.get("/metrics")
async def prometheus_metrics():
    extra = await asyncio.to_thread(worker_metrics)
    return Response(generate_latest() + extra, media_type=CONTENT_TYPE_LATEST)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    body = await request.body()
    try:
        code, answer = await request.app.state.ingestor.handle(body, request.client.host if request.client else "")
    except (PsycopgError, PoolTimeout, OSError) as exc:
        log.error("ingestion impossible : %s", type(exc).__name__)     # jamais le contenu du lot
        return JSONResponse({"detail": "stockage momentanément indisponible"}, status_code=503)
    return JSONResponse(answer, status_code=code)


@app.get("/storage/status")
async def storage_status(request: Request):
    """Santé réelle (sonde), objets réellement présents (listage) et retard de copie de chaque nœud."""
    async with request.app.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT n.node, (SELECT EXTRACT(EPOCH FROM clock_timestamp() - min(q.created_at))::float8"
            " FROM replication_queue q WHERE q.node = n.node), s.last_sync_at"
            " FROM unnest(ARRAY['n1','n2','n3']) AS n(node) LEFT JOIN node_state s ON s.node = n.node")
        sync = {node: (lag, last) for node, lag, last in await cur.fetchall()}
    answers = await asyncio.gather(*(node_status(request.app, node, *sync[node]) for node in NODES))
    return {"timestamp": utc_iso(datetime.now(timezone.utc)), "nodes": dict(zip(NODES, answers))}


def utc_iso(value: datetime | None) -> str | None:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if value else None


def list_node(client: Minio) -> tuple[int, int]:
    count = size = 0
    for item in client.list_objects(BUCKET, recursive=True):
        count, size = count + 1, size + (item.size or 0)
    return count, size


async def node_status(app: FastAPI, node: str, lag: float | None, last_sync: datetime | None) -> dict:
    cache = app.state.node_cache
    healthy = (await check_minio(app, node))["status"] == "healthy"
    measured = cache.get(node, (float("-inf"), 0, 0))
    # Le listage coûte cher quand il y a beaucoup d'objets : on l'espace en proportion.
    if healthy and time.monotonic() - measured[0] > max(1.0, measured[1] / 500):
        try:
            count, size = await asyncio.wait_for(asyncio.to_thread(list_node, app.state.minio[node]), timeout=10)
            measured = cache[node] = (time.monotonic(), count, size)
        except Exception as exc:  # noqa: BLE001
            log.warning("listage %s : %s", node, type(exc).__name__)
    policy = app.state.policies.get(node)
    if healthy and node != "n1" and (not policy or time.monotonic() - policy[0] > 30):
        try:
            config = await asyncio.wait_for(
                asyncio.to_thread(app.state.minio[node].get_object_lock_config, BUCKET), 3)
            duration, unit = config.duration or (None, None)
            policy = app.state.policies[node] = (time.monotonic(), config.mode,
                                                duration if unit == "Days" else None)
        except Exception:
            policy = None
    mode, days = policy[1:] if policy and healthy else (None, None)
    return {"healthy": healthy, "object_count": measured[1], "size_bytes": measured[2],
            "replication_lag_seconds": round(max(lag or 0.0, 0.0), 3), "last_sync_at": utc_iso(last_sync),
            "object_lock_mode": mode, "retention_days": days,
            "retention_until": utc_iso(last_sync + timedelta(days=days))
            if days and last_sync else None}


async def last_pass(conn) -> dict | None:
    names = ("id", "started_at", "finished_at", "trigger", "objects_verified", "corrupt", "restored",
             "custody_chain_valid", "audit_chain_valid")
    row = await (await conn.execute(f"SELECT {', '.join(names)} FROM integrity_passes ORDER BY id DESC LIMIT 1")).fetchone()
    return {**dict(zip(names, row)), "started_at": utc_iso(row[1]), "finished_at": utc_iso(row[2])} if row else None


@app.get("/integrity/status")
async def integrity_status(request: Request):
    async with request.app.state.db.connection() as conn:
        last = await last_pass(conn)
        totals = dict(await (await conn.execute("SELECT status, count(*) FROM integrity_incidents GROUP BY status")).fetchall())
        rows = await (await conn.execute(
            "SELECT id, detected_at, node, object_key, expected_sha256, found_sha256, status, resolved_at"
            " FROM integrity_incidents ORDER BY id DESC LIMIT 20")).fetchall()
    incidents = [{"id": r[0], "detected_at": utc_iso(r[1]), "node": r[2], "object_key": r[3], "expected_sha256": r[4],
                  "found_sha256": r[5], "status": r[6], "resolved_at": utc_iso(r[7])} for r in rows]
    healthy = bool(last) and last["custody_chain_valid"] and last["audit_chain_valid"] and not totals.get("open")
    return {"status": "valid" if healthy else "pending" if not last else "alert",
            "last_verification_at": last["finished_at"] if last else None, "last_pass": last,
            "incidents_total": sum(totals.values()), "incidents_open": totals.get("open", 0),
            "restorations_total": totals.get("restored", 0), "incidents": incidents}


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    if not is_jury(request):
        return JSONResponse({"detail": "jeton invalide ou absent"},
                            status_code=403 if "authorization" in request.headers else 401)
    async with request.app.state.db.connection() as conn:
        asked_at = (await (await conn.execute("SELECT clock_timestamp()")).fetchone())[0]
        await conn.execute("NOTIFY hk_verify")
    for _ in range(100):                            # le worker fait le passage ; on attend son résultat
        await asyncio.sleep(0.2)
        async with request.app.state.db.connection() as conn:
            last = await last_pass(conn)
        if last and datetime.fromisoformat(last["started_at"]) > asked_at:
            return {"status": "verified", **last}
    return JSONResponse({"status": "scheduled"}, status_code=202)
