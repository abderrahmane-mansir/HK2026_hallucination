"""Partie 5 : enquêter sans surveiller.

  GET  /forensics/search            recherche réservée, masquée, limitée et auditée
  POST /privacy/erase/{subject_id}  crypto-effacement (jeton du jury + deux approbations)
  GET  /privacy/status/{subject_id} l'effacement a-t-il eu lieu ? rien d'autre
  GET  /audit/access                le journal des accès
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import re
from collections import defaultdict
from datetime import datetime

import orjson
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from . import audit, hklib
from .ingest import unseal

log = logging.getLogger("hk.forensics")
router = APIRouter()
PAGE_MAX = 100              # résultats par page (imposé par le sujet)
DEPTH_MAX = 500             # profondeur maximale d'une recherche : page x taille
QUOTA_WINDOW_S = 600
QUOTA_CASE, QUOTA_HOST = 1000, 5000  # résultats sur 10 minutes, par dossier et par poste (changer de dossier ne suffit pas)
ERASED = "[EFFACÉ]"

_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}").fullmatch
_PSEUDO = re.compile(r"[0-9a-f]{16}").fullmatch
_HASH = re.compile(r"[0-9a-f]{64}").fullmatch
_EVENT = ("log_id::text, batch_id::text, event_ts, source_type, source_node, src_ip_pseudo, dst_ip_pseudo, subject_pseudo,"
          " actor_pseudo, action, status, event_type, content_masked, leaf_index, leaf_hash")
_EVENT_NAMES = ("log_id", "batch_id", "timestamp", "source_type", "source_node", "src_ip_pseudo", "dst_ip_pseudo",
                "subject_pseudo", "actor_pseudo", "action", "status", "event_type", "content", "leaf_index", "leaf_hash")
_LINK = ("batch_id::text, source_module, received_at, created_at, payload_hash, merkle_root, previous_hash, current_hash,"
         " signature_valid, pow_nonce, pow_difficulty, storage, integrity_status, event_count, object_key, object_sha256, seq")
_LINK_NAMES = ("batch_id", "source_module", "received_at", "created_at", "payload_hash", "merkle_root", "previous_hash",
               "current_hash", "signature_valid", "pow_nonce", "pow_difficulty", "storage", "integrity_status",
               "event_count", "object_key", "object_sha256", "seq")


class Denied(Exception):
    def __init__(self, reason: str, detail: str, code: int = 403):
        super().__init__(reason)
        self.reason, self.detail, self.code = reason, detail, code


def same(given: str | None, expected: str) -> bool:
    """Comparaison en temps constant ; un secret attendu vide n'autorise jamais rien."""
    return bool(expected) and given is not None and hmac.compare_digest(given.encode(), expected.encode())


def approvals(request: Request) -> tuple[bool, bool]:
    s, h = request.app.state.settings, request.headers
    return same(h.get("x-hk-approval-a"), s.approval_a), same(h.get("x-hk-approval-b"), s.approval_b)


def is_jury(request: Request) -> bool:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return scheme.lower() == "bearer" and same(token.strip(), request.app.state.settings.jury_token)


async def within_quota(conn, scopes: dict, count: int) -> bool:
    """Le verrou reste acquis jusqu'au commit de l'audit. Aucun compteur en mémoire."""
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (audit.AUDIT_LOCK,))
    row = await (await conn.execute("""
        SELECT COALESCE(sum((details->>'results')::int) FILTER (WHERE details->>'case_scope' = %s), 0),
               COALESCE(sum((details->>'results')::int) FILTER (WHERE details->>'host_scope' = %s), 0)
          FROM audit_log
         WHERE action = 'forensic_search' AND result = 'allowed'
           AND at >= clock_timestamp() - make_interval(secs => %s)
    """, (scopes["case_scope"], scopes["host_scope"], QUOTA_WINDOW_S))).fetchone()
    return row[0] + count <= QUOTA_CASE and row[1] + count <= QUOTA_HOST


def _clean(request: Request, text: str | None, size: int) -> str | None:
    """Les en-têtes sont saisis à la main : on masque secrets, IP et e-mails avant de les journaliser."""
    return request.app.state.ingestor.scrubber.clean(text)[0][:size] if text else None


async def record(request: Request, conn, action: str, result: str, details: dict) -> str:
    h = request.headers
    value = await audit.append(conn, action, result, role=_clean(request, h.get("x-hk-role"), 40),
                               case_id=_clean(request, h.get("x-hk-case-id"), 80),
                               reason=_clean(request, h.get("x-hk-reason"), 300), details=details)
    request.app.state.metrics.audit_entries.labels(action=action, result=result).inc()
    return value


async def refuse(request: Request, denied: Denied, action: str, details: dict) -> JSONResponse:
    m = request.app.state.metrics
    m.forensic_access.labels(result="denied").inc()
    m.forensic_denials.labels(reason=denied.reason).inc()
    async with request.app.state.db.connection() as conn:
        await record(request, conn, action, "denied", {**details, "motif": denied.reason})
    return JSONResponse({"detail": denied.detail, "reason": denied.reason}, status_code=denied.code)


def require_investigator(request: Request, full: bool = True) -> None:
    h = request.headers
    if h.get("x-hk-role", "").strip() != "investigator":
        raise Denied("role", "rôle investigator requis (X-HK-Role)")
    if full and not h.get("x-hk-case-id", "").strip():
        raise Denied("case", "numéro de dossier requis (X-HK-Case-ID)")
    if full and not 20 <= len(h.get("x-hk-reason", "").strip()) <= 300:
        raise Denied("reason", "justification de 20 à 300 caractères requise (X-HK-Reason)")


def paging(request: Request) -> tuple[int, int]:
    try:
        page, limit = int(request.query_params.get("page", 1)), int(request.query_params.get("limit", 20))
    except ValueError:
        raise Denied("export", "page et limit doivent être des nombres") from None
    if page < 1 or limit < 1 or limit > PAGE_MAX or page * limit > DEPTH_MAX:
        raise Denied("export", f"export massif refusé : {PAGE_MAX} résultats par page, {DEPTH_MAX} par recherche")
    return page, limit


# --- recherche ----------------------------------------------------------------------

@router.get("/forensics/search")
async def forensics_search(request: Request):
    app, raw = request.app, request.query_params.get("q", "").strip()
    query = raw.lower()
    known = bool(_UUID(query) or _PSEUDO(query) or _HASH(query))
    # Une saisie libre peut être une IP ou un nom : seul son pseudonyme entre dans le journal.
    trace = {"q": query if known else "hmac:" + app.state.ingestor.pseudo(raw)}
    client = request.client.host if request.client else ""
    scopes = {
        "case_scope": app.state.ingestor.pseudo("case:" + request.headers.get("x-hk-case-id", "").strip()),
        "host_scope": app.state.ingestor.pseudo("host:" + client),
    }
    try:
        require_investigator(request)
        page, limit = paging(request)
        if raw in ("", "*", "%"):
            raise Denied("export", "export massif refusé : précisez log_id, batch_id, IP pseudonymisée ou hash")
    except Denied as denied:
        return await refuse(request, denied, "export" if denied.reason == "export" else "forensic_denied", trace)
    if not known:
        async with app.state.db.connection() as conn:
            await record(request, conn, "forensic_search", "failed", {**trace, "motif": "format"})
        return JSONResponse({"detail": "q doit être un log_id, un batch_id, une IP pseudonymisée (16 hex) ou un hash (64 hex)"},
                            status_code=422)
    approved = approvals(request)
    decrypt = all(approved)
    partial = not decrypt and any(request.headers.get(f"x-hk-approval-{x}") for x in "ab")

    if partial:
        return await refuse(request, Denied("approval", "deux approbations requises"), "forensic_decrypt", trace)
    events, links, leaves = await _find(app, query, (page - 1) * limit, limit)
    secrets = await _decrypt(app, events, links) if decrypt and events else {}
    results = await asyncio.to_thread(_proofs, query, events, links, leaves, secrets)

    async with app.state.db.connection() as conn:
        if not await within_quota(conn, scopes, len(results)):
            await record(request, conn, "export", "denied", {**trace, "motif": "export"})
            app.state.metrics.forensic_denials.labels(reason="export").inc()
            app.state.metrics.forensic_access.labels(result="denied").inc()
            return JSONResponse({"detail": "quota de consultation atteint", "reason": "export"}, status_code=429)
        revealed = sum(r["log"]["decrypted"] for r in results)
        await record(request, conn, "forensic_search", "allowed",
                     {**trace, **scopes, "results": len(results), "page": page, "decrypted": bool(revealed)})
        if revealed:
            await record(request, conn, "forensic_decrypt", "allowed", {**trace, "results": revealed})
    app.state.metrics.forensic_access.labels(result="allowed").inc()
    if not results:
        return JSONResponse({"detail": "aucun résultat", "query": query}, status_code=404)
    return {**results[0], "decrypted": results[0]["log"]["decrypted"], "page": page, "limit": limit, "count": len(results), "results": results}


async def _find(app, query: str, offset: int, limit: int):
    """Événements correspondants, leurs maillons de garde et les feuilles Merkle de leurs lots."""
    async with app.state.db.connection() as conn:
        async def rows(sql, *args):
            return await (await conn.execute(sql, args)).fetchall()

        async def events_where(condition, *args):
            return await rows(f"SELECT {_EVENT} FROM events WHERE {condition}"
                              f" ORDER BY received_at DESC, leaf_index LIMIT %s OFFSET %s", *args, limit, offset)

        batch = None
        if _PSEUDO(query):
            found = await events_where("src_ip_pseudo = %s", query)
            if not found:
                found = await events_where("dst_ip_pseudo = %s", query)
        elif _UUID(query):
            found = await events_where("log_id = %s", query)
            batch = None if found else query
        else:
            match = await rows("SELECT batch_id::text FROM custody WHERE %s IN (payload_hash, merkle_root, current_hash,"
                               " previous_hash, object_sha256) ORDER BY (%s = previous_hash) LIMIT 1", query, query)
            batch = match[0][0] if match else None
            found = [] if batch else await events_where("leaf_hash = %s", query)
        if batch:
            found = await rows(f"SELECT {_EVENT} FROM events WHERE batch_id = %s ORDER BY leaf_index LIMIT %s OFFSET %s",
                               batch, limit, offset)
        events = [dict(zip(_EVENT_NAMES, row)) for row in found]
        batches = list({e["batch_id"] for e in events} | ({batch} if batch else set()))
        links = {row[0]: dict(zip(_LINK_NAMES, row)) for row in await rows(
            f"SELECT {_LINK} FROM custody WHERE batch_id = ANY(%s::uuid[])", batches)}
        leaves = defaultdict(list)
        for batch_id, leaf in await rows("SELECT batch_id::text, leaf_hash FROM events WHERE batch_id = ANY(%s::uuid[])"
                                         " ORDER BY batch_id, leaf_index", batches):
            leaves[batch_id].append(leaf)
        # Maillon précédent : pour confirmer que le lot est bien accroché à la chaîne.
        previous = {row[0] for row in await rows("SELECT current_hash FROM custody WHERE current_hash = ANY(%s)",
                                                 [link["previous_hash"] for link in links.values()])}
    for link in links.values():
        link["chain_valid"] = (
            (link["previous_hash"] in previous or link["previous_hash"] == hklib.GENESIS_HASH)
            and link["current_hash"] == hklib.custody_hash(
                link["previous_hash"], link["batch_id"], link["payload_hash"], link["merkle_root"], link["created_at"],
                link["source_module"], link["pow_nonce"], link["pow_difficulty"]))
    if batch and not events and batch in links:         # plus de 24 h : la base rapide est vidée, l'archive reste
        events, leaves[batch] = await _from_archive(app, links[batch], offset, limit)
    return events, links, leaves


async def read_archive(app, link: dict, manifest: bool = False) -> dict | None:
    """Lit l'archive du lot sur le premier nœud dont la copie a le bon hash."""
    def read(node: str, info: dict) -> bytes:
        key, version = (info["manifest_key"], info["manifest_version_id"]) if manifest else (info["key"], info["version_id"])
        response = app.state.minio[node].get_object("logs", key, version_id=version)
        try:
            return response.read()
        finally:
            response.close()
            response.release_conn()

    for node in ("n2", "n3") if manifest else ("n1", "n2", "n3"):
        if node in link["storage"]:
            try:
                data = await asyncio.to_thread(read, node, link["storage"][node])
            except Exception as exc:  # noqa: BLE001 - nœud en panne ou copie altérée : on essaie le suivant
                log.warning("lecture %s : %s", node, type(exc).__name__)
                continue
            if manifest or hashlib.sha256(data).hexdigest() == link["object_sha256"]:
                return orjson.loads(data)
    return None


async def _from_archive(app, link: dict, offset: int, limit: int):
    archive, manifest = await read_archive(app, link), await read_archive(app, link, manifest=True)
    if not archive or not manifest:
        return [], []
    leaves, events = manifest["merkle_leaves"], []
    for i, row in list(enumerate(archive["events"]))[offset:offset + limit]:
        e = dict(zip(archive["columns"], row))
        events.append({**e, "batch_id": link["batch_id"], "subject_pseudo": e["key_ref"], "src_ip_pseudo": None,
                       "dst_ip_pseudo": None, "actor_pseudo": None, "content": "[ARCHIVÉ]", "leaf_index": i, "leaf_hash": leaves[i]})
    return events, leaves


async def _decrypt(app, events: list[dict], links: dict) -> dict:
    """{(lot, rang): données} ; les clés sont relues en base à chaque fois : une clé détruite l'est tout de suite."""
    subjects = list({e["subject_pseudo"] for e in events if e["subject_pseudo"]})
    ring = app.state.ingestor.keys
    async with app.state.db.connection() as conn:
        rows = await (await conn.execute("SELECT subject_pseudo, wrapped_key FROM subject_keys"
                                         " WHERE subject_pseudo = ANY(%s) AND wrapped_key IS NOT NULL", (subjects,))).fetchall()
    ciphers = {s: AESGCM(ring.unwrap(s, bytes(w))) for s, w in rows}
    batches = {e["batch_id"] for e in events if e["subject_pseudo"] in ciphers}
    archives = dict(zip(batches, await asyncio.gather(*(read_archive(app, links[b]) for b in batches))))
    out, blocks = {}, {}
    for e in events:
        batch, subject = e["batch_id"], e["subject_pseudo"]
        if subject not in ciphers or not archives.get(batch) or subject not in archives[batch]["sealed"]:
            continue
        if (batch, subject) not in blocks:
            blocks[batch, subject] = unseal(ciphers[subject], batch, subject, archives[batch]["sealed"][subject])
        block = blocks[batch, subject]
        src, dst, actor, text = block["events"][str(e["leaf_index"])]
        out[batch, e["leaf_index"]] = {"src_ip": src, "dst_ip": dst, "subject_id": block["subject_id"],
                                       "actor": actor, "free_text": text}
    return out


def _proofs(query: str, events: list[dict], links: dict, leaves: dict, secrets: dict) -> list[dict]:
    trees = {b: [bytes.fromhex(x) for x in values] for b, values in leaves.items()}
    results = []
    for e in events:
        link, tree, i = links[e["batch_id"]], trees[e["batch_id"]], e["leaf_index"]
        siblings = hklib.merkle_proof(tree, i)
        plain = secrets.get((e["batch_id"], i))
        erased = e["content"] == ERASED
        valid = hklib.verify_merkle_proof(e["leaf_hash"], siblings, link["merkle_root"])
        if erased or not (valid and link["chain_valid"] and link["signature_valid"]):
            plain = None
        stamp = e["timestamp"]
        results.append({
            "query": query,
            "log": {"log_id": e["log_id"], "decrypted": bool(plain), "content": orjson.dumps(plain).decode() if plain else e["content"],
                    "timestamp": audit.iso(stamp) if isinstance(stamp, datetime) else stamp,
                    **{k: e[k] for k in ("source_type", "source_node", "action", "status", "event_type", "src_ip_pseudo",
                                         "dst_ip_pseudo", "subject_pseudo", "actor_pseudo")}},
            "merkle_proof": {"leaf_hash": e["leaf_hash"], "leaf_index": i, "siblings": siblings, "root": link["merkle_root"],
                             "valid": valid},
            "custody": {"batch_id": link["batch_id"], "source_module": link["source_module"],
                        "received_at": audit.iso(link["received_at"]), "created_at": link["created_at"],
                        "storage_nodes": sorted(link["storage"]), "chain_valid": link["chain_valid"],
                        "signature_valid": link["signature_valid"],
                        "integrity_status": "erased" if erased else link["integrity_status"],
                        "payload_hash": link["payload_hash"], "object_sha256": link["object_sha256"],
                        "previous_hash": link["previous_hash"], "current_hash": link["current_hash"]}})
    return results


# --- crypto-effacement ----------------------------------------------------------------

@router.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    app, m = request.app, request.app.state.metrics
    pseudo = app.state.ingestor.pseudo(subject_id)
    problem = None
    if not is_jury(request):
        problem = (401 if "authorization" not in request.headers else 403, "jeton invalide ou absent", "token")
    elif not all(approvals(request)):
        problem = (403, "les deux approbations sont requises", "approval")
    if problem:
        m.privacy_erasure.labels(result="failed").inc()
        m.forensic_denials.labels(reason="approval").inc()
        async with app.state.db.connection() as conn:
            await record(request, conn, "erase", "denied", {"subject": pseudo, "motif": problem[2]})
        return JSONResponse({"detail": problem[1]}, status_code=problem[0])

    async with app.state.db.connection() as conn:
        row = await (await conn.execute("SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s"
                                        " FOR UPDATE", (pseudo,))).fetchone()
        if row is None:
            await record(request, conn, "erase", "failed", {"subject": pseudo, "motif": "inconnu"})
        elif row[0] is not None:
            key_ref = hashlib.sha256(bytes(row[0])).hexdigest()[:16]        # référence de la clé, pas la clé
            destroyed_at = (await (await conn.execute(
                "UPDATE subject_keys SET wrapped_key = NULL, destroyed_at = clock_timestamp() WHERE subject_pseudo = %s"
                " RETURNING destroyed_at", (pseudo,))).fetchone())[0]
            proof = await record(request, conn, "erase", "success",
                                 {"subject": pseudo, "key_ref": key_ref, "destroyed_at": audit.iso(destroyed_at)})
    if row is None:
        m.privacy_erasure.labels(result="failed").inc()
        return JSONResponse({"detail": "sujet inconnu"}, status_code=404)
    if row[0] is None:
        return {"status": "already_erased", "subject": pseudo, "erased_at": audit.iso(row[1])}
    # La clé est détruite. On nettoie aussi la mémoire et la base rapide ; les archives WORM restent intactes.
    app.state.ingestor.keys.erase(pseudo)
    await app.state.ingestor.committer.settle()
    async with app.state.db.connection() as conn:
        cur = await conn.execute("UPDATE events SET content_masked = %s, src_ip_pseudo = NULL, dst_ip_pseudo = NULL,"
                                 " actor_pseudo = NULL WHERE subject_pseudo = %s", (ERASED, pseudo))
        cleaned = cur.rowcount
    m.privacy_erasure.labels(result="success").inc()
    return {"status": "erased", "subject": pseudo, "erased_at": audit.iso(destroyed_at), "destroyed_key_ref": key_ref,
            "hot_rows_cleaned": cleaned, "audit_proof": proof}


@router.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    """Un sujet inconnu et un sujet non effacé donnent la même réponse : on ne révèle pas qui est dans les logs."""
    async with request.app.state.db.connection() as conn:
        row = await (await conn.execute("SELECT destroyed_at FROM subject_keys WHERE subject_pseudo = %s"
                                        " AND wrapped_key IS NULL", (request.app.state.ingestor.pseudo(subject_id),))).fetchone()
    return {"erased": row is not None, "erased_at": audit.iso(row[0]) if row else None}


# --- lecture du journal -----------------------------------------------------------------

@router.get("/audit/access")
async def audit_access(request: Request):
    try:
        require_investigator(request, full=False)
        page, limit = paging(request)
        since, until = (datetime.fromisoformat(v) if (v := request.query_params.get(k)) else None for k in ("since", "until"))
    except Denied as denied:
        return await refuse(request, denied, "audit_denied", {})
    except ValueError:
        return JSONResponse({"detail": "since et until : date ISO-8601"}, status_code=422)
    filters = {k: request.query_params.get(k) or None for k in ("action", "result", "case_id")}
    where = ("(%s::text IS NULL OR action = %s) AND (%s::text IS NULL OR result = %s) AND (%s::text IS NULL OR case_id = %s)"
             " AND (%s::timestamptz IS NULL OR at >= %s) AND (%s::timestamptz IS NULL OR at <= %s)")
    args = [v for value in (*filters.values(), since, until) for v in (value, value)]
    async with request.app.state.db.connection() as conn:
        total = (await (await conn.execute(f"SELECT count(*) FROM audit_log WHERE {where}", args)).fetchone())[0]
        rows = await (await conn.execute(f"SELECT seq, {audit.COLUMNS} FROM audit_log WHERE {where}"
                                         " ORDER BY seq DESC LIMIT %s OFFSET %s", [*args, limit, (page - 1) * limit])).fetchall()
        last = await (await conn.execute("SELECT audit_chain_valid FROM integrity_passes ORDER BY id DESC LIMIT 1")).fetchone()
    names = ["seq", *audit.COLUMNS.split(", ")]
    entries = [{**dict(zip(names, row)), "at": audit.iso(row[1])} for row in rows]
    return {"total": total, "page": page, "limit": limit, "chain_valid": last[0] if last else None, "entries": entries}
