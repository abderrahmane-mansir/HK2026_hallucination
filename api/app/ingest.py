"""Réception d'un lot : POST /ingest/batch.

Étapes : 7 contrôles dans l'ordre -> nettoyage et chiffrement -> une transaction
(événements + maillon de garde + copies en attente) -> réponse 202.
Un lot refusé s'arrête au premier contrôle raté et ne laisse qu'une ligne dans `rejections`.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import os
import re
import time
import zlib
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

import orjson
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import hklib
from .privacy import KeyRing, Pseudonymizer, Scrubber

log = logging.getLogger("hk.ingest")
MAX_BODY = 16 * 1024 * 1024
MAX_SKEW_S = 120
POW_LIMIT = 20_000          # événements/s au-delà desquels on exige 8 bits
HTTP_CODES = {"structure": 422, "pow": 429, "hash": 422, "key": 403, "signature": 403, "clock": 422, "replay": 409}
WRITERS = 3                 # écrivains simultanés vers la base
MAX_GROUP = 4               # lots validés au plus dans une même transaction


class Rejected(Exception):
    def __init__(self, cause: str):
        super().__init__(cause)
        self.cause = cause


# --- contrôle 1 : structure (équivalent de KIT/contracts/*.schema.json) ------------

_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}").fullmatch
_HEX64 = re.compile(r"[0-9a-f]{64}").fullmatch
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}").fullmatch
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})").fullmatch
BATCH_FIELDS = {"batch_id", "created_at", "source_module", "public_key", "payload_hash", "signature",
                "pow_challenge", "pow_nonce", "pow_difficulty", "logs"}
EVENT_FIELDS = {"log_id", "timestamp", "source_type", "source_node", "src_ip", "dst_ip", "subject_id",
                "actor", "action", "status", "free_text", "event_type"}
SOURCE_TYPES = {"http", "ssh", "db"}
EVENT_TYPES = {"normal", "ddos", "brute_force", "sqli", "secret_leak"}


def parse_date(text) -> datetime:
    if type(text) is not str or not _DATE(text):
        raise Rejected("structure")
    try:
        return datetime.fromisoformat(text.upper())
    except ValueError:
        raise Rejected("structure") from None


def _text(value, low: int, high: int) -> bool:
    return type(value) is str and low <= len(value) <= high


def check_structure(b) -> None:
    if type(b) is not dict or b.keys() != BATCH_FIELDS:
        raise Rejected("structure")
    logs = b["logs"]
    if not (_text(b["batch_id"], 36, 36) and _UUID(b["batch_id"])
            and _text(b["source_module"], 1, 64) and "\x00" not in b["source_module"]
            and _text(b["public_key"], 80, 1024) and _B64(b["public_key"])
            and _text(b["payload_hash"], 64, 64) and _HEX64(b["payload_hash"])
            and _text(b["signature"], 80, 256) and _B64(b["signature"])
            and _text(b["pow_challenge"], 8, 128)
            and type(b["pow_nonce"]) is int and 0 <= b["pow_nonce"] < 2**63
            and type(b["pow_difficulty"]) is int and b["pow_difficulty"] in (6, 8)
            and type(logs) is list and 1 <= len(logs) <= 500):
        raise Rejected("structure")
    parse_date(b["created_at"])
    for e in logs:
        if type(e) is not dict or e.keys() != EVENT_FIELDS:
            raise Rejected("structure")
        if not (type(e["log_id"]) is str and _UUID(e["log_id"])
                and type(e["source_type"]) is str and e["source_type"] in SOURCE_TYPES
                and type(e["event_type"]) is str and e["event_type"] in EVENT_TYPES
                and _text(e["source_node"], 1, 64)
                and _text(e["src_ip"], 2, 45) and _text(e["dst_ip"], 2, 45)
                and _text(e["subject_id"], 1, 128) and _text(e["actor"], 1, 128)
                and _text(e["action"], 1, 512) and _text(e["free_text"], 0, 4096)
                and type(e["status"]) is int and 0 <= e["status"] <= 599):
            raise Rejected("structure")
        parse_date(e["timestamp"])


# --- contrôle 2 : fenêtre glissante d'une seconde ----------------------------------

class RateWindow:
    """Nombre d'événements reçus pendant la dernière seconde."""

    def __init__(self):
        self._items, self._total = deque(), 0

    def add(self, count: int) -> int:
        self._items.append((time.monotonic(), count))
        self._total += count
        return self.total()

    def total(self) -> int:
        limit = time.monotonic() - 1.0
        while self._items and self._items[0][0] <= limit:
            self._total -= self._items.popleft()[1]
        return self._total


def required_bits(events_in_window: int) -> int:
    return 8 if events_in_window > POW_LIMIT else 6


# --- écriture groupée des refus ------------------------------------------------------

class RejectionWriter:
    """Pendant une inondation, regroupe les refus simultanés dans un seul INSERT."""

    def __init__(self, db):
        self.db, self.queue = db, asyncio.Queue()

    async def add(self, row: tuple) -> None:
        done = asyncio.get_running_loop().create_future()
        await self.queue.put((row, done))
        await done

    async def run(self) -> None:
        while True:
            items = [await self.queue.get()]
            while not self.queue.empty() and len(items) < 500:
                items.append(self.queue.get_nowait())
            try:
                columns = [list(c) for c in zip(*(row for row, _ in items))]
                async with self.db.connection() as conn:
                    await conn.execute(
                        "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code)"
                        " SELECT * FROM unnest(%s::text[], %s::text[], %s::text[], %s::int[])", columns)
            except Exception as exc:  # noqa: BLE001 - le refus reste un refus même si la base redémarre
                log.warning("refus non enregistrés : %s", type(exc).__name__)
            finally:
                for _, done in items:
                    if not done.done():
                        done.set_result(None)


# --- le traitement complet ----------------------------------------------------------

_COPY_ESCAPE = str.maketrans({"\\": "\\\\", "\t": "\\t", "\n": "\\n", "\r": "\\r", "\x00": ""})
_COPY_SPECIAL = re.compile("[\\\\\t\n\r\x00]").search


def copy_text(text: str) -> str:
    """Échappe un texte pour COPY ; presque aucun n'en a besoin, d'où le contrôle rapide."""
    return text.translate(_COPY_ESCAPE) if _COPY_SPECIAL(text) else text


_COPY_SQL = ("COPY events (log_id, batch_id, event_ts, source_type, source_node, src_ip_pseudo, dst_ip_pseudo,"
             " subject_pseudo, actor_pseudo, action, status, event_type, content_masked, leaf_index, leaf_hash) FROM STDIN")
_CUSTODY_SQL = (
    "WITH lots AS (SELECT * FROM unnest(%s::uuid[], %s::text[], %s::text[], %s::text[], %s::int[], %s::text[], %s::text[],"
    " %s::text[], %s::text[], %s::bigint[], %s::int[], %s::text[], %s::text[], %s::bigint[]) WITH ORDINALITY"
    " AS l(batch_id, source_module, key_fingerprint, created_at, event_count, payload_hash, merkle_root, previous_hash,"
    " current_hash, pow_nonce, pow_difficulty, object_key, object_sha256, object_size, rang)),"
    " c AS (INSERT INTO custody (batch_id, source_module, key_fingerprint, created_at, event_count, payload_hash,"
    " merkle_root, previous_hash, current_hash, signature_valid, pow_nonce, pow_difficulty, object_key, object_sha256, object_size)"
    " SELECT batch_id, source_module, key_fingerprint, created_at, event_count, payload_hash, merkle_root, previous_hash,"
    " current_hash, true, pow_nonce, pow_difficulty, object_key, object_sha256, object_size FROM lots ORDER BY rang)"
    " INSERT INTO replication_queue (node, batch_id) SELECT node, batch_id FROM lots, unnest(ARRAY['n1','n2','n3']) AS node ORDER BY rang")


@dataclass
class Prepared:
    """Un lot contrôlé et nettoyé, prêt à être enregistré."""
    batch_id: str
    rows: str                       # lignes de la table events
    link: tuple                     # champs du maillon de garde, sans les deux hash de chaîne
    archive: bytes                  # objet à copier sur N1, N2 et N3
    manifest: bytes
    done: asyncio.Future            # reçoit le hash du maillon une fois le lot validé


class Committer:
    """Enregistre les lots : les événements en parallèle, les maillons de garde un groupe à la fois.

    Écrire les lignes d'événements est long mais indépendant d'un lot à l'autre : plusieurs écrivains s'en chargent.
    Prendre la tête de chaîne est court mais exclusif : un verrou le protège jusqu'à la validation, donc aucune branche
    (et la contrainte UNIQUE de previous_hash le garantit encore en base).
    """

    def __init__(self, db):
        self.db, self.queue, self.head, self.pending = db, asyncio.Queue(), None, {}
        self.chain = asyncio.Lock()

    def submit(self, item: Prepared) -> None:
        if item.batch_id in self.pending:               # le même lot est déjà en cours d'enregistrement
            raise Rejected("replay")
        self.pending[item.batch_id] = item.done
        item.done.add_done_callback(lambda _: self.pending.pop(item.batch_id, None))
        self.queue.put_nowait(item)

    async def settle(self) -> None:
        """Attend la fin des lots déjà préparés (utilisé par l'effacement)."""
        if self.pending:
            await asyncio.wait(set(self.pending.values()), timeout=10)

    async def run(self) -> None:
        await asyncio.gather(*(self._writer() for _ in range(WRITERS)))

    async def _writer(self) -> None:
        while True:
            group = [await self.queue.get()]
            while not self.queue.empty() and len(group) < MAX_GROUP:
                group.append(self.queue.get_nowait())
            try:
                await self._commit(group)
            except Exception:  # noqa: BLE001 - un lot fautif ne doit pas pénaliser ses voisins
                for item in group:
                    try:
                        await self._commit([item])
                    except Exception as exc:  # noqa: BLE001
                        if not item.done.done():
                            item.done.set_exception(exc)

    async def _commit(self, group: list[Prepared]) -> None:
        async with self.db.connection() as conn:
            cur = await conn.execute("SELECT batch_id::text FROM custody WHERE batch_id = ANY(%s::uuid[])",
                                     ([item.batch_id for item in group],))
            known = {row[0] for row in await cur.fetchall()}            # contrôle 7 : rejeu
            fresh, hashes_ = [item for item in group if item.batch_id not in known], []
            if fresh:
                async with conn.cursor() as cur, cur.copy(_COPY_SQL) as copy:
                    await copy.write("".join(item.rows for item in fresh))
                await conn.execute("INSERT INTO outbox SELECT * FROM unnest(%b::uuid[], %b::bytea[], %b::bytea[])", (
                    [UUID(item.batch_id) for item in fresh], [item.archive for item in fresh], [item.manifest for item in fresh]))
                async with self.chain:
                    hashes_ = await self._link(conn, fresh)
                    await conn.commit()
                    self.head = hashes_[-1]
        accepted = {item.batch_id: value for item, value in zip(fresh, hashes_)}
        for item in group:
            if item.done.done():
                continue
            if item.batch_id in accepted:
                item.done.set_result(accepted[item.batch_id])
            else:
                item.done.set_exception(Rejected("replay"))

    async def _link(self, conn, fresh: list[Prepared]) -> list[str]:
        """Accroche les lots à la chaîne de garde et programme leurs copies. Appelé sous le verrou `chain`."""
        head, self.head = self.head, None               # en cas d'échec, la tête sera relue en base
        if head is None:
            row = await (await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")).fetchone()
            head = row[0] if row else hklib.GENESIS_HASH
        hashes_, links = [], []
        for item in fresh:
            module, fingerprint, created, count, payload, root, nonce, difficulty, key, sha, size = item.link
            current = hklib.custody_hash(head, item.batch_id, payload, root, created, module, nonce, difficulty)
            links.append((item.batch_id, module, fingerprint, created, count, payload, root, head, current,
                          nonce, difficulty, key, sha, size))
            hashes_.append(current)
            head = current
        await conn.execute(_CUSTODY_SQL, [list(column) for column in zip(*links)])
        return hashes_


class Ingestor:
    def __init__(self, settings, db, metrics):
        self.settings, self.db, self.metrics = settings, db, metrics
        self.window = RateWindow()
        self.pseudo = Pseudonymizer(settings.hmac_key)
        self.scrubber = Scrubber()
        self.keys = KeyRing(settings.master_key)
        self.rejections = RejectionWriter(db)
        self.committer = Committer(db)
        self._trusted_keys: dict[str, ec.EllipticCurvePublicKey] = {}

    async def difficulty_watch(self) -> None:
        """Sans trafic, la difficulté doit quand même redescendre à 6."""
        while True:
            self.publish_difficulty(self.window.total())
            await asyncio.sleep(0.25)

    def publish_difficulty(self, total: int) -> int:
        bits = required_bits(total)
        self.metrics.pow_window_events.set(total)
        self.metrics.pow_difficulty.set(bits)
        return bits

    async def handle(self, body: bytes, client_ip: str) -> tuple[int, dict]:
        started, batch = time.perf_counter(), None
        try:
            if len(body) > MAX_BODY:
                raise Rejected("structure")
            try:
                batch = orjson.loads(body)
            except orjson.JSONDecodeError:
                raise Rejected("structure") from None
            result = await self._accept(batch)
        except Rejected as refusal:
            return await self._reject(refusal.cause, batch, client_ip)
        self.metrics.ingestion_seconds.observe(time.perf_counter() - started)
        self.metrics.batches.labels(result="accepted").inc()
        self.metrics.logs_accepted.inc(result["events"])
        return 202, result

    async def _reject(self, cause: str, batch, client_ip: str) -> tuple[int, dict]:
        fields = batch if type(batch) is dict else {}
        batch_id, module = fields.get("batch_id"), fields.get("source_module")
        batch_id = batch_id.lower() if type(batch_id) is str and _UUID(batch_id) else None
        module = module if type(module) is str else ""
        sender = hklib.pseudonym(self.settings.hmac_key, f"{module}|{client_ip}")
        self.metrics.rejections.labels(cause=cause).inc()
        self.metrics.batches.labels(result="rejected").inc()
        await self.rejections.add((batch_id, sender, cause, HTTP_CODES[cause]))
        return HTTP_CODES[cause], {"detail": "lot refusé", "cause": cause}

    def _check_key(self, public_key_b64: str) -> ec.EllipticCurvePublicKey:
        """La clé de l'enveloppe n'est acceptée que si son empreinte est celle de HK_GENERATOR_KEY_FINGERPRINT."""
        key = self._trusted_keys.get(public_key_b64)
        if key is None:
            try:
                if hklib.key_fingerprint(public_key_b64) != self.settings.generator_key_fingerprint:
                    raise Rejected("key")
                key = hklib.load_public_key(public_key_b64)
            except ValueError:
                raise Rejected("key") from None
            self._trusted_keys[public_key_b64] = key
        return key

    async def _accept(self, batch) -> dict:
        m = self.metrics
        # 1. structure
        if type(batch) is dict and type(batch.get("logs")) is list:
            count = min(len(batch["logs"]), 500)
            m.logs_received.inc(count)
            total = self.window.add(count)
        else:
            total = self.window.total()
        bits = self.publish_difficulty(total)
        check_structure(batch)
        logs = batch["logs"]
        # 2. preuve de travail : un seul SHA-256, sur le hash ANNONCÉ
        if not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], batch["pow_nonce"], bits):
            m.pow_validations.labels(result="rejected").inc()
            raise Rejected("pow")
        m.pow_validations.labels(result="accepted").inc()
        # 3. hash. Chaque événement n'est sérialisé qu'une fois : il sert au hash, à la signature ET à Merkle.
        #    (après le contrôle 1 il n'y a que du texte et des entiers : orjson = hklib.canonical_json)
        parts = [orjson.dumps(event, option=orjson.OPT_SORT_KEYS) for event in logs]
        canonical = b"[" + b",".join(parts) + b"]"
        if hashlib.sha256(canonical).hexdigest() != batch["payload_hash"]:
            raise Rejected("hash")
        # 4. la bonne clé   5. la bonne signature
        key = self._check_key(batch["public_key"])
        try:
            key.verify(base64.b64decode(batch["signature"], validate=True), canonical, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError):
            raise Rejected("signature") from None
        # 6. fraîcheur
        age = (datetime.now(timezone.utc) - parse_date(batch["created_at"])).total_seconds()
        if abs(age) >= MAX_SKEW_S:
            raise Rejected("clock")
        # 7. rejeu : vérifié par l'unique écrivain, au moment d'enregistrer (voir Committer)
        return await self._store(batch, batch["batch_id"].lower(), parts)

    async def _store(self, batch: dict, batch_id: str, parts: list[bytes]) -> dict:
        logs, fingerprint = batch["logs"], self.settings.generator_key_fingerprint
        leaves = [hashlib.sha256(part).digest() for part in parts]
        root = hklib.merkle_root(leaves)
        ciphers = await self.keys.ciphers(self.db, {self.pseudo(e["subject_id"]) for e in logs})
        rows, archived = self._sanitize(logs, batch_id, leaves, ciphers)

        archive = orjson.dumps({"format": "hk2026-archive/1", "batch_id": batch_id, "created_at": batch["created_at"],
                                "source_module": batch["source_module"], **archived})
        sha, object_key = hashlib.sha256(archive).hexdigest(), f"batches/{batch_id}.json"
        manifest = orjson.dumps({
            "format": "hk2026-manifest/1", "batch_id": batch_id, "created_at": batch["created_at"],
            "source_module": batch["source_module"], "event_count": len(logs), "payload_hash": batch["payload_hash"],
            "key_fingerprint": fingerprint, "signature": batch["signature"],
            "merkle_root": root, "merkle_leaves": [leaf.hex() for leaf in leaves],
            "object_key": object_key, "object_sha256": sha, "object_size": len(archive)})

        item = Prepared(
            batch_id=batch_id, rows=rows, archive=archive, manifest=manifest, done=asyncio.get_running_loop().create_future(),
            link=(batch["source_module"], fingerprint, batch["created_at"], len(logs), batch["payload_hash"], root,
                  batch["pow_nonce"], batch["pow_difficulty"], object_key, sha, len(archive)))
        self.committer.submit(item)
        current = await item.done
        return {"status": "accepted", "batch_id": batch_id, "events": len(logs), "merkle_root": root,
                "custody_hash": current}

    def _sanitize(self, logs, batch_id, leaves, ciphers) -> tuple[str, dict]:
        """Produit les lignes pseudonymisées (Hot) et le contenu de l'objet archivé (N1/N2/N3).

        Dans l'archive, les données personnelles d'un sujet forment UN bloc chiffré avec SA clé.
        """
        pseudo, clean, rows, public = self.pseudo, self.scrubber.clean, [], []
        secrets, people = {}, {}
        for i, e in enumerate(logs):
            personal, texts = (e["subject_id"], e["actor"], e["src_ip"], e["dst_ip"]), []
            for field in ("source_node", "action", "free_text"):
                text, found = clean(e[field])
                if found:
                    for kind, n in found.items():
                        secrets[kind] = secrets.get(kind, 0) + n
                for value in personal:
                    if value in text and len(value) >= 4:
                        text = text.replace(value, "[ID]")
                texts.append(text)
            node, action, content = texts
            subject, log_id = pseudo(personal[0]), e["log_id"].lower()
            if ciphers[subject] is None:    # personne déjà effacée : on ne recommence pas à la suivre
                content = "[EFFACÉ]"
            else:
                block = people.get(subject)
                if block is None:
                    block = people[subject] = {"subject_id": personal[0], "events": {}}
                block["events"][str(i)] = (personal[2], personal[3], personal[1], content)
            public.append((log_id, e["timestamp"], e["source_type"], node, action, e["status"], e["event_type"], subject))
            rows.append("\t".join((
                log_id, batch_id, e["timestamp"], e["source_type"], copy_text(node),
                pseudo(personal[2]), pseudo(personal[3]), subject, pseudo(personal[1]), copy_text(action),
                str(e["status"]), e["event_type"], copy_text(content), str(i), leaves[i].hex())) + "\n")
        for kind, n in secrets.items():
            self.metrics.secret_redactions.labels(kind=kind).inc(n)
        return "".join(rows), {
            "columns": ("log_id", "timestamp", "source_type", "source_node", "action", "status", "event_type", "key_ref"),
            "events": public,
            "sealed": {s: seal(ciphers[s], batch_id, s, block) for s, block in people.items()}}


def seal(cipher, batch_id: str, subject: str, block: dict) -> str:
    """AES-256-GCM ; le lot et le sujet sont liés au bloc, qui ne peut donc pas être déplacé ailleurs."""
    nonce = os.urandom(12)
    sealed = cipher.encrypt(nonce, zlib.compress(orjson.dumps(block), 1), f"{batch_id}:{subject}".encode())
    return base64.b64encode(nonce + sealed).decode()


def unseal(cipher, batch_id: str, subject: str, sealed: str) -> dict:
    """Retrouve {"subject_id", "events": {rang: [src_ip, dst_ip, actor, free_text]}}."""
    raw = base64.b64decode(sealed)
    return orjson.loads(zlib.decompress(cipher.decrypt(raw[:12], raw[12:], f"{batch_id}:{subject}".encode())))
