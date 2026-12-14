"""Mission 2. Start reading at receive(), then follow checks 1 through 7."""
import json
import re
import time
from collections import deque
from datetime import datetime, timezone
from typing import Literal

from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from . import hklib, vault
from psycopg.types.json import Jsonb

UUID = r"^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$"
BASE64 = r"^[A-Za-z0-9+/]+={0,2}$"
STAMP = r"^\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(?:\.\d+)?(?:[Zz]|[+-]\d\d:\d\d)$"
CODES = {"structure": 422, "pow": 429, "hash": 422, "key": 403,
         "signature": 403, "clock": 422, "replay": 409}


def timestamp(text):
    return datetime.fromisoformat(text.upper().replace("Z", "+00:00"))


class StrictInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    @field_validator("timestamp", "created_at", check_fields=False)
    @classmethod
    def valid_date(cls, value):
        timestamp(value)
        if value[-6:-5] in ("+", "-") and int(value[-2:]) > 59:
            raise ValueError("Invalid offset")
        return value  # Keep the exact signed string.


class Event(StrictInput):
    log_id: str = Field(pattern=UUID)
    timestamp: str = Field(pattern=STAMP)
    source_type: Literal["http", "ssh", "db"]
    source_node: str = Field(min_length=1, max_length=64)
    src_ip: str = Field(min_length=2, max_length=45)
    dst_ip: str = Field(min_length=2, max_length=45)
    subject_id: str = Field(min_length=1, max_length=128)
    actor: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=512)
    status: int = Field(ge=0, le=599)
    free_text: str = Field(max_length=4096)
    event_type: Literal["normal", "ddos", "brute_force", "sqli", "secret_leak"]


class Batch(StrictInput):
    batch_id: str = Field(pattern=UUID)
    created_at: str = Field(pattern=STAMP)
    source_module: str = Field(min_length=1, max_length=64, pattern=r"^[^\x00]+$")
    public_key: str = Field(min_length=80, max_length=1024, pattern=BASE64)
    payload_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str = Field(min_length=80, max_length=256, pattern=BASE64)
    pow_challenge: str = Field(min_length=8, max_length=128)
    pow_nonce: int = Field(ge=0, le=2**63-1)  # custody.pow_nonce is bigint
    pow_difficulty: Literal[6, 8]
    logs: list[Event] = Field(min_length=1, max_length=500)


class Window:
    """One rolling second shared by requests on the supplied single API worker."""
    def __init__(self):
        self.entries = deque()
        self.count = 0

    def add(self, now, count=0):
        while self.entries and self.entries[0][0] <= now - 1:
            self.count -= self.entries.popleft()[1]
        if count:
            self.entries.append((now, count))
            self.count += count
        return 8 if self.count > 20_000 else 6

    def publish(self, metrics, count=0):
        bits = self.add(time.monotonic(), count)
        metrics.pow_window_events.set(self.count)
        metrics.pow_difficulty.set(bits)
        return bits


async def reject(request, metrics, data, cause):
    """Store only the rejection receipt, never the body or the client IP."""
    settings = request.app.state.settings
    module = data.get("source_module")
    module = module.encode("utf8", "replace").decode() if isinstance(module, str) else ""
    peer = request.client.host if request.client else ""
    sender = hklib.pseudonym(settings.hmac_key, module + "|" + peer)
    batch_id = data.get("batch_id")
    if not isinstance(batch_id, str) or not re.fullmatch(UUID, batch_id):
        batch_id = None
    async with request.app.state.db.connection() as db:
        await db.execute(
            "INSERT INTO rejections(batch_id,sender_pseudo,cause,http_code) VALUES (%s,%s,%s,%s)",
            (batch_id, sender, cause, CODES[cause]))
    metrics.rejections.labels(cause=cause).inc()
    metrics.batches.labels(result="rejected").inc()
    return JSONResponse({"detail": cause}, status_code=CODES[cause])


async def receive(request, metrics):
    body = await request.body()
    start = time.monotonic()
    state = request.app.state
    settings = state.settings

    # 1. Check the envelope and every event before using their fields.
    data = {}
    try:
        parsed = json.loads(body)
        if isinstance(parsed, dict):
            data = parsed
        logs = data.get("logs")
        count = len(logs) if isinstance(logs, list) else 0
        metrics.logs_received.inc(count)
        bits = state.window.publish(metrics, count)
        batch = Batch.model_validate(data)
    except (ValidationError, ValueError, RecursionError):
        return await reject(request, metrics, data, "structure")

    # 2. Test the announced hash first. Only the server chooses the threshold.
    valid = hklib.pow_ok(batch.pow_challenge, batch.payload_hash, batch.pow_nonce, bits)
    metrics.pow_validations.labels(result="accepted" if valid else "rejected").inc()
    if not valid:
        return await reject(request, metrics, data, "pow")

    # 3. Did any event change?
    if hklib.payload_hash(logs) != batch.payload_hash:
        return await reject(request, metrics, data, "hash")

    # 4. Compare the sender's key against the configured fingerprint.
    try:
        fingerprint = hklib.key_fingerprint(batch.public_key)
    except ValueError:
        return await reject(request, metrics, data, "key")
    if fingerprint != settings.generator_key_fingerprint:
        return await reject(request, metrics, data, "key")

    # 5. Verify the original events with the configured key.
    if not hklib.verify_signature(state.trusted_key, logs, batch.signature):
        return await reject(request, metrics, data, "signature")

    # 6. Reject both old and future timestamps at the 120-second boundary.
    age = datetime.now(timezone.utc) - timestamp(batch.created_at)
    if abs(age.total_seconds()) >= 120:
        return await reject(request, metrics, data, "clock")

    # 7. Check for replay and persist atomically. Only count committed events.
    if not await save_once(state, batch, logs):
        return await reject(request, metrics, data, "replay")
    metrics.ingestion_seconds.observe(time.monotonic() - start)
    metrics.batches.labels(result="accepted").inc()
    metrics.logs_accepted.inc(count)
    return JSONResponse({"batch_id": batch.batch_id, "accepted": count}, status_code=202)


async def save_once(state, batch, logs):
    leaves = hklib.merkle_leaves(logs)
    root = hklib.merkle_root(leaves)
    async with state.db.connection() as db:
        # Only competing requests for the same ID wait during event preparation.
        await db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,42))", (batch.batch_id.lower(),))
        existing = await db.execute("SELECT 1 FROM custody WHERE batch_id=%s", (batch.batch_id,))
        if await existing.fetchone():
            return False
        rows, body, manifest, digest, counts, ips = await vault.prepare(db, state, batch, logs, leaves, root)
        async with db.cursor() as cursor:
            async with cursor.copy("""
                COPY events(log_id,batch_id,event_ts,source_type,src_ip_pseudo,dst_ip_pseudo,
                    subject_pseudo,actor_pseudo,status,event_type,leaf_index,leaf_hash,content_masked) FROM STDIN
            """) as copy:
                for row in rows:
                    await copy.write_row(row)
        # Serialize only the short chain append and durable queue insert.
        await db.execute("SELECT pg_advisory_xact_lock(202602)")
        tip = await db.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
        last = await tip.fetchone()
        previous = last[0] if last else hklib.GENESIS_HASH
        current = hklib.custody_hash(previous, batch.batch_id, batch.payload_hash, root,
                                    batch.created_at, batch.source_module, batch.pow_nonce,
                                    batch.pow_difficulty)
        await db.execute("""
            INSERT INTO custody(batch_id,source_module,key_fingerprint,created_at,event_count,
                payload_hash,merkle_root,previous_hash,current_hash,signature_valid,pow_nonce,pow_difficulty,storage)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,true,%s,%s,%s)
        """, (batch.batch_id, batch.source_module, state.settings.generator_key_fingerprint,
              batch.created_at, len(rows), batch.payload_hash, root, previous, current,
              batch.pow_nonce, batch.pow_difficulty, Jsonb({"expected_sha256": digest,"original_id": batch.batch_id})))
        await db.execute("INSERT INTO archive_queue(batch_id,body,manifest) VALUES (%s,%s,%s)",
                         (batch.batch_id,body,manifest))
        await db.execute("INSERT INTO evidence_index VALUES (%s,%s,%s::uuid[],%s)",
                         (batch.batch_id,b"".join(leaves),[e.log_id for e in batch.logs],ips))
    for kind, number in counts.items():
        state.metrics.secret_redactions.labels(kind=kind).inc(number)
    for wake in state.wake.values():
        wake.set()
    return True
