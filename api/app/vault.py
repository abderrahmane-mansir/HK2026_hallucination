"""Privacy boundary. Original text is never copied into the database or archive."""
import base64
import hashlib
import os
import re
from collections import Counter
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from . import hklib as hk

PATTERNS = {
    "password": r"\b(?:password|passwd|pwd|passphrase)\b",
    "token": r"\b(?:bearer|token|access[_-]?token|refresh[_-]?token|jwt)\b|eyJ[\w-]+\.",
    "cookie": r"\b(?:set-cookie|cookie|session(?:[_-]?id)?|sid)\b",
    "key": r"private\s+key|api[ _-]?key|secret[_-]?key|AKIA[A-Z0-9]{16}|sk[-_]\w+",
}
RULES = [(kind, re.compile(pattern, re.I)) for kind, pattern in PATTERNS.items()]


def seal(cipher, data, aad):
    nonce = os.urandom(12)
    return nonce + cipher.encrypt(nonce, data, aad)


def unseal(cipher, data, aad):
    return cipher.decrypt(data[:12], data[12:], aad)


def master(settings):
    if not settings.master_key:
        raise RuntimeError("Missing master key")
    return AESGCM(hashlib.sha256(b"hk2026/wrap/v1\0"+settings.master_key.encode()).digest())


async def keys(db, wrapping, subjects):
    # Serialize with erasure. Never overwrite tombstones or cache unwrapped keys.
    async def read():
        cur = await db.execute("""SELECT subject_pseudo,wrapped_key FROM subject_keys
            WHERE subject_pseudo=ANY(%s) ORDER BY subject_pseudo FOR SHARE""", (sorted(subjects),))
        return dict(await cur.fetchall())

    existing = await read()
    missing = sorted(subjects - existing.keys())
    if missing:
        wrapped = [seal(wrapping, os.urandom(32), name.encode()) for name in missing]
        await db.execute("""INSERT INTO subject_keys(subject_pseudo,wrapped_key)
            SELECT * FROM unnest(%s::text[],%s::bytea[]) ON CONFLICT DO NOTHING""",(missing,wrapped))
        existing = await read()
    return {name:AESGCM(unseal(wrapping, data, name.encode()))
            for name,data in existing.items() if data is not None}


async def prepare(db, state, batch, logs, leaves, root):
    secret = state.settings.hmac_key
    names = {e.subject_id: hk.pseudonym(secret, e.subject_id) for e in batch.logs}
    ciphers = await keys(db, state.wrapping, set(names.values()))
    counts, rows, objects, ips = Counter(), [], [], []
    for i, e in enumerate(batch.logs):
        subject = names[e.subject_id]
        src, dst, actor = (hk.pseudonym(secret, v) for v in (e.src_ip, e.dst_ip, e.actor))
        ips.extend((src, dst))
        found = [kind for kind, rule in RULES if rule.search(e.free_text)]
        counts.update(found)
        masked = " ".join("[SECRET:"+k+"]" for k in found) or "[MASKED]"
        rows.append((e.log_id, batch.batch_id, e.timestamp, e.source_type, src, dst, subject,
                     actor, e.status, e.event_type, i, leaves[i].hex(), masked))
        # Retain only identity fields needed for an approved investigation.
        obj = dict(log_id=e.log_id, timestamp=e.timestamp, event_type=e.event_type,
                   source_type=e.source_type, status=e.status, subject_pseudo=subject,
                   src_ip_pseudo=src, dst_ip_pseudo=dst, content=masked)
        if subject in ciphers:
            private = {k: logs[i][k] for k in ("src_ip","dst_ip","actor","subject_id")}
            aad = batch.batch_id.lower().encode() + leaves[i]
            obj["sealed"] = base64.b64encode(seal(ciphers[subject], hk.canonical_json(private), aad)).decode()
        objects.append(obj)
    body = hk.canonical_json(dict(batch_id=batch.batch_id, logs=objects))
    digest = hk.sha256_hex(body)
    manifest = hk.canonical_json(dict(batch_id=batch.batch_id, leaves=[x.hex() for x in leaves],
        merkle_root=root, payload_hash=batch.payload_hash, object_sha256=digest))
    return rows, body, manifest, digest, counts, ips
