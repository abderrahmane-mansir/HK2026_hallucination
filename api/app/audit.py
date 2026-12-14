"""Journal d'audit chaîné, partagé par l'API et le worker.

current_hash = SHA256(previous_hash + contenu canonique de la ligne) : modifier, supprimer ou
réordonner une ligne casse toute la suite. Aucune donnée personnelle en clair dans `details`.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from .hklib import GENESIS_HASH, canonical_json

AUDIT_LOCK = 202602         # l'API et le worker écrivent tous les deux : une ligne à la fois
_LOCK = "SELECT pg_advisory_xact_lock(%s)"
_HEAD = "SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
_INSERT = ("INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash, current_hash)"
           " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)")
COLUMNS = "at, action, role, case_id, reason, result, details, previous_hash, current_hash"


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def entry_hash(previous: str, at: datetime, action, role, case_id, reason, result, details: dict) -> str:
    content = canonical_json([iso(at), action, role, case_id, reason, result, details])
    return hashlib.sha256(previous.encode() + content).hexdigest()


def _row(head, action: str, result: str, role, case_id, reason, details: dict | None) -> tuple:
    previous, at, details = head[0] if head else GENESIS_HASH, datetime.now(timezone.utc), details or {}
    current = entry_hash(previous, at, action, role, case_id, reason, result, details)
    return at, action, role, case_id, reason, result, Jsonb(details), previous, current


async def append(conn, action: str, result: str, *, role=None, case_id=None, reason=None, details=None) -> str:
    """Ajoute une ligne dans la transaction en cours (API) et renvoie son hash."""
    await conn.execute(_LOCK, (AUDIT_LOCK,))
    row = _row(await (await conn.execute(_HEAD)).fetchone(), action, result, role, case_id, reason, details)
    await conn.execute(_INSERT, row)
    return row[-1]


def append_sync(conn, action: str, result: str, details: dict) -> None:
    """Même chose pour le worker (incidents et réparations)."""
    conn.execute(_LOCK, (AUDIT_LOCK,))
    conn.execute(_INSERT, _row(conn.execute(_HEAD).fetchone(), action, result, "system", None, None, details))


def chain_is_valid(rows) -> bool:
    """Recalcule la chaîne ; `rows` = lignes COLUMNS dans l'ordre de seq."""
    expected = GENESIS_HASH
    for at, action, role, case_id, reason, result, details, previous, current in rows:
        if previous != expected or current != entry_hash(previous, at, action, role, case_id, reason, result, details):
            return False
        expected = current
    return True
