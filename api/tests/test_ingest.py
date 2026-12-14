"""Tests rapides, sans Docker : masquage, structure, sérialisation canonique, difficulté."""

import copy
import json
import random
import re
import sys
import uuid
from pathlib import Path

import orjson
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib, ingest  # noqa: E402
from app.privacy import KeyRing, Scrubber  # noqa: E402

# Copie exacte du détecteur du jury (monitoring/exporters/postgres-queries.yaml)
JURY_SCAN = re.compile(r"(bearer\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*[^\s\[]"
                       r"|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})", re.I)
S = "Zq7xK9secretv4L"      # le secret à ne jamais retrouver


@pytest.mark.parametrize("kind,text", [
    ("token", f"debug: Authorization: Bearer HKDEV-token-{S}-eyJhbGciOiJIUzI1NiJ9"),
    ("token", f"authorization=bearer {S}"), ("token", f"BEARER {S}"), ("token", f"Authorization: Basic {S}=="),
    ("token", f"access_token={S}&x=1"), ("token", f'{{"refresh_token": "{S}"}}'), ("token", f"jwt eyJhbGciOi.{S}.{S}"),
    ("token", f"pushed with ghp_{S}abcdef"), ("token", f"X-Auth-Token: {S}"), ("token", f"token {S * 2}"),
    ("password", f"login failed for admin password={S}!"), ("password", f"PASSWORD : {S}"), ("password", f"pwd:{S}"),
    ("password", f'{{"password": "{S} avec espaces {S}"}}'), ("password", f"passwd='{S}'"), ("password", f"mot de passe : {S}"),
    ("password", f"mdp={S}"), ("password", f"password is {S}"), ("password", f"mysql --password {S} -h db"),
    ("password", f"postgres://admin:{S}@db:5432/x"), ("password", f"password%3D{S}"), ("password", f"db_password={S};a,{S}"),
    ("password", f"ｐａｓｓｗｏｒｄ＝{S}"), ("password", f"pass​word={S}"), ("password", f"password => {S}"),
    ("cookie", f"upstream error, Cookie: session_id={S}; Path=/; HttpOnly"), ("cookie", f"Set-Cookie: a={S}; b={S}"),
    ("cookie", f"sessionid={S}"), ("cookie", f"PHPSESSID={S}"), ("cookie", f"JSESSIONID: {S}"), ("cookie", f"connect.sid={S}"),
    ("key", f"config dump api_key={S}-sk_test_51Hx"), ("key", f"apikey: {S}"), ("key", f"X-API-Key: {S}"),
    ("key", f"AWS_SECRET_ACCESS_KEY={S}"), ("key", f"client_secret={S}"), ("key", f"using sk_live_{S}"), ("key", f"sk-proj-{S}"),
    ("key", f"stack trace -----BEGIN PRIVATE KEY----- {S} -----END PRIVATE KEY-----"),
    ("key", f"-----BEGIN RSA PRIVATE KEY-----\n{S}\n{S}\n-----END RSA PRIVATE KEY-----"),
    ("key", f"-----BEGIN EC PRIVATE KEY-----\n{S} (tronqué)"),
])
def test_secret_masked(kind, text):
    out, counts = Scrubber().clean(text)
    assert S not in out, out
    assert counts and kind in counts, (out, counts)
    assert f"[SECRET-{kind}]" in out
    assert not JURY_SCAN.search(out), out


@pytest.mark.parametrize("text", [
    "Opération locale terminée", "Rafale de requêtes anormale", "Échec d’authentification répété",
    "Motif SQL suspect détecté: UNION SELECT", "GET /api/search", "password reset requested", "node-04", "status=200",
])
def test_normal_text_kept(text):
    out, counts = Scrubber().clean(text)
    assert counts is None and out.replace("’", "'") == text.replace("’", "'")


def test_identifiers_masked():
    out, counts = Scrubber().clean("from 198.51.100.7 and 2001:db8::1 by jean.dupont@example.org at 10:22:31")
    assert out == "from [IP] and [IP] by [EMAIL] at 10:22:31" and counts is None


def event(**changes):
    return {"log_id": str(uuid.uuid4()), "timestamp": "2026-01-01T12:00:00.000Z", "source_type": "http", "source_node": "n",
            "src_ip": "203.0.113.10", "dst_ip": "10.0.0.8", "subject_id": "p", "actor": "a", "action": "x", "status": 200,
            "free_text": "", "event_type": "normal"} | changes


def batch(**changes):
    return {"batch_id": str(uuid.uuid4()), "created_at": "2026-01-01T12:00:00Z", "source_module": "m", "public_key": "A" * 80,
            "payload_hash": "0" * 64, "signature": "A" * 80, "pow_challenge": "x" * 8, "pow_nonce": 1, "pow_difficulty": 6,
            "logs": [event()]} | changes


def test_structure_ok():
    ingest.check_structure(batch())


@pytest.mark.parametrize("bad", [
    [], None, {}, batch(extra=1), batch(logs=[]), batch(logs=[event()] * 501), batch(batch_id="x"), batch(pow_nonce=-1),
    batch(pow_nonce=True), batch(pow_nonce="1"), batch(pow_difficulty=7), batch(payload_hash="A" * 64), batch(created_at="hier"),
    batch(created_at="2026-13-01T00:00:00Z"), batch(created_at="2026-01-01T00:00:00"), batch(logs=[event(status=600)]),
    batch(logs=[event(status="200")]), batch(logs=[event(source_type="ftp")]), batch(logs=[event(more=1)]),
    batch(logs=[event(timestamp="x")]), batch(logs=[event(free_text="x" * 4097)]), batch(logs=[event(source_type=[])]),
])
def test_structure_refused(bad):
    with pytest.raises(ingest.Rejected) as error:
        ingest.check_structure(bad)
    assert error.value.cause == "structure"


def test_orjson_is_canonical():
    rng = random.Random(1)
    alphabet = [chr(c) for c in range(0x250)] + [" ", "é", "漢", "😀", "﻿", ""]
    for _ in range(500):
        e = event(free_text="".join(rng.choices(alphabet, k=40)), status=rng.randint(0, 599))
        assert orjson.dumps(e, option=orjson.OPT_SORT_KEYS) == hklib.canonical_json(json.loads(json.dumps(e)))


def test_difficulty_threshold():
    assert ingest.required_bits(20_000) == 6 and ingest.required_bits(20_001) == 8


def test_wrapped_key_bound_to_subject():
    ring, key = KeyRing("master"), b"k" * 32
    wrapped = ring.wrap("s1", key)
    assert ring.unwrap("s1", wrapped) == key and key not in wrapped
    with pytest.raises(Exception):
        ring.unwrap("s2", wrapped)
    with pytest.raises(Exception):
        KeyRing("autre").unwrap("s1", copy.copy(wrapped))
