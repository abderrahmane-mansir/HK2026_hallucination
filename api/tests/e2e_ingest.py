"""Essai complet des parties 2 et 3 contre la plateforme en marche, comme le ferait le jury.

    python api/tests/e2e_ingest.py "../Phase 1 HK_2026/KIT"

Envoie de bons et de mauvais lots, puis vérifie DIRECTEMENT la base et les trois MinIO.
"""

from __future__ import annotations

import base64
import concurrent.futures
import copy
import json
import random
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(sys.argv[1]) / "generator-dev"))
import hk2026_generator as gen  # noqa: E402
from app import hklib  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

URL = "http://127.0.0.1:19443"
KEY = gen.derive_dev_private_key()
failures = 0


def check(name: str, ok: bool, detail="") -> None:
    global failures
    failures += not ok
    print(("PASS " if ok else "FAIL ") + name, "" if ok else detail)


def make(count=20, scenario="mixed", age=0, key=KEY, difficulty=8):
    return gen.generate_batch(seed=random.getrandbits(48), count=count, scenario=scenario, difficulty=difficulty,
                              created_at=datetime.now(timezone.utc) - timedelta(seconds=age), private_key=key)


def send(batch, raw=None):
    data = raw if raw is not None else json.dumps(batch).encode()
    request = urllib.request.Request(URL + "/ingest/batch", data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def sql(query: str) -> list[list[str]]:
    out = subprocess.run(["docker", "compose", "exec", "-T", "hot", "sh", "-c",
                          'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F "|"'],
                         input=query, capture_output=True, text=True, encoding="utf-8", check=True).stdout
    return [line.split("|") for line in out.splitlines()]


def in_api(code: str) -> str:
    """Exécute du Python dans le conteneur : seul endroit d'où les MinIO sont joignables."""
    head = ("import os,io,json\nfrom minio import Minio\n"
            "C={n:Minio(h,os.environ['HK_MINIO_ROOT_USER'],os.environ['HK_MINIO_ROOT_PASSWORD'],secure=False)"
            " for n,h in {'n1':'warm-n1:9000','n2':'cold-n2:9000','n3':'cold-n3:9000'}.items()}\n")
    result = subprocess.run(["docker", "compose", "exec", "-T", "api", "python", "-"], input=head + code,
                            capture_output=True, text=True, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(result.stderr[-800:])
    return result.stdout


def counts():
    return [int(x) for x in sql("SELECT (SELECT count(*) FROM events),(SELECT count(*) FROM custody),"
                                "(SELECT count(*) FROM rejections)")[0]]


def resign(b):
    """Recalcule hash, signature et PoW après une modification volontaire."""
    data = gen.canonical_json(b["logs"])
    b["payload_hash"] = gen.sha256_hex(data)
    b["signature"] = base64.b64encode(KEY.sign(data, ec.ECDSA(gen.hashes.SHA256()))).decode()
    return repow(b)


def repow(b):
    b["pow_nonce"], _ = gen.find_pow(b["pow_challenge"], b["payload_hash"], 8)
    return b


# 1. lots valides
good = make(60, "mixed")
code, answer = send(good)
check("lot valide accepté en 202", code == 202, (code, answer))

# 2. lots fautifs : bon code, et rien d'écrit
time.sleep(1)
before = counts()
other = ec.generate_private_key(ec.SECP256R1())
bad_pow = make(); bad_pow["pow_nonce"] = gen.find_invalid_pow_nonce(bad_pow["pow_challenge"], bad_pow["payload_hash"], 6)
tampered = make(); tampered["logs"][0]["status"] = 418
bad_sig = make(); bad_sig["signature"] = make()["signature"]
structure_and_pow = copy.deepcopy(bad_pow); structure_and_pow["logs"][0]["status"] = 999
pow_and_hash = copy.deepcopy(bad_pow); pow_and_hash["logs"][0]["status"] = 418
key_and_clock = make(key=other, age=300)
hash_and_key = make(key=other); hash_and_key["logs"][0]["status"] = 418
cases = [("structure", 422, {**make(), "x": 1}), ("pow", 429, bad_pow), ("hash", 422, tampered), ("key", 403, make(key=other)),
         ("signature", 403, bad_sig), ("clock", 422, make(age=300)), ("clock", 422, make(age=-300)), ("replay", 409, good),
         ("structure", 422, structure_and_pow), ("pow", 429, pow_and_hash), ("hash", 422, hash_and_key), ("key", 403, key_and_clock)]
for cause, expected, b in cases:
    code, answer = send(b)
    check(f"refus {cause} en {expected}", (code, answer.get("cause")) == (expected, cause), (code, answer))
code, answer = send(None, raw=b"{pas du json")
check("JSON illisible en 422", code == 422, code)
after = counts()
check("refus : rien dans events ni custody, une ligne chacun dans rejections",
      after == [before[0], before[1], before[2] + len(cases) + 1], (before, after))

# 3. rejeu simultané : un seul gagne
twin = make(50)
with concurrent.futures.ThreadPoolExecutor(8) as pool:
    codes = sorted(c for c, _ in pool.map(lambda _: send(twin), range(8)))
check("8 envois simultanés du même lot : un seul accepté", codes == [202] + [409] * 7, codes)

# 4. secrets et données personnelles
markers, leak = [], make(40, "secret_leak")
forms = ["password={}", "Authorization: Bearer {}", '{{"api_key": "{}"}}', "Cookie: sid={}; theme=dark", "mdp : {}",
         "postgres://root:{}@db/x", "PASSWORD%3D{}", "client_secret={}", "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----"]
for event, form in zip(leak["logs"], forms):
    marker = "MARK" + uuid.uuid4().hex[:14]
    markers.append(marker)
    event["free_text"] = form.format(marker) + f" from {event['src_ip']} by {event['subject_id']} {event['actor']}"
leak["logs"][20]["action"] = "GET /x?token=MARKinaction12345"
markers += ["MARKinaction12345", "HKDEV"]
code, answer = send(resign(leak))
check("lot avec secrets accepté", code == 202, (code, answer))

# 5. 100 lots en parallèle
many = [make(5) for _ in range(100)]
with concurrent.futures.ThreadPoolExecutor(25) as pool:
    codes = {c for c, _ in pool.map(send, many)}
check("100 lots en parallèle acceptés", codes == {202}, codes)

accepted = {b["batch_id"]: b for b in [good, twin, leak, *many]}
deadline = time.monotonic() + 5
while time.monotonic() < deadline and sql("SELECT count(*) FROM replication_queue")[0][0] != "0":
    time.sleep(0.3)
check("copies N1/N2/N3 terminées en moins de 5 s", sql("SELECT count(*) FROM replication_queue")[0][0] == "0")

# 6. chaîne de garde recalculée avec hklib, depuis NOS lots
chain = sql("SELECT batch_id,payload_hash,merkle_root,previous_hash,current_hash,created_at,source_module,pow_nonce,"
            "pow_difficulty,object_sha256,event_count FROM custody ORDER BY seq")
previous, chain_ok, merkle_ok = hklib.GENESIS_HASH, True, True
for bid, payload, root, prev, current, created, module, nonce, difficulty, _, _ in chain:
    chain_ok &= prev == previous and current == hklib.custody_hash(prev, bid, payload, root, created, module, int(nonce), int(difficulty))
    previous = current
    if bid in accepted:
        merkle_ok &= root == hklib.merkle_root(hklib.merkle_leaves(accepted[bid]["logs"]))
check(f"chaîne de garde intacte et sans branche ({len(chain)} maillons)", chain_ok)
check("racines Merkle identiques à hklib", merkle_ok and set(accepted) <= {row[0] for row in chain})
orphans = sql("SELECT count(*) FROM (SELECT * FROM custody ORDER BY seq DESC LIMIT 120) c WHERE event_count <> (SELECT count(*) FROM events e WHERE e.batch_id=c.batch_id)")
check("autant de lignes events qu'annoncé pour chaque lot", orphans[0][0] == "0", orphans)

# 7. archives : présentes, identiques, sans donnée en clair
dump = json.loads(in_api(f"IDS={sorted(accepted)}\n" + """
out={}
for n,c in C.items():
    out[n]={k:c.get_object('logs',k).read().decode() for b in IDS for k in ([f'batches/{b}.json'] + ([] if n=='n1' else [f'manifests/{b}.json']))}
print(json.dumps(out))"""))
expected = {row[0]: row[9] for row in chain if row[0] in accepted}
for node, objects in dump.items():
    ok = all(hklib.sha256_hex(objects.get(f"batches/{b}.json", "").encode()) == sha for b, sha in expected.items())
    ok &= node == "n1" or all(json.loads(objects[f"manifests/{b}.json"])["object_sha256"] == sha for b, sha in expected.items())
    check(f"{node} : tous les objets présents et conformes au hash attendu", ok)
personal = {str(e[f]) for b in accepted.values() for e in b["logs"] for f in ("src_ip", "dst_ip", "subject_id", "actor")}
hot = "\n".join("|".join(r) for r in sql("SELECT * FROM events WHERE received_at > now() - interval '3 minutes'")) + str(sql("SELECT * FROM custody")) + str(sql("SELECT * FROM rejections"))
logs = subprocess.run(["docker", "compose", "logs", "--since", "5m", "api", "hot"], capture_output=True, text=True, encoding="utf-8").stdout
for name, text in {"base": hot, "logs docker": logs, **{n: "\n".join(o.values()) for n, o in dump.items()}}.items():
    found = [x for x in personal | set(markers) if x in text]
    check(f"aucun secret ni identifiant en clair : {name}", not found, found[:5])

# 8. WORM
worm = in_api("""
from minio.error import S3Error
for n in ('n2','n3'):
    c=C[n]; o=next(iter(c.list_objects('logs',prefix='batches/',recursive=True,include_version=True)))
    before=c.get_object('logs',o.object_name,version_id=o.version_id).read()
    try:
        c.remove_object('logs',o.object_name,version_id=o.version_id); print('SUPPRIME')
    except S3Error as e: print('refus',e.code)
    assert c.get_object('logs',o.object_name,version_id=o.version_id).read()==before
""").split("\n")
check("suppression refusée sur N2 et N3 avec le compte root", [w[:5] for w in worm if w] == ["refus"] * 2, worm)

# 9. /storage/status et métriques
status = json.load(urllib.request.urlopen(URL + "/storage/status"))
check("/storage/status compte les objets réels",
      [status["nodes"][n]["object_count"] for n in ("n1", "n2", "n3")] == [2 * len(chain)] * 3, status)
names = urllib.request.urlopen(URL + "/metrics").read().decode()
for listing in ("metrics-required.txt", "metrics-dashboard.txt"):
    wanted = (Path(sys.argv[1]) / "contracts" / listing).read_text(encoding="utf-8").split()
    check(f"{listing} : toutes exposées", all(f"# HELP {w}" in names or f"# HELP {w.removesuffix('_total')}" in names for w in wanted),
          [w for w in wanted if w not in names])
print("\nRÉSULTAT :", "TOUT PASSE" if not failures else f"{failures} échec(s)")
sys.exit(bool(failures))
