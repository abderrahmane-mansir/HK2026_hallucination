"""Essai complet des parties 4 et 5 contre la plateforme en marche : attaques, panne, enquête, effacement.

    python api/tests/e2e_trust.py "../Phase 1 HK_2026/KIT"
"""

from __future__ import annotations

import base64
import json
import random
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(sys.argv[1]) / "generator-dev"))
import hk2026_generator as gen  # noqa: E402
from app import hklib  # noqa: E402

URL = "http://127.0.0.1:19443"
KEY = gen.derive_dev_private_key()
ENV = dict(line.split("=", 1) for line in Path(".env").read_text(encoding="utf-8").splitlines() if "=" in line and line[0] != "#")
JURY = {"Authorization": "Bearer " + ENV["HK_JURY_TOKEN"]}
CASE = {"X-HK-Role": "investigator", "X-HK-Case-ID": f"ESSAI-{random.getrandbits(32):x}",
        "X-HK-Reason": "Analyse de l'incident de test numero 42"}
A, B = {"X-HK-Approval-A": ENV["HK_APPROVAL_A"]}, {"X-HK-Approval-B": ENV["HK_APPROVAL_B"]}
failures = 0


def check(name: str, ok: bool, detail="") -> None:
    global failures
    failures += not ok
    print(("PASS " if ok else "FAIL ") + name, "" if ok else str(detail)[:600], flush=True)


def call(method: str, path: str, headers=None, body=None):
    request = urllib.request.Request(URL + path, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def search(q, headers, **params):
    return call("GET", "/forensics/search?" + urllib.parse.urlencode({"q": q, **params}), headers)


def make(count=20, scenario="mixed"):
    return gen.generate_batch(seed=random.getrandbits(48), count=count, scenario=scenario, difficulty=8,
                              created_at=datetime.now(timezone.utc), private_key=KEY)


def send(batch):
    return call("POST", "/ingest/batch", {"Content-Type": "application/json"}, json.dumps(batch).encode())[0]


def compose(*args, stdin=None):
    return subprocess.run(["docker", "compose", *args], input=stdin, capture_output=True, text=True, encoding="utf-8")


def sql(query):
    out = compose("exec", "-T", "hot", "sh", "-c", 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F "|"', stdin=query).stdout
    return [line.split("|") for line in out.splitlines()]


def in_api(code):
    head = ("import os,io,json\nfrom minio import Minio\n"
            "C={n:Minio(h,os.environ['HK_MINIO_ROOT_USER'],os.environ['HK_MINIO_ROOT_PASSWORD'],secure=False)"
            " for n,h in {'n1':'warm-n1:9000','n2':'cold-n2:9000','n3':'cold-n3:9000'}.items()}\n"
            "def get(n,k):\n    return C[n].get_object('logs',k).read()\n")
    r = compose("exec", "-T", "api", "python", "-", stdin=head + code)
    if r.returncode:
        raise RuntimeError(r.stderr[-800:])
    return r.stdout.strip()


def wait(condition, seconds):
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        if condition():
            return time.monotonic() - start
        time.sleep(0.5)
    return None


def copied(batch_id):
    return sql(f"SELECT count(*) FROM custody WHERE batch_id='{batch_id}' AND storage ?& array['n1','n2','n3']")[0][0] == "1"


batches = [make(20) for _ in range(4)]
check("4 lots acceptés", [send(b) for b in batches] == [202] * 4)
wait(lambda: all(copied(b["batch_id"]) for b in batches), 15)

print("\n-- Épreuve C : pirate silencieux")
for label, batch, code in (
    ("un octet modifié (nouvelle version via l'API MinIO)", batches[0],
     "k='batches/%s.json'\nd=bytearray(get('n1',k)); d[200]^=1\nC['n1'].put_object('logs',k,io.BytesIO(bytes(d)),len(d))"),
    ("objet supprimé de N1", batches[1], "C['n1'].remove_object('logs','batches/%s.json')"),
    ("objet ET manifeste voisin modifiés", batches[3],
     "import hashlib\nb='%s'\nd=get('n1',f'batches/{b}.json').replace(b'200',b'500')\nm=json.loads(get('n1',f'manifests/{b}.json'))\n"
     "m['object_sha256']=hashlib.sha256(d).hexdigest(); m=json.dumps(m).encode()\n"
     "C['n1'].put_object('logs',f'batches/{b}.json',io.BytesIO(d),len(d)); C['n1'].put_object('logs',f'manifests/{b}.json',io.BytesIO(m),len(m))"),
):
    key = f"batches/{batch['batch_id']}.json"
    in_api(code % batch["batch_id"])
    took = wait(lambda: sql(f"SELECT count(*) FROM integrity_incidents WHERE object_key='{key}' AND status='restored'")[0][0] == "1", 25)
    check(f"{label} : détecté et réparé en moins de 15 s ({took and round(took, 1)} s)", took is not None and took < 15)
    check("  N1 identique à N2, octet pour octet", in_api(f"print(get('n1','{key}')==get('n2','{key}'))") == "True")
# Modification directe du fichier sur le disque de N1, sans passer par MinIO (conteneur annexe sur le même volume).
volume = compose("config", "--format", "json").stdout
volume = json.loads(volume)["name"] + "_n1-data"
big = make(500)
send(big)
wait(lambda: copied(big["batch_id"]), 15)
for label, b in (("petit objet", batches[2]), ("gros objet", big)):
    key = f"batches/{b['batch_id']}.json"
    code = (f"import pathlib\nfs=[f for f in pathlib.Path('/data/logs/{key}').rglob('*') if f.is_file()]\n"
            "f=max(fs,key=lambda f:f.stat().st_size); d=bytearray(f.read_bytes()); d[len(d)//2]^=1; f.write_bytes(d); print(f.name,len(d))")
    r = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "-v", volume + ":/data", "hk2026/python:3.12.11-slim",
                        "python", "-"], input=code, capture_output=True, text=True, encoding="utf-8")
    took = wait(lambda: sql(f"SELECT count(*) FROM integrity_incidents WHERE object_key='{key}' AND status='restored'")[0][0] == "1", 25)
    check(f"octet modifié sur le disque de N1, {label} ({r.stdout.strip()}) : détecté et réparé ({took and round(took, 1)} s)",
          took is not None and took < 15, r.stderr)
    check("  N1 identique à N2, octet pour octet", in_api(f"print(get('n1','{key}')==get('n2','{key}'))") == "True")
code, answer = call("POST", "/integrity/verify")
check("POST /integrity/verify sans jeton refusé", code in (401, 403), code)
code, answer = call("POST", "/integrity/verify", JURY)
check("POST /integrity/verify : vérification immédiate", code == 200 and answer["corrupt"] == 0, (code, answer))
code, answer = call("GET", "/integrity/status")
check("/integrity/status : tout est réparé", code == 200 and answer["incidents_open"] == 0 and answer["restorations_total"] >= 3, answer)

print("\n-- Épreuve F : N2 tombe")
compose("stop", "cold-n2")
codes = [send(make(50)) for _ in range(20)]
check("N2 arrêté : 20 lots acceptés, aucune erreur 5xx", codes == [202] * 20, codes)


def metric(name):
    text = urllib.request.urlopen(URL + "/metrics").read().decode()
    return next((float(line.rsplit(" ", 1)[1]) for line in text.splitlines() if line.startswith(name)), None)


took = wait(lambda: metric('hk_storage_healthy{node="n2"}') == 0, 30)
check(f"N2 déclaré indisponible en moins de 30 s ({took and round(took, 1)} s)", took is not None)
check("/health reste en 200 (degraded)", call("GET", "/health")[1]["status"] == "degraded")
compose("start", "cold-n2")
took = wait(lambda: sql("SELECT count(*) FROM replication_queue")[0][0] == "0", 120)
check(f"N2 relancé : copies rattrapées en moins de 2 min ({took and round(took, 1)} s)", took is not None)

print("\n-- Épreuve G : recherche forensique")
batch = make(30, "secret_leak")
batch["logs"][7]["subject_id"] = f"personne-{random.getrandbits(40):x}"     # jamais effacée par un essai précédent
data = gen.canonical_json(batch["logs"])
batch["payload_hash"] = gen.sha256_hex(data)
batch["signature"] = base64.b64encode(KEY.sign(data, gen.ec.ECDSA(gen.hashes.SHA256()))).decode()
batch["pow_nonce"], _ = gen.find_pow(batch["pow_challenge"], batch["payload_hash"], 8)
check("lot de l'enquête accepté", send(batch) == 202)
wait(lambda: copied(batch["batch_id"]), 15)
event = batch["logs"][7]
for missing, reason in (("X-HK-Role", "role"), ("X-HK-Case-ID", "case"), ("X-HK-Reason", "reason")):
    before = int(sql("SELECT count(*) FROM audit_log")[0][0])
    code, answer = search(event["log_id"], {k: v for k, v in CASE.items() if k != missing})
    check(f"sans {missing} : 403 et une ligne d'audit", code == 403 and answer["reason"] == reason
          and int(sql("SELECT count(*) FROM audit_log")[0][0]) == before + 1, (code, answer))
check("justification trop courte : 403", search(event["log_id"], {**CASE, "X-HK-Reason": "curiosite"})[0] == 403)
personal = [event[f] for f in ("src_ip", "dst_ip", "subject_id", "actor")]


def valid_proof(answer):
    proof, leaf = answer["merkle_proof"], hklib.merkle_leaves([event])[0].hex()
    return (proof["leaf_hash"] == leaf and proof["valid"] and hklib.verify_merkle_proof(leaf, proof["siblings"], proof["root"])
            and proof["root"] == hklib.merkle_root(hklib.merkle_leaves(batch["logs"]))
            and answer["custody"]["chain_valid"] and answer["custody"]["signature_valid"])


started = time.perf_counter()
code, answer = search(event["log_id"], CASE)
took = time.perf_counter() - started
check(f"recherche par log_id : preuve Merkle et garde valides, en {took:.2f} s", code == 200 and valid_proof(answer) and took < 2, answer)
check("résultat masqué : aucune donnée personnelle", not any(p in json.dumps(answer) for p in personal + ["HKDEV"]), answer)
for label, extra in (("A seule", A), ("B seule", B), ("A et B fausses", {"X-HK-Approval-A": "x", "X-HK-Approval-B": "y"})):
    code, answer = search(event["log_id"], {**CASE, **extra})
    check(f"approbation {label} : rien de déchiffré", not any(p in json.dumps(answer) for p in personal), answer)
code, answer = search(event["log_id"], {**CASE, **A, **B})
plain = json.loads(answer["log"]["content"])
check("deux approbations : contenu déchiffré, secret toujours masqué",
      [plain[f] for f in ("src_ip", "dst_ip", "subject_id", "actor")] == personal and "HKDEV" not in json.dumps(answer), answer)
pseudo_ip = hklib.pseudonym(ENV["HK_HMAC_KEY"], event["src_ip"])
for label, q in (("batch_id", batch["batch_id"]), ("IP pseudonymisée", pseudo_ip), ("hash de feuille", hklib.merkle_leaves([event])[0].hex()),
                 ("payload_hash", batch["payload_hash"])):
    started = time.perf_counter()
    code, answer = search(q, CASE)
    took = time.perf_counter() - started
    check(f"recherche par {label} ({took:.2f} s)", code == 200 and answer["merkle_proof"]["valid"] and took < 2, (code, answer))
check("limit=5000 refusé", search(pseudo_ip, CASE, limit=5000)[0] == 403)
export_case = {**CASE, "X-HK-Case-ID": CASE["X-HK-Case-ID"] + "-export"}
codes = [search(big["batch_id"], export_case, limit=100, page=p % 5 + 1)[0] for p in range(15)]
check("pagination répétée : quota de 1000 puis 429", codes == [200] * 10 + [429] * 5, codes)
restart = compose("restart", "api")
def ready():
    try:
        return call("GET", "/health")[1]["status"] == "healthy"
    except OSError:
        return False

check("API disponible après redémarrage", restart.returncode == 0 and wait(ready, 75) is not None)
check("quota conservé après redémarrage", search(big["batch_id"], export_case, limit=100)[0] == 429)

print("\n-- Épreuve G : crypto-effacement")
subject = event["subject_id"]
path = "/privacy/erase/" + subject
archive = f"print([get(n,'batches/{batch['batch_id']}.json').hex() for n in C])"
before = in_api(archive)
check("sans jeton : refusé", call("POST", path, {**A, **B})[0] == 401)
check("une seule approbation : refusé", call("POST", path, {**JURY, **A})[0] == 403)
check("avant : erased=false", call("GET", "/privacy/status/" + subject)[1]["erased"] is False)
code, answer = call("POST", path, {**JURY, **A, **B})
check("jeton et deux approbations : effacé", code == 200 and answer["status"] == "erased" and subject not in json.dumps(answer), answer)
check("après : erased=true", call("GET", "/privacy/status/" + subject)[1]["erased"] is True)
code, answer = search(event["log_id"], {**CASE, "X-HK-Case-ID": CASE["X-HK-Case-ID"] + "b", **A, **B})
check("même avec A et B : données illisibles", code == 200 and not any(p in json.dumps(answer) for p in personal)
      and answer["custody"]["integrity_status"] == "erased", answer)
check("preuve Merkle et chaîne toujours valides", code == 200 and valid_proof(answer), answer)
check("archives N1/N2/N3 inchangées", in_api(archive) == before)
check("clé détruite en base", sql(f"SELECT wrapped_key IS NULL, destroyed_at IS NOT NULL FROM subject_keys WHERE subject_pseudo="
                                  f"'{hklib.pseudonym(ENV['HK_HMAC_KEY'], subject)}'") == [["t", "t"]])
again = make(40)
again["logs"][0]["subject_id"] = subject
check("effacement inconnu : 404", call("POST", "/privacy/erase/personne-inconnue", {**JURY, **A, **B})[0] == 404)

print("\n-- Journal d'audit")
check("/audit/access sans rôle : 403", call("GET", "/audit/access")[0] == 403)
code, answer = call("GET", "/audit/access?action=erase&result=success", {"X-HK-Role": "investigator"})
check("preuve d'effacement consultable, sans donnée personnelle", code == 200 and answer["total"] >= 1 and subject not in json.dumps(answer), answer)
raw = json.dumps(sql("SELECT action, role, case_id, reason, result, details FROM audit_log"))
check("aucune donnée personnelle dans audit_log", not any(p in raw for p in personal), raw[:300])
code, answer = call("POST", "/integrity/verify", JURY)
check("chaînes de garde et d'audit recalculées intactes", answer.get("custody_chain_valid") and answer.get("audit_chain_valid"), answer)
print("\nRÉSULTAT :", "TOUT PASSE" if not failures else f"{failures} échec(s)")
sys.exit(bool(failures))
