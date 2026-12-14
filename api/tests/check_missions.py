"""Small live check. Creates one new synthetic batch. No deletion or fault injection."""
import json
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
KIT = ROOT.parent / "Phase 1 HK_2026" / "KIT"
sys.path.insert(0, str(KIT / "generator-dev"))
sys.path.insert(0, str(ROOT / "api"))
import hk2026_generator as generator
from app import hklib

BASE = "http://127.0.0.1:19443"
HEADERS = {
    "X-HK-Role": "investigator",
    "X-HK-Case-ID": "PRACTICE",
    "X-HK-Reason": "Verify the signed development event",
}


def call(path, status=200, headers=None, data=None):
    req = Request(BASE + path, data=data, headers=headers or {})
    try:
        with urlopen(req, timeout=10) as r:
            assert r.status == status, (path, r.status)
            return json.load(r)
    except HTTPError as exc:
        assert status == exc.code, (path, exc.code)
        return json.load(exc)


def main():
    batch = generator.generate_batch(
        seed=secrets.randbits(64), count=5, scenario="secret_leak",
        created_at=datetime.now(timezone.utc), difficulty=8,
        private_key=generator.load_private_key(KIT / "generator-dev/keys/dev-private.pem"),
    )
    assert not generator.verify_batch(batch)
    before = time.monotonic()
    receipt = call("/ingest/batch", 202, {"Content-Type": "application/json"},
                   json.dumps(batch).encode())
    assert receipt["accepted"] == 5 and receipt["batch_id"] == batch["batch_id"]
    query = "/forensics/search?q=" + batch["logs"][0]["log_id"]
    while True:
        data = call(query, headers=HEADERS)
        if set(data["custody"]["storage_nodes"]) == {"n1","n2","n3"}:
            break
        if time.monotonic() - before > 10:
            raise RuntimeError("Copies still pending")
        time.sleep(.2)
    seconds = time.monotonic() - before
    print("All three copies reported after %.3f s" % seconds)
    proof = data["merkle_proof"]
    leaves = hklib.merkle_leaves(batch["logs"])
    assert proof["root"] == hklib.merkle_root(leaves)
    assert proof["leaf_hash"] == leaves[0].hex()
    assert hklib.verify_merkle_proof(leaves[0].hex(), proof["siblings"], proof["root"])
    assert not data["log"]["decrypted"] and "HKDEV" not in json.dumps(data)
    assert data["custody"]["signature_valid"] and data["custody"]["chain_valid"]
    print("Original leaf, Merkle root, masked content and custody report OK")
    call(query,403)
    call(query+"&limit=101",403,HEADERS)
    call("/audit/access",403)
    assert call("/audit/access?action=export&limit=1",headers=HEADERS)["entries"][0]["result"]=="denied"
    print("Access and export denials audited")
    nodes=call("/storage/status")["nodes"]
    for n in ("n2","n3"):
        assert nodes[n]["object_lock_mode"]=="COMPLIANCE" and nodes[n]["retention_days"]>=365
    print("Both retention policies OK")
    assert seconds < 5, "Archive delivery target missed"


if __name__ == "__main__":
    main()
