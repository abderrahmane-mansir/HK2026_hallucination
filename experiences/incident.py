"""Incident de bout en bout : d'une alerte de alertes.jsonl à sa preuve d'intégrité dans la plateforme de Phase 1.

    python incident.py <event_id> --url http://127.0.0.1:29443 [--json incident.json]

1. relit l'alerte et tous les événements de la même adresse à ± 1 h dans test_public.parquet ;
2. les envoie, signés par la clé DEV du kit, à POST /ingest/batch (une plateforme jetable : les archives y sont verrouillées) ;
3. demande la preuve de l'événement à GET /forensics/search ;
4. RECALCULE ici, sans faire confiance au serveur : la feuille, la racine de Merkle, le maillon de garde ;
5. change un seul caractère de l'événement et montre que la preuve ne tient plus.
"""
import argparse,base64,hashlib,json,random,sys,time,urllib.error,urllib.request,uuid
from datetime import datetime,timezone; from pathlib import Path
R=Path(__file__).resolve().parents[2]; sys.path.insert(0,str(R/"Phase 1 HK_2026/Phase 1 HK_2026/KIT/generator-dev")); sys.path.insert(0,str(Path(__file__).parent/"modules")); sys.dont_write_bytecode=True
import hk2026_generator as gen, pandas as pd
from cryptography.hazmat.primitives.asymmetric import ec
p=argparse.ArgumentParser(); p.add_argument("event_id"); p.add_argument("--url",required=True); p.add_argument("--json"); a=p.parse_args()
P2=R/"Phase 2 HK_2026"; h=lambda b: hashlib.sha256(b).digest(); uid=lambda i: str(uuid.uuid5(uuid.NAMESPACE_URL,"hk2026:"+i))
al=next(x for x in map(json.loads,open(P2/"resultats_test/alertes.jsonl",encoding="utf-8")) if x["event_id"]==a.event_id)
d=pd.read_parquet(P2/"Dataset/test_public.parquet").drop_duplicates("event_id"); src=d[d.event_id==a.event_id].iloc[0]; t0=pd.Timestamp(al["timestamp"])
d=d[d.src_ip==src.src_ip]; t=pd.to_datetime(d.timestamp,format="ISO8601",utc=True,errors="coerce"); d=d[(t-t0).abs()<=pd.Timedelta("1h")]
proche=(pd.to_datetime(d.timestamp,format="ISO8601",utc=True)-t0).abs().sort_values(kind="stable").index[:500]; d=d.loc[proche].sort_values("timestamp",kind="stable")
txt=lambda v,r="inconnu": r if pd.isna(v) else str(v)
def log(r):
    brut={k:(None if pd.isna(v) else v.item() if hasattr(v,"item") else v) for k,v in r.items()}
    return {"log_id":uid(r.event_id),"timestamp":pd.Timestamp(r.timestamp).tz_convert("UTC").isoformat().replace("+00:00","Z"),"source_type":next(s for s in ("http","ssh","db") if s in str(r.source_type).lower().replace("pg","db").replace("postgres","db")),"source_node":txt(r.collector),"src_ip":txt(r.src_ip),"dst_ip":txt(r.dst_host),
            "subject_id":txt(r.user),"actor":txt(r.user),"action":f"{txt(r.method)} {txt(r.endpoint)}"[:512],"status":int(s) if 0<=(s:=pd.to_numeric(r.status,errors="coerce"))<=599 else 0,"free_text":json.dumps({"event_id":r.event_id,"bytes_out":brut["bytes_out"]}),"event_type":"normal"}
logs=[log(r) for _,r in d.iterrows()]; i=[x["log_id"] for x in logs].index(uid(a.event_id))
cle=gen.derive_dev_private_key(); pub,_=gen.public_key_fields(cle); corps=gen.canonical_json(logs); ph=gen.sha256_hex(corps); defi=uuid.uuid4().hex; nonce,_=gen.find_pow(defi,ph,8)
lot={"batch_id":str(uuid.uuid4()),"created_at":gen.iso_utc(datetime.now(timezone.utc)),"source_module":"hk2026-sentinelle-phase2","public_key":pub,"payload_hash":ph,"signature":base64.b64encode(cle.sign(corps,ec.ECDSA(gen.hashes.SHA256()))).decode(),"pow_challenge":defi,"pow_nonce":nonce,"pow_difficulty":8,"logs":logs}
def req(u,data=None,hd={}):
    try:
        with urllib.request.urlopen(urllib.request.Request(a.url+u,data=data,headers={"Content-Type":"application/json",**hd}),timeout=30) as r: return r.status,json.load(r)
    except urllib.error.HTTPError as e: return e.code,json.loads(e.read() or b"{}")
print(f"ALERTE {a.event_id} · {al['family']} · score {al['score']:.3f} · {al['timestamp']}"); [print("  -",f["phrase"]) for f in al["facteurs"]]
code,rep=req("/ingest/batch",json.dumps(lot).encode()); print(f"ENVOI  {len(logs)} événements de la même adresse → {code}"); assert code==202,rep
rejeu=req("/ingest/batch",json.dumps(lot).encode())[0]; print("REJEU  même lot renvoyé →",rejeu)
hd={"X-HK-Role":"investigator","X-HK-Case-ID":"INC-"+a.event_id[:8],"X-HK-Reason":"Verification d'une alerte d'exfiltration de la Phase 2"}
for _ in range(40):
    code,x=req("/forensics/search?q="+uid(a.event_id),hd=hd); x=x["results"][0] if code==200 else x
    if code==200 and len(x["custody"]["storage_nodes"])==3: break
    time.sleep(1)
assert code==200,x; m,c=x["merkle_proof"],x["custody"]
def racine(feuille):
    for s in m["siblings"]: o=bytes.fromhex(s["hash"]); feuille=h(o+feuille if s["position"]=="left" else feuille+o)
    return feuille.hex()
f=h(gen.canonical_json(logs[i])); faux=h(gen.canonical_json({**logs[i],"status":logs[i]["status"]+1}))
maillon=hashlib.sha256(":".join([c["previous_hash"],lot["batch_id"],ph,m["root"],lot["created_at"],lot["source_module"],str(nonce),"8"]).encode()).hexdigest()
ok={"feuille recalculée = feuille du serveur":f.hex()==m["leaf_hash"],"racine de Merkle retrouvée":racine(f)==m["root"],"maillon de garde retrouvé":maillon==c["current_hash"],"signature valide":c["signature_valid"],"chaîne valide":c["chain_valid"],
    "copies sur n1, n2, n3":c["storage_nodes"]==["n1","n2","n3"],"IP absente de la réponse":src.src_ip not in json.dumps(x),"événement modifié : preuve refusée":racine(faux)!=m["root"],"rejeu refusé":rejeu==409}
print("PREUVE feuille",m["leaf_hash"][:16],"· racine",m["root"][:16],"·",len(m["siblings"]),"frères · maillon",c["current_hash"][:16]); [print("  ","OK   " if v else "ECHEC",k) for k,v in ok.items()]
if a.json: Path(a.json).write_text(json.dumps({"alerte":al,"evenements_envoyes":len(logs),"controles":ok,"preuve":x},indent=1,ensure_ascii=False),encoding="utf-8")
sys.exit(not all(ok.values()))
