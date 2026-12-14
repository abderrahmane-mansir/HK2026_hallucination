"""Append-only audit chain. Hash exactly the stored, minimized row fields."""
from datetime import datetime,timezone
from psycopg.types.json import Jsonb
from . import hklib as hk

FIELDS=("seq","at","action","role","case_id","reason","result","details")


def digest(parent,row):
    data=dict(zip(FIELDS,row))
    data["at"]=data["at"].astimezone(timezone.utc).isoformat()
    return hk.sha256_hex(parent.encode()+hk.canonical_json(data))


async def audit(state,db,action,result,request=None,details=None):
    headers=request.headers if request else {}
    def alias(name):
        return hk.pseudonym(state.settings.hmac_key,headers[name]) if headers.get(name) else None
    role="investigator" if headers.get("x-hk-role")=="investigator" else "other"
    await db.execute("SELECT pg_advisory_xact_lock(202605)")
    cur=await db.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
    tip=await cur.fetchone()
    previous=tip[0] if tip else hk.GENESIS_HASH
    cur=await db.execute("SELECT nextval(pg_get_serial_sequence('audit_log','seq')),clock_timestamp()")
    seq,at=await cur.fetchone()
    row=(seq,at,action,role,alias("x-hk-case-id"),alias("x-hk-reason"),result,details or {})
    await db.execute("""INSERT INTO audit_log(seq,at,action,role,case_id,reason,result,details,previous_hash,current_hash)
        VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(*row[:-1],Jsonb(row[-1]),previous,digest(previous,row)))
    state.metrics.audit_entries.labels(action=action,result=result).inc()


async def chains(state,db):
    cur=await db.execute("""SELECT coalesce(storage->>'original_id',batch_id::text),payload_hash,merkle_root,created_at,source_module,pow_nonce,
        pow_difficulty,previous_hash,current_hash FROM custody ORDER BY seq""")
    parent=hk.GENESIS_HASH
    custody=True
    for bid,*fields,prev,current in await cur.fetchall():
        if prev!=parent or hk.custody_hash(prev,str(bid),*fields)!=current:
            custody=False
            break
        parent=current
    cur=await db.execute("""SELECT seq,at,action,role,case_id,reason,result,details,previous_hash,current_hash
        FROM audit_log ORDER BY seq""")
    parent=hk.GENESIS_HASH
    valid=True
    for *row,prev,current in await cur.fetchall():
        if prev!=parent or digest(prev,row)!=current:
            valid=False
            break
        parent=current
    state.validity={"custody":custody,"audit":valid}
    for name,ok in state.validity.items():
        state.metrics.chain_valid.labels(chain=name).set(int(ok))
    return custody
