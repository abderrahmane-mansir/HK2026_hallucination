"""Controlled evidence reads, audit history and key destruction."""
import asyncio
import base64
import hmac
import json
import re
from uuid import UUID
from datetime import datetime,timezone,timedelta

from cryptography.exceptions import InvalidTag
from fastapi import APIRouter,Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from . import archive, hklib as hk, vault
from .ledger import audit,chains

router=APIRouter()


def matches(actual,expected):
    return bool(expected) and hmac.compare_digest(actual.encode(),expected.encode())


def approved(req):
    s=req.app.state.settings
    return matches(req.headers.get("x-hk-approval-a",""),s.approval_a) and matches(
        req.headers.get("x-hk-approval-b",""),s.approval_b)


def authorized(req):
    token=req.app.state.settings.jury_token
    return bool(token) and matches(req.headers.get("authorization",""),"Bearer "+token)


def error(code,detail):
    return JSONResponse({"detail":detail},status_code=code)


@router.get("/storage/status")
async def storage(request:Request):
    return await archive.status(request.app.state)


@router.get("/integrity/status")
async def integrity(request:Request):
    return await archive.incidents(request.app.state)


@router.post("/integrity/verify")
async def manual(request:Request):
    state=request.app.state
    if not authorized(request):
        async with state.db.connection() as db:
            await audit(state,db,"verify","denied",request)
        return error(403,"authorization")
    return {**await archive.verify(state),**await archive.incidents(state)}


async def budget(state,db,request,amount):
    # Shared across pages and restarts. Varying case IDs cannot reset the client limit.
    now=datetime.now(timezone.utc)
    peer=request.client.host if request.client else ""
    scopes=[("case",request.headers["x-hk-case-id"].strip(),500),("peer",peer,1000)]
    await db.execute("SELECT pg_advisory_xact_lock(202606)")
    updates=[]
    for name,value,cap in scopes:
        scope=name+hk.pseudonym(state.settings.hmac_key,value)
        cur=await db.execute("SELECT hits FROM access_budget WHERE scope=%s",(scope,))
        row=await cur.fetchone()
        hits=[v for v in row[0] if v>now-timedelta(minutes=1)] if row else []
        if len(hits)+amount>cap:
            return False
        updates.append((scope,hits+[now]*amount))
    for args in updates:
        await db.execute("""INSERT INTO access_budget VALUES (%s,%s)
            ON CONFLICT(scope) DO UPDATE SET hits=excluded.hits""",args)
    return True


async def deny(state,db,request,why,code=403):
    await audit(state,db,"export" if why=="export" else "forensic_denied","denied",request,{"cause":why})
    state.metrics.forensic_access.labels(result="denied").inc()
    state.metrics.forensic_denials.labels(reason=why).inc()
    return error(code,why)


async def lookup(db,q,offset,limit):
    # One proof by default. Batch and pseudonym searches can page over leaves.
    if re.fullmatch("[a-f0-9]{16}",q):
        clause="e.ips @> ARRAY[%s]::text[]"
        params=(q,)
        where="WHERE e.ips[2*i-1]=%s OR e.ips[2*i]=%s"
        params+=(q,q)
    elif re.fullmatch("[a-f0-9]{64}",q):
        clause="""(c.payload_hash=%s OR c.merkle_root=%s OR c.current_hash=%s
            OR c.storage->>'expected_sha256'=%s OR position(decode(%s,'hex') in e.leaves)>0)"""
        where="""WHERE c.payload_hash=%s OR c.merkle_root=%s OR c.current_hash=%s
            OR c.storage->>'expected_sha256'=%s OR substring(e.leaves from (i-1)*32+1 for 32)=decode(%s,'hex')"""
        params=(q,)*10
    else:
        try:
            uid=UUID(q)
        except ValueError:
            return []
        clause="(c.batch_id=%s OR e.log_ids @> ARRAY[%s]::uuid[])"
        where="WHERE c.batch_id=%s OR e.log_ids[i]=%s"
        params=(uid,)*4
    async with db.cursor(row_factory=dict_row) as cur:
        await cur.execute(f"""SELECT c.*,e.leaves,e.log_ids[i] AS log_id,i-1 AS idx
            FROM custody c JOIN evidence_index e ON e.batch_id=c.batch_id AND {clause}
            CROSS JOIN LATERAL generate_subscripts(e.log_ids,1) i
            {where} ORDER BY c.seq DESC,i LIMIT %s OFFSET %s""",(*params,limit,offset))
        return await cur.fetchall()


async def read_batch(state,db,row):
    cur=await db.execute("SELECT body FROM archive_queue WHERE batch_id=%s",(row["batch_id"],))
    staged=await cur.fetchone()
    meta=row["storage"]
    if staged and hk.sha256_hex(staged[0])==meta["expected_sha256"]:
        return json.loads(staged[0])["logs"]
    for n in archive.NODES:
        if n in meta:
            try:
                info=meta[n]
                data=await asyncio.wait_for(asyncio.to_thread(archive.get,state.minio[n],
                    info["key"],info["version_id"]),.5)
                if hk.sha256_hex(data)==meta["expected_sha256"]:
                    return json.loads(data)["logs"]
            except Exception:
                continue
    raise ValueError("archive unavailable")


async def proof(state,db,row,q,show,cache,valid):
    bid=row["batch_id"]
    if bid not in cache:
        cache[bid]=await read_batch(state,db,row)
    index=row["idx"]
    event=cache[bid][index]
    content=event["content"]
    leaves=[row["leaves"][i:i+32] for i in range(0,len(row["leaves"]),32)]
    leaf=leaves[index]
    siblings=hk.merkle_proof(leaves,index)
    member=hk.verify_merkle_proof(leaf.hex(),siblings,row["merkle_root"])
    subject=event["subject_pseudo"]
    cur=await db.execute("SELECT wrapped_key FROM subject_keys WHERE subject_pseudo=%s FOR SHARE",(subject,))
    key=await cur.fetchone()
    erased=not key or not key[0]
    revealed=False
    if show and not erased and member and valid and "sealed" in event:
        raw=vault.unseal(state.wrapping,key[0],subject.encode())
        content=vault.unseal(vault.AESGCM(raw),base64.b64decode(event["sealed"]),
                             str(bid).encode()+leaf).decode()
        revealed=True
    custody={k:row[k] for k in ("source_module","payload_hash","previous_hash","current_hash","signature_valid")}
    custody.update(batch_id=str(bid),received_at=row["received_at"].isoformat(),
                   chain_valid=valid,storage_nodes=[k for k in archive.NODES if k in row["storage"]],
                   integrity_status="erased" if erased else row["integrity_status"])
    return dict(query=q,log=dict(log_id=str(row["log_id"]),content=content,decrypted=revealed),
                merkle_proof=dict(leaf_hash=leaf.hex(),siblings=siblings,root=row["merkle_root"],valid=member),
                custody=custody)


@router.get("/forensics/search")
async def search(request:Request,q:str="",limit:str="1",page:str="1"):
    state=request.app.state
    h=request.headers
    async with state.db.connection() as db:
        if h.get("x-hk-role")!="investigator":
            return await deny(state,db,request,"role")
        if not h.get("x-hk-case-id","").strip():
            return await deny(state,db,request,"case")
        if not 20<=len(h.get("x-hk-reason","").strip())<=300:
            return await deny(state,db,request,"reason")
        show=approved(request)
        if ("x-hk-approval-a" in h or "x-hk-approval-b" in h) and not show:
            return await deny(state,db,request,"approval")
        if not re.fullmatch("[1-9][0-9]{0,2}",limit) or int(limit)>100 or not re.fullmatch("[1-9][0-9]{0,4}",page):
            return await deny(state,db,request,"export")
        if any(k in request.query_params for k in ("export","page_size","offset","size")):
            return await deny(state,db,request,"export")
        q=q.strip().lower()
        rows=await lookup(db,q,(int(page)-1)*int(limit),int(limit)) if len(q)<=64 else []
        if not await budget(state,db,request,max(1,len(rows))):
            return await deny(state,db,request,"export",429)
        if not rows:
            await audit(state,db,"forensic_search","allowed",request,{"matches":0})
            state.metrics.forensic_access.labels(result="allowed").inc()
            return error(404,"no matching evidence")
        valid=await chains(state,db)
        cache={}
        try:
            async with asyncio.timeout(1.6):
                items=[await proof(state,db,row,q,show,cache,valid) for row in rows]
        except (ValueError,KeyError,TimeoutError,IndexError,InvalidTag):
            await audit(state,db,"forensic_search","failed",request)
            return error(503,"evidence unavailable")
        await audit(state,db,"forensic_search","allowed",request,{"matches":len(items)})
        if any(x["log"]["decrypted"] for x in items):
            await audit(state,db,"decrypt","allowed",request,{"count":sum(x["log"]["decrypted"] for x in items)})
        if int(limit)>1:
            await audit(state,db,"export","allowed",request,{"count":len(items)})
        state.metrics.forensic_access.labels(result="allowed").inc()
        result=items[0]
        if int(limit)>1:
            result={**result,"items":items,"page":int(page)}
        return JSONResponse(result,headers={"Cache-Control":"no-store"})


@router.post("/privacy/erase/{subject_id}")
async def erase(request:Request,subject_id:str):
    state=request.app.state
    name=hk.pseudonym(state.settings.hmac_key,subject_id)
    async with state.db.connection() as db:
        if not authorized(request) or not approved(request):
            await audit(state,db,"erase","denied",request)
            state.metrics.privacy_erasure.labels(result="failed").inc()
            return error(403,"authorization")
        cur=await db.execute("""UPDATE subject_keys SET wrapped_key=NULL,destroyed_at=clock_timestamp()
            WHERE subject_pseudo=%s AND destroyed_at IS NULL RETURNING destroyed_at""",(name,))
        updated=await cur.fetchone()
        if not updated:
            cur=await db.execute("SELECT destroyed_at FROM subject_keys WHERE subject_pseudo=%s",(name,))
            existing=await cur.fetchone()
            await audit(state,db,"erase","unchanged",request,{"subject":name})
            if existing:
                return {"erased":True,"changed":False}
            state.metrics.privacy_erasure.labels(result="failed").inc()
            return error(404,"unknown subject")
        receipt=dict(subject=name,at=updated[0].isoformat(),key_ref="subject_keys/"+name)
        await audit(state,db,"erase","success",request,receipt)
    state.metrics.privacy_erasure.labels(result="success").inc()
    return {"erased":True,"changed":True,"receipt":receipt}


@router.get("/privacy/status/{subject_id}")
async def privacy(request:Request,subject_id:str):
    state=request.app.state
    name=hk.pseudonym(state.settings.hmac_key,subject_id)
    async with state.db.connection() as db:
        cur=await db.execute("SELECT destroyed_at IS NOT NULL FROM subject_keys WHERE subject_pseudo=%s",(name,))
        row=await cur.fetchone()
    return JSONResponse({"erased":bool(row and row[0])},headers={"Cache-Control":"no-store"})


@router.get("/audit/access")
async def history(request:Request,action:str="",result:str="",page:int=1,limit:int=25):
    state=request.app.state
    async with state.db.connection() as db:
        if request.headers.get("x-hk-role")!="investigator":
            await audit(state,db,"audit_access","denied",request)
            return error(403,"role")
        if not 1<=limit<=100 or not 1<=page<=100000:
            await audit(state,db,"audit_access","denied",request)
            return error(422,"pagination")
        async with db.cursor(row_factory=dict_row) as cur:
            await cur.execute("""SELECT * FROM audit_log WHERE (%s='' OR action=%s) AND (%s='' OR result=%s)
                ORDER BY seq DESC LIMIT %s OFFSET %s""",(action,action,result,result,limit,(page-1)*limit))
            rows=await cur.fetchall()
        await audit(state,db,"audit_access","allowed",request)
    return {"page":page,"entries":rows}
