"""Durable delivery per node and independent N1 verification."""
import asyncio
import logging
import hashlib
import time
from datetime import datetime, timezone
from io import BytesIO

from minio.error import S3Error
from psycopg.types.json import Jsonb

from . import hklib as hk
from .ledger import audit, chains

NODES = ("n1","n2","n3")
LOG = logging.getLogger("uvicorn.error")


def now():
    return datetime.now(timezone.utc).isoformat()


def get(client, key, version=None):
    r = client.get_object("logs", key, version_id=version)
    try:
        return r.read()
    finally:
        r.close()
        r.release_conn()


def upload(state, node, key, data, retry=False):
    client = state.minio[node]
    expected = hk.sha256_hex(data)
    try:
        if retry:
            try:
                info = client.stat_object("logs", key)
                if hk.sha256_hex(get(client, key, info.version_id)) == expected:
                    return dict(key=key, version_id=info.version_id, sha256=expected, size=len(data), synced_at=now())
            except S3Error as exc:
                if exc.code not in ("NoSuchKey","NoSuchObject","NoSuchVersion"):
                    raise
        result = client.put_object("logs",key,BytesIO(data),len(data),content_type="application/json")
        # Small single-part writes report the server ETag. Always re-read after an
        # outage or ambiguous retry, and whenever the ETag cannot confirm transfer.
        if retry or result.etag != hashlib.md5(data, usedforsecurity=False).hexdigest():
            if hk.sha256_hex(get(client,key,result.version_id)) != expected:
                raise ValueError("write verification")
        state.metrics.replication_writes.labels(node=node,result="ok").inc()
        return dict(key=key,version_id=result.version_id,sha256=expected,size=len(data),synced_at=now())
    except Exception:
        state.metrics.replication_writes.labels(node=node,result="failed").inc()
        raise


def deliver(state,node,row,retry):
    bid,body,manifest = row
    meta = upload(state,node,f"batches/{bid}.json",body,retry)
    if node != "n1":
        meta["manifest"] = upload(state,node,f"manifests/{bid}.json",manifest,retry)
    return {node:meta}


async def replicate(state,node):
    wake = state.wake[node]
    retry = True
    while True:
        try:
            wake.clear()
            async with state.db.connection() as db:
                query = await db.execute("""
                    SELECT q.batch_id,q.body,q.manifest FROM archive_queue q
                    JOIN custody c USING(batch_id) WHERE NOT jsonb_exists(c.storage,%s)
                    ORDER BY q.queued_at LIMIT 4""",(node,))
                rows = await query.fetchall()
            if not rows:
                retry = False
                try:
                    await asyncio.wait_for(wake.wait(),1)
                except TimeoutError:
                    pass
                continue
            results = await asyncio.gather(*(asyncio.to_thread(deliver,state,node,r,retry)
                                           for r in rows),return_exceptions=True)
            retry = any(isinstance(x,Exception) for x in results)
            async with state.db.connection() as db:
                for row,result in zip(rows,results):
                    if isinstance(result,Exception):
                        continue
                    cur = await db.execute("""UPDATE custody SET storage=storage || %s WHERE batch_id=%s
                        RETURNING storage ?& ARRAY['n1','n2','n3']""",(Jsonb(result),row[0]))
                    if (await cur.fetchone())[0]:
                        await db.execute("DELETE FROM archive_queue WHERE batch_id=%s",(row[0],))
            if retry:
                await asyncio.sleep(1)
        except Exception as exc:
            LOG.warning("Replication retry %s %s",node,type(exc).__name__)
            retry = True
            await asyncio.sleep(1)


async def backlog(state):
    while True:
        try:
            async with state.db.connection() as db:
                cur=await db.execute("""SELECT node,count(*),extract(epoch from clock_timestamp()-min(queued_at))
                    FROM archive_queue JOIN custody USING(batch_id) CROSS JOIN unnest(ARRAY['n1','n2','n3']) node
                    WHERE NOT jsonb_exists(storage,node) GROUP BY node""")
                values={n:(count,float(age)) for n,count,age in await cur.fetchall()}
            for n in NODES:
                count,lag=values.get(n,(0,0))
                state.lag[n]=max(lag,0)
                state.metrics.replication_lag.labels(node=n).set(state.lag[n])
                state.metrics.replication_pending.labels(node=n).set(count*(1 if n=='n1' else 2))
        except Exception as exc:
            LOG.warning("Backlog read failed %s",type(exc).__name__)
        await asyncio.sleep(.5)


def policy(client,n):
    if n=="n1":
        return dict(versioning=client.get_bucket_versioning("logs").status,object_lock_mode=None)
    lock=client.get_object_lock_config("logs")
    return dict(object_lock_mode=lock.mode,retention_days=lock.duration[0] if lock.duration else None)


def inventory(client):
    count=size=0
    for obj in client.list_objects("logs",recursive=True):
        count+=1
        size+=obj.size
    return dict(object_count=count,size_bytes=size,last_sync_at=now(),inventory_source="listing")


async def inventory_watch(state,n):
    # Never hold up a health check waiting for a recursive object listing.
    while True:
        try:
            state.inventory[n]=await asyncio.to_thread(inventory,state.minio[n])
        except Exception:
            pass
        await asyncio.sleep(20)


async def status(state):
    async with state.db.connection() as db:
        q=await db.execute("""SELECT n,count(*),sum(coalesce((info->>'size')::bigint,0)+
            coalesce((info->'manifest'->>'size')::bigint,0)),max(info->>'synced_at'),
            bool_and(info ? 'size') FROM custody CROSS JOIN LATERAL jsonb_each(storage) AS t(n,info)
            WHERE n IN ('n1','n2','n3') GROUP BY n""")
        receipts={n:(count,size,sync,complete) for n,count,size,sync,complete in await q.fetchall()}
    async def inspect(n):
        client=state.minio[n]
        try:
            details=await asyncio.wait_for(asyncio.to_thread(policy,client,n),2.5)
            healthy=True
        except Exception:
            details={}
            healthy=False
        count,size,sync,complete=receipts.get(n,(0,0,None,True))
        count*=1 if n=="n1" else 2
        row=state.inventory.get(n,{})
        if complete and (not row or (sync and sync>row["last_sync_at"])):
            row=dict(object_count=count,size_bytes=int(size),last_sync_at=sync,inventory_source="write receipts")
        elif not row:
            row=dict(object_count=count,size_bytes=0,last_sync_at=None,inventory_source="partial receipts")
        return {**row,**details,"healthy":healthy,"replication_lag_seconds":state.lag.get(n,0)}
    return dict(timestamp=now(),nodes=dict(zip(NODES,await asyncio.gather(*(inspect(n) for n in NODES)))))


async def repair(state,bid,meta,actual):
    key=meta["n1"]["key"]
    expected=meta["expected_sha256"]
    async with state.db.connection() as db:
        q=await db.execute("SELECT id FROM integrity_incidents WHERE batch_id=%s AND status='open'",(bid,))
        if not await q.fetchone():
            await db.execute("""INSERT INTO integrity_incidents(batch_id,node,object_key,expected_sha256,found_sha256)
                VALUES(%s,'n1',%s,%s,%s)""",(bid,key,expected,actual))
            await db.execute("UPDATE custody SET integrity_status='corrupt' WHERE batch_id=%s",(bid,))
            await audit(state,db,"integrity_incident","failed",details={"batch_id":str(bid)})
            state.metrics.integrity_incidents.inc()
    if "n2" not in meta:
        return
    data=await asyncio.to_thread(get,state.minio["n2"],key,meta["n2"]["version_id"])
    if hk.sha256_hex(data)!=expected:
        return
    fixed=await asyncio.to_thread(upload,state,"n1",key,data)
    if hk.sha256_hex(await asyncio.to_thread(get,state.minio["n1"],key))!=expected:
        return
    async with state.db.connection() as db:
        await db.execute("""UPDATE custody SET storage=storage || %s, integrity_status='restored',
            last_verified_at=now() WHERE batch_id=%s""",(Jsonb({"n1":fixed}),bid))
        await db.execute("""UPDATE integrity_incidents SET status='restored',resolved_at=now()
            WHERE batch_id=%s AND status='open'""",(bid,))
        await audit(state,db,"restore","success",details={"batch_id":str(bid)})
    state.metrics.restorations.labels(source="n2",target="n1").inc()


async def verify(state):
    async with state.verify_lock:
        # Keep checking recent uploads while rotating through older objects.
        budget = 12 if state.lag.get("n1",0)>2 else 48
        started=time.monotonic()
        async with state.db.connection() as db:
            q=await db.execute("""WITH recent AS (
                  SELECT seq FROM custody WHERE storage ? 'n1' ORDER BY seq DESC LIMIT 10
                ), rotation AS (
                  SELECT seq FROM custody WHERE storage ? 'n1' ORDER BY (integrity_status='corrupt') DESC,
                  last_verified_at ASC NULLS FIRST,seq DESC LIMIT %s
                )
                SELECT batch_id,storage,integrity_status FROM custody
                WHERE seq IN (SELECT seq FROM recent UNION SELECT seq FROM rotation)""",(budget,))
            rows=await q.fetchall()
        good=[]
        failed=0
        async def check(row):
            nonlocal failed
            bid,meta,prior=row
            try:
                try:
                    data=await asyncio.to_thread(get,state.minio["n1"],meta["n1"]["key"])
                    actual=hk.sha256_hex(data)
                    state.metrics.integrity_objects_verified.inc()
                except S3Error as exc:
                    if exc.code not in ("NoSuchKey","NoSuchObject"): raise
                    actual=None
                if actual!=meta["expected_sha256"] or prior=="corrupt":
                    await repair(state,bid,meta,actual)
                else:
                    good.append(bid)
            except Exception as exc:
                failed+=1
                LOG.warning("Archive verification deferred %s",type(exc).__name__)
        for i in range(0,len(rows),4):
            await asyncio.gather(*(check(r) for r in rows[i:i+4]))
        async with state.db.connection() as db:
            if good:
                await db.execute("""UPDATE custody SET last_verified_at=now(),
                    integrity_status=CASE WHEN integrity_status='restored' THEN 'restored' ELSE 'valid' END
                    WHERE batch_id=ANY(%s)""",(good,))
            await chains(state,db)
        state.metrics.integrity_verification_seconds.observe(time.monotonic()-started)
        if rows and len(rows)>failed:
            state.last_scan=time.time()
            state.metrics.integrity_last_verification.set(state.last_scan)
        return {"checked":len(rows)-failed,"unavailable":failed}


async def watch(state):
    while True:
        start=time.monotonic()
        try:
            await verify(state)
        except Exception as exc:
            LOG.warning("Verification retry %s",type(exc).__name__)
        await asyncio.sleep(max(.5,min(5,state.settings.integrity_interval_s)-(time.monotonic()-start)))


async def incidents(state):
    async with state.db.connection() as db:
        q=await db.execute("""SELECT batch_id,node,detected_at,status,resolved_at
            FROM integrity_incidents ORDER BY id DESC LIMIT 25""")
        rows=[dict(zip(("batch_id","node","detected_at","status","resolved_at"),r)) for r in await q.fetchall()]
        q=await db.execute("""SELECT count(*) FILTER(WHERE status='open'),count(*) FILTER(WHERE status='restored'),
            count(*) FILTER(WHERE resolved_at IS NOT NULL) FROM integrity_incidents""")
        opened,restored,closed=await q.fetchone()
        q=await db.execute("SELECT count(*) FROM custody WHERE NOT storage ? 'expected_sha256'")
        legacy=(await q.fetchone())[0]
    return dict(last_verification=state.last_scan,incidents=rows,open_incidents=opened,
                closed_incidents=closed,restorations=restored,legacy_unarchived=legacy,chains=state.validity)
