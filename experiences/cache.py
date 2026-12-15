"""Nettoie les 21 jours une fois et garde le résultat (hors soumission)."""
import sys, time, glob
from pathlib import Path
R=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(R/"experiences/modules"))
import pandas as pd, nettoyage as N
t0=time.time(); L=[]; out=R/"experiences/cache"; out.mkdir(exist_ok=True); ct=0
for i,f in enumerate(sorted((R/"Dataset/train").glob("*.parquet"))):
    b=pd.read_parquet(f); x,s=N.nettoyer(b); e=N.nettoyer_etiquettes(b); assert (e.event_id.values==x.event_id.values).all()
    x["famille"]=e.famille.values; x["campagne"]=e.campagne.values; x["jour"]=i; ct+=int(e.contradiction.sum())
    x.to_parquet(out/f"j{i:02d}.parquet"); 
    if i in(0,7): print(f.name,{k:v for k,v in s.items() if k!="par_collecteur"},round(time.time()-t0),"s",flush=True)
    L.append(x[["famille","campagne","jour"]])
a=pd.concat(L); print("contradictions réelles",ct); print(a.famille.value_counts().to_dict()); print("attaque sans campagne",((a.campagne=="")&~a.famille.isin(["benign","ambigu"])).sum())
t=time.time(); b=pd.read_parquet(R/"Dataset/test_public.parquet"); x,s=N.nettoyer(b); print("test_public",round(time.time()-t),"s"); print(s); x.to_parquet(out/"test_public.parquet")
print(x.groupby("src")[["duree","octets","lignes","pspec","plen"]].median())
