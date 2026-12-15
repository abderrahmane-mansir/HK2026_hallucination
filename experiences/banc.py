"""Banc d'essai commun : mêmes jours, mêmes variables, mêmes mesures pour chaque architecture."""
import sys, time
from pathlib import Path
R=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(R/"experiences/modules")); C=R/"experiences/cache"
import numpy as np, pandas as pd, perturbation as P, variables as V, nettoyage as N
FAM=list(N.FAMILLES); BLOCS={"A":[0],"B":[1,2,3,4],"C":[5,6,7,8],"D":[9,10,11,12],"E":[13,14,15,16],"F":[17,18,19,20]}; META=["event_id","t","src","ip","user","hote","endpoint","ua","famille","campagne","jour"]
def suspects(x,parent):
    """Attaques oubliées par l'annotateur : événement « benign » de l'adresse d'une campagne, pendant la campagne (ou base d'un parent attaque)."""
    m=x[(x.campagne!="")&(x.ip>=0)&(x.src!="db")&x.t.notna()]; w=m.groupby(["campagne","ip"]).agg(t0=("t","min"),t1=("t","max"),n=("jour","size")).reset_index(); w=w[w.n>=3]
    b=x.reset_index(names="i")[["i","ip","t","famille"]]; b=b[(b.famille=="benign")&(b.ip>=0)].merge(w,on="ip"); s=np.zeros(len(x),bool); s[b.i[((b.t>=b.t0)&(b.t<=b.t1))|b.t.isna()].values]=True
    att=x.famille.isin(FAM).values|s; p=parent>=0; s[p]|=att[parent[p]]&(x.famille.values[p]=="benign"); return s
def charger(jours): return pd.concat([pd.read_parquet(C/f"j{i:02d}.parquet") for i in jours],ignore_index=True)
def faire(nom,jours,rng,garder=1.0,pert=None,**k2):
    t=time.time(); x=charger(jours)
    if pert is not None:
        so=suspects(x,V.lier_db(x,V.millis(x.t))); x=x[~so].reset_index(drop=True); x=P.perturber(x,pert,**k2)   # attaques oubliées retirées avant perturbation
    X,p=V.construire(x); m=x[META].copy(); m["parent"]=np.where(p>=0,p,-1); s=suspects(x,p); m.loc[s,"famille"]="ambigu"; m["suspect"]=s
    if garder<1: k=(m.famille!="benign").values|(rng.random(len(m))<garder); m=m[k].reset_index(drop=True); X=X[k].reset_index(drop=True); m["parent"]=-1
    X.to_parquet(C/f"X_{nom}.parquet"); m.to_parquet(C/f"m_{nom}.parquet"); print(nom,len(X),X.shape[1],"oubliees",int(s.sum()),round(time.time()-t),"s",flush=True)
def tache(a): faire(a[0],a[1],np.random.default_rng(abs(hash(str(a[1])))%2**31 if False else a[1][0]+7),a[2],a[3])
if __name__=="__main__":
    from concurrent.futures import ProcessPoolExecutor
    T=[]
    for k,j in BLOCS.items():
        T.append((f"t4{k}",j,.15,None))
        for g in (1,2): T.append((f"p4{k}_{g}",j,.02,100*g+j[0]))
        if k in "DEF": T+= [(f"v4{k}",j,1.,None),(f"vp{k}",j,1.,9000+j[0])]
    for i in range(21): T+=[(f"t1_{i:02d}",[i],.08,None),(f"p1_{i:02d}",[i],.01,500+i)]
    T+=[(f"v1_{i:02d}",[i],1.,None) for i in (14,18,20)]
    if len(sys.argv)>1: T=[t for t in T if t[0][0] in 'p' or t[0][:2]=='vp']
    with ProcessPoolExecutor(3) as ex: list(ex.map(tache,T))
