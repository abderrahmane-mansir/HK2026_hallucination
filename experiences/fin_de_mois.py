"""Piège « exports de fin de mois » : on ajoute des exports massifs SIMULÉS par des employés internes, en journée, et on regarde les verdicts."""
import sys; sys.path[:0]=["repetition/final","experiences/modules"]; import predict as P,joblib,pandas as pd,numpy as np
m=joblib.load("repetition/final/model.joblib"); x=pd.concat([pd.read_parquet(f"experiences/cache/j{i:02d}.parquet") for i in (14,15,16,17)],ignore_index=True); rg=np.random.default_rng(0)
e=x[(x.endpoint=="/api/export/orders")&(x.interne==1)&(x.user!="")&x.octets.notna()&(x.famille=="benign")]; us=e.groupby(["user","ip"]).size().sort_values(ascending=False).index
L=[];C=[]
for k,n in enumerate((30,60,120,250,500,30,60,120,250,500)):
    u,ip=us[k*3]; b=e[e.user==u].iloc[[0]]; b=b.loc[b.index.repeat(n)].copy(); gros=5 if k>=5 else 1; jour=pd.Timestamp("2026-03-17 08:30",tz="UTC")
    b["t"]=(jour+pd.to_timedelta(np.sort(rg.uniform(0,3*3600e3,n)),unit="ms")).astype("datetime64[ms, UTC]"); b["octets"]=e.octets.sample(n,random_state=k).values*gros; b["event_id"]=[f"sim{k}_{i}" for i in range(n)]; L.append(b); C.append((k,n,gros))
y=pd.concat([x]+L,ignore_index=True); p=P.predire(y.drop(columns=["famille","campagne","jour"]),m)[0]
for k,n,g in C: q=p[p.event_id.str.startswith(f"sim{k}_")]; print(f"{n} exports en 3 h, taille x{g}:",q.family.value_counts().to_dict(),"score max",round(q.score.max(),3))
