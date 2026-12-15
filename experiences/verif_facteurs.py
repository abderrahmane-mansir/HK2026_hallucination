"""Recompte indépendant (pandas brut, sans variables.py) des chiffres montrés dans alertes.jsonl."""
import sys,json; sys.path.insert(0,"experiences/modules"); import pandas as pd,numpy as np,nettoyage as N,variables as V
ent,al=sys.argv[1:3]; x,_=N.nettoyer(pd.read_parquet(ent)); par=V.lier_db(x,V.millis(x.t)); ix=pd.Series(x.index,index=x.event_id); A=[json.loads(l) for l in open(al,encoding="utf-8")]
ec=x.auth_r.isin(["failure","invalid_user"])&(x.src=="ssh"); e4=(x.src=="http")&x.status.between(400,499); lo=(x.endpoint=="/api/auth/login")&(x.status>=400); inj=(x.src=="http")&(x.pspec.astype("float32")>.1)&(x.plen>40); sen=(x.src=="http")&x.endpoint.fillna("").str.startswith(V.SENSIBLES)
def voisins(r,cle,w): 
    q=(x[cle]==r[cle])&((x.src!="db") if cle=="user" else True)
    return q if w is None else q&((x.t-r.t).abs()<=w)
h=pd.Timedelta("1h"); C={}
for pre,cle in (("ip","ip"),("user","user"),("hote","hote")):
    for suf,w in (("tot",None),("1h",h),("6h",6*h),("5m",h/12)):
        for n,f in (("echecs_ssh",ec),("erreurs4xx",e4),("echecs_login",lo),("injections",inj),("sensibles",sen),("n",None)): C[f"{pre}_{n}_{suf}"]=(cle,w,f,None)
        for n,f,d in (("serveurs_ssh",x.src=="ssh","hote"),("comptes",x.user!="","user"),("adresses",x.ip>=0,"ip"),("routes",x.src=="http","endpoint")): C[f"{pre}_{n}_{suf}"]=(cle,w,f,d)
        C[f"hote_echecs_{suf}"]=("hote",w,ec,None); C[f"hote_adresses_echec_{suf}"]=("hote",w,ec&(x.ip>=0),"ip"); C[f"hote_comptes_echec_{suf}"]=("hote",w,ec&(x.user!=""),"user")
rg=np.random.default_rng(1); ok=ko=0; hors=tot=0
for a in A:
    for q in a["facteurs"]: tot+=1
vu={}
for i in rg.permutation(len(A)):
    a=A[i]; k=ix[a["event_id"]]; k=par[k] if par[k]>=0 else k; r=x.loc[k]
    for q in a["facteurs"]:
        c=q["variable"]
        if c not in C or vu.get(c,0)>=6: continue
        vu[c]=vu.get(c,0)+1; cle,w,f,d=C[c]; m=voisins(r,cle,w)
        if f is not None: m&=f
        v=x[d][m].nunique() if d else int(m.sum())
        if v==q["valeur"]: ok+=1
        else: ko+=1; print("ECART",c,"montre",q["valeur"],"recompte",v,a["family"],r.src)
print("exacts",ok,"faux",ko,"variables verifiees",len(vu)); print(vu)
print(pd.Series([q["variable"] for a in A for q in a["facteurs"]]).value_counts().head(25).to_string()); print("actions",pd.Series([a["action_proposee"] for a in A]).value_counts().to_dict())
for i in rg.choice(len(A),8,replace=False): print(A[i]["family"],"|"," / ".join(q["phrase"] for q in A[i]["facteurs"]),"|",A[i]["pourquoi"])
