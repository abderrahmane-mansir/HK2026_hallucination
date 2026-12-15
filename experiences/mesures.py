import numpy as np, pandas as pd
from banc import *
BUDGET=250
def ap(y,s):
    o=np.lexsort((y,-s)); y=y[o]; r=np.flatnonzero(y==1)+1; return float((np.arange(1,len(r)+1)/r).mean()) if len(r) else np.nan
def cle_groupe(m,fam):
    """Entité qui résume une attaque, selon la famille prédite (jamais selon campaign_id)."""
    o=lambda v: pd.Series(v).astype(object).where(pd.Series(v).notna().values,"?").map(str).to_numpy(object)
    f=np.asarray(fam).astype(object); b=o(m.t.dt.floor("3h")); P=lambda c,*v: np.array([c]*len(m),dtype=object)+sum(v[1:],v[0])
    return np.select([f=="brute_force",f=="credential_stuffing",f=="ddos",f=="lateral_movement"],[P("b",o(m.hote)),P("c",b),P("d",o(m.endpoint),b),P("l",o(m.user))],P("i",o(m.ip)))
def priorite(m,score,fam,par_etage=5,jour=None,bonus=None):
    """Étages : 5 alertes par groupe d'abord, puis 5 autres, etc. ; les requêtes de base passent après les requêtes qui les causent."""
    d=pd.DataFrame({"j":m.jour.values if jour is None else jour,"g":cle_groupe(m,fam),"s":np.asarray(score,float),"db":(m.src=="db").values}); 
    d["s2"]=d.s-d.db*1e-3-(m.t.isna().values)*1e-3; d=d.sort_values("s2",ascending=False,kind="stable"); d["e"]=d.groupby(["j","g"]).cumcount()//par_etage; d=d.sort_index()
    return np.where(d.s>=.5,100-np.minimum(d.e,90),0)+d.s.values
def mesurer(m,score,fam,prio,verbeux=True,nom=""):
    f=m.famille.values.astype(object); ok=f!="ambigu"; ben=f=="benign"; score=np.asarray(score,float)
    A={k:ap((f[ben|(f==k)]==k).astype(int),score[ben|(f==k)]) for k in FAM if (f==k).any()}
    d=pd.DataFrame({"j":m.jour.values,"p":prio,"f":f,"c":m.campagne.values,"e":m.event_id.values}).sort_values(["j","p","e"],ascending=[True,False,True]); top=d[d.groupby("j").cumcount()<BUDGET]
    cf=d[(d.c!="")&~d.f.isin(["benign","ambigu"])].groupby("c").f.first(); vu=set(top.c); R={k:(sum(c in vu for c in cf.index[cf==k]),int((cf==k).sum())) for k in FAM if (cf==k).any()}
    F={}
    for k in FAM:
        tp=((f==k)&(fam==k)).sum(); fp=(ok&(f!=k)&(fam==k)).sum(); fn=((f==k)&(fam!=k)).sum()
        if tp+fn: F[k]=2*tp/(2*tp+fp+fn)
    r=dict(map=np.mean(list(A.values())),rappel=sum(a for a,_ in R.values())/max(1,sum(b for _,b in R.values())),f1=np.mean(list(F.values())),ap=A,camp=R,f1f=F,benin_top=float((top.f=="benign").mean()),unk=float((np.asarray(fam)[ben]!="benign").mean()))
    if verbeux: print(f"{nom:26s} mAP {r['map']:.4f} camp {r['rappel']:.3f} F1 {r['f1']:.3f} benins/top {r['benin_top']:.2f} | "+" ".join(f"{k[:5]}:{A[k]:.3f}/{R.get(k,(0,0))[0]}-{R.get(k,(0,0))[1]}/{F[k]:.2f}" for k in A),flush=True)
    return r
def lire(nom): return pd.read_parquet(C/f"X_{nom}.parquet"),pd.read_parquet(C/f"m_{nom}.parquet")
FEN={"D":(["A","B","C"],range(0,9)),"E":(["A","B","C","D"],range(0,13)),"F":(["A","B","C","D","E"],range(0,17))}
def apprentissage(v,un_jour=True,pert=True):
    """v = fenêtre de validation ; n'apprend que sur les jours qui la précèdent."""
    noms=[("t4"+b,.15) for b in FEN[v][0]]+([(f"t1_{i:02d}",.08) for i in FEN[v][1]] if un_jour else [])
    if pert: noms+=[(f"p4{b}_{g}",.02) for b in FEN[v][0] for g in (1,2)]+([(f"p1_{i:02d}",.01) for i in FEN[v][1]] if un_jour else [])
    L=[]
    for n,p in noms:
        X,m=lire(n); k=(m.famille!="ambigu").values; m=m[k].reset_index(drop=True); m["w"]=np.where(m.famille=="benign",1/p,1.)*(0.3 if n[0]=="p" else 1.); m["pert"]=n[0]=="p"; L.append((X[k].reset_index(drop=True),m))
    m=pd.concat([l[1] for l in L],ignore_index=True); return pd.concat([l[0] for l in L],ignore_index=True),m,m.w.values
FEN["Z"]=(list("ABCDEF"),range(21))
