"""Comme arch4.py, en rapide, avec decision.py (le code remis)."""
import itertools; from mesures import *; import decision as D
def ap2(y,s): return ap(y,s)
def rapide(m,s,f,p,fams):
    fa=m.famille.values.astype(object); ben=fa=="benign"; sb=np.sort(s[ben]); out={}
    for k in fams:
        i=fa==k; sp=np.sort(s[i])[::-1]; above=len(sb)-np.searchsorted(sb,sp,"left"); r=np.arange(1,len(sp)+1); out[k]=float((r/(r+above)).mean())
    j=m.jour.values; haut=np.zeros(len(m),bool)
    for d in np.unique(j): q=np.flatnonzero(j==d); haut[q[np.argsort(-p[q],kind="stable")[:250]]]=True
    c=m.campagne.values.astype(object); vus=set(c[haut&~ben]); tot=m[(m.campagne!="")&m.famille.isin(FAM)].groupby("campagne").famille.first(); cam={k:(sum(a in vus for a in tot.index[tot==k]),int((tot==k).sum())) for k in fams}
    return out,cam,float((f[ben]!="benign").mean()),float(ben[haut].mean()),float((f[haut]=="unknown").mean())
if __name__=="__main__":
    R=[]
    for v in "EF":
        _,m=lire("v4"+v); z=np.load(C/f"a4_nov_{v}.npz"); s3=lambda S,k: np.sort(S,axis=1)[:,-k:].sum(1); P={f:dict(np.load(C/f"a4_{v}_{f}.npz")) for f in ["rien"]+FAM if (C/f"a4_{v}_{f}.npz").exists()}
        pres=[f for f in FAM if (m.famille==f).any()]
        for k in (2,3):
            nov=s3(z["S"],k); nb=s3(z["Sb"],k)
            for q in (1.1,.99,.995,.998,.999,.9995,.9999):
                if q>1 and k==3: continue
                D.QUANTILE_INCONNU=min(q,1); T=1e9 if q>1 else D.seuil_inconnu(nb,z["wb"])
                for f,a in P.items():
                    s=a["s"].astype(float); fa=np.where(s>=.5,a["cl"][a["p"].argmax(1)],"benign").astype(object); s,fa=D.fusionner(s,fa,nov,T); A,Ca,fp,bt,un=rapide(m,s,fa,D.priorite(m,s,fa),pres); L=dict(v=v,k=k,q=q,f=f)
                    if f=="rien":
                        F=[2*((fa==g)&(m.famille==g)).sum()/max(1,((fa==g)&(m.famille!="ambigu")).sum()+(m.famille==g).sum()) for g in pres]; L|=dict(map=np.mean(list(A.values())),camp=sum(x for x,_ in Ca.values())/sum(x for _,x in Ca.values()),f1=np.mean(F),fp=fp*1e4,bt=bt,un=un)
                    else: i=(m.famille==f).values; L|=dict(ap=A[f],vus=Ca[f][0],tot=Ca[f][1],unk=(fa[i]=="unknown").mean(),rate=(fa[i]=="benign").mean())
                    R.append(L)
            print(v,k,flush=True)
    R=pd.DataFrame(R); R.to_pickle(C/"arch4.pkl"); g=["k","q"]; print(R[R.f=="rien"].groupby(g)[["map","camp","f1","fp","bt","un"]].mean().join(R[R.f!="rien"].groupby(g).agg(ap_inedit=("ap","mean"),vus=("vus","sum"),tot=("tot","sum"),unk=("unk","mean"),rate=("rate","mean"))).round(4).to_string())
    for c in ("ap","vus","unk"): print(c); print(R[R.f!="rien"].pivot_table(index=["k","q"],columns=["v","f"],values=c).rename(columns=lambda x:x[:6]).round(2).to_string())
