"""Architecture 4 = A2 + surprise fusionnée. Règles de fusion comparées, système complet, chaque famille retirée à tour de rôle."""
import sys,itertools; from mesures import *
def qpond(v,w,q): o=np.argsort(v); c=np.cumsum(w[o]); return v[o][np.searchsorted(c,np.array(q)*c[-1])]
def fusion(s,p,cl,nov,T,pmin):
    f=np.where(s>=.5,cl[p.argmax(1)],"benign").astype(object); sc=s.copy()
    if pmin: f[(s>=.5)&(p.max(1)<pmin)]="unknown"
    i=(s<.5)&(nov>=T); sc[i]=.5+.45*(nov[i]-T)/(nov[i]-T+3); f[i]="unknown"; return sc,f
def prio(m,s,f,U):
    d=pd.DataFrame({"j":m.jour.values,"g":cle_groupe(m,f),"s":s-(m.src=="db").values*1e-3-m.t.isna().values*1e-3,"u":f=="unknown"}); d=d.sort_values("s",ascending=False,kind="stable")
    d["r"]=d.groupby(["j","u","g"]).cumcount(); d["e"]=np.where(d.u,d.r//3,d.r//5); d=d.sort_values(["e","s"],ascending=[True,False],kind="stable"); d["k"]=d.groupby(["j","u"]).cumcount(); d=d.sort_index()
    e=np.where(d.u,np.where(d.k<U,0,50+d.e),d.e); return np.where(s>=.5,100-np.minimum(e,90),0)+s
if __name__=="__main__":
    import warnings; warnings.filterwarnings("ignore")
    R=[]
    for v in "EF":
        if not (C/f"a4_{v}_lateral_movement.npz").exists(): continue
        _,m=lire("v4"+v); z=np.load(C/f"a4_nov_{v}.npz"); s3=lambda S,k: np.sort(S,axis=1)[:,-k:].sum(1)
        for k in (2,3):
            nov,nb=s3(z["S"],k),s3(z["Sb"],k)
            for q,pmin,U in itertools.product((1.1,.995,.998,.999,.9995,.9999),(0,.8),(50,)):
                if q>1 and (k==3): continue
                T=1e9 if q>1 else qpond(nb,z["wb"],[q])[0]
                for f in ["rien"]+FAM:
                    if not (C/f"a4_{v}_{f}.npz").exists(): continue
                    a=np.load(C/f"a4_{v}_{f}.npz"); s,fa=fusion(a["s"].astype(float),a["p"],a["cl"],nov,T,pmin); r=mesurer(m,s,fa,prio(m,s,fa,U),verbeux=False); L=dict(v=v,k=k,q=q,pmin=pmin,f=f)
                    if f=="rien": L|=dict(map=r["map"],camp=r["rappel"],f1=r["f1"],fp=r["unk"]*1e4,bt=r["benin_top"])
                    else: i=(m.famille==f).values; L|=dict(ap=r["ap"][f],vus=r["camp"][f][0],tot=r["camp"][f][1],unk=(fa[i]=="unknown").mean(),rate=(fa[i]=="benign").mean())
                    R.append(L)
    R=pd.DataFrame(R); R.to_pickle(C/"arch4.pkl"); g=["k","q","pmin"]; a=R[R.f=="rien"].groupby(g)[["map","camp","f1","fp","bt"]].mean(); b=R[R.f!="rien"].groupby(g).agg(ap_inedit=("ap","mean"),vus=("vus","sum"),tot=("tot","sum"),unk=("unk","mean"),rate=("rate","mean")); print(a.join(b).round(4).to_string())
    for c in ("ap","vus","unk"): print(c); print(R[(R.f!="rien")&(R.pmin==0)].pivot_table(index=["k","q"],columns=["v","f"],values=c).rename(columns=lambda x:x[:6]).round(2).to_string())
