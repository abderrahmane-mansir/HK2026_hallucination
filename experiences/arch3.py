"""Famille inédite : on retire une famille de l'apprentissage et on regarde si elle ressort. Candidats comparés sur fenêtres E et F."""
import sys; from mesures import *; from arch1 import detecteur; from nouveaute import Nouveaute,THEMES; from sklearn.ensemble import IsolationForest
def rang(v): return pd.Series(v).rank(pct=True).values
def vus(m,s,f,n): # campagnes de f vues avec n places/jour, 3 alertes max par adresse/compte
    d=pd.DataFrame({"j":m.jour.values,"s":s,"g":np.where((m.src=="ssh")&(m.user!=""),"u"+m.user.astype(str),"i"+m.ip.astype(str)),"c":m.campagne.values,"f":m.famille.values}).sort_values("s",ascending=False); d=d[d.f.eq(f)|d.f.eq("benign")]; d=d[d.groupby(["j","g"]).cumcount()<3]; d=d[d.groupby("j").cumcount()<n]; t=m.campagne[(m.famille==f)&(m.campagne!="")].nunique(); return d.c[d.c!=""].nunique(),t
if __name__=="__main__":
    res=[]
    for v in "EF":
        X,m,w=apprentissage(v,un_jour=False); Xv,mv=lire("v4"+v); b=((m.famille=="benign")&~m.pert).values; ben=(mv.famille=="benign").values
        N1=Nouveaute().apprendre(X[b],w[b]); A={"nouv":N1.score(Xv,3),"nouv2":N1.score(Xv,2),"nouv5":N1.score(Xv,5)}
        cols=sorted({c for t in THEMES.values() for c in t}); g=lambda Z: np.log1p(Z[cols].clip(lower=0)).fillna(0); rg=np.random.default_rng(0); A["iforest"]=-IsolationForest(n_estimators=200,max_samples=2048,random_state=0,n_jobs=-1).fit(g(X[b]).iloc[rg.choice(b.sum(),60000)]).score_samples(g(Xv))
        for f in FAM:
            if not (mv.famille==f).any(): continue
            k=(m.famille!=f).values; sup=detecteur(X[k],m[k],w[k],max_iter=120).predict_proba(Xv)[:,1]; B={"supervise":sup,**A,"max(sup,nouv)":np.maximum(rang(sup),rang(A["nouv"]))}
            i=ben|(mv.famille==f).values; y=(mv.famille==f).values[i].astype(int); r={n:(ap(y,s[i]),*vus(mv,s,f,60)) for n,s in B.items()}; res.append((v,f,r)); print(v,f[:12].ljust(12)," | ".join(f"{n} {a:.3f} {c}/{t}" for n,(a,c,t) in r.items()),flush=True)
    for n in res[0][2]: print(n.ljust(14),"AP moyen",round(np.mean([r[n][0] for *_,r in res]),3),"campagnes",sum(r[n][1] for *_,r in res),"/",sum(r[n][2] for *_,r in res))
