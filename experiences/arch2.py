"""Architecture 2 = architecture 1 + apprentissage sur attaques affaiblies."""
from mesures import *; from arch1 import detecteur,familles; import joblib
if __name__=="__main__":
    for v in "DEF":
        for nom,pert in (("A1",False),("A2",True)):
            t=time.time(); X,m,w=apprentissage(v,pert=pert); d=detecteur(X,m,w); c=familles(X,m); t1=time.time()-t; joblib.dump((d,c),C/f"{nom}_{v}.joblib")
            for n in ["v4"+v,"vp"+v]+({"E":["v1_14"],"F":["v1_18","v1_20"]}.get(v,[])):
                Xv,mv=lire(n); s=d.predict_proba(Xv)[:,1]; f=np.where(s>=.5,c.predict(Xv),"benign"); mesurer(mv,s,f,priorite(mv,s,f),nom=f"{nom} {n} ({t1:.0f}s)"); np.savez(C/f"pred_{nom}_{n}.npz",s=s,f=f.astype(str))
