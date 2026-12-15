"""Prédictions brutes pour l'architecture 4 : modèle complet, puis chaque famille retirée à tour de rôle (fenêtres E et F), + surprise."""
from mesures import *; from arch1 import detecteur,familles; from nouveaute import Nouveaute
if __name__=="__main__":
    for v in "EF":
        t=time.time(); X,m,w=apprentissage(v); Xv,mv=lire("v4"+v); X1,_=lire("vp"+v)
        # références de surprise : fichiers de 4 jours (t4*), trafic légitime seulement
        X4,m4,w4=apprentissage(v,un_jour=False,pert=False); b=(m4.famille=="benign").values; N4=Nouveaute().apprendre(X4[b],w4[b])
        S,_,noms=N4.surprises(Xv); Sb,_,_=N4.surprises(X4[b]); np.savez(C/f"a4_nov_{v}.npz",S=S,Sb=Sb,wb=w4[b],Sp=N4.surprises(X1)[0],noms=np.array(noms)); print(v,"surprise",round(time.time()-t),flush=True)
        for f in ["rien"]+FAM:
            if f!="rien" and not (mv.famille==f).any(): continue
            k=(m.famille!=f).values; d=detecteur(X[k],m[k].reset_index(drop=True),w[k]); c=familles(X[k],m[k].reset_index(drop=True))
            np.savez(C/f"a4_{v}_{f}.npz",s=d.predict_proba(Xv)[:,1],p=c.predict_proba(Xv).astype("float32"),cl=c.classes_.astype(str)); print(v,f,round(time.time()-t),flush=True)
