"""Écart validation temporelle / aléatoire : même modèle, mêmes jeux de 4 jours, même mesure (précision moyenne pondérée)."""
import json; from mesures import *; from arch1 import detecteur
def apw(y,s,w): o=np.lexsort((y,-s)); y,w=y[o],w[o]; tp=np.cumsum(y*w); return float((tp/np.cumsum(w))[y==1].mean())
L=[]
for b in "ABCDEF":
    X,m=lire("t4"+b); k=(m.famille!="ambigu").values; m=m[k].reset_index(drop=True); m["w"]=np.where(m.famille=="benign",1/.15,1.); m["b"]=b; L.append((X[k].reset_index(drop=True),m[["famille","w","b"]]))
X=pd.concat([l[0] for l in L],ignore_index=True); m=pd.concat([l[1] for l in L],ignore_index=True); F=(m.b=="F").values; hasard=np.random.default_rng(0).random(len(m))<F.mean(); R={}
for nom,test in (("temporel",F),("aleatoire",hasard)):
    d=detecteur(X[~test],m[~test].reset_index(drop=True),m.w.values[~test]); s=d.predict_proba(X[test])[:,1]; f=m.famille.values[test]; w=m.w.values[test]; A={k:apw((f[(f==k)|(f=="benign")]==k).astype(int),s[(f==k)|(f=="benign")],w[(f==k)|(f=="benign")]) for k in FAM}; R[nom]=dict(map=np.mean(list(A.values())),**A); print(nom,{k:round(float(v),4) for k,v in R[nom].items()},flush=True)
json.dump({a:{k:float(v) for k,v in b.items()} for a,b in R.items()},open(C/"ecart.json","w"))
