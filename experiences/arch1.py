"""Architecture 1 : HistGradientBoosting détecteur + classifieur de famille, variables comportementales + lien base→web."""
import sys; from mesures import *; from sklearn.ensemble import HistGradientBoostingClassifier as H
def poids(m,w):  # chaque famille pèse autant, pour que ddos n'écrase pas lateral_movement
    a=(m.famille!="benign").values; f=m.famille[a]; w=w.copy(); n=f.value_counts(); w[a]=f.map(1/n).values*a.sum()/len(n); w[~a]*=1; return w
def detecteur(X,m,w,seed=0,**k): return H(**{**dict(max_iter=250,learning_rate=.08,max_leaf_nodes=31,min_samples_leaf=40,l2_regularization=1.,random_state=seed),**k}).fit(X,(m.famille!="benign").astype(int),sample_weight=poids(m,w))
def familles(X,m,seed=0):
    a=(m.famille!="benign").values; f=m.famille[a]; return H(max_iter=120,learning_rate=.1,min_samples_leaf=20,random_state=seed).fit(X[a],f,sample_weight=f.map(len(f)/f.value_counts()/7).values)
if __name__=="__main__":
    import joblib
    for v in "DEF":
        t=time.time(); X,m,w=apprentissage(v); d=detecteur(X,m,w); c=familles(X,m); t1=time.time()-t; joblib.dump((d,c),C/f"arch1_{v}.joblib")
        for n in ["v4"+v]+(["v1_18","v1_20"] if v=="F" else []):
            Xv,mv=lire(n); s=d.predict_proba(Xv)[:,1]; f=np.where(s>=.5,c.predict(Xv),"benign"); mesurer(mv,s,f,priorite(mv,s,f),nom=f"arch1 {n} ({t1:.0f}s)")
            if n=="v4"+v: np.save(C/f"s1_{v}.npy",s); np.save(C/f"f1_{v}.npy",f.astype(str))
