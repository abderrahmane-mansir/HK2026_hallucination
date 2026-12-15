from mesures import *
X,m=lire("v4D"); z=np.load(C/"pred_A2_v4D.npz"); s=z["s"]; f=m.famille.values.astype(object)
pos=f=="lateral_movement"; print("positifs",pos.sum(),np.quantile(s[pos],[0,.1,.5,.9]))
b=(f=="benign"); o=np.flatnonzero(b)[np.argsort(-s[b])[:400]]
d=m.iloc[o].assign(s=s[o],pf=z["f"][o]); print((s[b]>np.median(s[pos])).sum(),"benins au-dessus de la mediane laterale")
print(d.groupby(["pf","src","jour"]).size().sort_values(ascending=False).head(10)); print(d.groupby(["ip","user","pf"],dropna=False).agg(n=("s","size"),s=("s","mean"),t0=("t","min"),t1=("t","max"),h=("hote","nunique"),e=("endpoint","nunique")).sort_values("n",ascending=False).head(15).to_string())
