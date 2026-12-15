import sys; sys.path[:0]=["experiences","experiences/modules"]; from mesures import *
x=pd.read_parquet("experiences/cache/test_public.parquet"); p=pd.read_csv("repetition/final/res/predictions.csv"); x=x.reset_index(drop=True); p=p.set_index("event_id").loc[x.event_id]; x["f"]=p.family.values; x["s"]=p.score.values
par=V.lier_db(x,V.millis(x.t)); e=x[(x.f=="exfiltration")&(x.src=="http")]; print(len(e)); g=e.groupby(["user","ip"]).agg(n=("s","size"),s=("s","mean"),t0=("t","min"),t1=("t","max"),int=("interne","first"),ep=("endpoint",lambda v: v.value_counts().head(3).to_dict()),mo=("octets",lambda v: v.sum()/1e6),ua=("ua","first")).sort_values("n",ascending=False); print(g.head(25).to_string())
print("--- vraies exfiltrations d'entrainement")
for j in range(21):
    y=pd.read_parquet(f"experiences/cache/j{j:02d}.parquet"); z=y[(y.famille=="exfiltration")&(y.src=="http")]
    if len(z): print(j,z.groupby(["campagne","user","ip"]).agg(n=("ip","size"),t0=("t","min"),t1=("t","max"),int=("interne","first"),ep=("endpoint",lambda v: v.value_counts().head(3).to_dict()),mo=("octets",lambda v: v.sum()/1e6)).sort_values("n",ascending=False).head(3).to_string(header=False))
    b=y[(y.famille=="benign")&y.endpoint.fillna("").str.startswith(V.SENSIBLES)]; b=b.groupby(["user","ip","interne"]).size().sort_values(ascending=False).head(2); print("   benins max",j,b.to_dict())
