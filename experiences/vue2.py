import pandas as pd, numpy as np; pd.set_option("display.width",210,"display.max_columns",40,"display.max_rows",200,"display.max_colwidth",34)
a=pd.concat([pd.read_parquet(f"experiences/cache/j{i:02d}.parquet") for i in (8,9,10,14,15,19,20)],ignore_index=True)
for c,k in[("tr-ddos-114",14),("tr-ddos-107",8),("tr-sqli-097",12),("tr-late-149",16),("tr-brut-024",12),("tr-exfi-121",8)]:
    z=a[(a.campagne==c)&(a.src!="db")].sort_values("t"); print("\n>>",c,len(z),z.endpoint.value_counts().head(4).to_dict(),z.ua.value_counts().head(3).to_dict(),z.hote.value_counts().head(3).to_dict()); print(z[["t","src","ip","user","hote","method","endpoint","status","octets","ua","duree","plen","pspec","auth_m","auth_r"]].iloc[np.linspace(0,len(z)-1,k).astype(int)].to_string())
# lien db<-http sur vector-web (ms)
v=a[a.t.notna()].sort_values("t"); h=v[(v.src=="http")&(v.collector=="vector-web")]; d=v[(v.src=="db")&(v.user=="u_658cc40865")]
m=pd.merge_asof(d[["t","requete","famille"]].assign(td=d.t),h[["t","endpoint","method","famille"]].rename(columns={"famille":"fh"}).assign(th=h.t),on="t",direction="backward",tolerance=pd.Timedelta("60ms"))
m["dt"]=(m.td-m.th).dt.total_seconds()*1000; print("lie <60ms",m.dt.notna().mean()); print(m.dt.describe(percentiles=[.05,.25,.5,.75,.95,.99]).to_dict())
x=m[m.dt<25]; ct=x.groupby(["method","endpoint","requete"]).size().rename("n").reset_index(); ct["p"]=ct.n/ct.groupby(["method","endpoint"]).n.transform("sum"); print(ct[(ct.p>.15)&(ct.n>60)].sort_values("n",ascending=False).head(45).to_string())
print("accord etiquette",(x.famille==x.fh).mean(),pd.crosstab(x.famille,x.fh).to_string())
print("dt histogram",np.histogram(m.dt.dropna(),bins=[0,1,2,5,10,15,20,25,30,40,50,60]))
