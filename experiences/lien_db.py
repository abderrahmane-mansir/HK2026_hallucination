import pandas as pd, numpy as np, glob; pd.set_option("display.width",230,"display.max_columns",40,"display.max_rows",200,"display.max_colwidth",45)
r=pd.read_parquet("Dataset/test_public.parquet",columns=["event_id","src_ip"]).drop_duplicates("event_id"); print("0.0.0.0 bruts:",r.src_ip.str.strip().isin(["0.0.0.0","::ffff:0.0.0.0"]).sum())
a=pd.concat([pd.read_parquet(f"experiences/cache/j{i:02d}.parquet") for i in (14,15,20)],ignore_index=True)
print("part des sources par famille\n",pd.crosstab(a.famille,a.src).to_string())
d=a[a.src=="db"]; print(d.groupby(["user","ip"]).agg(n=("t","size"),h=("hote","nunique")).to_string())
svc=d[d.user=="u_658cc40865"]; print("svc collectors",a.groupby(["src","collector"]).size().to_dict())
for c in["tr-exfi-118","tr-sqli-098","tr-cred-029","tr-brut-018"]:
    z=a[a.campagne==c].sort_values("t"); print("\n>>",c,z.src.value_counts().to_dict()); print(z[["t","collector","src","ip","user","hote","method","endpoint","status","octets","plen","pspec","auth_r","requete","lignes","duree"]].iloc[20:36].to_string())
# lien: pour chaque requete db de service, requetes http precedentes sur le web correspondant
a=a[a.t.notna()].sort_values("t"); h=a[(a.src=="http")]; s=a[(a.src=="db")&(a.user=="u_658cc40865")]
ipn=sorted(s.ip.value_counts().index[:8]); print("ips svc",[(v,v-168427787) for v in ipn], h.hote.unique())
A=s[s.famille.isin(["sqli","exfiltration","ddos","credential_stuffing"])]
for ipv in ipn: 
    z=A[A.ip==ipv]; m=pd.merge_asof(z[["t","famille"]],h[~h.famille.isin(["benign"])][["t","hote","famille","endpoint"]].rename(columns={"famille":"fh"}).assign(th=lambda x:x.t),on="t",direction="nearest",tolerance=pd.Timedelta("2s")); m["dt"]=(m.t-m.th).dt.total_seconds()*1000
    print(ipv,len(z),m.hote.value_counts().head(4).to_dict(),m.dt.describe(percentiles=[.05,.5,.95]).round(0).to_dict())
