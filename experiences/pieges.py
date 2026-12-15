import pandas as pd, numpy as np, glob; pd.set_option("display.width",230,"display.max_columns",40,"display.max_rows",200,"display.max_colwidth",50)
a=pd.concat([pd.read_parquet(f) for f in sorted(glob.glob("experiences/cache/j*.parquet"))],ignore_index=True); b=a[a.famille=="benign"]
b=b.assign(e4=(b.status>=400)*1.,f=(b.auth_r.isin(["failure","invalid_user"]))*1.)
for k in["ip","user"]:
    z=b[(b[k]!="")&(b[k]!=-1)].groupby(["jour",k]).agg(n=("t","size"),e4=("e4","sum"),f=("f","sum"),ep=("endpoint","nunique"),h=("hote","nunique"),u=("user","nunique"),ips=("ip","nunique"),oct=("octets","sum"),lig=("lignes","sum"),ua=("ua","first"),src=("src",lambda v:"/".join(sorted(set(v)))))
    z["oct"]/=1e6
    for m in["e4","f","ep","h","oct","lig"]: print("\nBENIN top",k,m); print(z.sort_values(m,ascending=False).head(7).round(1).to_string())
s=b[b.src=="ssh"]; print("\nssh benin: users",s.user.nunique(),"ips",s.ip.nunique(),"interne",s.interne.mean()); print(s.groupby(["user","ip"]).size().describe())
print("ssh hotes par (user,jour)",s.groupby(["jour","user"]).hote.nunique().describe(percentiles=[.5,.9,.99]).to_dict()); print("ssh par auth",s.groupby(["auth_m","auth_r"]).size().to_dict())
d=b[b.src=="db"]; print("db users",d.user.nunique(),"ips",d.ip.nunique()); print(d.groupby("requete").lignes.describe(percentiles=[.5,.99]).round(1).to_string())
print(b.groupby("jour").size().to_dict()); print((b.status>=500).groupby(b.jour).sum().to_dict())
print(b[b.src=="http"].groupby(["ua"]).agg(n=("t","size"),interne=("interne","mean"),ips=("ip","nunique")).to_string())
t=pd.read_parquet("experiences/cache/test_public.parquet"); n=set(t.endpoint.dropna())-set(a.endpoint.dropna()); print("endpoints nouveaux test:",n); print("ua nouveaux",set(t.ua.dropna())-set(a.ua.dropna())); print("requetes nouv",set(t.requete.dropna())-set(a.requete.dropna()))
