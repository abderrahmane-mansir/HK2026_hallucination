import pandas as pd, numpy as np, glob; pd.set_option("display.width",230,"display.max_columns",40,"display.max_rows",200,"display.max_colwidth",60)
a=pd.concat([pd.read_parquet(f) for f in sorted(glob.glob("experiences/cache/j*.parquet"))],ignore_index=True)
M=a[a.campagne!=""]
g=M.groupby("campagne"); s=pd.DataFrame({"f":g.famille.first(),"n":g.size(),"h":(g.t.max()-g.t.min()).dt.total_seconds()/3600,"ips":g.ip.nunique(),"ipint":g.interne.mean(),"users":g.user.nunique(),"hotes":g.hote.nunique(),"ua":g.ua.nunique(),"ep":g.endpoint.nunique(),"fail":g.auth_r.agg(lambda v:(v!="success").mean()),"st4":g.status.agg(lambda v:(v>=400).mean()),"oct":g.octets.sum()/1e6,"lig":g.lignes.sum(),"srcs":g.src.agg(lambda v:"/".join(sorted(v.unique())))})
for f,z in s.groupby("f"): print("\n##",f,len(z)); print(z.drop(columns="f").sort_values("h").iloc[np.linspace(0,len(z)-1,7).astype(int)].round(2).to_string())
def show(c,k=12): z=a[a.campagne==c].sort_values("t"); print("\n>>",c,len(z)); print(z[["t","src","ip","user","hote","method","endpoint","status","octets","ua","duree","plen","pspec","auth_m","auth_r","requete","lignes"]].iloc[np.linspace(0,len(z)-1,k).astype(int)].to_string())
for c in["tr-brut-020","tr-late-158","tr-exfi-118","tr-exfi-129","tr-sqli-079","tr-ddos-114","tr-cred-034","tr-web_-058"]: show(c)
# benin dans les mêmes IP que la campagne, dans la fenetre
B=a[a.famille=="benign"]; am=a[a.famille=="ambigu"]
w=M.groupby(["campagne","ip"]).agg(t0=("t","min"),t1=("t","max"),n=("ip","size"),f=("famille","first")).reset_index(); w=w[w.ip>0]
j=B[B.ip.isin(w.ip)].merge(w,on="ip"); j=j[(j.t>=j.t0)&(j.t<=j.t1)]; print("\nbenins meme ip+fenetre",j.groupby("f").event_id.nunique().to_dict()); 
j2=am.merge(w,on="ip"); j2=j2[(j2.t>=j2.t0)&(j2.t<=j2.t1)]; print("ambigu",len(am),"dans fenetre campagne",j2.event_id.nunique(), am.src.value_counts().to_dict())
nc=a[(a.campagne=="")&~a.famille.isin(["benign","ambigu"])]; j3=nc.merge(w,on="ip"); j3=j3[(j3.t>=j3.t0)&(j3.t<=j3.t1)]; print("attaque sans camp",len(nc),"dans fenetre",j3.event_id.nunique())
