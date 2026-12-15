from mesures import *; pd.set_option("display.width",230,"display.max_columns",40,"display.max_rows",100,"display.max_colwidth",40)
for v in "DEF":
    X,m=lire("v4"+v); m["s"]=np.load(C/f"s1_{v}.npy"); m["p"]=np.load(C/f"f1_{v}.npy"); b=m[(m.famille=="benign")&(m.s>.5)]; print("\n#####",v,"FP",len(b),b.p.value_counts().to_dict())
    print(b.groupby(["jour","p","src","user","ip"],dropna=False).agg(n=("s","size"),smax=("s","max"),t0=("t","min"),t1=("t","max"),h=("hote","nunique"),ep=("endpoint","first"),ua=("ua","first")).sort_values("n",ascending=False).head(14).to_string())
    print(b[b.p=="ddos"].groupby(["jour","endpoint","ua"],dropna=False).agg(n=("s","size"),t0=("t","min"),t1=("t","max")).sort_values("n",ascending=False).head(5).to_string())
    miss=m[~m.famille.isin(["benign","ambigu"])&(m.s<.5)]; print("manques",miss.groupby(["famille","campagne","src"]).size().sort_values(ascending=False).head(8).to_dict())
    z=m[(m.famille=="lateral_movement")]; print("lateral par campagne s",z.groupby("campagne").s.describe()[["count","min","50%","max"]].round(3).to_string())
    bb=m[(m.famille=="benign")].nlargest(12,"s"); print(pd.concat([bb[["t","src","user","ip","hote","endpoint","ua","p","s"]],X.loc[bb.index,["ip_serveurs_ssh_tot","user_serveurs_ssh_1h","ip_echecs_ssh_tot","rafale_vs_habitude","db_orpheline"]]],axis=1).to_string())
