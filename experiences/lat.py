from mesures import *; pd.set_option("display.width",230,"display.max_columns",40,"display.max_rows",100)
X,m=lire("v4F"); x=charger([17,18,19,20]); m["s"]=np.load(C/"s1_F.npy")
for c in["tr-late-145","tr-late-165","tr-late-162"]:
    i=m.index[m.campagne==c]; z=x.loc[i]; print("\n",c); print(pd.concat([z[["t","ip","user","hote","auth_m","auth_r"]],m.s[i],X.loc[i,["ip_n_tot","ip_serveurs_ssh_1h","ip_serveurs_ssh_tot","user_serveurs_ssh_1h","user_serveurs_ssh_tot","ip_comptes_tot","user_part_adresse","user_part_interne","user_n_tot"]]],axis=1).sort_values("t").head(16).to_string())
s=m[(m.src=="ssh")&(m.famille=="benign")].index; print(X.loc[s,["ip_serveurs_ssh_1h","user_serveurs_ssh_1h","ip_serveurs_ssh_tot","user_serveurs_ssh_tot"]].describe(percentiles=[.5,.9,.99,.999]).to_string())
g=x[(x.src=="ssh")&(x.famille=="benign")&(X.user_serveurs_ssh_1h>7)]; print(g.groupby(["jour","user","ip"]).agg(n=("t","size"),h=("hote","nunique"),t0=("t","min"),t1=("t","max"),r=("auth_r",lambda v:v.value_counts().to_dict())).to_string())
