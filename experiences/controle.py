import sys,json; sys.path[:0]=["experiences","experiences/modules"]
from mesures import *; import jeux as J
D="validation/"; p=pd.read_csv(D+"res/predictions.csv",dtype={"event_id":str}); b=pd.read_parquet(D+"entree.parquet"); x,st=N.nettoyer(b); assert (x.event_id.values==p.event_id.values).all()
e=N.nettoyer_etiquettes(pd.read_parquet(D+"etiquettes.parquet")).set_index("event_id").loc[x.event_id]; x["famille"]=e.famille.values; x["campagne"]=e.campagne.values
par=V.lier_db(x,V.millis(x.t)); sus=J.attaques_oubliees(x,par); f=x.famille.values.astype(object); s=p.score.values; ben=f=="benign"
print("suspects",sus.sum(),"dont nommes par le modele",(p.family.values[sus]!="benign").mean().round(3))
for k in FAM:
    i=f==k; y=lambda q: ap((f[q|i]==k).astype(int),s[q|i]); med=np.median(s[i]); h=ben&(s>med); print(f"{k:20s} brut {y(ben):.3f} propre {y(ben&~sus):.3f} | n {i.sum()} benins au-dessus de la mediane {h.sum()} dont suspects {sus[h].sum()}")
h=ben&~sus&(p.family.values!="benign"); d=x[h].assign(pf=p.family[h].values,s=s[h]); print("fausses alertes hors suspects",h.sum()); print(d.groupby("pf").size()); print(d[d.pf!="unknown"].groupby(["pf","ip","user"]).agg(n=("s","size"),s=("s","mean"),t0=("t","min"),t1=("t","max"),r=("endpoint","nunique"),h=("hote","nunique")).sort_values("n",ascending=False).head(8).to_string())
j=x.t.dt.floor("D"); o=pd.DataFrame({"j":j,"p":p.priority,"f":f,"pf":p.family,"c":x.campagne,"s":sus}).sort_values("p",ascending=False); t=o[o.groupby("j").cumcount()<250]; print(pd.crosstab(t.pf,t.f)); print("unknown du budget:",t[t.pf=="unknown"].groupby("s").size().to_dict())
u=d[d.pf=="unknown"]; print("unknown benins",len(u)); print(u.groupby(["src","user"]).size().sort_values(ascending=False).head(8))
# verification a la main : 10 alertes
A=[json.loads(l) for l in open(D+"res/alertes.jsonl",encoding="utf-8")]; print(len(A)); rg=np.random.default_rng(3); xi=x.set_index("event_id")
for a in [A[i] for i in rg.choice(len(A),12,replace=False)]: print("\n",a["family"],round(a["score"],3),a["timestamp"],xi.loc[a["event_id"],["src","ip","user","endpoint","famille"]].tolist()); [print("   -",q["variable"],"|",q["phrase"]) for q in a["facteurs"]]
print(pd.Series([q["variable"] for a in A for q in a["facteurs"]]).value_counts().head(40).to_string())
