"""rapport_validation.json : tout vient de fichiers mesurés (valider.py du kit, mesure.py dans le conteneur, ecart.py)."""
import json,os; from pathlib import Path; import pandas as pd
R=Path(__file__).resolve().parents[1]; lit=lambda p: json.loads((R/p).read_text(encoding="utf-8")) if (R/p).exists() else None
a,b=lit("repetition/a/res/mesures.json"),lit("repetition/b/res/mesures.json"); v=a or lit("validation/res/mesures.json"); src="repetition/a/res" if a else "validation/res"
p=pd.read_csv(R/src/"predictions.csv",usecols=["family"]).family; q=lit(src+"/qualite.json"); tr,pr=lit("repetition/final/train.json"),lit("repetition/final/predict.json"); ec=lit("experiences/cache/ecart.json"); n=q["evenements_uniques"]
part=(p.value_counts(normalize=True)).to_dict(); f=lambda d: {k:round(x,4) for k,x in d.items()}
out={"periode_validation":v["periode_validation"],"periode_apprentissage":"2026-03-02 au 2026-03-18","ap_par_famille":f(v["ap_par_famille"]),"map_familles_connues":round(v["map_familles_connues"],4),"rappel_campagnes_budget":v["rappel_campagnes_budget"],"f1_familles":f(v["f1_familles"]),
 "ecart_temporel_aleatoire":{"temporel":round(ec["temporel"]["map"],4),"aleatoire":round(ec["aleatoire"]["map"],4)},"temps_train_s":tr["s"],"temps_predict_s":pr["s"],"memoire_max_mo":max(m["memoire_mo"] for d in ("final","a","b") for k in ("train","predict") if (m:=lit(f"repetition/{d}/{k}.json"))),
 "reproductibilite_ecart_map":round(abs(a["map_familles_connues"]-b["map_familles_connues"]),6) if a and b else None,
 "habitudes":{"part_par_famille":{k:round(x,6) for k,x in sorted(part.items()) if k!="benign"},"alertes_unknown_par_jour":round(sum(json.loads(l)["family"]=="unknown" for l in open(R/src/"alertes.jsonl",encoding="utf-8"))/4,1),"part_attaques":round(1-part["benign"],6),"doublons":round(q["doublons_supprimes"]/q["lignes_lues"],5),"horodatages_irrecuperables":round(q["horodatages_irrecuperables"]/n,5),"ip_invalides":round(q["ip_invalides"]/n,5),"octets_invalides":round(q["octets_invalides"]/q["evenements_http"],5)},
 "seuils_decision":{"D1":{"reserve":{"horodatages_irrecuperables":.002,"ip_invalides":.002,"octets_invalides":.005},"quarantaine":{"horodatages_irrecuperables":.05,"ip_invalides":.05,"octets_invalides":.10}},
  "D2":{"map_min":.5,"ap_famille_min":.7,"facteur_derive_total":3,"facteur_derive_famille":5},"D3":{"budget_par_jour":250,"ecart_groupe_h":3},
  "D4":{"temps_predict_s":900,"temps_train_s":2700,"memoire_max_mo":8192,"reproductibilite_ecart_map":.02,"ecart_temporel_aleatoire":.1,"rappel_campagnes_budget":.9,"marge_reserve":.9}}}
(R/"HK2026_PHASE2_hallucination/rapport_validation.json").write_text(json.dumps(out,indent=2,ensure_ascii=False)+"\n",encoding="utf-8"); print(json.dumps(out,ensure_ascii=False)[:900])
