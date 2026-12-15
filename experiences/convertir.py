import sys,joblib; sys.path[:0]=["experiences/modules"]; m=joblib.load("experiences/modules/model.joblib"); refs={k:h["nouveaute"].ref for k,h in m["habitudes"].items()}
for k in ("predict","nouveaute"): sys.modules.pop(k,None)
sys.path[0]="HK2026_PHASE2_hallucination"; import predict
for k,h in m["habitudes"].items(): q=predict.Nouveaute(); q.ref=refs[k]; h["nouveaute"]=q
joblib.dump(m,"HK2026_PHASE2_hallucination/model.joblib",compress=3)
