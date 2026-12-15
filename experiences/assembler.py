"""Assemble les modules de travail en predict.py et train.py (arborescence 10.2 du dossier : rien d'autre à la racine)."""
import re,ast,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]; M=R/"experiences/modules"; S=R/"HK2026_PHASE2_hallucination"; S.mkdir(exist_ok=True)
ALIAS={"N":"nettoyage","V":"variables","P":"perturbation","D":"decision","E":"explications","J":"jeux"}; LOCAUX=set(ALIAS.values())|{"nouveaute"}
def noms(t): return {n for x in ast.parse(t).body for n in ([x.name] if isinstance(x,(ast.FunctionDef,ast.ClassDef)) else [y.id for c in x.targets for y in ast.walk(c) if isinstance(y,ast.Name)] if isinstance(x,ast.Assign) else [])}
T={p.stem:p.read_text(encoding="utf-8") for p in M.glob("*.py")}; G={k:noms(t) for k,t in T.items()}
def corps(nom):
    t=T[nom]; a=ast.parse(t); doc=ast.get_docstring(a,clean=False); L=t.split("\n"); ok=[True]*len(L)
    for n in a.body:
        x=isinstance(n,(ast.Import,ast.ImportFrom)) or (n is a.body[0] and doc) or (isinstance(n,ast.Expr) and "sys.path" in ast.unparse(n)) or (isinstance(n,ast.Assign) and ast.unparse(n).startswith("HERE ="))
        if x: ok[n.lineno-1:n.end_lineno]=[False]*(n.end_lineno-n.lineno+1)
    t="\n".join(l for l,o in zip(L,ok) if o and not l.startswith("#!")).strip("\n")
    for al,m in ALIAS.items():
        if re.search(rf"^import {m} as {al}\b",T[nom],re.M): t=re.sub(rf"(?<![\w.]){al}\.(?=({'|'.join(sorted(G[m],key=len,reverse=True))})\b)","",t)
    return re.sub(r"\n{4,}","\n\n\n",t),doc
def section(nom,titre):
    t,doc=corps(nom); com="\n".join(("# "+l).rstrip() for l in doc.strip().split("\n")); return f"# {'='*110}\n# {titre}\n# {'='*110}\n{com}\n\n{t}\n"
def ecrire(nom,tete,parties): 
    s=tete+"\n\n"+"\n\n".join(parties)+"\n"; (S/nom).write_text(s,encoding="utf-8",newline="\n"); d=[n.name if hasattr(n,"name") else t.id for n in ast.parse(s).body for t in (n.targets if isinstance(n,ast.Assign) else [n]) if hasattr(n,"name") or isinstance(t,ast.Name)]
    dup={x for x in d if d.count(x)>1}; print(nom,len(s.split("\n")),"lignes, noms en double :",dup or "aucun"); assert not dup-{"H"}
t,doc=corps("predict")
ecrire("predict.py",f'#!/usr/bin/env python3\n"""{doc.strip()}\n\nSommaire : 1 nettoyage · 2 variables · 3 comportement inconnu · 4 décision et priorité · 5 explications · 6 exécution.\n"""\n\nfrom __future__ import annotations\n\nimport argparse\nimport json\nimport sys\nimport time\nfrom pathlib import Path\n\nimport joblib\nimport numpy as np\nimport pandas as pd\n\nHERE = Path(__file__).resolve().parent\n',
 [section("nettoyage","1. Nettoyage (utilisé à l'identique par train.py)"),section("variables","2. Variables"),section("nouveaute","3. Comportement inconnu"),section("decision","4. Décision et priorité"),section("explications","5. Explications").replace("H = 3_600_000\n",""),f"# {'='*110}\n# 6. Exécution\n# {'='*110}\n\n{t}"])
t,doc=corps("train"); p=section("perturbation","1. Attaques affaiblies (entraînement seulement)"); j=section("jeux","2. Jeux d'apprentissage"); f=f"# {'='*110}\n# 3. Apprentissage\n# {'='*110}\n\n{t}"
tout=p+j+f; usage=sorted(n for k in ("nettoyage","variables","nouveaute","decision","explications") for n in G[k] if re.search(rf"(?<![\w.\"']){n}\b",re.sub(r"#.*","",tout))); imp="from predict import ("+", ".join(usage)+")  # noqa: E402"
ecrire("train.py",f'#!/usr/bin/env python3\n"""{doc.strip().replace("nettoyage (nettoyage.py)","nettoyage (celui de predict.py)").replace(" (jeux.py)","").replace(" (nouveaute.py, explications.py)","")}\n"""\n\nfrom __future__ import annotations\n\nimport argparse\nimport os\nimport sys\nimport tempfile\nimport time\nfrom concurrent.futures import ProcessPoolExecutor\nfrom multiprocessing import get_context\nfrom pathlib import Path\n\nimport joblib\nimport numpy as np\nimport pandas as pd\nfrom sklearn.ensemble import HistGradientBoostingClassifier\n\nHERE = Path(__file__).resolve().parent\nsys.path.insert(0, str(HERE))\n\n{imp}\n',[p,j,f]); print(imp)
(S/"requirements.txt").write_bytes((M/"requirements.txt").read_bytes())
