#!/usr/bin/env python3
"""Recrée model.joblib à partir de Dataset/train/ (SUJET.md, « Le contrat d'exécution »).

    python train.py --data <dossier contenant train/>

Étapes : nettoyage (nettoyage.py) → jeux de 4 jours et d'un jour, plus des versions affaiblies des attaques (jeux.py)
→ détecteur et classifieur de famille (gradient boosting) → habitudes du trafic légitime (nouveaute.py, explications.py).
Toutes les graines sont fixées.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import decision as D  # noqa: E402
import explications as E  # noqa: E402
import jeux as J  # noqa: E402
from nouveaute import Nouveaute  # noqa: E402

SEED = 0


def poids_detecteur(fam: pd.Series, w: np.ndarray) -> np.ndarray:
    """Chaque famille pèse autant que les autres, pour qu'une grosse attaque (ddos) n'écrase pas les petites."""
    w = w.copy(); a = (fam != "benign").to_numpy(); n = fam[a].value_counts()
    w[a] = fam[a].map(1 / n).to_numpy() * a.sum() / len(n)
    return w


def apprendre(X: pd.DataFrame, m: pd.DataFrame, seed: int = SEED) -> dict:
    fam = m["famille"]; w = m["poids"].to_numpy("float64"); attaque = (fam != "benign").to_numpy()
    detecteur = HistGradientBoostingClassifier(max_iter=250, learning_rate=0.08, max_leaf_nodes=31, min_samples_leaf=40,
                                               l2_regularization=1.0, random_state=seed)
    detecteur.fit(X, attaque.astype(int), sample_weight=poids_detecteur(fam, w))
    fa = fam[attaque]
    familles = HistGradientBoostingClassifier(max_iter=120, learning_rate=0.1, min_samples_leaf=20, random_state=seed)
    familles.fit(X[attaque], fa, sample_weight=fa.map(len(fa) / fa.value_counts() / fa.nunique()).to_numpy())
    habitudes = {}
    for nom, genre in (("4j", "t4"), ("1j", "t1")):               # un fichier d'un jour ne se compare pas à un fichier de 4 jours
        b = (m["genre"] == genre).to_numpy() & ~attaque
        Xb, wb = X[b].reset_index(drop=True), w[b]
        nouv = Nouveaute().apprendre(Xb, wb)
        habitudes[nom] = {"nouveaute": nouv, "seuil": D.seuil_inconnu(nouv.score(Xb, D.K_THEMES), wb), "reference": E.reference(Xb, wb)}
    return {"colonnes": list(X.columns), "detecteur": detecteur, "familles": familles, "habitudes": habitudes}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, required=True, help="dossier contenant train/ (ou le dossier train/ lui-même)")
    args = ap.parse_args()
    t0 = time.time()
    dossier = args.data / "train" if (args.data / "train").is_dir() else args.data
    fichiers = sorted(dossier.glob("*.parquet"))
    if not fichiers:
        sys.exit(f"aucun fichier Parquet dans {dossier}")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        X, m = J.preparer(fichiers, Path(tmp))
    print(f"{len(fichiers)} jours → {len(X):,} exemples, {X.shape[1]} variables ({time.time() - t0:.0f} s)", flush=True)
    joblib.dump(apprendre(X, m), HERE / "model.joblib", compress=3)
    print(f"Modèle écrit : {HERE / 'model.joblib'} ({time.time() - t0:.0f} s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
