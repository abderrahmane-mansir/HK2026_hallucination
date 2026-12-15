#!/usr/bin/env python3
"""Contrat d'exécution Phase 2 (SUJET.md).

    python predict.py --input <events.parquet> --output <predictions.csv> --explain <alertes.jsonl> --quality <qualite.json>

Journaux bruts → nettoyage → variables de contexte calculées sur ce fichier seul → score, famille, priorité → explications.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import decision as D  # noqa: E402
import explications as E  # noqa: E402
import nettoyage as N  # noqa: E402
import variables as V  # noqa: E402

BUDGET = 250


def predire(x: pd.DataFrame, modele: dict) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray, dict, float]:
    """Table propre → (event_id, score, family, priority), variables, requête web parente, habitudes utilisées, jours couverts."""
    X, parent = V.construire(x)
    X = X[modele["colonnes"]]
    ms = V.millis(x["t"]); date = ms[ms >= 0]
    jours = (date.max() - date.min()) / (24 * V.H) if len(date) else 1.0
    hab = modele["habitudes"]["1j" if jours < 1.75 else "4j"]
    s = modele["detecteur"].predict_proba(X)[:, 1]
    classes = np.asarray(modele["familles"].classes_).astype(object)
    fam = np.full(len(X), "benign", dtype=object)
    haut = s >= D.SEUIL
    if haut.any():
        fam[haut] = classes[modele["familles"].predict_proba(X[haut]).argmax(axis=1)]
    score, fam = D.fusionner(s, fam, hab["nouveaute"].score(X, D.K_THEMES), hab["seuil"])
    prio = D.priorite(x, score, fam)
    return pd.DataFrame({"event_id": x["event_id"], "score": score, "family": fam, "priority": prio}), X, parent, hab, jours


def ecrire_alertes(x: pd.DataFrame, pred: pd.DataFrame, X: pd.DataFrame, parent: np.ndarray, hab: dict, jours: float, modele: dict, chemin: Path) -> None:
    o = pd.DataFrame({"j": x["t"].dt.floor("D"), "p": pred["priority"], "e": pred["event_id"]})
    o = o.sort_values(["j", "p", "e"], ascending=[True, False, True], kind="stable")
    i = o.index[(o.groupby("j").cumcount() < BUDGET) & o["j"].notna()].to_numpy()
    with chemin.open("w", encoding="utf-8", newline="\n") as f:
        if not len(i):
            return
        Xa = X.iloc[i].reset_index(drop=True)
        src_parent = np.where(parent[i] >= 0, parent[i], i)        # une requête de base s'explique par la requête web qui l'a causée
        montre = E.exact_distincts(x, V.millis(x["t"]), src_parent, Xa)
        fam = pred["family"].to_numpy()[i]
        facteurs = E.expliquer(Xa, montre, fam, lambda Z: modele["detecteur"].predict_proba(Z)[:, 1], hab["reference"], hab["nouveaute"], jours)
        dates = x["t"].iloc[i].dt.strftime("%Y-%m-%dT%H:%M:%S.%f").str[:23] + "Z"
        for n, k in enumerate(i):
            action, pourquoi = E.ACTIONS[fam[n]]
            if parent[k] >= 0:
                pourquoi += " Requête de base : les chiffres décrivent la requête web qui l'a déclenchée."
            f.write(json.dumps({"event_id": pred["event_id"].iat[k], "timestamp": dates.iat[n], "score": round(float(pred["score"].iat[k]), 6),
                                "family": fam[n], "facteurs": facteurs[n], "action_proposee": action, "pourquoi": pourquoi},
                               ensure_ascii=False) + "\n")


def ecrire_qualite(stats: dict, chemin: Path) -> None:
    decision, motif = N.decision_qualite(stats)
    chemin.write_text(json.dumps(stats | {"decision": decision, "motif": motif}, indent=1, ensure_ascii=False), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--explain", type=Path, help="écrit les alertes expliquées (JSON Lines)")
    ap.add_argument("--quality", type=Path, help="écrit le rapport qualité des données (JSON)")
    args = ap.parse_args()
    t0 = time.time()
    etape = lambda m: print(f"[{time.time() - t0:5.0f} s] {m}", file=sys.stderr, flush=True)
    modele = joblib.load(HERE / "model.joblib")
    brut = pd.read_parquet(args.input)
    x, stats = N.nettoyer(brut)
    del brut
    if args.quality:
        ecrire_qualite(stats, args.quality)
    etape(f"{stats['lignes_lues']:,} lignes lues, {len(x):,} événements")
    pred, X, parent, hab, jours = predire(x, modele)
    pred.to_csv(args.output, index=False)
    etape("prédictions écrites")
    if args.explain:
        ecrire_alertes(x, pred, X, parent, hab, jours, modele, args.explain)
        etape("alertes expliquées")
    return 0


if __name__ == "__main__":
    sys.exit(main())
