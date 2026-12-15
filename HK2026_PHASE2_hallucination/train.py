#!/usr/bin/env python3
"""Recrée model.joblib à partir de Dataset/train/ (SUJET.md, « Le contrat d'exécution »).

    python train.py --data <dossier contenant train/>

Étapes : nettoyage (celui de predict.py) → jeux de 4 jours et d'un jour, plus des versions affaiblies des attaques
→ détecteur et classifieur de famille (gradient boosting) → habitudes du trafic légitime.
Toutes les graines sont fixées.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from multiprocessing import get_context
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from predict import (FAMILLES, K_THEMES, Nouveaute, construire, lier_db, millis, nettoyer, nettoyer_etiquettes, reference, seuil_inconnu)  # noqa: E402


# ==============================================================================================================
# 1. Attaques affaiblies (entraînement seulement)
# ==============================================================================================================
# Attaques affaiblies, pour apprendre (et mesurer) la robustesse : moins de volume, plus lentes, autres adresses, navigateurs imités.
#
# Ne s'applique qu'aux journaux ÉTIQUETÉS d'entraînement ; predict.py ne l'utilise jamais.

NAVIGATEURS = np.array(["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/128.0",
                        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/17.5", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5) Safari/17.5",
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/129.0", "Mozilla/5.0 (Linux; Android 14; SM-S918B) Chrome/128.0"], dtype=object)


def perturber(x: pd.DataFrame, graine: int, volume=(0.25, 0.8), lenteur=(1.0, 5.0), adresses=(1, 4), p_navigateur=0.6) -> pd.DataFrame:
    rng = np.random.default_rng(graine)
    x = x.reset_index(drop=True).copy()
    ms = millis(x["t"]); parent = lier_db(x, ms); fin = ms.max()
    camp = x["campagne"].to_numpy(object); ip = x["ip"].to_numpy().copy(); ua = x["ua"].to_numpy(object).copy()
    nouveau = ms.copy(); garder = np.ones(len(x), dtype=bool)
    enfant = parent >= 0
    for c in np.unique(camp[camp != ""].astype(str)):
        i = np.flatnonzero((camp == c) & ~enfant)
        if not len(i):
            continue
        fam = x["famille"].iat[i[0]]
        garder[i] = rng.random(len(i)) < rng.uniform(*volume)
        date = i[ms[i] >= 0]
        if len(date):
            t0 = ms[date].min(); nouveau[date] = t0 + ((ms[date] - t0) * rng.uniform(*lenteur)).astype("int64")
        k = int(rng.integers(adresses[0], adresses[1] + 1))
        if k > 1:                                         # chaque adresse est remplacée par k adresses neuves
            for a in np.unique(ip[i][ip[i] >= 0]):
                j = i[ip[i] == a]
                neuves = (10 * 2**24 + rng.integers(2**16, 2**20, k)) if (a >> 24) == 10 else rng.integers(20 * 2**24, 200 * 2**24, k)
                if fam == "lateral_movement":
                    neuves = neuves[:min(k, 2)]
                ip[j] = rng.choice(neuves, len(j))
        if rng.random() < p_navigateur and fam not in ("brute_force", "lateral_movement"):
            varie = rng.random() < 0.5
            ua[i] = rng.choice(NAVIGATEURS, len(i)) if varie else rng.choice(NAVIGATEURS)
    seconde = (ms % 1000 == 0) & (nouveau != ms)
    nouveau[seconde] = nouveau[seconde] // 1000 * 1000
    e = np.flatnonzero(enfant); touche = camp[parent[e]] != ""
    e = e[touche]; nouveau[e] = nouveau[parent[e]] + (ms[e] - ms[parent[e]]); garder[e] = garder[parent[e]]
    garder &= nouveau <= fin
    x["t"] = pd.Series(pd.to_datetime(np.where(nouveau >= 0, nouveau, np.iinfo("int64").min), unit="ms", utc=True)).astype("datetime64[ms, UTC]")
    x["ip"] = ip; x["interne"] = ((ip // 2**24) == 10).astype("int8"); x["ua"] = ua
    return x[garder].reset_index(drop=True)


# ==============================================================================================================
# 2. Jeux d'apprentissage
# ==============================================================================================================
# Jeux d'apprentissage : on découpe l'entraînement en « fichiers » qui ressemblent à ceux du jury (4 jours, ou 1 jour).
#
# Les variables de chaque jeu sont calculées sur ce jeu SEUL, comme predict.py les calcule sur le fichier reçu :
# aucun historique, aucune comparaison entre 21 jours et 4 jours.

# nom du type de jeu : (part du trafic légitime gardée, poids des attaques)
TYPES = {"t4": (0.15, 1.0), "t1": (0.08, 1.0), "p4": (0.02, 0.3), "p1": (0.01, 0.3)}
PERTURBATIONS_4J = 2                                             # versions affaiblies par bloc de 4 jours


def attaques_oubliees(x: pd.DataFrame, parent: np.ndarray) -> np.ndarray:
    """Événement « benign » venant de l'adresse d'une campagne, pendant la campagne (ou requête de base d'une attaque).

    Très probablement oublié par l'annotateur : on ne l'apprend ni comme attaque ni comme trafic légitime.
    """
    m = x[(x["campagne"] != "") & (x["ip"] >= 0) & (x["src"] != "db") & x["t"].notna()]
    w = m.groupby(["campagne", "ip"]).agg(t0=("t", "min"), t1=("t", "max"), n=("ip", "size")).reset_index()
    w = w[w["n"] >= 3]
    b = x.reset_index(names="i")[["i", "ip", "t", "famille"]]
    b = b[(b["famille"] == "benign") & (b["ip"] >= 0)].merge(w, on="ip")
    s = np.zeros(len(x), dtype=bool)
    s[b["i"][((b["t"] >= b["t0"]) & (b["t"] <= b["t1"])) | b["t"].isna()].to_numpy()] = True
    att = x["famille"].isin(FAMILLES).to_numpy() | s
    p = parent >= 0
    s[p] |= att[parent[p]] & (x["famille"].to_numpy()[p] == "benign")
    return s


def blocs(n: int, taille: int = 4) -> list[list[int]]:
    """Blocs de 4 jours consécutifs qui finissent au dernier jour ; le reste forme un premier bloc plus court."""
    r = n % taille
    return ([list(range(r))] if r else []) + [list(range(i, i + taille)) for i in range(r, n, taille)]


def nettoyer_jour(a: tuple[str, str, int]) -> int:
    source, sortie, jour = a
    brut = pd.read_parquet(source)
    x, _ = nettoyer(brut)
    e = nettoyer_etiquettes(brut)
    x["famille"], x["campagne"], x["jour"] = e["famille"].to_numpy(), e["campagne"].to_numpy(), jour
    x.to_parquet(Path(sortie) / f"j{jour:02d}.parquet")
    return int(e["contradiction"].sum())


def construire_jeu(a: tuple[str, str, list[int], int | None, int]) -> str:
    """(dossier, type, jours, graine de perturbation, numéro) → jeu réduit écrit sur disque."""
    dossier, genre, jours, pert, num = a
    d = Path(dossier)
    x = pd.concat([pd.read_parquet(d / f"j{i:02d}.parquet") for i in jours], ignore_index=True)
    if pert is not None:                                          # les attaques oubliées garderaient leur ancienne adresse
        x = x[~attaques_oubliees(x, lier_db(x, millis(x["t"])))].reset_index(drop=True)
        x = perturber(x, pert)
    X, parent = construire(x)
    fam = x["famille"].astype(object).to_numpy(copy=True)
    fam[attaques_oubliees(x, parent)] = "ambigu"
    part, poids = TYPES[genre]
    rng = np.random.default_rng([num, 7])
    garder = (fam != "ambigu") & ((fam != "benign") | (rng.random(len(x)) < part))
    X = X[garder].reset_index(drop=True)
    X["_famille"] = fam[garder].astype(str)
    X["_poids"] = np.where(fam[garder] == "benign", 1 / part, 1.0) * poids
    X["_genre"] = genre
    nom = f"X_{num:03d}.parquet"
    X.to_parquet(d / nom)
    return nom


def taches(dossier: Path, n_jours: int) -> list[tuple]:
    L = []
    for b in blocs(n_jours):
        L.append(("t4", b, None))
        L += [("p4", b, 100 * g + b[0]) for g in range(1, PERTURBATIONS_4J + 1)]
    for i in range(n_jours):
        L += [("t1", [i], None), ("p1", [i], 500 + i)]
    return [(str(dossier), g, j, p, k) for k, (g, j, p) in enumerate(L)]


def preparer(fichiers: list[Path], dossier: Path, processus: int | None = None) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Nettoie les jours, construit tous les jeux ; renvoie (variables, table famille/poids/genre)."""
    processus = processus or max(1, min(3, (os.cpu_count() or 2) - 1))
    # un groupe de processus neuf par étape : la mémoire est rendue entre deux étapes (max_tasks_per_child peut bloquer, ne pas l'utiliser)
    def lancer(f, travaux, processus=processus):
        with ProcessPoolExecutor(processus, mp_context=get_context("spawn")) as ex:
            return list(ex.map(f, travaux))

    contradictions = lancer(nettoyer_jour, [(str(f), str(dossier), i) for i, f in enumerate(fichiers)])
    T = taches(dossier, len(fichiers))
    noms = []
    for long in (True, False):                                    # les jeux de 4 jours, puis ceux d'un jour
        noms += lancer(construire_jeu, [t for t in T if (t[1] in ("t4", "p4")) == long], min(processus, 2 if long else 3))   # un jeu de 4 jours demande environ 2 Go
    noms.sort()
    print(f"étiquettes contradictoires : {sum(contradictions)}", flush=True)
    X = pd.concat([pd.read_parquet(dossier / n) for n in noms], ignore_index=True)
    m = X[["_famille", "_poids", "_genre"]].rename(columns=lambda c: c[1:])
    return X.drop(columns=list(X.columns[X.columns.str.startswith("_")])).astype("float32"), m


# ==============================================================================================================
# 3. Apprentissage
# ==============================================================================================================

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
        habitudes[nom] = {"nouveaute": nouv, "seuil": seuil_inconnu(nouv.score(Xb, K_THEMES), wb), "reference": reference(Xb, wb)}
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
        X, m = preparer(fichiers, Path(tmp))
    print(f"{len(fichiers)} jours → {len(X):,} exemples, {X.shape[1]} variables ({time.time() - t0:.0f} s)", flush=True)
    joblib.dump(apprendre(X, m), HERE / "model.joblib", compress=3)
    print(f"Modèle écrit : {HERE / 'model.joblib'} ({time.time() - t0:.0f} s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
