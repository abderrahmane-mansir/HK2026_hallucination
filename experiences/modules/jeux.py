"""Jeux d'apprentissage : on découpe l'entraînement en « fichiers » qui ressemblent à ceux du jury (4 jours, ou 1 jour).

Les variables de chaque jeu sont calculées sur ce jeu SEUL, comme predict.py les calcule sur le fichier reçu :
aucun historique, aucune comparaison entre 21 jours et 4 jours.
"""

from __future__ import annotations

import os
from concurrent.futures import ProcessPoolExecutor
from multiprocessing import get_context
from pathlib import Path

import numpy as np
import pandas as pd

import nettoyage as N
import perturbation as P
import variables as V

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
    att = x["famille"].isin(N.FAMILLES).to_numpy() | s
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
    x, _ = N.nettoyer(brut)
    e = N.nettoyer_etiquettes(brut)
    x["famille"], x["campagne"], x["jour"] = e["famille"].to_numpy(), e["campagne"].to_numpy(), jour
    x.to_parquet(Path(sortie) / f"j{jour:02d}.parquet")
    return int(e["contradiction"].sum())


def construire_jeu(a: tuple[str, str, list[int], int | None, int]) -> str:
    """(dossier, type, jours, graine de perturbation, numéro) → jeu réduit écrit sur disque."""
    dossier, genre, jours, pert, num = a
    d = Path(dossier)
    x = pd.concat([pd.read_parquet(d / f"j{i:02d}.parquet") for i in jours], ignore_index=True)
    if pert is not None:                                          # les attaques oubliées garderaient leur ancienne adresse
        x = x[~attaques_oubliees(x, V.lier_db(x, V.millis(x["t"])))].reset_index(drop=True)
        x = P.perturber(x, pert)
    X, parent = V.construire(x)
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
