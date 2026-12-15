"""Du score à la file d'alertes : seuil, famille « unknown », répartition des 250 alertes du jour entre attaques différentes."""

from __future__ import annotations

import numpy as np
import pandas as pd

SEUIL = 0.5                      # au-dessus : le modèle supervisé nomme une famille connue
K_THEMES = 3                     # la surprise additionne les 3 thèmes les plus inhabituels
QUANTILE_INCONNU = 0.999         # part du trafic légitime d'entraînement sous le seuil « unknown »
PLACES_INCONNU = 50              # alertes « unknown » placées en tête chaque jour, au plus
PAR_GROUPE, PAR_GROUPE_INCONNU = 5, 3


def seuil_inconnu(surprise: np.ndarray, poids: np.ndarray) -> float:
    o = np.argsort(surprise, kind="stable"); c = np.cumsum(poids[o])
    return float(surprise[o][np.searchsorted(c, QUANTILE_INCONNU * c[-1])])


def fusionner(s: np.ndarray, fam: np.ndarray, surprise: np.ndarray, seuil: float) -> tuple[np.ndarray, np.ndarray]:
    """Le modèle supervisé décide d'abord ; ce qu'il juge normal mais qui est très inhabituel devient « unknown » (score 0,5 à 0,95)."""
    score, fam = s.astype("float64").copy(), fam.copy()
    i = (s < SEUIL) & (surprise >= seuil)
    e = surprise[i] - seuil
    score[i] = SEUIL + 0.45 * e / (e + 3)
    fam[i] = "unknown"
    return score, fam


def groupes(x: pd.DataFrame, fam: np.ndarray) -> np.ndarray:
    """Entité qui résume une attaque selon la famille prédite : serveur, page, compte ou adresse, par tranche de 3 h si elle est distribuée."""
    code = lambda v: pd.factorize(v)[0].astype("int64") + 1
    tranche = code(x["t"].dt.floor("3h")); n = int(tranche.max(initial=0)) + 2
    cles = {"brute_force": code(x["hote"]) * n + tranche, "credential_stuffing": tranche,
            "ddos": code(x["endpoint"]) * n + tranche, "lateral_movement": code(x["user"])}
    g = code(x["ip"]); num = np.zeros(len(x), dtype="int64")
    for k, (f, c) in enumerate(cles.items(), 1):
        m = fam == f; g = np.where(m, c, g); num[m] = k
    num[fam == "unknown"] = 5
    return g * 8 + num


def priorite(x: pd.DataFrame, score: np.ndarray, fam: np.ndarray) -> np.ndarray:
    """Étages : d'abord quelques alertes de CHAQUE attaque présumée, puis les suivantes. Dans un étage, l'ordre est celui du score.

    Les requêtes de base passent juste après les requêtes web qui les causent, les événements sans date en dernier.
    """
    d = pd.DataFrame({"j": x["t"].dt.floor("D"), "g": groupes(x, fam), "u": fam == "unknown",
                      "s": score - (x["src"] == "db").to_numpy() * 1e-3 - x["t"].isna().to_numpy() * 1e-3, "e": x["event_id"]})
    haut = np.flatnonzero(score >= SEUIL); d = d.iloc[haut]
    d = d.sort_values(["s", "e"], ascending=[False, True])           # event_id : départage stable à score égal, rien d'autre
    d["r"] = d.groupby(["j", "g"], dropna=False).cumcount()
    d["etage"] = np.where(d["u"], d["r"] // PAR_GROUPE_INCONNU, d["r"] // PAR_GROUPE)
    d = d.sort_values(["etage", "s"], ascending=[True, False], kind="stable")
    d["k"] = d.groupby(["j", "u"], dropna=False).cumcount()
    etage = np.where(d["u"], np.where(d["k"] < PLACES_INCONNU, 0, 50 + d["etage"]), d["etage"])
    p = score.astype("float64").copy()
    p[d.index.to_numpy()] += 100 - np.minimum(etage, 90)
    return p
