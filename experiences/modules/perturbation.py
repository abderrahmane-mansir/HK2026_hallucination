"""Attaques affaiblies, pour apprendre (et mesurer) la robustesse : moins de volume, plus lentes, autres adresses, navigateurs imités.

Ne s'applique qu'aux journaux ÉTIQUETÉS d'entraînement ; predict.py ne l'utilise jamais.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from variables import H, lier_db, millis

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
