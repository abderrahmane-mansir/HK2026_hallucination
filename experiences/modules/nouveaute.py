"""Détecteur de comportement inconnu : « à quel point ce volume est-il rare chez les événements légitimes de même source ? »

Pour chaque variable de comptage, la queue de distribution du trafic légitime d'entraînement donne une surprise
−log10(P(valeur ≥ v)). Le score d'un événement est la somme de ses 3 plus fortes surprises, prises dans des thèmes différents
(les variables d'un même thème se répètent). Aucune étiquette d'attaque n'est utilisée.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

THEMES = {
    "volume_adresse": ["ip_n_5m", "ip_n_1h", "ip_n_tot"], "volume_compte": ["user_n_5m", "user_n_1h", "user_n_tot"],
    "echecs_ssh": ["ip_echecs_ssh_1h", "ip_echecs_ssh_tot", "user_echecs_ssh_1h", "hote_echecs_6h", "hote_adresses_echec_6h", "hote_comptes_echec_6h"],
    "echecs_web": ["ip_echecs_login_1h", "ip_echecs_login_tot", "user_echecs_login_1h", "ip_erreurs4xx_1h", "user_erreurs4xx_1h"],
    "exploration": ["ip_routes_1h", "user_routes_1h", "ip_routes_rares_1h", "user_routes_rares_1h"],
    "deplacement": ["user_serveurs_ssh_1h", "user_serveurs_ssh_tot", "ip_serveurs_ssh_1h"],
    "comptes_multiples": ["ip_comptes_1h", "ip_comptes_tot"], "adresses_multiples": ["user_adresses_1h", "user_adresses_tot"],
    "donnees": ["ip_octets_1h", "user_octets_1h", "ip_sensibles_1h", "user_sensibles_1h", "octets_vs_route", "octets_log", "lignes_renvoyees"],
    "parametres": ["param_longueur", "param_speciaux", "ip_injections_1h"],
    "rafale": ["rafale_vs_habitude", "route_focalisation", "rafale_concentration", "rafale_satures_5m"],
    "lenteur": ["duree_vs_route"]}
SOURCES = ("est_http", "est_ssh", "est_db")


class Nouveaute:
    def apprendre(self, X: pd.DataFrame, poids: np.ndarray) -> "Nouveaute":
        """X : trafic légitime seulement."""
        self.ref = {}
        for s in SOURCES:
            m = X[s].to_numpy() == 1
            for cols in THEMES.values():
                for c in cols:
                    v = X[c].to_numpy("float64")[m]; w = poids[m]; ok = np.isfinite(v); v, w = v[ok], w[ok]
                    if len(v) < 500:
                        continue
                    o = np.argsort(v); v, w = v[o], w[o]
                    queue = np.cumsum(w[::-1])[::-1] / w.sum()                    # P(V ≥ v)
                    g = np.unique(np.concatenate([np.linspace(0, len(v) - 1, 200), len(v) - 1 - np.geomspace(1, len(v) - 1, 300)]).astype(int))
                    u, i = np.unique(v[g], return_index=True)
                    self.ref[s, c] = (u, -np.log10(np.maximum.accumulate(queue[g][i][::-1])[::-1]))
        return self

    def surprises(self, X: pd.DataFrame) -> tuple[np.ndarray, np.ndarray, list[str]]:
        noms = list(THEMES); S = np.zeros((len(X), len(noms)), dtype="float32"); Q = np.full((len(X), len(noms)), -1, dtype="int16")
        cols = list(X.columns)
        for s in SOURCES:
            i = np.flatnonzero(X[s].to_numpy() == 1)
            for k, t in enumerate(noms):
                for c in THEMES[t]:
                    if (s, c) not in self.ref:
                        continue
                    u, q = self.ref[s, c]; v = X[c].to_numpy("float64")[i]
                    p = np.interp(v, u, q)
                    au_dela = v > u[-1]                                              # jamais vu : la surprise continue de croître
                    p = np.where(au_dela, q[-1] + np.log10(np.maximum(v, 1e-9) / max(u[-1], 1e-9)).clip(0, 3), p)
                    p = np.nan_to_num(p); plus = p > S[i, k]
                    S[i[plus], k] = p[plus]; Q[i[plus], k] = cols.index(c)
        return S, Q, noms

    def rarete(self, source: str, colonne: str, v: np.ndarray) -> np.ndarray:
        """−log10 P(V ≥ v) d'une seule variable (0 si elle n'a pas de référence)."""
        if (source, colonne) not in self.ref:
            return np.zeros(len(v))
        u, q = self.ref[source, colonne]
        return np.nan_to_num(np.interp(v, u, q) + np.log10(np.maximum(v, 1e-9) / max(u[-1], 1e-9)).clip(0, 3))

    def score(self, X: pd.DataFrame, k: int = 3) -> np.ndarray:
        S, _, _ = self.surprises(X)
        return np.sort(S, axis=1)[:, -k:].sum(axis=1)
