#!/usr/bin/env python3
"""Contrat d'exécution Phase 2 (SUJET.md).

    python predict.py --input <events.parquet> --output <predictions.csv> --explain <alertes.jsonl> --quality <qualite.json>

Journaux bruts → nettoyage → variables de contexte calculées sur ce fichier seul → score, famille, priorité → explications.

Sommaire : 1 nettoyage · 2 variables · 3 comportement inconnu · 4 décision et priorité · 5 explications · 6 exécution.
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


# ==============================================================================================================
# 1. Nettoyage (utilisé à l'identique par train.py)
# ==============================================================================================================
# Nettoyage UNIQUE des journaux, utilisé à l'identique par train.py et predict.py.
#
# Principe : une valeur est corrigée quand l'écriture d'origine est certaine, sinon marquée
# manquante (jamais devinée). Chaque défaut est compté APRÈS fusion des doublons.

FUSEAU_LOCAL = "Europe/Paris"          # legacy-syslog écrit « JJ/MM/AAAA HH:MM:SS » en heure locale
DATE_MIN = pd.Timestamp("2026-01-01", tz="UTC")
OCTETS_MAX = 4294967295
ANCIEN_SCHEMA = {"client_ip": "src_ip", "host": "dst_host", "ua": "user_agent"}
FAMILLES = ("brute_force", "credential_stuffing", "web_scan", "sqli", "ddos", "exfiltration", "lateral_movement")
COLONNES = ["event_id", "timestamp", "collector", "source_type", "src_ip", "dst_host", "user", "session_id",
            "method", "endpoint", "status", "bytes_out", "user_agent", "param_len", "param_special_ratio",
            "duration_ms", "auth_method", "auth_result", "db_op", "query_template", "rows_returned", "db_error"]
SYN_SOURCE = {"sshd": "ssh", "pg": "db", "postgres": "db", "postgresql": "db", "https": "http", "web": "http"}
SYN_RESULTAT = {"accepted": "success", "ok": "success", "failed": "failure", "fail": "failure"}
SYN_METHODE = {"pwd": "password", "key": "publickey", "pubkey": "publickey", "public_key": "publickey"}
SYN_FAMILLE = {"d_dos": "ddos", "bruteforce": "brute_force", "cred_stuffing": "credential_stuffing",
               "webscan": "web_scan", "exfil": "exfiltration", "data_exfiltration": "exfiltration",
               "sql_injection": "sqli", "lateral": "lateral_movement", "normal": "benign"}
PREFIXE_CAMPAGNE = {"brut": "brute_force", "cred": "credential_stuffing", "web_": "web_scan", "sqli": "sqli",
                    "ddos": "ddos", "exfi": "exfiltration", "late": "lateral_movement"}


def _par_valeur(s: pd.Series, f) -> pd.Series:
    """Applique f aux valeurs distinctes seulement (beaucoup plus rapide sur des colonnes répétitives)."""
    codes, uniques = pd.factorize(s, use_na_sentinel=True)
    res = f(pd.Series(uniques, dtype="object").astype(str)).to_numpy()
    sortie = res[np.maximum(codes, 0)] if len(res) else np.full(len(s), None, dtype=object)
    if (codes < 0).any():
        sortie = sortie.copy()
        sortie[codes < 0] = np.nan if sortie.dtype.kind == "f" else (None if sortie.dtype == object else -1)
    return pd.Series(sortie, index=s.index)


def _cat(s: pd.Series, synonymes: dict | None = None) -> pd.Series:
    def f(u):
        u = u.str.strip().str.lower().str.replace(r"[\s\-]+", "_", regex=True)
        u = u.replace(synonymes) if synonymes else u
        return u.astype(object).where(~u.isin(["", "nan", "none", "<na>", "n/a"]), None)
    return _par_valeur(s, f)


def lire_dates(s: pd.Series) -> pd.Series:
    """Tous les formats → UTC. Illisible, vide ou antérieur à 2026 → NaT."""
    t = s.astype("object").where(s.notna(), "").astype(str).str.strip()
    out = pd.Series(pd.NaT, index=s.index, dtype="datetime64[ms, UTC]")
    ms = t.str.fullmatch(r"\d{13}").to_numpy(bool)
    sec = t.str.fullmatch(r"\d{10}").to_numpy(bool)
    loc = t.str.fullmatch(r"\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?").to_numpy(bool)
    iso = ~(ms | sec | loc)
    if ms.any():
        out[ms] = pd.to_datetime(t[ms].astype("int64"), unit="ms", utc=True).astype("datetime64[ms, UTC]")
    if sec.any():
        out[sec] = pd.to_datetime(t[sec].astype("int64"), unit="s", utc=True).astype("datetime64[ms, UTC]")
    if loc.any():
        naif = pd.to_datetime(t[loc].str[:19], format="%d/%m/%Y %H:%M:%S", errors="coerce")
        out[loc] = (naif.dt.tz_localize(FUSEAU_LOCAL, ambiguous=False, nonexistent="shift_forward")
                    .dt.tz_convert("UTC").astype("datetime64[ms, UTC]"))
    if iso.any():
        out[iso] = pd.to_datetime(t[iso], utc=True, format="ISO8601", errors="coerce").astype("datetime64[ms, UTC]")
    return out.where(out >= DATE_MIN)


def lire_ip(s: pd.Series) -> pd.Series:
    """Adresse IPv4 → entier (−1 si invalide) : espaces, ::ffff:, port et zéros de tête sont retirés."""
    def f(u):
        p = u.str.strip().str.replace(r"^::ffff:", "", regex=True, case=False).str.extract(
            r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?$").apply(pd.to_numeric, errors="coerce")
        ok = p.notna().all(axis=1) & (p <= 255).all(axis=1) & (p.sum(axis=1) > 0)   # 0.0.0.0 : jamais une source
        return (p[0] * 2**24 + p[1] * 2**16 + p[2] * 2**8 + p[3]).where(ok, -1).astype("int64")
    return _par_valeur(s, f).fillna(-1).astype("int64")


def lire_nombre(s: pd.Series) -> pd.Series:
    """« 15 320 », « 15,320 », « 1.2 kB », « 512 B » → nombre ; illisible → NaN."""
    if s.dtype.kind in "fiu" and not isinstance(s.dtype, pd.api.extensions.ExtensionDtype):
        return s.astype("float64")

    def f(u):
        u = u.str.strip().str.replace(r"(?<=\d)[ ,  ](?=\d{3}(?!\d))", "", regex=True)
        m = u.str.extract(r"(?i)^(-?\d+(?:\.\d+)?)\s*(kb|mb|gb|b)?$")
        k = m[1].str.lower().map({"b": 1.0, "kb": 1e3, "mb": 1e6, "gb": 1e9}).fillna(1.0)
        return pd.to_numeric(m[0], errors="coerce").astype("float64") * k.astype("float64")
    return _par_valeur(s, f).astype("float64")


def nettoyer(brut: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Journaux bruts → table propre (une ligne par event_id) + comptes de qualité."""
    lignes = len(brut)
    d = brut.rename(columns=ANCIEN_SCHEMA).reset_index(drop=True)
    ancien = "collector" not in d.columns
    for c in COLONNES:
        if c not in d.columns:
            d[c] = None
    d["event_id"] = d["event_id"].astype(str)
    d["_t"] = lire_dates(d["timestamp"])
    tardif = d.duplicated("event_id", keep="first")
    n_doublons = int(tardif.sum())
    if n_doublons:  # si une copie a perdu sa date, on prend celle de l'autre copie
        dates = d.loc[d.duplicated("event_id", keep=False), ["event_id", "_t"]].groupby("event_id")["_t"].min()
        d = d[~tardif].reset_index(drop=True)
        manque = d["_t"].isna()
        d.loc[manque, "_t"] = d.loc[manque, "event_id"].map(dates).astype("datetime64[ms, UTC]")

    x = pd.DataFrame({"event_id": d["event_id"], "t": d["_t"]})
    x["collector"] = _cat(d["collector"]).fillna("ancien_schema" if ancien else "inconnu").str.replace("_", "-")
    x["src"] = _cat(d["source_type"], SYN_SOURCE).fillna("inconnu")
    x["ip"] = lire_ip(d["src_ip"])
    x["interne"] = ((x["ip"] // 2**24) == 10).astype("int8")
    x["hote"] = _par_valeur(d["dst_host"], lambda u: u.str.strip().str.lower().str.split(".").str[0]).fillna("")
    x["user"] = _par_valeur(d["user"], lambda u: u.str.strip().str.lower()).fillna("")
    x["user"] = x["user"].where(x["user"].str.startswith("u_"), "")          # "" = anonyme
    x["method"] = _cat(d["method"]).str.upper()
    x["endpoint"] = _par_valeur(d["endpoint"], lambda u: u.str.strip().str.lower()
                                .str.replace("%7b", "{", regex=False).str.replace("%7d", "}", regex=False)
                                .str.replace(r"(?<=.)/+$", "", regex=True).replace("", "/"))
    x["status"] = _par_valeur(d["status"], lambda u: pd.to_numeric(u.str.extract(r"^\s*(\d{3})")[0], errors="coerce")
                              .astype("float64")).astype("float32")
    octets = lire_nombre(d["bytes_out"])
    x["octets"] = octets.where((octets >= 0) & (octets < OCTETS_MAX))
    x["ua"] = _par_valeur(d["user_agent"], lambda u: u.str.strip())
    for src, dst in (("param_len", "plen"), ("rows_returned", "lignes"), ("duration_ms", "duree"),
                     ("param_special_ratio", "pspec")):
        v = pd.to_numeric(d[src], errors="coerce").astype("float64")
        x[dst] = v.where(v >= 0)
    x["pspec"] = x["pspec"].where(~(x["pspec"] > 1), x["pspec"] / 100)       # écrit en % par certains collecteurs
    base = x["src"] == "db"
    if not ancien:                                                            # pg-audit écrit en secondes
        base &= x["collector"] == "pg-audit"
        x["duree"] = x["duree"].where(~base, x["duree"] * 1000)
    x["auth_m"] = _cat(d["auth_method"], SYN_METHODE)
    x["auth_r"] = _cat(d["auth_result"], SYN_RESULTAT)
    x["db_op"] = _cat(d["db_op"])
    x["requete"] = _cat(d["query_template"])
    x["db_err"] = _cat(d["db_error"]).map({"1": 1.0, "true": 1.0, "yes": 1.0, "1.0": 1.0,
                                           "0": 0.0, "false": 0.0, "no": 0.0, "0.0": 0.0}).astype("float32")

    http = x["src"] == "http"
    defauts = pd.DataFrame({
        "horodatages_irrecuperables": x["t"].isna(), "ip_invalides": x["ip"] < 0, "octets_invalides": http & x["octets"].isna(),
        "horodatages_heure_locale_convertis": d["timestamp"].astype(str).str.match(r"\s*\d{2}/\d{2}/\d{4}").to_numpy(bool),
        "ip_reecrites": (x["ip"] >= 0) & _par_valeur(d["src_ip"], lambda u: ~u.str.fullmatch(
            r"(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}").astype(bool)).fillna(False).astype(bool),
        "durees_invalides": x["duree"].isna() & x["src"].isin(["http", "db"]),
        "lignes_db_invalides": (x["src"] == "db") & x["lignes"].isna()})
    stats = {"lignes_lues": int(lignes), "evenements_uniques": int(len(x)), "doublons_supprimes": int(lignes - len(x)),
             "evenements_http": int(http.sum())}
    stats |= {c: int(defauts[c].sum()) for c in defauts}
    lignes_col = _cat(brut["collector"]).fillna("inconnu").str.replace("_", "-").value_counts() if not ancien \
        else pd.Series({"ancien_schema": lignes})
    tab = defauts.groupby(x["collector"]).sum()
    ev = x["collector"].value_counts()
    stats["par_collecteur"] = {str(c): {"lignes": int(lignes_col.get(c, ev[c])), "evenements": int(ev[c]),
                                        **{k: int(v) for k, v in tab.loc[c].items()}} for c in ev.index}
    return x, stats


def nettoyer_etiquettes(brut: pd.DataFrame) -> pd.DataFrame:
    """Étiquettes d'entraînement : orthographes, contradictions. « ambigu » = à ne pas apprendre."""
    d = brut.drop_duplicates("event_id", keep="first")
    camp = d["campaign_id"].astype("object").where(d["campaign_id"].notna(), "").astype(str).str.strip()
    fam = _cat(d["family"], SYN_FAMILLE).fillna("inconnu")
    lab = pd.to_numeric(d["label"], errors="coerce").fillna(0).astype(int)
    de_camp = camp.str.extract(r"^[a-z]+-(.{4})-")[0].map(PREFIXE_CAMPAGNE)
    contradiction = (lab == 1) != fam.isin(FAMILLES)
    # une campagne renseignée tranche ; sinon une famille d'attaque l'emporte ; label=1 sans famille reste ambigu
    f = fam.where(fam.isin(FAMILLES), "benign").where(~(contradiction & (lab == 1) & ~fam.isin(FAMILLES)), "ambigu")
    f = de_camp.where(de_camp.notna(), f)
    return pd.DataFrame({"event_id": d["event_id"].astype(str), "famille": f, "campagne": camp,
                         "contradiction": contradiction}).reset_index(drop=True)


def decision_qualite(s: dict) -> tuple[str, str]:
    n = max(s["evenements_uniques"], 1)
    http = max(s.get("evenements_http", n), 1)
    taux = {"dates perdues": s["horodatages_irrecuperables"] / n, "adresses IP invalides": s["ip_invalides"] / n,
            "tailles de réponse invalides": s["octets_invalides"] / http}
    seuils = {"dates perdues": (0.002, 0.05), "adresses IP invalides": (0.002, 0.05), "tailles de réponse invalides": (0.005, 0.10)}
    pc = lambda v: f"{100 * v:.2f} %".replace(".", ",")
    de = lambda k: f"d'{k}" if k[0] in "aeiou" else f"de {k}"
    pire = max(taux, key=lambda k: taux[k] / seuils[k][1])
    if taux[pire] >= seuils[pire][1]:
        return "quarantaine", f"{pc(taux[pire])} {de(pire)} (seuil de quarantaine : {pc(seuils[pire][1])})"
    res = [k for k in taux if taux[k] >= seuils[k][0]]
    if res:
        return "exploiter_avec_reserve", " ; ".join(f"{pc(taux[k])} {de(k)} (seuil de réserve : {pc(seuils[k][0])})" for k in res)
    return "exploiter", f"{pc(taux[pire])} {de(pire)}, sous le seuil de réserve ({pc(seuils[pire][0])})"


def lire(chemin: Path) -> pd.DataFrame:
    return pd.read_parquet(chemin)


# ==============================================================================================================
# 2. Variables
# ==============================================================================================================
# Variables comportementales, calculées sur le SEUL fichier reçu (1 à 4 jours), sans aucun historique d'entraînement.
#
# Aucune variable ne dépend de label, family, campaign_id, event_id, session_id ni de l'ordre des lignes.
# Suffixes : _5m / _1h / _6h = fenêtre centrée (± durée) ; _p1h = heure passée seulement ; _tot = tout le fichier.

MIN, H = 60_000, 3_600_000
GRAND = 10**11                                    # sépare les clés dans le temps combiné (ms)
OUTILS = r"nikto|nmap|sqlmap|gobuster|zgrab|curl|python-requests|go-http|okhttp|wget|scanner|bot"
REQUETE_DE = {                                    # opération base déclenchée par chaque route (constaté dans les journaux)
    ("GET", "/products/{id}"): "get_product", ("GET", "/products"): "list_products",
    ("GET", "/api/products/search"): "search_products", ("GET", "/api/customers/{id}"): "get_customer",
    ("GET", "/api/inventory"): "list_inventory", ("GET", "/api/customers/search"): "search_customers",
    ("POST", "/api/auth/login"): "check_credentials", ("GET", "/api/cart"): "get_cart",
    ("GET", "/api/orders/{id}"): "get_order", ("GET", "/api/orders"): "list_orders",
    ("POST", "/api/cart/items"): "insert_cart_item", ("GET", "/api/reviews/{id}"): "list_reviews",
    ("PUT", "/api/inventory/{id}"): "update_inventory", ("GET", "/api/reports/daily"): "daily_report",
    ("GET", "/api/profile"): "get_profile", ("DELETE", "/api/cart/items/{id}"): "delete_cart_item",
    ("POST", "/api/checkout"): "insert_order", ("GET", "/admin/audit"): "read_audit",
    ("GET", "/api/export/orders"): "export_orders", ("POST", "/admin/users"): "update_user",
    ("POST", "/api/reviews"): "insert_review", ("PUT", "/api/profile"): "update_profile"}
SENSIBLES = ("/api/customers", "/api/export", "/api/reports", "/admin/audit")


def millis(t: pd.Series) -> np.ndarray:
    v = t.astype("datetime64[ms, UTC]").dt.tz_localize(None).to_numpy("datetime64[ms]")
    return np.where(np.isnat(v), -1, v.astype("int64"))


def lier_db(x: pd.DataFrame, ms: np.ndarray) -> np.ndarray:
    """Position de la requête HTTP qui a déclenché chaque requête de base (−1 si aucune).

    Délai constaté : 2 à 30 ms. legacy-syslog n'écrit que la seconde : son délai apparent va de 2 à 1 030 ms.
    """
    parent = np.full(len(x), -1, dtype="int64")
    src = x["src"].to_numpy(object)
    op = pd.Series(list(zip(x["method"].to_numpy(object), x["endpoint"].to_numpy(object)))).map(REQUETE_DE).to_numpy(object)
    codes, _ = pd.factorize(np.concatenate([op, x["requete"].to_numpy(object)]))
    c_http, c_db = codes[:len(x)], codes[len(x):]
    legacy = ms % 1000 == 0
    pris = np.zeros(len(x), dtype=bool)
    for lent, dmin, dmax in ((False, 1, 31), (True, 1, 1031)):
        h = np.flatnonzero((src == "http") & (ms >= 0) & (c_http >= 0) & (legacy == lent) & ~pris)
        d = np.flatnonzero((src == "db") & (ms >= 0) & (c_db >= 0) & (parent < 0))
        if not len(h) or not len(d):
            continue
        kh = c_http[h] * GRAND * 100 + ms[h]
        o = np.argsort(kh, kind="stable"); kh, h = kh[o], h[o]
        kd = c_db[d] * GRAND * 100 + ms[d]
        i = np.searchsorted(kh, kd - dmin, side="right") - 1
        ok = (i >= 0) & (kd - kh[np.maximum(i, 0)] <= dmax)
        parent[d[ok]] = h[i[ok]]
        pris[h[i[ok]]] = True
    return parent


class Groupe:
    """Comptes glissants et totaux pour une clé (adresse, utilisateur, serveur…)."""

    def __init__(self, cle: np.ndarray, ms: np.ndarray, valide: np.ndarray):
        self.n = len(cle)
        self.ms, self.valide = ms, valide
        self.cle = cle.astype("int64")
        self.nb = int(self.cle.max(initial=0)) + 1
        self.datee = valide & (ms >= 0)
        idx = np.flatnonzero(self.datee)
        base = ms[idx].min() if len(idx) else 0
        comb = self.cle[idx] * GRAND + (ms[idx] - base) + 10 * 24 * H
        o = np.argsort(comb, kind="stable")
        self.idx, self.comb = idx[o], comb[o]
        self.bornes: dict = {}

    def fenetre(self, v: np.ndarray, avant: int, apres: int) -> np.ndarray:
        if (avant, apres) not in self.bornes:
            self.bornes[(avant, apres)] = (np.searchsorted(self.comb, self.comb - avant, "left"),
                                           np.searchsorted(self.comb, self.comb + apres, "right"))
        a, b = self.bornes[(avant, apres)]
        cs = np.concatenate([[0.0], np.cumsum(v[self.idx], dtype="float64")])
        out = np.full(self.n, np.nan, dtype="float32")
        out[self.idx] = cs[b] - cs[a]
        return out

    def total(self, v: np.ndarray) -> np.ndarray:
        s = np.bincount(self.cle[self.valide], weights=v[self.valide].astype("float64"), minlength=self.nb)
        return np.where(self.valide, s[np.where(self.valide, self.cle, 0)], np.nan).astype("float32")

    def nouveaux(self, val: np.ndarray, masque: np.ndarray, w: int) -> np.ndarray:
        """1 si ce couple (clé, valeur) n'a pas été vu depuis w ms : leur somme approche le nombre de valeurs distinctes."""
        m = masque[self.idx]
        i = self.idx[m]
        paire = self.cle[i] * (int(val.max(initial=0)) + 2) + val[i]
        o = np.lexsort((self.ms[i], paire))
        p, t = paire[o], self.ms[i][o]
        neuf = np.ones(len(o), dtype=bool)
        neuf[1:] = (p[1:] != p[:-1]) | (t[1:] - t[:-1] > w)
        out = np.zeros(self.n, dtype="float32")
        out[i[o]] = neuf
        return out

    def distincts(self, val: np.ndarray, masque: np.ndarray) -> np.ndarray:
        m = self.valide & masque
        paire = np.unique(self.cle[m] * (int(val.max(initial=0)) + 2) + val[m])
        s = np.bincount(paire // (int(val.max(initial=0)) + 2), minlength=self.nb)
        return np.where(self.valide, s[np.where(self.valide, self.cle, 0)], np.nan).astype("float32")


def _code(s) -> np.ndarray:
    return pd.factorize(s)[0].astype("int64") + 1


def construire(x: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray]:
    """Table propre → (variables float32, position du parent HTTP de chaque requête de base)."""
    n = len(x)
    ms = millis(x["t"])
    src = x["src"].to_numpy(object)
    http, ssh, db = src == "http", src == "ssh", src == "db"
    parent = lier_db(x, ms)
    ep = x["endpoint"].fillna("").to_numpy(object); st = x["status"].to_numpy("float32")
    user = x["user"].to_numpy(object); ip = x["ip"].to_numpy()
    jours = max((ms.max() - ms[ms >= 0].min()) / (24 * H), 0.25) if (ms >= 0).any() else 1.0
    c_ip, c_user, c_hote, c_ep = _code(ip), _code(user), _code(x["hote"]), _code(ep)
    ua = x["ua"].fillna("-").astype(str)
    c_ua = _code(ua)
    outil = ua.str.contains(OUTILS, case=False, regex=True).to_numpy(bool) & http
    octets = np.nan_to_num(x["octets"].to_numpy("float64")); plen = x["plen"].to_numpy("float32"); pspec = x["pspec"].to_numpy("float32")

    err4 = http & (st >= 400) & (st < 500); err5 = http & (st >= 500); sature = http & ((st == 429) | (st == 503))
    login = http & (ep == "/api/auth/login")
    echec_web = login & (st >= 400)
    echec_ssh = ssh & (x["auth_r"].isin(["failure", "invalid_user"]).to_numpy(bool))
    invalide = ssh & (x["auth_r"] == "invalid_user").fillna(False).to_numpy(bool)
    sensible = http & pd.Series(ep).str.startswith(SENSIBLES).to_numpy(bool)
    injection = http & (np.nan_to_num(pspec) > 0.1) & (np.nan_to_num(plen) > 40)
    un = np.ones(n)

    F: dict[str, np.ndarray] = {}
    # --- route : popularité mesurée dans le fichier lui-même (une nouvelle version d'API est vite populaire)
    G_ep = Groupe(c_ep, ms, http)
    F["route_adresses_jour"] = G_ep.distincts(c_ip, http) / np.float32(jours)
    F["route_part_erreurs"] = G_ep.total(err4) / np.maximum(G_ep.total(un), 1)
    rare = http & (np.nan_to_num(F["route_adresses_jour"]) < 12)
    # --- événement
    F["est_http"], F["est_ssh"], F["est_db"] = http.astype("float32"), ssh.astype("float32"), db.astype("float32")
    F["statut"] = st
    F["methode"] = x["method"].map({"GET": 0, "POST": 1, "PUT": 2, "DELETE": 3, "HEAD": 4}).to_numpy("float32")
    F["interne"] = np.where(ip >= 0, x["interne"].to_numpy(), np.nan).astype("float32")
    F["anonyme"] = (user == "").astype("float32")
    h = x["t"].dt.tz_convert("Europe/Paris")
    F["heure"] = (h.dt.hour + h.dt.minute / 60).to_numpy("float32")
    F["param_longueur"], F["param_speciaux"] = plen, pspec
    F["client_outil"] = np.where(http, outil, np.nan).astype("float32")
    F["client_absent"] = np.where(http, ua == "-", np.nan).astype("float32")
    for nom, v in (("octets", x["octets"]), ("duree", x["duree"])):       # écart à l'habitude de la route DANS le fichier
        lv = np.log1p(v.to_numpy("float64"))
        cle = np.where(db, -_code(x["requete"]), c_ep)
        med = pd.Series(lv).groupby(cle).transform("median").to_numpy()
        F[f"{nom}_vs_route"] = (lv - med).astype("float32")
    F["octets_log"] = np.log1p(x["octets"].to_numpy("float32"))
    F["route_login"], F["route_sensible"], F["route_rare"] = login.astype("float32"), sensible.astype("float32"), rare.astype("float32")
    F["route_export"] = (http & (ep == "/api/export/orders")).astype("float32")
    F["ssh_echec"], F["ssh_invalide"] = echec_ssh.astype("float32"), invalide.astype("float32")
    F["ssh_mdp"] = np.where(ssh, x["auth_m"] == "password", np.nan).astype("float32")
    F["hote_bastion"] = x["hote"].str.startswith("bastion").to_numpy("float32")

    # --- adresse source, puis utilisateur
    for pre, cle, ok, autre, nom_autre in (("ip", c_ip, ip >= 0, c_user, "comptes"), ("user", c_user, (user != "") & ~db, c_ip, "adresses")):
        G = Groupe(cle, ms, ok)
        a_ok = (user != "") if pre == "ip" else (ip >= 0)
        for nom, v, fen in (("n", un, ("5m", "1h", "p1h", "6h", "tot")), ("echecs_ssh", echec_ssh, ("1h", "p1h", "6h", "tot")),
                            ("echecs_login", echec_web, ("1h", "tot")), ("erreurs4xx", err4, ("1h", "tot")),
                            ("routes_rares", rare, ("1h", "tot")), ("injections", injection, ("1h", "tot")),
                            ("sensibles", sensible, ("1h", "6h", "tot")), ("octets", octets, ("1h", "tot"))):
            for f in fen:
                F[f"{pre}_{nom}_{f}"] = {"5m": lambda: G.fenetre(v, 5 * MIN, 5 * MIN), "1h": lambda: G.fenetre(v, H, H),
                                         "p1h": lambda: G.fenetre(v, H, 0), "6h": lambda: G.fenetre(v, 6 * H, 6 * H),
                                         "tot": lambda: G.total(v)}[f]()
        for nom, val, m in ((nom_autre, autre, a_ok), ("routes", c_ep, http), ("serveurs_ssh", c_hote, ssh)):
            F[f"{pre}_{nom}_1h"] = G.fenetre(G.nouveaux(val, m, 2 * H), H, H)
            F[f"{pre}_{nom}_tot"] = G.distincts(val, m)
        F[f"{pre}_part_erreurs"] = F[f"{pre}_erreurs4xx_tot"] / np.maximum(F[f"{pre}_n_tot"], 1)
        F[f"{pre}_part_echecs_ssh"] = F[f"{pre}_echecs_ssh_tot"] / np.maximum(G.total(ssh), 1)
    # --- compte utilisé hors de ses habitudes : part de son activité depuis cette adresse / depuis l'interne
    G_u = Groupe(c_user, ms, (user != "") & (ip >= 0) & ~db)
    paire = _code(c_user * (c_ip.max() + 1) + c_ip)
    G_p = Groupe(paire, ms, (user != "") & (ip >= 0) & ~db)
    F["user_part_adresse"] = G_p.total(un) / np.maximum(G_u.total(un), 1)
    F["user_part_interne"] = G_u.total(x["interne"].to_numpy()) / np.maximum(G_u.total(un), 1)
    # --- serveur SSH visé : seul endroit où se voient les essais lents depuis des dizaines d'adresses
    G_h = Groupe(c_hote, ms, ssh)
    for f, w in (("1h", H), ("6h", 6 * H)):
        F[f"hote_echecs_{f}"] = G_h.fenetre(echec_ssh, w, w)
        F[f"hote_adresses_echec_{f}"] = G_h.fenetre(G_h.nouveaux(c_ip, echec_ssh & (ip >= 0), 2 * w), w, w)
        F[f"hote_comptes_echec_{f}"] = G_h.fenetre(G_h.nouveaux(c_user, echec_ssh & (user != ""), 2 * w), w, w)
    F["hote_echecs_tot"] = G_h.total(echec_ssh)
    # --- rafale (route + logiciel client) : inondation distribuée
    G_r = Groupe(_code(c_ep * (c_ua.max() + 1) + c_ua), ms, http)
    F["rafale_n_5m"] = G_r.fenetre(un, 5 * MIN, 5 * MIN)
    F["rafale_vs_habitude"] = F["rafale_n_5m"] / np.maximum(G_r.total(un) / np.float32(jours * 144), 0.2)
    F["rafale_adresses_5m"] = G_r.fenetre(G_r.nouveaux(c_ip, http & (ip >= 0), 10 * MIN), 5 * MIN, 5 * MIN)
    F["rafale_satures_5m"] = G_r.fenetre(sature, 5 * MIN, 5 * MIN) / np.maximum(F["rafale_n_5m"], 1)
    F["route_n_5m_vs_habitude"] = G_ep.fenetre(un, 5 * MIN, 5 * MIN) / np.maximum(G_ep.total(un) / np.float32(jours * 144), 0.2)
    # foule légitime (campagne marketing) : plusieurs routes et logiciels à la fois ; inondation : une route, peu de logiciels
    n_route = G_ep.fenetre(un, 5 * MIN, 5 * MIN)
    G_s = Groupe(np.ones(n, dtype="int64"), ms, http)
    n_site = G_s.fenetre(un, 5 * MIN, 5 * MIN)
    F["rafale_concentration"] = (F["rafale_n_5m"] / np.maximum(n_route, 1)) / np.maximum(G_r.total(un) / np.maximum(G_ep.total(un), 1), 1e-4)
    F["route_focalisation"] = (n_route / np.maximum(n_site, 1)) / np.maximum(G_ep.total(un) / max(int(http.sum()), 1), 1e-4)
    F["site_vs_habitude"] = n_site / np.float32(max(http.sum() / (jours * 144), 1))
    F["route_satures_5m"] = G_ep.fenetre(sature, 5 * MIN, 5 * MIN) / np.maximum(n_route, 1)
    F["route_err5_5m"] = G_ep.fenetre(err5, 5 * MIN, 5 * MIN) / np.maximum(G_ep.fenetre(un, 5 * MIN, 5 * MIN), 1)

    noms = list(F)                                                    # une seule matrice, remplie en libérant F : mémoire divisée par deux
    A = np.empty((n, len(noms)), dtype="float32", order="F")
    for j, k in enumerate(noms):
        A[:, j] = F.pop(k)
    # --- une requête de base hérite du contexte de la requête HTTP qui l'a déclenchée
    d = np.flatnonzero(parent >= 0)
    propres = {"est_http", "est_ssh", "est_db", "duree_vs_route"}
    sans = db & (parent < 0)                                              # requête orpheline : contexte inconnu
    for j, c in enumerate(noms):
        if c not in propres:
            A[d, j] = A[parent[d], j]
            A[sans, j] = np.nan
    ordre = [c for c in noms if c in propres] + [c for c in noms if c not in propres]
    X = pd.DataFrame(A, columns=noms, copy=False)[ordre]
    del A
    lignes = np.log1p(x["lignes"].to_numpy("float32"))
    rep = lignes.copy(); tmp = np.full(n, np.nan, dtype="float32"); tmp[parent[d]] = lignes[d]
    X["lignes_renvoyees"] = np.where(http, tmp, rep)
    e = x["db_err"].to_numpy("float32"); tmp = np.full(n, np.nan, dtype="float32"); tmp[parent[d]] = e[d]
    X["erreur_base"] = np.where(http, tmp, e)
    X["db_orpheline"] = sans.astype("float32")
    return X, parent


# ==============================================================================================================
# 3. Comportement inconnu
# ==============================================================================================================
# Détecteur de comportement inconnu : « à quel point ce volume est-il rare chez les événements légitimes de même source ? »
#
# Pour chaque variable de comptage, la queue de distribution du trafic légitime d'entraînement donne une surprise
# −log10(P(valeur ≥ v)). Le score d'un événement est la somme de ses 3 plus fortes surprises, prises dans des thèmes différents
# (les variables d'un même thème se répètent). Aucune étiquette d'attaque n'est utilisée.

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


# ==============================================================================================================
# 4. Décision et priorité
# ==============================================================================================================
# Du score à la file d'alertes : seuil, famille « unknown », répartition des 250 alertes du jour entre attaques différentes.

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


# ==============================================================================================================
# 5. Explications
# ==============================================================================================================
# Explications : 3 facteurs par alerte, mesurés et non choisis à la main.
#
# 1. Influence : pour chaque thème (échecs SSH, routes rares, volume…), on remplace ses variables par leur valeur
#    légitime médiane et on regarde de combien le score du modèle baisse. Les thèmes qui baissent le plus le score sont retenus.
#    Pour une alerte `unknown`, c'est la part du thème dans la surprise qui compte.
# 2. Chiffre montré : dans ce thème, la variable la plus éloignée de l'habitude du trafic légitime (même source).
# Les comptes de valeurs distinctes montrés sont recomptés exactement dans le fichier.

HORS_HABITUDE = 0.25              # rareté minimale pour qu'un chiffre soit présenté comme inhabituel
# variable → (phrase, genre) ; genre : n = nombre, p = part, x = fois l'habitude, o = octets, oui = vrai/faux
_A, _C, _S = "depuis cette adresse", "pour ce compte", "sur ce serveur"
PHRASES = {
    "ip_echecs_ssh_tot": (f"{{v}} échecs SSH {_A} {{periode}}", "n"), "ip_echecs_ssh_1h": (f"{{v}} échecs SSH {_A} à ± 1 h", "n"),
    "ip_echecs_ssh_6h": (f"{{v}} échecs SSH {_A} à ± 6 h", "n"), "user_echecs_ssh_tot": (f"{{v}} échecs SSH {_C} {{periode}}", "n"),
    "user_echecs_ssh_1h": (f"{{v}} échecs SSH {_C} à ± 1 h", "n"), "hote_echecs_1h": (f"{{v}} échecs SSH {_S} à ± 1 h", "n"),
    "hote_echecs_6h": (f"{{v}} échecs SSH {_S} à ± 6 h", "n"), "hote_echecs_tot": (f"{{v}} échecs SSH {_S} {{periode}}", "n"),
    "hote_adresses_echec_6h": (f"{{v}} adresses différentes en échec SSH {_S} à ± 6 h", "n"),
    "hote_comptes_echec_6h": (f"{{v}} comptes différents essayés en SSH {_S} à ± 6 h", "n"),
    "ip_part_echecs_ssh": (f"{{v}} des connexions SSH {_A} échouent", "p"), "user_part_echecs_ssh": (f"{{v}} des connexions SSH {_C} échouent", "p"),
    "ip_echecs_login_tot": (f"{{v}} connexions au site refusées {_A} {{periode}}", "n"), "ip_echecs_login_1h": (f"{{v}} connexions au site refusées {_A} à ± 1 h", "n"),
    "user_echecs_login_tot": (f"{{v}} connexions au site refusées {_C} {{periode}}", "n"), "user_echecs_login_1h": (f"{{v}} connexions au site refusées {_C} à ± 1 h", "n"),
    "ip_comptes_tot": (f"{{v}} comptes différents utilisés {_A} {{periode}}", "n"),
    "user_adresses_tot": ("ce compte est utilisé depuis {v} adresses différentes {periode}", "n"),
    "ip_erreurs4xx_tot": (f"{{v}} réponses en erreur 4xx {_A} {{periode}}", "n"), "ip_erreurs4xx_1h": (f"{{v}} réponses en erreur 4xx {_A} à ± 1 h", "n"),
    "user_erreurs4xx_1h": (f"{{v}} réponses en erreur 4xx {_C} à ± 1 h", "n"), "ip_part_erreurs": (f"{{v}} des requêtes {_A} finissent en erreur 4xx", "p"),
    "ip_routes_tot": (f"{{v}} pages différentes demandées {_A} {{periode}}", "n"), "user_routes_tot": (f"{{v}} pages différentes demandées {_C} {{periode}}", "n"),
    "ip_routes_rares_tot": (f"{{v}} requêtes vers des pages que presque personne ne demande, {_A} {{periode}}", "n"),
    "ip_routes_rares_1h": (f"{{v}} requêtes vers des pages que presque personne ne demande, {_A} à ± 1 h", "n"),
    "user_routes_rares_tot": (f"{{v}} requêtes vers des pages que presque personne ne demande, {_C} {{periode}}", "n"),
    "route_adresses_jour": ("cette page n'est demandée que par {v} adresses par jour", "bas"),
    "route_part_erreurs": ("{v} des requêtes vers cette page finissent en erreur 4xx", "p"),
    "ip_injections_tot": (f"{{v}} recherches longues et chargées de caractères spéciaux {_A} {{periode}}", "n"),
    "ip_injections_1h": (f"{{v}} recherches longues et chargées de caractères spéciaux {_A} à ± 1 h", "n"),
    "param_longueur": ("paramètre de recherche de {v} caractères", "n"), "param_speciaux": ("{v} de caractères spéciaux dans la recherche", "p"),
    "ip_sensibles_tot": (f"{{v}} lectures de données clients, exports ou rapports {_A} {{periode}}", "n"),
    "user_sensibles_tot": (f"{{v}} lectures de données clients, exports ou rapports {_C} {{periode}}", "n"),
    "ip_sensibles_1h": (f"{{v}} lectures de données clients, exports ou rapports {_A} à ± 1 h", "n"),
    "user_sensibles_1h": (f"{{v}} lectures de données clients, exports ou rapports {_C} à ± 1 h", "n"),
    "ip_octets_tot": ("{v} envoyés vers cette adresse {periode}", "o"), "user_octets_tot": ("{v} envoyés à ce compte {periode}", "o"),
    "ip_octets_1h": ("{v} envoyés vers cette adresse à ± 1 h", "o"), "user_octets_1h": ("{v} envoyés à ce compte à ± 1 h", "o"),
    "octets_log": ("réponse de {v}", "olog"), "octets_vs_route": ("réponse {v} la taille médiane de cette page", "ratio"),
    "lignes_renvoyees": ("{v} lignes renvoyées par la base", "nlog"), "duree_vs_route": ("traitement {v} la durée médiane de cette opération", "ratio"),
    "user_part_adresse": ("cette adresse ne représente que {v} de l'activité du compte", "pbas"),
    "user_part_interne": ("{v} de l'activité de ce compte vient du réseau interne", "p"),
    "ip_serveurs_ssh_tot": (f"{{v}} serveurs différents contactés en SSH {_A} {{periode}}", "n"),
    "user_serveurs_ssh_tot": (f"{{v}} serveurs différents contactés en SSH {_C} {{periode}}", "n"),
    "ip_serveurs_ssh_1h": (f"{{v}} serveurs différents contactés en SSH {_A} à ± 1 h", "n"),
    "user_serveurs_ssh_1h": (f"{{v}} serveurs différents contactés en SSH {_C} à ± 1 h", "n"),
    "ip_n_tot": (f"{{v}} événements {_A} {{periode}}", "n"), "ip_n_1h": (f"{{v}} événements {_A} à ± 1 h", "n"), "ip_n_5m": (f"{{v}} événements {_A} à ± 5 min", "n"),
    "user_n_tot": (f"{{v}} événements {_C} {{periode}}", "n"), "user_n_1h": (f"{{v}} événements {_C} à ± 1 h", "n"), "user_n_5m": (f"{{v}} événements {_C} à ± 5 min", "n"),
    "rafale_n_5m": ("{v} requêtes vers cette page avec ce même logiciel client à ± 5 min", "n"),
    "rafale_vs_habitude": ("cette page et ce logiciel client reçoivent {v} leur trafic habituel", "x"),
    "route_n_5m_vs_habitude": ("cette page reçoit {v} son trafic habituel", "x"), "site_vs_habitude": ("le site entier reçoit {v} son trafic habituel", "x"),
    "route_focalisation": ("cette page prend {v} sa part habituelle du trafic du site", "x"),
    "rafale_concentration": ("ce logiciel client prend {v} sa part habituelle sur cette page", "x"),
    "rafale_satures_5m": ("{v} des requêtes de la rafale sont refusées pour saturation (429/503)", "p"),
    "route_satures_5m": ("{v} des requêtes vers cette page sont refusées pour saturation (429/503)", "p"),
    "route_err5_5m": ("{v} des requêtes vers cette page finissent en erreur 5xx", "p"),
    "heure": ("activité à {v} (heure de Paris)", "h"), "anonyme": ("aucun compte identifié", "oui"), "client_outil": ("logiciel client déclaré : outil automatique", "oui"),
    "client_absent": ("aucun logiciel client déclaré", "oui"), "route_login": ("requête sur la page de connexion", "oui"),
    "route_sensible": ("page donnant accès à des données de clients", "oui"), "route_export": ("page d'export des commandes", "oui"),
    "route_rare": ("page que presque personne ne demande", "oui"), "ssh_echec": ("connexion SSH refusée", "oui"), "ssh_invalide": ("compte SSH inexistant", "oui"),
    "ssh_mdp": ("connexion SSH par mot de passe, pas par clé", "oui"), "statut": ("réponse HTTP {v}", "code"), "interne": ("adresse {v}", "reseau"),
    "erreur_base": ("la requête de base a échoué", "oui"), "hote_bastion": ("serveur visé : bastion", "oui"), "methode": ("méthode HTTP {v}", "methode")}
THEMES_EXPLICATION = {
    "echecs_ssh": ["ip_echecs_ssh_tot", "ip_echecs_ssh_1h", "ip_echecs_ssh_6h", "ip_echecs_ssh_p1h", "user_echecs_ssh_tot", "user_echecs_ssh_1h",
                   "user_echecs_ssh_6h", "user_echecs_ssh_p1h", "ip_part_echecs_ssh", "user_part_echecs_ssh", "ssh_echec", "ssh_invalide"],
    "serveur_vise": ["hote_echecs_1h", "hote_echecs_6h", "hote_echecs_tot", "hote_adresses_echec_1h", "hote_adresses_echec_6h",
                     "hote_comptes_echec_1h", "hote_comptes_echec_6h", "hote_bastion"],
    "echecs_web": ["ip_echecs_login_tot", "ip_echecs_login_1h", "user_echecs_login_tot", "user_echecs_login_1h", "route_login"],
    "erreurs_web": ["ip_erreurs4xx_tot", "ip_erreurs4xx_1h", "user_erreurs4xx_tot", "user_erreurs4xx_1h", "ip_part_erreurs", "user_part_erreurs", "statut"],
    "comptes": ["ip_comptes_tot", "ip_comptes_1h"], "adresses": ["user_adresses_tot", "user_adresses_1h", "user_part_adresse", "user_part_interne", "interne"],
    "pages": ["ip_routes_rares_tot", "ip_routes_rares_1h", "user_routes_rares_tot", "user_routes_rares_1h", "ip_routes_tot", "ip_routes_1h",
              "user_routes_tot", "user_routes_1h", "route_adresses_jour", "route_part_erreurs", "route_rare"],
    "injection": ["param_longueur", "param_speciaux", "ip_injections_tot", "ip_injections_1h", "user_injections_tot", "user_injections_1h"],
    "donnees": ["ip_sensibles_tot", "ip_sensibles_1h", "ip_sensibles_6h", "user_sensibles_tot", "user_sensibles_1h", "user_sensibles_6h", "route_sensible", "route_export"],
    "volume_donnees": ["ip_octets_tot", "ip_octets_1h", "user_octets_tot", "user_octets_1h", "octets_log", "octets_vs_route", "lignes_renvoyees"],
    "serveurs": ["ip_serveurs_ssh_tot", "ip_serveurs_ssh_1h", "user_serveurs_ssh_tot", "user_serveurs_ssh_1h"],
    "activite_adresse": ["ip_n_tot", "ip_n_1h", "ip_n_5m", "ip_n_6h", "ip_n_p1h"], "activite_compte": ["user_n_tot", "user_n_1h", "user_n_5m", "user_n_6h", "user_n_p1h", "anonyme"],
    "rafale": ["rafale_n_5m", "rafale_vs_habitude", "rafale_adresses_5m", "rafale_satures_5m", "rafale_concentration", "route_n_5m_vs_habitude",
               "route_focalisation", "site_vs_habitude", "route_satures_5m", "route_err5_5m"],
    "client": ["client_outil", "client_absent"], "connexion": ["ssh_mdp", "methode"], "horaire": ["heure"], "duree": ["duree_vs_route", "erreur_base"]}
# thème de la surprise (nouveaute.py) → variables à montrer
ACTIONS = {
    "brute_force": ("bloquer_ip", "Essais de mots de passe SSH en série : bloquer l'adresse et vérifier qu'aucune connexion n'a réussi."),
    "credential_stuffing": ("reinitialiser_compte", "Essais d'identifiants volés sur la page de connexion : réinitialiser les comptes touchés et bloquer l'adresse."),
    "web_scan": ("bloquer_ip", "Recherche de pages cachées ou vulnérables : bloquer l'adresse."),
    "sqli": ("bloquer_ip", "Injection SQL dans la recherche de produits : bloquer l'adresse et faire relire les requêtes de base associées."),
    "ddos": ("limiter_debit", "Saturation d'une page depuis de nombreuses adresses : limiter le débit sur cette page."),
    "exfiltration": ("reinitialiser_compte", "Compte d'employé qui télécharge des données de clients de façon inhabituelle : réinitialiser le compte et couper ses sessions."),
    "lateral_movement": ("isoler_machine", "Une machine interne se connecte à un nombre anormal de serveurs : isoler la machine."),
    "unknown": ("escalader", "Comportement très rare qui ne ressemble à aucune attaque connue : à examiner en premier par un analyste."),
    "benign": ("surveiller", "Sous le seuil d'alerte, affiché parce que le budget du jour n'est pas rempli : surveiller, sans action.")}


def reference(X: pd.DataFrame, poids: np.ndarray) -> dict:
    """Habitude du trafic légitime, par source : quantiles 5 %, 50 % et 95 % de chaque variable (pondérés)."""
    R = {}
    for s in ("est_http", "est_ssh", "est_db"):
        m = X[s].to_numpy() == 1
        q = np.full((3, X.shape[1]), np.nan, dtype="float32")
        for j, c in enumerate(X.columns):
            v = X[c].to_numpy()[m]; ok = np.isfinite(v)
            if ok.sum() >= 100:
                o = np.argsort(v[ok], kind="stable"); w = np.cumsum(poids[m][ok][o])
                q[:, j] = v[ok][o][np.minimum(np.searchsorted(w, np.array([.05, .5, .95]) * w[-1]), ok.sum() - 1)]
        R[s] = q
    return R


def _nb(v: float) -> str:
    v = float(v)
    s = f"{v:,.0f}" if abs(v) >= 20 or v == int(v) else f"{v:.1f}"
    return s.replace(",", " ").replace(".", ",")


def _octets(v: float) -> str:
    for u, k in (("Go", 1e9), ("Mo", 1e6), ("ko", 1e3)):
        if v >= k:
            return f"{v / k:.1f} {u}".replace(".", ",")
    return f"{v:.0f} o"


def _format(v: float, genre: str) -> str:
    if genre in ("n", "bas"):
        return _nb(v)
    if genre in ("p", "pbas"):
        return (f"{100 * v:.0f} %" if v >= .095 or v == 0 else f"{100 * v:.1f} %").replace(".", ",")
    if genre == "x":
        return f"{_nb(v)} fois"
    if genre == "ratio":
        return f"{_nb(np.exp(v))} fois"
    if genre == "o":
        return _octets(v)
    if genre == "olog":
        return _octets(np.expm1(v))
    if genre == "nlog":
        return _nb(round(float(np.expm1(v))))
    if genre == "h":
        return f"{int(v):02d} h {int(round((v % 1) * 60)) % 60:02d}"
    if genre == "code":
        return f"{int(v)}"
    if genre == "reseau":
        return "interne" if v == 1 else "externe"
    if genre == "methode":
        return ["GET", "POST", "PUT", "DELETE", "HEAD"][int(v)]
    return "oui" if v == 1 else "non"


def _habituel(b: float, h: float, genre: str) -> str:
    if not np.isfinite(b):
        return "jamais observé"
    if genre in ("oui", "reseau", "methode", "code"):
        return _format(b, genre) if b == h else f"{_format(b, genre)} ou {_format(h, genre)}" if genre != "code" else f"{_format(b, genre)} à {_format(h, genre)}"
    x, y = _format(b, genre), _format(h, genre)
    return x if x == y else f"{x} à {y}"


def _valeur(v: float, genre: str):
    v = float(v)
    if genre == "olog" or genre == "nlog":
        return int(round(np.expm1(v)))
    if genre == "ratio":
        return round(float(np.exp(v)), 2)
    if genre in ("oui", "reseau", "methode"):
        return _format(v, genre)
    return int(v) if v == int(v) else round(v, 4)


def exact_distincts(x: pd.DataFrame, ms: np.ndarray, source: np.ndarray, X: pd.DataFrame) -> pd.DataFrame:
    """Remplace les comptes distincts glissants (approchés dans le modèle) par le compte exact, pour les alertes montrées."""
    X = X.copy()
    ssh = (x["src"] == "ssh").to_numpy(); http = (x["src"] == "http").to_numpy()
    echec = ssh & x["auth_r"].isin(["failure", "invalid_user"]).to_numpy(bool)
    ip = x["ip"].to_numpy(); user, hote, ep = (pd.factorize(x[c].fillna(""))[0] for c in ("user", "hote", "endpoint"))
    connu = (x["user"] != "").to_numpy()
    R = {"hote_adresses_echec_6h": (hote, ssh, ip, echec & (ip >= 0), 6 * H), "hote_comptes_echec_6h": (hote, ssh, user, echec & connu, 6 * H),
         "hote_adresses_echec_1h": (hote, ssh, ip, echec & (ip >= 0), H), "hote_comptes_echec_1h": (hote, ssh, user, echec & connu, H),
         "ip_serveurs_ssh_1h": (ip, ip >= 0, hote, ssh, H), "user_serveurs_ssh_1h": (user, connu, hote, ssh, H),
         "ip_routes_1h": (ip, ip >= 0, ep, http, H), "user_routes_1h": (user, connu, ep, http, H)}
    for c, (cle, ok, val, masque, w) in R.items():
        idx = np.flatnonzero(masque & ok & (ms >= 0)); o = np.lexsort((ms[idx], cle[idx])); idx = idx[o]; k = cle[idx]
        col = X[c].to_numpy(copy=True)
        for n, i in enumerate(source):
            if not np.isfinite(col[n]) or ms[i] < 0:
                continue
            a, b = np.searchsorted(k, [cle[i], cle[i] + 1]); t = ms[idx[a:b]]
            g, d = np.searchsorted(t, [ms[i] - w, ms[i] + w + 1]); col[n] = len(np.unique(val[idx[a + g:a + d]]))
        X[c] = col
    return X


def expliquer(X: pd.DataFrame, montre: pd.DataFrame, fam: np.ndarray, score_de, ref: dict, queue, jours: float) -> list[list[dict]]:
    """X : variables du modèle pour les alertes ; montre : mêmes variables, comptes exacts ; score_de(X) → probabilité ; queue : Nouveaute."""
    cols = list(X.columns); pos = {c: j for j, c in enumerate(cols)}; n = len(X); V = X.to_numpy(copy=True)
    src = np.array(["est_http", "est_ssh", "est_db"], dtype=object)[np.argmax(V[:, [pos["est_http"], pos["est_ssh"], pos["est_db"]]], axis=1)]
    logit = lambda p: np.log(np.clip(p, 1e-9, 1 - 1e-9) / (1 - np.clip(p, 1e-9, 1 - 1e-9)))
    noms = list(THEMES_EXPLICATION); base = logit(score_de(X)); E = np.zeros((n, len(noms)))
    for k, t in enumerate(noms):
        W = V.copy(); js = [pos[c] for c in THEMES_EXPLICATION[t]]
        for s in ("est_http", "est_ssh", "est_db"):
            i = np.flatnonzero(src == s)
            W[np.ix_(i, js)] = ref[s][1, js]
        W[:, js] = np.where(np.isnan(V[:, js]), np.nan, W[:, js])
        E[:, k] = base - logit(score_de(pd.DataFrame(W, columns=cols)))
    M = montre.to_numpy("float64"); periode = "sur la journée" if jours <= 1.2 else f"en {int(np.ceil(jours))} jours"
    S = np.full((n, len(cols)), -np.inf)                              # rareté de chaque variable montrable
    for s in ("est_http", "est_ssh", "est_db"):
        i = np.flatnonzero(src == s)
        for c in PHRASES:
            j = pos[c]; v = M[i, j]; b, med, h = ref[s][:, j]; g = PHRASES[c][1]
            if g in ("bas", "pbas"):
                r = np.where(v < b, 1 + np.log10(max(b, 1e-6) / np.maximum(v, 1e-6)), -1)
            elif g == "oui":
                r = np.where(v == 1, .8 if h == 0 else (.1 if med == 0 else -4), -5)   # .8 : jamais « oui » d'habitude
            elif g in ("code", "reseau", "methode", "h"):
                r = np.where((v < b) | (v > h) | (v != med), .3, -4)
            else:
                r = np.where(v > h, 1 + queue.rarete(s, c, v), np.where(v > med, .1, -2))
            S[i, j] = np.where(np.isfinite(v), r, -np.inf)
    sortie = []
    for a in range(n):
        influence = {t: E[a, k] for k, t in enumerate(noms)}
        if fam[a] == "unknown":                                       # la surprise, pas le modèle supervisé, a créé l'alerte
            influence = {t: max([S[a, pos[c]] for c in THEMES_EXPLICATION[t] if c in PHRASES] + [-9]) for t in noms}
        dispo = []
        for t, e in influence.items():
            rangs = sorted((c for c in THEMES_EXPLICATION[t] if c in PHRASES and np.isfinite(S[a, pos[c]])), key=lambda c: -S[a, pos[c]])
            for k, c in enumerate(rangs):                             # étage 0 : influent et hors habitude ; 1 : second chiffre du même thème ; 2 et 3 : contexte
                hors = S[a, pos[c]] >= HORS_HABITUDE
                dispo.append((0 if hors and e > 0 and k == 0 else 1 if hors and e > 0 and k == 1 else 2 if hors else 3 + k, -e, -S[a, pos[c]], c))
        choisis = [d[3] for d in sorted(dispo)[:3]]
        for c in ("ip_n_tot", "user_n_tot", "heure", "est_db"):       # événement presque vide : contexte minimal
            if len(choisis) < 3 and c in PHRASES and c not in choisis and np.isfinite(M[a, pos[c]]):
                choisis.append(c)
        L = []
        for c in choisis:
            p, g = PHRASES[c]; v = M[a, pos[c]]; b, _, h = ref[src[a]][:, pos[c]]; hab = _habituel(b, h, g)
            L.append({"variable": c, "valeur": _valeur(v, g), "habituel": hab, "phrase": f"{p.format(v=_format(v, g), periode=periode)} (habituel : {hab})"})
        while len(L) < 3:
            L.append({"variable": "contexte_absent", "valeur": "inconnu", "habituel": "adresse et compte connus", "phrase": "adresse, compte ou date illisible : contexte incomplet (habituel : adresse et compte connus)"})
        sortie.append(L)
    return sortie


# ==============================================================================================================
# 6. Exécution
# ==============================================================================================================

BUDGET = 250


def predire(x: pd.DataFrame, modele: dict) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray, dict, float]:
    """Table propre → (event_id, score, family, priority), variables, requête web parente, habitudes utilisées, jours couverts."""
    X, parent = construire(x)
    X = X[modele["colonnes"]]
    ms = millis(x["t"]); date = ms[ms >= 0]
    jours = (date.max() - date.min()) / (24 * H) if len(date) else 1.0
    hab = modele["habitudes"]["1j" if jours < 1.75 else "4j"]
    s = modele["detecteur"].predict_proba(X)[:, 1]
    classes = np.asarray(modele["familles"].classes_).astype(object)
    fam = np.full(len(X), "benign", dtype=object)
    haut = s >= SEUIL
    if haut.any():
        fam[haut] = classes[modele["familles"].predict_proba(X[haut]).argmax(axis=1)]
    score, fam = fusionner(s, fam, hab["nouveaute"].score(X, K_THEMES), hab["seuil"])
    prio = priorite(x, score, fam)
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
        montre = exact_distincts(x, millis(x["t"]), src_parent, Xa)
        fam = pred["family"].to_numpy()[i]
        facteurs = expliquer(Xa, montre, fam, lambda Z: modele["detecteur"].predict_proba(Z)[:, 1], hab["reference"], hab["nouveaute"], jours)
        dates = x["t"].iloc[i].dt.strftime("%Y-%m-%dT%H:%M:%S.%f").str[:23] + "Z"
        for n, k in enumerate(i):
            action, pourquoi = ACTIONS[fam[n]]
            if parent[k] >= 0:
                pourquoi += " Requête de base : les chiffres décrivent la requête web qui l'a déclenchée."
            f.write(json.dumps({"event_id": pred["event_id"].iat[k], "timestamp": dates.iat[n], "score": round(float(pred["score"].iat[k]), 6),
                                "family": fam[n], "facteurs": facteurs[n], "action_proposee": action, "pourquoi": pourquoi},
                               ensure_ascii=False) + "\n")


def ecrire_qualite(stats: dict, chemin: Path) -> None:
    decision, motif = decision_qualite(stats)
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
    x, stats = nettoyer(brut)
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
