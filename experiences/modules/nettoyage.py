"""Nettoyage UNIQUE des journaux, utilisé à l'identique par train.py et predict.py.

Principe : une valeur est corrigée quand l'écriture d'origine est certaine, sinon marquée
manquante (jamais devinée). Chaque défaut est compté APRÈS fusion des doublons.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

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
