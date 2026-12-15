"""Variables comportementales, calculées sur le SEUL fichier reçu (1 à 4 jours), sans aucun historique d'entraînement.

Aucune variable ne dépend de label, family, campaign_id, event_id, session_id ni de l'ordre des lignes.
Suffixes : _5m / _1h / _6h = fenêtre centrée (± durée) ; _p1h = heure passée seulement ; _tot = tout le fichier.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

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
