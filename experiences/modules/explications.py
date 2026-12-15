"""Explications : 3 facteurs par alerte, mesurés et non choisis à la main.

1. Influence : pour chaque thème (échecs SSH, routes rares, volume…), on remplace ses variables par leur valeur
   légitime médiane et on regarde de combien le score du modèle baisse. Les thèmes qui baissent le plus le score sont retenus.
   Pour une alerte `unknown`, c'est la part du thème dans la surprise qui compte.
2. Chiffre montré : dans ce thème, la variable la plus éloignée de l'habitude du trafic légitime (même source).
Les comptes de valeurs distinctes montrés sont recomptés exactement dans le fichier.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

H = 3_600_000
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
