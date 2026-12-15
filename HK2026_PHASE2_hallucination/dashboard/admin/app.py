#!/usr/bin/env python3
"""Console d'administration « Sentinelle » (bibliothèque standard Python uniquement).

    HK_RESULTATS=<dossier> HK_SOUMISSION=<soumission> python dashboard/admin/app.py   puis http://127.0.0.1:8080

Lit predictions.csv, alertes.jsonl, qualite.json (HK_RESULTATS) et rapport_validation.json (HK_SOUMISSION).
Tous les chiffres et tous les seuils viennent de ces quatre fichiers : rien n'est écrit en dur.
Chaque décision est AJOUTÉE à HK_DECISIONS (JSON Lines) ; chaque ligne porte l'empreinte de la précédente,
donc une ligne modifiée ou retirée après coup se voit (page Journal).
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import math
import os
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

RESULTATS = Path(os.environ.get("HK_RESULTATS", "resultats"))
SOUMISSION = Path(os.environ.get("HK_SOUMISSION", Path(__file__).resolve().parents[2]))
DECISIONS = Path(os.environ.get("HK_DECISIONS", "decisions.jsonl"))
PORT = int(os.environ.get("HK_PORT", "8080"))
STATIQUES = {"style.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "dm-sans.woff2": "font/woff2"}
PAGE = 25
CHOIX = {"valider": "Valider (vraie attaque)", "rejeter": "Rejeter (faux positif)", "escalader": "Escalader"}
CHOIX_TABLEAU = {"accepter": "Accepter la proposition", "refuser": "Refuser la proposition"}
FAMILLES = {"brute_force": "Force brute SSH", "credential_stuffing": "Identifiants volés", "web_scan": "Scan web", "sqli": "Injection SQL",
            "ddos": "Déni de service", "exfiltration": "Exfiltration", "lateral_movement": "Mouvement latéral", "unknown": "Comportement inconnu"}
ACTIONS = {"bloquer_ip": "Bloquer l'adresse", "reinitialiser_compte": "Réinitialiser le compte", "limiter_debit": "Limiter le débit",
           "isoler_machine": "Isoler la machine", "escalader": "Escalader", "surveiller": "Surveiller", "aucune_action": "Aucune action"}
DEFAUTS = {"horodatages_irrecuperables": "Dates perdues", "ip_invalides": "Adresses IP invalides", "octets_invalides": "Tailles de réponse invalides"}
VERROU = threading.Lock()
GENESE = "0" * 64


# ------------------------------------------------------------------------------------------------ lecture

def lire_json(path: Path) -> dict:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def lire_jsonl(path: Path) -> list[dict]:
    rows = []
    try:
        with path.open(encoding="utf-8", errors="replace") as f:
            for ligne in f:
                try:
                    d = json.loads(ligne)
                except ValueError:
                    continue
                if isinstance(d, dict):
                    rows.append(d)
    except OSError:
        pass
    return rows


def nombre(v: object) -> float | None:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else None


def quand(a: dict) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(a.get("timestamp")).replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class Donnees:
    """Chargées au démarrage et sur « Recharger » : predictions.csv compte plus d'un million de lignes."""

    def __init__(self) -> None:
        self.recharger()

    def recharger(self) -> None:
        self.qualite = lire_json(RESULTATS / "qualite.json")
        self.validation = lire_json(SOUMISSION / "rapport_validation.json")
        familles: Counter[str] = Counter()
        try:
            with (RESULTATS / "predictions.csv").open(encoding="utf-8", newline="") as f:
                r = csv.reader(f)
                k = next(r, []).index("family")
                familles.update(ligne[k] for ligne in r if len(ligne) > k)
        except (OSError, ValueError):
            pass
        self.evenements = sum(familles.values())
        familles.pop("benign", None)
        self.familles = familles
        self.alertes = [a for a in lire_jsonl(RESULTATS / "alertes.jsonl") if a.get("event_id")]
        rang: Counter[str] = Counter()
        for a in self.alertes:                                    # le fichier suit l'ordre de priorité, jour par jour
            t = quand(a)
            a["_t"], a["_jour"], a["_fam"] = t, t.strftime("%Y-%m-%d") if t else "sans date", str(a.get("family") or "unknown")
            rang[a["_jour"]] += 1
            a["_rang"] = rang[a["_jour"]]
        self.par_id = {str(a["event_id"]): a for a in self.alertes}
        self.jours = sorted(rang)
        self.groupes = self.grouper()

    def seuils(self, tableau: str) -> dict:
        s = self.validation.get("seuils_decision")
        s = s.get(tableau) if isinstance(s, dict) else None
        return s if isinstance(s, dict) else {}

    def grouper(self) -> list[dict]:
        """Attaques présumées : alertes de même famille séparées de moins de N heures (les sorties n'ont pas de campagne)."""
        ecart = timedelta(hours=nombre(self.seuils("D3").get("ecart_groupe_h")) or 3)
        groupes: list[dict] = []
        dernier: dict[str, dict] = {}
        for a in sorted((a for a in self.alertes if a["_t"]), key=lambda a: a["_t"]):
            g = dernier.get(a["_fam"])
            if g is None or a["_t"] - g["fin"] > ecart:
                g = {"fam": a["_fam"], "debut": a["_t"], "alertes": []}
                groupes.append(g)
                dernier[a["_fam"]] = g
            g["fin"] = a["_t"]
            g["alertes"].append(a)
        for g in groupes:
            g["tete"] = min(g["alertes"], key=lambda a: a["_rang"])
        return groupes


# ------------------------------------------------------------------------------------------------ journal

def decisions() -> list[dict]:
    return lire_jsonl(DECISIONS)


def empreinte(entree: dict) -> str:
    corps = {k: v for k, v in entree.items() if k != "empreinte"}
    return hashlib.sha256(json.dumps(corps, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


def enregistrer(entree: dict) -> None:
    with VERROU:
        DECISIONS.parent.mkdir(parents=True, exist_ok=True)
        journal = decisions()
        entree["quand_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        entree["precedente"] = journal[-1].get("empreinte", GENESE) if journal else GENESE
        entree["empreinte"] = empreinte(entree)
        with DECISIONS.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(entree, ensure_ascii=False) + "\n")


def rupture(journal: list[dict]) -> int | None:
    """Numéro de la première ligne qui ne suit pas la précédente (None si la chaîne est intacte)."""
    prec = GENESE
    for i, x in enumerate(journal, 1):
        if x.get("precedente") != prec or x.get("empreinte") != empreinte(x):
            return i
        prec = x["empreinte"]
    return None


# ------------------------------------------------------------------------------------------------ règles de décision

def fr(v: float | None, dec: int = 0) -> str:
    return "non mesuré" if v is None else f"{v:,.{dec}f}".replace(",", "\u202f").replace(".", ",")


def pc(v: float | None, dec: int = 2) -> str:
    return "non mesuré" if v is None else fr(100 * v, dec) + "\u00a0%"


def nom(f: str) -> str:
    return FAMILLES.get(f, f)


def maj(s: str) -> str:
    return s[:1].upper() + s[1:]


def mini(s: str) -> str:
    return s[:1].lower() + s[1:]


def taux_qualite(q: dict) -> dict[str, float]:
    n = nombre(q.get("evenements_uniques")) or 0
    base = {"octets_invalides": nombre(q.get("evenements_http")) or n}
    return {k: nombre(q.get(k)) / (base.get(k) or n) for k in DEFAUTS if nombre(q.get(k)) is not None and n}


def d1(d: Donnees) -> dict:
    t = {"id": "D1", "titre": "Qualité des journaux", "question": "Peut-on exploiter les journaux reçus ?",
         "options": ["Exploiter", "Exploiter avec réserve", "Mettre en quarantaine"], "ind": [], "pourquoi": "", "taux": {}}
    q, hab, s = d.qualite, d.validation.get("habitudes") or {}, d.seuils("D1")
    taux = taux_qualite(q)
    if not taux or not s:
        return t | {"choix": None, "couleur": "gris", "pourquoi": "qualite.json ou les seuils de rapport_validation.json manquent : aucune décision proposée."}
    res, qua = s.get("reserve", {}), s.get("quarantaine", {})
    moyens = [k for k in taux if taux[k] >= res.get(k, 1)]
    pire = max(taux, key=lambda k: taux[k] / qua.get(k, 1))
    i = 2 if taux[pire] >= qua.get(pire, 1) else 1 if moyens else 0
    col = [(c, v) for c, v in (q.get("par_collecteur") or {}).items() if isinstance(v, dict)]
    part = lambda v: (nombre(v.get(pire)) or 0) / max(nombre(v.get("evenements")) or nombre(v.get("lignes")) or 1, 1)
    source = max(col, key=lambda c: part(c[1]))[0] if col else "inconnu"
    doublons = (nombre(q.get("doublons_supprimes")) or 0) / max(nombre(q.get("lignes_lues")) or 1, 1)
    ind = [(DEFAUTS[k], pc(taux[k]), f"habituel : {pc(nombre(hab.get(k)))} · réserve dès {pc(res.get(k))}, quarantaine dès {pc(qua.get(k))}") for k in taux]
    ind.append(("Doublons supprimés", pc(doublons), f"habituel : {pc(nombre(hab.get('doublons')))}"))
    ind.append(("Événements après nettoyage", fr(nombre(q.get("evenements_uniques"))), f"{fr(nombre(q.get('lignes_lues')))} lignes lues"))
    phrase = [f"{DEFAUTS[pire]} : {pc(taux[pire])}, sous le seuil de réserve ({pc(res.get(pire))}).",
              f"{', '.join(mini(DEFAUTS[k]) for k in moyens)} au-dessus du seuil de réserve. Le plus touché : {mini(DEFAUTS[pire])}, {pc(taux[pire])} "
              f"(seuil {pc(res.get(pire))}). Les champs abîmés sont marqués manquants, jamais devinés.",
              f"{DEFAUTS[pire]} : {pc(taux[pire])}, au-dessus du seuil de quarantaine ({pc(qua.get(pire))}). Collecteur à corriger d'abord : {source}."][i]
    return t | {"choix": i, "couleur": ["vert", "orange", "rouge"][i], "ind": ind, "pourquoi": maj(phrase), "taux": taux, "pire": pire}


def d2(d: Donnees) -> dict:
    t = {"id": "D2", "titre": "Santé du modèle", "question": "Peut-on se fier aux scores aujourd'hui ?",
         "options": ["En service", "En service sous surveillance", "Ne pas utiliser seul"], "ind": [], "pourquoi": "", "map": None,
         "ap": {}, "jour": {}, "usuel": {}}
    v, s = d.validation, d.seuils("D2")
    ap = {k: nombre(x) for k, x in (v.get("ap_par_famille") or {}).items() if nombre(x) is not None}
    if not ap or not s or not d.evenements:
        return t | {"choix": None, "couleur": "gris", "pourquoi": "predictions.csv ou rapport_validation.json manque : aucune décision proposée."}
    hab = v.get("habitudes") or {}
    parf = hab.get("part_par_famille") or {}
    moyenne = sum(ap.values()) / len(ap)
    faibles = sorted((k for k in ap if ap[k] < s["ap_famille_min"]), key=ap.get)
    jour = {k: n / d.evenements for k, n in d.familles.items()}
    derive = sorted((k for k in jour if parf.get(k) and jour[k] >= s["facteur_derive_famille"] * parf[k]), key=lambda k: -jour[k] / parf[k])
    total, usuel = sum(jour.values()), nombre(hab.get("part_attaques"))
    emballe = bool(usuel) and total >= s["facteur_derive_total"] * usuel
    i = 2 if moyenne < s["map_min"] or emballe else 1 if faibles or derive else 0
    pire = min(ap, key=ap.get)
    ind = [("Précision moyenne en validation", fr(moyenne, 3), f"minimum : {fr(s['map_min'], 2)} · {v.get('periode_validation', '')}"),
           ("Famille la plus faible", f"{nom(pire)} : {fr(ap[pire], 3)}", f"minimum : {fr(s['ap_famille_min'], 2)} par famille"),
           ("Campagnes vues dans les 250 alertes", pc(nombre(v.get("rappel_campagnes_budget")), 0), "mesuré en validation"),
           ("Événements classés « attaque »", pc(total), f"habituel : {pc(usuel)} · alerte dès {fr(s['facteur_derive_total'])} fois"),
           ("Comportements inconnus", pc(jour.get("unknown", 0)), f"habituel : {pc(nombre(parf.get('unknown')))}")]
    raisons = []
    if emballe:
        raisons.append(f"{pc(total)} des événements sont classés « attaque », au lieu de {pc(usuel)} d'habitude")
    if moyenne < s["map_min"]:
        raisons.append(f"la précision moyenne ({fr(moyenne, 3)}) est sous le minimum ({fr(s['map_min'], 2)})")
    if faibles:
        raisons.append(f"{mini(nom(faibles[0]))} : précision de {fr(ap[faibles[0]], 3)} en validation, sous le minimum de {fr(s['ap_famille_min'], 2)}")
    if derive:
        k = derive[0]
        raisons.append(f"{mini(nom(k))} : {pc(jour[k])} des événements, soit {fr(jour[k] / parf[k])} fois l'habitude, volume à vérifier")
    txt = maj(" ; ".join(raisons)) + "." if raisons else f"Toutes les familles dépassent {fr(s['ap_famille_min'], 2)} de précision et les volumes du jour sont habituels."
    return t | {"choix": i, "couleur": ["vert", "orange", "rouge"][i], "ind": ind, "pourquoi": txt, "map": moyenne,
                "surveiller": list(dict.fromkeys(faibles + derive)), "jour": jour, "usuel": parf, "ap": ap}


def d3(d: Donnees, journal: list[dict]) -> dict:
    t = {"id": "D3", "titre": "Alertes à traiter", "question": "Que fait l'analyste maintenant ?",
         "options": ["Rien en attente", "Traiter par priorité", "Examiner l'inconnu d'abord"]}
    faites = {x.get("event_id") for x in journal}
    attente = [a for a in d.alertes if a["event_id"] not in faites]
    inconnues = [a for a in attente if a["_fam"] == "unknown"]
    groupes = [g for g in d.groupes if any(a["event_id"] not in faites for a in g["alertes"])]
    actions = Counter(ACTIONS.get(str(a.get("action_proposee")), str(a.get("action_proposee"))) for a in attente)
    s = d.seuils("D3")
    usuel = nombre((d.validation.get("habitudes") or {}).get("alertes_unknown_par_jour"))
    i = 2 if inconnues else 1 if attente else 0
    ind = [("Alertes en attente", f"{fr(len(attente))} sur {fr(len(d.alertes))}", f"budget : {fr(nombre(s.get('budget_par_jour')))} par jour · {len(d.jours)} jour(s)"),
           ("Attaques présumées distinctes", fr(len(groupes)), f"même famille, moins de {fr(nombre(s.get('ecart_groupe_h')))} h d'écart"),
           ("Alertes « inconnu » en attente", fr(len(inconnues)), f"{fr(len(inconnues) / max(len(d.jours), 1))} par jour · habituel : {fr(usuel, 1)} par jour"),
           ("Actions proposées", ", ".join(f"{k} {n}" for k, n in actions.most_common(4)) or "aucune", "une action par alerte")]
    txt = ["Les alertes du budget ont toutes reçu une décision.",
           f"{fr(len(attente))} alertes attendent une décision ; aucune n'est de famille inconnue, donc l'ordre de priorité suffit.",
           f"{fr(len(inconnues))} alertes ne ressemblent à aucune attaque connue : sans procédure existante, elles demandent d'abord un jugement humain."][i]
    vide = not d.alertes
    return t | {"choix": None if vide else i, "couleur": "gris" if vide else ["vert", "orange", "rouge"][i], "ind": ind,
                "pourquoi": "alertes.jsonl est vide ou absent : aucune décision proposée." if vide else txt,
                "attente": attente, "fait": len(d.alertes) - len(attente), "groupes": groupes}


def d4(d: Donnees) -> dict:
    t = {"id": "D4", "titre": "Mise en production", "question": "Peut-on déployer cette version ?",
         "options": ["Déployer", "Déployer avec réserves", "Ne pas déployer"], "ind": [], "pourquoi": "", "jauges": []}
    v, s = d.validation, d.seuils("D4")
    if not v or not s:
        return t | {"choix": None, "couleur": "gris", "pourquoi": "rapport_validation.json absent ou sans seuils : aucune décision proposée."}
    ec = v.get("ecart_temporel_aleatoire") or {}
    te, al = nombre(ec.get("temporel")), nombre(ec.get("aleatoire"))
    mesures = {
        "temps_predict_s": ("Temps de prédiction", nombre(v.get("temps_predict_s")), lambda x: f"{fr(x)} s"),
        "temps_train_s": ("Temps d'entraînement", nombre(v.get("temps_train_s")), lambda x: f"{fr(x)} s"),
        "memoire_max_mo": ("Mémoire maximale", nombre(v.get("memoire_max_mo")), lambda x: f"{fr(x)} Mo"),
        "reproductibilite_ecart_map": ("Écart entre deux entraînements", nombre(v.get("reproductibilite_ecart_map")), lambda x: fr(x, 4)),
        "ecart_temporel_aleatoire": ("Écart validation temporelle / aléatoire", abs(al - te) if te is not None and al is not None else None, lambda x: fr(x, 3))}
    hors, proche, manque, jauges, ind = [], [], [], [], []
    marge = nombre(s.get("marge_reserve")) or 1
    for k, (n, x, f) in mesures.items():
        lim = nombre(s.get(k))
        ind.append((n, f(x) if x is not None else "non mesuré", f"limite : {f(lim)}" if lim is not None else "sans limite"))
        if x is None or not lim:
            manque.append(n)
            continue
        jauges.append((n, x / lim, f"{n} : {f(x)} sur {f(lim)}"))
        if x > lim:
            hors.append(f"{n.lower()} : {f(x)} (limite {f(lim)})")
        elif x > marge * lim:
            proche.append(f"{n.lower()} : {f(x)}, à plus de {pc(marge, 0)} de la limite ({f(lim)})")
    r, rm = nombre(v.get("rappel_campagnes_budget")), nombre(s.get("rappel_campagnes_budget"))
    ind.append(("Campagnes vues en validation", pc(r, 0), f"minimum : {pc(rm, 0)}"))
    if r is None:
        manque.append("Campagnes vues en validation")
    elif rm and r < rm:
        hors.append(f"campagnes vues : {pc(r, 0)} (minimum {pc(rm, 0)})")
    i = 2 if hors else 1 if proche or manque else 0
    haut = max(jauges, key=lambda j: j[1])[2] if jauges else ""
    txt = [f"Toutes les limites sont respectées. La plus proche : {haut[:1].lower() + haut[1:]}.",
           maj(" ; ".join(proche + [f"non mesuré : {m.lower()}" for m in manque])) + ".",
           "Limite dépassée : " + " ; ".join(hors) + "."][i]
    return t | {"choix": i, "couleur": ["vert", "orange", "rouge"][i], "ind": ind, "pourquoi": txt, "jauges": jauges}


# ------------------------------------------------------------------------------------------------ dessins (SVG)

def e(x: object) -> str:
    return html.escape(str(x), quote=True)


COUL = {"vert": "#1fa75c", "orange": "#f2a541", "rouge": "#f0483e", "gris": "#8a837e"}
IC = {"grille": '<rect x="2" y="2" width="6" height="14"/><rect x="10" y="2" width="6" height="5"/><rect x="10" y="9" width="6" height="7"/>',
      "qualite": '<path d="M9 2l6 2v5c0 4-3 6-6 7-3-1-6-3-6-7V4z"/><path d="M6.5 9l2 2 3.5-4"/>',
      "modele": '<circle cx="9" cy="9" r="6.5"/><circle cx="9" cy="9" r="2"/>', "alerte": '<path d="M9 2l7.5 13h-15z"/><path d="M9 7v4M9 13v.5"/>',
      "prod": '<path d="M9 13V4M5 8l4-4 4 4M3 16h12"/>', "journal": '<rect x="3" y="2" width="12" height="14"/><path d="M6 6h6M6 9h6M6 12h4"/>',
      "maison": '<path d="M2.5 8.5L9 3l6.5 5.5V15h-13z"/>', "liste": '<path d="M6 4h10M6 9h10M6 14h10M2 4h.5M2 9h.5M2 14h.5"/>', "tuiles": '<path d="M3 3h3v12H3zM7.5 3h3v8h-3zM12 3h3v10h-3z"/>',
      "graphe": '<path d="M2 15h14M4 12l4-5 3 3 4-6"/>', "coche": '<path d="M3 9.5l4 4 8-9"/>',
      "oeil": '<path d="M1.5 9s3-5 7.5-5 7.5 5 7.5 5-3 5-7.5 5S1.500 9 1.5 9z"/><circle cx="9" cy="9" r="2"/>'}


def icone(n: str) -> str:
    return ('<svg viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round" stroke-linecap="round" '
            f'aria-hidden="true">{IC[n]}</svg>')


def barres(valeurs: list[tuple[str, float, str]], couleur: str) -> str:
    """Petites barres à mèche ; hauteur = part du maximum (au moins 6 % pour rester visible)."""
    m = max([v for _, v, _ in valeurs] + [1e-9])
    pas, haut = 9, 54
    o = []
    for i, (_, v, info) in enumerate(valeurs):
        h, x = max(.06, min(v / m, 1)) * 40, i * pas + 3
        o.append(f'<g data-info="{e(info)}"><rect x="{x - 3}" y="0" width="{pas}" height="{haut}" fill="transparent"/>'
                 f'<rect x="{x + 1.75}" y="{haut - h - 10:.1f}" width="1.5" height="{h + 10:.1f}" fill="{couleur}" opacity=".6"/>'
                 f'<rect x="{x}" y="{haut - h - 4:.1f}" width="5" height="{h:.1f}" rx="1" fill="{couleur}"/></g>')
    larg = pas * len(valeurs)
    return f'<svg class="viz" width="{larg}" height="{haut}" viewBox="0 0 {larg} {haut}" role="img" aria-label="{e("; ".join(v[2] for v in valeurs))}">{"".join(o)}</svg>'


def cadran(part: float | None, couleur: str, info: str, demi: bool) -> str:
    """Anneau (tour complet) ou demi-jauge : graduations, puis arc plein pour la valeur."""
    p = min(max(part or 0, 0), 1)
    a0, tour, n = (math.pi, math.pi, 34) if demi else (-math.pi / 2, 2 * math.pi, 48)
    r, cx, cy, larg, haut = (44, 50, 50, 100, 56) if demi else (30, 35, 35, 70, 70)
    pt = lambda rr, a: (cx + rr * math.cos(a), cy + rr * math.sin(a))
    tics = ""
    for i in range(n + (1 if demi else 0)):
        (x1, y1), (x2, y2) = pt(r - 2.5, a0 + tour * i / n), pt(r + 2, a0 + tour * i / n)
        tics += f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}"/>'
    trait = ""
    if p > 0:
        ang = tour * min(p, .9999)
        (x1, y1), (x2, y2) = pt(r, a0), pt(r, a0 + ang)
        trait = f'<path d="M{x1:.2f} {y1:.2f}A{r} {r} 0 {1 if ang > math.pi else 0} 1 {x2:.2f} {y2:.2f}" fill="none" stroke="{couleur}" stroke-width="5"/>'
    txt = "" if demi else f'<text x="{cx}" y="{cy + 5}" text-anchor="middle" style="fill:#f3efec;font-size:14px">{100 * p:.0f}%</text>'
    return (f'<svg class="viz" data-info="{e(info)}" width="{larg}" height="{haut}" viewBox="0 0 {larg} {haut}" role="img" aria-label="{e(info)}">'
            f'<g stroke="rgba(255,255,255,.28)">{tics}</g>{trait}{txt}</svg>')


def jauge(part: float) -> str:
    """Barre pleine suivie de graduations, comme une réglette."""
    x = 600 * min(max(part, 0), 1)
    tics = "".join(f"M{i} 2v4" for i in range(int(x) + 6, 600, 5))
    return (f'<svg class="jauge" viewBox="0 0 600 8" preserveAspectRatio="none" aria-hidden="true"><path d="{tics}" stroke="rgba(255,255,255,.3)"/>'
            f'<rect x="0" y="2" width="{x:.1f}" height="4" rx="2" fill="#f2552c"/></svg>')


def carte_menaces(al: list[dict], jours: list[str]) -> str:
    """Une ligne par famille, le temps en abscisse ; la surface du cercle suit le nombre d'alertes du créneau."""
    jours = [j for j in jours if j != "sans date"]
    fams = [f for f in FAMILLES if any(a["_fam"] == f for a in al)]
    if not fams or not jours:
        return '<p class="doux">Aucune alerte à placer dans le temps.</p>'
    seul = len(jours) == 1
    pas = 1 if seul else 4
    par_jour = 24 // pas
    n, gauche, droite, top, hl, larg = len(jours) * par_jour, 150, 20, 10, 46, 720
    haut = top + hl * len(fams) + 26
    X = lambda i: gauche + (larg - gauche - droite) * i / n
    c: Counter = Counter()
    for a in al:
        if a["_t"] and a["_jour"] in jours:
            c[a["_fam"], jours.index(a["_jour"]) * par_jour + a["_t"].hour // pas] += 1
    m = max(c.values(), default=1)
    o = []
    for k, f in enumerate(fams):
        y = top + hl * k + hl / 2
        o.append(f'<line x1="{gauche}" x2="{larg - droite}" y1="{y}" y2="{y}" stroke="rgba(255,255,255,.07)"/><text x="0" y="{y + 4}" font-size="13" style="fill:#d5cec9">{e(nom(f))}</text>')
    reperes = [(X(h), f"{h:02d} h") for h in range(0, 24, 3)] if seul else [(X(j * par_jour), f"{d[8:]}/{d[5:7]}") for j, d in enumerate(jours)]
    for x, lab in reperes:
        o.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{top}" y2="{haut - 22}" stroke="rgba(255,255,255,.07)"/><text x="{x + 4:.1f}" y="{haut - 6}" font-size="12">{lab}</text>')
    for (f, i), v in sorted(c.items(), key=lambda kv: -kv[1]):
        if f not in fams:
            continue
        r, x, y, h = 5 + 21 * math.sqrt(v / m), X(i + .5), top + hl * fams.index(f) + hl / 2, i % par_jour * pas
        info = f"{nom(f)} : {v} alerte{'s' if v > 1 else ''}, le {jours[i // par_jour]} de {h:02d} h à {h + pas:02d} h UTC"
        o.append(f'<g class="b" data-info="{e(info)}"><circle cx="{x:.1f}" cy="{y}" r="{r:.1f}" fill="#f2552c" opacity=".2"/>'
                 f'<circle cx="{x:.1f}" cy="{y}" r="{.66 * r:.1f}" fill="#f2552c" opacity=".38"/><circle cx="{x:.1f}" cy="{y}" r="{.36 * r:.1f}" fill="#f2552c"/></g>')
    return f'<svg viewBox="0 0 {larg} {haut}" width="100%" role="img" aria-label="Alertes par famille et par créneau de {pas} h ; mêmes chiffres dans la page Alertes">{"".join(o)}</svg>'


# ------------------------------------------------------------------------------------------------ pages

MENU = [("/", "grille", "Tableau de bord"), ("/alertes", "alerte", "Alertes à traiter"), ("/d1", "qualite", "Qualité des journaux"), ("/d2", "modele", "Santé du modèle"),
        ("/d4", "prod", "Mise en production"), ("/journal", "journal", "Journal")]
LOGO = '<svg viewBox="0 0 24 24" fill="none" stroke="#f2552c" stroke-width="2.4" aria-hidden="true"><path d="M21 12a9 9 0 1 1-5-8"/><circle cx="12" cy="12" r="3" fill="#f2552c"/></svg>'
ETATS = {"attente": ("En attente", "gris"), "escalader": ("Escaladées", "orange"), "valider": ("Validées", "vert"), "rejeter": ("Rejetées", "rouge")}
PASTILLE = {"gris": '<circle cx="8" cy="8" r="6" fill="none" stroke="#d5cec9" stroke-width="1.4"/>',
            "orange": '<path d="M8 1.500L15 14H1z" fill="#f2a541"/><path d="M8 6v4M8 12v.5" stroke="#1b100b" stroke-width="1.6"/>',
            "vert": '<rect x="1.500" y="1.500" width="13" height="13" rx="3" fill="#1fa75c"/><path d="M5 8.300l2.200 2.200L11.200 6" fill="none" stroke="#fff" stroke-width="1.6"/>',
            "rouge": '<path d="M5.200 1.500h5.600l3.700 3.700v5.600l-3.700 3.700H5.200l-3.700-3.700V5.200z" fill="#f0483e"/><path d="M8 4.500v4.500M8 11v.6" stroke="#fff" stroke-width="1.6"/>'}


def etat_un(k: str) -> str:
    """Nom d'un état pour une seule alerte (les colonnes sont au pluriel)."""
    n = ETATS.get(k, ETATS["attente"])[0]
    return n if n == "En attente" else n.rstrip("s")


def date_lisible(v: object) -> str:
    return str(v)[:19].replace("T", " ")


def pastille(c: str, libelle: str) -> str:
    return f'<svg class="pas" viewBox="0 0 16 16" role="img" aria-label="{e(libelle)}"><title>{e(libelle)}</title>{PASTILLE[c]}</svg>'


def avatar(auteur: str) -> str:
    """Initiales de l'analyste ; la couleur dépend du nom, elle reste donc la même partout."""
    ini = "".join(m[0] for m in auteur.split()[:2]).upper() or "?"
    c = ("#c4532d", "#b48a1e", "#2b7fb8", "#1a8a45", "#8a5bc0")[sum(auteur.encode()) % 5]
    return f'<span class="ava" style="background:{c}" title="{e(auteur)}">{e(ini)}</span>'


def gabarit(titre: str, corps: str, actif: str = "", fil: list[tuple[str, str]] | None = None, outils: str = "") -> bytes:
    """Page complète. fil : chemin de navigation ; s'il est donné, le titre et les boutons sont affichés en tête."""
    liens = "".join(f'<a href="{u}"{" aria-current=page" if u == actif else ""}>{icone(i)}{n}</a>' for u, i, n in MENU)
    tete = ""
    if fil is not None:
        chemin = "".join(f'<span>›</span><a href="{e(u)}">{e(n)}</a>' for n, u in fil) + f'<span>›</span><span aria-current="page">{e(titre)}</span>'
        tete = f'<div class="fil"><a href="/" aria-label="Tableau de bord">{icone("maison")}</a>{chemin}</div><div class="haut"><h1>{e(titre)}</h1><div class="outils">{outils}</div></div>'
    d = Serveur.donnees
    periode = f"{d.jours[0][8:]}/{d.jours[0][5:7]} au {d.jours[-1][8:]}/{d.jours[-1][5:7]}" if d.jours and d.jours[0] != "sans date" else "aucune alerte"
    return (f'<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(titre)} · Sentinelle</title>'
            f'<link rel="stylesheet" href="/static/style.css"></head><body><div class="app"><aside><a class="logo" href="/">{LOGO}SENTINELLE</a>'
            '<div class="cta"><a href="/alertes">Traiter les alertes</a><a href="/recharger" title="Recharger les fichiers de résultats" aria-label="Recharger les fichiers de résultats">↻</a></div>'
            f'<nav>{liens}</nav><div class="bas"><a href="http://127.0.0.1:3000" target="_blank" rel="noopener">{icone("graphe")}Ouvrir Grafana</a>'
            f'<p><b>{fr(d.evenements)}</b> événements<br><small>{e(periode)}</small></p></div></aside><main class="page">{tete}{corps}</main></div>'
            '<div id="bulle" role="status"></div><script src="/static/app.js"></script></body></html>').encode()


def badge(t: dict, court: list[str]) -> str:
    return f'<span class="badge {t["couleur"]}"><i></i>{e(court[t["choix"]] if t["choix"] is not None else "Données absentes")}</span>'


def formulaire(objet: str, proposition: str, choix: dict, retour: str) -> str:
    opts = "".join(f'<option value="{k}">{e(v)}</option>' for k, v in choix.items())
    caches = "".join(f'<input type="hidden" name="{k}" value="{e(v)}">' for k, v in (("event_id", objet), ("proposition", proposition), ("retour", retour)))
    return (f'<form class="dec" method="post" action="/decision">{caches}<select name="decision" aria-label="Décision">{opts}</select>'
            '<input name="motif" placeholder="Motif" aria-label="Motif" maxlength="300" required><input name="auteur" placeholder="Votre nom" aria-label="Votre nom" maxlength="80" required>'
            '<button>Enregistrer</button></form>')


def tableau(t: dict, journal: list[dict], retour: str) -> str:
    """Les 5 éléments, dans l'ordre du sujet : question, indicateurs, décision proposée, pourquoi, enregistrement."""
    lignes = "".join(f"<tr><td>{e(a)}</td><td><b>{e(b)}</b></td><td><small>{e(c)}</small></td></tr>" for a, b, c in t["ind"])
    opts = "".join(f'<span class="{"choisi " + t["couleur"] if i == t["choix"] else ""}">{e(o)}</span>' for i, o in enumerate(t["options"]))
    prop = t["options"][t["choix"]] if t["choix"] is not None else "aucune"
    if t.get("surveiller") and t["choix"] == 1:
        prop += " (" + ", ".join(mini(nom(f)) for f in t["surveiller"]) + ")"
    der = next((x for x in reversed(journal) if x.get("event_id") == t["id"]), None)
    suivi = "Aucune décision enregistrée pour ce tableau."
    if der:
        suivi = f'Dernière décision : {e(CHOIX_TABLEAU.get(der.get("decision"), der.get("decision")))}, par {e(der.get("auteur"))}, le {e(date_lisible(der.get("quand_utc")))} UTC.'
    return (f'<section class="tab" id="{t["id"]}"><h2>{t["id"]} · {e(t["titre"])}</h2><p class="q">{e(t["question"])}</p><table>{lignes}</table><div class="options">{opts}</div>'
            f'<p class="pourquoi"><b>Décision proposée : {e(prop)}.</b> {e(t["pourquoi"])}</p>{formulaire(t["id"], prop, CHOIX_TABLEAU, retour)}<p class="der">{suivi}</p></section>')


def lien_alerte(a: dict) -> str:
    return "/alerte?" + urlencode({"id": a["event_id"]})


def action(a: dict) -> str:
    return ACTIONS.get(str(a.get("action_proposee")), str(a.get("action_proposee")))


def activite(d: Donnees, t3: dict, journal: list[dict], tri: str) -> str:
    cle = (lambda g: -g["fin"].timestamp()) if tri == "date" else (lambda g: (g["fam"] != "unknown", g["tete"]["_rang"], -len(g["alertes"])))
    o = []
    for x in list(reversed(journal))[:2]:
        a = d.par_id.get(str(x.get("event_id")))
        objet = f"alerte {mini(nom(a['_fam']))}" if a else f"tableau {x.get('event_id')}"
        o.append((lien_alerte(a) if a else "/journal", "coche", f"{(CHOIX | CHOIX_TABLEAU).get(x.get('decision'), x.get('decision'))} : {objet}", f"{x.get('auteur')} • {date_lisible(x.get('quand_utc'))} UTC"))
    vus: Counter = Counter()
    for g in sorted(t3["groupes"], key=cle):
        vus[g["fam"]] += 1
        if tri != "date" and vus[g["fam"]] > 2:                   # au plus 2 attaques par famille, pour montrer des situations différentes
            continue
        n, a = len(g["alertes"]), g["tete"]
        o.append((lien_alerte(a), "oeil" if g["fam"] == "unknown" else "alerte", f"{nom(g['fam'])} : {n} alerte{'s' if n > 1 else ''}",
                  f"{action(a)} • {g['debut']:%d/%m %H:%M} à {g['fin']:%d/%m %H:%M} UTC"))
    return "".join(f'<a class="act" href="{e(u)}"><span class="ic">{icone(i)}</span><span><b>{e(a)}</b><small>{e(b)}</small></span><span aria-hidden="true">↗</span></a>'
                   for u, i, a, b in o[:12]) or '<p class="doux">Aucune alerte en attente.</p>'


def options(valeurs: list[tuple[str, str]], choisi: str) -> str:
    return "".join(f'<option value="{e(v)}"{" selected" if v == choisi else ""}>{e(n)}</option>' for v, n in valeurs)


def collecteurs(d: Donnees) -> dict[str, dict]:
    return {str(n): v for n, v in (d.qualite.get("par_collecteur") or {}).items() if isinstance(v, dict)}


def accueil(d: Donnees, q: dict) -> bytes:
    journal = decisions()
    a, b, c, f = d1(d), d2(d), d3(d, journal), d4(d)
    jour = q.get("jour", "") if q.get("jour") in d.jours else ""
    tri = "date" if q.get("tri") == "date" else "priorite"
    al = [x for x in d.alertes if not jour or x["_jour"] == jour]
    b1 = [(n, (nombre(v.get(k)) or 0) / max(nombre(v.get("evenements")) or nombre(v.get("lignes")) or 1, 1), f"{n}, {mini(DEFAUTS[k])} : {fr(nombre(v.get(k)) or 0)}")
          for n, v in collecteurs(d).items() for k in DEFAUTS]
    pire, nd, tp = a.get("pire"), len(d.alertes), nombre(d.validation.get("temps_predict_s"))
    cartes = [
        ("/d1", "Journaux", badge(a, ["Exploiter", "Avec réserve", "Quarantaine"]), pc(a["taux"][pire]) if pire else "—",
         f"{mini(DEFAUTS[pire])} · réserve dès {pc(d.seuils('D1').get('reserve', {}).get(pire))}" if pire else "qualite.json absent", barres(b1, COUL[a["couleur"]]) if b1 else ""),
        ("/d2", "Modèle", badge(b, ["En service", "Surveillance", "Pas seul"]), fr(b["map"], 3) if b["map"] is not None else "—",
         "précision moyenne en validation", cadran(b["map"], COUL[b["couleur"]], f"Précision moyenne en validation : {fr(b['map'], 3)}", False)),
        ("/alertes", "Alertes", badge(c, ["À jour", "À traiter", "Inconnu d'abord"]), fr(len(c["attente"])),
         f"en attente · {fr(c['fait'])} traitées sur {fr(nd)}", cadran(c["fait"] / nd if nd else 0, COUL["vert"], f"{fr(c['fait'])} alertes traitées sur {fr(nd)}", True)),
        ("/d4", "Production", badge(f, ["Déployer", "Avec réserves", "Ne pas déployer"]), f"{fr(tp)} s" if tp else "—",
         f"prédiction · limite {fr(nombre(d.seuils('D4').get('temps_predict_s')))} s", barres(f["jauges"], COUL[f["couleur"]]) if f["jauges"] else "")]
    kpi = "".join(f'<a class="kpi" href="{u}"><h2>{e(n)}</h2>{bdg}<span class="val">{e(v)}</span>{viz or "<span></span>"}<small>{e(s)}</small></a>' for u, n, bdg, v, s, viz in cartes)
    cf = Counter(x["_fam"] for x in al)
    m = max(cf.values(), default=1)
    lignes = "".join(f'<a class="ligne" href="/alertes?{e(urlencode({"famille": k, "jour": jour}))}"><div><span>{n}</span><span>{e(nom(k))}</span></div>{jauge(n / m)}</a>' for k, n in cf.most_common())
    sel_jour = f'<form><input type="hidden" name="tri" value="{tri}"><select class="nu" name="jour" data-auto aria-label="Jour">{options([("", "Tous les jours")] + [(j, j) for j in d.jours], jour)}</select></form>'
    sel_tri = (f'<form><input type="hidden" name="jour" value="{e(jour)}"><select class="nu" name="tri" data-auto aria-label="Trier par">'
               f'{options([("priorite", "Trier par priorité"), ("date", "Trier par date")], tri)}</select></form>')
    return gabarit("Tableau de bord", f'<h1 class="cache">Tableau de bord Sentinelle</h1><div class="cartes">{kpi}</div><div class="deux">'
                   f'<section class="bloc"><div class="tete"><h2>Carte des menaces</h2>{sel_jour}</div>{carte_menaces(al, [jour] if jour else d.jours)}{lignes}</section>'
                   f'<section class="bloc"><div class="tete"><h2>Activité récente</h2>{sel_tri}</div>{activite(d, c, journal, tri)}</section></div>'
                   f'<h2 class="titre">Décisions à prendre</h2><div class="grille">{"".join(tableau(t, journal, "/") for t in (a, b, c, f))}</div>', "/")


NOMS_DEFAUTS = {"lignes": "Lignes", "evenements": "Événements", "horodatages_irrecuperables": "Dates perdues", "ip_invalides": "IP invalides", "octets_invalides": "Tailles invalides",
                "horodatages_heure_locale_convertis": "Dates locales converties", "ip_reecrites": "IP réécrites", "durees_invalides": "Durées invalides", "lignes_db_invalides": "Lignes base invalides"}


# --- pages de contrôle (D1, D2, D4) : bandeau, lignes dépliables, puis le tableau de décision

def cases(part: float, couleur: str) -> str:
    """Cinquante cases : la part remplie est la part de la limite déjà atteinte."""
    n = min(50, math.ceil(50 * max(part, 0)))
    return '<svg class="cases" viewBox="0 0 250 50" aria-hidden="true">' + "".join(
        f'<rect x="{i % 25 * 10}" y="{i // 25 * 10 + 14}" width="8" height="8" rx="1.500" fill="{COUL[couleur] if i < n else "rgba(255,255,255,.07)"}"/>' for i in range(50)) + "</svg>"


def controles(L: list[dict], t: dict) -> str:
    ok = sum(x["etat"] == "vert" for x in L)
    lib = {"vert": "satisfait", "orange": "à surveiller", "rouge": "non satisfait", "gris": "non mesuré"}
    lignes = "".join(
        f'<details class="ctl"><summary><span>{e(x["id"])}</span>{pastille(x["etat"], lib[x["etat"]])}<span>{e(x["nom"])}</span><span class="n">{e(x["valeur"])}</span><span class="n doux">{e(x["seuil"])}</span><i aria-hidden="true"><svg viewBox="0 0 12 12" width="12" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M2 4l4 4 4-4"/></svg></i></summary>'
        f'<div class="plus"><div>{x["detail"]}</div><div>{cases(x["part"], x["etat"])}<small>{e(x["echelle"])}</small></div></div></details>' for x in L)
    prop = t["options"][t["choix"]] if t["choix"] is not None else "aucune"
    return (f'<a class="bandeau" href="#{t["id"]}">{pastille(t["couleur"], prop)}<b>{ok} contrôle{"s" if ok > 1 else ""} satisfait{"s" if ok > 1 else ""} sur {len(L)}</b><span>Décision proposée : {e(prop)} ›</span></a>'
            f'<div class="entete"><span>N°</span><span>État</span><span>Contrôle</span><span class="n">Valeur</span><span class="n">Seuil</span><i></i></div>{lignes}')


def page_d1(d: Donnees, q: dict) -> bytes:
    t, hab, s, col = d1(d), d.validation.get("habitudes") or {}, d.seuils("D1"), collecteurs(d)
    L = []
    for k, x in t["taux"].items():
        res, qua = s.get("reserve", {}).get(k, 1), s.get("quarantaine", {}).get(k, 1)
        lignes = "".join(f'<tr><td>{e(n)}</td><td class="n">{fr(nombre(v.get(k)) or 0)}</td><td class="n">{pc((nombre(v.get(k)) or 0) / max(nombre(v.get("evenements")) or nombre(v.get("lignes")) or 1, 1))}</td></tr>' for n, v in col.items())
        L.append({"id": f"Q-{len(L) + 1:02d}", "nom": DEFAUTS[k], "valeur": pc(x), "seuil": f"réserve dès {pc(res)}", "etat": "rouge" if x >= qua else "orange" if x >= res else "vert", "part": x / qua,
                  "echelle": f"{pc(x / qua, 0)} du seuil de quarantaine ({pc(qua)}) · habituel : {pc(nombre(hab.get(k)))}", "detail": f'<table><tr><th>Collecteur</th><th class="n">Événements touchés</th><th class="n">Part de ses événements</th></tr>{lignes}</table>'})
    cles = list(dict.fromkeys(k for v in col.values() for k in v))
    tete = "".join(f'<th class="n">{e(NOMS_DEFAUTS.get(k, k))}</th>' for k in cles)
    corps = "".join(f"<tr><td>{e(n)}</td>" + "".join(f'<td class="n">{fr(nombre(v.get(k)) or 0)}</td>' for k in cles) + "</tr>" for n, v in col.items())
    return gabarit("Qualité des journaux", f'{controles(L, t)}<h2 class="titre">Tous les défauts, par collecteur</h2><div class="cadre"><table><tr><th>Collecteur</th>{tete}</tr>{corps}</table></div>'
                   f'<p class="doux">Décision écrite par predict.py : {e(d.qualite.get("decision", "absente"))}. {e(d.qualite.get("motif", ""))}</p>{tableau(t, decisions(), "/d1")}', "/d1", [])


def page_d2(d: Donnees, q: dict) -> bytes:
    t, f1, s = d2(d), d.validation.get("f1_familles") or {}, d.seuils("D2")
    mini_ap, fact = nombre(s.get("ap_famille_min")) or 0, nombre(s.get("facteur_derive_famille")) or 1
    L = []
    for k, x in sorted(t["ap"].items(), key=lambda kv: kv[1]):
        part, hab = t["jour"].get(k, 0), nombre(t["usuel"].get(k))
        derive = bool(hab) and part >= fact * hab
        detail = (f'<table><tr><td>Précision moyenne en validation</td><td class="n"><b>{fr(x, 3)}</b></td></tr><tr><td>F1 : la famille est-elle bien nommée ?</td><td class="n"><b>{fr(nombre(f1.get(k)), 3)}</b></td></tr>'
                  f'<tr><td>Part des événements de ce fichier</td><td class="n"><b>{pc(part, 3)}</b></td></tr><tr><td>Part habituelle (validation)</td><td class="n"><b>{pc(hab, 3)}</b></td></tr></table>')
        detail += f'<p>{"Volume inhabituel : " + fr(part / hab, 1) + " fois l’habitude. Vérifier quelques alertes avant de conclure à une vague d’attaques." if derive else "Volume sous le seuil de dérive."}</p>'
        L.append({"id": f"M-{len(L) + 1:02d}", "nom": nom(k), "valeur": fr(x, 3), "seuil": f"minimum {fr(mini_ap, 2)}", "etat": "orange" if x < mini_ap or derive else "vert", "part": x, "echelle": f"Précision moyenne : {fr(x, 3)} sur 1", "detail": detail})
    return gabarit("Santé du modèle", f'{controles(L, t)}<p class="doux">Validation : {e(d.validation.get("periode_validation", "absente"))}, avec les étiquettes bruitées de l\'entraînement. Les attaques oubliées par l\'annotateur y comptent comme des erreurs du modèle.</p>'
                   f'{tableau(t, decisions(), "/d2")}', "/d2", [])


def page_d4(d: Donnees, q: dict) -> bytes:
    t, marge = d4(d), nombre(d.seuils("D4").get("marge_reserve")) or 1
    parts = {n: p for n, p, _ in t["jauges"]}
    quoi = {"Temps de prédiction": "Durée de predict.py sur test_public.parquet, explications et rapport qualité compris.", "Temps d'entraînement": "Durée de train.py sur les 21 jours.",
            "Mémoire maximale": "Pic de mémoire, entraînement et prédiction compris.", "Écart entre deux entraînements": "Différence de précision moyenne entre deux train.py lancés dans deux dossiers neufs.",
            "Écart validation temporelle / aléatoire": "Un grand écart révélerait une fuite : le modèle reconnaîtrait des morceaux de campagnes déjà vues.", "Campagnes vues en validation": "Campagnes ayant au moins un événement dans les 250 alertes de leur jour."}
    L = []
    for n, v, seuil in t["ind"]:
        p = parts.get(n)
        if n == "Campagnes vues en validation":
            r, rm = nombre(d.validation.get("rappel_campagnes_budget")), nombre(d.seuils("D4").get("rappel_campagnes_budget")) or 0
            etat, p, ech = ("gris" if r is None else "vert" if r >= rm else "rouge"), r or 0, f"{v} des campagnes"
        else:
            etat, ech = ("gris" if p is None else "rouge" if p > 1 else "orange" if p > marge else "vert"), "non mesuré" if p is None else f"{pc(p, 0)} de la limite"
        L.append({"id": f"P-{len(L) + 1:02d}", "nom": n, "valeur": v, "seuil": seuil, "etat": etat, "part": p or 0, "echelle": ech, "detail": f"<p>{e(quoi.get(n, ''))}</p>"})
    return gabarit("Mise en production", f'{controles(L, t)}<p class="doux">Mesures et limites lues dans rapport_validation.json.</p>{tableau(t, decisions(), "/d4")}', "/d4", [])


# --- alertes : liste, colonnes, export

def gravite(a: dict) -> tuple[str, str]:
    s = nombre(a.get("score")) or 0
    return ("Élevée", "#f0483e") if s >= .95 else ("Moyenne", "#f2a541") if s >= .75 else ("Modérée", "#e8dc6a")


def sphere() -> str:
    """Globe en fil de fer, dessiné par calcul."""
    o, R, inc = [], 120, .35
    def pt(la: float, lo: float) -> str:
        x, y, z = math.cos(la) * math.sin(lo), math.sin(la), math.cos(la) * math.cos(lo)
        return f"{150 + R * x:.1f} {150 - R * (y * math.cos(inc) - z * math.sin(inc)):.1f}"
    for i in range(-5, 6):
        o.append("M" + "L".join(pt(i * math.pi / 12, k * math.pi / 18) for k in range(-18, 19)))
    for i in range(18):
        o.append("M" + "L".join(pt(k * math.pi / 24, i * math.pi / 9 + k * .06) for k in range(-12, 13)))
    return f'<svg class="sphere" viewBox="0 0 300 300" aria-hidden="true"><path d="{"".join(o)}" fill="none" stroke="#f2702c" stroke-width=".7" opacity=".75"/></svg>'


def filtrer(d: Donnees, q: dict) -> tuple[list[dict], dict, dict]:
    faites = {x.get("event_id"): x for x in decisions()}
    f = {"famille": q.get("famille", "") if q.get("famille") in FAMILLES else "", "jour": q.get("jour", "") if q.get("jour") in d.jours else "",
         "etat": q.get("etat") if q.get("etat") in (*ETATS, "toutes") else "attente"}
    etat = lambda a: faites[a["event_id"]].get("decision") if a["event_id"] in faites else "attente"
    L = [a for a in d.alertes if (not f["famille"] or a["_fam"] == f["famille"]) and (not f["jour"] or a["_jour"] == f["jour"])]
    for a in L:
        a["_etat"] = etat(a)
    L.sort(key=lambda a: (a["_rang"], a["_jour"]))
    return L, f, faites


def exporter(d: Donnees, q: dict) -> bytes:
    L, f, faites = filtrer(d, q)
    s = io.StringIO()
    w = csv.writer(s, delimiter=";")
    w.writerow(["event_id", "timestamp_utc", "rang_du_jour", "famille", "score", "action_proposee", "facteur_1", "facteur_2", "facteur_3", "etat", "motif", "auteur"])
    sur = lambda v: "'" + str(v) if str(v)[:1] in "=+-@\t\r" else str(v)      # un tableur ne doit pas exécuter un motif saisi
    for a in L:
        if f["etat"] in ("toutes", a["_etat"]):
            x = faites.get(a["event_id"], {})
            fac = [str(z.get("phrase", "")) for z in a.get("facteurs") or [] if isinstance(z, dict)][:3]
            w.writerow([sur(v) for v in [a["event_id"], a.get("timestamp"), a["_rang"], a["_fam"], a.get("score"), a.get("action_proposee"), *fac, *[""] * (3 - len(fac)), a["_etat"], x.get("motif", ""), x.get("auteur", "")]])
    return s.getvalue().encode("utf-8-sig")


def page_alertes(d: Donnees, q: dict) -> bytes:
    journal = decisions()
    tous, f, faites = filtrer(d, q)
    colonnes = q.get("vue") == "colonnes"
    lien = lambda **k: "/alertes?" + e(urlencode({**f, "vue": "colonnes" if colonnes else "liste", **k}))
    outils = (f'<div class="bascule"><a href="{lien(vue="liste")}" aria-label="Vue en liste"{"" if colonnes else " aria-current=true"}>{icone("liste")}</a><a href="{lien(vue="colonnes")}" aria-label="Vue en colonnes"{" aria-current=true" if colonnes else ""}>{icone("tuiles")}</a></div>'
              f'<a class="btn" href="/export.csv?{e(urlencode(f | ({"etat": "toutes"} if colonnes else {})))}">Exporter ↓</a>')
    puces = "".join(f'<span class="puce">{n} est <b>{e(v)}</b><a href="{lien(**{k: ""})}" aria-label="Retirer ce filtre">×</a></span>' for k, n, v in
                    (("famille", "Famille", nom(f["famille"]) if f["famille"] else ""), ("jour", "Jour", f["jour"])) if v)
    menus = [("famille", "Famille", [("", "Toutes les familles")] + list(FAMILLES.items())), ("jour", "Jour", [("", "Tous les jours")] + [(j, j) for j in d.jours])]
    if not colonnes:
        menus.insert(0, ("etat", "État", [(k, v[0]) for k, v in ETATS.items()] + [("toutes", "Toutes")]))
    sel = "".join(f'<select name="{k}" data-auto aria-label="{n}">{options(o, f[k])}</select>' for k, n, o in menus)
    filtres = f'<form class="filtres"><input type="hidden" name="vue" value="{"colonnes" if colonnes else "liste"}">{sel}<noscript><button>Filtrer</button></noscript>{puces}</form>'
    L = tous if colonnes else [a for a in tous if f["etat"] in ("toutes", a["_etat"])]
    date = lambda a: f"{a['_t']:%Y-%m-%d %H:%M}" if a["_t"] else "sans date"
    if not L:
        corps = f'<div class="vide">{sphere()}<h2>Aucune alerte ne correspond à ces filtres</h2><a class="btn fort" href="/alertes?etat=toutes">Voir toutes les alertes</a></div>'
    elif colonnes:
        corps = ""
        for k, (n, c) in ETATS.items():
            M = [a for a in L if a["_etat"] == k]
            cartes = "".join(f'<a class="fiche" href="{e(lien_alerte(a))}"><span><i class="car" style="background:{gravite(a)[1]}" title="Gravité : {gravite(a)[0]}"></i>{e(nom(a["_fam"]))}</span><small>rang {a["_rang"]} · score {fr(nombre(a.get("score")), 2)}</small>'
                             f'<span class="pied">{date(a)}{avatar(str(faites[a["event_id"]].get("auteur"))) if a["event_id"] in faites else ""}</span></a>' for a in M[:12])
            reste = f'<a class="suite" href="/alertes?{e(urlencode(f | {"etat": k}))}">Voir les {fr(len(M))} alertes</a>' if len(M) > 12 else ""
            corps += f'<section><h2>{pastille(c, n)}{n} <small>({fr(len(M))})</small></h2>{cartes}{reste}</section>'
        corps = f'<div class="colonnes">{corps}</div>'
    else:
        pages = max(1, math.ceil(len(L) / PAGE))
        p = min(max(int(q["page"]), 1) if q.get("page", "").isdecimal() else 1, pages)
        lignes = ""
        for a in L[(p - 1) * PAGE:p * PAGE]:
            g, c = gravite(a)
            x, (n, ce) = faites.get(a["event_id"]), ETATS.get(a["_etat"], ETATS["attente"])
            fac = "".join(f'<li title="{e(z.get("phrase", ""))}">{e(str(z.get("phrase", "")).split(" (habituel")[0])}</li>' for z in a.get("facteurs") or [] if isinstance(z, dict))
            lignes += (f'<tr><td class="n">{a["_rang"]}</td><td class="nw"><i class="car" style="background:{c}"></i>{g}</td><td><a href="{e(lien_alerte(a))}"><b>{e(nom(a["_fam"]))}</b></a></td><td><ul class="fac">{fac}</ul></td><td class="n">{fr(nombre(a.get("score")), 3)}</td>'
                       f'<td>{e(action(a))}</td><td class="nw">{pastille(ce, n)} {etat_un(a["_etat"])}</td><td>{avatar(str(x.get("auteur"))) if x else "–"}</td><td class="nw">{date(a)}</td><td><a class="btn" href="{e(lien_alerte(a))}" aria-label="Ouvrir et décider" title="Ouvrir et décider">↗</a></td></tr>')
        nav = f'<p class="nav">{f"<a class=btn href={chr(34)}{lien(page=p - 1)}{chr(34)}>← Précédente</a>" if p > 1 else ""}<span>Page {p} sur {pages} · {fr(len(L))} alerte{"s" if len(L) > 1 else ""}</span>{f"<a class=btn href={chr(34)}{lien(page=p + 1)}{chr(34)}>Suivante →</a>" if p < pages else ""}</p>'
        corps = (f'<div class="defile"><table class="liste"><tr><th class="n">Rang</th><th>Gravité</th><th>Famille</th><th>Pourquoi : 3 facteurs</th><th class="n">Score</th><th>Action proposée</th><th>État</th><th>Analyste</th><th>Date (UTC)</th><th></th></tr>{lignes}</table></div>{nav}'
                 '<p class="doux">Rang : ordre de priorité du jour. Gravité : élevée dès 0,95 de score, moyenne dès 0,75.</p>')
    return gabarit("Alertes à traiter", f'{filtres}{corps}<br>{tableau(d3(d, journal), journal, "/alertes")}', "/alertes", [], outils)


# --- détail d'une alerte

VARIABLES = {"echecs_ssh": "Échecs SSH", "echecs_login": "Échecs de connexion web", "erreurs4xx": "Erreurs 4xx", "routes_rares": "Pages rares", "injections": "Injections", "sensibles": "Données clients", "octets": "Volume envoyé",
             "serveurs_ssh": "Serveurs contactés", "comptes": "Comptes utilisés", "adresses": "Adresses du compte", "routes": "Pages demandées", "hote": "Serveur visé", "rafale": "Rafale de requêtes", "route": "Page demandée", "site": "Trafic du site",
             "param": "Paramètres", "client": "Logiciel client", "ssh": "Méthode SSH", "lignes": "Lignes renvoyées", "duree": "Durée", "statut": "Code HTTP", "erreur": "Erreur de base", "n_": "Activité"}


def sujet(variable: str) -> str:
    """Regroupe les variables du modèle en une douzaine de sujets lisibles."""
    v = variable.removeprefix("ip_").removeprefix("user_")
    return next((n for k, n in VARIABLES.items() if v.startswith(k)), "Autre")


def radar(ici: Counter, tout: Counter, n_ici: int, n_tout: int) -> str:
    """Part des alertes qui citent chaque sujet : cette attaque comparée à toutes les alertes."""
    axes = [k for k, _ in ici.most_common(6)]
    axes += [k for k, _ in tout.most_common() if k not in axes][:max(0, 6 - len(axes))]
    if len(axes) < 3:
        return '<p class="doux">Pas assez de facteurs pour un profil.</p>'
    cx, cy, R, m = 230, 160, 108, len(axes)
    P = lambda i, r: (cx + r * math.sin(2 * math.pi * i / m), cy - r * math.cos(2 * math.pi * i / m))
    poly = lambda rs: " ".join("{:.1f},{:.1f}".format(*P(i, r)) for i, r in enumerate(rs))
    grille = "".join(f'<polygon points="{poly([R * k / 4] * m)}"/>' for k in range(1, 5)) + "".join('<line x1="{}" y1="{}" x2="{:.1f}" y2="{:.1f}"/>'.format(cx, cy, *P(i, R)) for i in range(m))
    a, b = [ici[k] / max(n_ici, 1) for k in axes], [tout[k] / max(n_tout, 1) for k in axes]
    lab = ""
    for i, k in enumerate(axes):
        x, y = P(i, R + 16)
        lab += f'<text x="{x:.1f}" y="{y + 4:.1f}" font-size="12" text-anchor="{"middle" if abs(x - cx) < 12 else "start" if x > cx else "end"}" style="fill:#f3efec" data-info="{e(f"{k} : cité par {pc(a[i], 0)} des alertes de cette attaque, {pc(b[i], 0)} de toutes les alertes")}">{e(k)}</text>'
    return (f'<svg viewBox="0 0 460 320" width="100%" style="max-width:540px;display:block;margin:auto" role="img" aria-label="{e("; ".join(f"{k} {pc(a[i], 0)} contre {pc(b[i], 0)}" for i, k in enumerate(axes)))}"><g fill="none" stroke="rgba(255,255,255,.2)">{grille}</g>'
            f'<polygon points="{poly([R * min(v, 1) for v in b])}" fill="#3987e5" fill-opacity=".2" stroke="#3987e5" stroke-width="1.500"/><polygon points="{poly([R * min(v, 1) for v in a])}" fill="#f2552c" fill-opacity=".38" stroke="#f2552c" stroke-width="2"/>{lab}</svg>')


def horloge(alertes: list[dict]) -> str:
    """Horloge de 24 h : un secteur par heure, l'aire suit le nombre d'alertes de l'attaque."""
    c = Counter(a["_t"].hour for a in alertes if a["_t"])
    m, cx, R, o = max(c.values(), default=1), 140, 104, ""
    P = lambda h, r: (cx + r * math.sin(math.pi * h / 12), cx - r * math.cos(math.pi * h / 12))
    for k in range(1, 5):
        o += f'<circle cx="{cx}" cy="{cx}" r="{R * k / 4}" fill="none" stroke="rgba(255,255,255,.22)"/>'
    for h in range(0, 24, 3):
        (x, y), (tx, ty) = P(h, R), P(h, R + 16)
        o += f'<line x1="{cx}" y1="{cx}" x2="{x:.1f}" y2="{y:.1f}" stroke="rgba(255,255,255,.22)"/><text x="{tx:.1f}" y="{ty + 4:.1f}" text-anchor="middle" font-size="11">{h:02d} h</text>'
    for h, n in c.items():
        r = R * math.sqrt(n / m)
        (x1, y1), (x2, y2) = P(h, r), P(h + 1, r)
        info = f"{n} alerte{'s' if n > 1 else ''} entre {h:02d} h et {h + 1:02d} h UTC"
        o += f'<path data-info="{info}" d="M{cx} {cx}L{x1:.1f} {y1:.1f}A{r:.1f} {r:.1f} 0 0 1 {x2:.1f} {y2:.1f}Z" fill="#f2552c" fill-opacity=".6" stroke="#f2552c"/>'
    return f'<svg viewBox="0 0 280 280" width="100%" style="max-width:300px;display:block;margin:auto" role="img" aria-label="Alertes de cette attaque par heure de la journée, UTC">{o}</svg>'


def page_alerte(d: Donnees, q: dict) -> bytes | None:
    a = d.par_id.get(q.get("id", ""))
    if a is None:
        return None
    journal = decisions()
    faites = {x.get("event_id"): x for x in journal}
    hist = [x for x in journal if x.get("event_id") == a["event_id"]]
    der = hist[-1] if hist else None
    k_etat = der.get("decision") if der else "attente"
    n_etat, c_etat = etat_un(k_etat), ETATS.get(k_etat, ETATS["attente"])[1]
    g = next((g for g in d.groupes if any(x is a for x in g["alertes"])), {"alertes": [a]})
    G = sorted(g["alertes"], key=lambda x: (x["_jour"], x["_rang"]))
    sujets = lambda L: Counter(s for x in L for s in {sujet(str(z.get("variable"))) for z in x.get("facteurs") or [] if isinstance(z, dict)})
    grav, cg = gravite(a)
    fac = "".join(f'<li><b>{e(z.get("phrase", ""))}</b><small>variable {e(z.get("variable"))} · valeur {e(z.get("valeur"))} · habituel {e(z.get("habituel"))}</small></li>' for z in a.get("facteurs") or [] if isinstance(z, dict))
    meta = "".join(f"<div><small>{n}</small><span>{v}</span></div>" for n, v in (("Analyste", avatar(str(der.get("auteur"))) + " " + e(der.get("auteur")) if der else "Non attribuée"), ("Date (UTC)", f"{a['_t']:%Y-%m-%d %H:%M:%S}" if a["_t"] else "sans date"),
                                                                              ("Rang du jour", str(a["_rang"])), ("Dernière décision", e(date_lisible(der.get("quand_utc"))) if der else "aucune")))
    infos = "".join(f"<tr><td class=doux>{n}</td><td class=n>{v}</td></tr>" for n, v in (("Famille", e(nom(a["_fam"]))), ("Score", fr(nombre(a.get("score")), 3)), ("Gravité", f'<i class="car" style="background:{cg}"></i>{grav}'), ("État", n_etat),
                                                                                ("Alertes de la même attaque", fr(len(G))), ("Événement", f'<span class="code">{e(a["event_id"])}</span>')))
    lies = "".join(f'<tr><td class="n">{x["_rang"]}</td><td class="nw">{f"{x["_t"]:%d/%m %H:%M:%S}" if x["_t"] else "sans date"}</td><td class="n">{fr(nombre(x.get("score")), 3)}</td><td>{etat_un(faites[x["event_id"]].get("decision") if x["event_id"] in faites else "attente")}</td>'
                   f'<td><a href="{e(lien_alerte(x))}">Ouvrir ↗</a></td></tr>' for x in G[:8])
    decidees = "".join(f'<p><b>{e(CHOIX.get(x.get("decision"), x.get("decision")))}</b><br>{e(x.get("motif"))}<br><small>{e(x.get("auteur"))}, {e(date_lisible(x.get("quand_utc")))} UTC</small></p>' for x in reversed(hist))
    decidees = f'<section class="bloc2"><h2>Décisions enregistrées</h2>{decidees}</section>' if decidees else ""
    corps = (f'<section class="dossier"><h2>Alerte {e(a["event_id"][:9])}</h2><div class="meta">{meta}</div><div class="ong"><span class="btn actif">{e(nom(a["_fam"]))}</span></div><div class="etiq"><span class="btn">{pastille(c_etat, n_etat)} {n_etat}</span><span class="btn"><i class="car" style="background:{cg}"></i>{grav}</span></div></section>'
             f'<div class="detail"><div><section class="bloc2"><h2>Informations</h2><table class="nu">{infos}</table></section><section class="bloc2"><h2>Heures de l\'attaque</h2>{horloge(G)}</section>{decidees}</div>'
             f'<div><section class="bloc2 vif"><h2>Pourquoi cette alerte ?</h2><ol class="raisons">{fac}</ol><div class="options"><span class="choisi orange">Action proposée : {e(action(a))}</span></div><p class="pourquoi">{e(a.get("pourquoi"))}</p>{formulaire(str(a["event_id"]), str(a.get("action_proposee")), CHOIX, lien_alerte(a))}</section>'
             f'<section class="bloc2"><div class="tete"><h2>Profil de l\'attaque</h2><span class="legende"><i style="background:#f2552c"></i>Cette attaque <i style="background:#3987e5"></i>Toutes les alertes</span></div>{radar(sujets(G), sujets(d.alertes), len(G), len(d.alertes))}<p class="doux">Part des alertes qui citent chaque sujet parmi leurs 3 facteurs.</p></section>'
             f'<section class="bloc2"><h2>Alertes de la même attaque présumée</h2><table><tr><th class="n">Rang</th><th>Date (UTC)</th><th class="n">Score</th><th>État</th><th></th></tr>{lies}</table>{f"<p class=doux>8 premières sur {len(G)}.</p>" if len(G) > 8 else ""}</section>'
             "</div></div>")
    return gabarit("Détail de l'alerte", corps, "/alertes", [("Alertes à traiter", "/alertes")], '<a class="btn" href="/alertes">← Retour à la file</a>')


def page_journal(d: Donnees, q: dict) -> bytes:
    j = decisions()
    r = rupture(j)
    lib = CHOIX | CHOIX_TABLEAU
    if r is None:
        etat = f'<div class="bandeau">{pastille("vert", "Chaîne intacte")}<b>Chaîne intacte : {len(j)} décision(s)</b><span>Chaque ligne porte l\'empreinte SHA-256 de la précédente</span></div>'
    else:
        etat = f'<div class="bandeau">{pastille("rouge", "Chaîne rompue")}<b>Chaîne rompue à la ligne {r}</b><span>Le fichier a été modifié hors de la console</span></div>'
    lignes = "".join(f'<tr><td class="nw">{e(date_lisible(x.get("quand_utc")))}</td><td class="code">{e(x.get("event_id"))}</td><td><b>{e(lib.get(x.get("decision"), x.get("decision")))}</b></td><td>{e(x.get("proposition"))}</td><td>{e(x.get("motif"))}</td>'
                     f'<td class="nw">{avatar(str(x.get("auteur")))} {e(x.get("auteur"))}</td><td class="code">{e(str(x.get("empreinte", ""))[:12])}</td></tr>' for x in reversed(j)) or '<tr><td colspan="7">Aucune décision enregistrée.</td></tr>'
    return gabarit("Journal des décisions", f'{etat}<div class="defile"><table class="liste"><tr><th>Quand (UTC)</th><th>Objet</th><th>Décision</th><th>Proposition</th><th>Motif</th><th>Auteur</th><th>Empreinte</th></tr>{lignes}</table></div><p class="doux">On ne peut qu\'ajouter une ligne.</p>', "/journal", [])


# ------------------------------------------------------------------------------------------------ serveur

PAGES = {"/": accueil, "/d1": page_d1, "/d2": page_d2, "/d3": page_alertes, "/d4": page_d4, "/alertes": page_alertes, "/alerte": page_alerte, "/journal": page_journal}


class Serveur(BaseHTTPRequestHandler):
    donnees: Donnees

    def envoyer(self, corps: bytes, code: int = 200, ctype: str = "text/html; charset=utf-8", fichier: str = "") -> None:
        self.send_response(code)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(corps))), ("X-Content-Type-Options", "nosniff"),
                     ("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'")):
            self.send_header(k, v)
        if fichier:
            self.send_header("Content-Disposition", f'attachment; filename="{fichier}"')
        self.end_headers()
        self.wfile.write(corps)

    def aller(self, ou: str) -> None:
        self.send_response(303)
        self.send_header("Location", ou)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        url, d = urlparse(self.path), self.donnees
        if url.path in PAGES:
            corps = PAGES[url.path](d, {k: v[0] for k, v in parse_qs(url.query).items()})
            if corps:
                self.envoyer(corps)
            else:
                self.envoyer(gabarit("Introuvable", "<h1>Alerte introuvable</h1><p>Elle n'est pas dans alertes.jsonl.</p>"), 404)
        elif url.path.startswith("/static/") and url.path[8:] in STATIQUES:
            self.envoyer((Path(__file__).parent / "static" / url.path[8:]).read_bytes(), ctype=STATIQUES[url.path[8:]])
        elif url.path == "/export.csv":
            self.envoyer(exporter(d, {k: v[0] for k, v in parse_qs(url.query).items()}), ctype="text/csv; charset=utf-8", fichier="alertes.csv")
        elif url.path == "/recharger":
            d.recharger()
            self.aller("/")
        elif url.path == "/sante":
            self.envoyer(json.dumps({"ok": True, "evenements": d.evenements, "alertes": len(d.alertes)}).encode(), ctype="application/json")
        else:
            self.envoyer(gabarit("Introuvable", "<h1>Page inconnue</h1>"), 404)

    def do_POST(self) -> None:  # noqa: N802
        origine = self.headers.get("Origin")
        if urlparse(self.path).path != "/decision" or (origine and urlparse(origine).netloc != self.headers.get("Host")):
            self.envoyer(gabarit("Refusé", "<h1>Requête refusée</h1>"), 403)
            return
        taille = self.headers.get("Content-Length", "0")
        brut = self.rfile.read(min(int(taille) if taille.isdecimal() else 0, 10_000)).decode("utf-8", "replace")
        c = {k: v[0].strip()[:500] for k, v in parse_qs(brut).items()}
        objet = c.get("event_id", "")
        permis = CHOIX_TABLEAU if objet in {"D1", "D2", "D3", "D4"} else CHOIX if objet in self.donnees.par_id else {}
        if c.get("decision") not in permis or not c.get("motif") or not c.get("auteur"):
            self.envoyer(gabarit("Décision refusée", "<h1>Décision non enregistrée</h1><p>Choisissez une décision, puis indiquez un motif et votre nom.</p>"), 400)
            return
        enregistrer({k: c.get(k, "") for k in ("event_id", "decision", "proposition", "motif", "auteur")})
        r = c.get("retour", "/")
        self.aller(r if r.startswith("/") and not r.startswith("//") and "\\" not in r and r.isprintable() else "/")

    def log_message(self, *a: object) -> None:
        pass


def main() -> None:
    Serveur.donnees = Donnees()
    print(f"Console prête sur le port {PORT} : {Serveur.donnees.evenements} événements, {len(Serveur.donnees.alertes)} alertes", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Serveur).serve_forever()


if __name__ == "__main__":
    main()
