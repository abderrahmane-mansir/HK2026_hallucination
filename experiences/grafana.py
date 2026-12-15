"""Écrit dashboard/db/init/01-charger.sh (chargement + règles D1 à D4 en SQL) et le tableau Grafana. Mêmes règles et seuils que la console."""
import json
from pathlib import Path

D = Path(__file__).resolve().parents[1] / "HK2026_PHASE2_hallucination/dashboard"
K = Path(__file__).resolve().parents[1] / "KIT/dashboard_template/db/init/01-charger.sh"

REGLES = r"""
# ---------------------------------------------------------------------------------------------
# Règles de décision : mêmes calculs et mêmes seuils (rapport_validation.json) que la console.
# ---------------------------------------------------------------------------------------------
$P <<'SQL'
CREATE TABLE parts AS SELECT family AS famille, count(*)::float AS n, count(*)::float / sum(count(*)) OVER () AS part FROM predictions GROUP BY family;
CREATE FUNCTION nom(f text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT coalesce(('{"brute_force":"Force brute SSH","credential_stuffing":"Identifiants volés","web_scan":"Scan web","sqli":"Injection SQL","ddos":"Déni de service","exfiltration":"Exfiltration","lateral_movement":"Mouvement latéral","unknown":"Comportement inconnu","horodatages_irrecuperables":"Dates perdues","ip_invalides":"Adresses IP invalides","octets_invalides":"Tailles de réponse invalides"}'::jsonb)->>f, f) $$;
CREATE FUNCTION pc(x float, d int DEFAULT 2) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT coalesce(replace(round((100*x)::numeric, d)::text, '.', ',') || ' %', 'non mesuré') $$;
CREATE FUNCTION fr(x float, d int DEFAULT 0) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT coalesce(replace(round(x::numeric, d)::text, '.', ','), 'non mesuré') $$;

-- D1 : taux de chaque défaut, comparé aux seuils et à l'habitude
CREATE VIEW d1_ind AS
SELECT k AS defaut, num_sur(q.doc->k) / nullif(coalesce(CASE WHEN k = 'octets_invalides' THEN num_sur(q.doc->'evenements_http') END, num_sur(q.doc->'evenements_uniques')), 0) AS taux,
       num_sur(v.doc->'habitudes'->k) AS habituel, num_sur(v.doc->'seuils_decision'->'D1'->'reserve'->k) AS reserve, num_sur(v.doc->'seuils_decision'->'D1'->'quarantaine'->k) AS quarantaine
FROM qualite q, validation v, unnest(ARRAY['horodatages_irrecuperables', 'ip_invalides', 'octets_invalides']) k;
CREATE VIEW d1 AS
SELECT CASE WHEN bool_or(taux >= quarantaine) THEN 'METTRE EN QUARANTAINE' WHEN bool_or(taux >= reserve) THEN 'EXPLOITER AVEC RÉSERVE' WHEN count(taux) > 0 AND count(reserve) > 0 THEN 'EXPLOITER' ELSE 'DONNÉES ABSENTES' END AS decision,
       (SELECT nom(defaut) || ' : ' || pc(taux) || ' (réserve dès ' || pc(reserve) || ', quarantaine dès ' || pc(quarantaine) || ')' FROM d1_ind WHERE taux IS NOT NULL ORDER BY taux / quarantaine DESC LIMIT 1) AS pourquoi
FROM d1_ind;

-- D2 : précision en validation et volumes du fichier comparés à l'habitude
CREATE VIEW d2_ind AS
SELECT k AS famille, num_sur(v.doc->'ap_par_famille'->k) AS ap, num_sur(v.doc->'f1_familles'->k) AS f1, coalesce(p.part, 0) AS part, num_sur(v.doc->'habitudes'->'part_par_famille'->k) AS habituel
FROM validation v, unnest(ARRAY['brute_force','credential_stuffing','web_scan','sqli','ddos','exfiltration','lateral_movement','unknown']) k LEFT JOIN parts p ON p.famille = k;
CREATE VIEW d2 AS
WITH s AS (SELECT doc->'seuils_decision'->'D2' AS s, num_sur(doc->'habitudes'->'part_attaques') AS usuel FROM validation),
     m AS (SELECT avg(ap) AS map, sum(part) AS total FROM d2_ind),
     f AS (SELECT * FROM d2_ind, s WHERE ap < num_sur(s->'ap_famille_min') ORDER BY ap LIMIT 1),
     g AS (SELECT * FROM d2_ind, s WHERE habituel > 0 AND part >= num_sur(s->'facteur_derive_famille') * habituel ORDER BY part / habituel DESC LIMIT 1)
SELECT m.map, m.total, s.usuel,
  CASE WHEN m.map IS NULL OR NOT EXISTS (SELECT 1 FROM predictions) THEN 'DONNÉES ABSENTES'
       WHEN m.map < num_sur(s->'map_min') OR m.total >= num_sur(s->'facteur_derive_total') * s.usuel THEN 'NE PAS UTILISER SEUL'
       WHEN EXISTS (SELECT 1 FROM f) OR EXISTS (SELECT 1 FROM g) THEN 'EN SERVICE SOUS SURVEILLANCE' ELSE 'EN SERVICE' END AS decision,
  coalesce(nullif(concat_ws(' ; ', CASE WHEN m.total >= num_sur(s->'facteur_derive_total') * s.usuel THEN pc(m.total) || ' des événements classés « attaque », au lieu de ' || pc(s.usuel) END,
       CASE WHEN m.map < num_sur(s->'map_min') THEN 'précision moyenne ' || fr(m.map, 3) || ' sous le minimum' END,
       (SELECT nom(famille) || ' : précision ' || fr(ap, 3) || ' en validation (minimum ' || fr(num_sur(s.s->'ap_famille_min'), 2) || ')' FROM f),
       (SELECT nom(famille) || ' : ' || pc(part) || ' des événements, ' || fr(part / habituel) || ' fois l''habitude' FROM g)), ''), 'Précisions au-dessus du minimum et volumes habituels') AS pourquoi
FROM m, s;

-- D3 : file du budget
CREATE VIEW d3 AS
SELECT count(*) AS alertes, count(*) FILTER (WHERE famille = 'unknown') AS inconnues, count(DISTINCT (ts AT TIME ZONE 'UTC')::date) AS jours,
  CASE WHEN count(*) = 0 THEN 'DONNÉES ABSENTES' WHEN count(*) FILTER (WHERE famille = 'unknown') > 0 THEN 'EXAMINER L''INCONNU D''ABORD' ELSE 'TRAITER PAR PRIORITÉ' END AS decision,
  CASE WHEN count(*) FILTER (WHERE famille = 'unknown') > 0 THEN count(*) FILTER (WHERE famille = 'unknown') || ' alertes ne ressemblent à aucune attaque connue : jugement humain d''abord' ELSE count(*) || ' alertes, toutes de famille connue' END AS pourquoi
FROM alertes;
CREATE VIEW groupes AS   -- attaques présumées : même famille, moins de N heures d'écart
SELECT famille, g, min(ts) AS debut, max(ts) AS fin, count(*) AS n FROM (
  SELECT famille, ts, sum(nouveau) OVER (PARTITION BY famille ORDER BY ts, event_id) AS g FROM (
    SELECT famille, ts, event_id, CASE WHEN ts - lag(ts) OVER (PARTITION BY famille ORDER BY ts, event_id) <= make_interval(secs => 3600 * coalesce((SELECT num_sur(doc->'seuils_decision'->'D3'->'ecart_groupe_h') FROM validation), 3)) THEN 0 ELSE 1 END AS nouveau
    FROM alertes WHERE ts IS NOT NULL) a) b GROUP BY famille, g;

-- D4 : mesures de mise en production comparées à leurs limites
CREATE VIEW d4_ind AS
SELECT libelle, valeur, limite, unite, dec, valeur / nullif(limite, 0) AS part FROM (
  SELECT libelle, CASE WHEN k = 'ecart_temporel_aleatoire' THEN abs(num_sur(doc->k->'aleatoire') - num_sur(doc->k->'temporel')) ELSE num_sur(doc->k) END AS valeur, num_sur(doc->'seuils_decision'->'D4'->k) AS limite, unite, dec
  FROM validation, (VALUES ('temps_predict_s', 'Temps de prédiction', ' s', 0), ('temps_train_s', 'Temps d''entraînement', ' s', 0), ('memoire_max_mo', 'Mémoire maximale', ' Mo', 0),
    ('reproductibilite_ecart_map', 'Écart entre deux entraînements', '', 4), ('ecart_temporel_aleatoire', 'Écart temporel / aléatoire', '', 3)) x(k, libelle, unite, dec)) y;
CREATE VIEW d4 AS
WITH r AS (SELECT num_sur(doc->'rappel_campagnes_budget') AS r, num_sur(doc->'seuils_decision'->'D4'->'rappel_campagnes_budget') AS rm, coalesce(num_sur(doc->'seuils_decision'->'D4'->'marge_reserve'), 1) AS marge FROM validation)
SELECT CASE WHEN EXISTS (SELECT 1 FROM d4_ind WHERE part > 1) OR r < rm THEN 'NE PAS DÉPLOYER' WHEN EXISTS (SELECT 1 FROM d4_ind WHERE part IS NULL OR part > marge) OR r IS NULL THEN 'DÉPLOYER AVEC RÉSERVES' ELSE 'DÉPLOYER' END AS decision,
  CASE WHEN r < rm THEN 'Campagnes vues : ' || pc(r, 0) || ' (minimum ' || pc(rm, 0) || ')'
       WHEN EXISTS (SELECT 1 FROM d4_ind WHERE part IS NULL) AND NOT EXISTS (SELECT 1 FROM d4_ind WHERE part > 1) THEN 'Non mesuré : ' || (SELECT string_agg(lower(libelle), ', ') FROM d4_ind WHERE part IS NULL)
       ELSE (SELECT 'Mesure la plus proche de sa limite : ' || lower(libelle) || ', ' || fr(valeur, dec) || unite || ' sur ' || fr(limite, dec) || unite FROM d4_ind ORDER BY part DESC NULLS LAST LIMIT 1) END AS pourquoi FROM r;
SQL

"""
sh = K.read_text(encoding="utf-8")
assert sh.count('touch "$PGDATA/.hk_charge"') == 1
(D / "db/init/01-charger.sh").write_text(sh.replace('touch "$PGDATA/.hk_charge"', REGLES.lstrip("\n") + 'touch "$PGDATA/.hk_charge"'), encoding="utf-8", newline="\n")

DS = {"type": "grafana-postgresql-datasource", "uid": "hk-sentinelle"}
OR, BL, VE, AM, RO, GR = "#f2552c", "#3987e5", "#1fa75c", "#f2a541", "#f0483e", "#8a837e"
P, pid = [], 0


def pan(type_, titre, x, y, w, h, sql, options, defaults=None, desc=None, fmt="table", overrides=None):
    global pid
    pid += 1
    P.append({"id": pid, "type": type_, "title": titre, "gridPos": {"h": h, "w": w, "x": x, "y": y}, "datasource": DS, **({"description": desc} if desc else {}),
              "targets": [{"refId": "A", "format": fmt, "rawQuery": True, "editorMode": "code", "datasource": DS, "rawSql": sql}], "options": options,
              "fieldConfig": {"defaults": defaults or {}, "overrides": overrides or []}})


def rangee(titre, y):
    global pid
    pid += 1
    P.append({"id": pid, "type": "row", "title": titre, "collapsed": False, "gridPos": {"h": 1, "w": 24, "x": 0, "y": y}, "panels": []})


def decision(n, y, couleurs):
    carte = {k: {"color": c, "index": i} for i, (k, c) in enumerate({**couleurs, "DONNÉES ABSENTES": GR}.items())}
    pan("stat", "Décision proposée", 0, y, 8, 4, f"SELECT decision AS \"Décision\" FROM {n}", {"colorMode": "background_solid", "graphMode": "none", "textMode": "value", "justifyMode": "center", "reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": "/.*/"}},
        {"noValue": "Données absentes", "mappings": [{"type": "value", "options": carte}]})
    pan("stat", "Pourquoi", 8, y, 16, 4, f"SELECT pourquoi AS \"Pourquoi\" FROM {n}", {"colorMode": "none", "graphMode": "none", "textMode": "value", "justifyMode": "auto", "text": {"valueSize": 18}, "reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": "/.*/"}}, {"noValue": "Données absentes"})


def larg(**k):
    return [{"matcher": {"id": "byName", "options": n.replace("_", " ")}, "properties": [{"id": "custom.width", "value": w}]} for n, w in k.items()]


def table(titre, x, y, w, h, sql, **k):
    pan("table", titre, x, y, w, h, sql, {"showHeader": True, "cellHeight": "sm"}, {"custom": {"align": "auto"}}, **k)


BARRES = {"orientation": "horizontal", "displayMode": "basic", "showUnfilled": True, "valueMode": "text", "reduceOptions": {"values": True, "calcs": [], "fields": ""}}
fixe = lambda c: {"mode": "fixed", "fixedColor": c}
temps = lambda: {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True}, "tooltip": {"mode": "multi", "sort": "desc"}}
ts_def = {"custom": {"drawStyle": "bars", "fillOpacity": 85, "lineWidth": 0, "barAlignment": 0, "stacking": {"mode": "normal", "group": "A"}, "axisLabel": "alertes par heure"}, "min": 0, "decimals": 0}

rangee("D1 · Qualité des journaux : peut-on exploiter les journaux reçus ?", 0)
decision("d1", 1, {"EXPLOITER": VE, "EXPLOITER AVEC RÉSERVE": AM, "METTRE EN QUARANTAINE": RO})
table("Défauts mesurés", 0, 5, 12, 7, """SELECT nom(defaut) AS "Défaut", pc(taux) AS "Ce fichier", pc(habituel) AS "Habituel", pc(reserve) AS "Réserve dès", pc(quarantaine) AS "Quarantaine dès" FROM d1_ind
UNION ALL SELECT 'Doublons supprimés', pc(num_sur(q.doc->'doublons_supprimes') / nullif(num_sur(q.doc->'lignes_lues'), 0)), pc(num_sur(v.doc->'habitudes'->'doublons')), '—', '—' FROM qualite q, validation v""", overrides=larg(Défaut=210, Ce_fichier=90, Habituel=90, Réserve_dès=110))
table("Défauts par collecteur", 12, 5, 12, 7, """SELECT key AS "Collecteur", num_sur(value->'lignes') AS "Lignes", num_sur(value->'horodatages_irrecuperables') AS "Dates perdues", num_sur(value->'ip_invalides') AS "IP invalides", num_sur(value->'octets_invalides') AS "Tailles invalides"
FROM qualite, jsonb_each(CASE WHEN jsonb_typeof(doc->'par_collecteur') = 'object' THEN doc->'par_collecteur' ELSE '{}'::jsonb END) WHERE jsonb_typeof(value) = 'object' ORDER BY 2 DESC""", overrides=larg(Collecteur=150, Lignes=100, Dates_perdues=120, IP_invalides=120))

rangee("D2 · Santé du modèle : peut-on se fier aux scores aujourd'hui ?", 12)
decision("d2", 13, {"EN SERVICE": VE, "EN SERVICE SOUS SURVEILLANCE": AM, "NE PAS UTILISER SEUL": RO})
pan("bargauge", "Précision moyenne par famille (validation, minimum 0 à 1)", 0, 17, 12, 9, "SELECT nom(famille) AS famille, ap FROM d2_ind WHERE ap IS NOT NULL ORDER BY ap", BARRES,
    {"min": 0, "max": 1, "decimals": 3, "color": fixe(OR)})
table("Volumes de ce fichier comparés à l'habitude", 12, 17, 12, 9, """SELECT nom(famille) AS "Famille", pc(part, 3) AS "Part dans ce fichier", pc(habituel, 3) AS "Habituel", CASE WHEN habituel > 0 THEN replace(round((part / habituel)::numeric, 1)::text, '.', ',') || ' fois' END AS "Rapport" FROM d2_ind ORDER BY part / nullif(habituel, 0) DESC NULLS LAST""")

rangee("D3 · Alertes à traiter : que fait l'analyste maintenant ?", 26)
decision("d3", 27, {"TRAITER PAR PRIORITÉ": AM, "EXAMINER L'INCONNU D'ABORD": RO})
pan("stat", "File du jour", 0, 31, 24, 4, """SELECT alertes AS "Alertes du budget", alertes::float / nullif(jours, 0) AS "Par jour", (SELECT num_sur(doc->'seuils_decision'->'D3'->'budget_par_jour') FROM validation) AS "Budget par jour", (SELECT count(*) FROM groupes) AS "Attaques présumées distinctes", inconnues AS "Comportements inconnus",
inconnues::float / nullif(jours, 0) AS "Inconnus par jour", (SELECT num_sur(doc->'habitudes'->'alertes_unknown_par_jour') FROM validation) AS "Inconnus par jour, habituel" FROM d3""", {"colorMode": "none", "graphMode": "none", "textMode": "value_and_name", "reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": ""}}, {"decimals": 0}, overrides=[{"matcher": {"id": "byName", "options": "Inconnus par jour, habituel"}, "properties": [{"id": "decimals", "value": 1}]}])
pan("timeseries", "Alertes dans le temps (par heure, UTC)", 0, 35, 24, 9, """SELECT h AS time, count(a.*) FILTER (WHERE a.famille <> 'unknown') AS "Attaques connues", count(a.*) FILTER (WHERE a.famille = 'unknown') AS "Comportements inconnus"
FROM generate_series((SELECT date_trunc('hour', min(ts)) FROM alertes), (SELECT max(ts) FROM alertes), '1 hour') h LEFT JOIN alertes a ON date_trunc('hour', a.ts) = h WHERE $__timeFilter(h) GROUP BY h ORDER BY h""", temps(), ts_def, fmt="time_series",
    desc="Choisissez la période en haut à droite.", overrides=[{"matcher": {"id": "byName", "options": n}, "properties": [{"id": "color", "value": fixe(c)}]} for n, c in (("Attaques connues", OR), ("Comportements inconnus", BL))])
pan("bargauge", "Alertes par famille", 0, 44, 8, 10, "SELECT nom(famille) AS famille, count(*) AS n FROM alertes GROUP BY 1 ORDER BY 2 DESC", BARRES, {"min": 0, "decimals": 0, "color": fixe(OR)})
table("Premières alertes de chaque jour", 8, 44, 16, 10, """SELECT ts AS "Quand", nom(a.famille) AS "Famille", round(a.score::numeric, 3)::float AS "Score", coalesce(('{"bloquer_ip":"Bloquer l''adresse","reinitialiser_compte":"Réinitialiser le compte","limiter_debit":"Limiter le débit","isoler_machine":"Isoler la machine","escalader":"Escalader","surveiller":"Surveiller"}'::jsonb)->>a.action, a.action) AS "Action", regexp_replace(a.facteurs, ' [(]habituel[^)]*[)]', '', 'g') AS "Pourquoi (3 facteurs)" FROM (SELECT x.*, row_number() OVER (PARTITION BY (x.ts AT TIME ZONE 'UTC')::date ORDER BY p.priority DESC, x.event_id) AS rang
FROM alertes x JOIN predictions p USING (event_id)) a WHERE rang <= 10 ORDER BY rang, ts""", overrides=larg(Quand=180, Famille=170, Score=70, Action=170) + [{"matcher": {"id": "byName", "options": "Pourquoi (3 facteurs)"}, "properties": [{"id": "custom.cellOptions", "value": {"type": "auto", "wrapText": True}}]}])

rangee("D4 · Mise en production : peut-on déployer cette version ?", 54)
decision("d4", 55, {"DÉPLOYER": VE, "DÉPLOYER AVEC RÉSERVES": AM, "NE PAS DÉPLOYER": RO})
table("Mesures et limites", 0, 59, 12, 7, """SELECT libelle AS "Mesure", fr(valeur, dec) || CASE WHEN valeur IS NULL THEN '' ELSE unite END AS "Valeur", fr(limite, dec) || unite AS "Limite" FROM d4_ind
UNION ALL SELECT 'Campagnes vues en validation', pc(num_sur(doc->'rappel_campagnes_budget'), 0), 'au moins ' || pc(num_sur(doc->'seuils_decision'->'D4'->'rappel_campagnes_budget'), 0) FROM validation""")
pan("bargauge", "Part de la limite utilisée", 12, 59, 12, 7, "SELECT libelle, part FROM d4_ind WHERE part IS NOT NULL ORDER BY part DESC", BARRES, {"unit": "percentunit", "min": 0, "max": 1, "decimals": 0, "color": fixe(OR)})

P[[p["title"] for p in P].index("Précision moyenne par famille (validation, minimum 0 à 1)")]["title"] = "Précision moyenne par famille (validation, de 0 à 1)"
for p in P:                              # hauteurs : toutes les lignes visibles sans défilement
    y = p["gridPos"]["y"]
    p["gridPos"]["y"] = y + (2 if y >= 26 else 0) + (4 if y >= 54 else 0)
    p["gridPos"]["h"] += 2 if y == 17 else 4 if y == 44 else 1 if y == 59 else 0
(D / "grafana/dashboards/sentinelle.json").write_text(json.dumps({"uid": "hk2026-sentinelle", "title": "Sentinelle : tableaux de décision", "description": "Une rangée par tableau de décision. Règles et seuils : rapport_validation.json.", "editable": False, "schemaVersion": 39, "style": "dark", "refresh": "",
    "time": {"from": "2026-03-22T00:00:00.000Z", "to": "2026-03-31T00:00:00.000Z"}, "timezone": "utc", "tags": ["hk2026", "sentinelle"], "panels": P}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
print(len(P), "panneaux")
