#!/bin/sh
# Charge les sorties de predict.py (dossier HK_RESULTATS, monté sur /resultats) et
# rapport_validation.json (racine de la soumission, montée sur /soumission) dans PostgreSQL,
# pour Grafana. Exécuté UNE fois, au premier démarrage de la base (volume db-data vide).
# Fins de ligne : LF obligatoires (voir .gitattributes).
set -eu
P="psql -v ON_ERROR_STOP=1 --username $POSTGRES_USER --dbname $POSTGRES_DB"

$P <<'SQL'
CREATE TABLE predictions (event_id text, score double precision, family text, priority double precision);
CREATE TABLE alertes_brutes (doc jsonb);
CREATE TABLE qualite (doc jsonb);
CREATE TABLE validation (doc jsonb);
CREATE FUNCTION ts_sur(t text) RETURNS timestamptz LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN RETURN t::timestamptz; EXCEPTION WHEN others THEN RETURN NULL; END $$;
CREATE FUNCTION num_sur(j jsonb) RETURNS double precision LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN jsonb_typeof(j) = 'number' THEN (j #>> '{}')::double precision END $$;
CREATE VIEW alertes AS
SELECT doc->>'event_id' AS event_id,
       ts_sur(doc->>'timestamp') AS ts,
       coalesce(doc->>'family', doc->>'famille') AS famille,
       num_sur(doc->'score') AS score,
       doc->>'action_proposee' AS action,
       doc->>'pourquoi' AS pourquoi,
       (SELECT string_agg(f->>'phrase', ' · ')
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(doc->'facteurs') = 'array' THEN doc->'facteurs' ELSE '[]'::jsonb END) f
       ) AS facteurs
FROM alertes_brutes;
SQL

if [ -f /resultats/predictions.csv ]; then
  cols=$(head -n 1 /resultats/predictions.csv | tr -d '\r"')
  $P -c "\\copy predictions($cols) FROM '/resultats/predictions.csv' WITH (FORMAT csv, HEADER true)"
  $P -c "UPDATE predictions SET priority = score WHERE priority IS NULL"
  $P -c "CREATE INDEX ON predictions (family)"
fi

if [ -f /resultats/alertes.jsonl ]; then
  grep -v '^[[:space:]]*$' /resultats/alertes.jsonl | tr -d '\r' > /tmp/alertes.jsonl || true
  $P -c "\\copy alertes_brutes(doc) FROM '/tmp/alertes.jsonl' WITH (FORMAT csv, QUOTE E'\\x01', DELIMITER E'\\x02')"
fi

charger_json() {  # $1 = fichier, $2 = table
  if [ -f "$1" ]; then
    printf "INSERT INTO %s VALUES (:'doc'::jsonb);\n" "$2" | $P -v doc="$(cat "$1")"
  fi
}
charger_json /resultats/qualite.json qualite
charger_json /soumission/rapport_validation.json validation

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

touch "$PGDATA/.hk_charge"
echo "Sentinelle : données chargées."
