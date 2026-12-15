# Console d'administration et Grafana

| Élément | Rôle | Fichier |
|---|---|---|
| Console (8081 avec le guide, 8080 par défaut) | tableaux D1 à D4, file des alertes, détail d'une alerte, journal des décisions | `admin/app.py` (bibliothèque standard Python seule) |
| Base PostgreSQL | chargée au premier démarrage ; règles D1 à D4 en SQL | `db/init/01-charger.sh` |
| Grafana (port 3000) | une rangée par tableau, la décision en tête | `grafana/dashboards/sentinelle.json` |

## Démarrage

Suivez le [guide Windows et Linux](../README.md) pour préparer les dossiers `Dataset`, `KIT` et `resultats`. Lancez les commandes depuis **`HK2026_PHASE2_hallucination`**, le dossier contenant `predict.py`.

```powershell
$env:HK_RESULTATS = (Resolve-Path ..\resultats -ErrorAction Stop).Path
$env:HK_ADMIN_PORT = "8081"
docker compose -f dashboard/docker-compose.yml up -d --pull never

# Linux export HK_RESULTATS="$(cd ../resultats && pwd)"
# Linux export HK_ADMIN_PORT=8081
# Linux docker compose -f dashboard/docker-compose.yml up -d --pull never
```

[Console](http://127.0.0.1:8081/) · [Grafana](http://127.0.0.1:3000/). Pour changer de lot, utilisez un nouveau volume `HK_DB_VOLUME` comme indiqué dans le guide. Conservez le volume des décisions.

## D'où viennent les chiffres

- `predictions.csv`, `alertes.jsonl` et `qualite.json` : les résultats affichés.
- `rapport_validation.json` : les mesures de validation, les valeurs habituelles et **tous les seuils**.

Aucun résultat ni seuil de décision n'est écrit dans le code de la console ou de Grafana. Seule exception, pour l'affichage : la gravité d'une alerte, élevée dès 0,95 de score et moyenne dès 0,75. La console et Grafana appliquent les mêmes règles, chacune avec son propre calcul.

## Les pages de la console

| Page | Contenu |
|---|---|
| Tableau de bord | les quatre tableaux de décision, la répartition horaire des alertes, l'activité récente |
| Alertes à traiter | liste ou colonnes (en attente, escaladées, validées, rejetées), filtres, export CSV |
| Détail d'une alerte | les 3 raisons, l'action proposée, les heures et le profil de l'attaque, les alertes liées |
| Qualité, Modèle, Production | chaque contrôle face à son seuil ; cliquer sur une ligne pour le détail |
| Journal | toutes les décisions |

## Le journal des décisions

La console ajoute chaque décision avec sa date UTC, son auteur et son motif. Une chaîne d’empreintes SHA-256 relie les lignes. En cas de ligne illisible, incomplète ou incohérente, la console indique l’erreur et suspend les décisions. Conservez le fichier original et comparez-le à une sauvegarde fiable avant toute restauration.

Le journal ne détecte pas la suppression d’une fin de fichier constituée de lignes complètes ni une chaîne entièrement recalculée. Les auteurs sont déclarés sans authentification. Docker publie la console uniquement sur `127.0.0.1`.
