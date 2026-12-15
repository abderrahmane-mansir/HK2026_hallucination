# Console d'administration et Grafana

| Élément | Rôle | Fichier |
|---|---|---|
| Console (port 8080) | tableaux D1 à D4, file des alertes, détail d'une alerte, journal des décisions | `admin/app.py` (bibliothèque standard Python seule) |
| Base PostgreSQL | chargée au premier démarrage ; règles D1 à D4 en SQL | `db/init/01-charger.sh` |
| Grafana (port 3000) | une rangée par tableau, la décision en tête | `grafana/dashboards/sentinelle.json` |

## Lancer, depuis la racine de la soumission

```bash
HK_RESULTATS="$PWD/resultats" docker compose -f dashboard/docker-compose.yml up -d --pull never
```

```powershell
$env:HK_RESULTATS = "$PWD\resultats"; docker compose -f dashboard/docker-compose.yml up -d --pull never
```

Sans Docker, la console seule : `HK_RESULTATS=resultats python dashboard/admin/app.py`.

## D'où viennent les chiffres

- `predictions.csv`, `alertes.jsonl` et `qualite.json` : les résultats affichés.
- `rapport_validation.json` : les mesures de validation, les valeurs habituelles et **tous les seuils**.

Aucun résultat ni seuil de décision n'est écrit dans le code de la console ou de Grafana. Seule exception, pour l'affichage : la gravité d'une alerte, élevée dès 0,95 de score et moyenne dès 0,75. La console et Grafana appliquent les mêmes règles, chacune avec son propre calcul.

## Les pages de la console

| Page | Contenu |
|---|---|
| Tableau de bord | les quatre tableaux de décision, la carte des menaces, l'activité récente |
| Alertes à traiter | liste ou colonnes (en attente, escaladées, validées, rejetées), filtres, export CSV |
| Détail d'une alerte | les 3 raisons, l'action proposée, les heures et le profil de l'attaque, les alertes liées |
| Qualité, Modèle, Production | chaque contrôle face à son seuil ; cliquer sur une ligne pour le détail |
| Journal | toutes les décisions |

## Le journal des décisions

Chaque décision est ajoutée à un fichier avec la date UTC, l'auteur et le motif. La console ne sait ni modifier ni effacer. Chaque ligne porte l'empreinte SHA-256 de la précédente : la page Journal signale la première ligne modifiée, retirée ou insérée. Limite : retirer les toutes dernières lignes ne se voit pas, car rien ne les suit.

Le nom de l'auteur est déclaré, pas vérifié : la console n'a pas de comptes. Elle n'est ouverte que sur `127.0.0.1`.
