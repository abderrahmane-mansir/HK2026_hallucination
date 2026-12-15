# Équipe « hallucination » : Phase 2 Sentinelle

## 1. Lancer le projet, étape par étape

Il faut **Python 3.12** et **Docker** démarré, avec les images de la Phase 1. Toutes les commandes partent de la racine de ce dossier (celui qui contient `predict.py`). Remplacez `../Dataset` par le chemin de vos données.

| Étape | Obligatoire ? | Durée mesurée |
|---|---|---|
| 1. Installer | oui | quelques minutes |
| 2. Réentraîner | non : `model.joblib` est fourni | 664 s |
| 3. Prédire | oui | 83 s |
| 4. Console et Grafana | oui | 46 à 62 s |
| 5. Vérifier la soumission | conseillé | environ 2 min |

### Étape 1 : installer

```bash
python -m venv .venv
source .venv/bin/activate              # PowerShell : .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
docker image ls "hk2026/*"             # doit montrer python, timescaledb et grafana
```

### Étape 2 : réentraîner (facultatif)

```bash
python train.py --data ../Dataset      # dossier qui contient train/ ; remplace model.joblib
```

Les graines sont fixées : deux entraînements donnent le même modèle, octet pour octet.

### Étape 3 : prédire

```bash
mkdir -p ../resultats                  # PowerShell : New-Item -ItemType Directory -Force ..\resultats
python predict.py --input ../Dataset/test_public.parquet --output ../resultats/predictions.csv --explain ../resultats/alertes.jsonl --quality ../resultats/qualite.json
```

### Étape 4 : démarrer la console et Grafana

```bash
export HK_RESULTATS="$(cd ../resultats && pwd)"
docker compose -f dashboard/docker-compose.yml up -d --pull never
```

```powershell
$env:HK_RESULTATS = (Resolve-Path ..\resultats).Path
docker compose -f dashboard/docker-compose.yml up -d --pull never
```

| Page | Adresse | Accès |
|---|---|---|
| **Console d'administration** | http://127.0.0.1:8080 | libre |
| **Grafana** | http://127.0.0.1:3000 | lecture sans compte |

**Enregistrer une décision** : ouvrir « Alertes à traiter », choisir une alerte, lire ses trois raisons, puis saisir la décision, un motif et un nom. Elle apparaît dans « Journal ».

**Arrêter**, ou **charger d'autres résultats** (`HK_RESULTATS` doit rester défini) :

```bash
docker compose -f dashboard/docker-compose.yml down        # arrête, garde le journal des décisions
docker compose -f dashboard/docker-compose.yml down -v     # efface aussi la base ET le journal : à faire avant de charger d'autres résultats
```

Si un port est déjà pris, arrêtez le programme qui l'utilise : le sujet impose 8080 et 3000.

### Étape 5 : vérifier la soumission

```bash
python ../KIT/check_submission.py --submission . --data ../Dataset
```

La dernière ligne attendue est « Soumission conforme ».

Le projet est autonome : la plateforme de Phase 1 n'a pas besoin d'être en marche. Seules ses images Docker servent.

## 2. Mesures et images

- Mesures faites dans un conteneur Linux limité à 4 processeurs et 8 Gio, sans réseau. Mémoire au plus : 6 915 Mo.
- Images utilisées : uniquement celles de la Phase 1 (`hk2026/python:3.12.11-slim`, `hk2026/timescaledb:2.18.2-pg16`, `hk2026/grafana:12.1.0`).
- Console et Grafana en détail : `dashboard/README.md`.

## 3. Organisation du dossier

| Fichier | Rôle |
|---|---|
| `predict.py` | nettoyage, variables, score, priorité, explications, rapport qualité |
| `train.py` | recrée `model.joblib` |
| `model.joblib` | modèle final, appris sur les 21 jours |
| `rapport_validation.json` | mesures de validation et de ressources, habitudes, seuils des tableaux |
| `MODEL_CARD.md` | fiche modèle |
| `dashboard/` | console et Grafana |
| `presentation/` | diapositives |

`predict.py` et `train.py` partagent le même code de nettoyage et de variables, recopié à l'identique pour que chacun fonctionne seul.

## 4. Incident de bout en bout (demandé en soutenance)

Alerte `e20b6219713e87d24`, exfiltration, 23 mars 2026 à 23:45:52 UTC. Trois raisons : 122,5 Mo envoyés vers une même adresse à ± 1 h (habituel : 35,9 ko à 1,2 Mo), 603 lectures de données sensibles (habituel : 0 à 21), un logiciel client 7,1 fois plus présent que d'habitude sur la page.

Pour le rejouer, depuis notre dépôt (hors de cette archive) : `bash experiences/incident.sh`. Le script démarre une copie jetable de la plateforme de Phase 1, fait les contrôles, puis l'efface.

Les 489 événements écrits avec cette même adresse ont été signés et envoyés à une copie vide de notre plateforme de Phase 1 :

| Contrôle | Résultat |
|---|---|
| Réception du lot, puis renvoi du même lot | `202`, puis `409` (rejeu refusé) |
| Feuille recalculée de notre côté | `504be0bbb446f5b8…`, identique à celle du serveur |
| Racine de Merkle retrouvée avec 9 frères | `70c479aff42defea…` |
| Maillon de la chaîne de garde recalculé | identique à celui du serveur (il change à chaque envoi, car il contient la date) |
| Copies | n1, n2 et n3 |
| Événement modifié d'une seule valeur | preuve refusée |

La preuve garantit que l'événement n'a pas changé **depuis sa réception**. Elle ne dit rien de ce qui a pu se passer avant.

## 5. Outils d'assistance utilisés

| Outil | Pour quoi faire | Contrôles exécutés |
|---|---|---|
| Claude Code (Anthropic), assistant de code | comparaison des approches, écriture de `predict.py`, `train.py`, de la console, des tableaux Grafana, et rédaction des documents | `KIT/valider.py`, `KIT/check_submission.py`, répétition complète dans un conteneur limité comme celui du jury, recomptage de 148 faits cités dans les explications, 15 tests de la console |
| `KIT/dashboard_template` et `KIT/submission_template` (organisation) | point de départ du tableau de bord et des scripts | les mêmes |
| Maquette « CyFocus » (Dribbble, 26652336) | modèle visuel de la console ; aucun fichier repris | sans objet |
| Police DM Sans | console ; licence SIL Open Font License, jointe dans `dashboard/admin/static/` | sans objet |

Aucune donnée de test n'a été étiquetée à la main.
