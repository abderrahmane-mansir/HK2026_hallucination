# CY FORCE · Sentinelle — Phase 2
Équipe « hallucination »

> [!WARNING]
> **Avant de commencer, placez les dossiers officiels `Dataset` et `KIT` à la racine du dépôt**, à côté de `HK2026_PHASE2_hallucination`. Git les ignore. Il faut les ajouter localement après le clonage. Si le dossier de données s’appelle `Data`, renommez-le `Dataset` pour utiliser les commandes ci-dessous.

> [!IMPORTANT]
> **Exécutez toutes les commandes depuis `HK2026_PHASE2_hallucination`, jamais depuis la racine du dépôt.** Dans l’Explorateur Windows, ouvrez ce dossier, puis choisissez **Ouvrir dans le Terminal** et utilisez PowerShell. Vous devez voir `predict.py` dans le dossier courant. Les chemins `..\Dataset` et `..\KIT` dépendent de cet emplacement.

```text
Phase-2-HK_2026/
├── Dataset/
│   ├── test_public.parquet
│   └── train/                    (21 fichiers Parquet pour le réentraînement)
├── KIT/
│   └── check_submission.py
├── HK2026_PHASE2_hallucination/  ← ouvrir PowerShell ici
│   ├── predict.py
│   ├── train.py
│   ├── model.joblib
│   ├── rapport_validation.json
│   ├── requirements.txt
│   └── dashboard/docker-compose.yml
└── resultats/                    (créé à l’étape 2 si nécessaire)
```

Les commandes actives sont pour **Windows PowerShell**. Sous Linux, copiez uniquement les lignes marquées `# Linux` et retirez le préfixe `# Linux`. Gardez le même terminal pendant le lancement.

## 1. Vérifier les prérequis

- Démarrez **Docker Desktop** en mode conteneurs Linux avec Docker Compose v2. Sous Linux, démarrez Docker Engine avec le module Compose.
- Chargez les trois images de la Phase 1 indiquées ci-dessous. Si vous avez reçu des archives, importez chacune avec `docker load -i "chemin-vers-image.tar"`. Le lancement utilise `--pull never`. La plateforme de Phase 1 peut rester arrêtée.
- Pour produire les résultats ou lancer le vérificateur, installez **Python 3.12 64 bits** avec le lanceur Windows `py`. Prévoyez les paquets de `requirements.txt` avant de passer hors ligne. Aucun GPU requis. Les mesures du jury utilisent 4 processeurs et 8 Gio de mémoire.
- **Démonstration rapide** — si `..\resultats` contient déjà `predictions.csv`, `alertes.jsonl` et `qualite.json` du même lot, passez directement à l’étape 3 après les vérifications Docker. Le tableau de bord utilise le Python du conteneur.

```powershell
Get-Location
foreach ($f in @('.\predict.py', '.\model.joblib', '.\rapport_validation.json', '.\dashboard\docker-compose.yml', '..\Dataset\test_public.parquet', '..\KIT\check_submission.py')) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "Fichier introuvable : $f" }
}
docker compose version
docker info --format '{{.OSType}}'
docker image inspect hk2026/python:3.12.11-slim hk2026/timescaledb:2.18.2-pg16 hk2026/grafana:12.1.0 --format '{{.RepoTags}}'

# Linux pwd
# Linux ls predict.py model.joblib rapport_validation.json dashboard/docker-compose.yml ../Dataset/test_public.parquet ../KIT/check_submission.py
# Linux docker compose version
# Linux docker info --format '{{.OSType}}'
# Linux docker image inspect hk2026/python:3.12.11-slim hk2026/timescaledb:2.18.2-pg16 hk2026/grafana:12.1.0 --format '{{.RepoTags}}'
```

Vérifiez que Docker répond `linux` et que les trois images sont présentes avant de continuer.

## 2. Produire les résultats avec le modèle fourni

Créez l’environnement virtuel **une seule fois**, à côté du dossier de soumission. Le vérificateur inclut tous les fichiers du dossier contrôlé dans sa limite de 500 Mo. Les commandes appellent Python directement, sans activer de script PowerShell.

```powershell
py -3.12 --version
py -3.12 -m venv ..\.venv
..\.venv\Scripts\python.exe -m pip install -r .\requirements.txt

# Linux python3.12 -m venv ../.venv
# Linux ../.venv/bin/python -m pip install -r requirements.txt
```

Le fichier `model.joblib` est fourni. **Le réentraînement est facultatif** et remplace ce fichier. Pour une démonstration normale, laissez les deux lignes suivantes en commentaire.

```powershell
# ..\.venv\Scripts\python.exe .\train.py --data ..\Dataset
# Linux ../.venv/bin/python train.py --data ../Dataset
```

La prédiction écrit les trois fichiers dans `resultats`. Sauvegardez un lot précédent si vous souhaitez le conserver. Durées mesurées sur la machine de référence du projet — 83 s pour la prédiction et 664 s pour le réentraînement.

```powershell
New-Item -ItemType Directory -Force -Path ..\resultats | Out-Null
..\.venv\Scripts\python.exe .\predict.py --input ..\Dataset\test_public.parquet --output ..\resultats\predictions.csv --explain ..\resultats\alertes.jsonl --quality ..\resultats\qualite.json

# Linux mkdir -p ../resultats
# Linux ../.venv/bin/python predict.py --input ../Dataset/test_public.parquet --output ../resultats/predictions.csv --explain ../resultats/alertes.jsonl --quality ../resultats/qualite.json
```

Attendez la fin de la prédiction. Si vous remplacez des résultats déjà importés dans Grafana, consultez **Changer de lot** avant de relancer Docker.

## 3. Démarrer la console et Grafana

Le port **8081** évite le conflit avec Apache sur ce poste. Compose utilise **8080** par défaut sans configuration locale. Grafana utilise **3000**. Répétez les affectations de variables dans chaque nouveau terminal.

```powershell
$env:HK_RESULTATS = (Resolve-Path ..\resultats -ErrorAction Stop).Path
$env:HK_ADMIN_PORT = "8081"
foreach ($f in @('predictions.csv', 'alertes.jsonl', 'qualite.json')) {
    if (-not (Test-Path -LiteralPath (Join-Path $env:HK_RESULTATS $f) -PathType Leaf)) { throw "Résultat manquant : $f" }
}
docker compose -f dashboard/docker-compose.yml up -d --pull never
docker compose -f dashboard/docker-compose.yml ps

# Linux export HK_RESULTATS="$(cd ../resultats && pwd)"
# Linux export HK_ADMIN_PORT=8081
# Linux ls "$HK_RESULTATS"/{predictions.csv,alertes.jsonl,qualite.json}
# Linux docker compose -f dashboard/docker-compose.yml up -d --pull never
# Linux docker compose -f dashboard/docker-compose.yml ps
```

Au premier démarrage, laissez PostgreSQL terminer l’import. Grafana attend que `db` affiche `healthy`. La console peut encore charger les prédictions pendant quelques secondes.

| Page | Adresse | Accès |
|---|---|---|
| Console CY FORCE | [Ouvrir la console](http://127.0.0.1:8081/) | Local, sans compte |
| Grafana | [Ouvrir Sentinelle](http://127.0.0.1:3000/d/hk-sentinelle/sentinelle) | Lecture sans compte |

Pour enregistrer une décision, ouvrez **D3 · Investigation**, sélectionnez une alerte, examinez ses facteurs puis indiquez votre décision, votre motif et votre nom. Le **Journal des décisions** conserve la saisie. Aucune action de sécurité ne s’exécute automatiquement.

### Vérifier le démarrage

```powershell
Invoke-RestMethod "http://127.0.0.1:$($env:HK_ADMIN_PORT)/sante"
Invoke-RestMethod "http://127.0.0.1:3000/api/health"

# Linux curl -fsS "http://127.0.0.1:$HK_ADMIN_PORT/sante"
# Linux curl -fsS http://127.0.0.1:3000/api/health
```

La console renvoie `ok` et les nombres d’événements et d’alertes. Grafana renvoie `database: ok`. Si un port est occupé, choisissez un autre `HK_ADMIN_PORT` pour la console ou libérez le port 3000 pour Grafana. Si le démarrage échoue, consultez les journaux.

```powershell
docker compose -f dashboard/docker-compose.yml logs --tail 50 db admin grafana
# Linux docker compose -f dashboard/docker-compose.yml logs --tail 50 db admin grafana
```

### Arrêter sans perdre les décisions

```powershell
docker compose -f dashboard/docker-compose.yml down
# Linux docker compose -f dashboard/docker-compose.yml down
```

**Évitez `down -v`**. Cette option supprime aussi le volume du journal. Pour reprendre le même lot, répétez l’étape 3.

### Changer de lot

PostgreSQL importe les fichiers uniquement à l’initialisation d’un volume vide. Le bouton de rechargement actualise uniquement la console. Pour un nouveau lot ou après un import interrompu, choisissez un **nouveau nom de volume** et relancez l’étape 3. Forcez ensuite la relecture des fichiers par la console en ouvrant [Recharger](http://127.0.0.1:8081/recharger) si le chemin est resté le même.

```powershell
$env:HK_DB_VOLUME = "hk2026-sentinelle-lot-02"
# Linux export HK_DB_VOLUME=hk2026-sentinelle-lot-02
```

Réutilisez ce nom dans les prochains terminaux pour retrouver le même lot. Si vous disposez déjà d’un fichier local `dashboard/.env`, vous pouvez y conserver cette valeur. Le volume du journal reste partagé entre les lots.

## 4. Vérifier la soumission (facultatif)

Le vérificateur relance la prédiction. Utilisez l’environnement de l’étape 2 et un dossier de soumission propre, sans environnement virtuel ni résultats.

```powershell
..\.venv\Scripts\python.exe ..\KIT\check_submission.py --submission . --data ..\Dataset
# Linux ../.venv/bin/python ../KIT/check_submission.py --submission . --data ../Dataset
```

La dernière ligne attendue commence par « Soumission conforme ». Consultez [la documentation du tableau de bord](dashboard/README.md) pour le détail des services. Le pic de mémoire mesuré pendant les essais du projet était de 6 915 Mo.

## 5. Organisation du dossier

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

## 6. Incident de bout en bout (demandé en soutenance)

Alerte `e20b6219713e87d24`, exfiltration, 23 mars 2026 à 23:45:52 UTC. Trois raisons : 122,5 Mo envoyés vers une même adresse à ± 1 h (habituel : 35,9 ko à 1,2 Mo), 603 lectures de données sensibles (habituel : 0 à 21), un logiciel client 7,1 fois plus présent que d'habitude sur la page.

Cette démonstration facultative demande le dépôt complet, Bash, l’environnement Python de l’étape 2 et les images de Phase 1. Depuis `HK2026_PHASE2_hallucination`, créez une seule fois une copie de travail de la branche `Phase-1` dans le dossier voisin `HK2026_phase1`. Si vous avez déjà une copie, définissez `HK_PHASE1` avec son chemin absolu. Le script utilise une instance Docker temporaire et supprime uniquement les volumes de cette instance.

```powershell
git worktree add --detach ../../HK2026_phase1 origin/Phase-1
bash ../experiences/incident.sh
# Linux git worktree add --detach ../../HK2026_phase1 origin/Phase-1
# Linux bash ../experiences/incident.sh
```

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

## 7. Outils d’assistance et ressources

L’équipe « hallucination » a utilisé les outils suivants pour l’aider à développer, documenter et vérifier le projet.

| Outil ou ressource | Contribution |
|---|---|
| Claude Code (Anthropic) | Aide à la comparaison des approches, au développement des scripts et des tableaux de bord, aux tests et à la rédaction. |
| Codex (OpenAI) | Aide au diagnostic Docker, aux améliorations de la console CY FORCE, aux tests de l’interface et à la documentation de démarrage. |
| `KIT/dashboard_template` et `KIT/submission_template` | Modèles de départ fournis par l’organisation. |
| Maquette « CyFocus » (Dribbble, 26652336) et exemples React Bits ActivityRibbon et AgentRelay | Références visuelles pour la console. Aucun composant externe à installer. |
| DM Sans | Police embarquée sous licence SIL Open Font License, incluse dans `dashboard/admin/static/`. |

Les contrôles du projet comprennent `KIT/valider.py`, `KIT/check_submission.py`, une répétition en conteneur limité, la vérification de 148 faits cités dans les explications et des tests de la console.

Aucune donnée de test n’a été étiquetée à la main.
