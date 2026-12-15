# Sentinelle : HK 2026, phase 2, équipe « hallucination »

Trouver les attaques dans des journaux abîmés, classer les 250 alertes qu'un analyste peut lire chaque jour, les expliquer et proposer une décision.

**Pour lancer le projet, suivez le guide pas à pas : [HK2026_PHASE2_hallucination/README.md](../HK2026_PHASE2_hallucination/README.md).**

En bref, avec Python 3.12 et Docker démarré, depuis la racine du dépôt :

```bash
cd HK2026_PHASE2_hallucination
python -m venv .venv && source .venv/bin/activate        # PowerShell : python -m venv .venv ; .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
mkdir -p ../resultats                                    # PowerShell : New-Item -ItemType Directory -Force ..\resultats
python predict.py --input ../Dataset/test_public.parquet --output ../resultats/predictions.csv --explain ../resultats/alertes.jsonl --quality ../resultats/qualite.json
export HK_RESULTATS="$(cd ../resultats && pwd)"          # PowerShell : $env:HK_RESULTATS = (Resolve-Path ..\resultats).Path
docker compose -f dashboard/docker-compose.yml up -d --pull never
```

Console : http://127.0.0.1:8080. Grafana : http://127.0.0.1:3000.

## Contenu

| Dossier | Rôle |
|---|---|
| [`HK2026_PHASE2_hallucination/`](../HK2026_PHASE2_hallucination) | **ce qui est remis au jury** : code, modèle, fiche modèle, console, Grafana, présentation |
| `experiences/` | nos essais et nos contrôles ; rien n'y est nécessaire pour lancer le projet |

À placer soi-même à la racine, car ces fichiers appartiennent à l'organisation : `Dataset/` (données) et `KIT/` (outils de vérification).

## Pour modifier le projet

- `predict.py` et `train.py` sont assemblés à partir de `experiences/modules/` : modifier les modules, puis lancer `python experiences/assembler.py`.
- Le tableau Grafana et ses règles SQL viennent de `python experiences/grafana.py`.
- Tests de la console : `python experiences/tester_console.py` (demande les résultats de la répétition, voir `experiences/jury.sh`).
- Archive à remettre et empreinte SHA-256 : `python experiences/livrer.py`.
