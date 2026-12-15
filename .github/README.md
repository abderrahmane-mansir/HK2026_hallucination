# Sentinelle : HK 2026, phase 2, équipe « hallucination »

Trouver les attaques dans des journaux abîmés, classer les 250 alertes qu'un analyste peut lire chaque jour, les expliquer et proposer une décision.

**Pour lancer le projet, suivez le guide pas à pas : [HK2026_PHASE2_hallucination/README.md](../HK2026_PHASE2_hallucination/README.md).**

## Démarrage sous Windows

> [!IMPORTANT]
> Placez `Dataset/` et `KIT/` à la racine du dépôt. Ouvrez ensuite PowerShell **dans `HK2026_PHASE2_hallucination/`**, le dossier qui contient `predict.py`. Exécutez toutes les commandes depuis ce dossier.

Le [guide d’installation](../HK2026_PHASE2_hallucination/README.md) explique comment préparer Python 3.12, les trois images Docker de Phase 1 et les résultats. Les données et le kit de l’organisation sont exclus de Git.

Si les trois fichiers de résultats sont déjà prêts dans `../resultats`, démarrez Docker Desktop en mode Linux, puis lancez la console et Grafana.

```powershell
$env:HK_RESULTATS = (Resolve-Path ..\resultats -ErrorAction Stop).Path
$env:HK_ADMIN_PORT = "8081"
docker compose -f dashboard/docker-compose.yml up -d --pull never
docker compose -f dashboard/docker-compose.yml ps

# Linux export HK_RESULTATS="$(cd ../resultats && pwd)"
# Linux export HK_ADMIN_PORT=8081
# Linux docker compose -f dashboard/docker-compose.yml up -d --pull never
# Linux docker compose -f dashboard/docker-compose.yml ps
```

[Console CY FORCE](http://127.0.0.1:8081/) · [Grafana](http://127.0.0.1:3000/) · [Branche Phase 1](https://github.com/abderrahmane-mansir/HK2026_hallucination/tree/Phase-1)

## Contenu

| Dossier | Rôle |
|---|---|
| [`HK2026_PHASE2_hallucination/`](../HK2026_PHASE2_hallucination) | **ce qui est remis au jury** : code, modèle, fiche modèle, console, Grafana, présentation |
| `experiences/` | nos essais et nos contrôles ; rien n'y est nécessaire pour lancer le projet |

## Maintenance

- Les modules de `experiences/modules/` servent à générer `predict.py` et `train.py` via `experiences/assembler.py`.
- `experiences/grafana.py` génère le tableau Grafana et ses règles SQL.
- `experiences/tester_console.py` utilise les résultats de répétition décrits dans `experiences/jury.sh`.
- Depuis le dossier de soumission, lancez `..\.venv\Scripts\python.exe ..\experiences\livrer.py` pour produire l’archive et son empreinte SHA-256.
