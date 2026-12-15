#!/bin/bash
# entraînement 2-18 mars, prédiction 19-22 mars, mesure du kit
set -eo pipefail; cd "$(dirname "$0")/.."; PY=.venv/Scripts/python.exe; export PYTHONIOENCODING=utf-8
time $PY HK2026_PHASE2_hallucination/train.py --data validation
mkdir -p validation/res
time $PY HK2026_PHASE2_hallucination/predict.py --input validation/entree.parquet --output validation/res/predictions.csv --explain validation/res/alertes.jsonl --quality validation/res/qualite.json
$PY KIT/valider.py mesurer --validation validation --pred validation/res/predictions.csv --json validation/res/mesures.json
