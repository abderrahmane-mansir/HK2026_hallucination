#!/bin/bash
# Répétition dans les conditions du jury : 4 vCPU, 8 Gio, sans réseau, Linux, Python 3.12.11
set -eo pipefail; cd "$(dirname "$0")/.."; export MSYS_NO_PATHCONV=1; W="$(pwd -W)"; IMG=hk2026/python:3.12.11-slim
[ -d repetition/libs/sklearn ] || docker run --rm -v "$W/HK2026_PHASE2_hallucination:/s:ro" -v "$W/repetition:/r" $IMG pip install -q --root-user-action=ignore --only-binary=:all: --target /r/libs -r /s/requirements.txt
jury() { docker run --rm --network none --cpus 4 --memory 8g --memory-swap 8g -e PYTHONPATH=/r/libs -e PYTHONIOENCODING=utf-8 -e PYTHONDONTWRITEBYTECODE=1 -v "$W/repetition:/r" -v "$W/validation:/v:ro" -v "$W/Dataset:/d:ro" -v "$W/KIT:/k:ro" -v "$W/experiences:/e:ro" $IMG "$@"; }
rm -rf repetition/final; mkdir -p repetition/final/res; cp HK2026_PHASE2_hallucination/*.py HK2026_PHASE2_hallucination/requirements.txt repetition/final/
jury python /e/mesure.py /r/final/train.json python /r/final/train.py --data /d
jury python /e/mesure.py /r/final/predict.json python /r/final/predict.py --input /d/test_public.parquet --output /r/final/res/predictions.csv --explain /r/final/res/alertes.jsonl --quality /r/final/res/qualite.json
jury python /k/check_submission.py --submission /r/final --data /d || true
for n in a b; do
  rm -rf "repetition/$n"; mkdir -p "repetition/$n/res"; cp HK2026_PHASE2_hallucination/*.py HK2026_PHASE2_hallucination/requirements.txt "repetition/$n/"
  jury python /e/mesure.py /r/$n/train.json python /r/$n/train.py --data /v
  jury python /e/mesure.py /r/$n/predict.json python /r/$n/predict.py --input /v/entree.parquet --output /r/$n/res/predictions.csv --explain /r/$n/res/alertes.jsonl --quality /r/$n/res/qualite.json
  jury python /k/valider.py mesurer --validation /v --pred /r/$n/res/predictions.csv --json /r/$n/res/mesures.json
done
