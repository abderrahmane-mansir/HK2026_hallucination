#!/bin/bash
# Incident de bout en bout sur une copie JETABLE de la plateforme de Phase 1 (projet hk2026-incident, port 29443).
# Ne touche pas à une plateforme de Phase 1 déjà en marche. Usage : bash experiences/incident.sh [event_id]
set -eo pipefail; cd "$(dirname "$0")/.."; P1=../HK2026_hallucination; ENV="$(mktemp)"
sed 's/19443/29443/;s/19300/29300/' "$P1/.env.example" > "$ENV"
[ -f "$(command -v cygpath)" ] && ENVF="$(cygpath -m "$ENV")" || ENVF="$ENV"
C() { docker compose -p hk2026-incident --env-file "$ENVF" -f "$P1/docker-compose.yml" "$@"; }
trap 'C down -v >/dev/null 2>&1; rm -f "$ENV"' EXIT
docker image inspect hk2026-hallucination-veritas/api:local >/dev/null 2>&1 || C build --pull=false api
C up -d --no-build --pull never api worker
until curl -sf -o /dev/null http://127.0.0.1:29443/health; do sleep 2; done
PY=.venv/bin/python; [ -x .venv/Scripts/python.exe ] && PY=.venv/Scripts/python.exe
PYTHONIOENCODING=utf-8 "$PY" -B experiences/incident.py "${1:-e20b6219713e87d24}" --url http://127.0.0.1:29443 --json experiences/incident.json
