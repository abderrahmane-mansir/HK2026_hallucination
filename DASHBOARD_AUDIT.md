# CY FORCE · dashboard audit

## Demo

From the repository root in PowerShell, with Docker Desktop running and the three Phase 1 images loaded, run

```powershell
Set-Location .\HK2026_PHASE2_hallucination
$env:HK_RESULTATS = (Resolve-Path ..\resultats).Path
$env:HK_ADMIN_PORT = "8081"
docker compose -f dashboard/docker-compose.yml up -d --pull never
docker compose -f dashboard/docker-compose.yml ps
Invoke-RestMethod http://127.0.0.1:8081/sante
Invoke-RestMethod http://127.0.0.1:3000/api/health
```

Open [Overview](http://127.0.0.1:8081/), [example alert](http://127.0.0.1:8081/alerte?id=e20b6219713e87d24), [journal](http://127.0.0.1:8081/journal) or [Grafana](http://127.0.0.1:3000/d/hk-sentinelle/sentinelle). Screenshots are local review files outside this repository.

Apache occupied port 8080. The earlier Compose fix preserves 8080 as the default and maps this machine to 8081 in the ignored dashboard/.env. The original interrupted database contained four empty import tables. The active volume is hk2026-sentinelle_db-recovery. Both the original and the decision volumes were retained. A warning about the unused original volume is expected.

For a new batch, point HK_RESULTATS at the new folder and set HK_DB_VOLUME to a fresh unique volume name before running the same Compose command. The console reads the mounted files on startup and /recharger. The SQL script dashboard/db/init/01-charger.sh imports only on first initialization. Reloading the console alone will leave Grafana on its previous batch. The journal persists across batches and matches by event ID.

## Findings and changes

Baseline 81ff26f. The Python standard library server in dashboard/admin/app.py combines data loading, scoring summaries, HTML templates, routing and journal writes. The existing four decision tables follow SUJET.md. The prior overview mixed decorative gauges, an orange gradient and repeated metrics. D3 lacked severity and ID search. Missing measurements could produce misleading counts. No model changes were needed.

* dashboard/admin/app.py now renders CY FORCE navigation, totals from the files, hourly UTC counts, linked family counts and four decision anchors. /d1, /d2, /d3, /alertes, /alerte and /d4 keep their existing handlers. Search, severity and priority ordering apply to the queue and /export.csv. Unknown groups require investigation. Missing inputs suppress proposals and the associated form. A decision returns to its table.
* dashboard/admin/static/style.css supplies the neutral palette, semantic states, mobile layout and reduced motion. Existing app.js supports filters and tooltips. DM Sans remains local under its bundled OFL. ActivityRibbon and AgentRelay use React hooks and CSS. Neither pasted source supplied license terms. The hourly distribution and decision navigation use original HTML/CSS without copying the components or installing packages.
* POST /decision validates the event, decision, actor and reason. It appends server UTC and SHA-256 links under a process lock to /decisions/decisions.jsonl. There is no edit or delete route or security action execution. This is application-level append only. A volume administrator can rewrite or truncate the file. Actors are self-reported. Keep the service local.
* Dashboard Docker images, Grafana provisioning, SQL, train.py, predict.py and model.joblib were left intact. The training source defines two histogram gradient boosting classifiers. No model was loaded or retrained during this audit.
* experiences/livrer.py now excludes .env and decisions.jsonl. Running python ../experiences/livrer.py from the submission folder produced a 20-file ZIP. The manifest and CRC passed inspection. No local environment, predictions, raw datasets, journal or virtual environment were included. Keep the audit and screenshots outside the submission.

## Evidence

* resultats/qualite.json reports 1,515,633 raw rows minus 36,861 duplicates, matching 1,478,772 predictions. Lost dates 4,458, invalid IPs 5,874, invalid HTTP sizes 12,634. D1 gives exploiter_avec_reserve. These defect counts come from the quality report. Raw preprocessing was not rerun.
* Counting alertes.jsonl gives 250 alerts each day from March 23 through 26, 2026. All 1,000 have three factors. The public data has no ground truth.
* rapport_validation.json reports temporal mAP 0.8269, lateral_movement AP 0.4386, recall 1.0, training 664.2 s, inference 82.8 s and peak 6,915 MB. MODEL_CARD.md agrees after rounding and supplies the 30/30 denominator. D4 passes the recorded limits. This is a recommendation for the measured run.
* README.md and experiences/incident.json reference e20b6219713e87d24. The alert matches exfiltration at 2026-03-23 23:45:52.982 UTC, 122,538,120 bytes, 603 sensitive reads and concentration 7.0642. The archived replay records 489 events, a recovered Merkle root, valid chain and signature, and rejection of a changed event. The proof still reports integrity_status pending. No live Phase 1 replay was performed.

## Verification and limits

Docker Compose started with --pull never. PostgreSQL reported healthy, with 1,478,772 predictions, 1,000 alerts and one quality and validation record each. Grafana health returned ok and the dashboard URL returned HTTP 200. No panel-by-panel Grafana comparison was performed.

The existing Python 3.12 container rendered all eight page handlers. An isolated ThreadingHTTPServer with a temporary HK_DECISIONS equivalent exercised seven valid writes, blank reason rejection, chain validation, search, descending rank, CSV filtering, empty data and reload. No demo decisions were written. Edge screenshots used 1440 x 960 and a 390 x 844 emulated viewport. The journal table scrolls within its panel. Keyboard focus styles and HTML form constraints were reviewed without a full assistive technology test. git diff --check passed with Windows line-ending warnings.

The official KIT/check_submission.py passed on the Phase 2 submission before migration, with 254 seconds for inference under Windows Python 3.11. The Python 3.12 Docker check rendered all 1,000 alert details. The journal now rejects malformed records and blocks further writes until the issue is resolved. No retraining or live Phase 1 replay was performed.
