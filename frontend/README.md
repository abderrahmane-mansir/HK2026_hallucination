# VERITAS · Trust Infrastructure Operations Center

Open http://127.0.0.1:19443/ui/ after starting the team Compose project. Use the configured API port if it differs. The Grafana shortcut assumes the local default port 19300. VERITAS does not query Grafana.

## What changed

The sole backend addition in api/app/main.py imports Path and StaticFiles and mounts adjacent ui/ at /ui. FastAPI serves files from the existing API image. Hash links keep navigation inside the browser. There is no catch-all, API replacement, extra container, public port or frontend dependency at runtime. The existing Dockerfile copies api/app including compiled assets. Submit api/app/ui with the project.

## Development only

From frontend/ with Node 22 or newer, install the locked packages outside the submission or use a disposable copy. Keep node_modules out of the team ZIP. The organizer's packager includes that folder if present. Copy the resulting api/app/ui back when building in a disposable copy.

```sh
npm ci
npm test
npm run build
```

The Merkle test reads the neighboring organizer kit. Set HK_MERKLE_VECTOR to its merkle.json path if elsewhere. From the team root rebuild with `docker compose build --pull=false api` then `docker compose up -d --no-deps --pull never api`. No npm commands run in Docker.

## What the measurements mean

- Poll /health, /metrics, /storage/status and /integrity/status concurrently. The header timestamps the last usable health and metrics pair. A 503 can still describe an unhealthy gateway. Optional route failures are shown separately. Health covers reachability only. Lock policies are requirements until a runtime source reports them.
- Counters can start at zero before their handlers exist. An idle counter is no evidence of a working control. Rates use deltas divided by elapsed time. The graph shows up to 15 minutes in this tab, with gaps for resets and missed scrapes. Histogram percentiles are interpolated from cumulative buckets. An empty histogram has no percentile.
- The live API exposes storage, integrity, access, search and erasure routes. The generator overlay enables the practice buttons on loopback. Protected actions read credentials only from the submitted password fields. They never persist them. Use trusted local browsers only.
- Storage health and inventory are separate. Object totals come from a background listing or recent delivery receipts. The /storage/status response identifies the source. Verification rereads recent and rotating older objects. Health alone does not prove integrity.
- The Evidence Explorer sends an explicit investigator query to /forensics/search. Use only a UUID, HMAC pseudonym or hash. Roles are enforced by the backend. The regular search requests masked results. The UI omits log content and retains no browser storage. Browser verification hashes ordered byte pairs, never a reconstructed log. This only checks membership against the supplied root.
- React and React DOM (MIT), Lucide React (ISC and MIT) and bundled scheduler notices are included in api/app/ui/licenses.txt. TypeScript and esbuild are development tools. OpenAI Codex assisted with the frontend and tests.



## Local practice controls

On this Windows workstation the ignored .env specifies COMPOSE_FILE=docker-compose.yml;../Mission2/compose.dev.yml. That second file mounts the official generator script and ../Mission2/mission2_dev.py read-only. It uses a local entry point with one extra /dev/mission2 route. This helper checks the configured DEV fingerprint, accepts no custom commands or signing inputs and returns only generated synthetic batches. Keep the API bound to 127.0.0.1. No signing key is sent to the browser. The submission excludes the local helper, override and .env.

Open /ui/#ingestion and click Send 3 events for one signed batch or Run 9 checks for the ordered test cases. The browser posts each case to /ingest/batch and compares the actual status and rejection cause, or the accepted ID and event count. It refreshes the counters after each run, even when automatic updates are paused. Results last until the next run or page reload. The counters cover all API traffic since process startup. Each complete nine-case run normally adds 24 received events, 3 accepted events and 8 rejection receipts. The first request contains zero events.

To disable practice mode, remove the COMPOSE_FILE line from the local .env and run docker compose up -d --no-deps --pull never api. Reload the browser. For a one-off standard start use docker compose -f docker-compose.yml up -d --no-deps --pull never api. The ordinary image serves monitoring without the practice controls.
The Command Center links to Missions 3–6. Storage Topology sends five synthetic events. Integrity & Recovery reads the latest scan or starts an authorized check. Evidence Explorer creates a fresh practice identity for each privacy test. Its optional erase control requires explicit confirmation, the jury token and both approvals. Live Ingestion offers a small ten-batch timing exercise. The local tests use the ordinary API and write real data. Monitoring alone never creates practice records.
