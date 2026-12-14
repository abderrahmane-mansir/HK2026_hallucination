# HalluciNation · VERITAS

HK 2026 · Chronique de confiance. Prove without surveilling.

## Run offline

The organizer supplies the pinned images and HK variables named in .env.example. Use a new set of secrets for a new installation. Keep the same HMAC and master keys across restarts of existing data. Never commit .env. The jury can inject the variables directly.

```powershell
docker compose build --pull=false
docker compose up -d --pull never
docker compose ps -a
```

Open [VERITAS](http://127.0.0.1:19443/ui/), [health](http://127.0.0.1:19443/health), [API docs](http://127.0.0.1:19443/docs) or [Grafana](http://127.0.0.1:19300) on the default ports. storage-init exits successfully after bucket setup. Use `docker compose stop` and `docker compose start` to pause and resume. For a clean rehearsal use an isolated Compose project with new volumes and separate ports. Removing volumes destroys stored evidence.

## Development buttons

The local Windows override mounts a development-only generator outside the hand-in. The verifier and official routes remain independent of it. See [frontend setup](frontend/README.md). The regular gateway image contains the compiled application and needs no npm or internet access.

1. Live Ingestion → Run 9 checks. A rejection passes when its HTTP status and reason match.
2. Storage Topology → Send test batch. This adds five synthetic events and checks proof, redaction counters and reported copies.
3. Integrity & Recovery → Check recovery. Verify now takes HK_JURY_TOKEN at runtime. This triggers a scan without damaging any object.
4. Evidence Explorer → Run privacy checks. The generated log ID can be used in the search below. View audit lists recent access decisions. Test approvals uses HK_APPROVAL_A and HK_APPROVAL_B. Erase practice subject requires both plus HK_JURY_TOKEN and confirmation. Only the unique subject from that practice run is targeted. Erasure is permanent.
5. Live Ingestion → Run 500 events. Ten sequential batches provide a small demonstration. The jury benchmark uses 500 events per batch over 60 seconds.

The API process owns counters. They reset on restart. The database, archive versions and pending deliveries persist. Older Mission 2 records lack original events and cannot be re-created as signed archives.

## Architecture and data choices

FastAPI validates the envelope, work, hash, key, signature and timestamp before a per-batch database lock guards replay. A bulk insert writes the hot events. A short second lock serializes custody links. The same transaction stages the exact encrypted bytes, manifest and durable search index. The gateway applies the idempotent second migration to existing volumes. Independent workers retry per destination. N1 holds versioned batches. N2 and N3 also store manifests with original Merkle leaves, root, payload hash and protected object digest. Inventory uses object listings and recent delivery receipts. The verifier compares N1 with the database digest and uses the pinned N2 version for repair. The original evidence hashes remain separate from the stored-byte digest.

- Hot storage keeps event IDs, time, type, status, pseudonyms, redaction markers and leaf positions for the supplied 24-hour policy. Free text is discarded. Pattern families count password, token, cookie and key markers once per family per event. Action and node text are omitted. Search indexes keep IDs, leaf hashes and keyed IP pseudonyms for older evidence.
- Identity fields are encrypted with per-subject AES-GCM keys, fresh nonces and event-specific associated data. A domain-separated SHA-256 derivation from HK_MASTER_KEY wraps these keys. Key destruction leaves a permanent tombstone. No plaintext key cache is used. This is application-level deletion and cannot revoke previous disclosures or external backups.
- Search requires the investigator role, case and 20–300 character reason. Both approvals are needed for decryption. Only the evidence fields are shown by VERITAS. Search defaults to one proof, supports page and limit up to 100 and includes items for multi-record pages. A rolling minute allows 500 results per case and 1,000 per connection IP, with at least one unit per query. Audit records retain keyed references to case and reason. Audit hash input is the previous hexadecimal hash followed by canonical JSON of seq, UTC at, action, role, case_id, reason, result and details.
- One API process owns the rolling work threshold. Use the supplied single-worker configuration. The application relies on the competition's header-based trust model. Keep the practice interface on loopback.

## Tests and limits

Run `python -m pytest api/tests -q` with host cryptography and pytest. With the neighboring kit and DEV keys, run `python api/tests/check_mission2.py` and `python api/tests/check_missions.py` against the running DEV instance. Both add synthetic records. See [evidence](PREUVES.md).

The measured lab throughput and p99 did not meet the normal-load objective. Replication exceeded five seconds under load. Scan intervals are targets, and rotation through older objects can take longer than 15 seconds. If N2 is unavailable, restoration waits for a verified source. Full chain scans and broad hash searches become more expensive with history. The existing PostgreSQL nonce column is limited to signed 64-bit values. The DEV generator and controls are absent from the standard submission. No jury pass or independent real-world authenticity is claimed.

## Tools and licenses

OpenAI Codex assisted with planning, implementation, UI, tests and documentation. The base, helper functions, developer generator and dashboards come from HK 2026. The Python image uses the supplied wheels only, including cryptography (Apache-2.0 or BSD), psycopg (LGPL), urllib3 (MIT), MinIO client (Apache-2.0), FastAPI and Pydantic (MIT). Image licenses are listed in the kit. React, React DOM, Scheduler and Lucide notices are in api/app/ui/licenses.txt. TypeScript (Apache-2.0) and esbuild (MIT) are development tools.
