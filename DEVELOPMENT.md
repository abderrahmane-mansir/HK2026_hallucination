# HalluciNation · Local development on Windows

Open PowerShell in HK_2026_Dataverse_5.0. Keep the neighboring kit and hk-dev-tools folders in place. Only the team repository contains code to submit. Keep .env private. The local port variables bind to loopback for development.

## 1. Start Docker Desktop

Wait for the engine to start. If an older terminal cannot find Docker, run this once per terminal.

```powershell
$env:Path = "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin;$env:Path"
docker version
docker compose version
```

Look for the Server section. With the images already loaded, build the shared image once. The api and storage-init services use the same image.

```powershell
docker compose build --pull=false api
docker compose up -d --pull never
docker compose ps -a
```

On a new machine obtain the organizer's offline bundle first. From this repository use the kit loader with the real bundle path.

```powershell
python "..\Phase 1 HK_2026\KIT\offline-images\bundle_tool.py" load --bundle "D:\HK-images"
```

## 2. Confirm startup

- [Health](http://127.0.0.1:19443/health) should show healthy for hot, n1, n2 and n3. storage-init should exit with code 0.
- [API explorer](http://127.0.0.1:19443/docs) lists FastAPI routes. Ingestion uses a raw Request in the starter. Use the generator below for the batch body.
- [Grafana](http://127.0.0.1:19300) shows the jury summary. Empty panels are expected until code starts reporting real activity.
- [Metrics](http://127.0.0.1:19443/metrics) returns Prometheus text.

## 3. Send a signed batch

Run all lines together in the same terminal. Each new run uses a fresh seed and timestamp. The sample stays outside Git.

```powershell
$py = '..\hk-dev-tools\Scripts\python.exe'
$gen = '..\Phase 1 HK_2026\KIT\generator-dev\hk2026_generator.py'
$batch = Join-Path $env:TEMP 'hallucination-dev.json'
& $py $gen generate --seed (Get-Random) --count 25 --difficulty 8 --output $batch
& $py $gen verify --file $batch
& $py $gen send --file $batch --url http://127.0.0.1:19443/ingest/batch
```

HTTP 501 is the baseline. Once ingestion and persistence are implemented expect 202, followed by 409 when sending the same batch again within 120 seconds.

## 4. Edit, test and rebuild

Start at api/app/main.py, function ingest_batch. Read the two input schemas in the kit contracts folder. First write a failing test for an empty logs array, expecting 422 and exactly one minimal rejection. Add validation in the order specified in SUJET.md part 2. Reuse api/app/hklib.py. Put additional tests in api/tests. Keep production credentials and request contents out of logs.

```powershell
& ..\hk-dev-tools\Scripts\python.exe -m pytest api/tests -q
docker compose build --pull=false api
docker compose up -d --no-deps --pull never api
docker compose logs --tail 50 api
```

The initial tests only cover cryptographic helpers. Re-run the generator against the live route after rebuilding. Save real results in PREUVES.md. New SQL migrations under db/migrations run on fresh database volumes only.

## 5. End your session

```powershell
docker compose stop
docker compose start
```

These pause and resume existing containers. Use docker compose up -d --pull never to recreate missing services. Avoid the -v option on down because it deletes database and archive volumes.

