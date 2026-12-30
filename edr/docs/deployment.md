# Deploying Aether Security Center (EDR asset console)

Aether Security Center (the EDR asset console, folder `edr/`) is one container: a FastAPI backend that serves the API and the built Next.js UI, with its data
in SQLite. It only needs **outbound HTTPS to your CrowdStrike cloud** (e.g. `api.crowdstrike.com`); nothing connects
to it except your users' browsers. Feature documentation is in [README.md](README.md).

| | |
|---|---|
| Port | `8765` |
| Data | `/data` (volume): `edr_assets.db` — hosts, history, LOB inventories, the Falcon API client —, `edr_auth.db` (portal sign-in sessions) and `uploads/` |
| Runs as | non-root user `edr` (uid 10001) |
| Health | `GET /api/auth/config` (the image's healthcheck calls it; it answers without a sign-in in every mode) |
| Image | `edr/Dockerfile`, built with the **repository root** as context (code: `edr/app/`, UI: `edr/frontend/`; the image also carries the Security Center portal, `portal/`) |

Part of the Aether Security Center repository (`easm/`, `vuln/`, `edr/`, `portal/`). Sign-in through the Security
Center portal with roles, and the read-only copy on a VM that the laptop keeps up to date, are in
[security-center.md](security-center.md).

## 1. Build and run the image

From the repository root (the Dockerfile copies `edr/...` and `portal/`; `edr/Dockerfile.dockerignore` sends only
those two folders to the builder):

```bash
docker build -f edr/Dockerfile -t tapasvi11qwe/aether-edr:latest .
docker run -d --name aether-edr --restart unless-stopped \
  -p 8765:8765 -v edr-data:/data \
  -e APP_USERNAME=admin -e APP_PASSWORD='choose-a-strong-password' \
  tapasvi11qwe/aether-edr:latest
docker ps                      # STATUS: healthy
```

Open `http://<host>:8765`, sign in, then **Sync & settings** → enter the CrowdStrike API client (scope **Hosts: Read**;
other features list the scopes they need) → **Test connection** → **Save & sync now**.

The same image runs the Security Center portal when a VM needs it there:
`docker run ... tapasvi11qwe/aether-edr:latest python -m portal` (port 8700; see the portal's own documentation).

### Build and push for amd64 + arm64

The UI stage builds once on the native platform; only the small Python runtime is per-architecture.

```bash
docker login
docker buildx create --name edr-multi --driver docker-container      # once per machine
docker buildx build --builder edr-multi --platform linux/amd64,linux/arm64 -f edr/Dockerfile \
  -t tapasvi11qwe/aether-edr:$(date -u +%Y.%m.%d) -t tapasvi11qwe/aether-edr:latest --push .
```

## 2. Run without Docker

```bash
cd edr
./run.sh            # creates .venv, builds the UI once, starts http://127.0.0.1:8765
./run.sh --demo     # sample data in data/demo.db — the real database is untouched, syncing off
./run.sh --rebuild  # rebuild the UI first
# or by hand:  pip install -r requirements.txt && (cd frontend && npm ci && npm run build) && uvicorn app.main:app --port 8765
# tests:       python -m pytest tests -q
```

Needs Python 3.11+ and Node 22 (for the UI build). `HOST` / `PORT` come from `edr/.env` (copied from `.env.example`).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `APP_USERNAME` / `APP_PASSWORD` | empty | Login for the whole console (HTTP basic). **Set both** whenever the port is reachable by anyone else |
| `FALCON_CLIENT_ID` / `FALCON_CLIENT_SECRET` | empty | Falcon API client. Normally entered in the UI instead; used only when nothing is saved there |
| `FALCON_BASE_URL` | `us-1` | `us-1`, `us-2`, `eu-1`, `us-gov-1` or a full URL |
| `FALCON_MEMBER_CID` | empty | MSSP / Flight Control child CID |
| `DB_PATH` | `data/edr_assets.db` (`/data/edr_assets.db` in the image) | SQLite database; `uploads/` sits next to it |
| `DEMO` | off | `1`: sample data in a separate `demo.db`, syncing off |
| `HOST` / `PORT` | `127.0.0.1` / `8765` (`0.0.0.0` in the image) | Listen address |
| `EDR_BASE_PATH` | `/edr` | URL prefix (Security Center one-port gateway: `http://<vm>:8080/edr/`). Build-time for the UI (`--build-arg EDR_BASE_PATH=...`, `./run.sh` passes it) and run-time for the server: keep them the same. `""` = the console at the root. Requests without the prefix still work on the console's own port; `/` redirects to `/edr/` |
| `TZ` | `UTC` | Time zone for schedules and reports |
| `PORTAL_SECRET` | empty | Security Center sign-in: the portal's `PORTAL_EDR_SECRET` (32+ characters). Empty = standalone, as above |
| `PORTAL_URL` | empty (this host, port 8700; behind the gateway: `/`) | The portal as the browser reaches it. `/` = the portal at the root of the gateway's address (one VM, one port): browsers without a session go to `/?app=edr` |
| `PORTAL_ONLY` | off | Reported to the UI; with `PORTAL_SECRET` the console already sends every browser to the portal |
| `EDR_ROLE` | empty | `mirror` on the VM: read-only copy of the laptop console |
| `EDR_MIRROR_URL` / `EDR_MIRROR_TOKEN` | empty | Laptop: the VM's console and the token it accepts. VM: `EDR_MIRROR_TOKEN` only |
| `EDR_MIRROR_SECONDS` | `300` | Laptop: how often to push when the data changed |
| `EDR_MIRROR_CA` / `EDR_MIRROR_INSECURE` | empty | Laptop: CA file for the VM's HTTPS certificate / skip the check (first test only) |
| `EDR_MIRROR_NAME` | host name | Laptop: the name the VM shows in its banner |
| `EDR_MIRROR_MAX_MB` | `4096` | VM: largest snapshot accepted |
| `EDR_SESSION_HOURS` / `EDR_IDLE_MINUTES` | `8` / `60` | Portal sessions: lifetime and idle limit |

AI, Falcon MCP, Splunk and the other integrations are configured in the UI (**Sync & settings**, **Connectors**) and
stored in the database.

## Security

- Put HTTPS in front (nginx, Caddy, Traefik or a cloud load balancer) when anyone reaches it over a network, and keep
  `APP_USERNAME` / `APP_PASSWORD` set: basic auth over plain HTTP sends the password readable.
- The Falcon client secret is stored in the database and never sent back to the browser; give the client the read
  scopes only.
- Back up `/data` — it holds the API credentials.

## Backup, restore, upgrade

```bash
# backup (consistent copy while running)
docker exec aether-edr python -c "import sqlite3; s=sqlite3.connect('/data/edr_assets.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d); d.close()"
docker cp aether-edr:/data/backup.db ./edr_assets-$(date +%F).db

# upgrade: pull or build the new image, then start a new container on the same volume
docker pull tapasvi11qwe/aether-edr:latest && docker rm -f aether-edr && docker run -d --name aether-edr ...
```

The database migrates itself on start.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Test connection: 401 / 403 | Wrong client or missing scope — the message names the scope. Create the client under Falcon → Support and resources → API clients and keys |
| Test connection: cannot reach the cloud | Outbound HTTPS to `api.<region>.crowdstrike.com` is blocked, or the region is wrong |
| Container `unhealthy` | `docker logs aether-edr` — usually an unwritable `/data` volume |
| Login prompt loops | `APP_USERNAME` / `APP_PASSWORD` differ from what you type; they are case-sensitive |
| Sync history shows partial data | **Sync & settings → CrowdStrike API features → Check every feature now** lists which scope is missing |
