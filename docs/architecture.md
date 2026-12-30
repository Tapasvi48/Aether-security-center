# Architecture

Aether Security Center is one repository with three security products and one shared sign-in portal. Each product
has its own code, database, Docker image and documentation. They share only the portal's sign-in tickets and the
same "laptop pushes, VM shows a read-only copy" pattern. On the VM a gateway puts all of them behind **one port**.

## Components

| Component | Folder | Image | Port | What it is |
|---|---|---|---|---|
| **Aether EASM** | `easm/` | `tapasvi11qwe/aether-scan` (`easm/Dockerfile`, target `console`) | 8770 | External attack surface: seeds, assets, services, findings, scans, events. The image holds every scan tool (nmap, masscan, nuclei, httpx, ...). |
| **Vulnerability management** | `vuln/` | `tapasvi11qwe/aether-vuln` (`vuln/Dockerfile`) + stock `postgres:16-alpine` | 8080 | Vulnerability inventory, prioritization, remediation tickets, OEM / MSP partner portal. One container serves the built UI and the API. |
| **EDR asset console** | `edr/` | `tapasvi11qwe/aether-edr` (`edr/Dockerfile`) | 8765 | CrowdStrike Falcon fleet health, asset inventory, LOB reconciliation, coverage gaps. |
| **Sign-in portal** | `portal/` | rides inside **all three** images (`python -m portal`) | 8700 | One sign-in page (a tile per module), user profiles, per-user module access and role, audit log. Deployed from the `aether-scan` image. |
| **Gateway** | `deploy/vm-single/Caddyfile` | stock `caddy:2-alpine` (`GATEWAY_IMAGE`) | 8080 (`SC_PORT`) | The VM's only published port: `/easm/*` -> EASM, `/vuln/*` -> Vuln, `/edr/*` -> EDR, everything else -> the portal. Paths pass through unchanged. |

All three Dockerfiles are built **from the repository root** (the build context is the whole repo, because each image
also copies `portal/`):

```bash
docker build -f easm/Dockerfile --target console -t tapasvi11qwe/aether-scan:latest .
docker build -f vuln/Dockerfile -t tapasvi11qwe/aether-vuln:latest .
docker build -f edr/Dockerfile  -t tapasvi11qwe/aether-edr:latest .
```

`python3 scripts/sc.py build` does exactly this for you (and tags each image with its own version from `easm/IMAGE_VERSION`, `vuln/IMAGE_VERSION` or `edr/IMAGE_VERSION`, plus `latest`).

Each console serves natively under its path prefix (`EASM_BASE_PATH=/easm`, `VULN_BASE_PATH=/vuln`,
`EDR_BASE_PATH=/edr`, the defaults; code in `easm/basepath.py`, `vuln/backend/app/base_path.py`, `edr/app/basepath.py`).
Requests **without** the prefix keep working (direct access on the console's own port, health checks, older
bookmarks), and a `GET /` redirects to the prefix. So the same image runs behind the gateway, on its own port, and on
the laptop (`http://127.0.0.1:8770/easm/`, `:8080/vuln/`, `:8765/edr/`). The Vuln and EDR web UIs are built for their
prefix (Docker build args `VULN_BASE_PATH`, `EDR_BASE_PATH`, same defaults); EASM reads it at run time.

## What runs where

### Default: one VM, one port

```
                         LAPTOP  (has internet; Windows + WSL2 + Docker Desktop, or Linux)
  ┌──────────────────────────────────────────────────────────────────────────────────────┐
  │  deploy/laptop/docker-compose.yml   (project "aether-laptop", ports on 127.0.0.1)    │
  │                                                                                      │
  │  aether-easm  :8770/easm/   scans run here (internet)              ──push──┐         │
  │  aether-vuln  :8080/vuln/   intel feeds, imports, prioritize       ──push──┤         │
  │   └ aether-vuln-db (postgres, not published)                               │         │
  │  aether-edr   :8765/edr/    CrowdStrike / Splunk / Tenable syncs   ──push──┤         │
  └────────────────────────────────────────────────────────────────────────────┼─────────┘
        HTTP + bearer token, every 300 s when changed (laptop -> VM only):     │
        http://<vm>:8080/easm   http://<vm>:8080/vuln   http://<vm>:8080/edr   │
                                                                               v
  ONE VM (no internet)   deploy/vm-single/docker-compose.yml (project "aether-sc")
  ┌──────────────────────────────────────────────────────────────────────────────────────┐
  │  network "edge"                                                                      │
  │   aether-gateway (caddy:2-alpine)   0.0.0.0:8080  <- the ONLY published port         │
  │        │ /easm/*          │ /vuln/*             │ /edr/*          │ everything else  │
  │  ──────┼──────────────────┼─────────────────────┼─────────────────┼────────────────  │
  │  network "apps"  (internal: true, no route out of the VM)                            │
  │        v                  v                     v                 v                  │
  │   aether-easm :8770  aether-vuln :8080     aether-edr :8765  aether-portal :8700     │
  │   EASM_ROLE=mirror   VULN_ROLE=mirror,     EDR_ROLE=mirror   sign-in, users, roles,  │
  │                      OFFLINE_MODE=1        (empty: works on  a tile per module       │
  │                      + aether-vuln-db       its own)         (PORTAL_GATEWAY=1)      │
  └──────────────────────────────────────────────────────────────────────────────────────┘
            ▲  browsers (VPN): http://<vm>:8080/  -> sign in -> tile -> /easm/, /vuln/, /edr/
```

- The **laptop** runs the three full consoles. All work that needs the internet happens here: EASM scans, threat-intel
  feed syncs, CrowdStrike / Splunk / Tenable pulls, imports. Each console keeps working when the VM is unreachable;
  the next push catches up.
- The **VM** runs each product in its read-only **mirror role**. It shows the laptop's data and refuses every data
  change (`403 mirror_read_only`). Each console keeps its **own** users, sessions, audit log and sign-in state, and
  none of them can reach anything outside the VM.
- The **gateway** is the only container with a published port. It passes `/easm/*`, `/vuln/*`, `/edr/*` unchanged to
  the console, and everything else to the portal. Request bodies up to 8 GB and 30-minute requests are allowed (the
  laptop's pushes). Plain HTTP on 8080 by default; HTTPS with Caddy's own CA as an option
  ([install-single-vm.md](install-single-vm.md#https-option)).
- The **portal** is at `/`. People sign in once and open any module they have been given.
- **Each module** can also run as a normal console that works on its own, with its own data: on the VM,
  `python3 sc.py mode <easm|vuln|edr|all> normal` (and `... sync` to go back to a copy of the laptop). In normal mode
  laptop pushes to that module are refused ([install-single-vm.md](install-single-vm.md#each-module-sync-only-or-normal)).

Install: [install-single-vm.md](install-single-vm.md).

### Later: one VM per module

```
  EASM VM (no internet)                     VULN VM (no internet)                      EDR VM (no internet)
  deploy/vm-easm/docker-compose.yml         vuln/docker-compose.offline.yml            deploy/vm-edr/docker-compose.yml
  ┌───────────────────────────────┐         ┌────────────────────────────────┐         ┌────────────────────────────┐
  │ aether-easm   :8770           │         │ backend (aether-vuln) :8080    │         │ aether-edr  :8765          │
  │   EASM_ROLE=mirror (read-only)│         │   VULN_ROLE=mirror, OFFLINE    │         │   EDR_ROLE=mirror          │
  │ aether-portal :8700  ◄────────┼─ tickets─► db (postgres, internal net)   │         │   (empty = standalone)     │
  │   sign-in + users + roles ────┼─ revoke ─┼────────────────────────────────┼────────►│                            │
  └───────────────────────────────┘         └────────────────────────────────┘         └────────────────────────────┘
          ▲                    ▲                          ▲                                       ▲
          └──── browsers: sign in at http://<easm-vm>:8700, then open any console they have access to ┘
```

The laptop pushes to each VM's own port (8770, 8080, 8765); the portal runs on the EASM VM and sends the browser to
the other VMs. Install: [install-vm.md](install-vm.md).

## Ports

### One VM (default)

| Port | Where | Who connects | Purpose |
|---|---|---|---|
| 8080 (`SC_PORT`) | the VM, `0.0.0.0` (`BIND_ADDR`) | browsers; the laptop (three pushes) | the gateway: portal at `/`, `/easm/`, `/vuln/`, `/edr/` |
| 8770, 8080, 8765, 8700, 5432 | inside the VM's `apps` network only | the gateway; the portal (revoke) | the consoles, the portal, PostgreSQL: **not published** |

### Laptop

| Port | Purpose |
|---|---|
| 127.0.0.1:8770 | EASM console (`/easm/`) |
| 127.0.0.1:8080 | Vulnerability management (`/vuln/`) |
| 127.0.0.1:8765 | EDR asset console (`/edr/`) |
| 127.0.0.1:8700 | portal, only with `--profile portal` |

Every laptop port is bound to `127.0.0.1` (`BIND_ADDR`), so only the laptop itself can open the consoles. Move them
with `EASM_HOST_PORT`, `VULN_HOST_PORT`, `EDR_HOST_PORT`, `PORTAL_HOST_PORT`.

### Three VMs (later)

| Port | Where | Who connects |
|---|---|---|
| 8770 | EASM VM | browsers; laptop push; portal revoke |
| 8700 | EASM VM | browsers (portal) |
| 8080 | Vuln VM (`CONSOLE_PORT`) | browsers; laptop push; portal revoke |
| 8765 | EDR VM | browsers; laptop push; portal revoke |

Health endpoints (used by `sc.py up` / `sc.py status`): EASM `/api/easm/health`, Vuln `/api/health`, EDR
`/api/auth/config`, portal `/api/portal/health`. Through the gateway the consoles' endpoints carry the prefix
(`/easm/api/easm/health`, `/vuln/api/health`, `/edr/api/auth/config`); the portal's stays `/api/portal/health`.

## Data flow

### 1. Sign-in (portal -> console)

```
browser ── sign in ──> portal  http://<vm>:8080/            (three VMs: http://<easm-vm>:8700)
browser ── click a tile ──> /api/portal/go/<module>
browser <── 302 to /<module>/<redeem path>?ticket=pt1....  (same origin; three VMs: http://<module-vm>:<port>/...)
browser ── GET redeem ──> console: checks signature, audience, time, one use; finds or creates the account;
                          applies the role the portal gave; opens the console's own session cookie
```

- The ticket ("pt1") is HMAC-SHA256 signed with a **secret per module** (`PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`,
  `PORTAL_EDR_SECRET`). Each console's `PORTAL_SECRET` equals its own module's secret, so one console can never mint a
  ticket another console would accept.
- A ticket lives **60 seconds**, may be used **once**, and the clocks may differ by at most **30 seconds**.
- The portal never proxies a console. After the redirect the browser talks to the console (through the gateway on
  the single VM, `PORTAL_GATEWAY=1`; directly on three VMs).
- A browser that opens a console while signed out is sent to the portal at `/?app=<module>` and lands in that module
  after sign-in (`PORTAL_URL=/` on each console behind the gateway).
- When an admin switches a module off for a user, disables or deletes them, the portal **posts a revoke ticket** to
  that console (server to server, best effort, 3 s deadline): the console ends that user's sessions at once.

Details: [rbac.md](rbac.md).

### 2. Laptop -> VM sync

Every console on the laptop has a push loop. When `<MOD>_MIRROR_URL` and `<MOD>_MIRROR_TOKEN` are set, it checks every
300 s (`*_MIRROR_SECONDS`) whether its data changed and, if so, sends a consistent snapshot to its VM with
`Authorization: Bearer <token>`. On the single VM all three go to the same port, each with its prefix
(`http://<vm>:8080/easm`, `/vuln`, `/edr`). Stored credentials are blanked before they leave the laptop; users, sessions and the
audit log never travel. The VM verifies the checksum and integrity, keeps its own users, keeps a backup of the
previous copy and switches in one transaction.

Details: [sync.md](sync.md).

### 3. Images and settings (laptop -> VM, by file)

The VM has no internet, so nothing is pulled there. `sc.py quick` (or `sc.py bundle single`) writes one folder,
`dist/vm-single-<date>/`, with all five images (`docker save`, gzip, SHA-256 in `bundle.json`), the compose file, the
`Caddyfile`, the `.env` and `sc.py`. You copy the folder (USB disk, RDP drive, jump host; about 1.3 GB) and run
`python3 sc.py load` and `python3 sc.py up` on the VM. For three VMs, `sc.py bundle all` writes one folder per VM.

## Trust boundaries

| Boundary | What protects it |
|---|---|
| Laptop consoles | Bound to `127.0.0.1` only. Local accounts (EASM `admin` / `EASM_ADMIN_PASSWORD`, EDR Basic `admin` / `EDR_ADMIN_PASSWORD`, Vuln first admin made in the browser). The portal is not used on the laptop by default. |
| Laptop -> VM push | A separate random bearer token per module (`aem_...`, `avm_...`, `edm_...`), compared in constant time; SHA-256 of every snapshot; size limit `*_MIRROR_MAX_MB` (4096). HTTP by default (inside your network / VPN); HTTPS with the gateway's `tls internal` option and `*_MIRROR_CA` on the laptop ([install-single-vm.md](install-single-vm.md#https-option)). |
| What leaves the laptop | Credentials are blanked (API keys, client secrets, tokens, webhook URLs, passwords); users, sessions, audit logs and sign-in state stay on the laptop. See [sync.md](sync.md). |
| The one port (single VM) | Only `aether-gateway` publishes a port. The consoles, the portal and PostgreSQL are on the `apps` network (`internal: true`): no route out of the VM, and unreachable except through the gateway. The consoles believe `X-Forwarded-*` only from the gateway's private network (`EASM_TRUST_PROXY` list of ranges; `FORWARDED_ALLOW_IPS` on Vuln / EDR, which nothing but the gateway can reach; `PORTAL_TRUST_PROXY=1`). |
| VMs -> outside | Single VM: the `internal` network above, plus each console's own guard below. Three VMs: EASM VM console: `EASM_ROLE=mirror` + `EASM_OFFLINE=1`, no DNS server (`dns: 127.0.0.1`), a Docker network with IP masquerading off. Vuln VM: `OFFLINE_MODE=1` (the backend refuses every outbound socket and DNS lookup except loopback and the database), database on an `internal` network. EDR VM: in mirror role every outbound connection is refused except to the VM itself; network with masquerading off. |
| Portal -> consoles | Single VM: the portal posts revoke tickets to the consoles over the internal network (`http://aether-easm:8770/easm`, `http://aether-vuln:8080/vuln`, `http://aether-edr:8765/edr`); nothing leaves the VM. Three VMs: the only VM-to-VM traffic, the portal on the EASM VM posts revoke tickets to the Vuln VM (8080) and EDR VM (8765); it runs on its own Docker network for that reason. |
| Browser -> consoles | Each console has its own session cookie, CSRF protection and Origin checks; cookie names never collide (`portal_session`, `easm_session`, `edr_session`, ...). `PORTAL_ONLY=1` on the VMs hides the password form; `?local=1` brings it back for break-glass. |
| Secrets on disk | `deploy/secrets.env`, `deploy/laptop/.env`, `deploy/out/*/.env` and the VMs' `.env` are written with mode 600 and are git-ignored. Every secret is `[A-Za-z0-9_-]` only. |

## Rules that always hold

- **EASM never uses callback / OAST services.** The image has no interactsh client; callback templates are removed
  from the nuclei tree at build time (the build fails if one is left); every tool runs with update checks and cloud
  uploads off; a DNS block list (`EASM_EGRESS_FILTER`, on by default on the laptop) stops lookups of OAST, webhook and
  paste hosts. See `easm/egress.py` and `easm/docs/scan-tool-audit.md`.
- **Version-only CVEs are not findings** in EASM (a CVE matched only on a version string is not reported).
- **VMs never make outbound calls** to the internet. On the single VM nothing leaves the VM at all; with three VMs the
  only traffic that leaves a VM is the portal's revoke push to the other two VMs.

## Where things are stored

| Product | Laptop volume | VM volume / folder | Database |
|---|---|---|---|
| EASM | `easm-data` (the same volume the older EASM compose files used) | `easm-mirror-data` (single VM and EASM VM; same name as before) | SQLite `/data/easm.db`; mirror backups `/data/mirror-backups/` |
| Vuln | `aether-vuln-db` (or the older `vulnmanagement_db_data`), files `aether-vuln-data` | single VM: database volume `aether-vuln-vm-db` (`VULN_DB_VOLUME`), files `aether-vuln-vm-data`. Vuln VM: compose project `vulnmanagement-offline`, database volume `vulnmanagement-offline_db_data`, files in `~/aether-sc/vm-vuln/data` | PostgreSQL 16, database `vuln_platform`; previous copies `vuln_platform__prev_<time>` |
| EDR | `aether-edr-data` (or the older `edr-automate_edr-data`) | `aether-edr-vm-data` | SQLite `/data/edr_assets.db`; sign-ins in `/data/edr_auth.db`; mirror backups `/data/mirror-backups/` |
| Portal | `aether-portal-laptop-data` (only with `--profile portal`) | `aether-portal-data` (single VM and EASM VM; same name as before) | SQLite `/data/portal/portal.db` |
| Gateway | | `aether-gateway-data` (single VM; Caddy's own CA when HTTPS is on) | |

## Per-product documentation

Each product keeps its own detailed docs:

- EASM: [`easm/README.md`](../easm/README.md), [`easm/docs/`](../easm/docs/) (scanning, mirror, portal, laptop scanner)
- Vulnerability management: [`vuln/docs/`](../vuln/docs/) (architecture, offline VM, sync, integrations, prioritization)
- EDR asset console: [`edr/docs/README.md`](../edr/docs/README.md), [`edr/docs/deployment.md`](../edr/docs/deployment.md),
  [`edr/docs/security-center.md`](../edr/docs/security-center.md)
- Portal: the docstrings of `portal/app.py`, `portal/store.py`, `portal/ticket.py`, and [rbac.md](rbac.md)
