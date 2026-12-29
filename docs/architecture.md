# Architecture

Aether Security Center is one repository with three security products and one shared sign-in portal. Each product
has its own code, database, Docker image and documentation. They share only the portal's sign-in tickets and the
same "laptop pushes, VM shows a read-only copy" pattern.

## Components

| Component | Folder | Image | Port | What it is |
|---|---|---|---|---|
| **Aether EASM** | `easm/` | `tapasvi11qwe/aether-scan` (`easm/Dockerfile`, target `console`) | 8770 | External attack surface: seeds, assets, services, findings, scans, events. The image holds every scan tool (nmap, masscan, nuclei, httpx, ...). |
| **Vulnerability management** | `vuln/` | `tapasvi11qwe/aether-vuln` (`vuln/Dockerfile`) + stock `postgres:16-alpine` | 8080 | Vulnerability inventory, prioritization, remediation tickets, OEM / MSP partner portal. One container serves the built UI and the API. |
| **EDR asset console** | `edr/` | `tapasvi11qwe/aether-edr` (`edr/Dockerfile`) | 8765 | CrowdStrike Falcon fleet health, asset inventory, LOB reconciliation, coverage gaps. |
| **Sign-in portal** | `portal/` | rides inside **all three** images (`python -m portal`) | 8700 | One sign-in page, user profiles, per-user module access and role, audit log. By default it runs on the EASM VM from the `aether-scan` image. |

All three Dockerfiles are built **from the repository root** (the build context is the whole repo, because each image
also copies `portal/`):

```bash
docker build -f easm/Dockerfile --target console -t tapasvi11qwe/aether-scan:latest .
docker build -f vuln/Dockerfile -t tapasvi11qwe/aether-vuln:latest .
docker build -f edr/Dockerfile  -t tapasvi11qwe/aether-edr:latest .
```

`python3 scripts/sc.py build` does exactly this for you (and tags each image with its own version from `easm/IMAGE_VERSION`, `vuln/IMAGE_VERSION` or `edr/IMAGE_VERSION`, plus `latest`).

## What runs where

```
                         LAPTOP  (has internet; Windows + WSL2 + Docker Desktop, or Linux)
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │  deploy/laptop/docker-compose.yml   (project "aether-laptop", ports on 127.0.0.1)        │
  │                                                                                          │
  │  aether-easm  :8770   scans run here (internet)          ──push──┐                       │
  │  aether-vuln  :8080   intel feeds, imports, prioritize   ──push──┼──┐                    │
  │   └ aether-vuln-db (postgres, not published)                     │  │                    │
  │  aether-edr   :8765   CrowdStrike / Splunk syncs         ──push──┼──┼──┐                 │
  └──────────────────────────────────────────────────────────────────┼──┼──┼─────────────────┘
                     HTTP(S) + bearer token, every 300 s when changed │  │  │   (laptop -> VM only)
          ┌───────────────────────────────────────────────────────────┘  │  └───────────────────────┐
          v                                                              v                          v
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

- The **laptop** runs the three full consoles. All work that needs the internet happens here: EASM scans, threat-intel
  feed syncs, CrowdStrike / Splunk pulls, imports. Each console keeps working when its VM is unreachable; the next
  push catches up.
- Each **VM** runs one product in its read-only **mirror role**. It shows the laptop's data and refuses every data
  change (`403 mirror_read_only`). It keeps its **own** users, sessions, audit log and sign-in state, and never makes
  an outbound call to the internet.
- The **portal** runs on the EASM VM. People sign in there once and open any console they have been given.
- The **EDR VM** can also run as a normal standalone console: set `EDR_ROLE=` (empty) in its `.env`. It then works
  exactly as the EDR console always did, with no laptop sync.

## Ports

| Port | Where | Who connects | Purpose |
|---|---|---|---|
| 8770 | laptop (127.0.0.1), EASM VM | browsers; laptop -> EASM VM (push); portal -> EASM VM (revoke) | EASM console |
| 8080 | laptop (127.0.0.1), Vuln VM | browsers; laptop -> Vuln VM (push); portal -> Vuln VM (revoke) | Vulnerability management |
| 8765 | laptop (127.0.0.1), EDR VM | browsers; laptop -> EDR VM (push); portal -> EDR VM (revoke) | EDR asset console |
| 8700 | EASM VM (laptop optional) | browsers | Sign-in portal |

On the laptop every port is bound to `127.0.0.1` (`BIND_ADDR`), so only the laptop itself can open the consoles.
Host ports can be moved with `EASM_HOST_PORT`, `VULN_HOST_PORT`, `EDR_HOST_PORT`, `PORTAL_HOST_PORT` (laptop, EASM VM,
EDR VM) and `CONSOLE_PORT` (Vuln VM). On the VMs they are bound to `0.0.0.0`.

Health endpoints (used by `sc.py up` / `sc.py status`): EASM `/api/easm/health`, Vuln `/api/health`, EDR
`/api/auth/config`, portal `/api/portal/health`.

## Data flow

### 1. Sign-in (portal -> console)

```
browser ── sign in ──> portal :8700 (EASM VM)
browser <── 302 to http://<module-vm>:<port>/<redeem path>?ticket=pt1.... ──
browser ── GET redeem ──> console: checks signature, audience, time, one use; finds or creates the account;
                          applies the role the portal gave; opens the console's own session cookie
```

- The ticket ("pt1") is HMAC-SHA256 signed with a **secret per module** (`PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`,
  `PORTAL_EDR_SECRET`). Each console's `PORTAL_SECRET` equals its own module's secret, so one console can never mint a
  ticket another console would accept.
- A ticket lives **60 seconds**, may be used **once**, and the clocks may differ by at most **30 seconds**.
- The portal never proxies a console. After the redirect the browser talks to the console directly.
- When an admin switches a module off for a user, disables or deletes them, the portal **posts a revoke ticket** to
  that console (server to server, best effort, 3 s deadline): the console ends that user's sessions at once.

Details: [rbac.md](rbac.md).

### 2. Laptop -> VM sync

Every console on the laptop has a push loop. When `<MOD>_MIRROR_URL` and `<MOD>_MIRROR_TOKEN` are set, it checks every
300 s (`*_MIRROR_SECONDS`) whether its data changed and, if so, sends a consistent snapshot to its VM with
`Authorization: Bearer <token>`. Stored credentials are blanked before they leave the laptop; users, sessions and the
audit log never travel. The VM verifies the checksum and integrity, keeps its own users, keeps a backup of the
previous copy and switches in one transaction.

Details: [sync.md](sync.md).

### 3. Images and settings (laptop -> VM, by file)

The VMs have no internet, so nothing is pulled there. `sc.py bundle` writes one folder per VM with the images
(`docker save`, gzip, SHA-256 in `bundle.json`), the VM's compose file, its `.env` and `sc.py`. You copy the folder
(scp, USB disk) and run `python3 sc.py load` and `python3 sc.py up` on the VM.

## Trust boundaries

| Boundary | What protects it |
|---|---|
| Laptop consoles | Bound to `127.0.0.1` only. Local accounts (EASM `admin` / `EASM_ADMIN_PASSWORD`, EDR Basic `admin` / `EDR_ADMIN_PASSWORD`, Vuln first admin made in the browser). The portal is not used on the laptop by default. |
| Laptop -> VM push | A separate random bearer token per module (`aem_...`, `avm_...`, `edm_...`), compared in constant time; SHA-256 of every snapshot; size limit `*_MIRROR_MAX_MB` (4096). HTTP by default (inside your network / VPN); HTTPS with `*_MIRROR_CA` if you put a TLS proxy in front of a VM. |
| What leaves the laptop | Credentials are blanked (API keys, client secrets, tokens, webhook URLs, passwords); users, sessions, audit logs and sign-in state stay on the laptop. See [sync.md](sync.md). |
| VMs -> outside | EASM VM console: `EASM_ROLE=mirror` + `EASM_OFFLINE=1`, no DNS server (`dns: 127.0.0.1`), a Docker network with IP masquerading off. Vuln VM: `OFFLINE_MODE=1` (the backend refuses every outbound socket and DNS lookup except loopback and the database), database on an `internal` network. EDR VM: in mirror role every outbound connection is refused except to the VM itself; network with masquerading off. |
| Portal -> consoles | The only VM-to-VM traffic: the portal on the EASM VM posts revoke tickets to the Vuln VM (8080) and EDR VM (8765). It runs on its own Docker network for that reason. |
| Browser -> consoles | Each console has its own session cookie, CSRF protection and Origin checks; cookie names never collide (`portal_session`, `easm_session`, `edr_session`, ...). `PORTAL_ONLY=1` on the VMs hides the password form; `?local=1` brings it back for break-glass. |
| Secrets on disk | `deploy/secrets.env`, `deploy/laptop/.env`, `deploy/out/*/.env` and the VMs' `.env` are written with mode 600 and are git-ignored. Every secret is `[A-Za-z0-9_-]` only. |

## Rules that always hold

- **EASM never uses callback / OAST services.** The image has no interactsh client; callback templates are removed
  from the nuclei tree at build time (the build fails if one is left); every tool runs with update checks and cloud
  uploads off; a DNS block list (`EASM_EGRESS_FILTER`, on by default on the laptop) stops lookups of OAST, webhook and
  paste hosts. See `easm/egress.py` and `easm/docs/scan-tool-audit.md`.
- **Version-only CVEs are not findings** in EASM (a CVE matched only on a version string is not reported).
- **VMs never make outbound calls** to the internet. The only traffic that leaves a VM is the portal's revoke push to
  the other two VMs.

## Where things are stored

| Product | Laptop volume | VM volume / folder | Database |
|---|---|---|---|
| EASM | `easm-data` (the same volume the older EASM compose files used) | `easm-mirror-data` (same name as before) | SQLite `/data/easm.db`; mirror backups `/data/mirror-backups/` |
| Vuln | `aether-vuln-db` (or the older `vulnmanagement_db_data`), files `aether-vuln-data` | compose project `vulnmanagement-offline`: database volume `vulnmanagement-offline_db_data`, files in `./data` next to the compose file (`~/aether-sc/vm-vuln/data`) | PostgreSQL 16, database `vuln_platform`; previous copies `vuln_platform__prev_<time>` |
| EDR | `aether-edr-data` (or the older `edr-automate_edr-data`) | `aether-edr-vm-data` | SQLite `/data/edr_assets.db`; sign-ins in `/data/edr_auth.db`; mirror backups `/data/mirror-backups/` |
| Portal | `aether-portal-laptop-data` (only with `--profile portal`) | `aether-portal-data` (same name as before) | SQLite `/data/portal/portal.db` |

## Per-product documentation

Each product keeps its own detailed docs:

- EASM: [`easm/README.md`](../easm/README.md), [`easm/docs/`](../easm/docs/) (scanning, mirror, portal, laptop scanner)
- Vulnerability management: [`vuln/docs/`](../vuln/docs/) (architecture, offline VM, sync, integrations, prioritization)
- EDR asset console: [`edr/docs/README.md`](../edr/docs/README.md), [`edr/docs/deployment.md`](../edr/docs/deployment.md),
  [`edr/docs/security-center.md`](../edr/docs/security-center.md)
- Portal: the docstrings of `portal/app.py`, `portal/store.py`, `portal/ticket.py`, and [rbac.md](rbac.md)
