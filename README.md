# Aether Security Center

One repository for three security products and one shared sign-in portal. On the VM all of them sit behind one
gateway port (stock `caddy:2-alpine`, `deploy/vm-single/Caddyfile`):

| Module | Folder | What it does | Image | On the VM (one port) | Own port |
|---|---|---|---|---|---|
| **Aether EASM** | [`easm/`](easm/) | External attack surface management: discovery, port / service / web scanning, findings, events | `tapasvi11qwe/aether-scan` | `/easm/` | 8770 |
| **Vulnerability management** | [`vuln/`](vuln/) | Vulnerability inventory and prioritization, remediation tickets, OEM / MSP partner portal | `tapasvi11qwe/aether-vuln` (+ `postgres:16-alpine`) | `/vuln/` | 8080 |
| **Aether Prism** (EDR asset console) | [`edr/`](edr/) | CrowdStrike Falcon fleet health, asset inventory, LOB reconciliation, coverage gaps | `tapasvi11qwe/aether-edr` | `/edr/` | 8765 |
| **Sign-in portal** | [`portal/`](portal/) | One sign-in page, users, per-user module access and role (RBAC), audit log | inside all three images (`python -m portal`; deployed from `aether-scan`) | `/` | 8700 |

The **laptop** (with internet) runs all three consoles and does every job that needs the internet (scans, intel
feeds, CrowdStrike / Splunk / Tenable syncs). It pushes each console's data to **one offline VM**, which shows a
read-only copy of every module behind **one port** (the VPN opens one port): the sign-in portal at `/`, the consoles
under `/easm/`, `/vuln/` and `/edr/`. People sign in once on the portal and open the modules an admin has given them,
with a role in each (RBAC). The VM has no internet and keeps its own users.

```
            LAPTOP (internet)                                     ONE VM (no internet), port 8080 only
  ┌──────────────────────────────────────┐                ┌──────────────────────────────────────────────┐
  │ EASM  http://127.0.0.1:8770/easm/    │── push ──┐     │ gateway :8080  /       sign-in portal        │
  │ Vuln  http://127.0.0.1:8080/vuln/    │── push ──┼────>│                /easm/  EASM (read-only)      │
  │ EDR   http://127.0.0.1:8765/edr/     │── push ──┘     │                /vuln/  Vuln (read-only)      │
  └──────────────────────────────────────┘                │                /edr/   EDR (read-only)       │
     images + settings by file: one folder  ──copy──>     └──────────────────────────────────────────────┘
                                                              ▲ browsers (VPN): http://<vm>:8080/
```

Separate VMs per module are still supported (`deploy/vm-easm/`, `vuln/docker-compose.offline.yml`, `deploy/vm-edr/`;
[docs/install-vm.md](docs/install-vm.md)) for a later move.

## Quick start

Laptop (inside WSL on Windows, or any Linux), with Docker running, **one command**:

```bash
cd ~ && git clone https://github.com/Tapasvi48/aether-security-center.git && cd aether-security-center
python3 scripts/sc.py quick --vm 10.0.0.11 --build        # 10.0.0.11 = the VM; add --port N if the open port is not 8080
```

It makes every secret and `.env` file, builds all images, starts the three laptop consoles and writes
`dist/vm-single-<date>/` (all five images, compose file, gateway config, `.env`, `sc.py`, guides; about 1.3 GB).

Copy that folder to the VM (USB, RDP drive, jump host: whatever copy path you have), then in it:

```bash
python3 sc.py load && python3 sc.py up
```

Sign in at `http://<vm>:8080/` as `admin` with the portal password `quick` printed, create users and give each one
modules and roles. Check the sync on the laptop with `python3 scripts/sc.py sync check`.

> The Docker Hub images are not published yet: keep `--build` (it builds from this checkout).

Full guide: [docs/install-single-vm.md](docs/install-single-vm.md).

## Documentation

| | |
|---|---|
| [docs/README.md](docs/README.md) | index |
| [docs/install-single-vm.md](docs/install-single-vm.md) | **the main install guide**: one command on the laptop, two on the VM, one port |
| [docs/architecture.md](docs/architecture.md) | components, the gateway, ports, data flow, trust boundaries |
| [docs/install-laptop.md](docs/install-laptop.md) | Windows + WSL2 + Docker Desktop from zero, or Linux |
| [docs/install-vm.md](docs/install-vm.md) | later: one offline VM per module |
| [docs/rbac.md](docs/rbac.md) | users, module access, roles, break-glass |
| [docs/sync.md](docs/sync.md) | laptop -> VM sync for all three modules |
| [docs/upgrades.md](docs/upgrades.md) | upgrades, rollback, rotating secrets |
| [docs/troubleshooting.md](docs/troubleshooting.md) | symptom -> cause -> fix |
| [docs/reference-env.md](docs/reference-env.md) | every environment variable |
| [docs/external-connections.md](docs/external-connections.md) | every outside connection of each module, and how to switch it off |

## Repository layout

| Path | What |
|---|---|
| `easm/` | Aether EASM: console, scanner, `easm/Dockerfile` (target `console`), its docs in `easm/docs/` |
| `vuln/` | Vulnerability management: `backend/`, `frontend/`, `vuln/Dockerfile`, `docker-compose.offline.yml` (the Vuln VM's compose file), `scripts/offline/vmctl.py`, its docs in `vuln/docs/` |
| `edr/` | EDR asset console: `app/`, `frontend/`, `edr/Dockerfile`, its docs in `edr/docs/` |
| `portal/` | the sign-in portal (`python -m portal`), shipped inside all three images |
| `deploy/laptop/docker-compose.yml` | the laptop: three consoles (+ optional portal) |
| `deploy/vm-single/docker-compose.yml`, `Caddyfile` | **the one VM**: gateway on one port + portal + the three read-only consoles + PostgreSQL |
| `deploy/vm-easm/docker-compose.yml` | later, three VMs: EASM VM (read-only EASM + portal) |
| `deploy/vm-edr/docker-compose.yml` | later, three VMs: EDR VM (read-only EDR console, or standalone) |
| `scripts/sc.py` | the one helper: quick, doctor, setup, build, up, bundle, load, sync, status, logs |
| `deploy/secrets.env`, `deploy/laptop/.env`, `deploy/out/`, `dist/` | generated by `sc.py` (git-ignored: they hold secrets) |
| `docs/` | this documentation |
| `.github/workflows/` | image builds (`aether-scan-image.yml`, `security-center-images.yml`) and tests |
| `VERSION`, `easm/IMAGE_VERSION`, `vuln/IMAGE_VERSION`, `edr/IMAGE_VERSION` | the Security Center version (in `bundle.json`) and each image's version (the tag `sc.py build` adds beside `latest`) |

All three Dockerfiles are built from the repository root (`docker build -f <module>/Dockerfile .`), because each image
also carries `portal/`. The history of both earlier repositories (`Tapasvi48/EDR-automate` and
`Tapasvi48/VulnManagement`, under `vuln/`) is kept in this repository's git history.

## Product documentation

- EASM: [`easm/README.md`](easm/README.md), [`easm/docs/`](easm/docs/)
- Vulnerability management: [`vuln/docs/`](vuln/docs/)
- EDR asset console: [`edr/docs/README.md`](edr/docs/README.md), [`edr/docs/security-center.md`](edr/docs/security-center.md)

## Rules that always hold

- EASM never uses callback / OAST services (no interactsh, callback templates removed, egress block list).
- Version-only CVEs are not findings in EASM.
- The VMs never make outbound calls to the internet. On the single VM only the gateway publishes a port; the consoles,
  the portal and PostgreSQL are on an internal Docker network with no route out.
