# Aether Security Center

One repository for several security products ("modules") and one shared sign-in portal. The modules run on one or
more offline VMs; each VM opens one port, a gateway (stock `caddy:2-alpine`) with every module on that VM under its own
path. One sign-in with one RBAC covers every module on every VM.

| Module | Folder | What it does | Image | Path on its VM | Laptop port |
|---|---|---|---|---|---|
| **Aether EASM** | [`easm/`](easm/) | External attack surface management: discovery, port / service / web scanning, findings, events | `tapasvi11qwe/aether-scan` | `/easm/` | 8770 |
| **VulnManagement** | [`vuln/`](vuln/) | Vulnerability inventory and prioritization, remediation tickets, OEM / MSP partner portal | `tapasvi11qwe/aether-vuln` (+ `postgres:16-alpine`) | `/vuln/` | 8080 |
| **Aether Prism** (EDR asset console) | [`edr/`](edr/) | CrowdStrike Falcon fleet health, asset inventory, LOB reconciliation, coverage gaps | `tapasvi11qwe/aether-edr` | `/edr/` | 8765 |
| **Sign-in portal** | [`portal/`](portal/) | One sign-in page, users, per-user module access and role (RBAC), audit log | runs from `aether-scan` (`python -m portal`) | `/` of the portal VM | 8700 (optional) |

Each module is one folder in [`deploy/modules/`](deploy/modules/) (`module.json`, `vm.yml`, `normal.yml`,
`laptop.yml`). A new module plugs in by adding a folder: the portal shows it, its roles appear in the user editor,
and `sc.py` places it on a VM ([docs/adding-a-module.md](docs/adding-a-module.md), example in
[`examples/hello-module/`](examples/hello-module/)).

The **laptop** (with internet) runs every module's console and does every job that needs the internet (scans, intel
feeds, CrowdStrike / Splunk / Tenable syncs). It pushes each module's data to the VM that module is placed on, where it
is a read-only copy (`sync` mode); each module on a VM can also work on its own (`normal` mode). The VMs have no
internet and keep their own users.

```
            LAPTOP (internet)                                     ONE VM (no internet), port 8080 only
  ┌──────────────────────────────────────┐                ┌──────────────────────────────────────────────┐
  │ EASM  http://127.0.0.1:8770/easm/    │── push ──┐     │ gateway :8080  /       sign-in portal        │
  │ Vuln  http://127.0.0.1:8080/vuln/    │── push ──┼────>│                /easm/  EASM                  │
  │ Prism http://127.0.0.1:8765/edr/     │── push ──┘     │                /vuln/  VulnManagement        │
  └──────────────────────────────────────┘                │                /edr/   Aether Prism          │
   images + settings: one folder per VM ──── copy ────>   └──────────────────────────────────────────────┘
                                                              ▲ browsers (VPN): http://<vm>:8080/

  Several VMs:  vm1 :8080  /  portal, /easm/     vm2 :8080  /vuln/, /edr/  (/ redirects to vm1)
```

## Quick start

Laptop (inside WSL on Windows, or any Linux), with Docker running, **one command**:

```bash
cd ~ && git clone https://github.com/Tapasvi48/aether-security-center.git && cd aether-security-center
python3 scripts/sc.py quick --vm 10.0.0.11 --build        # one VM; add --port N if the open port is not 8080
# or several VMs, each with its own port ("portal" marks the VM with the sign-in page):
python3 scripts/sc.py quick --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln,edr --build
```

It makes every secret and `.env` file, builds the images, starts the laptop consoles and writes one folder per VM:
`dist/vm-single-<date>/` for one VM, `dist/vm1-<date>/`, `dist/vm2-<date>/`, ... for several (images, compose files,
gateway config, `.env`, `sc.py`, docs).

Copy each folder to its VM (USB, RDP drive, jump host: whatever copy path you have), then in it:

```bash
python3 sc.py load && python3 sc.py up
```

Sign in at the portal VM (`http://<vm>:8080/`) as `admin` with the portal password `quick` printed, create users and
give each one modules and roles. Check the sync on the laptop with `python3 scripts/sc.py sync check`.

> The Docker Hub images are not published yet: keep `--build` (it builds from this checkout).

Full guides: [docs/install-single-vm.md](docs/install-single-vm.md) (one VM),
[docs/install-multi-vm.md](docs/install-multi-vm.md) (several VMs).

## Documentation

| | |
|---|---|
| [docs/README.md](docs/README.md) | index |
| [docs/install-single-vm.md](docs/install-single-vm.md) | **one VM**: one command on the laptop, two on the VM, one port |
| [docs/install-multi-vm.md](docs/install-multi-vm.md) | **two, three or more VMs**, each with its own port; moving later |
| [docs/architecture.md](docs/architecture.md) | module registry, topology, gateway per VM, one sign-in, sync and modes, trust boundaries |
| [docs/install-laptop.md](docs/install-laptop.md) | Windows + WSL2 + Docker Desktop from zero, or Linux |
| [docs/install-vm.md](docs/install-vm.md) | preparing an offline VM, what runs there, earlier installs |
| [docs/rbac.md](docs/rbac.md) | users, module access, roles, break-glass |
| [docs/sync.md](docs/sync.md) | laptop -> VM sync for each module |
| [docs/adding-a-module.md](docs/adding-a-module.md) | the contract for a new module, step by step with the hello module |
| [docs/upgrades.md](docs/upgrades.md) | upgrades, rollback, rotating secrets |
| [docs/troubleshooting.md](docs/troubleshooting.md) | symptom -> cause -> fix |
| [docs/reference-env.md](docs/reference-env.md) | every environment variable |
| [docs/external-connections.md](docs/external-connections.md) | every outside connection of each module, and how to switch it off |

## Repository layout

| Path | What |
|---|---|
| `easm/` | Aether EASM: console, scanner, `easm/Dockerfile` (target `console`), its docs in `easm/docs/` |
| `vuln/` | VulnManagement: `backend/`, `frontend/`, `vuln/Dockerfile`, `scripts/offline/vmctl.py`, its docs in `vuln/docs/` |
| `edr/` | Aether Prism: `app/`, `frontend/`, `edr/Dockerfile`, its docs in `edr/docs/` |
| `portal/` | the sign-in portal (`python -m portal`): module registry (`registry.py`), users and roles, tickets |
| `deploy/modules/<id>/` | **the module registry**: one folder per module (`module.json`, `vm.yml`, `normal.yml`, `laptop.yml`) |
| `deploy/base/` | `vm-base.yml` (gateway + networks on every VM), `portal.yml` (the portal VM), `laptop-base.yml` (laptop) |
| `deploy/tests/` | tests of `sc.py` (topology, registry, generated files) |
| `examples/hello-module/` | a minimal example module (stdlib Python) and its registry folder `module/` |
| `scripts/sc.py` | the one helper: quick, doctor, modules, setup, build, up, bundle, load, sync, mode, status, logs |
| `deploy/topology.json`, `deploy/secrets.env`, `deploy/laptop/.env`, `deploy/laptop/generated.yml`, `deploy/out/`, `dist/` | generated by `sc.py` (git-ignored: they hold secrets and addresses) |
| `deploy/vm-single/`, `deploy/laptop/docker-compose.yml`, `deploy/vm-easm/`, `deploy/vm-edr/`, `vuln/docker-compose.offline.yml` | legacy compose files of earlier installs; `sc.py` no longer uses them |
| `docs/` | this documentation |
| `.github/workflows/` | image builds (`aether-scan-image.yml`, `security-center-images.yml`) and tests |
| `VERSION`, `easm/IMAGE_VERSION`, `vuln/IMAGE_VERSION`, `edr/IMAGE_VERSION` | the Security Center version (in `bundle.json`) and each image's version (the tag `sc.py build` adds beside `latest`) |

The Dockerfiles are built from the repository root (`docker build -f <module>/Dockerfile .`), because the images also
carry `portal/`. The history of both earlier repositories (`Tapasvi48/EDR-automate` and `Tapasvi48/VulnManagement`,
under `vuln/`) is kept in this repository's git history.

## Product documentation

- EASM: [`easm/README.md`](easm/README.md), [`easm/docs/`](easm/docs/)
- VulnManagement: [`vuln/docs/`](vuln/docs/)
- Aether Prism: [`edr/docs/README.md`](edr/docs/README.md), [`edr/docs/security-center.md`](edr/docs/security-center.md)

## Rules that always hold

- EASM never uses callback / OAST services (no interactsh, callback templates removed, egress block list).
- Version-only CVEs are not findings in EASM.
- The VMs never make outbound calls to the internet. On every VM only the gateway publishes a port; the modules, the
  portal and PostgreSQL are on an internal Docker network with no route out. With several VMs the only traffic between
  them is the portal's sign-out push to the other VMs' gateway ports.
