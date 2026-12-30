# Architecture

Aether Security Center is one repository holding several security products ("modules") and one shared sign-in
portal. The modules today are Aether EASM, VulnManagement and Aether Prism (the EDR asset console). More can be added
later without changing the portal or the helper script ([adding-a-module.md](adding-a-module.md)).

The pattern is always the same:

- The **laptop** has internet. It runs every module's full console and does all work that needs the internet.
- One or more **offline VMs** (no internet) show the modules to people. Each module runs on exactly one VM.
- Each VM opens **one port**: a gateway (Caddy) that puts the modules on that VM under `/<module>/`.
- One VM also runs the **sign-in portal** at `/`. People sign in there once and open every module they were given,
  on any VM (one RBAC for all modules).
- The laptop **pushes** each module's data to the VM it is placed on (a read-only copy). Each module on a VM can also
  work on its own instead ("normal" mode).
- Images and settings reach the VMs **by file**: one bundle folder per VM.

## Components

| Component | Folder | Image | Inside port | What it is |
|---|---|---|---|---|
| **Aether EASM** | `easm/` | `tapasvi11qwe/aether-scan` (`easm/Dockerfile`, target `console`) | 8770 | External attack surface: seeds, assets, services, findings, scans, events. Holds every scan tool. |
| **VulnManagement** | `vuln/` | `tapasvi11qwe/aether-vuln` (`vuln/Dockerfile`) + stock `postgres:16-alpine` | 8080 | Vulnerability inventory, prioritization, remediation tickets, OEM / MSP partner portal. |
| **Aether Prism** | `edr/` | `tapasvi11qwe/aether-edr` (`edr/Dockerfile`) | 8765 | The EDR asset console: CrowdStrike Falcon fleet health, asset inventory, LOB reconciliation, coverage gaps. |
| **Sign-in portal** | `portal/` | runs from the EASM image (`python -m portal`) | 8700 | One sign-in page with a tile per module, users, per-user module access and role, audit log. |
| **Gateway** | generated `Caddyfile` | stock `caddy:2-alpine` (`GATEWAY_IMAGE`) | the VM's one port (`SC_PORT`, default 8080) | The only published port of a VM. Sends `/<module>/*` to each module on that VM. |
| **Helper** | `scripts/sc.py` | (Python 3.8+, standard library only) | | Writes every settings file, builds images, makes bundles, installs on the VM, switches modes, runs the sync checks. |

The Dockerfiles are built **from the repository root** (the images also copy `portal/`).
`python3 scripts/sc.py build [module|all]` does it and tags each image with `:latest` and its own version
(`easm/IMAGE_VERSION`, `vuln/IMAGE_VERSION`, `edr/IMAGE_VERSION`).

Each console serves under its own path prefix (`EASM_BASE_PATH=/easm`, `VULN_BASE_PATH=/vuln`, `EDR_BASE_PATH=/edr`).
Paths without the prefix keep working, and `GET /` redirects to the prefix. So the same image runs behind a gateway
and on the laptop (`http://127.0.0.1:8770/easm/`, `:8080/vuln/`, `:8765/edr/`). The Vuln and Prism web UIs are built
for their prefix (Docker build args `VULN_BASE_PATH`, `EDR_BASE_PATH`, same defaults).

## The module registry: `deploy/modules/<id>/`

Every module is one folder. `sc.py` reads every folder in `deploy/modules/` that has a `module.json`, so adding a
module means adding a folder (and building its image).

| File | Required | What it is |
|---|---|---|
| `module.json` | yes | who the module is: id, name, icon, roles, base path, service and port, health path, image, SSO paths, sync settings |
| `vm.yml` | yes | compose fragment for a VM: the module's service(s), in sync (read-only copy) mode by default |
| `normal.yml` | no | compose override that switches the module to normal mode (works on its own). Without it, `sc.py mode <id> normal` refuses |
| `laptop.yml` | yes | compose fragment for the laptop: the full console, with a port on `127.0.0.1` |

The `module.json` fields that matter for the architecture:

| Field | Example (Prism) | Used for |
|---|---|---|
| `id` | `edr` | the module's name everywhere: topology, ticket audience, the portal's role table |
| `name`, `short`, `blurb`, `icon`, `color`, `order` | `Aether Prism`, ... | the portal tile |
| `base_path` | `/edr` | the gateway route and the URL prefix (default `/<id>`) |
| `service`, `internal_port` | `aether-edr`, `8765` | where the gateway sends `/edr/*` on the VM |
| `health` | `/api/auth/config` | health check, relative to the base path (`sc.py up` / `status`) |
| `env_prefix` | `EDR` | names the portal secret `PORTAL_EDR_SECRET` and the portal's `PORTAL_EDR_URL` / `_INTERNAL_URL` |
| `roles`, `org_roles` | `viewer`, `admin` | the roles an admin can pick in the portal (`none` is implicit) |
| `sso.redeem`, `sso.revoke` | `/api/auth/portal`, `/api/auth/portal/revoke` | sign-in ticket hand-off and sign-out push, relative to the base path |
| `image` | `{hub}/aether-edr`, `edr/Dockerfile` | how `sc.py build` makes the image and which `.env` key names it (`EDR_IMAGE`) |
| `sync` | `supported: true`, `EDR_MODE`, `EDR_MIRROR_URL`, ... | laptop -> VM push and the sync / normal mode switch |

`python3 scripts/sc.py modules` lists the registry and where each module is placed. The full field list, with an
annotated example: [adding-a-module.md](adding-a-module.md).

## The topology: `deploy/topology.json`

Which VM runs which modules. `sc.py setup` (or `quick`) writes it from the `--vm` options:

```bash
# one VM, everything, one port (the default)
python3 scripts/sc.py quick --vm 10.0.0.11 --build
# several VMs, each with its own port; "portal" marks the VM with the sign-in page (else the first VM)
python3 scripts/sc.py quick --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln,edr --build
```

The second command writes:

```json
[
  {"name": "vm1", "host": "10.0.0.11", "port": 8080, "scheme": "http", "modules": ["easm"], "portal": true},
  {"name": "vm2", "host": "10.0.0.12", "port": 8080, "scheme": "http", "modules": ["vuln", "edr"], "portal": false}
]
```

Rules (checked by `sc.py`):

- One `--vm` without `=` puts every module and the portal on that VM. Its name is `vm-single` (the same name, install
  folder and compose project as earlier single-VM installs, so they upgrade in place).
- Several `--vm`: each lists its modules after `=`. The VMs are named `vm1`, `vm2`, ... **in the order given**.
- Exactly one VM hosts the portal: the one whose list has `portal`, else the first.
- Each module is placed at most once. A module placed on no VM runs on the laptop only.
- `https://HOST:PORT=...` makes that VM's gateway speak HTTPS ([HTTPS](#https)).

`topology.json` is git-ignored (it holds your addresses). `setup` without `--vm` reuses it.

## What `sc.py setup` writes for each VM: `deploy/out/<vm>/`

| File | What |
|---|---|
| `.env` | the VM's settings and secrets: image names, gateway port and site, `PORTAL_URL`, each module's secrets and mode |
| `vm-base.yml` | the gateway (Caddy) and the Docker networks; compose project `aether-sc` |
| `portal.yml` | the portal service (portal VM only) |
| `<id>.vm.yml`, `<id>.normal.yml` | copies of each placed module's `vm.yml` and `normal.yml` |
| `generated.yml` | gateway `depends_on`; on the portal VM each module's portal secret and addresses |
| `Caddyfile`, `Caddyfile.https` | the gateway's routes for this VM (plain HTTP, and the HTTPS variant) |
| `modules.json` | the portal's module list (portal VM only): one entry per placed module with its browser URL and the URL the portal server uses |
| `stage.json` | what the VM-side commands read (copied into `bundle.json` by `sc.py bundle`) |

`sc.py bundle` adds the images and makes `dist/<vm>-<date>/` from this folder. On the VM, `sc.py up` installs it into
`~/aether-sc/<vm>/` and runs:

```
docker compose -f vm-base.yml [-f portal.yml] -f <id>.vm.yml ... -f generated.yml [-f <id>.normal.yml ...]
```

(a module's `normal.yml` is added when its mode is `normal`). `sc.py up` also writes this list as `COMPOSE_FILE` into
the installed `.env`, so a plain `docker compose ps` in `~/aether-sc/<vm>/` uses the same files.

## The gateway on each VM

Every VM runs `aether-gateway` (stock Caddy) on its one port. The Caddyfile is generated from the topology and the
registry:

| Request | Portal VM | Any other VM |
|---|---|---|
| `/<base>` and `/<base>/*` of a module on this VM | that module (`<service>:<internal_port>`), path unchanged | the same |
| `/` | the portal | `302` redirect to the portal VM's `/` |
| anything else | the portal (its page, `/api/portal/...`, fonts) | `404` |

Request bodies up to 8 GB and 30-minute requests are allowed (the laptop's pushes). Plain HTTP by default; HTTPS with
a certificate from Caddy's own CA as an option. Do not edit the Caddyfile by hand: the next bundle replaces it.

## One sign-in and RBAC for every module

```
browser ── sign in ──> portal (portal VM, /)
browser ── click a tile ──> /api/portal/go/<module>
browser <── 302 to <module URL><sso.redeem>?ticket=pt1....   (same VM: /edr/...; other VM: http://10.0.0.12:8080/edr/...)
browser ── GET ──> module: checks signature, audience, time, single use; applies the role; opens its own session
```

- **The portal's module list** comes from `modules.json` (`SC_MODULES_FILE=/etc/aether/modules.json` in the portal
  container), written by `sc.py` from the registry and the topology. Names, icons, colours and roles on the portal
  page all come from that list. Without the file the portal offers the three built-in modules.
- **Tickets** ("pt1", HMAC-SHA256, `portal/ticket.py`) live **60 seconds**, are **single use**, and are addressed to
  one module (audience = the module id). Clocks may differ by at most 30 seconds, so **every VM must agree on the time
  within 30 seconds**.
- **One secret per module**: `PORTAL_<PREFIX>_SECRET` (`PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`,
  `PORTAL_EDR_SECRET`, `PORTAL_HELLO_SECRET`, ...). The portal VM's `.env` holds every placed module's secret; each
  module's VM holds that module's secret, which its container reads as `PORTAL_SECRET`. One module can never mint a
  ticket another module would accept. `sc.py setup` makes them all.
- **Addresses** (in `modules.json`; `PORTAL_<PREFIX>_URL` / `_INTERNAL_URL` in the portal's environment win):

  | Module on | Browser URL | URL the portal server uses (revoke push) |
  |---|---|---|
  | the portal VM | `/edr` (same origin) | `http://aether-edr:8765/edr` (internal network) |
  | another VM | `http://10.0.0.12:8080/edr` | `http://10.0.0.12:8080/edr` (through that VM's gateway) |

- **Signed-out browsers**: each module's `PORTAL_URL` is `/` on the portal VM and the portal VM's address on the
  others (`sc.py` writes it). A module sends a signed-out browser to `<PORTAL_URL>/?app=<id>`; after sign-in the portal
  sends it straight into that module. `PORTAL_ONLY=1` hides the modules' own password forms (`?local=1` brings them
  back for break-glass).
- **Revoke push across VMs**: when an admin switches a module off for a user, or disables or deletes the user, the
  portal posts a signed revoke ticket to `<internal URL><sso.revoke>` (3-second deadline, best effort, recorded in the
  audit log). The module ends that user's sessions at once. For a module on another VM this call goes from the portal
  VM to that VM's gateway port, so **every VM's port must be reachable from the portal VM**.
- **New modules**: a module added to the registry appears in the portal by itself. Every existing user, the admins
  included, has it **off** until an admin switches it on (Users page). Roles: [rbac.md](rbac.md).

## Laptop -> VM sync, per module

Each laptop console whose module has sync pushes to the VM its module is placed on, at that VM's gateway plus the
module's base path:

| Module | Laptop setting | Pushes to (the two-VM example above) |
|---|---|---|
| EASM | `EASM_MIRROR_URL` + `EASM_MIRROR_TOKEN` | `http://10.0.0.11:8080/easm` |
| VulnManagement | `VULN_MIRROR_URL` + `VULN_MIRROR_TOKEN` | `http://10.0.0.12:8080/vuln` |
| Aether Prism | `EDR_MIRROR_URL` + `EDR_MIRROR_TOKEN` | `http://10.0.0.12:8080/edr` |

A separate random token per module, every 300 s when the data changed, credentials blanked, the VM's own users never
overwritten. A module placed on no VM gets an empty URL (no push). Details: [sync.md](sync.md).

**Modes.** Each module on a VM runs in one of two modes, set on that VM with
`python3 sc.py mode <module|all> <sync|normal>`:

| Mode | What it is | Laptop pushes |
|---|---|---|
| `sync` (default) | read-only copy of the laptop's console (`EASM_ROLE` / `VULN_ROLE` / `EDR_ROLE` = `mirror`) | accepted |
| `normal` | a full console with its own data on that VM (`normal.yml` added) | refused |

The mode is stored in the VM's `.env` (`EASM_MODE`, `VULN_MODE`, `EDR_MODE`). A module without sync (such as the
example hello module) always runs as a normal module.

## Networks: what can leave a VM

| Docker network | Members | Route out of the VM |
|---|---|---|
| `apps` (`internal: true`) | every module, its database, the portal, the gateway | **none** |
| `edge` | the gateway only | yes: it publishes the one port |
| `egress` | the portal, only when the modules sit on more than one VM (for revoke pushes); EASM and Aether Prism in **normal** mode | yes: whatever the VM itself can reach |

VulnManagement in normal mode stays on `apps` only and keeps `OFFLINE_MODE=1`. On top of the networks, each console
refuses outbound calls in code when it is a read-only copy ([external-connections.md](external-connections.md)). The
VMs have no internet, so `egress` only reaches the other VMs (or targets on the VM's own network).

## Pictures

### One VM, one port (the default)

```
             LAPTOP (internet)                                ONE VM "vm-single" (no internet), ONE port
  ┌─────────────────────────────────────┐          ┌────────────────────────────────────────────────────┐
  │ EASM  http://127.0.0.1:8770/easm/   │─ push ─┐ │ aether-gateway :8080   (the only published port)   │
  │ Vuln  http://127.0.0.1:8080/vuln/   │─ push ─┼─>   /        sign-in portal (aether-portal)         │
  │ Prism http://127.0.0.1:8765/edr/    │─ push ─┘ │   /easm/   EASM           (sync or normal)         │
  └─────────────────────────────────────┘          │   /vuln/   VulnManagement (+ aether-vuln-db)       │
   scans, intel feeds, CrowdStrike / Splunk /      │   /edr/    Aether Prism                            │
   Tenable syncs: all that needs the internet      │ network "apps": internal, no route out             │
                                                   └────────────────────────────────────────────────────┘
        bundle folder dist/vm-single-<date>/ ── copy ──>    ▲ browsers (VPN): http://<vm>:8080/
```

### Three VMs, each with its own port

`--vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln --vm 10.0.0.13:9090=edr`

```
                               LAPTOP (internet, consoles on 127.0.0.1)
              EASM :8770                Vuln :8080                 Prism :8765
                  │ push                    │ push                     │ push
                  v                         v                          v
   vm1 10.0.0.11:8080 (portal)    vm2 10.0.0.12:8080          vm3 10.0.0.13:9090
  ┌───────────────────────────┐  ┌───────────────────────────┐  ┌───────────────────────────┐
  │ gateway :8080             │  │ gateway :8080             │  │ gateway :9090             │
  │  /       sign-in portal   │  │  /vuln/  VulnManagement   │  │  /edr/   Aether Prism     │
  │  /easm/  EASM             │  │          + aether-vuln-db │  │  /       302 to vm1       │
  │                           │  │  /       302 to vm1       │  │                           │
  └─────────────┬─────────────┘  └─────────────▲─────────────┘  └─────────────▲─────────────┘
                └────── revoke pushes ─────────┴────────────────────────────────┘
   browsers: sign in at http://10.0.0.11:8080/, then each tile opens /easm/ on vm1,
   http://10.0.0.12:8080/vuln/ on vm2 or http://10.0.0.13:9090/edr/ on vm3
   one bundle per VM: dist/vm1-<date>/, dist/vm2-<date>/, dist/vm3-<date>/
```

## Ports

| Where | Port | Who connects |
|---|---|---|
| each VM | its gateway port (`SC_PORT`; 8080 unless `--vm HOST:PORT`) | browsers; the laptop (pushes of the modules on that VM); the portal VM (revoke pushes), for a VM without the portal |
| each VM, inside | 8770, 8080, 8765, 8700, 5432, ... | only the gateway and the portal, on the internal `apps` network: **not published** |
| laptop | `127.0.0.1:8770` EASM, `127.0.0.1:8080` Vuln, `127.0.0.1:8765` Prism, `127.0.0.1:8700` portal (optional) | the laptop itself (`BIND_ADDR=127.0.0.1`) |

Health endpoints through a gateway: `/api/portal/health` (portal VM), `/easm/api/easm/health`, `/vuln/api/health`,
`/edr/api/auth/config` (each on the VM that hosts the module).

## Images and settings: by file

The VMs have no internet, so nothing is pulled there. `sc.py bundle` (or `quick`) writes one folder per VM,
`dist/<vm>-<YYYYMMDD-HHMM>/`, with only that VM's images (`docker save`, gzip, SHA-256 in `bundle.json`), its compose
files, Caddyfiles, `.env`, `modules.json` on the portal VM, `sc.py` and this `docs/` folder. The portal VM's bundle
also carries the EASM image when EASM sits elsewhere, because the portal runs from it. Copy each folder to its VM and
run `python3 sc.py load && python3 sc.py up` there.

## HTTPS

Per VM: give that VM as `https://HOST:PORT=...` (or `--scheme https` for all). Its gateway then uses
`Caddyfile.https` with a certificate from Caddy's **own CA** (no internet needed; each VM has its own CA in its
volume `aether-gateway-data`). What that means today:

| Connection | Works with HTTPS? |
|---|---|
| browsers -> any VM | yes; browsers warn until that VM's CA is trusted |
| laptop pushes -> a VM | yes, once the laptop trusts that VM's CA (`<PREFIX>_MIRROR_CA`, [install-single-vm.md](install-single-vm.md#https-option)) |
| portal revoke push -> another VM with HTTPS | **fails the certificate check**: the portal container has no setting to trust another VM's CA. The audit log records the failed push; the removal still applies at the user's next portal sign-in, and the module's own session ends at its idle / absolute limit |

So, with several VMs, plain HTTP inside the VPN is the setup that works end to end today. If you need HTTPS, use it
on the portal VM only, or accept that sign-out pushes to HTTPS VMs fail as described.

## Trust boundaries

| Boundary | What protects it |
|---|---|
| Laptop consoles | bound to `127.0.0.1`; local accounts (EASM `admin`, Prism Basic `admin`, a Vuln admin made in the browser). The laptop does not use the portal by default |
| Laptop -> VM push | a separate random bearer token per module (`aem_...`, `avm_...`, `edm_...`), compared in constant time; SHA-256 of every snapshot; size limit `*_MIRROR_MAX_MB` (4096) |
| What leaves the laptop | credentials blanked; users, sessions, audit logs and sign-in state stay on the laptop ([sync.md](sync.md)) |
| The one port per VM | only `aether-gateway` publishes a port. Modules, portal and databases sit on `apps` (`internal: true`). Consoles believe `X-Forwarded-*` only from the gateway's private network |
| Portal -> modules | signed tickets with one secret per module; revoke pushes over the internal network (same VM) or to the other VM's gateway port |
| VMs -> outside | the `internal` network, plus each console's own guard in sync mode (EASM `EASM_ROLE=mirror`, `EASM_OFFLINE=1`, no DNS; Vuln `OFFLINE_MODE=1`; Prism refuses every non-loopback connection in mirror role) |
| Browser -> modules | each console has its own session cookie, CSRF protection and Origin checks; cookie names never collide |
| Secrets on disk | `deploy/secrets.env`, `deploy/laptop/.env`, `deploy/out/*/.env` and the VMs' `.env` are mode 600 and git-ignored; every secret is `[A-Za-z0-9_-]` only |

## Where data is stored

Volume names are the same on whichever VM a module runs, and the same as earlier single-VM installs.

| Module | Laptop volume | VM volume | Database |
|---|---|---|---|
| EASM | `easm-data` | `easm-mirror-data` | SQLite `/data/easm.db`; mirror backups `/data/mirror-backups/` |
| VulnManagement | `aether-vuln-db` (or the older `vulnmanagement_db_data`), files `aether-vuln-data` | database `aether-vuln-vm-db` (`VULN_DB_VOLUME`), files `aether-vuln-vm-data` | PostgreSQL 16, `vuln_platform`; previous copies `vuln_platform__prev_<time>` |
| Aether Prism | `aether-edr-data` (or the older `edr-automate_edr-data`) | `aether-edr-vm-data` | SQLite `/data/edr_assets.db`, sign-ins `/data/edr_auth.db` |
| Portal | `aether-portal-laptop-data` (only with `--profile portal`) | `aether-portal-data` (portal VM) | SQLite `/data/portal/portal.db` |
| Gateway | | `aether-gateway-data` (Caddy's own CA, HTTPS) | |

A volume stays on the VM where it was made. Moving a module to another VM does not move its volume:
[install-multi-vm.md](install-multi-vm.md#moving-later-from-one-vm-to-several).

## Rules that always hold

- **EASM never uses callback / OAST services.** No interactsh client in the image, callback templates removed from the
  nuclei tree at build time, update checks and cloud uploads off, and a DNS block list (`EASM_EGRESS_FILTER`) for OAST,
  webhook and paste hosts. See `easm/egress.py` and `easm/docs/scan-tool-audit.md`.
- **Version-only CVEs are not findings** in EASM.
- **VMs never make outbound calls to the internet.** With several VMs the only traffic between them is the portal's
  revoke push to the other VMs' gateway ports (and browsers moving between VMs).

## Per-product documentation

- EASM: [`easm/README.md`](../easm/README.md), [`easm/docs/`](../easm/docs/)
- VulnManagement: [`vuln/docs/`](../vuln/docs/)
- Aether Prism: [`edr/docs/README.md`](../edr/docs/README.md), [`edr/docs/security-center.md`](../edr/docs/security-center.md)
- Portal: the docstrings of `portal/app.py`, `portal/registry.py`, `portal/store.py`, `portal/ticket.py`; [rbac.md](rbac.md)
