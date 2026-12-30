# Install: one VM, one port (the default)

Everything runs on **one offline VM** and is reached through **one port** (8080 by default), because the VPN opens
one port to the VM. The laptop (with internet) does all the work and pushes its data to the VM through that same
port. Moving to one VM per module later is covered at the end ([Moving to three VMs later](#moving-to-three-vms-later)).

> This file is also copied into the VM bundle folder. Commands that start with `python3 sc.py` run **in the bundle
> folder on the VM**; commands that start with `python3 scripts/sc.py` run **in the repository folder on the laptop**.

## What you get

```
             LAPTOP (internet)                                ONE VM (no internet), ONE port open
  ┌─────────────────────────────────────┐            ┌───────────────────────────────────────────────────┐
  │ EASM   http://127.0.0.1:8770/easm/  │── push ──┐ │ aether-gateway (Caddy) :8080, the only open port  │
  │ Vuln   http://127.0.0.1:8080/vuln/  │── push ──┼─>  /        sign-in portal                          │
  │ EDR    http://127.0.0.1:8765/edr/   │── push ──┘ │  /easm/   EASM (read-only copy)                   │
  └─────────────────────────────────────┘            │  /vuln/   vulnerability mgmt (read-only copy)     │
    scans, intel feeds, CrowdStrike / Splunk /       │  /edr/    EDR asset console (read-only copy)      │
    Tenable syncs: all that needs the internet       │ internal Docker network, no route out:            │
                                                     │  aether-portal, aether-easm, aether-vuln,         │
       browsers (VPN) ── http://<vm>:8080/ ──────────>  aether-vuln-db (postgres), aether-edr            │
                                                     └───────────────────────────────────────────────────┘
```

| Address on the VM | What |
|---|---|
| `http://<vm>:8080/` | the **sign-in portal**: one sign-in page, then a tile for each module the user may open |
| `http://<vm>:8080/easm/` | Aether EASM |
| `http://<vm>:8080/vuln/` | vulnerability management (prioritization) |
| `http://<vm>:8080/edr/` | EDR asset console |

- Only the gateway publishes a port. The consoles, the portal and PostgreSQL sit on an internal Docker network
  (`internal: true`): they cannot reach anything outside the VM, and nothing outside can reach them except through
  the gateway.
- Each console on the VM is a **read-only copy** of the laptop's console and keeps its own users and sign-ins.
  Each module can also work on its own instead ([below](#each-module-sync-only-or-normal)).
- Access is controlled in the portal: per user, each module on or off and a role in each module ([rbac.md](rbac.md)).
- The laptop's three consoles push through the same port: `http://<vm>:8080/easm`, `http://<vm>:8080/vuln`,
  `http://<vm>:8080/edr`.

Files: `deploy/vm-single/docker-compose.yml` (project `aether-sc`) and `deploy/vm-single/Caddyfile` (the gateway,
stock `caddy:2-alpine`).

## Prerequisites

**Laptop** (Windows + WSL2 + Docker Desktop, or Linux; setup from zero in [install-laptop.md](install-laptop.md),
sections A and B):

- Docker with `docker compose` v2, Python 3.8+, `git`.
- This repository cloned **inside WSL** (`~/aether-security-center`), not on `/mnt/c/...`.
- Internet for the image build (Docker Hub base images, Debian, PyPI, npm, Go modules, GitHub).
- About 20 GB free disk: the five images take about 5 GB, plus the build cache and the bundle (about 1.3 GB).
- If older stacks run on the laptop (old EDR-automate or VulnManagement compose files), stop them first, without
  `-v`: [install-laptop.md, C2](install-laptop.md#c2-if-you-ran-the-older-stacks-on-this-laptop-stop-them-first).
  Their data volumes are picked up automatically.

**VM** (no internet):

- Docker Engine with the compose v2 plugin (`docker compose version` must answer), installed from offline media:
  [install-vm.md, 1.1](install-vm.md#11-docker-engine--compose-plugin-from-offline-media).
- Python 3.8+ (`python3 --version`).
- About 10 GB free disk (the loaded images take about 5 GB, plus the data).
- One TCP port reachable from the VPN: **8080** by default (any other with `--port`).
- A way to copy one folder of about **1.3 GB** to the VM. The VPN opens one port only, so `scp` may not work: use
  whatever file copy path you use today (USB disk, an RDP shared drive, a jump host, ...).

Nothing is pulled or built on the VM.

## 1. Laptop: one command

```bash
cd ~/aether-security-center
python3 scripts/sc.py doctor                                   # optional: checks Docker, the folder, .env files
python3 scripts/sc.py quick --vm 10.0.0.11 --build             # 10.0.0.11 = the VM as the laptop and browsers reach it
```

The images are **not on Docker Hub yet**, so `--build` is needed today (it builds them from this checkout). Without
`--build`, `quick` pulls the images that are missing on the laptop. With `--build` it always rebuilds all three from
this checkout (so a `git pull` followed by `quick --build` ships the new code).

`quick` does, in order:

| Step | What |
|---|---|
| 1/3 settings and secrets | makes every secret once in `deploy/secrets.env` (reused on later runs), writes `deploy/laptop/.env` (the laptop consoles, with `EASM_MIRROR_URL=http://<vm>:8080/easm`, `VULN_MIRROR_URL=http://<vm>:8080/vuln`, `EDR_MIRROR_URL=http://<vm>:8080/edr` and their tokens) and `deploy/out/vm-single/.env` (the VM). Prints the sign-in address and the portal admin password |
| 2/3 images + the bundle | every image (built with `--build`, else pulled when missing), then `dist/vm-single-<YYYYMMDD-HHMM>/` |
| 3/3 the laptop consoles | starts the three consoles on the laptop and waits until they answer |

Options:

| Option | Default | Meaning |
|---|---|---|
| `--vm` | (required) | the VM's address (IP or host name) as the laptop and browsers reach it |
| `--port` | `8080` | the one port open on the VM |
| `--build` | off | build the images from this checkout (needed until the images are on Docker Hub) |
| `--ca FILE` | none | root CA (PEM) of a TLS-inspecting proxy, used during `--build` only |
| `--scheme` | `http` | `https` for the [HTTPS option](#https-option) |
| `--tag` | `latest` | image tag written into the `.env` files |
| `--tz` | `Asia/Kolkata` | time zone of every container |
| `--laptop-name` | `laptop` | how the VM's "read-only copy" banners name the laptop |
| `--out` | `dist/` | where the bundle folder goes |
| `--no-laptop` | off | only make the VM bundle; do not start the laptop consoles |

The bundle folder holds:

| File | What |
|---|---|
| `images.tar.gz` | all five images: `aether-scan` (EASM + portal), `aether-vuln`, `aether-edr`, `postgres:16-alpine`, `caddy:2-alpine` |
| `docker-compose.yml`, `Caddyfile` | the VM's compose file and gateway configuration |
| `.env` | the VM's settings and secrets (mode 600; treat it like a password) |
| `sc.py`, `bundle.json` | the helper, and the image list with the SHA-256 of `images.tar.gz`, `docker-compose.yml` and `Caddyfile` |
| `install-single-vm.md`, `install-vm.md`, `troubleshooting.md` | these guides |

The laptop consoles (signed in locally, not through the portal):

| Console | Address | Sign-in |
|---|---|---|
| EASM | http://127.0.0.1:8770/easm/ | `admin` / `EASM_ADMIN_PASSWORD` from `deploy/laptop/.env` (new volume only; an existing one keeps its users) |
| Vulnerability management | http://127.0.0.1:8080/vuln/ | a new database shows a setup screen: create the first admin; an existing one keeps its accounts |
| EDR asset console | http://127.0.0.1:8765/edr/ | the browser asks for `admin` / `EDR_ADMIN_PASSWORD` (Basic sign-in) |

`http://127.0.0.1:8770/` (and `:8080/`, `:8765/`) redirect to these.

The same, step by step (what `quick` runs):

```bash
python3 scripts/sc.py setup --single-vm 10.0.0.11 --port 8080
python3 scripts/sc.py bundle single --build
python3 scripts/sc.py up laptop
```

## 2. Copy the bundle to the VM

Copy the **whole** `dist/vm-single-<date>/` folder (about 1.3 GB) to the VM, for example into your home folder.
Keep the files together. `sc.py load` checks the SHA-256 of `images.tar.gz`, `docker-compose.yml` and `Caddyfile`, so
a copy that was cut short is caught before anything is loaded.

## 3. VM: two commands

```bash
cd ~/vm-single-<date>
python3 sc.py load      # checks the SHA-256, then docker load (all five images)
python3 sc.py up        # installs into ~/aether-sc/vm-single/, starts, waits until healthy
```

`sc.py` uses `sudo docker` when your user is not in the `docker` group.

`up` copies `docker-compose.yml`, `Caddyfile` and `.env` into `~/aether-sc/vm-single/` (`SC_HOME` changes the parent
folder), runs `docker compose up -d` there and waits up to 4 minutes for the four health checks through the gateway:

```
  Sign-in portal: up on port 8080
  EASM: up on port 8080
  Vulnerability management: up on port 8080
  EDR asset console: up on port 8080
Started. Sign in at http://<this VM>:8080/ (portal admin: PORTAL_ADMIN_PASSWORD in .env)
```

On a later `up` (upgrade), an existing `~/aether-sc/vm-single/.env` is **kept**: only the image names come from the
new bundle, and the keys that differ are listed. `python3 sc.py up --replace-env` takes the bundle's `.env` instead.

Check by hand (on the VM, or from the laptop with the VM's address):

```bash
curl -s http://127.0.0.1:8080/api/portal/health       # "gateway":true, "configured":["easm","vuln","edr"]
curl -s http://127.0.0.1:8080/easm/api/easm/health    # "role":"mirror", "last_snapshot_at": null until the first push
curl -s http://127.0.0.1:8080/vuln/api/health         # "status":"ok", "offline_mode":true
curl -s http://127.0.0.1:8080/edr/api/auth/config     # "enabled":true, "url":"/", "only":true
```

Other commands, in the bundle folder: `python3 sc.py status`, `python3 sc.py logs [service]`, `python3 sc.py down`
(data stays). Without the bundle folder: `cd ~/aether-sc/vm-single && docker compose ps` (the `.env` there is read
automatically).

**This VM already ran an earlier stack** (the three-VM compose files or the older mirror / offline bundles): stop it
first, in its own folder and **without** `-v`, because the container names (`aether-easm`, `aether-portal`,
`aether-edr`) and port 8080 are the same:

```bash
cd ~/aether-sc/vm-easm && docker compose down     # likewise ~/aether-sc/vm-vuln, ~/aether-sc/vm-edr, or the old bundle folder
```

The single-VM compose file reuses the volumes `aether-portal-data` (portal users stay), `easm-mirror-data` and
`aether-edr-vm-data`. Vulnerability management uses a new database volume, `aether-vuln-vm-db`: the laptop's first
push fills it, and the portal creates each Vuln account again at its user's first sign-in.

## 4. First sign-in and creating users

1. Open `http://<vm>:8080/`.
2. User `admin`, password `PORTAL_ADMIN_PASSWORD`: printed by `quick` / `setup` on the laptop, also in the laptop's
   `deploy/secrets.env` and in `~/aether-sc/vm-single/.env` on the VM. With an existing portal database (volume
   `aether-portal-data`) the existing users and passwords stay; with an empty `PORTAL_ADMIN_PASSWORD` a one-time
   password is printed once in `docker logs aether-portal`.
3. The first admin is admin in all three modules. Click a tile to open a module.
4. **Users -> Add user**: user name, e-mail (Vuln links accounts by e-mail), portal role (`user` / `admin`), and for
   each module the on/off switch and the role. The password is shown once; the user must change it at first sign-in.
   Details and every role: [rbac.md](rbac.md).

A browser that opens a console while signed out (for example a bookmark to `http://<vm>:8080/vuln/`) is sent to
`http://<vm>:8080/?app=vuln` and lands in that module after sign-in.

Break-glass sign-in, when the portal is down or you are locked out:

| What | How |
|---|---|
| EASM | `http://<vm>:8080/easm/?local=1`, `admin` / `EASM_ADMIN_PASSWORD` from `~/aether-sc/vm-single/.env` (new volume only) |
| EDR | `http://<vm>:8080/edr/?local=1`, Basic sign-in `EDR_ADMIN_USER` / `EDR_ADMIN_PASSWORD` from the same `.env` (always admin) |
| Vulnerability management | `http://<vm>:8080/vuln/?local=1` with a **local** Vuln account; make the first one from inside the container: [rbac.md](rbac.md#break-glass-when-the-portal-is-down-or-you-are-locked-out) |
| Portal | `docker exec aether-portal python -m portal --reset-admin admin` prints a new one-time password for `admin` |

## 5. Checking the sync

On the laptop:

```bash
python3 scripts/sc.py sync check     # each console reaches the VM through the one port and proves its token
python3 scripts/sc.py sync push      # push now ("ok", or "unchanged" when the VM already has it)
python3 scripts/sc.py sync status    # last push of each console
```

After that, every console pushes on its own every 300 s when its data changed (EASM also after each scan). Each
console on the VM shows a banner such as **Read-only copy of laptop, last updated ...** (EASM: **Mirror of laptop ·
last updated ...**).

On the VM, what arrived last:

```bash
docker exec aether-easm python -m easm.mirror --status
docker exec aether-vuln python -m app.mirror --status
docker exec aether-edr  python -m app.mirror --status
```

What travels and what never does: [sync.md](sync.md).

**The laptop's own outside connections** (intel feeds, vendor APIs): in vulnerability management on the laptop,
**Settings -> Prioritization sources -> Feeds & external connections** lists every outside source prioritization
uses, with an on/off switch, the last sync and its result, and a **Test** button per feed (admin). What each module
connects to: [external-connections.md](external-connections.md).

## 6. Upgrades

Laptop, after new code:

```bash
cd ~/aether-security-center
git pull
python3 scripts/sc.py build            # rebuild the images (or add --build to bundle / quick, which always rebuilds)
python3 scripts/sc.py up laptop        # restarts the consoles whose image changed
python3 scripts/sc.py bundle single    # new dist/vm-single-<date>/ from the existing deploy/out/vm-single/.env
```

Then copy the new folder to the VM and run, in it, `python3 sc.py load && python3 sc.py up`. The VM keeps its
installed `.env`, users, portal database and data volumes; containers whose image changed are recreated.

- Upgrade the VM **before or together with** the laptop: a laptop on a newer Vuln database schema has its pushes
  refused until the VM runs the same image (nothing breaks meanwhile; the VM just stops updating).
- Keep the previous bundle folder on the VM: it is the rollback (`python3 sc.py load && python3 sc.py up` in it).
- `quick` and `setup` **rewrite** `deploy/laptop/.env` and `deploy/out/vm-single/.env` (secrets are reused). Re-add
  anything you added to those files by hand afterwards, or upgrade with the commands above instead of `quick`.

Backups, rolling back a push, rotating secrets: [upgrades.md](upgrades.md#single-vm).

## HTTPS option

By default the gateway speaks plain HTTP on 8080 (inside the VPN). For HTTPS with a certificate from Caddy's own CA
(no internet needed; browsers warn until that CA is trusted):

1. Laptop: `python3 scripts/sc.py quick --vm 10.0.0.11 --port 8443 --scheme https --build` (`--port` = the port the
   VPN opens). Setup writes the HTTPS settings itself: `SC_CADDYFILE=Caddyfile.https` (the gateway config with
   Caddy's own CA), `SC_SITE=https://10.0.0.11:8443` (the address browsers and the laptop use; the certificate is
   made for it), `SC_LISTEN_PORT=8443`, `SC_PORT=8443`. The laptop's mirror URLs become `https://10.0.0.11:8443/easm`
   etc. (their pushes fail until step 4, then catch up by themselves).
2. Copy the bundle to the VM.
3. VM: `python3 sc.py load && python3 sc.py up` (the health checks run over HTTPS).
4. Give the laptop the gateway's CA, so its pushes verify the certificate:
   ```bash
   docker exec aether-gateway cat /data/caddy/pki/authorities/local/root.crt > aether-vm-ca.crt    # on the VM
   ```
   Copy the file to the laptop as `easm/certs/aether-vm-ca.crt` (mounted at `/certs` for EASM and EDR) and
   `vuln/certs/aether-vm-ca.crt` (mounted at `/certs` for Vuln), add to `deploy/laptop/.env`:
   ```
   EASM_MIRROR_CA=/certs/aether-vm-ca.crt
   VULN_MIRROR_CA=/certs/aether-vm-ca.crt
   EDR_MIRROR_CA=/certs/aether-vm-ca.crt
   ```
   and run `python3 scripts/sc.py up laptop`, then `python3 scripts/sc.py sync check`. (`*_MIRROR_INSECURE=1` skips
   the check, for a first test only.) Import the same file into the browsers' trusted roots to stop the warning.

The CA lives in the volume `aether-gateway-data` and survives restarts and upgrades.

Later `setup` / `quick` runs with `--scheme https` keep writing the same lines, and lines you add by hand to a `.env`
(for example `*_MIRROR_CA`) are kept when setup rewrites it.

## Each module: sync-only or normal

Each of the three consoles on the VM runs in one of two modes, chosen per module:

| Mode | What it does | Laptop pushes |
|---|---|---|
| `sync` (default) | a read-only copy of the laptop's console; the VM keeps its own users | accepted |
| `normal` | a full console with its own data on the VM: uploads, edits, settings work there | refused |

**On the VM** (in the install folder; `sc.py` is copied there by `sc.py up`):

```bash
cd ~/aether-sc/vm-single
python3 sc.py mode                      # show the mode of each module
python3 sc.py mode edr normal           # the EDR console (Aether Security Center) works on its own
python3 sc.py mode vuln normal          # vulnerability management works on its own
python3 sc.py mode easm normal          # EASM works on its own
python3 sc.py mode all sync             # all three back to read-only copies of the laptop
```

The command restarts only the module that changed. Switching to `normal` keeps the data the module has at that
moment. Switching back to `sync` means the laptop's next push **replaces** that module's data on the VM (the VM's own
users stay, and the earlier data is kept as a backup). Push right away from the laptop with `sync push`.

Notes for `normal` mode on the VM: vulnerability management stays in offline mode (no outside calls; prioritization
uses the intel already stored). EASM keeps `EASM_OFFLINE=1` unless you set `EASM_VM_OFFLINE=0` in `.env`; it can then
scan what the VM itself can reach. The EDR console can reach CrowdStrike, Splunk and the rest only if the VM can.

**On the laptop:**

```bash
python3 scripts/sc.py sync check            # can each console reach its VM copy?
python3 scripts/sc.py sync push             # push all three now (or: sync push easm | vuln | edr)
python3 scripts/sc.py sync status           # the last push of each
python3 scripts/sc.py sync off edr          # stop pushing one module (e.g. while it is in normal mode on the VM)
python3 scripts/sc.py sync on edr           # push it again
```

Without these commands each laptop console pushes to its VM copy every 5 minutes when its data changed.

## Troubleshooting (short list)

| Symptom | Fix |
|---|---|
| `sc.py up` on the VM: `Bind for 0.0.0.0:8080 failed: port is already allocated` | an older stack (for example the old Vuln VM console on 8080) still runs: `docker compose down` in its folder, without `-v`; or pick another port (`SC_PORT` in `.env`) |
| `Conflict. The container name "/aether-easm" is already in use` | the same: stop the older stack first |
| `sync check`: the VM could not be reached | the VPN port, the address in `--vm`, or a proxy on the laptop (add the VM to `NO_PROXY` / Docker Desktop's proxy bypass). Test with `curl http://<vm>:8080/api/portal/health` from the laptop |
| `sync check`: `HTTP 401` with `Sign in required` | the portal answered instead of the console: the `*_MIRROR_URL` lacks its prefix: it must end in `/easm`, `/vuln` or `/edr` (re-run `setup --single-vm` or `quick`) |
| `HTTP 401: Invalid mirror token` | the VM kept an older `.env`: copy `deploy/out/vm-single/.env` into the bundle folder and run `python3 sc.py up --replace-env` |
| A portal tile says **not set up** | that module's `PORTAL_<MOD>_SECRET` is missing or short in `~/aether-sc/vm-single/.env`; `curl -s http://127.0.0.1:8080/api/portal/health` lists the configured modules |
| `ticket expired` / `ticket already used` | the redirect took over 60 s or was reloaded: go back to the portal and click the tile again (on one VM the portal and the consoles share one clock) |
| `sc.py load`: `images.tar.gz is damaged` | copy the bundle folder again |
| `sc.py bundle`: pulling fails / not found | the images are not on Docker Hub yet: add `--build` |

More: [troubleshooting.md](troubleshooting.md).

## Moving to three VMs later

The three-VM layout (one VM per module, the portal on the EASM VM, consoles on their own ports 8770 / 8080 / 8765 and
the portal on 8700) is still in the repository: `deploy/vm-easm/`, `vuln/docker-compose.offline.yml`, `deploy/vm-edr/`.

1. On the laptop: `python3 scripts/sc.py setup --easm-vm A --vuln-vm B --edr-vm C` (the secrets in
   `deploy/secrets.env` are reused, so tokens and portal secrets stay the same), then
   `python3 scripts/sc.py bundle all` and `python3 scripts/sc.py up laptop` (the mirror URLs now point at the three
   VMs).
2. Install each VM from its bundle: [install-vm.md](install-vm.md). Each VM needs its own ports opened.
3. The data on every VM is a copy of the laptop's: the next push fills each new VM.
4. Users: the portal's users are in the volume `aether-portal-data`, which the EASM VM's compose file uses too, so
   they stay if the EASM VM is this same machine (stop the single-VM stack first: `cd ~/aether-sc/vm-single &&
   docker compose down`). On a new machine, copy the portal database across as described in
   [rbac.md](rbac.md#hosting-the-portal-on-another-vm-advanced-manual) (step 1, `portal.db`).
