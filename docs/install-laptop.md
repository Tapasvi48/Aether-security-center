# Install on the laptop

The laptop has internet and runs every module's console. Each console pushes its data to the VM its module is
placed on (one VM behind one port by default; or two, three or more VMs, each with its own port). This guide starts
from a clean Windows laptop (WSL2 + Docker Desktop) and also covers plain Linux.

> **Shortest path:** once sections A or B are done, one command does all of section C:
> `python3 scripts/sc.py quick --vm <vm address> --build` for one VM ([install-single-vm.md](install-single-vm.md)),
> or `python3 scripts/sc.py quick --vm A:8080=portal,easm --vm B:8080=vuln,edr --build` for several
> ([install-multi-vm.md](install-multi-vm.md)). Section C below explains the same steps one by one.

What you end up with:

| Console | Address on the laptop |
|---|---|
| Aether EASM | http://127.0.0.1:8770/easm/ |
| VulnManagement | http://127.0.0.1:8080/vuln/ |
| Aether Prism (EDR asset console) | http://127.0.0.1:8765/edr/ |

(Each console lives under its path prefix; the bare `http://127.0.0.1:8770/` etc. redirect there.) A module added
later in `deploy/modules/` runs on the laptop too, at its own port ([adding-a-module.md](adding-a-module.md)).

Everything below uses **one helper**, `scripts/sc.py` (Python 3.8+, standard library only). It writes every settings
file for you. **Do not copy and paste compose files or secrets by hand**: pasted YAML loses its indentation, and a
`$` in `.env` is read by Docker Compose as a variable.

---

## A. Windows: WSL2 + Docker Desktop (from zero)

### A1. Install WSL2 and Ubuntu

Open **PowerShell as Administrator**:

```powershell
wsl --install -d Ubuntu
```

Restart Windows when asked. Open **Ubuntu** from the Start menu, choose a Linux user name and password. Then, in
Ubuntu:

```bash
sudo apt update && sudo apt install -y git python3
```

### A2. Install Docker Desktop

1. Install Docker Desktop for Windows (use the WSL 2 backend when the installer asks).
2. Start Docker Desktop. **Settings -> General**: "Use the WSL 2 based engine" is ticked.
3. **Settings -> Resources -> WSL integration**: switch on **Ubuntu**. Apply & restart.
4. Give Docker enough room: **Settings -> Resources** (WSL 2: memory comes from WSL; 8 GB or more is comfortable).
   The EASM image alone is several GB.

Check from the Ubuntu window:

```bash
docker version
docker compose version
```

Both must answer without errors. `docker: command not found` = WSL integration is off (step 3).

### A3. Clone the repository **inside WSL**

Clone into your Linux home folder (`~`), **not** under `/mnt/c/...`. On the Windows drive git fails with
"dubious ownership" and Docker is slow.

```bash
cd ~
git clone https://github.com/Tapasvi48/aether-security-center.git
cd aether-security-center
```

> The GitHub repository is not created yet (proposed name `Tapasvi48/aether-security-center`). Until it is, copy the
> repository folder into `~/aether-security-center` inside WSL by any means you like.

If you must work in a folder under `/mnt/c`, tell git once that it is yours:

```bash
git config --global --add safe.directory "$(pwd)"
```

Continue with **section C**.

---

## B. Plain Linux

```bash
# Docker Engine + the compose plugin (Ubuntu / Debian; other distributions: see Docker's install guide)
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"      # then log out and in again
sudo apt install -y git python3

cd ~
git clone https://github.com/Tapasvi48/aether-security-center.git
cd aether-security-center
```

`sc.py` uses `sudo docker` by itself when your user is not in the `docker` group.

---

## C. Set up (both platforms)

All commands run in the repository folder.

### C1. Check the machine

```bash
python3 scripts/sc.py doctor
```

It checks Docker and `docker compose`, that the repository is not on the Windows drive, that git trusts the folder,
the module folders in `deploy/modules/` and the topology, and that every `.env` it finds has no `$`, no Windows line
endings and no stray spaces. It ends with "All good." or a list of things to fix (see
[troubleshooting.md](troubleshooting.md)).

`python3 scripts/sc.py modules` lists the modules and the VM each one is placed on.

### C2. If you ran the older stacks on this laptop: stop them first

The new laptop stack uses the same container names (`aether-easm`, ...) and ports. Stop the old ones **without**
deleting their data (never add `-v`):

```bash
# in the old EDR-automate checkout (EASM + EDR console)
docker compose --profile edr down
# in the old VulnManagement checkout
docker compose down
```

If you started them with another compose file (for example `-f easm/docker-compose.yml`), stop them with that same
file. `docker ps` must then show none of `aether-easm`, `edr-asset-console` or the old VulnManagement containers.

Your data stays in its Docker volumes and is picked up in the next step (see C6).

### C3. Generate every setting and secret

Give each VM's address as **the laptop and the browsers reach it** (IP or host name). One VM, one port (the
default):

```bash
python3 scripts/sc.py setup --vm 10.0.0.11 --port 8080
```

The VM is named `vm-single`, and the laptop's pushes go to `http://10.0.0.11:8080/easm`, `/vuln` and `/edr`. For
several VMs give one `--vm` per VM with its port and modules (`portal` marks the VM with the sign-in page, else the
first one):

```bash
python3 scripts/sc.py setup --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln,edr
```

The VMs are then named `vm1`, `vm2`, ... in the order given: keep that order on later runs. Each module's push goes to
its own VM (`http://10.0.0.12:8080/vuln`, ...). The old flags `--single-vm HOST` and
`--easm-vm A --vuln-vm B --edr-vm C` still work and are mapped to `--vm`.

It writes:

| File | What |
|---|---|
| `deploy/topology.json` | which VM runs which modules, and which VM has the portal |
| `deploy/secrets.env` | every shared secret, made **once** (a portal secret per module, a push token per module, admin passwords, the VM database password) |
| `deploy/laptop/.env` | the laptop's settings: images, `BIND_ADDR=127.0.0.1`, local admin passwords, and where each console pushes (`EASM_MIRROR_URL`, `VULN_MIRROR_URL`, `EDR_MIRROR_URL` + tokens) |
| `deploy/laptop/generated.yml`, `deploy/laptop/modules.json` | the optional laptop portal's module list and secrets wiring |
| `deploy/out/<vm>/` | one folder per VM (`vm-single`, or `vm1`, `vm2`, ...): its `.env` (matching the laptop's tokens and the portal's secrets), compose files, Caddyfiles, and on the portal VM `modules.json` |

Every secret is `[A-Za-z0-9_-]` only, the files have Unix line endings and mode 600, and all of them are git-ignored.
At the end it prints the portal admin password (also in `deploy/secrets.env` as `PORTAL_ADMIN_PASSWORD`).

`setup` can be run again at any time (new VM address, new time zone, another layout): it **reuses** the secrets
already in `deploy/secrets.env`, so laptop and VMs keep matching. Only `--rotate` makes new ones
([upgrades.md](upgrades.md)). Without `--vm` it reuses `deploy/topology.json`. It rewrites the keys it manages in each
`.env`; keys you added by hand are kept.

Useful options:

| Option | Default | Meaning |
|---|---|---|
| `--tag` | `latest` | image tag to run everywhere |
| `--tz` | `Asia/Kolkata` | time zone for every container |
| `--laptop-name` | `laptop` | how the VMs' "read-only copy" banner names the laptop |
| `--port` | `8080` | the port of every VM given without `:PORT` |
| `--scheme` | `http` | `https`: the gateway of every VM given without a scheme uses HTTPS with Caddy's own CA ([install-single-vm.md](install-single-vm.md#https-option)) |
| `--rotate` | off | make new secrets (then re-copy every VM's `.env`) |

### C4. Get the images

The images are **not published on Docker Hub yet**. Build them from this checkout (takes a while the first time;
EASM is the big one):

```bash
python3 scripts/sc.py build            # every module; or one: build easm | build vuln | build edr | build <module>
```

They are tagged `tapasvi11qwe/aether-scan`, `tapasvi11qwe/aether-vuln`, `tapasvi11qwe/aether-edr`, each with
`:latest` and its own version (`easm/IMAGE_VERSION`, `vuln/IMAGE_VERSION`, `edr/IMAGE_VERSION`). Behind a
TLS-inspecting proxy (for example Zscaler) give the build its root CA: `python3 scripts/sc.py build --ca /path/to/root-ca.crt` (used for npm / pip during the build only, never stored
in an image).

Once the images are on Docker Hub, skip this step: the next step pulls whatever is missing.

### C5. Start the consoles

```bash
python3 scripts/sc.py up laptop          # or: up laptop --build  (build from source and start, in one go)
```

It starts every module in `deploy/modules/` (placed on a VM or not) with one compose project, `aether-laptop`:

```
docker compose -f deploy/base/laptop-base.yml -f deploy/modules/<each module>/laptop.yml -f deploy/laptop/generated.yml \
               --env-file deploy/laptop/.env --project-directory deploy/laptop up -d
```

then waits until the consoles answer and prints their addresses. (`deploy/laptop/docker-compose.yml` is the older
single-file version of the same three consoles; `sc.py` no longer uses it.)

First sign-in on the laptop (the laptop does not use the portal):

| Console | Sign in |
|---|---|
| EASM http://127.0.0.1:8770 | user `admin`, password `EASM_ADMIN_PASSWORD` from `deploy/laptop/.env` (only for a **new** `easm-data` volume; an existing one keeps its users and passwords) |
| Vuln http://127.0.0.1:8080 | a new database shows a setup screen: create the first admin there. An existing database keeps its accounts |
| Prism http://127.0.0.1:8765 | the browser asks for `admin` / `EDR_ADMIN_PASSWORD` (Basic sign-in) |

### C6. Your older laptop data

| Product | What happens |
|---|---|
| EASM | The laptop stack uses the volume `easm-data`, the same one the older EASM compose files used: scans, assets and users are all there. |
| Vuln database | `setup` looks for an older `vulnmanagement_db_data` volume. If it finds one (and no `aether-vuln-db` exists yet), it writes `VULN_DB_VOLUME=vulnmanagement_db_data` into `deploy/laptop/.env`: the new console uses your old database. |
| EDR | Same for `edr-automate_edr-data`: `EDR_DATA_VOLUME` points at it. |
| Vuln uploaded files | The older VulnManagement checkout kept uploads and External ASM files in its own `data/` folder. The new stack keeps them in the volume `aether-vuln-data`. Copy them once (below). |

Copy the old Vuln files into the new volume (replace `~/VulnManagement` with your old checkout, e.g.
`/mnt/c/Users/<you>/VulnManagement`):

```bash
docker stop aether-vuln
docker run --rm --user 0:0 -v aether-vuln-data:/data -v ~/VulnManagement/data:/old:ro \
  --entrypoint sh tapasvi11qwe/aether-vuln:latest \
  -c 'cp -a /old/uploads /old/easm /data/ && chown -R 10001:10001 /data'
docker start aether-vuln
```

You can skip this: the database already holds everything the pages show. The original upload files matter only
if you want them on the VM too (the sync sends the files the VM does not have yet).

### C7. Check the push to the VMs

Once the VMs are installed ([install-single-vm.md](install-single-vm.md), [install-multi-vm.md](install-multi-vm.md)):

```bash
python3 scripts/sc.py sync check          # each console proves it reaches its VM with the right token
python3 scripts/sc.py sync push           # push everything now (otherwise: every 300 s when data changed)
python3 scripts/sc.py sync status         # last push of each console
```

Add a module name to act on one: `python3 scripts/sc.py sync check vuln`.

### C8. Make the VM bundles

```bash
python3 scripts/sc.py bundle all --build  # one folder per VM: dist/<vm>-<YYYYMMDD-HHMM>/
python3 scripts/sc.py bundle single       # one VM only: dist/vm-single-<date>/
python3 scripts/sc.py bundle vm2          # several VMs: just one of them
```

`--build` rebuilds the images that VM needs from this checkout (always, so new code is shipped); without it, images
missing on the laptop are pulled. Each folder holds only that VM's images (`postgres:16-alpine` with VulnManagement,
`caddy:2-alpine` for the gateway, the EASM image on the portal VM), its compose files, Caddyfiles, `.env`, `sc.py`,
`bundle.json` (SHA-256 of the images and of every compose and gateway file) and the `docs/` folder. Copy each folder to its VM:
[install-single-vm.md](install-single-vm.md#1-laptop-one-command), [install-multi-vm.md](install-multi-vm.md#2-the-bundle-folders).

The old targets `bundle vm-easm`, `vm-vuln`, `vm-edr` are gone (the command says so): every VM now runs a gateway.

---

## Day-to-day commands (laptop)

```bash
python3 scripts/sc.py status              # containers, health, and each console's address + how you sign in
python3 scripts/sc.py reset-login easm    # forgot a password / locked out: one-time password (easm | vuln [email] | edr | portal)
python3 scripts/sc.py logs aether-easm    # recent logs of one service (aether-easm, aether-vuln, vuln-db, aether-edr, ...)
python3 scripts/sc.py logs --tail 50      # all services
python3 scripts/sc.py down laptop         # stop (data stays in the volumes)
python3 scripts/sc.py up laptop           # start again
python3 scripts/sc.py modules             # the modules and the VM each one is placed on
```

The same with plain Docker (the compose project is `aether-laptop`):

```bash
docker compose -p aether-laptop ps
docker logs -f aether-vuln
```

## Optional laptop settings

Edit `deploy/laptop/.env` (keep the `KEY=value` form, no quotes, no `$`), then `python3 scripts/sc.py up laptop`.

| Setting | Use |
|---|---|
| `EASM_HOST_PORT`, `VULN_HOST_PORT`, `EDR_HOST_PORT` | another host port when 8770 / 8080 / 8765 is taken |
| `NVD_API_KEY`, `VULNCHECK_API_KEY`, `GREYNOISE_API_KEY`, `CROWDSTRIKE_CLIENT_ID`, `CROWDSTRIKE_CLIENT_SECRET` | Vuln intel / CrowdStrike keys as environment variables (they can also be stored in the console's settings) |
| `OLLAMA_BASE_URL` | Vuln AI features: an Ollama on the laptop (default `http://host.docker.internal:11434`) |
| `PUBLIC_SSL_VERIFY=1` | Vuln: verify TLS certificates of public intel feeds (default `0`, for TLS-inspecting proxies) |
| `EASM_MIRROR_SECONDS`, `VULN_MIRROR_SECONDS`, `EDR_MIRROR_SECONDS` | push interval when data changed (default 300; Vuln `0` = only on demand) |

Company root CAs (for example a proxy's): put the `.crt` / `.pem` file in `easm/certs/` (EASM trusts every file there)
or `vuln/certs/`; both are mounted read-only at `/certs`.

If Docker Desktop uses a proxy (**Settings -> Resources -> Proxies**), add every VM address to its bypass list,
or the proxy answers instead of the VM.

Every variable: [reference-env.md](reference-env.md).
