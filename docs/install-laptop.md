# Install on the laptop

The laptop has internet and runs all three consoles. Each console pushes its data to the VM (by default one VM
behind one port; later one VM per module). This guide starts from a clean Windows laptop (WSL2 + Docker Desktop) and
also covers plain Linux.

> **Shortest path:** once sections A or B are done, one command does all of section C for the single VM:
> `python3 scripts/sc.py quick --vm <vm address> --build` ([install-single-vm.md](install-single-vm.md)). Section C
> below explains the same steps one by one, and the three-VM variant.

What you end up with:

| Console | Address on the laptop |
|---|---|
| Aether EASM | http://127.0.0.1:8770/easm/ |
| Vulnerability management | http://127.0.0.1:8080/vuln/ |
| EDR asset console | http://127.0.0.1:8765/edr/ |

(Each console lives under its path prefix; the bare `http://127.0.0.1:8770/` etc. redirect there.)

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
and that every `.env` it finds has no `$`, no Windows line endings and no stray spaces. It ends with "All good." or a
list of things to fix (see [troubleshooting.md](troubleshooting.md)).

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

Give the VM address as **the laptop and the browsers reach it** (IP or host name). One VM, one port (the default):

```bash
python3 scripts/sc.py setup --single-vm 10.0.0.11 --port 8080
```

This also writes `deploy/out/vm-single/.env`, and the laptop's pushes go to `http://10.0.0.11:8080/easm`, `/vuln` and
`/edr`. For three VMs (later) give the three addresses instead:

```bash
python3 scripts/sc.py setup --easm-vm 10.0.0.11 --vuln-vm 10.0.0.12 --edr-vm 10.0.0.13
```

It writes:

| File | What |
|---|---|
| `deploy/secrets.env` | every shared secret, made **once** (portal secrets per module, the three mirror tokens, admin passwords, the Vuln VM's database password) |
| `deploy/laptop/.env` | the laptop's settings: images, `BIND_ADDR=127.0.0.1`, local admin passwords, and where each console pushes (`EASM_MIRROR_URL`, `VULN_MIRROR_URL`, `EDR_MIRROR_URL` + tokens) |
| `deploy/out/vm-easm/.env`, `deploy/out/vm-vuln/.env`, `deploy/out/vm-edr/.env` | one file per VM, matching the laptop's tokens and the portal's secrets |

Every secret is `[A-Za-z0-9_-]` only, the files have Unix line endings and mode 600, and all of them are git-ignored.
At the end it prints the portal admin password (also in `deploy/secrets.env` as `PORTAL_ADMIN_PASSWORD`).

`setup` can be run again at any time (new VM address, new time zone): it **reuses** the secrets already in
`deploy/secrets.env`, so laptop and VMs keep matching. Only `--rotate` makes new ones ([upgrades.md](upgrades.md)).

Useful options:

| Option | Default | Meaning |
|---|---|---|
| `--tag` | `latest` | image tag to run everywhere |
| `--tz` | `Asia/Kolkata` | time zone for every container |
| `--laptop-name` | `laptop` | how the VMs' "read-only copy" banner names the laptop |
| `--scheme` | `http` | `https` only if you put a TLS proxy in front of each VM |
| `--rotate` | off | make new secrets (then re-copy every VM's `.env`) |

### C4. Get the images

The images are **not published on Docker Hub yet**. Build them from this checkout (takes a while the first time;
EASM is the big one):

```bash
python3 scripts/sc.py build            # all three; or: build easm | build vuln | build edr
```

They are tagged `tapasvi11qwe/aether-scan`, `tapasvi11qwe/aether-vuln`, `tapasvi11qwe/aether-edr`, each with
`:latest` and its own version (`easm/IMAGE_VERSION`, `vuln/IMAGE_VERSION`, `edr/IMAGE_VERSION`). Behind a
TLS-inspecting proxy (for example Zscaler) give the build its root CA: `python3 scripts/sc.py build --ca /path/to/root-ca.crt` (used for npm / pip during the build only, never stored
in an image).

Once the images are on Docker Hub, skip this step: the next step pulls whatever is missing.

### C5. Start the three consoles

```bash
python3 scripts/sc.py up laptop          # or: up laptop --build  (build from source and start, in one go)
```

It runs `docker compose -f deploy/laptop/docker-compose.yml --env-file deploy/laptop/.env up -d`, waits until the
three consoles answer and prints their addresses.

First sign-in on the laptop (the laptop does not use the portal):

| Console | Sign in |
|---|---|
| EASM http://127.0.0.1:8770 | user `admin`, password `EASM_ADMIN_PASSWORD` from `deploy/laptop/.env` (only for a **new** `easm-data` volume; an existing one keeps its users and passwords) |
| Vuln http://127.0.0.1:8080 | a new database shows a setup screen: create the first admin there. An existing database keeps its accounts |
| EDR http://127.0.0.1:8765 | the browser asks for `admin` / `EDR_ADMIN_PASSWORD` (Basic sign-in) |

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

Once the VMs are installed ([install-vm.md](install-vm.md)):

```bash
python3 scripts/sc.py sync check          # each console proves it reaches its VM with the right token
python3 scripts/sc.py sync push           # push everything now (otherwise: every 300 s when data changed)
python3 scripts/sc.py sync status         # last push of each console
```

Add a module name to act on one: `python3 scripts/sc.py sync check vuln`.

### C8. Make the VM bundles

```bash
python3 scripts/sc.py bundle single       # one VM: dist/vm-single-<date>/ (add --build to build missing images)
python3 scripts/sc.py bundle all          # three VMs: or bundle vm-easm | bundle vm-vuln | bundle vm-edr
```

The single-VM folder is described in [install-single-vm.md](install-single-vm.md#1-laptop-one-command). For three
VMs:

Each VM gets a folder `dist/vm-<name>-<YYYYMMDD-HHMM>/` holding `images.tar.gz`, `docker-compose.yml`, `.env`,
`sc.py`, `bundle.json` (image list + SHA-256 of the images and the compose file) and copies of
[install-vm.md](install-vm.md) and [troubleshooting.md](troubleshooting.md). Copy each folder to its VM and follow
[install-vm.md](install-vm.md).

The Vuln bundle also carries `postgres:16-alpine` (pulled once on the laptop if it is not there).

---

## Day-to-day commands (laptop)

```bash
python3 scripts/sc.py status              # containers + health of the three consoles
python3 scripts/sc.py logs aether-easm    # recent logs of one service (aether-easm, aether-vuln, vuln-db, aether-edr)
python3 scripts/sc.py logs --tail 50      # all services
python3 scripts/sc.py down laptop         # stop (data stays in the volumes)
python3 scripts/sc.py up laptop           # start again
```

The same with plain Docker Compose (from the repository folder):

```bash
docker compose -f deploy/laptop/docker-compose.yml --env-file deploy/laptop/.env ps
docker compose -f deploy/laptop/docker-compose.yml --env-file deploy/laptop/.env logs -f aether-vuln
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

If Docker Desktop uses a proxy (**Settings -> Resources -> Proxies**), add the three VM addresses to its bypass list,
or the proxy answers instead of the VM.

Every variable: [reference-env.md](reference-env.md).
