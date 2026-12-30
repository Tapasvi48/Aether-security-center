# Install: two or three VMs (or more)

Use this when the modules should run on more than one offline VM, for example EASM with the sign-in portal on one
VM and VulnManagement and Aether Prism on another. Each VM opens **its own one port**; one VM hosts the sign-in
portal, and one sign-in covers every module on every VM.

For a single VM use [install-single-vm.md](install-single-vm.md) (same commands, one `--vm`). The picture behind all
of this: [architecture.md](architecture.md).

> This file is also copied into every VM bundle folder. Commands that start with `python3 sc.py` run **on a VM**, in
> its bundle folder or in `~/aether-sc/<vm>/`. Commands that start with `python3 scripts/sc.py` run **on the laptop**,
> in the repository folder (inside WSL on Windows).

## What you get

Example with three VMs:

| VM | Address | Runs | Opens |
|---|---|---|---|
| `vm1` | `http://10.0.0.11:8080/` | the sign-in portal at `/`, EASM at `/easm/` | port 8080 |
| `vm2` | `http://10.0.0.12:8080/` | VulnManagement at `/vuln/` (with its PostgreSQL) | port 8080 |
| `vm3` | `http://10.0.0.13:8080/` | Aether Prism at `/edr/` | port 8080 |

- People always sign in at the portal VM (`http://10.0.0.11:8080/`). A tile for a module on another VM opens that
  VM's address. Opening `/` on a VM without the portal redirects to the portal.
- Each VM runs its own gateway (Caddy) on its one port. Nothing else is published.
- The laptop pushes each module to the VM it is placed on (`http://10.0.0.12:8080/vuln`, ...).
- Each module can be switched between `sync` (read-only copy of the laptop) and `normal` (works on its own) on its VM.

## Before you start

**Laptop:** Windows + WSL2 + Docker Desktop, or Linux, with the repository cloned inside WSL (not under `/mnt/c`):
[install-laptop.md](install-laptop.md), sections A and B. About 20 GB free disk for images and bundles.

**Each VM** (no internet): Docker Engine with the compose v2 plugin and Python 3.8+, installed from offline media,
and the clock in step: [install-vm.md](install-vm.md#1-prepare-each-vm-once).

**Clocks:** sign-in tickets live 60 seconds and allow 30 seconds of difference. All VMs must agree on the time within
30 seconds (the portal VM signs, the other VMs check).

**Plan the layout.** Write down, for each VM: its address as browsers and the laptop reach it, its open port, and its
modules. `python3 scripts/sc.py modules` lists the module ids (`easm`, `vuln`, `edr`, plus any you added). Each module
goes on one VM only; a module you leave out runs on the laptop only.

## 1. Laptop: one command

Two VMs:

```bash
cd ~/aether-security-center
python3 scripts/sc.py quick --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln,edr --build
```

Three VMs:

```bash
python3 scripts/sc.py quick --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln --vm 10.0.0.13:8080=edr --build
```

How to write `--vm`:

| Form | Meaning |
|---|---|
| `HOST=mod1,mod2` | port 8080 (or `--port N` for every VM written without a port) |
| `HOST:PORT=mod1,mod2` | this VM's one open port, for example `10.0.0.12:9443=vuln` |
| `...=portal,easm` | `portal` marks the VM with the sign-in page. Without it, the first `--vm` gets the portal |
| `https://HOST:PORT=...` | HTTPS on this VM's gateway (read [HTTPS between VMs](#https-between-vms) first) |

The VMs are named `vm1`, `vm2`, `vm3` **in the order you give them**. Keep the same order on every later run, so each
name keeps pointing at the same machine.

`--build` builds the images from this checkout (they are not on Docker Hub yet). `quick` then:

| Step | What |
|---|---|
| 1/3 settings and secrets | writes `deploy/topology.json`, makes every secret once in `deploy/secrets.env`, writes `deploy/laptop/.env` (each module's push URL is its VM's address + `/<module>`) and one `deploy/out/<vm>/` folder per VM. Prints the sign-in page and the portal admin password |
| 2/3 images + one bundle per VM | builds the images each VM needs and writes `dist/<vm>-<YYYYMMDD-HHMM>/` per VM |
| 3/3 the laptop consoles | starts every module's console on the laptop |

The other `quick` options (`--port`, `--scheme`, `--tag`, `--tz`, `--laptop-name`, `--ca`, `--out`, `--no-laptop`) are
described in [install-single-vm.md](install-single-vm.md#1-laptop-one-command).

The same, step by step:

```bash
python3 scripts/sc.py setup --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln,edr
python3 scripts/sc.py bundle all --build        # or one VM: bundle vm2 --build
python3 scripts/sc.py up laptop
```

Check where everything went:

```bash
python3 scripts/sc.py modules
```

```
  easm     Aether EASM                  /easm    sync yes  vm1 http://10.0.0.11:8080/easm/
  vuln     VulnManagement               /vuln    sync yes  vm2 http://10.0.0.12:8080/vuln/
  edr      Aether Prism                 /edr     sync yes  vm2 http://10.0.0.12:8080/edr/
  sign-in portal: vm1 http://10.0.0.11:8080/
```

## 2. The bundle folders

`dist/` now holds one folder per VM, for example `dist/vm1-20261230-1015/` and `dist/vm2-20261230-1015/`. Each holds
only what that VM needs:

| File | What |
|---|---|
| `images.tar.gz` | that VM's images: its modules' images (VulnManagement also `postgres:16-alpine`), `caddy:2-alpine`, and on the portal VM the EASM image (the portal runs from it) |
| `vm-base.yml`, `portal.yml` (portal VM), `<module>.vm.yml`, `<module>.normal.yml`, `generated.yml` | the compose files |
| `Caddyfile`, `Caddyfile.https` | the gateway's routes for this VM |
| `modules.json` | portal VM only: the modules the portal offers and where each one is |
| `.env` | this VM's settings and secrets (mode 600; treat it like a password) |
| `sc.py`, `bundle.json` | the helper; the VM name, address, modules, image list and the SHA-256 of the images and of every compose and gateway file |
| `docs/` | this documentation |

`bundle.json` names the VM it is for (`"target": "vm2"` and the `"vm"` entry with its address), and the bundle command
printed it too. Do not mix the folders up: a folder installs exactly the modules listed for that VM.

## 3. Copy each folder to its VM

Copy the **whole** folder to the VM it was made for (USB disk, RDP shared drive, jump host, `scp` if SSH is open).
`sc.py load` checks the SHA-256 of the images and of every compose and gateway file, so a copy that was cut short is caught before anything is loaded.

## 4. On each VM: two commands

```bash
cd ~/vm2-20261230-1015
python3 sc.py load      # checks the SHA-256, then docker load
python3 sc.py up        # installs into ~/aether-sc/vm2/, starts, waits until healthy
```

The order of the VMs does not matter. `sc.py` uses `sudo docker` when your user is not in the `docker` group.

Expected on the portal VM:

```
  Sign-in portal: up (http://127.0.0.1:8080/api/portal/health)
  Aether EASM: up (http://127.0.0.1:8080/easm/api/easm/health)
Started vm1: sign in at http://<this VM>:8080/ (portal admin: PORTAL_ADMIN_PASSWORD in .env). Here: EASM /easm/
```

Expected on another VM:

```
  VulnManagement: up (http://127.0.0.1:8080/vuln/api/health)
  Aether Prism: up (http://127.0.0.1:8080/edr/api/auth/config)
Started vm2: Vuln /vuln/, Prism /edr/ on http://<this VM>:8080. Sign in at the portal: http://10.0.0.11:8080/
```

What `up` does on a VM:

1. Copies the compose files, Caddyfiles, `modules.json`, `sc.py` and `bundle.json` into `~/aether-sc/<vm>/`
   (`SC_HOME` changes `~/aether-sc`).
2. Installs `.env` there. A `.env` already there is **kept** (hand edits and modes stay); only the keys the topology
   owns come from the new bundle, and keys the old file lacks are added. See [Upgrades](#upgrades).
3. Writes `COMPOSE_FILE` into that `.env`, so a plain `docker compose ps` in `~/aether-sc/<vm>/` works.
4. Stops with a clear message if containers of an **earlier install** (the old three-VM compose files, for example
   project `aether-easm-vm`) use the same names. Stop that install first, in its folder and without `-v`:
   `docker compose down`.
5. Runs `docker compose up -d --remove-orphans` and waits up to 4 minutes for each health check through the gateway.
   `--remove-orphans` removes containers of modules that are no longer placed on this VM; their volumes stay.

Other commands on a VM (bundle folder or `~/aether-sc/<vm>/`): `python3 sc.py status`, `python3 sc.py logs [service]`,
`python3 sc.py down` (data stays), `python3 sc.py doctor`.

## 5. Open the ports

Each VM publishes only its gateway port. Allow it, inbound TCP, from:

| VM | Port | From |
|---|---|---|
| portal VM (`vm1`) | its port (8080) | browsers (VPN); the laptop, if modules sit on this VM |
| every other VM | its port | browsers (VPN); the laptop (pushes); **the portal VM** (sign-out pushes) |

The portal VM must reach every other VM's port: when an admin takes access away, the portal tells that VM's module to
end the user's sessions. Nothing else goes between VMs, and nothing goes to the internet. Firewall examples:
[install-vm.md](install-vm.md#13-firewall).

Test from the laptop (and from the portal VM for the other VMs):

```bash
curl -s http://10.0.0.11:8080/api/portal/health        # portal: "configured": ["easm", "vuln", "edr"]
curl -s http://10.0.0.11:8080/easm/api/easm/health     # EASM on vm1: "role": "mirror"
curl -s http://10.0.0.12:8080/vuln/api/health          # Vuln on vm2: "offline_mode": true
curl -s http://10.0.0.12:8080/edr/api/auth/config      # Prism on vm2
curl -sI http://10.0.0.12:8080/                        # 302 to http://10.0.0.11:8080/
```

## 6. Sign in and give people access

1. Open the portal VM: `http://10.0.0.11:8080/`.
2. Sign in as `admin` with `PORTAL_ADMIN_PASSWORD` (printed by `quick`; also in the laptop's `deploy/secrets.env`
   and in the portal VM's `~/aether-sc/vm1/.env`). An existing portal database (volume `aether-portal-data` on this
   VM) keeps its users and passwords.
3. A brand-new portal makes `admin` an admin in every module. Click a tile: it opens the module on its own VM.
4. **Users -> Add user**: for each module the on/off switch and the role. Details: [rbac.md](rbac.md).

A browser that opens a module's VM directly while signed out (for example `http://10.0.0.12:8080/vuln/`) is sent to
the portal and lands in that module after sign-in.

## 7. Check the sync

On the laptop:

```bash
python3 scripts/sc.py sync check     # every module reaches its own VM and proves its token
python3 scripts/sc.py sync push      # push now
python3 scripts/sc.py sync status    # last push of each module
python3 scripts/sc.py sync push vuln # one module only
```

`sync check` prints the target of each module (`== vuln  -> http://10.0.0.12:8080/vuln`). After that each laptop
console pushes by itself every 300 s when its data changed. More: [sync.md](sync.md).

## 8. Modes, per VM

On the VM that hosts the module:

```bash
cd ~/aether-sc/vm2
python3 sc.py mode                    # the mode of each module on THIS VM
python3 sc.py mode edr normal         # Aether Prism works on its own here; laptop pushes are refused
python3 sc.py mode all sync           # every module on this VM back to a copy of the laptop
```

`sc.py mode` only knows the modules on its own VM (`edr is not on this VM` otherwise). Switching back to `sync` means
the laptop's next push replaces that module's data (the VM keeps its own users; the earlier data is kept as a
backup). To stop the laptop from pushing a module while it is in normal mode: `python3 scripts/sc.py sync off edr`
(and `sync on edr` later). Details: [install-single-vm.md](install-single-vm.md#each-module-sync-only-or-normal).

## Upgrades

Laptop:

```bash
cd ~/aether-security-center
git pull
python3 scripts/sc.py bundle all --build     # rebuilds and writes a new folder per VM, from deploy/out/<vm>/
python3 scripts/sc.py up laptop
```

On each VM, in its new folder: `python3 sc.py load && python3 sc.py up`.

`up` keeps the installed `~/aether-sc/<vm>/.env` (hand edits, modes) and refreshes from the new bundle only the keys
the topology owns: the image keys of that VM (`EASM_IMAGE`, `VULN_IMAGE`, `EDR_IMAGE`, ...) and `SC_PORT`,
`SC_LISTEN_PORT`, `SC_SITE`, `SC_CADDYFILE`, `SC_TLS_HOST`, `PORTAL_URL`. Keys the old file lacks (for example a new
module's secret) are added. It prints which keys came from the bundle and which differ but were kept.
`python3 sc.py up --replace-env` takes the bundle's `.env` as a whole instead (modes go back to `sync`).

Backups, rollback, rotating secrets: [upgrades.md](upgrades.md).

## Changing the layout

Run `setup` (or `quick`) again with the new `--vm` list, in the same VM order as before, then bundle and install:

```bash
python3 scripts/sc.py setup --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln --vm 10.0.0.13:8080=edr
python3 scripts/sc.py bundle all --build
python3 scripts/sc.py up laptop               # the laptop now pushes each module to its new VM
```

Install the new bundle on **every** VM whose modules changed **and on the portal VM** (its `modules.json` and
secrets list change). `bundle all` is the simple way. The secrets in `deploy/secrets.env` are reused, so tokens and
portal secrets stay the same.

What happens on each VM at `up`:

- A module newly placed here starts in `sync` mode with an empty volume (unless this VM still has that module's
  volume from before).
- A module no longer placed here: its container is removed (`--remove-orphans`). **Its volume stays on this VM**;
  remove it by hand once you no longer need it (`docker volume rm <name>`).

## Moving later from one VM to several

Starting point: one VM (`vm-single`) with everything. Goal, for example: keep the portal and EASM there and put
VulnManagement and Prism on a second VM.

```bash
python3 scripts/sc.py quick --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln,edr --build
```

The first VM is now `vm1` (no longer `vm-single`). On it, `python3 sc.py load && python3 sc.py up` in the new `vm1`
folder:

- installs into `~/aether-sc/vm1/`. On this first install it copies each module's mode and the older volume choices
  from the earlier `~/aether-sc/vm-single/.env`. Other hand edits in that file (for example `EASM_MIRROR_MAX_MB`) are
  not copied: compare the two files and copy what you need into `~/aether-sc/vm1/.env`, then `python3 sc.py up` there;
- takes over the running containers (same compose project `aether-sc`, same container and volume names), so the portal
  users (`aether-portal-data`) and EASM's data stay;
- removes the containers of VulnManagement and Prism on this VM. Their volumes stay here.

After that, rename the old folder so nobody starts it again (`mv ~/aether-sc/vm-single ~/aether-sc/vm-single.old`).
A `docker compose up` or `down` in it would act on the same containers.

**What happens to the data of a moved module:**

| The module was in | On the new VM |
|---|---|
| `sync` mode | nothing to do: the laptop's next push fills it (`python3 scripts/sc.py sync push`). The VM's own local accounts of that module (break-glass accounts, the Vuln accounts the portal made) are not moved; the portal makes them again at each user's first sign-in |
| `normal` mode | **the data does not move by itself.** `sc.py` has no command for it. Copy the volume by hand (below), or start empty |

The portal works the same way: its users live in the volume `aether-portal-data` on the portal VM. Moving the portal
to another VM starts an empty portal (a new `admin` from `PORTAL_ADMIN_PASSWORD`) unless you copy that volume too.

### Copying a module's volumes by hand

Plain Docker, with the module stopped on both sides. The examples use `caddy:2-alpine` as a small shell with `tar`,
because every VM has it (the gateway image). Volume and container names:

| Module | Container(s) to stop | Volume(s) |
|---|---|---|
| EASM | `aether-easm` | `easm-mirror-data` |
| VulnManagement | `aether-vuln`, `aether-vuln-db` | `aether-vuln-vm-data`, and the database volume: `VULN_DB_VOLUME` in the VM's `.env`, default `aether-vuln-vm-db` |
| Aether Prism | `aether-edr` | `aether-edr-vm-data` |
| Portal | `aether-portal` | `aether-portal-data` |

On the **old** VM (before or after installing its new bundle; the volume is there either way):

```bash
docker stop aether-edr 2>/dev/null
docker run --rm --user 0:0 --entrypoint sh -v aether-edr-vm-data:/v -v "$PWD":/b caddy:2-alpine \
  -c 'tar czf /b/aether-edr-vm-data.tgz -C /v .'
```

Copy the `.tgz` file to the new VM. There, after `python3 sc.py load && python3 sc.py up` (the module now runs,
empty):

```bash
cd ~/aether-sc/vm2
python3 sc.py mode edr normal         # so the next laptop push does not replace what you restore
docker stop aether-edr
docker run --rm --user 0:0 --entrypoint sh -v aether-edr-vm-data:/v -v "$PWD":/b caddy:2-alpine \
  -c 'find /v -mindepth 1 -delete && tar xzf /b/aether-edr-vm-data.tgz -C /v'
docker start aether-edr
```

For VulnManagement copy both volumes, with both containers stopped (`docker stop aether-vuln aether-vuln-db`). The
database keeps the password it was made with: the new VM's `.env` must have the same `POSTGRES_PASSWORD` as the old
VM's `.env` (it is the same when both bundles came from the same `deploy/secrets.env`; an install that reused an older
`vulnmanagement-offline_db_data` volume uses `vuln`). The same image version must run on both VMs.

## HTTPS between VMs

Each VM can use HTTPS on its own port (`--vm https://10.0.0.12:9443=vuln`, or `--scheme https` for all). The gateway
then has a certificate from **Caddy's own CA**, one CA per VM, kept in that VM's volume `aether-gateway-data`.

What works today:

- **Browsers**: yes. They warn until that VM's CA is trusted (import each VM's `root.crt` into the browsers).
- **Laptop pushes**: yes, once the laptop trusts the CA of the module's VM. Get the CA on that VM and set the module's
  `*_MIRROR_CA` on the laptop, as in [install-single-vm.md](install-single-vm.md#https-option). With several HTTPS VMs,
  each module's `*_MIRROR_CA` names the CA file of **its own** VM.
- **Portal sign-out pushes to another HTTPS VM**: **no.** The portal container has no setting to trust another VM's
  CA, so the push fails the certificate check. The portal's audit log shows the failed `revoke push`. Access removal
  still applies at the user's next portal sign-in, and the module's own session ends at its idle / absolute limit.

So with several VMs, plain HTTP inside the VPN is what works end to end today. If you need HTTPS, use it on the portal
VM only (the sign-out pushes go to the other VMs over HTTP), or accept the limit above.

## Earlier three-VM installs (legacy)

The older layout had one VM per module with fixed ports (EASM 8770 and the portal 8700, Vuln 8080, Prism 8765) and the
files `deploy/vm-easm/`, `vuln/docker-compose.offline.yml`, `deploy/vm-edr/`. `sc.py` no longer bundles it
(`bundle vm-easm` etc. stop with a message). The old flags still work and now make three gateway VMs on `--port`
(8080 by default) with the portal on the EASM VM:

```bash
python3 scripts/sc.py setup --easm-vm 10.0.0.11 --vuln-vm 10.0.0.12 --edr-vm 10.0.0.13
#   same as: --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln --vm 10.0.0.13:8080=edr
```

On each old VM, stop the old stack first, in its folder and **without** `-v` (`sc.py up` stops with a message naming
it when container names clash): `cd ~/aether-sc/vm-easm && docker compose down` (likewise `vm-vuln`, `vm-edr`). The
new install reuses the volumes `easm-mirror-data`, `aether-portal-data` and `aether-edr-vm-data`, and on the old Vuln
VM the database volume `vulnmanagement-offline_db_data` (with its password). The old Vuln VM's files folder
(`~/aether-sc/vm-vuln/data/`) is not moved: the laptop's next push sends the files the VM lacks. Open the new port on
each VM and close the old ones.

## Problems

| Symptom | Fix |
|---|---|
| `sc.py up`: `containers of an earlier install use the same names` | stop the install it names (`docker compose down` in its folder, no `-v`), then `python3 sc.py up` again |
| A tile opens the right VM but says `ticket issued in the future` / `ticket expired` | the VM clocks differ by more than 30 s: fix NTP or `timedatectl set-time` |
| A tile does not open (connection refused / timeout) | the browser cannot reach that VM's port: firewall or VPN |
| An admin removed access, but the user is still in a module on another VM | the portal VM cannot reach that VM's port, or that VM uses HTTPS ([above](#https-between-vms)); see the `revoke push` rows in the portal's **Audit** page |
| `sync check` fails for one module only | that module's VM: its port from the laptop, or its token (re-copy `deploy/out/<vm>/.env` and run `python3 sc.py up --replace-env` there) |
| `sc.py mode vuln normal`: `vuln is not on this VM` | run it on the VM that hosts the module (`python3 scripts/sc.py modules` on the laptop shows which) |

More: [troubleshooting.md](troubleshooting.md).
