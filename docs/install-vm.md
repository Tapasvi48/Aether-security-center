# Install on the VMs (offline)

> **This is the three-VM layout (one VM per module, for later).** The default is **one VM behind one port**:
> [install-single-vm.md](install-single-vm.md). Section 1.1 below (Docker from offline media) applies to both.

Three VMs, one product each, **no internet**. Each runs its product as a **read-only copy** of the laptop's console
(mirror role) and keeps its own users and sign-ins. The EASM VM also runs the sign-in portal.

| VM | Containers | Ports to open | Bundle |
|---|---|---|---|
| EASM VM | `aether-easm` (mirror), `aether-portal` | 8770, 8700 | `dist/vm-easm-<date>/` |
| Vuln VM | `backend` (aether-vuln, mirror + offline), `db` (postgres) | 8080 | `dist/vm-vuln-<date>/` |
| EDR VM | `aether-edr` (mirror, or standalone) | 8765 | `dist/vm-edr-<date>/` |

The bundles are made on the laptop with `python3 scripts/sc.py bundle all` ([install-laptop.md](install-laptop.md),
step C8). Nothing is pulled or built on a VM.

> This file is also copied into every bundle folder. Commands below that start with `python3 sc.py` run **in the
> bundle folder on the VM**.

---

## 1. Prepare each VM (once)

### 1.1 Docker Engine + compose plugin, from offline media

The VM needs Docker Engine with the compose v2 plugin (`docker compose version` must answer) and Python 3.8+
(`python3 --version`; most Linux distributions ship it).

With no internet, install Docker from packages you bring along:

- **Your OS's offline media / internal mirror**, if your organisation has one (RHEL / Ubuntu repositories on a
  satellite or DVD), or
- **Docker's own packages**, downloaded on the laptop for the VM's exact distribution and version from
  `download.docker.com` (`containerd.io`, `docker-ce`, `docker-ce-cli`, `docker-buildx-plugin`,
  `docker-compose-plugin`), copied over and installed:

  ```bash
  sudo dpkg -i ./*.deb          # Ubuntu / Debian
  sudo dnf install -y ./*.rpm   # RHEL / Rocky / Alma
  sudo systemctl enable --now docker
  sudo usermod -aG docker "$USER"     # optional; log out and in. sc.py uses sudo docker otherwise
  ```

Check: `docker version` and `docker compose version`.

### 1.2 Clock

Sign-in tickets live 60 seconds and allow 30 seconds of clock difference. The **three VMs must agree on the time
within 30 seconds** (the portal on the EASM VM signs, the other VMs check). Use your internal NTP server, or set the
time by hand: `sudo timedatectl set-time "2026-12-29 14:05:00"`.

### 1.3 Firewall

Allow these **inbound** TCP ports, from your management network / VPN only:

| VM | Port | From |
|---|---|---|
| EASM VM | 8770 | browsers, the laptop (pushes) |
| EASM VM | 8700 | browsers (portal) |
| Vuln VM | 8080 | browsers, the laptop (pushes), the EASM VM (portal revoke) |
| EDR VM | 8765 | browsers, the laptop (pushes), the EASM VM (portal revoke) |

The EASM VM must be able to reach the Vuln VM on 8080 and the EDR VM on 8765 (the portal ends a user's sessions there
when an admin takes access away). Nothing else leaves a VM.

Examples:

```bash
# ufw
sudo ufw allow from 10.0.0.0/24 to any port 8770 proto tcp
sudo ufw allow from 10.0.0.0/24 to any port 8700 proto tcp
# firewalld
sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=10.0.0.0/24 port port=8080 protocol=tcp accept'
sudo firewall-cmd --reload
```

Note: ports that Docker publishes are opened by Docker's own iptables rules, ahead of ufw. To restrict them, use the
network firewall in front of the VM, the `DOCKER-USER` iptables chain, or set `BIND_ADDR` in `.env` (EASM and EDR
VMs) to the one interface address that should listen.

### 1.4 Copy the bundle

From the laptop (or by USB disk):

```bash
scp -r dist/vm-easm-20261229-1130 <user>@<easm-vm>:~/
scp -r dist/vm-vuln-20261229-1130 <user>@<vuln-vm>:~/
scp -r dist/vm-edr-20261229-1130  <user>@<edr-vm>:~/
```

Keep the whole folder together: `images.tar.gz`, `docker-compose.yml`, `.env`, `sc.py`, `bundle.json`.

---

## 2. The steps on every VM

```bash
cd ~/vm-<name>-<date>
python3 sc.py load      # checks the SHA-256 of images.tar.gz and docker-compose.yml, then docker load
python3 sc.py up        # installs into ~/aether-sc/vm-<name>/, starts, waits until healthy, prints the URLs
```

What `up` does on a VM:

1. Copies `docker-compose.yml` and `.env` into `~/aether-sc/vm-<name>/` (set `SC_HOME` to use another folder than
   `~/aether-sc`).
2. If `~/aether-sc/vm-<name>/.env` already exists, it is **kept**: only the image names / tags are taken from the new
   bundle, and `sc.py` lists the keys that differ. Use `python3 sc.py up --replace-env` to take the bundle's `.env`
   instead.
3. `docker compose up -d` with that compose file and `.env`.
4. Waits up to 4 minutes for the health check of each service and prints the sign-in address.

Afterwards, from the bundle folder:

```bash
python3 sc.py status            # containers + health
python3 sc.py logs              # recent logs (all services)
python3 sc.py logs aether-easm  # one service
python3 sc.py down              # stop (data stays)
```

Without the bundle folder, plain compose in the install folder works too (the `.env` there is read automatically):

```bash
cd ~/aether-sc/vm-easm && docker compose ps
```

---

## 3. EASM VM (with the portal)

```bash
cd ~/vm-easm-<date>
python3 sc.py load
python3 sc.py up
```

Expected:

```
  EASM: up on port 8770
  Sign-in portal: up on port 8700
Started vm-easm. Sign in through the portal: http://<easm-vm>:8700
```

Check:

```bash
curl -s http://127.0.0.1:8770/api/easm/health      # "role":"mirror", "last_snapshot_at": null until the first push
curl -s http://127.0.0.1:8700/api/portal/health    # which modules are set up (true / false only)
```

**First sign-in (portal).** Open `http://<easm-vm>:8700`, user `admin`, password `PORTAL_ADMIN_PASSWORD` (printed by
`sc.py setup` on the laptop; also in `deploy/secrets.env`). The first admin is admin in all three modules. Create the
other users: [rbac.md](rbac.md).

- If the portal's database already existed (volume `aether-portal-data` from the earlier Aether Portal), its users and
  passwords are **kept**; `PORTAL_ADMIN_PASSWORD` only applies to a brand-new portal.
- With an empty `PORTAL_ADMIN_PASSWORD` a one-time password is printed once in `docker logs aether-portal`.

**Break-glass EASM sign-in:** `http://<easm-vm>:8770/?local=1`, user `admin`, password `EASM_ADMIN_PASSWORD` from the
VM's `.env` (only for a **new** `easm-mirror-data` volume; an existing volume keeps its earlier admin password).

**This VM was already running the earlier mirror** (`docker-compose.vm.yml`, containers `aether-easm` and
`aether-portal`): stop the old containers first, from the old folder, **without** `-v`:

```bash
cd ~/aether-mirror-bundle && docker compose -f docker-compose.vm.yml down
```

The new compose file uses the same volumes, `easm-mirror-data` and `aether-portal-data`: scan data, the VM's users and
the portal's users all stay.

What keeps the EASM VM offline: `EASM_ROLE=mirror` (no scheduler, no scans, no scan tool started), `EASM_OFFLINE=1`,
no DNS server inside the container (`dns: 127.0.0.1`) and a Docker network with IP masquerading off.

---

## 4. Vuln VM

```bash
cd ~/vm-vuln-<date>
python3 sc.py load      # loads tapasvi11qwe/aether-vuln:<tag> and postgres:16-alpine
python3 sc.py up
```

Check:

```bash
curl -s http://127.0.0.1:8080/api/health
```

The compose file is `vuln/docker-compose.offline.yml`. Its project name is always `vulnmanagement-offline`, so the
containers are `vulnmanagement-offline-backend-1` and `vulnmanagement-offline-db-1`, and the database volume is
`vulnmanagement-offline_db_data`. Files (uploads, External ASM data, sync state) are in `~/aether-sc/vm-vuln/data/`.
The `.env` sets `VULN_ROLE=mirror` (read-only copy) and the compose file sets `OFFLINE_MODE=1` (the backend refuses
every outbound connection; the database sits on an internal Docker network).

**First sign-in.** On this VM the console always asks for a sign-in, even before any account exists (it is a
read-only copy and portal sign-in is on). The first portal sign-in of a user with a Vuln role creates that user's
account. The portal sends `admin` as `admin@portal.local` unless the portal user has an e-mail (Vuln links accounts
by e-mail).

**Break-glass:** `http://<vuln-vm>:8080/?local=1` shows the password form. It needs a local account with a password
on this VM. Once signed in as an admin through the portal, create one on the Users page (users and roles stay writable
on the read-only copy). If the VM has no account at all yet, the first local admin can only be made from inside the
container (nobody who merely reaches port 8080 can claim it):

```bash
docker exec -it vulnmanagement-offline-backend-1 python -c "import json,urllib.request as u; print(u.build_opener(u.ProxyHandler({})).open(u.Request('http://127.0.0.1:8080/api/auth/setup', data=json.dumps({'name':'Break-glass admin','email':'admin@vm.local','password':'CHOOSE-A-LONG-PASSWORD'}).encode(), headers={'Content-Type':'application/json'})).read().decode())"
```

**This VM was already running the earlier offline console** (`vmctl.py` bundle folder `offline-bundle-<date>`):

1. The project name is the same (`vulnmanagement-offline`), so `sc.py up` takes over the same containers and the
   same **database volume**: the VM's accounts stay.
2. **Database password**: `sc.py up` sees the existing database and keeps its password (`vuln`, what `vmctl.py`
   used) in `~/aether-sc/vm-vuln/.env`. Nothing to do. (If you had set another password yourself, put it in that
   file as `POSTGRES_PASSWORD`.)
3. **Files**: the old `data/` folder (uploads, External ASM data) is in the old bundle folder. Copy it on the first
   install with `python3 sc.py up --copy-data-from ~/offline-bundle-<date>`, or let the next push from the laptop
   send the files the VM does not have.

Optional, the older file path: `vmctl.py` (in `vuln/scripts/offline/`) still makes data bundles and imports them, for a
VM the laptop cannot reach over the network. See `vuln/docs/offline-vm.md` and `vuln/docs/sync.md`.

---

## 5. EDR VM

```bash
cd ~/vm-edr-<date>
python3 sc.py load
python3 sc.py up
```

Check:

```bash
curl -s http://127.0.0.1:8765/api/auth/config
```

Data lives in the volume `aether-edr-vm-data`. The console runs in mirror role (`EDR_ROLE=mirror`): a read-only copy
of the laptop's EDR console, no CrowdStrike / Splunk schedule, no outbound connection.

**Break-glass:** `http://<edr-vm>:8765/?local=1` asks for `EDR_ADMIN_USER` / `EDR_ADMIN_PASSWORD` from the VM's `.env`
(Basic sign-in, always admin).

### Standalone EDR console (no laptop sync)

To run the EDR VM as a normal console that works on its own, exactly as before:

1. Edit `~/aether-sc/vm-edr/.env`: set `EDR_ROLE=` (empty; the line must stay, an absent line means `mirror`).
2. Optionally remove `EDR_MIRROR_URL` / `EDR_MIRROR_TOKEN` from the laptop's `deploy/laptop/.env` so the laptop stops
   pushing (`python3 scripts/sc.py up laptop`).
3. `cd ~/aether-sc/vm-edr && docker compose up -d` (or `python3 sc.py up` from the bundle folder).

The console then accepts changes again (uploads, settings, users) and portal sign-in keeps working. Note that the
VM compose file gives the container a network with IP masquerading off (no way out to other networks), as fits a VM
with no internet: CrowdStrike / Splunk syncs from the VM itself would need a compose network with outbound access.

---

## 6. After all three are up

On the laptop:

```bash
python3 scripts/sc.py sync check
python3 scripts/sc.py sync push
```

Then open `http://<easm-vm>:8700`, sign in, and open each tile. Every console shows a banner such as
**Read-only copy of laptop, last updated ...** (EASM: **Mirror of laptop · last updated ...**).

Next: create users ([rbac.md](rbac.md)), learn what syncs ([sync.md](sync.md)), and keep the URLs for upgrades
([upgrades.md](upgrades.md)). Problems: [troubleshooting.md](troubleshooting.md).
