# Preparing and running a VM (offline)

This page covers what every VM needs, whatever the layout: one VM with everything
([install-single-vm.md](install-single-vm.md)) or two, three or more VMs
([install-multi-vm.md](install-multi-vm.md)). It also lists, per module, what to expect on a VM and the break-glass
sign-ins.

> This file is also copied into every bundle folder (under `docs/`). Commands that start with `python3 sc.py` run
> **on the VM**, in the bundle folder or in the install folder `~/aether-sc/<vm>/`.

A VM is known by its name in the topology: `vm-single` for a one-VM install, `vm1`, `vm2`, ... for several. Its bundle
folder is `dist/<vm>-<YYYYMMDD-HHMM>/` on the laptop, and it installs into `~/aether-sc/<vm>/`.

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

Check: `docker version` and `docker compose version`. Disk: the images of a VM take up to about 5 GB (one VM with
everything), plus the data.

### 1.2 Clock

Sign-in tickets live 60 seconds and allow 30 seconds of clock difference. With several VMs, **all VMs must agree on the
time within 30 seconds** (the portal VM signs, the module VMs check). Use your internal NTP server, or set the time by
hand: `sudo timedatectl set-time "2026-12-30 14:05:00"`.

### 1.3 Firewall

Each VM publishes **one** TCP port: its gateway port (8080 unless the topology says otherwise; `SC_PORT` in `.env`).
Allow it inbound, from your management network / VPN only:

| VM | From |
|---|---|
| the VM with the portal | browsers; the laptop (pushes of the modules on this VM) |
| any other VM | browsers; the laptop (pushes); the portal VM (sign-out pushes) |

Nothing else needs to reach a VM, and a VM never needs to reach the internet.

```bash
# ufw
sudo ufw allow from 10.0.0.0/24 to any port 8080 proto tcp
# firewalld
sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=10.0.0.0/24 port port=8080 protocol=tcp accept'
sudo firewall-cmd --reload
```

Ports that Docker publishes are opened by Docker's own iptables rules, ahead of ufw. To restrict them, use the network
firewall in front of the VM, the `DOCKER-USER` iptables chain, or set `BIND_ADDR` in the VM's `.env` to the one
interface address that should listen.

### 1.4 Copy the bundle

Copy the whole bundle folder made for **this** VM (USB disk, RDP shared drive, jump host, or `scp` if SSH is open):

```bash
scp -r dist/vm2-20261230-1015 <user>@<vm2>:~/
```

`bundle.json` in the folder names the VM it is for (`"target"`). Keep the files together.

---

## 2. Install and start

```bash
cd ~/vm2-20261230-1015
python3 sc.py load      # checks the SHA-256 of the images and config files, then docker load
python3 sc.py up        # installs into ~/aether-sc/vm2/, starts, waits until healthy
```

What `up` does:

1. Copies the compose files (`vm-base.yml`, `portal.yml` on the portal VM, `<module>.vm.yml`, `<module>.normal.yml`,
   `generated.yml`), `Caddyfile`, `Caddyfile.https`, `modules.json` (portal VM), `sc.py` and `bundle.json` into
   `~/aether-sc/<vm>/` (set `SC_HOME` to use another folder than `~/aether-sc`).
2. Installs `.env`:
   - **first install** of this folder: the bundle's `.env`. If another install on this machine (`~/aether-sc/*/.env`)
     already chose a mode for a module, that mode is kept, and an older data volume of a module is picked up when it
     is found (for example the earlier offline VulnManagement database);
   - **later installs**: the existing `.env` is **kept** (hand edits and modes stay). Only the keys the topology owns
     come from the new bundle: the VM's image keys (`EASM_IMAGE`, `VULN_IMAGE`, `EDR_IMAGE`, ...) and `SC_PORT`,
     `SC_LISTEN_PORT`, `SC_SITE`, `SC_CADDYFILE`, `SC_TLS_HOST`, `PORTAL_URL`. Keys the old file lacks are added. The
     keys taken, added and kept-but-different are listed. `python3 sc.py up --replace-env` takes the bundle's `.env`
     as a whole instead (modes go back to `sync`).
3. Writes `COMPOSE_FILE` into that `.env` (the list of this VM's compose files, plus each `<module>.normal.yml` in
   normal mode), so a plain `docker compose ps` or `docker compose logs aether-vuln` in `~/aether-sc/<vm>/` uses the
   same files as `sc.py`.
4. Refuses to start, with a message naming the old folder, when containers of **an earlier install** (another compose
   project, such as the old `aether-easm-vm`) use the same container names. Stop that one first, in its folder and
   without `-v`: `docker compose down`.
5. Runs `docker compose up -d --remove-orphans` (compose project `aether-sc` on every VM).
   `--remove-orphans` removes the containers of modules that are no longer placed on this VM; **their volumes stay**.
6. Waits up to 4 minutes for each health check through the gateway (`http://127.0.0.1:<port>/...`; HTTPS without
   certificate check when the gateway uses HTTPS) and prints where to sign in.

## 3. Day-to-day commands on a VM

In the bundle folder or in `~/aether-sc/<vm>/`:

```bash
python3 sc.py status            # containers + health
python3 sc.py logs              # recent logs (all services)
python3 sc.py logs aether-vuln  # one service: aether-gateway, aether-portal, aether-easm, vuln-db, aether-vuln, aether-edr, ...
python3 sc.py mode              # each module's mode on this VM (sync / normal)
python3 sc.py mode edr normal   # switch one module (or: all), restarts only that module
python3 sc.py down              # stop (data stays)
python3 sc.py doctor            # Docker, .env files (no $, no CRLF), YAML without TABs
```

Plain compose in the install folder works too: `cd ~/aether-sc/<vm> && docker compose ps`.

Check by hand (on the VM itself; from elsewhere use the VM's address):

```bash
curl -s http://127.0.0.1:8080/api/portal/health       # portal VM: "configured": [...modules with a secret]
curl -s http://127.0.0.1:8080/easm/api/easm/health    # EASM: "role":"mirror", "last_snapshot_at": null until the first push
curl -s http://127.0.0.1:8080/vuln/api/health         # VulnManagement: "status":"ok", "offline_mode":true
curl -s http://127.0.0.1:8080/edr/api/auth/config     # Aether Prism: "enabled":true, "only":true
curl -sI http://127.0.0.1:8080/                       # a VM without the portal: 302 to the portal VM
```

## 4. The modules on a VM

### Sign-in portal (the portal VM only)

- Address: `http://<portal-vm>:<port>/`. User `admin`, password `PORTAL_ADMIN_PASSWORD` (printed by `sc.py setup` /
  `quick` on the laptop; also in the laptop's `deploy/secrets.env` and in this VM's `.env`).
- An existing portal database (volume `aether-portal-data`, from an earlier portal on this VM) keeps its users and
  passwords; `PORTAL_ADMIN_PASSWORD` only applies to a brand-new portal. With an empty `PORTAL_ADMIN_PASSWORD` a
  one-time password is printed once in `docker logs aether-portal`.
- Its module list: `docker exec aether-portal python -m portal --list-modules`.
- Locked out: `docker exec aether-portal python -m portal --reset-admin admin` prints a new one-time password.

### Aether EASM

- At `/easm/`, container `aether-easm`, volume `easm-mirror-data`.
- Sync mode: `EASM_ROLE=mirror` (no scheduler, no scans, no scan tool started), `EASM_OFFLINE=1`, no DNS server in the
  container (`dns: 127.0.0.1`), internal network only.
- Normal mode (`sc.py mode easm normal`): a full console; `EASM_OFFLINE` stays `1` unless `EASM_VM_OFFLINE=0` is in
  `.env`, then it can scan what the VM itself can reach.
- Break-glass: `http://<vm>:<port>/easm/?local=1`, user `admin`, password `EASM_ADMIN_PASSWORD` from this VM's `.env`
  (only for a **new** volume; an existing one keeps its earlier admin password).

### VulnManagement

- At `/vuln/`, containers `aether-vuln` and `aether-vuln-db` (PostgreSQL 16, internal), volumes `aether-vuln-vm-data`
  and the database volume `VULN_DB_VOLUME` (default `aether-vuln-vm-db`).
- Always `OFFLINE_MODE=1`: the backend refuses every outbound connection; prioritization uses the intel already
  stored. Sync mode adds `VULN_ROLE=mirror` (read-only copy).
- **First sign-in.** The console always asks for a sign-in. The first portal sign-in of a user with a Vuln role
  creates that user's account. The portal sends `admin` as `admin@portal.local` unless the portal user has an e-mail
  (Vuln links accounts by e-mail).
- **Break-glass:** `http://<vm>:<port>/vuln/?local=1` shows the password form for a **local** Vuln account. Create one
  in advance on the Vuln **Users** page while signed in as an admin through the portal (users and roles stay writable
  on the read-only copy). With no account at all, the first one can only be made from inside the container:

  ```bash
  docker exec -it aether-vuln python -c "import json,urllib.request as u; print(u.build_opener(u.ProxyHandler({})).open(u.Request('http://127.0.0.1:8080/api/auth/setup', data=json.dumps({'name':'Break-glass admin','email':'admin@vm.local','password':'CHOOSE-A-LONG-PASSWORD'}).encode(), headers={'Content-Type':'application/json'})).read().decode())"
  ```

### Aether Prism (the EDR asset console)

- At `/edr/`, container `aether-edr`, volume `aether-edr-vm-data`.
- Sync mode: `EDR_ROLE=mirror`, no CrowdStrike / Splunk schedule, every outbound connection refused.
- Normal mode (`sc.py mode edr normal`): uploads, settings and users work on the VM; it can reach CrowdStrike, Splunk
  and the rest only if the VM itself can.
- Break-glass: `http://<vm>:<port>/edr/?local=1`, Basic sign-in `EDR_ADMIN_USER` / `EDR_ADMIN_PASSWORD` from this VM's
  `.env` (always admin).

### Other modules

A module added through `deploy/modules/` runs at `/<its base path>/` with the container and volume names in its own
`vm.yml` ([adding-a-module.md](adding-a-module.md)).

---

## 5. A VM that already ran an earlier install

| Earlier install | What to do |
|---|---|
| The single-VM install (`~/aether-sc/vm-single/`, before the module registry) | nothing: a new `vm-single` bundle has the same compose project, container and volume names and upgrades it in place. If the VM is now `vm1` of a several-VM layout, see [install-multi-vm.md](install-multi-vm.md#moving-later-from-one-vm-to-several) |
| The old three-VM layout (`~/aether-sc/vm-easm`, `vm-vuln`, `vm-edr`; ports 8770 + 8700, 8080, 8765) | stop it first, in its folder, **without** `-v`: `cd ~/aether-sc/vm-easm && docker compose down` (likewise `vm-vuln`, `vm-edr`). The new install reuses `easm-mirror-data`, `aether-portal-data`, `aether-edr-vm-data` and the old Vuln database volume `vulnmanagement-offline_db_data` (with its password). The old Vuln files folder `~/aether-sc/vm-vuln/data/` is not moved: the laptop's next push sends the files the VM lacks. Close the old ports |
| The older EASM mirror (`docker-compose.vm.yml`) | `docker compose -f docker-compose.vm.yml down` in its folder (no `-v`). Its volumes `easm-mirror-data` and `aether-portal-data` are reused |
| The older offline VulnManagement console (`vmctl.py`, `offline-bundle-<date>`) | `docker compose down` in its folder (no `-v`). The first install picks up its database volume `vulnmanagement-offline_db_data` and keeps its password (`vuln`) |

The file path for VulnManagement data still exists for a VM the laptop cannot reach over the network:
`vuln/scripts/offline/vmctl.py` (`vuln/docs/offline-vm.md`, `vuln/docs/sync.md`).

## 6. Next

- Sign in and create users: [rbac.md](rbac.md).
- Check the laptop's pushes: `python3 scripts/sc.py sync check` on the laptop ([sync.md](sync.md)).
- Upgrades, backups, rollback: [upgrades.md](upgrades.md). Problems: [troubleshooting.md](troubleshooting.md).
