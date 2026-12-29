# Laptop console, read-only mirror on the air-gapped VM

> **Security Center (Dec 2026):** this repository now holds EASM, vulnerability management and the EDR asset console.
> Deploy all three with `scripts/sc.py` and the compose files in `deploy/` (see [docs/README.md](../../docs/README.md)).
> `docker-compose.vm.yml` and the EDR-automate clone URL mentioned below are replaced by `deploy/vm-easm/`; the portal
> now covers three modules and runs as `python -m portal` ([docs/rbac.md](../../docs/rbac.md)). The EASM details below still apply.

The laptop runs the whole console and every scan tool from **one image**, `tapasvi11qwe/aether-scan`. The VM runs the
**same image** as a read-only mirror (`EASM_ROLE=mirror`): it shows exactly what the laptop console shows (seeds,
assets, findings, scans, events, screenshots, page snapshots) and nothing else. It needs no internet, no scan tool and
no raw-socket capability. The laptop pushes its state to the VM over the VPN:

- right after every scan that finishes on the laptop,
- every 5 minutes when anything changed (`EASM_MIRROR_SECONDS`, default 300),
- and on **Push now** (laptop: Administration → Central console sync → *Mirror to the VM*).

A push is a consistent copy of the laptop's whole database (SQLite online backup, never a copy of the live file) plus
only the screenshots / page files the VM does not have yet, compressed and checked with SHA-256. The VM verifies it,
runs `PRAGMA integrity_check`, keeps its previous copy (`/data/mirror-backups/previous.db`) and applies it in one
transaction, so a page open on the VM never sees half of a push.

What stays on the laptop: passwords and API keys in Settings, webhook URLs, sign-in sessions, the laptop's audit log,
its single sign-on settings and its user accounts. The VM keeps **its own** users, passwords, sessions, audit log and
mirror token. (`EASM_MIRROR_USERS=laptop` on the VM takes the laptop's user accounts instead, on every push; everyone
signed in on the VM is then signed out at each push.)

On the VM every change to scan data is refused (`403 mirror_read_only`): scans, seeds, triage, settings, connectors.
Sign-in, Users, password changes and the mirror token still work there. A banner on every page says
**Mirror of &lt;laptop&gt; · last updated &lt;time&gt;**.

Below, `v21` is the image version; use the one you run (`easm/IMAGE_VERSION`).

---

## 1. The mirror token (one value, set on both sides)

Make it once, anywhere (`openssl` is on most Linux VMs):

```
openssl rand -hex 32
```

It goes in the VM's `.env` and the laptop's `.env` as `EASM_MIRROR_TOKEN`.
(Or, after the VM is running with an empty token: `docker exec aether-easm python -m easm.mirror --new-token`, or
the **New mirror token** button on the VM's Central console sync page. That token is shown once.)

## 2. Laptop: build the VM bundle (laptop has internet)

From the cloned repository (`git clone https://github.com/Tapasvi48/EDR-automate.git`, `cd EDR-automate`):

**Linux / macOS**
```
easm/scripts/make-offline-bundle.sh --mirror v21
```
**Windows PowerShell**
```
powershell -ExecutionPolicy Bypass -File easm\scripts\make-offline-bundle.ps1 -Mirror -Version v21
```

It pulls the published image (no build) and writes the folder `aether-mirror-bundle` — **this folder is what you
publish to the VM**:

| File | What it is |
|---|---|
| `aether-scan-v21.tar.gz` | the image (`docker pull tapasvi11qwe/aether-scan:v21`, `docker save … \| gzip`) |
| `caddy-2.tar.gz` | the HTTPS proxy, only if you want 443 (`EASM_NO_HTTPS=1` / `-NoHttps` leaves it out) |
| `docker-compose.vm.yml` | the mirror's compose file (`EASM_ROLE=mirror`, `EASM_OFFLINE=1`, no `cap_add`, port 8770) |
| `vm.env.example` | the VM's `.env` template, `EASM_IMAGE` already set to the bundled version |
| `proxy/` | Caddyfile + compose file for HTTPS on 443 |
| `README-VM.txt` | the VM commands below |

The same by hand:
```
docker pull --platform linux/amd64 tapasvi11qwe/aether-scan:v21
docker save tapasvi11qwe/aether-scan:v21 | gzip > aether-scan-v21.tar.gz
```
plus `docker-compose.vm.yml` (repository root) and `easm/deploy/mirror/vm.env.example`.

Copy the folder to the VM: `scp -r aether-mirror-bundle <user>@<vm>:~/` (or a USB disk).

## 3. VM (no internet; Docker Engine with the compose plugin)

```
cd ~/aether-mirror-bundle
docker load -i aether-scan-v21.tar.gz
cp vm.env.example .env && chmod 600 .env
nano .env            # EASM_MIRROR_TOKEN=<the token>, EASM_ADMIN_PASSWORD=<first admin password>
docker compose -f docker-compose.vm.yml up -d
curl -s http://127.0.0.1:8770/api/easm/health
```
The health answer is `{"ok":true,"role":"mirror","last_snapshot_at":null}` until the first push arrives.
With no `EASM_ADMIN_PASSWORD`, the one-time password of user `admin` is in `docker logs aether-easm`.

**Firewall:** allow TCP 8770 (or 443 with the proxy) **from the VPN only**, e.g.
`sudo ufw allow from <vpn subnet> to any port 8770 proto tcp`. Nothing on the VM needs outbound access.

**HTTPS on 443 (optional).** In `.env` set `EASM_BIND=127.0.0.1`, `EASM_TRUST_PROXY=1`, `EASM_COOKIE_SECURE=1`,
`EASM_PUBLIC_URL=https://<vm ip>`, then:
```
docker load -i caddy-2.tar.gz
docker compose -f docker-compose.vm.yml up -d
cd proxy
printf 'EASM_DOMAIN=<vm ip>\nEASM_UPSTREAM=127.0.0.1:8770\nEASM_TLS=internal\n' > proxy.env
docker compose up -d --pull never
curl -sk https://<vm ip>/ > /dev/null
docker exec aether-proxy cat /data/caddy/pki/authorities/local/root.crt > vm-console-ca.crt
```
Copy `vm-console-ca.crt` to the laptop's `easm/certs/` folder (step 4).

**Update the VM** to a new version: build a new bundle on the laptop, then on the VM `docker load -i aether-scan-<new>.tar.gz`,
set `EASM_IMAGE=tapasvi11qwe/aether-scan:<new>` in `.env`, `docker compose -f docker-compose.vm.yml up -d`. The data
volume `easm-mirror-data` is kept. Run the same version on the laptop and the VM.

## 4. Laptop: run the one image and point it at the VM

From the cloned repository (it holds `docker-compose.yml`, which runs `tapasvi11qwe/aether-scan`):

**Linux / macOS**
```
cp easm/deploy/mirror/laptop.env.example .env
nano .env       # EASM_IMAGE=tapasvi11qwe/aether-scan:v21, EASM_MIRROR_URL=http://<vm vpn ip>:8770, EASM_MIRROR_TOKEN=<the token>, EASM_ADMIN_PASSWORD=
docker compose pull
docker compose up -d
docker compose logs aether-easm | grep -A1 "One-time password"     # only when EASM_ADMIN_PASSWORD is empty
```
**Windows PowerShell**
```
Copy-Item easm\deploy\mirror\laptop.env.example .env
notepad .env
docker compose pull
docker compose up -d
docker logs aether-easm 2>&1 | Select-String -Context 0,1 "One-time password"
```
Open `http://127.0.0.1:8770` on the laptop.

`.env` on the laptop:

| Variable | Value |
|---|---|
| `EASM_MIRROR_URL` | `http://<vm vpn ip>:8770`, or `https://<vm vpn ip>` behind the VM's proxy |
| `EASM_MIRROR_TOKEN` | the same token as on the VM |
| `EASM_MIRROR_CA` | HTTPS only: `/certs/vm-console-ca.crt` (the file from step 3, put in `easm/certs/`) |
| `EASM_MIRROR_INSECURE` | `1` skips the certificate check: first test only |
| `EASM_MIRROR_SECONDS` | how often to push when something changed (default 300) |
| `EASM_MIRROR_NAME` | how the VM's banner names this laptop |

Instead of `.env`, the same settings can be typed on the laptop console: **Administration → Central console sync →
Mirror to the VM** (URL, token, CA file, Save, Test connection, Push now). Environment variables win when both
`EASM_MIRROR_URL` and `EASM_MIRROR_TOKEN` are set.

If Docker Desktop on the laptop uses a proxy, add the VM's VPN address to its proxy bypass list (Settings →
Resources → Proxies), so the push goes over the VPN.

After changing `.env`: `docker compose up -d` again.

## 5. Check that it works

On the laptop:
```
docker exec aether-easm python -m easm.mirror --check       # OK: Connected to the mirror (...)
docker exec aether-easm python -m easm.mirror --push-now    # last_result "ok" (or "unchanged")
docker exec aether-easm python -m easm.mirror --status
```
On the VM:
```
curl -s http://127.0.0.1:8770/api/easm/health               # "role":"mirror","last_snapshot_at":"<time>"
docker exec aether-easm python -m easm.mirror --status      # source, counts, last 20 snapshots
```
In the browser (from the laptop, over the VPN): `http://<vm vpn ip>:8770`, sign in with the VM's admin, the banner
says **Mirror of &lt;laptop&gt; · last updated …**, and Assets / Findings show the laptop's numbers.
The pages load nothing from the internet: fonts, icons, styles and charts come from the VM itself, so any browser that
reaches the VM will do.

**What keeps the VM offline:** the mirror has no scheduler, starts no scan tool (not even to ask its version), refuses
every change (`403 mirror_read_only`) and makes no outside lookup. `docker-compose.vm.yml` also gives the container no
DNS server and, on Linux, no way out of its Docker network (Docker Desktop still lets direct addresses through); only the published port is reachable, from outside in.

## Notes

- A push that fails (VPN down, VM restarting) is retried on the next round; the sync page shows the last error.
- A push with nothing new is skipped ("unchanged"): only the files the VM lacks travel, and an unchanged database is
  not sent again.
- The VM refuses a snapshot that is damaged in transit (checksum), not a console database, or fails its integrity check;
  nothing changes on the VM then. The largest accepted push is `EASM_MIRROR_MAX_MB` (4096).
- Roll back the last push on the VM: `docker exec aether-easm ls /data/mirror-backups` holds `previous.db` and
  `previous-2.db`.
- The older scan-by-scan sync (Scanners → Add scanner on a full VM console, `EASM_SYNC_*`) still works and is
  described in [laptop-scanner.md](laptop-scanner.md). The mirror replaces it when the VM should only *show* the
  laptop's console.
