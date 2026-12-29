# Run the console on an air-gapped VM (offline mode)

The plan: the **laptop** (has internet) runs the console as usual, imports the scans, syncs the
threat intel and prioritizes. Then everything (images, database, uploaded files, External ASM data)
is copied to the **VM**, which has no network access and where the console makes **no outbound
call at all**. Later refreshes go the same way: laptop first, then a new export into the VM.

```
laptop (internet)                                   VM (no network)
docker compose up -d                                 python3 vmctl.py load-images ...
import scans, sync intel, prioritize                 python3 vmctl.py import vm-data.tar
python3 scripts/offline/vmctl.py bundle  --copy-->   http://<vm>:8080   (OFFLINE_MODE=1)
```

## What you need

| | Laptop | VM |
|---|---|---|
| Docker Engine + Compose v2 (`docker compose`) | yes | yes (install it from your OS's offline media) |
| Python 3.8+ (standard library only) | yes | yes |
| Disk | ~2 GB for the images + the data | the same, plus room for the database |

`scripts/offline/vmctl.py` is one file with no dependencies; it works on Linux, macOS and Windows.
On a Windows laptop run it from PowerShell, in the repository folder, with `python` and backslashes:

```powershell
python scripts\offline\vmctl.py bundle                 # first transfer: images + data
python scripts\offline\vmctl.py bundle --data-only     # later: data only
python scripts\offline\vmctl.py bundle --images-only   # later: new code only
```

## 1. On the laptop

```bash
git pull                                   # the branch with offline mode
docker compose up -d                       # the usual console (http://localhost:5173)
```

In the console:

1. Import the scans / inventory as usual.
2. **Configure > Threat intel feeds > Sync all** (and CrowdStrike, if you use it). Wait until it is done.
3. **Vulnerabilities > Prioritize > All**, and wait until nothing is waiting to be prioritized.
4. Make sure a **console account** (not only Active Directory / LDAP) can sign in as admin: the
   VM has no directory to ask (**Configure > Users**).

Then build the bundle (stops the backend for a few seconds so the copy is consistent, then starts it again):

```bash
python3 scripts/offline/vmctl.py bundle
# optional: --skip-uploads (leave the original scan files out), --with-easm-scanner (see below)
```

It writes `dist/offline-bundle-<date>/`:

| File | What |
|---|---|
| `vm-images-offline.tar` (+ `.sha256`, `.list`) | `docker save` of postgres:16-alpine, the backend and the production front end (nginx + the built UI) |
| `vm-data.tar` (+ `.sha256`) | `database.dump` (pg_dump custom format), `data/uploads`, `data/easm` (SQLite copied with the backup API), `manifest.json` (git commit, alembic revision, row count of every table, sha256 of every file) |
| `docker-compose.yml` | the offline compose file (`docker-compose.offline.yml` in the repo): no build, no pull, `OFFLINE_MODE=1` |
| `vmctl.py`, `offline-vm.md`, `.env` | this tool, this guide, the settings (`VM_TAG`, `CONSOLE_PORT`, `OFFLINE_ALLOW_HOSTS`) |

Copy the whole folder to the VM (USB disk, scp over the management network...).

Separate steps, if you prefer: `vmctl.py save-images` (images only) and `vmctl.py export` (data only).

## 2. On the VM

```bash
cd offline-bundle-<date>
python3 vmctl.py load-images vm-images-offline.tar     # checks the sha256, docker load, checks every image
python3 vmctl.py import vm-data.tar                     # restore + start + health check
```

`import`:

1. checks the archive's sha256 and every file in it against `manifest.json`;
2. starts the database, refuses to overwrite a database that already holds data (unless `--replace`),
   drops and recreates it, `pg_restore`s the dump and compares the row count of every table;
3. copies `data/uploads` and `data/easm` next to the compose file (an older copy is kept in `data/.before-import-<date>`);
4. `docker compose up -d`: the backend runs `alembic upgrade head`, then serves; waits for
   `http://127.0.0.1:8080/api/health` to answer `"status": "ok", "offline_mode": true`
   (another port: `--health-url http://127.0.0.1:<port>/api/health`).

Keep this folder on the VM: it holds the `.env` (settings such as `POSTGRES_PASSWORD` and `PORTAL_*`)
and the `data/` folders. Later transfers copy only the new `vm-data.tar` / `vm-images-*.tar` (with their
`.sha256`, and the images' `.list`) into it. The compose file names its project `vulnmanagement-offline`,
so even a command run from a newer bundle folder works on the same containers and database volume, but
that folder has a fresh `.env`: copy your settings into it first.

Open **http://&lt;vm&gt;:8080** and sign in with the laptop's console account. The top bar shows
**Offline**. Day to day: `docker compose ps`, `docker compose logs -f backend`, `docker compose restart`.

Check it yourself:

```bash
curl -s http://127.0.0.1:8080/api/system/offline     # "offline_mode": true, "source": "env", allowed hosts
docker network ls --filter name=_core --format '{{.Name}}' | xargs docker network inspect --format '{{.Name}} internal={{.Internal}}'  # internal=true: no route out
docker compose logs backend | grep -i "offline mode: refused"              # anything that tried to go out
```

## What offline mode does

Two independent layers:

1. **`OFFLINE_MODE=1` in the backend** (`backend/app/net_guard.py`, `backend/app/offline.py`):
   * every outbound **socket connect, UDP send and DNS lookup** in the backend process is refused unless it
     goes to loopback, the database host or a host in `OFFLINE_ALLOW_HOSTS`. That covers every client the
     code uses: httpx (sync and async), requests, urllib, smtplib, imaplib, ldap3. httpx, requests and urllib
     are also checked on the URL itself, so a proxy cannot be used as a way out, and proxy variables are ignored;
   * the **schedulers skip every outside step**: Tenable.sc / CrowdStrike / ServiceNow / Jira / scanner-API
     pulls, the threat-intel refresh, vendor advisories, Teams, the email loops, External ASM's scheduled scans,
     nuclei template updates, SIEM / ticket / report pushes. Local steps keep running (deadlines, scoring of
     new or changed vulnerabilities, External ASM's daily SQLite backup and file exports);
   * **actions that only exist to reach the outside** answer HTTP 409 `{"code": "offline_mode"}` at once
     instead of timing out (list below), and the UI says so: an **Offline** pill in the top bar and a notice
     on the pages concerned;
   * **Sync all intel** rescores with the stored intel and contacts nothing;
   * the API's Swagger / ReDoc pages are off (they load scripts from a CDN).
2. **The Docker network**: the database and the backend are on an `internal` network with no route out of
   the host. Only nginx (the UI and the `/api` proxy) is also on a normal network, to publish port 8080; it
   makes no outbound calls. The UI has its fonts bundled (no Google Fonts / CDN) and is served as static
   files: no Vite dev server, no `npm` and no `pip` at run time, no `--reload`.

**Switched off offline:** connection tests and syncs of Tenable.sc, Tenable.io, Qualys, Rapid7,
CrowdStrike, Jira, ServiceNow and Teams; threat-intel refresh and source tests (CISA KEV, EPSS, NVD,
CIRCL, ExploitDB, Metasploit, nuclei, GitHub PoC, VulnCheck, GreyNoise); vendor advisory syncs;
sending email (owner notifications, email templates, reminders) and reading the reply mailbox;
targeted Tenable scans; the AI model test (Ollama); Active Directory / LDAP sign-in and test; External
ASM scans, passive lookups, intel lookups, ASN lookups, connector / notification tests and Nessus pulls.

**Works offline, on the data already in the database:** everything else. File imports (scanner
exports, inventory, VA tracker sheets), deduplication and grouping, **prioritization** with the stored
EPSS / KEV / NVD / exploit / CrowdStrike intel, cases, tickets inside the console, exceptions, SLA and
deadlines, dashboards, reports and exports, External ASM's stored hosts, findings and screenshots.

### Settings

| Setting | Where | Default |
|---|---|---|
| `OFFLINE_MODE` | backend env (compose file) | `1` on the VM |
| `OFFLINE_ALLOW_HOSTS` | `.env` | empty. Comma-separated hosts the backend may still reach, e.g. another container you add to the compose file's `core` network; leave empty for a strict air gap |
| `CONSOLE_PORT` | `.env` | `8080` |
| `POSTGRES_PASSWORD` | `.env` | `vuln` (set it before the first `import`; it only applies to a new database volume) |
| `PORTAL_SECRET`, `PORTAL_URL`, `PORTAL_ONLY` | `.env` | empty = off. Sign-in through the Aether Portal (below) |
| admin switch | `PUT /api/system/offline {"offline_mode": true}` | off. Turns offline mode on at runtime on any install (e.g. the laptop, to try it). With `OFFLINE_MODE` set in the environment it cannot be switched off. |

### Sign-in through the Aether Portal

The Aether Portal (port 8700, shipped in the EASM image) is one login page for this console and External
ASM, with a role per console. In the VM folder's `.env`:

```
PORTAL_SECRET=<the portal's PORTAL_VULN_SECRET, 32+ characters>
PORTAL_URL=                # empty = http(s)://<this VM>:8700
PORTAL_ONLY=1              # optional: the login page sends people to the portal
```

then `docker compose up -d`. The console's login page shows **Sign in with Aether Portal**; with
`PORTAL_ONLY=1` the password form is only at `http://<vm>:8080/?local=1` (keep one local admin as a
way in). The portal links an account by its portal id, else by email (the portal user's email, or
`<username>@portal.local`), applies the role it gives at every sign-in, and disables the account when
the console is taken away from the user (the portal's `PORTAL_VULN_INTERNAL_URL` must reach
`http://<vm>:8080`). The last active admin is never disabled or demoted that way.

## 3. Refreshing the VM later

**Intel only** (keeps everything on the VM: triage, tickets, cases, imports made there):

```bash
# laptop: sync the intel first (Configure > Threat intel feeds > Sync all)
python3 scripts/offline/vmctl.py export --intel-only -o vm-intel.tar
# VM (copy vm-intel.tar and vm-intel.tar.sha256 next to vmctl.py):
python3 vmctl.py import --intel-only vm-intel.tar
```

then **Vulnerabilities > Prioritize > All** on the VM so every score uses the new intel. The intel tables
are `kev_entry, epss_cache, epss_history, cve_enrichment, exploit_ref, greynoise_cache, intel_lookup,
poc_github_cache, poc_ref_cache, circl_cache, crowdstrike_cve, crowdstrike_lookup, intel_feed_status,
intel_miss, rlsa_cve_cache` (no foreign keys: replacing them touches nothing else).

**Everything** (the laptop is the source of truth; whatever was changed on the VM is replaced):

```bash
# laptop
python3 scripts/offline/vmctl.py bundle --data-only        # Windows: python scripts\offline\vmctl.py bundle --data-only
# VM: copy vm-data.tar and vm-data.tar.sha256 into the folder of the first import, then there
python3 vmctl.py import --replace vm-data.tar
```

The VM's users come from the laptop's database too: accounts made on the VM only (by the portal or by
hand) are replaced; the portal creates or links them again at their next sign-in.

**New version of the code:** `python3 scripts/offline/vmctl.py bundle --images-only` on the laptop, then
on the VM `python3 vmctl.py load-images vm-images-offline.tar && docker compose up -d` (the backend
migrates the database on start). Move data and images together when the laptop's database is newer
than the VM's code: a backend that does not know the archive's alembic revision (`manifest.json`,
`alembic_revision`) cannot start - load the matching images first.

## Without Docker

The same tool talks to PostgreSQL directly with `--mode local` (needs `pg_dump`, `pg_restore`, `psql`
on the PATH or `--pg-bin`):

```bash
# laptop - stop the backend first, so nothing writes during the export
python3 scripts/offline/vmctl.py export --mode local \
    --database-url postgresql://vuln:vuln@127.0.0.1:5432/vuln_platform --data-dir ./backend/data -o vm-data.tar
# VM
python3 vmctl.py import --mode local --database-url postgresql://vuln:vuln@127.0.0.1:5432/vuln_platform \
    --data-dir /srv/vuln/data --backend-dir /srv/vuln/backend --python /srv/vuln/venv/bin/python vm-data.tar
cd /srv/vuln/backend && OFFLINE_MODE=1 DATABASE_URL=postgresql+psycopg://vuln:vuln@127.0.0.1:5432/vuln_platform \
    UPLOAD_DIR=/srv/vuln/data/uploads EASM_DB_PATH=/srv/vuln/data/easm/easm.db \
    /srv/vuln/venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --loop asyncio
```

Serve the UI from `frontend/dist` (`VITE_API_BASE_URL=same-origin npx vite build` on the laptop) behind
any web server that proxies `/api/` to port 8000, as `frontend/nginx.conf` does. The Python packages
for the VM's venv: `pip download -r backend/requirements.txt -d wheels` on the laptop, then
`pip install --no-index --find-links wheels -r requirements.txt` on the VM (same OS and Python version).

## External ASM scanner image (optional)

`bundle --with-easm-scanner` (or `save-images --with-easm-scanner`) also builds and saves
`vuln-easm-scanner:latest` (nmap, nuclei, httpx...). It is not started by the offline compose file and
External ASM scans stay switched off while offline mode is on: scanning needs the network. Bring it
only if the VM will later get a scanning network segment.

## Troubleshooting

* **`row counts differ after restore`**: the archive was made while something wrote to the database
  (`export --no-stop` or `--mode local` with the backend running). Export again with the backend stopped.
* **`database ... already has N tables`**: the VM already holds data. `--replace` drops it (everything in
  it is lost), or use `--intel-only` to bring only the intel.
* **The console does not get healthy**: `docker compose logs backend`. A missing image means
  `load-images` was not run, or `VM_TAG` in `.env` differs from the saved tag.
* **Sign-in fails**: directory (LDAP / AD) accounts cannot sign in offline; use a console account.
* **Something still tries to go out**: `docker compose logs backend | grep "Offline mode: refused"` names
  the host; the call was refused. Report it - each such path should be switched off instead.
