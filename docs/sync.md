# Laptop -> VM sync

EASM, VulnManagement and Aether Prism use the same pattern: the **laptop's console pushes** a snapshot of its data
to the **VM its module is placed on**, where the module runs in **mirror role** (`sync` mode) and shows it read-only.
The VM never calls out; the laptop always starts the connection.

Each push goes through **the gateway port of that module's VM**, to the module's path. `sc.py setup` (or `quick`)
writes the URLs from the topology:

| Laptop setting (`deploy/laptop/.env`) | One VM (`--vm 10.0.0.11`) | Two VMs (`--vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln,edr`) |
|---|---|---|
| `EASM_MIRROR_URL` | `http://10.0.0.11:8080/easm` | `http://10.0.0.11:8080/easm` |
| `VULN_MIRROR_URL` | `http://10.0.0.11:8080/vuln` | `http://10.0.0.12:8080/vuln` |
| `EDR_MIRROR_URL` | `http://10.0.0.11:8080/edr` | `http://10.0.0.12:8080/edr` |

An `https://` VM (`--vm https://HOST:PORT=...` or `--scheme https`) makes its URLs `https://`. A module placed on no
VM gets an empty URL: no push. The URL must carry the prefix: without it the request reaches the portal (or the 404 of
a VM without the portal). The gateway passes each push on unchanged to the module (request bodies up to 8 GB,
30-minute requests).

A module added later decides in its `module.json` whether it has sync (`"sync": {"supported": true, ...}`); the
example hello module has none ([adding-a-module.md](adding-a-module.md#optional-laptop---vm-sync)).

```
laptop console                                         VM console (mirror role)
  data changed? ──every 300 s──┐
  after each EASM scan ────────┼──> hello (bearer token) ──> "I have fingerprint X"  ── same? stop ("unchanged")
  sc.py sync push / button ────┘    plan (file hashes)   ──> "send me these files"
                                    snapshot (gzip, SHA-256) ──> verify ─> integrity check ─> keep the VM's users
                                                                  ─> back up the previous copy ─> switch in one step
                                                             banner: "Read-only copy of laptop, last updated <time>"
```

## Side by side

| | EASM | Vuln | Prism |
|---|---|---|---|
| VM role (`sync` mode) | `EASM_ROLE=mirror` | `VULN_ROLE=mirror` (also forces offline mode) | `EDR_ROLE=mirror` |
| VM mode key (`sc.py mode`) | `EASM_MODE` | `VULN_MODE` | `EDR_MODE` |
| Laptop settings | `EASM_MIRROR_URL`, `EASM_MIRROR_TOKEN` | `VULN_MIRROR_URL`, `VULN_MIRROR_TOKEN` | `EDR_MIRROR_URL`, `EDR_MIRROR_TOKEN` |
| VM settings | `EASM_MIRROR_TOKEN` | `VULN_MIRROR_TOKEN` | `EDR_MIRROR_TOKEN` |
| Push URL | `http://<its VM>:<port>/easm` | `http://<its VM>:<port>/vuln` | `http://<its VM>:<port>/edr` |
| Token prefix (`sc.py setup`) | `aem_` | `avm_` | `edm_` |
| When | after every finished scan, every `EASM_MIRROR_SECONDS` (300) when changed, on demand | every `VULN_MIRROR_SECONDS` (300, minimum 30; `0` = on demand only) when changed, on demand | every `EDR_MIRROR_SECONDS` (300, minimum 30) when changed, on demand |
| What is sent | SQLite copy of the console database (online backup API), the passive-lookup cache, screenshots / page snapshots the VM lacks | `pg_dump` of the whole database in one snapshot, the settings (credentials blanked), External ASM's SQLite files, uploaded files the VM lacks, a manifest with row counts | SQLite copy of the data database (online backup API) |
| Credentials | blanked: API keys, webhook URLs, tokens in Settings | blanked: every connector secret (NVD, VulnCheck, GreyNoise, AttackerKB, CrowdStrike, ServiceNow, Tenable, Qualys, Rapid7, Jira, Teams, GitHub) and every key named like a secret | blanked: CrowdStrike id / secret, Splunk + Splunk MCP tokens, Satellite, ServiceNow, Tenable, SOAR key, Seceon webhook token, VirusTotal / AI / MCP keys |
| Never sent | users (unless `EASM_MIRROR_USERS=laptop` on the VM), sessions, audit log, single sign-on settings | rows of `app_user`, `portal_ticket_use`, `app_setting` (except the cleaned settings); `secret.key`; External ASM users / sessions / audit / SSO | `edr_auth.db` (sign-ins, sessions, portal users), `uploads/`, `.env` |
| Kept on the VM | its users, passwords, sessions, audit log, SSO settings, mirror token | its accounts (with portal link, role, LOB scope), redeemed tickets, sign-in secret, AD / LDAP settings, offline switch, its own stored credentials | its sign-ins and its own stored credentials |
| Previous copy | `/data/mirror-backups/previous.db`, `previous-2.db` | databases `vuln_platform__prev_<time>` (newest 2, `VULN_MIRROR_KEEP`) | `/data/mirror-backups/previous-1.db` .. `previous-3.db` |
| Size limit (VM) | `EASM_MIRROR_MAX_MB` 4096 | `VULN_MIRROR_MAX_MB` 4096 | `EDR_MIRROR_MAX_MB` 4096 |
| Banner on the VM | **Mirror of laptop · last updated ...** | **Read-only copy of the laptop, last updated ...** | **Read-only copy of laptop, last updated ...** |
| Writes on the VM | `403 mirror_read_only` (sign-in, users, password, mirror token still work) | `403 mirror_read_only` (sign-in, setup, users and roles, password, AD settings still work) | `403 mirror_read_only` (sign-in, logout, portal revoke still work) |
| CLI in the container | `python -m easm.mirror` | `python -m app.mirror` | `python -m app.mirror` |
| Product doc | `easm/docs/vm-mirror.md` | `vuln/docs/sync.md` | `edr/docs/security-center.md` |

`MIRROR_NAME` in the laptop's `.env` (`sc.py setup --laptop-name`, default `laptop`) is the name the VM banners use.

Without the `*_MIRROR_*` settings nothing of this runs: every console works on its own, exactly as before.

## Setting it up

`python3 scripts/sc.py quick --vm ...` (or `setup --vm ...`) does everything: it makes one token per module, puts URL +
token into `deploy/laptop/.env` and the same token into the `.env` of the module's VM, and the module's `vm.yml`
sets the mirror role. Nothing to type by hand. After a layout change, `python3 scripts/sc.py up laptop` (which `quick`
runs) makes the consoles use the new URLs.

The pushes go over plain HTTP by default (inside your network / VPN). For HTTPS, turn on the gateway's HTTPS option
on that VM and give the laptop that VM's CA ([install-single-vm.md](install-single-vm.md#https-option)):
`EASM_MIRROR_CA=/certs/<file>` (file in `easm/certs/`, which the laptop compose also mounts for Prism, so
`EDR_MIRROR_CA=/certs/<file>`) and `VULN_MIRROR_CA=/certs/<file>` (file in `vuln/certs/`). With several HTTPS VMs,
each module's `*_MIRROR_CA` is the CA of its own VM (each VM's gateway has its own CA). `*_MIRROR_INSECURE=1` skips the
check, for a first test only.

## Commands

On the **laptop**, in the repository folder:

```bash
python3 scripts/sc.py sync check            # each console: reach its VM and prove the token
python3 scripts/sc.py sync push             # push now (prints the result)
python3 scripts/sc.py sync status           # last push of each console
python3 scripts/sc.py sync push vuln        # one module: easm | vuln | edr
python3 scripts/sc.py sync off edr          # stop pushing one module (its URL moves to EDR_MIRROR_URL_OFF), restart it
python3 scripts/sc.py sync on edr           # push it again
```

Each line of output starts with the module and its target (`== vuln  -> http://10.0.0.12:8080/vuln`). A module with
no VM, or with its push turned off, is skipped. `sync off` / `on` are kept across restarts, but a new
`sc.py setup` writes every push URL again (turning the push back on).

`sc.py sync` runs the module's CLI inside the laptop containers (`docker exec aether-easm python -m easm.mirror ...`,
`docker exec aether-vuln python -m app.mirror ...`, `docker exec aether-edr python -m app.mirror ...`). You can run
them directly for more options, for example a forced push of unchanged data:

```bash
docker exec aether-vuln python -m app.mirror --push-now --force
```

In the consoles: EASM **Administration -> Central console sync -> Push now**; Vuln and Prism have
`POST /api/mirror/push-now` for admins (`{"force": true}` sends even unchanged data).

On the **VM that hosts the module**, what was received last (the container names are the same on every VM):

```bash
docker exec aether-easm python -m easm.mirror --status
docker exec aether-vuln python -m app.mirror --status
docker exec aether-edr  python -m app.mirror --status
curl -s http://127.0.0.1:8080/easm/api/easm/health        # EASM: role + last_snapshot_at (8080 = that VM's port)
```

## Status and what "OK" looks like

| Command | Healthy answer |
|---|---|
| `sync check` | `OK: Connected to the mirror ...` for each module |
| `sync push` | `ok` (something was sent and applied) or `unchanged` (the VM already has this data) |
| VM banner | the time of the last push, a few minutes old at most while the laptop console runs and has changes |

## How a push is applied (and why a page never sees half of it)

- **EASM / Prism (SQLite):** the upload goes to a temp file, its SHA-256 and `PRAGMA integrity_check` are verified, the
  VM's own users / sessions / audit (EASM) are copied into it, the previous database is saved under
  `mirror-backups/`, and the snapshot is written into the live database with SQLite's backup API in one transaction.
- **Vuln (PostgreSQL):** the dump is restored into a staging database, the row count of every table is compared with
  the manifest (any difference: refused, nothing changed), an older laptop schema is upgraded, the VM's own rows are
  copied in, and then the live and staging databases swap names in well under a second. A request in that moment gets
  `503 mirror_applying` and the UI retries. A laptop on a **newer** schema is refused: upgrade the VM first.

## Failure handling

| What happens | Result |
|---|---|
| VM unreachable (VM down, VPN down, firewall, its port not open) | the laptop keeps working; the push is retried at the next interval; `sync status` shows the last error |
| Wrong token | `HTTP 401: Invalid mirror token`: laptop and VM `.env` differ. Re-copy that VM's `.env` from `deploy/out/<vm>/.env` into its bundle folder and run `python3 sc.py up --replace-env` there |
| Wrong path | `HTTP 401` with `Sign in required` (the portal answered, not the module) or `404 Not found` (a VM without the portal): the `*_MIRROR_URL` lacks `/easm`, `/vuln` or `/edr`, or points at the wrong VM; re-run `sc.py setup --vm ...` / `quick`, then `sc.py up laptop` |
| Module in normal mode on the VM | `HTTP 409 ... not a mirror / not a read-only copy`: the module was switched to `normal` (`python3 sc.py mode` on its VM). Switch it back with `sc.py mode <module> sync`, or stop the push with `sc.py sync off <module>` on the laptop |
| Snapshot damaged in transit | refused by the checksum; nothing changes on the VM |
| Too large | `HTTP 413`: raise `*_MIRROR_MAX_MB` in the VM's `.env` |
| Vuln: laptop has a newer database schema | refused until the VM runs the laptop's image ([upgrades.md](upgrades.md)) |
| A push brought bad data | restore the previous copy on the VM ([upgrades.md](upgrades.md#roll-back-a-push)) and fix the laptop; the next push overwrites again |
| Laptop behind a proxy | add the VM addresses to the proxy bypass (`NO_PROXY`, or Docker Desktop -> Resources -> Proxies) |

More: [troubleshooting.md](troubleshooting.md).

## What the laptop itself pulls from the internet

The pushes only carry what the laptop consoles already hold. What the laptop consoles fetch from the outside (intel
feeds, vendor APIs) is listed per module in [external-connections.md](external-connections.md). In vulnerability
management on the laptop, **Settings -> Prioritization sources -> Feeds & external connections** has an on/off
switch per feed, its last sync and result, and a **Test** button (admin; one small request, nothing stored):
[vuln/docs/sync.md](../vuln/docs/sync.md#feed-switches-and-tests). On the VM's read-only copy that page is read-only.

## Vuln: the file-based path still works

For a Vuln VM the laptop cannot reach over the network, `vuln/scripts/offline/vmctl.py` moves data by file:
`vmctl.py bundle` (laptop) then `load-images` + `import` (VM), which **replaces** the VM's accounts with the laptop's
and leaves a full (not read-only) console. Or keep the VM's own users and read-only role with
`docker exec aether-vuln python -m app.mirror --export FILE` on the laptop and
`python -m app.mirror --apply FILE` on the VM (then restart the backend). Details: `vuln/docs/sync.md` and
`vuln/docs/offline-vm.md`.
