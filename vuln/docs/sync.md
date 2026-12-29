# Laptop -> VM sync (Vulnerability Management)

The laptop runs the full console: imports, intel syncs, prioritization, triage. The VM shows the same data,
**read-only**, a few minutes after it changes on the laptop. The laptop pushes; the VM never calls out.

```
laptop console (normal role)                                   VM console (VULN_ROLE=mirror, OFFLINE_MODE)
  data changes ─┐                                                 │
  every 300 s ──┼─> snapshot ── HTTPS + bearer token ──────────>  │ verify ─> restore into staging ─> check counts
  push-now ─────┘   (secrets blanked, users left out)             │ keep the VM's users / portal links ─> switch
                                                                  └─> UI: "Read-only copy of the laptop, last updated …"
```

Without `VULN_ROLE` and `VULN_MIRROR_*` nothing here runs: every console works exactly as before.
The same pattern runs for External ASM (`EASM_ROLE=mirror`) and the EDR console (`EDR_ROLE=mirror`); see the
Security Center documentation.

**Aether Security Center (the default deployment):** the VM is one machine behind one port, with this console at
`/vuln/` (`VULN_BASE_PATH=/vuln`). The laptop then pushes to

```
VULN_MIRROR_URL=http://<vm>:8080/vuln
```

`python3 scripts/sc.py quick --vm <vm>` (or `setup --single-vm <vm>`) writes it and the token for you, and the VM's
compose file (`deploy/vm-single/docker-compose.yml`, container `aether-vuln`) sets `VULN_ROLE=mirror`. The URL must
end in `/vuln`: without it the push reaches the sign-in portal (`401 Sign in required`). Guides:
`docs/install-single-vm.md` and `docs/sync.md` at the repository root. The steps below are the stand-alone setup with
this folder's own compose files.

## Set it up

**1. The VM** (folder of the offline bundle, see [offline-vm.md](offline-vm.md)). In `.env`:

```
VULN_ROLE=mirror
VULN_MIRROR_TOKEN=avm_<a long random string>      # e.g. openssl rand -hex 32
```

then `docker compose up -d`. Instead of putting the token in `.env` you can leave `VULN_MIRROR_TOKEN` empty and make
one on the VM (shown once; only its SHA-256 is kept, in `data/mirror/vm-state.json`):

```bash
docker compose exec backend python -m app.mirror --new-token
```

Sign in on the VM with a VM account. The first time, either fill the VM once with `vmctl.py import` (it brings the
laptop's accounts; see "How it relates to vmctl.py" below) or create the first admin on the VM's setup screen:
sign-in, users and roles stay writable on the mirror.

**2. The laptop.** In `.env` next to `docker-compose.yml`:

```
VULN_MIRROR_URL=http://10.20.30.40:8080            # the VM console, as the laptop reaches it (VPN)
# Security Center single VM (one port, gateway): VULN_MIRROR_URL=http://10.20.30.40:8080/vuln
VULN_MIRROR_TOKEN=avm_<the same token>
VULN_MIRROR_SECONDS=300                            # 0 = push only when asked
# HTTPS in front of the VM:
# VULN_MIRROR_CA=/certs/vm-ca.crt                  # the CA that signed the VM's certificate (./certs is mounted at /certs)
# VULN_MIRROR_INSECURE=1                           # first test only: do not verify the certificate
```

then `docker compose up -d backend`. Check it:

```bash
docker compose exec backend python -m app.mirror --check       # OK : Connected to the mirror (no snapshot yet)
docker compose exec backend python -m app.mirror --push-now    # first push, prints the result
```

If the laptop has `HTTPS_PROXY` set, add the VM's address to `NO_PROXY`, or the proxy answers instead of the VM.

## Settings

| Variable | Side | Default | What |
|---|---|---|---|
| `VULN_ROLE` | VM | empty | `mirror`: read-only copy of the laptop. Forces offline mode, starts no scheduler |
| `VULN_MIRROR_TOKEN` | both | empty | laptop: the token it sends; VM: the token it accepts (compared in constant time) |
| `VULN_MIRROR_URL` | laptop | empty | the VM console's base URL, with the console's path prefix when it sits behind the Security Center gateway (`http://<vm>:8080/vuln`). URL and token both set = the push is on |
| `VULN_MIRROR_SECONDS` | laptop | `300` | push this often **when the data changed** (at least 30); `0` = only on demand |
| `VULN_MIRROR_CA` | laptop | empty | PEM file of the CA that signed the VM's HTTPS certificate |
| `VULN_MIRROR_INSECURE` | laptop | empty | `1`: do not verify the VM's certificate (first test only) |
| `VULN_MIRROR_NAME` | laptop | `laptop` (compose) | how the VM names the source in its status |
| `VULN_MIRROR_MAX_MB` | VM | `4096` | largest snapshot the VM accepts (413 above it) |
| `VULN_MIRROR_KEEP` | VM | `2` | previous databases kept after a switch |
| `VULN_MIRROR_DIR` | both | `/data/mirror` | state files (push state, VM state, file-hash cache, incoming uploads) |
| `VULN_MIRROR_UPLOAD_TIMEOUT` | laptop | `3600` | seconds one upload may take |
| `VULN_PG_BIN` | both | empty | folder of `pg_dump` / `pg_restore` 16 when they are not on the PATH (the images have them) |

## What travels, and what does not

One push is one `tar.gz`, its SHA-256 in the `X-Mirror-SHA256` header:

| Part | Content |
|---|---|
| `database.dump` | `pg_dump -Fc` of the laptop database, all tables, taken in **one snapshot** (`pg_export_snapshot()` + `pg_dump --snapshot`, so the backend keeps running and the copy is still consistent). The **rows** of `app_user`, `portal_ticket_use` and `app_setting` are left out |
| `settings.json` | the laptop's `app_setting` rows, **stored credentials blanked**: every key of the connector secrets list (NVD, VulnCheck, GreyNoise, AttackerKB, CrowdStrike, ServiceNow, Tenable.sc / .io, Qualys, Rapid7, Jira, Teams webhook, GitHub advisory token) and every key or nested JSON field named like a secret (`secret`, `password`, `token`, `api_key`, `access_key`, `webhook`, `client_id`, ...). The VM's own keys (`auth_secret_key`, `ldap_settings`, `offline_mode`, ...) are not sent at all |
| `sqlite/easm.db` (+ other External ASM databases) | consistent copies (SQLite backup API) with External ASM's users, sessions, audit log and single sign-on state removed, its stored credentials blanked, scanner-node token hashes dropped |
| `files/uploads/...`, `files/easm/...` | only the files the VM does not hold yet (`POST /api/mirror/plan` compares SHA-256s); `secret.key`, External ASM's `backups/` and SQLite side files never travel |
| `manifest.json` | row count of every table (same snapshot as the dump), alembic revision, the full file index, checksums of every part |

SMTP, IMAP and Graph mailbox passwords are environment variables on the laptop, not database rows: they never
travel. Sign-in tokens are signed, not stored: the VM's tokens are signed with the VM's own `auth_secret_key`, which
the push never touches, so nobody on the VM is signed out by a push, and a laptop token does not work on the VM.

**Kept on the VM** (never overwritten by a push): its accounts (`app_user`, with each account's portal link
`portal_sub`, role, LOB scope, password), the portal tickets it already redeemed (`portal_ticket_use`), its sign-in
secret, AD / LDAP settings, offline switch, its own stored credentials, and External ASM's users, sessions, audit
log and SSO state.

## How the VM applies a snapshot

1. The upload is streamed to `data/mirror/incoming/` (refused above `VULN_MIRROR_MAX_MB`) and its SHA-256 checked;
   the archive is extracted with path checks (no `..`, no links) and every part checked against the manifest.
2. The dump is restored into a **staging database** `vuln_platform__mirror_staging`, the laptop's settings added, and
   the row count of every table compared with the manifest. Any difference: refused, staging dropped, nothing
   changed (HTTP 400 "Snapshot refused, nothing was changed").
3. A laptop on an **older** schema is brought to the VM's (`alembic upgrade head` on staging). A laptop on a
   **newer** schema is refused: load the laptop's image on the VM first.
4. The VM's own rows (above) are copied from the live database into staging.
5. **Switch**: connections to the live database are refused (`ALLOW_CONNECTIONS false`) and closed, the engine's
   pool emptied, the live database renamed `vuln_platform__prev_<time>` and staging renamed `vuln_platform`. This
   takes well under a second; an API call in that moment gets a 503 "mirror_applying" and the UI retries. If the
   second rename fails, the first is undone. The newest `VULN_MIRROR_KEEP` (2) previous databases are kept, older
   ones dropped.
6. External ASM's databases are written into the live files with the SQLite backup API, then files are copied
   (atomically, one by one) and files no longer on the laptop removed. The response caches are cleared.

Going back to the previous state by hand (VM):

```bash
docker compose stop backend
docker compose exec db psql -U vuln -d postgres -c 'ALTER DATABASE vuln_platform RENAME TO vuln_platform__bad' \
                                                -c 'ALTER DATABASE "vuln_platform__prev_<time>" RENAME TO vuln_platform'
docker compose start backend
```

## The read-only VM

`VULN_ROLE=mirror` turns on offline mode (as `OFFLINE_MODE=1`), starts no scheduler (no intel refresh, no
External ASM scan, no email loop, no startup scoring), and refuses every request that would change data:

```
HTTP 403  {"detail": "mirror_read_only", "message": "This console is a read-only copy of the laptop console. ..."}
```

Still open on the VM: `GET`/`HEAD`, sign-in and setup (`/api/auth/*`, including the portal sign-in and revoke, and
the AD settings), users and roles (`/api/users*`), password change, the mirror endpoints, and POSTs that only read
(`.../preview`, `.../preview-priority`, `.../scope-count`). Every page shows a banner: **Read-only copy of the
laptop, last updated &lt;time&gt;**.

## Endpoints

| Method and path | Who | What |
|---|---|---|
| `POST /api/mirror/hello` | laptop, bearer `VULN_MIRROR_TOKEN` | the VM's role, version, last snapshot and the fingerprint of the data it shows (409 if not a mirror, 401 bad token) |
| `POST /api/mirror/plan` | laptop, bearer | `{"files": {name: sha256}}` -> `{"need": [...], "delete": n}` |
| `POST /api/mirror/snapshot` | laptop, bearer, `X-Mirror-SHA256` | the snapshot (streamed); applies it, answers what was applied |
| `GET /api/mirror/status` | any signed-in user | role; on the VM the banner (last update, source) and the receiver state; on the laptop the push state |
| `POST /api/mirror/push-now` | laptop admin | push now in the background (`{"force": true}`: even when unchanged) |
| `POST /api/mirror/token` | VM admin | a new mirror token, shown once (when `VULN_MIRROR_TOKEN` is not set) |

## When does the laptop push?

The background loop wakes every 30 s and pushes when `VULN_MIRROR_SECONDS` have passed since the last attempt **and**
the data changed. "Changed" is a fingerprint of PostgreSQL's row-change counters (inserts, updates, deletes of every
table), External ASM's database files and the file index. The VM stores the fingerprint of what it applied inside its
database; when it equals the laptop's, the push stops after the `hello` call ("unchanged"). A failed push is
retried at the next interval. `--push-now` / push-now push at once; `--force` / `{"force": true}` even when unchanged.

## Command line

Inside the container (`docker compose exec backend python -m app.mirror ...`):

| Command | Side | What |
|---|---|---|
| `--check` | laptop | reach the VM and prove the token |
| `--push-now` | laptop | push now, print the result (`--force`: even when unchanged) |
| `--status` | both | last push (laptop) / last snapshot received (VM) |
| `--new-token` | VM | make a mirror token, print it once |
| `--export FILE` | laptop | write the same snapshot (all files included) to a file, + `FILE.sha256` |
| `--apply FILE` | VM | apply such a file exactly like a network push (then `docker compose restart backend`) |

## Feed switches and tests

What the **laptop** console pulls from the outside for prioritization can be switched off feed by feed: **Settings ->
Prioritization sources -> Feeds & external connections** (`/configure/intel-feeds`). Twenty feeds, in six groups:

| Group | Feeds |
|---|---|
| Public threat intel | CISA KEV, FIRST EPSS, NVD CVE API, CIRCL CVE search |
| Public exploit sources | ExploitDB, Metasploit modules, Nuclei templates index, PoC-in-GitHub, trickest/cve, Sploitus |
| Keyed intel services | AttackerKB, VulnCheck KEV, GreyNoise (each only with its key) |
| CrowdStrike | CrowdStrike Falcon intelligence (only with a client id) |
| Vendor advisories | vendor CSAF, Microsoft MSRC, GitHub security advisories, OSV.dev (**off** by default), PSIRT RSS / Atom |
| AI model | AI model (Ollama) |

For each feed the page shows the switch, the last sync (time, result, error) and how many items it holds, and a
**Test** button.

- **Switch** (admin): a feed that is off makes **no outbound call**. The scheduler, Sync all, manual syncs and the
  per-CVE lookups of scoring keep to the data already stored, and the network guard refuses any request under that
  feed's URLs as a second line. A feed never switched keeps its default (on, except OSV). The vendor advisory rows
  are the same switches as on the Advisory sources page (under the advisories master switch); the AI model row is the
  AI reasoning tier of Risk configuration, and changing it rescores. Stored in app setting `intel_feed_switches`.
- **Test** (admin): one small request to the feed's endpoint; nothing is stored. It reports whether the feed answered,
  the HTTP status, whether the key was accepted and how long it took. It works while the feed is switched off, so a
  feed can be checked before it is turned on. Refused in offline mode and on the VM's read-only copy.
- `OFFLINE_MODE` and `PUBLIC_INTEL_OFFLINE` stay above every switch. On the VM (`VULN_ROLE=mirror`, offline) the page
  is read-only: the VM fetches nothing, it shows what the laptop pushed.

API: `GET /api/intel/feeds`, `PUT /api/intel/feeds/{id}` with `{"enabled": true|false}` (admin),
`POST /api/intel/feeds/{id}/test` (admin); behind the gateway under `/vuln` (`/vuln/api/intel/feeds`). Code:
`backend/app/prioritization/intel_feeds.py`, `backend/app/api/routes/intel.py`.

## How it relates to vmctl.py (file transfer)

`scripts/offline/vmctl.py` stays the way to move **images** and to make the **first transfer**; the network sync
moves **data** only.

| | `vmctl.py bundle` / `import` | network sync |
|---|---|---|
| images | yes (`docker save` / `load`) | no: load new images with vmctl, then `docker compose up -d` |
| users on the VM | replaced by the laptop's accounts | kept (the VM's own) |
| stored credentials | copied as they are | blanked |
| the VM afterwards | a full console | a read-only copy |
| needs | a USB disk or any copy | the laptop reaching the VM's port 8080 |

Typical life of a VM: `vmctl.py bundle` on the laptop -> `load-images` + `import` on the VM (you can sign in with
the laptop's accounts) -> set `VULN_ROLE=mirror` and `VULN_MIRROR_TOKEN`, `docker compose up -d` -> set
`VULN_MIRROR_URL` / `VULN_MIRROR_TOKEN` on the laptop -> from then on the VM follows the laptop by itself.
New code: `vmctl.py bundle --images-only`, `load-images`, `docker compose up -d` on the VM (do it **before** the
laptop's newer schema arrives, or pushes are refused until you do). No network path but the VM should keep its own
users: `python -m app.mirror --export` on the laptop, copy the file, `--apply` on the VM.

## Troubleshooting

| Message | Meaning |
|---|---|
| `HTTP 401: Invalid mirror token` | the tokens differ (laptop `VULN_MIRROR_TOKEN` vs the VM's) |
| `HTTP 409: This console is not a mirror` | the VM is not started with `VULN_ROLE=mirror` |
| `the VM could not be reached: ...` | address / port / VPN; with `HTTPS_PROXY` set, add the VM to `NO_PROXY` |
| `HTTP 401` with `Sign in required` | behind the Security Center gateway: `VULN_MIRROR_URL` lacks `/vuln`, so the portal answered |
| `the VM's certificate is not trusted` | set `VULN_MIRROR_CA` (or `VULN_MIRROR_INSECURE=1` for a first test) |
| `row counts differ after the restore` | the snapshot was damaged or tampered with; nothing changed on the VM |
| `the laptop runs a newer database version` | load the laptop's image on the VM first |
| `pg_dump is not installed here` | the laptop backend image predates the sync: rebuild it (`docker compose build backend`) |
| `HTTP 413` | the snapshot is larger than `VULN_MIRROR_MAX_MB`: raise it on the VM, or move the first copy with vmctl.py |
| `... is not writable by uid 10001` | `sudo chown -R 10001:10001 data` next to the compose file (the compose file's `data-perms` step does it) |

State files: laptop `data/mirror/push-state.json`, VM `data/mirror/vm-state.json` (`--status` prints them).
