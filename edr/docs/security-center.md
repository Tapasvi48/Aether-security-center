# Aether Security Center (EDR asset console): portal sign-in and laptop → VM copy

Two optional features, each switched on by environment variables. Without them the console runs exactly as before
(standalone, optional Basic auth with `APP_USERNAME` / `APP_PASSWORD`).

1. **One sign-in with roles** — people sign in once on the Security Center portal and open Aether Security Center (the EDR asset console) from it.
2. **Laptop → VM copy** — the console on the laptop keeps a read-only copy on a VM up to date.

Code: `app/portalsso.py` (tickets), `app/auth.py` (sessions, roles), `app/mirror.py` (sync), tests in
`tests/test_security_center.py`; the URL prefix (one-port gateway): `app/basepath.py`, section 0.

## 0. One port: the console under /edr

On one VM with one port open, the Security Center gateway serves every module from one address: the portal at `/`,
this console at `/edr/` (EASM `/easm/`, Vulnerability management `/vuln/`). The gateway passes paths through unchanged,
so the console serves itself under `EDR_BASE_PATH` (default `/edr`, `app/basepath.py`):

- every page, UI file and API answers under `/edr/...` (`/edr/api/...`, `/edr/_next/...`); the same paths without the
  prefix still work on the console's own port 8765 (old bookmarks, health checks, a laptop pushing to an old URL), and
  `/` redirects to `/edr/`;
- the UI is built for the prefix (`next.config.ts` reads `EDR_BASE_PATH` at build time; the image's
  `--build-arg EDR_BASE_PATH`, `./run.sh` rebuilds when the prefix changed);
- the session cookie `edr_session` has `Path=/edr`, so the portal and the other consoles on the same address never get
  it; browser storage keys are `edr:<name>` (the old names are copied once);
- the portal is `PORTAL_URL=/`: a browser without a session goes to `/?app=edr`; after the portal's ticket the console
  sends it to `/edr/`. On the console's own port (no gateway) a relative `PORTAL_URL` would point back at the console, so
  it shows "Open Aether Security Center from the sign-in portal" instead of redirecting;
- writes check the browser's `Origin` against `Host` / `X-Forwarded-Host` (default ports ignored), and
  `X-Forwarded-Proto: https` makes the cookie `Secure`;
- laptop → VM copy over the one port: `EDR_MIRROR_URL=http://<vm>:8080/edr` (the console appends `/api/mirror/...`).

Tests: `tests/test_security_center_prefix.py`.

## 1. Sign-in through the portal (RBAC)

### Set up

| Where | Variable | Value |
|---|---|---|
| Portal | `PORTAL_EDR_SECRET` | a random value, 32+ characters (`python -m portal --new-secret`) |
| Portal | `PORTAL_EDR_URL` | the EDR console as the browser reaches it, e.g. `https://10.20.30.42:8765` (empty: the portal's host, port 8765) |
| Portal | `PORTAL_EDR_INTERNAL_URL` | the EDR console as the portal's server reaches it, for revokes, e.g. `http://10.20.30.42:8765` |
| Aether Security Center (edr) | `PORTAL_SECRET` | the same value as `PORTAL_EDR_SECRET` |
| Aether Security Center (edr) | `PORTAL_URL` | the portal as the browser reaches it, e.g. `https://10.20.30.40:8700` (empty: this host, port 8700) |
| Aether Security Center (edr) | `APP_USERNAME` / `APP_PASSWORD` | optional, recommended: the break-glass admin |

Restart the console. In the portal, an admin gives each user a role for the EDR module: **none**, **viewer** or
**admin**.

### What happens

- Opening any page of the console without a session sends the browser to `PORTAL_URL/?app=edr`. API calls without a
  session get `401 {"detail": "not_signed_in", "portal": ...}` and the UI goes to the portal.
- The portal sends the browser to `GET /api/auth/portal?ticket=...` with a one-time ticket (HMAC-SHA256, valid 60 s,
  audience `edr`, each ticket id accepted once). The console opens its own session: cookie `edr_session` (HttpOnly,
  SameSite=Lax, Secure over HTTPS), 8 hours at most, ended after 60 minutes without use. Only the SHA-256 of the
  session value is stored.
- The header shows who is signed in, their role and **Sign out** (back to the portal).
- Each sign-in applies the role the portal gives now.
- When an admin removes someone's EDR role, disables or deletes them in the portal, the portal posts a revoke ticket to
  `POST /api/auth/portal/revoke`: their sessions end at once and they stay out until the portal signs them in again.

| Role | May |
|---|---|
| viewer | every page and every read (GET), the bulk look-up and its Excel export. No change of any kind (403 `read_only_role`), no stored keys (the SOAR key, API keys are blank in Settings) |
| admin | everything |

Machine endpoints keep their own keys and need no sign-in: `/api/soar/*` (`X-SOAR-Key`) and the Seceon NDR webhook
`/api/seceon/webhook` (its token). Writes from a signed-in session must come from the console's own pages (the
`Origin` header is checked, because the other consoles on the same host share the cookie site).

### Break-glass

With `APP_USERNAME` / `APP_PASSWORD` set, Basic auth still works as an admin, for scripts and when the portal is down.
In a browser open `http://<host>:8765/?local=1`: it asks for those credentials instead of sending you to the portal.

### Where the sign-in data lives

`<data>/edr_auth.db` next to the database (sessions, the portal users this console has seen, used ticket ids until
5 minutes after they expire, a sign-in log of the last 5000 events). It is never part of the data database, so a session
never clears the page cache and a laptop → VM copy never carries it.

## 2. Laptop → VM read-only copy

The laptop runs the real console (CrowdStrike / Splunk syncs, uploads). The VM runs the same image as a read-only copy
that the laptop pushes to. The laptop also works on its own when the VM is unreachable; the next push catches up.

### Set up

1. Make a token (anywhere): `python -m app.mirror --new-token` → `edm_...`.
2. VM (`.env` or `docker run -e`): `EDR_ROLE=mirror`, `EDR_MIRROR_TOKEN=edm_...`. Start it.
3. Laptop: `EDR_MIRROR_URL=https://<vm>:8765` (or `http://<vm>:8765` inside a VPN), `EDR_MIRROR_TOKEN=edm_...`, and for
   HTTPS with your own CA `EDR_MIRROR_CA=/certs/vm-ca.crt` (`EDR_MIRROR_INSECURE=1` only for a first test). If the
   laptop has `HTTPS_PROXY` set, add the VM's address to `NO_PROXY`. Restart the console.
4. Check and push: `python -m app.mirror --check`, then `python -m app.mirror --push-now`
   (in Docker: `docker exec aether-edr python -m app.mirror --push-now`).

From then on the laptop checks every `EDR_MIRROR_SECONDS` (300) and pushes when its data changed. An admin can also
push at once: `POST /api/mirror/push-now` (`{"force": true}` sends even unchanged data). `GET /api/mirror/status` (or
`--status`) shows the last result. In the console: **Settings → VM copy** shows the VM URL, the last push (time, result,
size), the next scheduled push and the buttons **Check VM** (`POST /api/mirror/check`) and **Push to VM now** — both for
admins only (a viewer gets 403) — and the top bar shows a "VM synced 5m ago" / "VM sync failed" chip.

### What travels, what stays

- A consistent copy of the database made with SQLite's backup API while the console runs, then cleaned: every stored
  credential is blanked (CrowdStrike client id and secret, Splunk and Splunk MCP tokens, Satellite, ServiceNow and
  Tenable credentials, the SOAR key, the Seceon webhook token, VirusTotal / AI / MCP API keys) and any sign-in table is
  dropped. Compressed with gzip, checked with SHA-256, sent with the bearer token.
- Not sent: `edr_auth.db` (each side keeps its own sign-ins), `uploads/` (only files between an upload's preview and
  its commit; the pages read everything from the database), `.env`.
- The VM keeps its own sign-ins and its own stored credentials.

### On the VM

- The snapshot is written to a temp file, its SHA-256 and `PRAGMA integrity_check` verified, and only then applied into
  the live database with the backup API (one transaction: pages show the old data until it commits). The database before
  each push is kept in `<data>/mirror-backups/previous-1.db` (newest) to `previous-3.db`.
- Every page and read works; a banner says **Read-only copy of <laptop name>, last updated <time>**
  (`EDR_MIRROR_NAME` on the laptop sets the name).
- Every data-changing API call is refused with `403 {"detail": "mirror_read_only"}`. Sign-in, logout, the portal's
  revoke and the mirror endpoints still work.
- No CrowdStrike / Splunk / Splunk MCP schedule, no AI warm-up, and no outbound connection except to the VM itself.
- To restore an older copy: stop the console, copy `mirror-backups/previous-1.db` over `edr_assets.db`, start it.

### Protocol

| Call | Auth | |
|---|---|---|
| `POST /api/mirror/hello` | Bearer token | `{role, last_snapshot_at, db_fingerprint}`: the laptop skips the upload when the VM already has this data |
| `POST /api/mirror/snapshot` | Bearer token | body: gzip of the database; headers `X-Mirror-SHA256`, `X-Mirror-Meta` (base64url JSON: source, created_at) |
| `GET /api/mirror/status` | signed in | laptop: last push; VM: last snapshot and the banner text |
| `POST /api/mirror/push-now` | admin, laptop | push in the background |

### Troubleshooting

| Message | Fix |
|---|---|
| `HTTP 401: Invalid mirror token` | `EDR_MIRROR_TOKEN` differs between laptop and VM |
| `HTTP 409: ... not a read-only copy` | the VM console was started without `EDR_ROLE=mirror` |
| `the VM's certificate is not trusted` | set `EDR_MIRROR_CA` to the CA that signed the VM's certificate |
| `a proxy ... answered instead of the VM` | add the VM's address to `NO_PROXY` on the laptop |
| `HTTP 413` | the snapshot is larger than `EDR_MIRROR_MAX_MB` on the VM |
