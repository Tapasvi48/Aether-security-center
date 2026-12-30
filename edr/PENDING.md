# Pending work — EDR Asset Console (`app/`)

Non-AI pending items for the CrowdStrike automation console, plus the bugs fixed in this pass. Grounded in a sweep of
the running app (189 GET routes smoke-tested), `pyflakes app/*.py`, the test layout and the CI config.

## Asset 360 (`/ip-search/`) — this pass

**Implemented**
- **Timeline tab** — a chronological activity feed per asset (detections, NDR alerts, Spotlight vulns, VA scans, agent
  lifecycle events), grouped by day, with a 30/90/365-day range. The backend (`/api/fabric/timeline`) already existed
  but was never surfaced in Asset 360 (the `History` icon was imported and unused). (`frontend/src/views/ip-search.tsx`)
- **Readable agent events** — the timeline showed raw JSON (`new {"hostname":…}`); now "Agent first seen · HOST",
  "Went offline", etc. (`app/fabric.py: _agent_event_text`)

**Bug fixed**
- **Asset 360 crashed on the Timeline tab** — `Segmented` options were passed as `{value,label}` objects, but the
  component destructures each as a `[value,label]` tuple (`object is not iterable`). Fixed to tuples.

**Asset 360 — features added (second pass)**
- **Analyst notes** — add / list / delete free-text notes per asset (`asset_notes`). Shown on the Overview.
- **Tags** — free-form labels per asset with add/remove and a tag cloud (`asset_tags`).
- **Watchlist** — a Watch toggle per asset and a watchlist on the search landing, joined to the registry for live
  EDR / exposure / crit-high status (`asset_watch`). Replaces the old plain empty state.
- **Timeline kind filter** — click a kind chip to filter the activity feed; "clear filter" to reset.
- Backend in `app/asset_meta.py`; demo data seeded by `demo.seed_asset_meta`; tests in `tests/test_meta_assets.py`.

**Asset 360 — still worth adding**
1. **Timeline export** — include the activity timeline in the Evidence pack / a CSV, and add inventory-version-change
   events to it.
2. **Compare two assets** side by side.
3. **Embed the fabric graph** in the Related-assets tab (currently a table).
4. *(Not doing: live Falcon actions / network containment / RTR — no RTR in this environment.)*

## EDR lookup — telco Hostname + O&M IP matcher (this pass)

The **EDR lookup** upload (Upload page → "EDR lookup (match a list)") now uses a stateful, order-independent matcher
when **both** a hostname and an IP/O&M-IP column are mapped, built for telco inventories where the same hostname and the
same private IP both repeat (multi-NIC O&M / signalling planes, IP reuse across VRFs). `app/edrlookup.py`:

1. **Exact duplicates** (same Hostname *and* O&M IP) are removed first and listed on a "Removed duplicates" sheet.
2. **Connection IP + hostname** — the strongest match.
3. **Hostname + a secondary NIC IP** of the same agent (connection/local/earlier-connection history, excluding
   `external_ip` and `dup_ip_exclude`); if that agent was already matched, the row is flagged as an extra NIC of the
   same host (so it doesn't inflate the installed count).
4. **Hostname only** (O&M IP on no agent) — or, if an agent of that name was already matched, flagged a duplicate /
   different node; the remark distinguishes "IP not on any NIC" from "no NIC list fetched for that agent".
5. **IP only, hostname differs** — or, if that IP was already matched, flagged an **IP duplicate** (not re-matched).
6. **Not found.**

Every row gets a single derived **"Match by"** column explaining the verdict, and the export carries a summary that
counts **distinct agents** (not rows). Pure function `match_inventory(rows, idx)`; decision-table + shuffle tests in
`tests/test_telco_match.py` (37 tests total pass). Demo multi-NIC data seeded via `demo.seed_multi_nic`.

Possible-match review for near-miss hostnames and the match-count / several-agents-at-one-IP ambiguity columns were
added in the Dec 29 pass (see below).

## Bugs fixed in this pass
- **`/api/edr-lookup/export` returned HTTP 500** when called without an uploaded-file token (`KeyError` on
  `data["token"]`). Now returns a clean `400` with a message. (`app/edrlookup.py`)
- **Sync settings form could overwrite the stored schedule.** Opening `/splunk/?tab=sync` directly seeded the form with
  defaults (60 min / 24 h) before the server state loaded; saving then clobbered the real schedule. The form now waits
  for the server values. (`frontend/src/views/splunk.tsx`)
- **`set_settings` silently dropped unregistered keys**, so the new `soar_api_key` never persisted. Registered it in
  `DEFAULT_SETTINGS`. (`app/config.py`)

## Done in the Dec 29 pass (pending features of the console)

- **Laptop → VM sync UI** — Settings → *VM copy* (VM URL, last push time / result / size, next scheduled push, changes
  waiting, last *Check VM* result, **Check VM** and **Push to VM now**, optional force). A "VM synced 5m ago" / "VM sync
  failed" chip in the top bar (`components/access.tsx`). New `POST /api/mirror/check`; `push-now` and `check` refuse a
  viewer (403) in the auth middleware and again in the route. The VM banner is unchanged.
- **ServiceNow CMDB inventory source** — real Table API pull (`app/servicenow.py`, [docs/servicenow.md](docs/servicenow.md)):
  basic or bearer auth, `sysparm_query` / `sysparm_fields` / limit + offset paging, retries on 429 / 5xx, verify-TLS + CA path,
  configurable table and field map, LOB rules, de-dup by `sys_id`, CIs already in the LOB inventory not added twice, a
  versioned inventory type *ServiceNow CMDB* per LOB (new version only on change), schedule + Sync now + test + preview +
  sync log. Enabled on Inventory sources and Connectors; simulated CMDB in sample mode. Jaspersoft stays planned.
- **Truthful connector status** — Splunk, ServiceNow and Satellite are *Connected* only when the newest test or sync
  succeeded, with "Last sync 12m ago" or the error on the card (`app/connectorhub.py`).
- **Scorecards page** — `/scorecards/` (`views/scorecards.tsx`): grade per MSP, targets met, 30-day change, 90-day trend,
  By-LOB roll-up, target editing, Excel export. *Needs a nav entry "Scorecards" (shell.tsx, owned by the lead session).*
- **LOB page: IPs in more than one MSP** — section on the LOB Overview (by MSP pair, link to the inventory filter).
- **EDR lookup possible-match review** — near-miss hostnames (case / separators / leading zeros, number suffix with the
  family-of-one rule) listed with accept / reject in the dialog; accepted rows are written as "Possible match accepted on
  review"; new columns Match Count, Agents At This IP, Ambiguity, Possible Match, Review Decision (`app/edrlookup.py`).
- **Splunk sources / indexes / forwarders** — server-paged tables (DataTable) instead of rendering every row.
- Tests: `tests/test_misc_features.py` (ServiceNow client / mapping / versions, connector truthfulness, mirror check and
  viewer refusal, lookup review).

## Earlier "pending" items — now done

- **Testing & CI** — there are now test files for the matcher, feasibility, Splunk ops, Security Center sign-in + VM copy,
  Asset 360 meta, speed fixes and the features above, and a CI workflow (`.github/workflows/security-center-tests.yml`)
  runs the portal and EDR console tests on every push / PR touching `edr/**` or `portal/**`.
- **Auth & multi-user identity** — sign-in through the Security Center portal with per-user sessions, roles (viewer =
  read-only, admin = everything), module access per user, a sign-in audit log, and Basic auth kept only as break-glass
  (`app/auth.py`, `app/portalsso.py`, [docs/security-center.md](docs/security-center.md)).
- **Input hardening** — the shared `int_param()` / `flag_param()` helpers (`app/params.py`) now guard the list endpoints;
  a bad number is a 400, not a 500. A handful of internal call sites still convert directly (not reachable with user input).

## In progress by other work
- Tenable API integration
- Seceon / NEDR API integration
- Asset 360 extras
- Analyst attendance page

## Still pending

### Inventory sources
- **Jaspersoft reports** — still planned (scheduled CSV export from JasperReports Server, loaded like an upload).
- **ServiceNow follow-ups** — incremental pulls (only CIs with a newer `sys_updated_on`) for very large CMDBs; optional
  CMDB → EDR gap list ("CI in CMDB, no agent") as its own report; mapping the support group to an MSP automatically.

### EDR lookup
- Review decisions live in the dialog only (the tool stores nothing). If decisions should be reused for the next upload of
  the same list, they need a small store.

### Scorecards
- Targets are global; per-LOB targets (a LOB with a different contract) are not supported yet.

### Scale & deployment — medium
- **Single worker assumed.** The SOAR allocation lock is in-process (`threading.Lock`). For multiple uvicorn workers or
  HA, move the critical section to a DB transaction.
- **SQLite → Postgres** for large tenants with concurrent writers (the data layer is centralised in `app/db.py`).
- **No scheduled DB backup** for `data/edr_assets.db` (a copy is made before migrations; the VM copy keeps three previous
  snapshots on the VM side only).

### SOC operations follow-ups (non-AI) — medium
From [docs/soc-operations.md](docs/soc-operations.md):
- Real **MTTD** from ES incident-review history (the `detect_latency_s` column is ready to receive it).
- **Verify the ES SPL** (correlation-search + notable field names) against a live Enterprise Security instance.
- **Write allocations back to ES** (set the notable owner) instead of only recording them locally.
- **Link notables to their originating use case** for per-use-case volume, MTTR and FP rate.

### Operational / DX — low
- The in-app preview launcher (`.claude/launch.json → edr-dashboard`) fails under the macOS sandbox; `./run.sh` works.
- A few cosmetic `pyflakes` findings remain (e.g. an unused import in `app/connectorhub.py`).

## Explicitly out of scope here
AI / MCP features (Ask AI SOC, Falcon MCP, Splunk MCP, chat, hunt) — excluded per request.

## Dec 30 pass — new features (work queue, saved views, global search, weekly report)

The three "still worth adding" Asset 360 items above are **done** (Dec 29): timeline export (Excel / CSV, also a sheet of the
Evidence pack) with inventory-version-change events, compare two assets (`/ip-search/?compare=a,b`), and the fabric graph
in Related assets. Tests in `tests/test_asset360_extras.py`.

- **Gap work queue** — `/gap-queue/` (nav: Inventory → Gap work queue; strip on the Overview). Every EDR-applicable
  inventory asset with no sensor, a stale sensor (inactive / removed / hidden) or reduced functionality, with priority
  (exposure, open critical / high), owner (default MSP → LOB owner → LOB) and status open / acknowledged / exception (with
  expiry + justification; expired = open again) / fixed (awaits the next sync; reopened if the gap is still there; a gap
  that disappears is listed as fixed, verified). Bulk actions on selected rows or every matching row, history per gap,
  Excel export. `app/gapqueue.py`: `GET /api/gaps`, `/api/gaps/summary`, `/api/gaps/export`, `/api/gaps/log`,
  `PUT /api/gaps/status` (admin). Tables `gap_status`, `gap_log`.
- **Saved views** — the **Views** button in the top bar on every page: save the page's filters (URL query) and the column
  layout of its tables under a name, share with everyone, mark one as the page's default; `/saved-views/` lists them.
  `app/savedviews.py`: `GET /api/views`, `POST /api/views/save`, `POST /api/views/delete` (a viewer may save / delete their
  own views; auth.py `VIEWER_POST_OK`; never served from the shared response cache). Table `saved_views`.
- **Global search** — `/search/` and an "Assets" group at the top of the Ctrl/⌘ K palette: hostname, IP (exact, earlier IPs,
  prefix), serial / asset tag (CrowdStrike or an inventory "Serial…" column), logged-in user, agent ID, MAC; grouped per
  asset, opens Asset 360. `app/globalsearch.py`: `GET /api/search`.
- **Weekly report** — `/weekly-report/` (nav: Leadership & SOC): fleet health, coverage trend and per LOB change, gaps per
  LOB with the top 5, vulnerability trend; Excel and a self-contained printable HTML. `app/weekly.py`:
  `GET /api/reports/weekly`, `/export`, `/html`.
- All writes are refused on the VM mirror (`mirror_read_only`); the new tables travel in the laptop's snapshot (no secrets).
  Tests: `tests/test_work_queue.py`.
