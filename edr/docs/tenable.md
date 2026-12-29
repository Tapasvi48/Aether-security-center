# Tenable integration (`/tenable/`)

The console pulls scans, scan results, findings and assets from Tenable over its API and joins them with the LOB
inventories and the vulnerability (VA) pipeline. Code: `app/tenable.py`; page: **Tenable** (`/tenable/`); tests:
`tests/test_tenable.py`.

## Platforms

| Setting `tenable_platform` | Product | Auth header | What is read |
|---|---|---|---|
| `sc` (default) | Tenable Security Center (on-prem, formerly Tenable.sc) | `x-apikey: accesskey=<access>; secretkey=<secret>` | `GET /rest/currentUser`, `GET /rest/system` (test); `GET /rest/scanResult` (results of the last *lookback* days, usable + manageable); `GET /rest/scan` (policy, targets, scan zone); `POST /rest/analysis` tool `vulndetails`, `sourceType: individual`, `scanID: <result id>` (findings of one result, paged by `startOffset`/`endOffset`); `POST /rest/analysis` tool `sumip`, `sourceType: cumulative` (assets) |
| `io` | Tenable Vulnerability Management (cloud, formerly Tenable.io) | `X-ApiKeys: accessKey=<a>;secretKey=<s>` | `GET /session` (test, falls back to `/server/properties`); `GET /scans`; `GET /scans/{id}/history`; `GET /scans/{id}?history_id=` (host count, severities, policy, scanner, targets: only for results not seen before); `POST /vulns/export` with `filters.scan_uuid` then `GET /vulns/export/{uuid}/status` + `/chunks/{n}` (findings of one result); `POST /assets/export` + status / chunks (assets) |
| `nessus` | Nessus Manager / Professional | `X-ApiKeys` | `GET /scans`, `GET /scans/{id}` (history), `GET /scans/{id}?history_id=`; `POST /scans/{id}/export?history_id=` `{"format":"nessus"}`, `GET .../export/{file}/status`, `.../download` (the `.nessus` file); when the export is refused, a per-host summary from `GET /scans/{id}/hosts/{host_id}` (no port / output). Nessus has no asset inventory: assets are the hosts of the results pulled |

These paths are the defaults from the vendor documentation at the time of writing. Check them against your version; any
path can be overridden with the setting `tenable_paths` (JSON, e.g. `{"results": "/rest/scanResult"}`; names are listed
under Settings → "API paths used"). Fields are mapped leniently (several names per field), so small API differences do
not break a pull.

Every request has a timeout and is retried on HTTP 429 and 5xx (up to 5 tries, `Retry-After` honoured, else
exponential back-off up to 30 s). HTTP 401/403 stops the pull with the error. TLS is verified by default; set a CA
bundle path (PEM) for an internal CA, or turn verification off. The console calls only the URL you configure.

## What a pull does

"Sync now" on the Tenable page, or the scheduler every `tenable_sync_minutes` (default 60; 0 = manual only):

1. **Connect** – checks the keys and reads the version.
2. **Scan results** – lists the results; a completed result that was never imported is **new**. Running, queued and
   importing results are listed and picked up when they complete.
3. **Import** – for each new result (oldest first):
   - its findings become the *Tenable view* of each host it covered (latest result wins): `tenable_findings`, and the
     per-scan host list `tenable_scan_hosts` (*which assets did this scan cover*);
   - it is imported into **Vulnerabilities** exactly like an uploaded scan, through the same staging + commit code as an
     upload (`vulns._stage_preview`, `vulns._commit_stage`, `vulns.after_scan`): one VA scan job per LOB named
     `Tenable API · <scan name>`, uploaded by `Tenable API`, with new / still open / reopened / fixed counted against the
     previous scan of that LOB. Finding keys are built like an upload's (IP + plugin + port + protocol), so Tenable results
     and uploaded `.nessus`/CSV scans of the same hosts diff against each other. Scan coverage, risk ranking and the asset
     registry update as after an upload.
   - **Which LOB:** `auto` (default) puts each IP into every LOB whose inventory lists it; IPs in no inventory go to the
     *LOB for IPs in no inventory* (`tenable_lob_id`), or are left out of VA (and say so in the import note) when none is
     set. `fixed` puts everything into one LOB.
   - **First pull:** `latest` (default) imports the latest completed result of each scan and lists older ones as
     *History*; `none` imports only results that finish later; `all` imports every result in the lookback window.
4. **Assets** – the Tenable asset list (sc: `sumip`; io: assets export; nessus: hosts of the pulled results).
5. **Match** – assets are matched to the LOB inventories by IP (any of the asset's IPs), then by host name (short name,
   case-insensitive). The console keeps, per IP, the last scan that covered it (`tenable_ip_last`) and, per inventory row,
   its last Tenable scan (`tenable_inv_cov`). It re-matches by itself when the inventory changes between pulls.

A result whose import fails is retried on the next pull (its note says why). Every pull is logged (Settings → Pull
history, with the step-by-step log).

## The page

- **Overview** – the last scan run (name, when, hosts, new findings, severities, scanner, policy), results in the last 7 / 30
  days, running scans, inventory coverage (scanned in N days, never scanned) overall and per LOB, Tenable assets not in
  any inventory, and the top critical / high findings.
- **Scans** – every scan result with status, finished time, policy, scanner, hosts, severities, new findings and whether it
  was imported. Click one for the detail: severities, previous run, the **VA jobs it was imported as** (links to the LOB's
  scan history on Vulnerabilities), top findings and the assets it covered (filter: not in inventory).
- **Assets** – All / Not in inventory / Matched / Not scanned recently (Tenable assets), and *Inventory: not scanned* /
  *Inventory: never scanned* (LOB inventory rows Tenable has not covered in N days, or ever). Filters: authenticated or
  not, critical / high only, live only.
- **Settings** – platform, URL, keys (never shown back), verify TLS / CA bundle, pull interval, lookback, LOB rule, first
  pull, "not scanned" days, VA import on/off, Test, Save & test, Sync now, the live pull log and the pull history.

The Connectors page Tenable card shows the real state (Connected / Pull failed / Configured, and "Last pull …") and links here.

## API

| Method | Path | |
|---|---|---|
| GET / PUT | `/api/tenable/config` | settings; secrets are write-only (`access_key_set`, `secret_key_set`) |
| POST | `/api/tenable/test` | live connection test (result kept for the Connectors card) |
| POST | `/api/tenable/sync` | start a pull |
| GET | `/api/tenable/sync/status` | running, steps, progress, live log |
| GET | `/api/tenable/sync/log` | last pulls with their logs |
| GET | `/api/tenable/summary` | Overview numbers |
| GET | `/api/tenable/scans` | paged; `q`, `status` (completed / running / other), `days`, `imported`, `sort`, `dir` |
| GET | `/api/tenable/scans/{result_key}` | detail + VA jobs + previous run + top findings |
| GET | `/api/tenable/scans/{result_key}/hosts` | paged assets of one result; `in_inventory=0` |
| GET | `/api/tenable/assets` | paged; `view` = all / not_in_inventory / matched / stale, `stale_days`, `auth`, `vulnerable`, `q` |
| GET | `/api/tenable/coverage` | paged inventory rows with their last Tenable scan; `view` = stale / never / scanned / all, `live`, `lob` |
| GET | `/api/tenable/asset?ips=&hosts=` | for Asset 360: `{configured, last_scan:{name, finished_at, scanner, …}, counts:{critical, high, medium, low}, findings:[top 50], tenable_asset:{…}, scans:[…]}` |

The older `PUT /api/connectors/tenable` and `POST /api/connectors/tenable/test` still work (they call the same code).
Write endpoints follow the console's roles (viewers and the read-only VM copy cannot change settings or start a pull).

## Sample data

With `DEMO=1` the console simulates a Tenable Security Center: four scan results were seen by a pull three hours ago
(their hosts and findings are in the Tenable view; VA keeps the uploaded sample Nessus scans), two more finished after it
and one is running. The next pull (Sync now, or the scheduler) finds the two new results and imports them into
Vulnerabilities as VA jobs. The simulated assets are the sample inventory IPs plus a few unknown ones; some inventory
assets are never scanned and one scan is older than 30 days, so every view has something to show.
