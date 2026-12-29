# ServiceNow CMDB → LOB inventories

**Where:** Inventory sources → ServiceNow CMDB (Configure, Sync now, Log). The connection fields are also on Connectors →
ServiceNow CMDB. Code: `app/servicenow.py`. Tests: `tests/test_misc_features.py`.

## What it does

A read-only pull of CI records through the ServiceNow **Table API** into the LOB inventories:

```
GET {instance}/api/now/table/{table}
    ?sysparm_query=<filter>&sysparm_fields=<fields>&sysparm_limit=<page>&sysparm_offset=<n>
    &sysparm_display_value=true&sysparm_exclude_reference_link=true
```

- **Auth:** basic (integration user + password) or a bearer (OAuth) token. The password / token is stored in the console's
  database like the other connector secrets, is never sent back to the browser, and is blanked in the snapshot that goes to the
  read-only VM copy.
- **Paging:** `sysparm_limit` / `sysparm_offset` until a page comes back short or `X-Total-Count` is reached. Optional cap
  (Max CIs per pull).
- **Errors:** HTTP 429 and 5xx are retried with back-off (Retry-After honoured); 401 / 403 / 404 are reported in plain words.
  Timeouts 10 s connect / 90 s read. TLS verification on by default; an internal CA can be given as a PEM path.
- **Only the instance URL you configure is called.** Nothing else; the VM copy (`EDR_ROLE=mirror`) runs no schedule.

## Into the inventories

- **Field map:** each inventory column (IP, Node Name, MSP, Node Type, Domain, Live/Non Live, OS, EDR Feasible, EDR Installed,
  Remarks, NIAM Integrated, NE ID) takes one CMDB field. Defaults: `ip_address`, `name`, `sys_class_name`, `dns_domain`,
  `operational_status`, `os`, `short_description` — **check them against your instance** (custom tables often use `u_` fields).
  Missing fields fall back to common aliases. Reference fields are read as their display value.
  `operational_status` Operational → Live; Non-Operational / Retired … → Non Live.
- **Source on every record:** extra columns `Source = ServiceNow CMDB` and the CI's `sys_id`, plus useful unmapped fields
  (support group, business service, location, environment, company…).
- **LOB rule:** one CMDB field (default `support_group`) decides the LOB: explicit rules first (exact value or `*` wildcard,
  case-insensitive; a rule may read another field), then a LOB whose name equals the value, then the default LOB. CIs that
  reach no LOB are counted as *unmapped* and skipped.
- **De-dup:** by `sys_id` (the later copy wins). The same IP on two CIs is kept and tagged as a duplicate, like an upload.
- **Already in the inventory:** by default a CI whose IP (or, without an IP, hostname) is already in the LOB's other
  inventories is **not added again** — the node would count twice. It is counted as "already in the LOB inventory" in the log.
  Turn this off to load every CI (duplicates are then tagged).
- **Version control:** each LOB gets an inventory type **ServiceNow CMDB** — its own stream, separate from the manual main
  inventory, so a manual upload never removes CMDB rows and a pull never removes manual rows. A pull commits a new version of
  that stream **only when something changed** (added / removed / modified CIs), through the same `commit_version` as uploads:
  History, Compare versions and New / Modified tags work as usual. A LOB whose CIs all disappear from a complete pull gets an
  empty version. Matching with CrowdStrike then runs in the background.

## Schedule, test, log

- Schedule: every 1 / 3 / 6 / 12 / 24 h or manual (default 6 h). The scheduler checks once a minute.
- **Save & test** reads one record; **Preview mapping** maps the first 25 CIs without saving.
- **Sync log:** every pull (trigger, result, CIs read, LOB versions, +added / −removed / ~modified, per-LOB detail).
- The Connectors page shows **Connected** only after the last test or sync succeeded, with "Last sync 12m ago" or the error.

## API

| Method | Path | |
|---|---|---|
| GET / PUT | `/api/servicenow/config` | settings (secret → `token_set` only) |
| POST | `/api/servicenow/test` | read one record |
| POST | `/api/servicenow/sync` | pull now (background) |
| GET | `/api/servicenow/status` | running / last result / next run |
| GET | `/api/servicenow/runs` | sync log |
| GET | `/api/servicenow/preview` | first 25 CIs mapped, nothing saved |

`/api/connectors/servicenow` (PUT) and `/api/connectors/servicenow/test` (POST) are kept for the Connectors page.

## Sample data

With `DEMO=1` nothing is called: a simulated CMDB is built from the sample inventories (one CI in three of each LOB, which
are "already in the inventory"), six CIs per LOB that are in no inventory yet, one duplicate `sys_id` and three CIs with no
support group (unmapped). Sync now in sample mode changes a few CIs so a new version can be seen.
