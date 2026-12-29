# Seceon aiXDR / OTM and NEDR

The console reads Seceon in three ways. All three put alerts into the same table, and an alert is stored once per Seceon alert ID.

| Way | What it brings | Set up |
|---|---|---|
| **REST API pull** (scheduled) | alerts, incidents, NEDR network assets, threat indicators, top talkers, collector health | Seceon NDR → Settings |
| **Webhook** (Seceon pushes) | alerts as they fire | Seceon NDR → Settings → Webhook, or Connectors → Seceon |
| **Upload** | an alert export (Excel / CSV) | Upload center, template "Seceon NDR alerts" |

The page is **Seceon NDR** (`/ndr/`). It has these tabs: Overview, Alerts, Incidents, Network assets, Indicators, Traffic and Settings.
Asset 360 shows the same data for one asset.

## Connecting the API

Seceon does not publish its REST API. Paths and field names can differ between versions and deployments, so every API
detail can be changed in **Settings**:

- **URL**: the aiXDR / OTM console, e.g. `https://seceon.corp.local`. The console calls nothing else, except the OAuth token
  URL when OAuth is chosen. A "next page" link that points to another host is never followed.
- **Authentication**:
  - API key in a header (you choose the header name; default `X-API-Key`)
  - bearer token
  - basic (user + password)
  - OAuth 2 client credentials (token URL, client ID and secret, optional scope). The token is cached until it expires and
    fetched again after a 401.
- **Tenant / organisation ID**: sent in the tenant header (default `X-Tenant-Id`; leave the header blank to not send it).
  It also replaces `{tenant}` in any path, e.g. `/api/v1/{tenant}/alerts`.
- **TLS**: certificate verification is on by default. You can give the path of a CA bundle (PEM) on the console's server.
- **Schedule**: pull every 15 minutes by default (0 = manual only). The first pull looks back 7 days.
- **Paging**: page number + size (default `page` / `limit`, first page 1), offset + limit, a cursor (auto-detected from
  `next_cursor`, `next`, `nextPageToken` and similar keys, or a JSON path you give), or none. You can also set the page size,
  the maximum pages per dataset, and the time format of the "since" value (ISO 8601, epoch seconds or epoch milliseconds).

Secrets (API key, token, password, client secret) are stored with the other connector secrets. They are never sent back to
the browser, and they are blanked in the copy sent to the VM.

Requests time out after 10 s (connect) and 90 s (read). A request is retried up to 3 times after a 429, a 5xx or a dropped
connection, waiting as long as `Retry-After` says (30 s at most).

**Test connection** signs in, then reads one record from each dataset that is switched on. For each one it shows whether the
endpoint answered and the field names of the first record, so you can check the mapping.

### Datasets and their default endpoints

> **These paths are defaults. Check them against the Seceon REST API guide for your installed version** (ask Seceon support for
> it), and change them in Settings → Datasets.

| Dataset | Default path | "Since" parameter (incremental) | Stored in |
|---|---|---|---|
| Alerts / detections | `/api/v1/alerts` | `start_time` | `ndr_alerts` (shared with webhook / upload) |
| Incidents / cases | `/api/v1/incidents` | `updated_after` | `seceon_incidents`, `seceon_incident_assets` |
| NEDR network assets | `/api/v1/nedr/assets` | `last_seen_after` | `seceon_assets` |
| Threat indicators | `/api/v1/nedr/threat-indicators` | `last_seen_after` | `seceon_indicators`, `seceon_indicator_hits` |
| Top talkers / flows | `/api/v1/nedr/top-talkers` (`window=24h`) | none (snapshot) | `seceon_flows` (snapshots kept 14 days) |
| Collector / sensor health | `/api/v1/collectors` | none | `seceon_collectors`, `seceon_collector_history` (14 days) |

Each dataset can be switched off. For each one you can also set:

- **List at**: the JSON path of the records, e.g. `response.items`. When it is blank, the console finds the records itself: the
  body when it is a list, otherwise the first list under `data`, `items`, `results`, `records`, `alerts`, `incidents`,
  `assets`, `entities` and similar keys (one level deep too).
- **"Since" parameter**: makes the pull incremental. Each pull asks only for records changed since the start of the last
  good pull, with 5 minutes of overlap for late arrivals. A blank value means the whole list is read on every pull.
- **Extra query**, e.g. `status=all&window=24h`.

One dataset failing (for example a 404 on a path your version does not have) does not stop the others. When Seceon cannot be
reached, the rest of that pull is skipped. Every pull is logged with its steps (Settings → Pull log; `/api/seceon/sync/log`).

### Field mapping

Field names are matched by alias, after lower-casing and dropping `_`, `-` and spaces:

- A record's own fields come first.
- Next come fields of nested objects under their parent's name. For example, `{"mitre": {"tactic": …}}` is read as
  `mitretactic`, and `{"assignee": {"name": …}}` as `assignee`.
- Last come plain inner names.

Timestamps can be ISO text, common date formats, or epoch seconds or milliseconds. Severities can be words or 0–10 / 0–100
scores. The full alias lists are `seceon.ALIASES` (alerts, which the webhook and uploads use too) and
`seceon_api.ALIASES` (incidents, assets, indicators, flows, collectors). Some examples:

- alerts: `alertId` / `alert_id` / `id` / `uuid`; `detectedAt` / `timestamp` / `created`; `sourceIp` / `src_ip` / `srcaddr`;
  `destinationIp` / `dst_ip`; `mitre.tactic` / `category`
- incidents: `caseId` / `incidentId` / `id`; `title` / `name` / `headline`; `assignee` / `owner`; `killChainPhase` / `tactic`;
  lists of alert IDs (`alerts`, `alertIds`, `relatedAlerts`) and of involved IPs (`assets`, `entities`, `affectedHosts`, `srcIps` …)
- NEDR assets: `ip` / `ipAddress`; `hostname` / `fqdn` / `deviceName`; `mac`; `os`; `deviceType`; `riskScore`;
  `firstSeen` / `lastSeen`
- indicators: `indicator` / `ioc` / `value` / `observable`; type (inferred from the value when missing); `threatType`;
  `confidence`; the internal IPs that touched it (`internalIps`, `seenBy`, `victims` …)
- flows: `srcIp` / `clientIp`; `dstIp` / `remoteIp`; `bytesOut` / `txBytes`; `bytesIn` / `rxBytes`; `sessions`; `ports`;
  `protocol`; `country`
- collectors: `name` / `collectorName` / `sensorName`; `status` / `health`; `eps`; `lastData` / `lastEventTime` / `lastHeartbeat`

### Alerts from the API and from the webhook

An alert pulled over the API and the same alert pushed by the webhook share the ID `seceon:<alert id>`, so it is stored once.
The newest copy updates the alert's severity, status and description. `source` and `received_at` stay those of the first
arrival.

## Joining NEDR with the console

After each pull, every NEDR asset is matched to the asset registry, first by IP and then by host name (inventory name or
CrowdStrike host name). The registry is re-matched by itself when it is rebuilt after a sync or an upload. This gives:

- **Not in inventory**: internal devices on the network that match no inventory row (shadow IT, new builds, rogue devices).
- **No EDR agent**: internal devices NDR sees that have no CrowdStrike agent.
- **Inventory not seen in N days**: inventory assets with an IP that NEDR has not seen in the window (default 7 days, set in
  Settings). These are decommissioned assets, assets outside the monitored segments, or a collector gap.
- **Alerts per LOB** and the **top alerting assets** (7 days).

"Internal" means RFC 1918, CGNAT, link-local, ULA, or an IP in the asset registry. Public peers are never counted as gaps.
The gap counts are saved once a day (`seceon_daily`), so the overview shows a trend.

## Asset 360

`GET /api/asset/ndr?ips=…&hosts=…&from=YYYY-MM-DD&to=YYYY-MM-DD` keeps its response (`rows`, `counts`, `from`, `to`,
`configured`) and adds:

- `nedr`: the NEDR record (last seen, risk score, device type, OS, MAC) and `nedr_last_seen` / `nedr_risk`
- `incidents`: the incidents that involve the asset
- `indicators`: the threat indicators the asset touched
- `peers`: its top conversations in the latest traffic snapshot

The date range is a plain comparison on the stored ISO time, from `from` 00:00 to the end of `to`, so it can use the index.

## API

| Method | Path | |
|---|---|---|
| GET | `/api/seceon/config` | webhook info + `api` (settings, secrets as `*_set` booleans, datasets, last pull / test / webhook) |
| PUT | `/api/seceon/config` | save settings; secrets only when sent; `clear: ["api_key", …]` removes one |
| POST | `/api/seceon/test` | sign in and read one record per dataset |
| POST | `/api/seceon/sync` | start a pull (`{"full": true}` re-reads the look-back window) |
| GET | `/api/seceon/sync/status`, `/api/seceon/sync/log` | progress, schedule, recent pulls with their steps |
| GET | `/api/seceon/summary` | overview |
| GET | `/api/seceon/alerts` | paged; `severity`, `status`, `open=1`, `days` / `hours` / `from` / `to`, `source`, `ip`, `q`, `sort` / `dir` |
| GET | `/api/seceon/incidents`, `/api/seceon/incidents/{id}` | paged; `severity`, `status`, `open`, `owner` (`none` = unassigned), `ip`, `days`, `q` |
| GET | `/api/seceon/nedr/assets` | paged; `gap=not_in_inventory|no_edr|risky|inventory_not_seen`, `unseen_days`, `device_type`, `lob`, `days`, `q` |
| GET | `/api/seceon/indicators` | paged; `type`, `touched=1`, `severity`, `ip`, `days`, `q` |
| GET | `/api/seceon/flows` | latest snapshot (or `at=`); `direction`, `ip`, `q` |
| GET | `/api/seceon/collectors` | health (healthy / degraded / down / silent = no data for 30 min) and EPS per hour (3 days) |
| POST | `/api/seceon/webhook` | Seceon pushes alerts (`X-Webhook-Token`) |

Write endpoints follow the console's roles: viewers and the read-only VM copy cannot save, test or pull. The VM copy runs no
schedule.

## Connector status

Connectors → Seceon is **Connected** when any of these is true:

- the API test passed in the last 24 h
- a pull succeeded recently (within 3 pull intervals, 1 h at least)
- a webhook alert arrived in the last 24 h

The detail line says which one, and when.

## Sample data

With `DEMO=1` and no Seceon URL, every dataset is simulated. The sample uses the sample inventory's IPs, plus about 70 devices
that are in no inventory, external peers in documentation ranges, 5 collectors (sometimes one is down), and 14 days of traffic
and collector history. **Pull now** simulates a new pull. Nothing is sent anywhere.
