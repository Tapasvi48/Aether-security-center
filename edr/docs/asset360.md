# Asset 360 (`/ip-search/`)

One page per asset (IP, hostname, agent ID, NE ID; a prefix / CIDR / part of a name gives a pick list). Everything is read
from the console's own tables, so it works offline; the only outbound calls are the optional internet look-ups of public IPs
(RIPEstat, GreyNoise, InternetDB, VirusTotal), which `OFFLINE_MODE=1` blocks.

## Header

- Name (click the copy icon to copy it), IP chips (click to copy), EDR / exposure / NE ID badges.
- **Asset risk score**: the same explained score as *Top riskiest assets* (`/api/asset/posture`): exposure, EDR, vulnerabilities,
  exploitability, detections, NDR, patching, MBSS and blast radius, each reason with its points, and the next action. When the
  asset is not in the registry it falls back to the VA risk score.
- **Last VA scan** and, when Tenable is set up, **Last Tenable scan** (scan name, when, scanner).
- **Compare** — type a second IP / hostname to open the side-by-side view.
- **Open in…** — copy IP / hostname / a ticket-ready summary, or open Detections (this agent), VA findings, Attack paths,
  Communication matrix, Subnets, Splunk or the Data-fabric graph already filtered to the asset.

## Tabs

| Tab | What it adds in this release |
|---|---|
| Overview | status tiles (+ a Tenable tile when configured), analyst notes & tags, **Last seen by each source** (`/api/asset/last-seen`) |
| Exposure | **Who owns the public IP · internet noise**: RIPEstat prefix / ASN / holder and GreyNoise for the public IPs (`/api/asset/intel`, Refresh = `POST /api/asset/intel/refresh`) |
| Detections | Seceon **NEDR** record (risk, device type, last seen), incidents, indicators touched and top peers, when the Seceon API connector returns them (`/api/asset/ndr`) |
| Timeline | every dated event, filterable by range and kind, **Export → Excel / CSV** |
| Vulnerabilities | **Tenable** section (counts, asset record, top findings, scans that covered it); accepted (SOD) findings shown as *Accepted*, not *Open* |
| Related assets | **Graph** (talks to it → this asset → it talks to, plus neighbours) or **Tables**; click a node to open that asset |

Tabs load their own data when opened; the overview makes one round of parallel requests (posture, passive scan, Splunk,
Tenable, notes, last seen) — no waterfall.

## Activity timeline

`GET /api/fabric/timeline?ips=&aids=&names=&q=&days=30|90|365&kind=` (or just `q=` — the AI SOC tool uses that). Kinds:

| kind | source |
|---|---|
| `detection` | CrowdStrike detections |
| `agent` | CrowdStrike sensor lifecycle (first seen, offline, removed, contained…) |
| `vulnerability` | Spotlight findings |
| `scan` | VA scans that covered the IP |
| `ndr` | Seceon NDR alerts (IP as source / destination, or host name) |
| `notable` | Splunk ES notables (asset IP, src, dest or host) |
| `inventory` | LOB inventory versions that **added**, **removed** or **changed** the asset's record (with the changed fields: `msp: TCS → Wipro`) — read from `inventory_changes`, so a removed record is still found through the stored version rows |
| `analyst` | notes added / deleted, tags added / removed, watchlist on / off (`asset_meta_log`; the signed-in user's name is recorded) |

`days` now really limits the window (it was ignored before). The range and kind filter are kept in the URL (`tld`, `tlk`) so the
**Evidence pack** (`/api/asset/export?q=&days=&kind=`) adds a `Timeline <days>d` sheet with the same selection, and
`/api/asset/timeline/export?…&fmt=xlsx|csv` downloads the timeline alone.

## Compare two assets

`/ip-search/?compare=<a>,<b>` (or *Compare* in the header). `GET /api/asset/compare?a=&b=` returns, per side: identity, LOB / MSP /
inventory, EDR status + sensor + platform + prevention policy + RFM, exposure (verdict, public / NAT IPs, inbound rules, shadow
ports), vulnerabilities (open by severity, accepted, Spotlight, KEV, last VA scan, VA risk), detections (CrowdStrike and Seceon,
90 days), Splunk logging and last seen per source. The page adds Tenable (`/api/tenable/asset`) and Seceon NEDR
(`/api/asset/ndr`) rows when those connectors answer. Rows that differ are highlighted; for counts the worse side is shown in red;
*Only differences* hides equal rows.

## Optional sources

Tenable and the Seceon NEDR extras are read from their own endpoints. A 404 (module not installed), an error, or
`configured: false` hides the panel / tile / compare rows instead of showing an error.

## Fixes in this release

- Timeline ignored the selected range (`days`) — 30 d / 90 d / 1 year all returned the same rows.
- Timeline day headings used the UTC date while the times shown are local, so events near midnight sat under the wrong day.
- Accepted (SOD exception) findings were counted as *open* critical / high in Asset 360 (header, tiles, evidence pack, AI brief)
  while the registry and the risk score do not count them; now counted separately as *accepted*.
- Open-finding counts were computed from the vulnerability list, which is capped at 1000 rows; now counted in SQL.
- The asset risk score and its reasons were documented for the header but never shown (the score ring was unused).
- Inventory tab: the *All records →* link pointed to a tab that does not exist and did nothing.
- Detections tab badge counted CrowdStrike + NDR only, while the Detections tile also counts Splunk notables.
- Analyst notes / watch recorded the name the page sent ("You"); now the signed-in user's name when there is one.
- The evidence pack failed as a whole when one optional source (Splunk, Seceon) raised an error; that sheet is now empty instead.
