# External connections: what each module talks to

This page lists every network connection the Security Center code makes to something outside its own machine, for the
four built-in parts: EASM (`easm/`), vulnerability management (`vuln/backend`, `vuln/frontend`), Aether Prism, the EDR
asset console (`edr/app`, `edr/frontend`), and the sign-in portal (`portal/`). A module added later through
`deploy/modules/` is not covered here. It is a code audit (file:line references are to this
repository); nothing here was measured on a live network.

## The short answer

**All outbound traffic leaves from the laptop (or a remote scanner). The offline VM makes none.** But the scan engine
is not the only thing that talks to the outside on the laptop:

| On the laptop | Talks to the outside? | Why |
|---|---|---|
| EASM scans (laptop console or `easm/agent.py` scanners) | yes | the scanning traffic to your targets, plus passive lookups and CVE intel during the scan (sections 1-2) |
| EASM console, outside a scan | a little | CDN range lists once a week, CVE score back-fill at start-up, the Connectors "Test" buttons, the host "Intel" and "Resolve ASN" buttons, and only if you set them up: Jira / ServiceNow / Splunk HEC / webhook / Teams, Nessus / OpenVAS, OIDC single sign-on (section 2b) |
| Vulnerability management console | **yes, on its own schedule** | CISA KEV, FIRST EPSS, NVD, CIRCL, exploit / PoC feeds (GitHub, GitLab, Sploitus), vendor advisories (Cisco, Siemens, Red Hat CSAF, GitHub advisories, Microsoft MSRC) every 24 h; Ollama for AI scoring; and only if configured: CrowdStrike Spotlight, Tenable.sc / Tenable.io, Qualys, Rapid7, ServiceNow, Jira, Teams, SMTP / IMAP / Microsoft Graph mail, LDAP (section 3) |
| Aether Prism (EDR asset console) | **yes, on its own schedule** | only what you configure: CrowdStrike Falcon (and Falcon MCP), Splunk (and Splunk MCP), Tenable, ServiceNow CMDB, Seceon, Red Hat Satellite, Ollama; on a button press: Shodan InternetDB, RDAP, RIPEstat, GreyNoise, VirusTotal, the CQL Hub download (section 4) |
| Sign-in portal | no internet | only its best-effort "revoke" call to the modules (section 5): on the same VM over the Docker network, to a module on another VM through that VM's gateway port |
| Laptop -> VM sync | to the VMs only | each console pushes a snapshot to its VM copy through that VM's one port: HTTP on 8080 by default, HTTPS as an option (section 6) |

So the answer to "all connection will be from scanner only, right?" is: **all from the laptop, yes; from the scan
engine only, no.** The vulnerability-management and EDR consoles on the laptop pull their intel and their vendor APIs
themselves, on their own timers, whether a scan runs or not. That is fine for the design (the laptop has internet,
the VM does not), but it means the laptop's firewall / proxy must allow those hosts too, not just the scan traffic.

**What an offline VM needs:** inbound only, on its one port: browsers, the laptop's pushes of the modules on that
VM, and (on a VM without the portal) the portal VM's revoke calls (sections 5, 6 and 8). Nothing to the internet. On
every VM the consoles, the portal and Postgres sit on a Docker network with `internal: true` (no route out of the VM
at all), and each console in sync mode also refuses outbound calls in code:

- EASM: `EASM_ROLE=mirror` returns from start-up before any scheduler, scan, tool probe or upkeep starts
  (`easm/server.py:115-129`), forces `EASM_OFFLINE=1` (`easm/server.py:36-37`), and every outside lookup session raises
  at once on the mirror (`easm/outside.py:73-76`).
- Vulnerability management: `VULN_ROLE=mirror` turns off every background job (`vuln/backend/app/main.py:304-311`), and
  `OFFLINE_MODE=1` (set by `deploy/modules/vuln/vm.yml`, in both modes) patches the socket module so every connect and DNS lookup
  to anything but loopback, the database and `OFFLINE_ALLOW_HOSTS` is refused (`vuln/backend/app/net_guard.py:619-930`),
  and API actions that need the outside answer 409 (`vuln/backend/app/offline.py:30-58`).
- EDR: `EDR_ROLE=mirror` starts no scheduler and installs a socket guard that refuses every non-loopback connect
  (`edr/app/main.py:55-60`, `edr/app/mirror.py:162-192`).
- Portal: makes no internet calls at all (section 5).

Two optional VM-side features would need an outbound connection *inside your network* if you switched them on (with
the portal sign-in you don't need either): EASM's own OIDC single sign-on (the VM console calls the identity
provider's discovery, JWKS and token endpoints, `easm/sso.py:254`, `:284`, `:691`; not blocked on the mirror), and
vulnerability management's own Active Directory sign-in (LDAP/LDAPS to a domain controller, `vuln/backend/app/auth.py:189`;
blocked by `OFFLINE_MODE` unless the DC is listed in `OFFLINE_ALLOW_HOSTS`).

**How to check that the laptop's syncs work:** vulnerability management: **Settings -> Prioritization sources ->
Feeds & external connections** lists all 20 outside sources prioritization uses, each with its switch, last sync, result,
error and item count, and a **Test** button (admin; one small request, nothing stored; refused in offline mode and on
the VM's read-only copy): `GET /api/intel/feeds`, `PUT /api/intel/feeds/{id}`, `POST /api/intel/feeds/{id}/test`
(`vuln/backend/app/prioritization/intel_feeds.py`, `vuln/backend/app/api/routes/intel.py:245-272`). Settings -> Intel
connectivity (`GET /api/system/connectivity`, `POST /api/system/connectivity/test`,
`vuln/backend/app/api/routes/system.py:450-498`) tests every public feed and shows which host failed and why. EASM: Connectors page, "Test" per source
(`POST /api/easm/connectors/test/{name}`, `easm/server.py:3979`). EDR: Connectors page
(`/api/connectors/overview` and `/api/connectors/<name>/test`, `edr/app/connectorhub.py:107-159`), plus each integration's
own "Test connection" and its last-sync status.

---

## How to switch things off (laptop)

| Switch | Effect |
|---|---|
| `EASM_OFFLINE=1` (EASM env) | no outside lookups from the EASM console: no CVE back-fill, no CDN list refresh, no nuclei template refresh, no owner / RDAP lookups (`easm/scanner.py:7109-7113`, `easm/cdnranges.py:70`, `easm/attribution.py:554-556`). Scans still run (they are the point of the laptop). |
| EASM scan policy / profile (Scan Policies page) | which passive sources, reputation feeds, OSINT sources, web tools, nuclei, deep scan a scan uses (`easm/policy.py:31-52`, preview of every command: `easm/scanner.py:7166`) |
| EASM settings `osint_*`, `subfinder_enabled`, `gau_enabled`, `findomain_enabled`, `urlscan_enabled`, `bbot_enabled` (off), `takeover_enabled`, `cdn_ranges_refresh_days` (0 = never), `nuclei_template_update` (off) | per-source on/off (`easm/db.py:285-465`) |
| `EASM_INTEGRATIONS_SCHEDULER=0` | no scheduled SIEM push / export / report (`easm/integrations.py:759-761`) |
| Vuln: **Settings -> Prioritization sources -> Feeds & external connections**, one switch per feed (CISA KEV, EPSS, NVD, CIRCL, ExploitDB, Metasploit, Nuclei index, PoC-in-GitHub, trickest, Sploitus, AttackerKB, VulnCheck KEV, GreyNoise, CrowdStrike intel, vendor CSAF, MSRC, GitHub advisories, OSV (off by default), PSIRT RSS, AI model) | a feed that is off makes no outbound call: schedules, Sync all, manual syncs and the per-CVE lookups keep to the data already stored, and the network guard refuses requests under that feed's URLs. The advisory rows reuse the advisory sources' own switches (under the advisories master switch); the AI model row is the `ai_reasoning` tier (changing it rescores). Stored in app setting `intel_feed_switches` (`vuln/backend/app/prioritization/intel_feeds.py:1-24`). `OFFLINE_MODE` / `PUBLIC_INTEL_OFFLINE` stay above every switch |
| `OFFLINE_MODE=1` or System -> Offline mode (vuln) | the vuln console makes no outbound call at all (socket-level), its schedulers pause (`vuln/backend/app/net_guard.py:619-660`) |
| `PUBLIC_INTEL_OFFLINE=1` (vuln) | only the public intel feeds stop (KEV, EPSS, NVD, CIRCL, exploit / PoC feeds, advisories); vendor APIs you configured keep working (`vuln/backend/app/net_guard.py:110-118`, `vuln/backend/app/remediation/scheduler.py:109-110`) |
| `intel_refresh_interval_hours=0` (Exploitability settings) | no scheduled KEV / EPSS / NVD refresh; manual refresh still works (`vuln/backend/app/config.py:83-87`) |
| Advisory sources page: master switch `advisory_sync_enabled`, per source `enabled` | CSAF (Cisco, Siemens, Red Hat), OSV (off by default), GHSA, MSRC, RSS (`vuln/backend/app/advisories/config.py:19-100`) |
| Prioritization tiers `{sop, public_exploit, ai_reasoning}` | `public_exploit` off = no exploit / PoC lookups in scoring; `ai_reasoning` off = no Ollama calls (`vuln/backend/app/settings_store.py:236-237`) |
| `DISABLE_BACKGROUND_JOBS=1` (vuln) | no scheduler at all (`vuln/backend/app/main.py:303`) |
| EDR: each integration's interval (`sync_interval_minutes`, `splunk_sync_minutes`, `tenable_sync_minutes`, `servicenow_sync_minutes`, `seceon_pull_minutes`; 0 = off) or leave it unconfigured | nothing is called for an integration that has no URL / key (`edr/app/sync.py:558-563`, `edr/app/splunk_sync.py:109`, `edr/app/tenable.py:142`, `edr/app/servicenow.py:70`, `edr/app/seceon_api.py:256`) |
| EDR AI settings: provider `off` | no Ollama / OpenAI-compatible calls (`edr/app/ai_hunt.py:484-488`, `:816`) |

---

## 1. Scanning traffic to your targets (EASM)

Runs in the process that runs the scan: the laptop's `aether-easm` container, or a remote scanner (`python -m
easm.agent`). Never on the VM. This is the traffic "from the scanner". Turn a step off in the scan policy.

| What | Tool | Protocol / ports | When | Code |
|---|---|---|---|---|
| Port discovery | masscan (raw SYN) or nmap | TCP SYN / connect to every port in the policy, packet rate capped by `scan_rate_pps` | every scan | `easm/scanner.py:7202-7222`, engines `easm/policy.py:47` |
| Service / version verify, safe NSE scripts | nmap | TCP to the open ports found | every scan (`verify`) | `easm/scanner.py:7223-7226` |
| UDP services | nmap -sU | UDP | when the policy has `udp` | `easm/scanner.py:7227-7229` |
| Web probe and fingerprint | httpx (fallback curl + WhatWeb), WhatWeb, wafw00f | HTTP/HTTPS to each web port | web phase | `easm/scanner.py:7238-7258`, `easm/enrich.py` |
| TLS checks | tlsx (fallback openssl s_client), sslscan, testssl.sh | TLS to each TLS port | web phase | same |
| Web misconfiguration | nikto (bounded), OWASP ZAP passive baseline (no active scan, update check off) | HTTP/HTTPS | Standard / Complete profiles | same |
| Template checks | nuclei, non-intrusive only, `-ni` (no interactsh), `-duc` (no update check), OAST templates deleted at build | HTTP/HTTPS and SSH / FTP / SMTP / TLS templates | when the policy has `nuclei` | `easm/scanner.py:7233-7237`, `easm/egress.py:136` |
| Crawl | katana (fallback hakrawler), gospider (off by default), xnLinkFinder (on pages already fetched) | HTTP/HTTPS, same host only | crawl phase | `easm/scanner.py:7230-7232`, `easm/sources.py:59-75` |
| Screenshots, site mirror | headless Chromium (`--disable-background-networking`, `--disable-component-update`) and plain GETs | HTTP/HTTPS, the target only | when `screenshots` / `mirror` | `easm/scanner.py:7259-7266` |
| DNS of the seed's names | dnsx (fallback dig), the container's resolver (local dnsmasq filter forwarding to the host's resolvers) | DNS 53/udp+tcp to your resolvers | domain targets | `easm/enrich.py:2332-2340`, `easm/egress-entrypoint.sh:5-15` |
| Sub-domain takeover check | Python resolver | DNS | `takeover_enabled` (on) | `easm/takeover.py:91-103` |
| Deep scan (optional) | your Nessus (REST, default port 8834) or OpenVAS (GMP over TLS, 9390); the scanner server then scans the targets | HTTPS to your scanner server | policy `deep` on / when due | `easm/sources.py:1045-1310`, `easm/server.py:3848`, `:4124-4127` |

Hard blocks that apply to every scan (`easm/egress.py`): interactsh / OAST, webhook capture and paste services, and the
tools' call-home hosts (`zaproxy.org`, `pdtm.sh`, `projectdiscovery.io`, `bbot.io` ...) resolve to 0.0.0.0 inside the
image (`easm/egress.py:31-54`); amass, theHarvester, notify, interactsh, naabu, asnmap and others are never run
(`easm/egress.py:85-97`). Add more with `EASM_EGRESS_BLOCK_EXTRA`.

## 2. Passive lookups and intel APIs used by EASM

Same place as section 1 (laptop console or remote scanner), HTTPS 443 unless noted. These are lookups *about* your
assets at third parties; no packet goes to the target. All go through `outside.Session` (5 s connect limit, back-off
per service, refused on the mirror; `easm/outside.py`) unless noted.

### 2a. During a scan

| Service | Host(s) | What for | Default | Switch | Code |
|---|---|---|---|---|---|
| Shodan InternetDB | `internetdb.shodan.io` | ports / CVEs / names already recorded for an IP | on | policy `passive: internetdb` | `easm/sources.py:412-418` |
| crt.sh | `crt.sh` | certificate-transparency names | on | policy `passive: crtsh` | `easm/sources.py:434-436` |
| subfinder | its default keyless passive sources (crt.sh, HackerTarget, AlienVault, Anubis, RapidDNS, Wayback, CommonCrawl ...; chaos excluded) | sub-domains of domain seeds | on | `subfinder_enabled` | `easm/enrich.py:2325-2329` |
| assetfinder | crt.sh, certspotter, HackerTarget, Facebook CT, etc. | sub-domains, beside subfinder | on | with subfinder | `easm/scanner.py:7192-7193` |
| OSINT sources | `api.hackertarget.com`, `web.archive.org`, `api.certspotter.com`, `anubisdb.com`, `rapiddns.io`, `otx.alienvault.com` (only with `otx_key`), `urlscan.io` | sub-domains | on (OTX needs a key) | `osint_*`, `urlscan_enabled` | `easm/osint.py:44-135` |
| gau | `otx.alienvault.com`, `urlscan.io` (providers limited to these two) | names from URL archives | on | `gau_enabled` | `easm/osint.py:185-205` |
| findomain | CT logs (crt.sh, Cert Spotter) and its keyless sources | sub-domains | on | `findomain_enabled` | `easm/osint.py:221-236` |
| ProjectDiscovery chaos | `dns.projectdiscovery.io` | sub-domains | only with `chaos_key`; the domain is also on the egress block list | `chaos_key` empty | `easm/osint.py:119-123` |
| BBOT (cleaned install) | many public sources | recursive passive recon | **off** | `bbot_enabled` | `easm/bbot_engine.py` |
| Reputation feeds | `www.virustotal.com` (`vt_key`), `otx.alienvault.com` (`otx_key`), `api.abuseipdb.com` (`abuseipdb_key`), `leakix.net` (key), `urlhaus-api.abuse.ch` | is the IP flagged | only with keys | policy `reputation_feeds` | `easm/sources.py:448-471`, `:572-730` |
| RDAP | `rdap.org`, which redirects to the RIR (`rdap.apnic.net`, `rdap.db.ripe.net`, `rdap.arin.net`, `rdap.lacnic.net`, `rdap.afrinic.net`) | owner / registered range of an IP or domain | on | policy `identity`; `EASM_OFFLINE` | `easm/intel.py:110`, `:167`, `easm/attribution.py:179` |
| RIPEstat | `stat.ripe.net` | routing prefix / ASN | on | policy `identity` | `easm/intel.py:204`, `easm/enrich.py:2446-2452` |
| Reverse DNS | your resolver | PTR of addresses | on | `EASM_OFFLINE` | `easm/attribution.py:223` |
| CISA KEV | `www.cisa.gov` | known-exploited flag on CVE findings (one download a day) | on | none per source; `EASM_OFFLINE` stops the start-up back-fill | `easm/sources.py:770-793` |
| FIRST EPSS | `api.first.org` | EPSS score of CVE findings | on | as above | `easm/sources.py:795-805`, `:864-887` (note: `_epss_batch` uses plain `requests.get`, not `outside.Session`) |
| NVD | `services.nvd.nist.gov` (`nvd_api_key` optional) | CVSS / description of CVE findings | on | as above | `easm/sources.py:808-845` |
| Shodan CVEDB | `cvedb.shodan.io` | CVE details | on | as above | `easm/sources.py:846-860` |
| CDN / cloud-edge ranges | `api.cloudflare.com`, `www.cloudflare.com`, `api.fastly.com`, `ip-ranges.amazonaws.com`, `www.gstatic.com`, `stat.ripe.net` | which IPs are CDN edges | at most once every 7 days, at scan start, in the background | `cdn_ranges_refresh_days=0`, `EASM_OFFLINE` | `easm/cdnranges.py:39-70`, `easm/scanner.py:4416` |

### 2b. EASM console, outside a scan (laptop)

| What | Host(s) | When | Switch | Code |
|---|---|---|---|---|
| CVE back-fill (KEV / EPSS / NVD / CVEDB for stored findings) | as in 2a | start-up, background | `EASM_OFFLINE=1` | `easm/server.py:153-154`, `easm/sources.py:985` |
| nuclei template refresh | GitHub (nuclei's own updater) | every `nuclei_template_days` | **off** (`nuclei_template_update=0`); the image ships a pinned set | `easm/scanner.py:7124-7136` |
| Host "Intel" button | RDAP, RIPEstat, InternetDB, reputation feeds | user action | `EASM_OFFLINE` | `easm/server.py:2437` |
| "Resolve ASN" | `stat.ripe.net` | user action | `EASM_OFFLINE` | `easm/server.py:3640-3656` |
| Connectors "Test" buttons | `rdap.org`, `www.cisa.gov`, `api.first.org`, `services.nvd.nist.gov`, `api.abuseipdb.com`, `leakix.net`, `urlhaus-api.abuse.ch`, `internetdb.shodan.io`, `www.virustotal.com`, `otx.alienvault.com`, the OSINT sources | user action | not run unless pressed | `easm/server.py:3979-4125`, `:4232` |
| Alert channels: generic webhook, Microsoft Teams, Splunk HEC | the URLs you enter | each alert | not configured = nothing sent; Connectors switches | `easm/notify.py:22-60` |
| Ticketing (Jira, ServiceNow), SIEM push (Splunk HEC, JSON webhook) | your instances | user action / `siem_push_minutes` | not configured = nothing; `EASM_INTEGRATIONS_SCHEDULER=0` | `easm/integrations.py:1-20`, `:90-111` |
| OIDC single sign-on (Entra ID, Okta, Keycloak, ADFS) | your identity provider | sign-in | not configured = nothing | `easm/sso.py:254`, `:284`, `:691` |

Remote scanners (`easm/agent.py`) make the section 1 and 2a connections themselves, plus HTTPS to the console they
report to (`EASM_CENTRAL_URL`, polls every 5 s, `easm/agent.py:33-34`, `:163`). They must report to the laptop
console: the VM mirror refuses data writes.

Not used by the Security Center deployment but present: `vuln/backend/app/easm/` is an older copy of EASM embedded in the
vulnerability-management console (`/api/easm/*`, `vuln/backend/app/easm/embedded.py`). Its schedulers start with the vuln
console (`vuln/backend/app/easm/embedded.py:280-307`) but scan nothing unless targets are added there; its outside calls
are the same hosts as sections 1-2 and stop with `OFFLINE_MODE`. Use the standalone EASM module (`easm/`).

## 3. Vulnerability management: intel feeds and integrations (laptop)

All HTTPS 443 unless noted. Scheduled loops (`vuln/backend/app/remediation/scheduler.py:151-170`): hourly (`_periodic`:
deadlines, Tenable.sc, CrowdStrike CVE lookup, scoring, ServiceNow; lines 34-57), every 5 min (`_integrations`: Jira,
ticket sync, CrowdStrike Spotlight, scanner importers, new-CVE intel, Teams watch; lines 64-96), every 10 min check
(`_intel_refresh`: KEV / EPSS / NVD daily, stragglers, advisories; lines 103-130), mail polling (email channel only).
Public feeds go through the fail-fast tracker in `vuln/backend/app/net_guard.py:21-30`.

### 3a. Public intel feeds (keyless unless noted)

| Feed | Host | What for | When | Switch | Code |
|---|---|---|---|---|---|
| CISA KEV | `www.cisa.gov` | known exploited | daily refresh + scoring | `intel_refresh_interval_hours`, `PUBLIC_INTEL_OFFLINE` | `prioritization/kev_client.py:104`, `config.py:81` |
| FIRST EPSS API / bulk file | `api.first.org`, `epss.cyentia.com` | exploit probability | daily, per new CVE | same; `epss_refresh_mode` | `prioritization/epss_client.py:105`, `:427` |
| NVD 2.0 | `services.nvd.nist.gov` (`NVD_API_KEY` optional) | CVSS / CWE | daily, per new CVE | same | `prioritization/nvd_client.py:258-594` |
| CIRCL CVE | `cve.circl.lu` | reference links | scoring | same | `prioritization/circl_client.py:168` |
| ExploitDB CSV | `gitlab.com` | public exploit exists | bulk, daily | tier `public_exploit`, `PUBLIC_INTEL_OFFLINE` | `prioritization/exploit_intel.py:283-299`, `config.py:93` |
| Metasploit modules, nuclei-templates index, PoC-in-GitHub, trickest/cve | `raw.githubusercontent.com` | public exploit / PoC | bulk daily; per CVE | same | `prioritization/exploit_intel.py:213`, `:539`, `:638`, `config.py:96-126` |
| Sploitus | `sploitus.com` | PoC search | per CVE, best effort | same | `prioritization/exploit_intel.py:653` |
| AttackerKB | `api.attackerkb.com` | assessments | only with `attackerkb_api_key` | key empty | `prioritization/exploit_intel.py:668` |
| VulnCheck KEV | `api.vulncheck.com` | KEV superset | only with `VULNCHECK_API_KEY` | key empty | `config.py:111-117` |
| GreyNoise | `api.greynoise.io` | active exploitation | only with `GREYNOISE_API_KEY` | key empty | `prioritization/exploit_intel.py:813` |
| Telecom catalogue (CISA AA25-239A) | none at run time (seeded entries; the URL is a reference) | | | | `prioritization/telecom_intel.py:32-50` |
| Vendor advisories: CSAF | `www.cisco.com`, `cert-portal.siemens.com`, `security.access.redhat.com` (+ any provider you add) | vendor advisories | every 24 h per source | `advisory_sync_enabled`, per source `enabled` | `advisories/config.py:24-47`, `advisories/fetch.py:56` |
| OSV | `api.osv.dev`, `osv-vulnerabilities.storage.googleapis.com` | open-source advisories | **off** by default | same | `advisories/sources/osv.py:112-113` |
| GitHub Security Advisories | `api.github.com` (token optional) | advisories | 24 h | same | `advisories/sources/ghsa.py:66` |
| Microsoft MSRC CVRF | `api.msrc.microsoft.com` | Patch Tuesday advisories | 24 h | same | `advisories/sources/msrc.py:91` |
| RSS / Atom PSIRT feeds | the URLs you add (none by default) | advisories | 24 h | same | `advisories/sources/rss.py` |
| Connectivity test | each host above | Settings -> Intel connectivity | user action | | `connectivity.py:378`, `api/routes/exploit_settings.py:418-553` |

(Paths in this table are under `vuln/backend/app/`.)

### 3b. Configured integrations (nothing is called until you enter a URL / key)

| Integration | Host | Protocol | When | Code (`vuln/backend/app/`) |
|---|---|---|---|---|
| Ollama (AI scoring) | `OLLAMA_BASE_URL`, default `http://host.docker.internal:11434` = Ollama on the laptop itself | HTTP 11434 | each prioritization run, AI test | `prioritization/ollama_scorer.py:73`, `:430`, `config.py:47` |
| CrowdStrike Falcon (Spotlight, Intel) | `api.crowdstrike.com` / `api.us-2...` / `api.eu-1...` / `api.laggar.gcw...` | HTTPS | hourly CVE lookup, Spotlight ingest when due | `prioritization/crowdstrike_client.py:112-115`, `:657`, `ingestion/crowdstrike_spotlight.py:104` |
| Tenable.sc / Tenable.io (pull, targeted scans) | your Tenable.sc; `cloud.tenable.com` | HTTPS | hourly when due; targeted scan on request | `ingestion/tenable_sc.py:169`, `ingestion/tenable_scan.py:247-279`, `ingestion/importers/tenable_io.py:52-90` |
| Qualys, Rapid7 InsightVM | your instances | HTTPS | importer schedule | `ingestion/importers/qualys.py:123`, `ingestion/importers/rapid7.py:111` |
| ServiceNow (tickets, exceptions) | your instance | HTTPS | when due / on request | `integrations/servicenow.py:332`, `remediation/exceptions.py:406` |
| Jira | your Jira (Cloud: `*.atlassian.net`) | HTTPS | `jira_sync_interval_seconds` (600) | `remediation/jira_client.py:76` |
| Microsoft Teams | your incoming-webhook URL | HTTPS | watch / notifications | `notifications/teams.py:201` |
| E-mail out | `SMTP_HOST` | SMTP 587 STARTTLS or 465 | remediation e-mails, digests | `notifications/email_sender.py:57-59` |
| Reply mailbox | IMAP host (993) or Microsoft Graph (`login.microsoftonline.com`, `graph.microsoft.com`) | IMAPS / HTTPS | every 600 s, email channel only | `remediation/mailbox.py:46`, `:64-77` |
| Active Directory sign-in | your DC | LDAPS 636 / LDAP 389 + StartTLS | sign-in, test | `auth.py:189` |

The browser UI (`vuln/frontend`) loads nothing from third-party hosts; the hosts in it are links the user clicks.

## 4. Aether Prism (EDR asset console) integrations (laptop)

Schedulers start on the laptop only (`edr/app/main.py:61-71`); each runs only when configured and due. HTTPS 443
unless noted. Paths under `edr/app/`.

| Integration | Host | When | Switch | Code |
|---|---|---|---|---|
| CrowdStrike Falcon (Hosts, Spotlight, detections, sensor builds, prevention policies; FalconPy) | `api.crowdstrike.com`, `api.us-2.crowdstrike.com`, `api.eu-1.crowdstrike.com`, `api.laggar.gcw.crowdstrike.com`, `api.us-gov-2.crowdstrike.mil` (per `FALCON_BASE_URL`) | every `sync_interval_minutes` | 0 or no client id | `falcon.py:22-28`, `sync.py:558-584` |
| Falcon MCP | managed: a local `falcon-mcp` process on 127.0.0.1 that itself calls the Falcon API above; external: the URL you give | Falcon MCP page | mode off | `falconmcp.py:96-145` |
| Splunk (search, notables, indexes, forwarders, license) | your Splunk management port 8089 | every `splunk_sync_minutes` (60) | 0 / not configured | `splunk.py:34`, `:177`, `splunk_sync.py:126`, `:717-726` |
| Splunk MCP Server | `.../services/mcp` on your Splunk | 24 h alert fetch when mode `external` | `splunk_mcp_mode=off` | `splunkmcp.py:77`, `:355` |
| Tenable (Security Center, Vulnerability Management `cloud.tenable.com`, Nessus) | your instance | every `tenable_sync_minutes` (60) | 0 / not configured | `tenable.py:273-281`, `:1195-1204` |
| ServiceNow CMDB | your instance (`/api/now/table`) | every `servicenow_sync_minutes` | 0 / not configured | `servicenow.py:152`, `:536` |
| Seceon aiXDR / NEDR API | your Seceon URL (and OAuth token URL) | every `seceon_pull_minutes` | 0 / not configured | `seceon_api.py:368`, `:998-1010` |
| Seceon webhook | **inbound**: Seceon POSTs to `/api/seceon/webhook` on the laptop console | Seceon's alerts | no token = refused | `seceon.py:179-182` |
| Red Hat Satellite | your Satellite | "Sync now" | not configured | `satellite.py:31-40` |
| AI (Ollama or OpenAI-compatible) | `ai_url`, default `http://127.0.0.1:11434` | warm-up at start-up, each AI question / hunt | provider `off` | `ai_hunt.py:484-558`, `:801` |
| Shodan InternetDB (passive scan) | `internetdb.shodan.io` | user starts a passive scan | not started | `passive.py:22-37`, `:230-239` |
| RDAP whois | `rdap.org` -> the RIRs | user action / attack-surface enrich | not started | `whois.py:21`, `:266` |
| RIPEstat, GreyNoise community | `stat.ripe.net`, `api.greynoise.io` | attack-surface enrich / advertised space (user action) | not started | `surface.py:119-148`, `:436`, `:490` |
| VirusTotal | `www.virustotal.com` | IP intel panel, only with a key | no key | `intel.py:33` |
| CQL Hub import | `codeload.github.com` | user clicks Import | not clicked | `cqlhub.py:22`, `:41` |

The EDR frontend loads nothing from third-party hosts; VirusTotal / GreyNoise / Shodan / CQL Hub appear only as links.

## 5. Sign-in portal

No internet connections. Its only outbound call is the best-effort revoke push to a console when an admin removes a
role or disables / deletes a user: `POST <PORTAL_<MOD>_INTERNAL_URL><revoke path>`, 3 s deadline, skipped when that
variable is empty (`portal/app.py`, `push_revokes`, `PUSH_DEADLINE`). For a module on the portal VM this goes over the
internal Docker network to the console container; for a module on another VM it goes to that VM's gateway port (the
portal then also joins the `egress` network). Nothing goes to the internet. The consoles check portal tickets locally (shared
`PORTAL_<MOD>_SECRET`), they never call the portal. The portal page uses its own fonts (`portal/static/portal.html:16-21`).

## 6. Laptop -> VM sync

Each laptop console pushes a cleaned snapshot to its read-only copy on the VM (bearer token, SHA-256 checked; plain HTTP
on the VM's one port, 8080 by default, or HTTPS with the gateway's `tls internal` option and `*_MIRROR_CA` on the
laptop). Laptop outbound, VM inbound; the VM never calls the laptop.

| Module | Laptop variables | Endpoints on the VM | Interval | Code |
|---|---|---|---|---|
| EASM | `EASM_MIRROR_URL`, `EASM_MIRROR_TOKEN`, `EASM_MIRROR_CA`, `EASM_MIRROR_INSECURE` | `POST /api/easm/mirror/hello`, `/plan`, `/snapshot` | after each scan, every `EASM_MIRROR_SECONDS` (300) when changed, "Push now" | `easm/mirror.py:1-40`, `:315`, `:524` |
| EASM (older alternative) | `EASM_SYNC_URL`, `EASM_SYNC_NODE_ID`, `EASM_SYNC_TOKEN` | `POST /api/easm/nodes/<id>/push` on a full (non-mirror) console | `EASM_SYNC_SECONDS` (60) | `easm/sync.py:1-40`, `:306` |
| Vuln | `VULN_MIRROR_URL`, `VULN_MIRROR_TOKEN`, `VULN_MIRROR_CA`, `VULN_MIRROR_INSECURE` | `POST /api/mirror/hello`, `/plan`, `/snapshot` | `VULN_MIRROR_SECONDS` (300; 0 = on demand) | `vuln/backend/app/mirror.py:9-45`, `:661` |
| EDR | `EDR_MIRROR_URL`, `EDR_MIRROR_TOKEN`, `EDR_MIRROR_CA`, `EDR_MIRROR_INSECURE` | `POST /api/mirror/hello`, `/snapshot` | `EDR_MIRROR_SECONDS` (300) | `edr/app/mirror.py:1-40`, `:320-322` |

Each `*_MIRROR_URL` is the gateway of the VM its module is placed on, plus the module's path prefix: on a single VM
`http://<vm>:8080/easm`, `http://<vm>:8080/vuln`, `http://<vm>:8080/edr`; with several VMs each module's own VM and
port (the console's API paths above are then under `/easm`, `/vuln`, `/edr`).

The image transfer (`scripts/sc.py bundle` on the laptop, copy, `scripts/sc.py load` on the VM: `docker save` /
`docker load`, `cmd_bundle` / `cmd_load` in `scripts/sc.py`) needs a way to copy one folder per VM (about 1.3 GB for a
single VM with every module) to that VM: whatever copy path
you have (USB disk, RDP drive, a jump host; `scp` only if SSH is reachable, which the one-port VPN may not allow); the
VM pulls nothing from a registry.

## 7. Image build time only (never at run time)

Needed only on the machine that builds the images (the laptop, or CI). The VM gets finished images.

| Image | Hosts |
|---|---|
| all | Docker Hub (`registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com`) for base images: `golang:1.24-bookworm`, `python:3.12-slim`, `node:20-alpine` / `node:22-alpine`, `postgres:16-bookworm` / `postgres:16-alpine`; Debian apt (`deb.debian.org`); PyPI (`pypi.org`, `files.pythonhosted.org`) |
| EASM (`easm/Dockerfile`) | Go module proxy and GitHub (`proxy.golang.org`, `sum.golang.org`, `github.com`) for nuclei, httpx, tlsx, dnsx, subfinder, katana, assetfinder, hakrawler, gau, gospider (lines 30-57); nuclei templates pinned, from `proxy.golang.org` or `codeload.github.com` (lines 60-107); Findomain release from `github.com` (182-183); nikto `git clone github.com/sullo/nikto` (204); ZAP from `github.com/zaproxy/...` (232-233); BBOT, wafw00f, xnLinkFinder from PyPI (164-196); Chromium, Java, masscan, nmap and the rest from apt |
| Vuln (`vuln/Dockerfile`) | npm registry (`registry.npmjs.org`, line 20), PyPI (line 55) |
| EDR (`edr/Dockerfile`) | npm registry (line 17), PyPI incl. `falcon-mcp` (line 32) |
| Laptop install | `docker pull` of `tapasvi11qwe/aether-scan`, `aether-vuln`, `aether-edr` and `postgres:16-alpine` from Docker Hub when not built locally |

Ollama models are pulled by you with `ollama pull` (from `registry.ollama.ai`), outside these images.

## 8. Firewall checklist

**Laptop, outbound** (allow through the proxy / firewall; set `HTTPS_PROXY` on the containers if you use a proxy):

- Scan traffic: your target ranges, all TCP/UDP ports in the scan policy (raw SYN needs `NET_RAW`); DNS 53 to your resolvers.
- EASM passive / intel (HTTPS): `internetdb.shodan.io`, `cvedb.shodan.io`, `crt.sh`, `api.certspotter.com`,
  `api.hackertarget.com`, `web.archive.org`, `anubisdb.com`, `rapiddns.io`, `urlscan.io`, `otx.alienvault.com`,
  `rdap.org` plus `rdap.apnic.net`, `rdap.db.ripe.net`, `rdap.arin.net`, `rdap.lacnic.net`, `rdap.afrinic.net`,
  `stat.ripe.net`, `www.cisa.gov`, `api.first.org`, `services.nvd.nist.gov`, `api.cloudflare.com`, `www.cloudflare.com`,
  `api.fastly.com`, `ip-ranges.amazonaws.com`, `www.gstatic.com`; and the keyless sources subfinder / assetfinder /
  findomain use. Only with keys: `www.virustotal.com`, `api.abuseipdb.com`, `leakix.net`, `urlhaus-api.abuse.ch`.
- Vulnerability management (HTTPS): `www.cisa.gov`, `api.first.org`, `epss.cyentia.com`, `services.nvd.nist.gov`,
  `cve.circl.lu`, `gitlab.com`, `raw.githubusercontent.com`, `sploitus.com`, `api.github.com`, `api.msrc.microsoft.com`,
  `www.cisco.com`, `cert-portal.siemens.com`, `security.access.redhat.com`; OSV only if enabled
  (`api.osv.dev`, `osv-vulnerabilities.storage.googleapis.com`); with keys: `api.vulncheck.com`, `api.greynoise.io`,
  `api.attackerkb.com`.
- EDR (HTTPS): `internetdb.shodan.io`, `rdap.org` + RIRs, `stat.ripe.net`, `api.greynoise.io`, `codeload.github.com`
  (CQL Hub import); with a key `www.virustotal.com`.
- Vendor APIs you configure: your CrowdStrike cloud (`api.crowdstrike.com` or your region), Splunk 8089, Tenable.sc /
  `cloud.tenable.com` / Nessus 8834, ServiceNow, Jira, Seceon, Satellite, Qualys, Rapid7, Teams webhook, SMTP
  587/465, IMAP 993 or `login.microsoftonline.com` + `graph.microsoft.com`, LDAP 636/389, Nessus / OpenVAS (8834 / 9390).
- Ollama: local (`host.docker.internal:11434`); no rule needed unless it runs elsewhere.
- The VMs: each VM's one gateway port (8080 HTTP by default, or the port given in `--vm`), for the pushes of the
  modules on it.
- Installs / upgrades only: Docker Hub, and for local builds `deb.debian.org`, `pypi.org`, `files.pythonhosted.org`,
  `registry.npmjs.org`, `proxy.golang.org`, `sum.golang.org`, `github.com`, `codeload.github.com`.
- Nothing needs to reach the laptop from outside, except the Seceon webhook if you use it, and remote scanners if you
  run them (they connect to the laptop's EASM console).

**Each VM, inbound:** one port, its gateway's (8080, plain HTTP, by default; `SC_PORT`; HTTPS with Caddy's own CA as
an option, [install-single-vm.md](install-single-vm.md#https-option)), from the VPN: browsers (portal at `/` of the
portal VM, each module under `/easm`, `/vuln`, `/edr` on its VM), the laptop's pushes, and on a VM without the portal
the portal VM's revoke calls. The consoles' own ports (8770, 8080, 8765, 8700) and Postgres stay on the VM's internal
Docker network and are not published. Plus whatever you use to copy the image bundle on
install / upgrade (USB, RDP drive, jump host, or scp 22 if open), which can be closed again afterwards.

**VM, outbound:** nothing to the internet. Block all egress, except, with several VMs, from the portal VM to the
other VMs' gateway ports (the portal's revoke calls). All other connections stay inside a VM (the vuln console to its
Postgres, the portal to modules on its own VM). Exceptions only if you deliberately enable EASM's own OIDC sign-in
or vuln's own AD sign-in on the VM (then: the identity provider or domain controller, inside your network).
