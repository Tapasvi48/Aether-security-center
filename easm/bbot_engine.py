"""BBOT (blacklanternsecurity/bbot) as an optional discovery engine for the passive / recon phase.

BBOT is a recursive OSINT + recon framework: one run of a preset (e.g. `subdomain-enum`) chains ~140 modules and
emits a stream of typed events (DNS_NAME, IP_ADDRESS, OPEN_TCP_PORT, URL, TECHNOLOGY, FINDING, VULNERABILITY,
EMAIL_ADDRESS, ASN, STORAGE_BUCKET, ...). Aether runs it as a subprocess with `--json` and maps those events onto its
own tables.

Rules this module keeps:
  * Off by default; one on / off switch per scan profile, plus its time limit. When on, it runs beside every other
    stage of the scan (nothing waits for it until the scan's last step) and stores what it has every 30 seconds.
  * No callbacks: it starts only from an install whose interactsh client and every module using it were deleted
    (egress.clean_bbot at image build; checked again before every start by egress.guard_argv).
  * Domain seeds only. On an address it re-checks what the active engines already measured (see `eligible`).
  * Extra modules only: a curated module is dropped when an enabled Aether engine already does its job
    (`DUPLICATE_OF` / `extra_modules`), so BBOT never spends its budget repeating a lookup the scan already made.
  * Passive only (`-rf passive -ef active`) unless the `bbot_active` setting is on. With it off, BBOT never gets an
    active module, whatever the preset says.
  * `scan_exclusions` and hosts / sub-domains attributed `out-of-scope` / `third-party` go to BBOT as its blacklist
    (`-b`), and are filtered again on the way back in.
  * Only in-scope events (scope_distance 0) become assets. An ASN found one hop out is used only to label an
    in-scope address. Ports, findings and web records are attached only to addresses inside the seed itself (the
    same rule the rest of the pipeline uses: a sub-domain's IP is intelligence, not a scan target).
  * Evidence is classified per emitting module (evidence.bbot_token): a port from `shodan_idb` is a passive claim,
    the same port from `portscan` is our own discovery, from `http` / `nuclei` it is an active measurement.
  * Every in-scope event is also kept in `bbot_events`, so data that has no Aether table (storage buckets, code
    repositories, cloud tags, technologies with no web record) is not silently dropped.
"""
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from . import db, egress, evidence, procutil

PINNED_VERSION = "3.0.2"           # the version the Dockerfile installs and the module list in evidence.py is from
DEFAULT_PRESET = "subdomain-enum"

# "aether-free": the BBOT 3.0.2 modules that need no API key AND do something Aether's own pipeline does not already
# do. Overlaps are left out on purpose (crt, certspotter, hackertarget, rapiddns, anubisdb, dnsdumpster, urlscan,
# wayback, shodan_idb, portscan, fingerprintx, gowitness, wafw00f, nuclei) so the same lookup is not made twice.
CURATED_PROFILE = "aether-free"
FREE_PASSIVE_MODULES = (
    "crt_db", "myssl", "subdomaincenter",                      # extra certificate / sub-domain sources
    "azure_tenant", "affiliates", "viewdns",                   # sister domains: same Microsoft tenant, shared records
    "dnscaa", "dnsbimi", "dnstlsrpt",                          # domains named in CAA / BIMI / TLS-RPT records
    "github_org", "code_repository", "dockerhub",              # public code and container images
    "google_playstore", "bucket_file_enum",                    # mobile apps, files in open buckets
    "emailformat", "pgp", "skymem", "social",                  # people: e-mail addresses, social profiles
)
# modules whose out-of-scope names are the point: other domains of the same organisation (same Microsoft tenant, same
# registrant). Kept in bbot_events as SISTER_DOMAIN for a person to read; never an asset and never scanned.
SISTER_MODULES = ("azure_tenant", "viewdns")
# BBOT event types that already land on another inventory page (sub-domains, hosts, ports, web, findings). The Recon
# intelligence page leaves them out. E-mail addresses are on Identities too, but belong with the people found here.
MAPPED_TYPES = ("DNS_NAME", "IP_ADDRESS", "OPEN_TCP_PORT", "PROTOCOL", "URL", "URL_UNVERIFIED", "HTTP_RESPONSE",
                "TECHNOLOGY", "FINDING", "VULNERABILITY", "ASN", "DNS_NAME_UNRESOLVED", "IP_RANGE")
FREE_ACTIVE_MODULES = (
    "http", "sslcert",                                         # the web/cert layer the checks below build on
    "baddns", "baddns_direct", "baddns_zone",                  # takeover via NS / MX / CNAME, zone transfer
    "bucket_amazon", "bucket_google", "bucket_microsoft", "bucket_firebase",   # public cloud storage
    "git", "gitlab_com", "gitlab_onprem",                      # exposed .git folders, GitLab instances
    # retirejs (old JS libraries) is left out: its dependency install fails in this image (it needs Node.js)
    "badsecrets", "ntlm", "graphql_introspection",             # known default secrets, NTLM name leaks, GraphQL
    "oauth", "securitytxt", "robots", "newsletters", "dnscommonsrv",
    "aspnet_bin_exposure", "ajaxpro",                          # .NET exposures BBOT flags safe
)

# A BBOT module earns its place only when another enabled engine does not already do its job. Each entry is the
# module, the engine that covers it, and a predicate on the settings dict — measured on a large domain.com, `crt_db` alone
# ran 170 s+ for certificate names that subfinder and the crt.sh passive source had already stored.
def _flag(s, key):
    return str(s.get(key) or "1") == "1"


def _eng_on(s, engine):
    """An engine toggle plus the assumption the settings page makes: enabled means it runs."""
    return _flag(s, f"{engine}_enabled")


def _psrc(s, token):
    return token in {x.strip().lower() for x in str(s.get("passive_sources") or "").split(",")}


DUPLICATE_OF = {
    "crt_db": ("crt.sh / subfinder", lambda s: _psrc(s, "crtsh") or _eng_on(s, "subfinder") or _eng_on(s, "amass")),
    "myssl": ("crt.sh", lambda s: _psrc(s, "crtsh") or _eng_on(s, "subfinder")),
    "sslcert": ("tlsx / sslscan / testssl", lambda s: any(_eng_on(s, e) for e in ("tlsx", "sslscan", "testssl"))),
    "baddns": ("Aether's takeover check", lambda s: _flag(s, "takeover_enabled")),
    "baddns_direct": ("Aether's takeover check", lambda s: _flag(s, "takeover_enabled")),
    "baddns_zone": ("Aether's takeover check", lambda s: _flag(s, "takeover_enabled")),
}

DEFAULT_TIMEOUT = 900             # seconds per seed. BBOT is recursive and has no natural end on a big domain: at 180 s it
                                  # was still finding things. No other stage waits for it, and its json module writes
                                  # each event as it is found, so a run that is cut keeps everything found so far.
TIMEOUT_MIN, TIMEOUT_MAX = 10, 3600
PARTIAL_SECONDS = 30              # how often a running BBOT's results are stored
MAX_CVES_PER_FINDING = 200
# preset / module names go to argv as separate items, but BBOT's -p also accepts a YAML *path*: only bare names
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,7})(?:\s*\[([A-Z]+)(?:,\s*([\d.]+))?\])?")
_ASN_CTX_RE = re.compile(r"looked up (\S+) and got ASN: AS(\d+)(?: \(([^)]*)\))?")
_SEV = {"info": "info", "informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS bbot_events (
  target_id INTEGER, type TEXT, data TEXT, host TEXT, module TEXT, evidence TEXT, tags TEXT, detail TEXT,
  scan_id INTEGER, first_seen TEXT, last_seen TEXT, PRIMARY KEY (target_id, type, data));
CREATE INDEX IF NOT EXISTS ix_bbot_events_type ON bbot_events(type);
CREATE TABLE IF NOT EXISTS bbot_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, target_id INTEGER, seed TEXT, status TEXT, limit_s INTEGER,
  found INTEGER DEFAULT 0, note TEXT DEFAULT '', started_at TEXT, finished_at TEXT);
CREATE INDEX IF NOT EXISTS ix_bbot_runs_target ON bbot_runs(target_id, id);
"""


def ensure_schema(conn=None):
    c = conn or db.get_conn()
    c.executescript(SCHEMA)
    c.commit()


def exe():
    """Path of a bbot binary whose package holds no callback code (egress.bbot_problems), or None. An ordinary
    `pip install bbot` still has its interactsh client, so it is treated as not installed."""
    p = _find_exe()
    return p if p and not egress.bbot_problems(egress.bbot_package(p)) else None


def _find_exe():
    try:
        from . import sources
        p = sources.tool_exe("bbot")
        if p:
            return p
    except Exception:  # noqa: BLE001 - tool registry unavailable (unit tests): fall back to PATH
        pass
    for cand in (shutil.which("bbot"), "/opt/bbot/bin/bbot"):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def version(path=None):
    path = path or exe()
    if not path:
        return ""
    try:
        p = subprocess.run(egress.guard_argv([path, "--version"]), capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return ""
    m = re.search(r"\b(\d+\.\d+\.\d+)\b", (p.stdout or "") + (p.stderr or ""))
    return m.group(1) if m else ""


def _names(value, default=""):
    """Comma/space separated list of safe preset / module names."""
    out = []
    for tok in re.split(r"[\s,]+", str(value if value is not None else default)):
        tok = tok.strip().lower()
        if tok and _NAME_RE.match(tok) and tok not in out:
            out.append(tok)
    return out


def safe_settings(s):
    """The one way BBOT runs: the free passive modules. Older preset / active / extra-module settings are ignored;
    the time limit is the only setting that passes."""
    return {**(s or {}), "bbot_preset": CURATED_PROFILE, "bbot_active": "0", "bbot_modules": "", "bbot_exclude_modules": "",
            "bbot_timeout": str(limit_seconds(s))}


def limit_seconds(s):
    """The time limit of one BBOT run, kept inside TIMEOUT_MIN..TIMEOUT_MAX whatever a setting or a profile holds."""
    try:
        n = int(float((s or {}).get("bbot_timeout") or DEFAULT_TIMEOUT))
    except (TypeError, ValueError):
        n = DEFAULT_TIMEOUT
    return max(TIMEOUT_MIN, min(TIMEOUT_MAX, n))


def limit_text(seconds):
    """900 -> "15 min", 90 -> "90 s"."""
    return f"{seconds // 60} min" if seconds >= 60 and seconds % 60 == 0 else f"{seconds} s"


def eligible(target):
    """(seed value for BBOT, reason-if-skipped). Domain names only.

    Measured on 45.33.32.156 with every other engine already run: BBOT spent 23 s and returned 1 port, 1 web record
    and 4 events, all of them already in the inventory — its sources are keyed by domain name, so on an address it
    can only reverse-DNS it and re-probe its web ports. An address seed costs time and returns nothing new."""
    v = str(target.get("value") or "").strip()
    kind, _data, _size = db.parse_scope(v)
    if kind == "host":
        return v.lower(), ""
    if kind in ("ip", "cidr", "range"):
        return None, f"{v}: BBOT's sources are keyed by domain name — on an address it re-checks what nmap already measured"
    return None, f"{v}: BBOT takes domain names only"


def extra_modules(settings, allow_active=False):
    """The curated modules that still do something no enabled engine does. Returns (module list, {dropped: covered-by})."""
    mods = list(FREE_PASSIVE_MODULES) + (list(FREE_ACTIVE_MODULES) if allow_active else [])
    keep, dropped = [], {}
    for m in mods:
        entry = DUPLICATE_OF.get(m)
        if entry and entry[1](settings):
            dropped[m] = entry[0]
        else:
            keep.append(m)
    return keep, dropped


def blacklist(excl=None, extra_hosts=()):
    """BBOT -b entries: scan_exclusions networks plus attributed out-of-scope / third-party hosts and sub-domains."""
    out = []
    if excl is not None:
        for net in getattr(excl, "nets", []):
            out.append(str(net))
        for lo, hi in getattr(excl, "ranges", []):
            try:
                for net in ipaddress.summarize_address_range(ipaddress.ip_address(lo), ipaddress.ip_address(hi)):
                    out.append(str(net))
            except (ValueError, TypeError):
                continue
        out.extend(sorted(getattr(excl, "hosts", []) or []))
    out.extend(extra_hosts or [])
    clean = []
    for b in out:
        b = str(b).strip().lower()
        if b and b not in clean and not b.startswith("-"):
            clean.append(b)
    return clean


def attributed_out_hosts():
    try:
        return [r["host"] for r in db.rows(
            "SELECT host FROM subdomains WHERE attribution IN ('out-of-scope','third-party')")]
    except Exception:  # noqa: BLE001 - older DB without the attribution column
        return []


def build_cmd(seed, settings, allow_active, out_dir, name, black=()):
    """argv for one BBOT run. `allow_active` is the `bbot_active` setting: off means passive."""
    path = exe() or "bbot"
    presets = _names(settings.get("bbot_preset"), DEFAULT_PRESET) or [DEFAULT_PRESET]
    curated = CURATED_PROFILE in presets
    presets = [p for p in presets if p != CURATED_PROFILE]
    cmd = [path, "-t", seed]
    if presets:
        cmd += ["-p", *presets]
    cmd += ["-y", "--json", "--no-color", "-n", name, "-o", out_dir, "-om", "json"]
    mods = list(extra_modules(settings, allow_active)[0]) if curated else []
    mods = list(dict.fromkeys(mods + _names(settings.get("bbot_modules"))))
    # never anything that makes a target call back to an out-of-band server (interact.sh / OAST): those modules are
    # deleted from the install (egress.clean_bbot), and never asked for here whatever bbot_modules says
    mods = [m for m in mods if m not in egress.BBOT_REMOVED]
    if mods:
        cmd += ["-m", *mods]
    # deps.behavior=disable: BBOT must not download or install anything while a scan runs
    cmd += ["-c", "interactsh_disable=true", "deps.behavior=disable"]
    excl_mods = list(dict.fromkeys(_names(settings.get("bbot_exclude_modules"))))
    # BBOT exits without scanning when told to exclude a module it does not have, so the deleted ones are not named
    excl_mods = [m for m in excl_mods if m not in egress.BBOT_REMOVED]
    excl_flags = []
    if curated:
        # the curated profile never runs what BBOT itself marks invasive (fuzzing, password guessing) or loud
        # (brute force, port scans) — whatever else is enabled beside it
        excl_flags += ["invasive", "loud"]
    if not allow_active:
        # passive only: keep just the modules BBOT itself flags passive, and drop anything flagged active
        cmd += ["-rf", "passive"]
        excl_flags.append("active")
        excl_mods = [m for m in dict.fromkeys(excl_mods + ["dnsbrute", "dnsbrute_mutations", "portscan"])]
    if excl_flags:
        cmd += ["-ef", *excl_flags]   # one flag, several values: a second -ef would replace the first
    if excl_mods:
        cmd += ["-em", *excl_mods]
    if black:
        cmd += ["-b", *black]
    return cmd


# ------------------------------------------------------------------ parsing (pure: no DB, no subprocess)
def _load(lines):
    for ln in lines:
        ln = (ln or "").strip()
        if not ln or not ln.startswith("{"):
            continue
        try:
            yield json.loads(ln)
        except ValueError:
            continue


def _ip(v):
    try:
        return str(ipaddress.ip_address(str(v).strip("[]")))
    except ValueError:
        return None


def _host_of(e):
    h = e.get("host")
    if not h:
        dj = e.get("data_json") if isinstance(e.get("data_json"), dict) else {}
        h = dj.get("host") or ""
        if not h and isinstance(e.get("data"), str):
            h = urlsplit(e["data"] if "://" in e["data"] else "//" + e["data"]).hostname or ""
    return str(h or "").strip().lower().rstrip(".")


def _url_parts(url):
    try:
        u = urlsplit(url)
        scheme = (u.scheme or "http").lower()
        port = u.port or (443 if scheme == "https" else 80)
        return scheme, port, (u.hostname or "").lower()
    except ValueError:
        return None, None, None


def _sev(v):
    return _SEV.get(str(v or "").strip().lower(), "unknown")


def _slug(text):
    s = re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")
    return s[:60] or "finding"


def parse_events(lines):
    """Parse BBOT `--json` output (one event per line) into Aether-shaped intelligence. Pure function.

    Returns a dict:
      subdomains: {host: {"ips": [...], "modules": [...]}}       DNS_NAME (in scope)
      dns:        [{"host","type","value"}]                       dns_children of in-scope DNS_NAMEs
      ips:        {ip: {"hosts": [...], "asn": "", "asn_holder": ""}}  IP_ADDRESS + resolved addresses
      ports:      {(host_or_ip, port): {"token", "service", "modules"}}   OPEN_TCP_PORT / PROTOCOL
      web:        {(host_or_ip, port): {...}}                     URL / HTTP_RESPONSE (+TECHNOLOGY)
      tech:       [{"host","port","technology","token","module"}]  TECHNOLOGY
      vulns:      [{"host","port","vuln_id","name","severity","cvss","token","module","info"}]  FINDING / VULNERABILITY
      emails:     {email: module}                                 EMAIL_ADDRESS
      events:     [compact in-scope event rows for bbot_events]
      counts:     {type: n}, out_of_scope: n, unverified_urls: n, modules: set
    """
    res = {"subdomains": {}, "dns": [], "ips": {}, "ports": {}, "web": {}, "tech": [], "vulns": [], "emails": {},
           "events": [], "counts": {}, "out_of_scope": 0, "unverified_urls": 0, "modules": set(), "scan": {}}
    host_ips = {}   # host -> [ips], from any event's resolved_hosts / dns_children

    def note_ips(host, ips):
        if not host:
            return
        cur = host_ips.setdefault(host, [])
        for ip in ips or []:
            ip = _ip(ip)
            if ip and ip not in cur:
                cur.append(ip)

    def keep(e, token, host="", data=None, detail=None, etype=None):
        d = data if data is not None else (e.get("data") if isinstance(e.get("data"), str) else json.dumps(e.get("data_json") or {}, sort_keys=True))
        res["events"].append({"type": etype or e.get("type"), "data": str(d)[:1000], "host": host, "module": e.get("module") or "",
                              "evidence": evidence.classify(token), "tags": ",".join(e.get("tags") or [])[:500],
                              "detail": json.dumps(detail or {}, default=str)[:4000]})

    for e in _load(lines):
        et = str(e.get("type") or "")
        if et == "SCAN":
            dj = e.get("data_json") or {}
            res["scan"] = {"id": dj.get("id"), "name": dj.get("name"), "status": dj.get("status")}
            continue
        mod = str(e.get("module") or "").lower()
        token = evidence.bbot_token(mod)
        dist = e.get("scope_distance")
        host = _host_of(e)
        dj = e.get("data_json") if isinstance(e.get("data_json"), dict) else {}
        # ASN events sit one hop out (they describe the address, they are not the asset): use them to label an IP
        if et == "ASN":
            m = _ASN_CTX_RE.search(str(e.get("discovery_context") or ""))
            asn = str(dj.get("asn") or (m.group(2) if m else "") or "")
            ip = _ip(m.group(1)) if m else None
            if ip and asn:
                rec = res["ips"].setdefault(ip, {"hosts": [], "asn": "", "asn_holder": ""})
                rec["asn"] = f"AS{asn}"
                rec["asn_holder"] = (m.group(3) or "") if m else ""
            res["counts"][et] = res["counts"].get(et, 0) + 1
            keep(e, token, ip or "", data=f"AS{asn}", detail={"ip": ip, "holder": (m.group(3) if m else "")})
            continue
        if et == "DNS_NAME" and dist and mod in SISTER_MODULES and "affiliate" in (e.get("tags") or []):
            name = str(e.get("data") or host).strip().lower().rstrip(".")
            if _HOST_RE.match(name):
                res["counts"]["SISTER_DOMAIN"] = res["counts"].get("SISTER_DOMAIN", 0) + 1
                keep(e, token, name, data=name, etype="SISTER_DOMAIN")
            continue
        if dist is None or int(dist) > 0:
            res["out_of_scope"] += 1
            continue
        res["counts"][et] = res["counts"].get(et, 0) + 1
        if mod:
            res["modules"].add(mod)
        resolved = [x for x in (e.get("resolved_hosts") or []) if _ip(x)]
        note_ips(host, resolved)

        if et == "DNS_NAME":
            name = str(e.get("data") or host).strip().lower().rstrip(".")
            if not _HOST_RE.match(name):
                continue
            kids = e.get("dns_children") or {}
            ips = [x for x in (kids.get("A") or []) + (kids.get("AAAA") or [])] + resolved
            note_ips(name, ips)
            sd = res["subdomains"].setdefault(name, {"ips": [], "modules": []})
            for ip in host_ips.get(name, []):
                if ip not in sd["ips"]:
                    sd["ips"].append(ip)
            if mod and mod not in sd["modules"]:
                sd["modules"].append(mod)
            for rtype, vals in kids.items():
                for v in vals or []:
                    row = {"host": name, "type": str(rtype).upper(), "value": str(v).rstrip(".")}
                    if row not in res["dns"]:
                        res["dns"].append(row)
            keep(e, token, name, data=name, detail={"ips": sd["ips"], "tags": e.get("tags") or []})
        elif et == "IP_ADDRESS":
            ip = _ip(e.get("data"))
            if ip:
                res["ips"].setdefault(ip, {"hosts": [], "asn": "", "asn_holder": ""})
                keep(e, token, ip, data=ip)
        elif et == "OPEN_TCP_PORT":
            port = e.get("port")
            if port is None and isinstance(e.get("data"), str) and ":" in e["data"]:
                try:
                    port = int(e["data"].rsplit(":", 1)[1])
                except ValueError:
                    port = None
            if not port:
                continue
            key = (host, int(port))
            p = res["ports"].setdefault(key, {"tokens": [], "service": "", "modules": []})
            if token not in p["tokens"]:
                p["tokens"].append(token)
            if mod and mod not in p["modules"]:
                p["modules"].append(mod)
            keep(e, token, host, detail={"port": int(port), "ips": host_ips.get(host, [])})
        elif et == "PROTOCOL":   # fingerprintx: the service behind an open port
            port = dj.get("port") or e.get("port")
            if port:
                key = (host, int(port))
                p = res["ports"].setdefault(key, {"tokens": [], "service": "", "modules": []})
                p["service"] = str(dj.get("protocol") or "").lower()
                if token not in p["tokens"]:
                    p["tokens"].append(token)
                keep(e, token, host, detail=dj)
        elif et in ("URL", "HTTP_RESPONSE"):
            # BBOT carries the URL in `data` for some modules and only in data_json for others; `_url_parts("")`
            # still answers with a scheme, so without this guard a URL-less event became a service on port 80
            # whose stored data was the literal string "None".
            url = str(e.get("data") or dj.get("url") or "").strip()
            scheme, port, uhost = _url_parts(url)
            if not url or not uhost:
                continue
            h = uhost or host
            w = res["web"].setdefault((h, port), {"scheme": scheme, "url": url, "status": None, "title": "", "server": "",
                                                  "tech": [], "cdn": "", "tokens": []})
            if token not in w["tokens"]:
                w["tokens"].append(token)
            for tg in e.get("tags") or []:
                if tg.startswith("status-") and tg[7:].isdigit():
                    w["status"] = int(tg[7:])
                elif tg.startswith("cdn-") or tg.startswith("cloud-"):
                    w["cdn"] = w["cdn"] or tg.split("-", 1)[1]
            if et == "HTTP_RESPONSE":
                if dj.get("status_code"):
                    w["status"] = int(dj["status_code"])
                w["title"] = str(dj.get("title") or w["title"])[:300]
                hdr = dj.get("header") or dj.get("header_dict") or {}
                if isinstance(hdr, dict):
                    srv = hdr.get("server") or hdr.get("Server") or ""
                    w["server"] = str(srv[0] if isinstance(srv, list) and srv else srv)[:200]
            keep(e, token, h, data=str(url))
        elif et == "URL_UNVERIFIED":
            res["unverified_urls"] += 1   # archived / scraped links nobody fetched: not a web service
        elif et == "TECHNOLOGY":
            tech = str(dj.get("technology") or "").strip()
            if tech:
                _s, tport, _h = _url_parts(str(dj["url"])) if dj.get("url") else (None, None, None)
                res["tech"].append({"host": host, "port": tport, "technology": tech, "token": token, "module": mod})
                keep(e, token, host, data=f"{host}|{tech}")
        elif et in ("FINDING", "VULNERABILITY"):
            name = str(dj.get("name") or "").strip()
            desc = str(dj.get("description") or "").strip()
            url = str(dj.get("url") or "")
            port = dj.get("port")
            if not port and url:
                _s, port, _h = _url_parts(url)
            sev = _sev(dj.get("severity")) if et == "VULNERABILITY" or dj.get("severity") else ("info" if et == "FINDING" else "unknown")
            cves = _CVE_RE.findall(desc)
            info = {"description": desc[:2000], "url": url, "module": mod, "bbot_type": et}
            if cves and ("possible vulnerabilities" in name.lower() or len(cves) > 3):
                # a database listing CVEs for a banner (shodan_idb): one claim per CVE, like InternetDB's
                # The bracketed severity is that CVE's own CVSS rating, not a measurement of this host — the database
                # never sent a packet here, it matched a banner string. InternetDB-sourced CVEs are stored `unknown`
                # for exactly this reason; a passive BBOT module must not hand the same claim a HIGH/CRITICAL label,
                # because that severity drives the risk score, the dashboards and the alert threshold. The real
                # rating stays in `info` for the analyst.
                passive_claim = token == "bbot"
                for cve, csev, score in cves[:MAX_CVES_PER_FINDING]:
                    res["vulns"].append({"host": host, "port": int(port or 0), "vuln_id": cve, "name": cve,
                                         "severity": "unknown" if passive_claim else (_sev(csev) if csev else "unknown"),
                                         "cvss": 0.0 if passive_claim else (float(score) if score else 0.0),
                                         "token": token, "module": mod,
                                         "category": "Known CVE (passive intel)" if passive_claim else "Vulnerability",
                                         "info": {**info, "description": f"{name}: {cve}",
                                                  **({"database_severity": _sev(csev), "database_cvss": float(score)}
                                                     if passive_claim and csev else {})}})
            else:
                vid = cves[0][0] if cves else f"bbot-{_slug(name or desc)}"
                res["vulns"].append({"host": host, "port": int(port or 0), "vuln_id": vid,
                                     "name": (name or desc)[:200], "severity": sev, "cvss": 0.0, "token": token,
                                     "module": mod, "category": "BBOT " + et.lower(), "info": info})
            keep(e, token, host, data=f"{host}|{name or desc[:200]}", detail={"severity": sev, "url": url})
        elif et == "EMAIL_ADDRESS":
            em = str(e.get("data") or "").strip().lower()
            if re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", em):
                res["emails"].setdefault(em, mod or "bbot")
                keep(e, token, em.split("@", 1)[1], data=em)
        else:
            # STORAGE_BUCKET, CODE_REPOSITORY, SOCIAL, AZURE_TENANT, MOBILE_APP, ORG_STUB, WAF, ... — no Aether
            # table of their own; kept verbatim (in scope only) so the analyst can see them.
            keep(e, token, host, detail=dj or {"data": e.get("data")})

    # resolve host -> IPs for everything keyed by host name
    for host, ips in host_ips.items():
        for ip in ips:
            rec = res["ips"].setdefault(ip, {"hosts": [], "asn": "", "asn_holder": ""})
            if host and host not in rec["hosts"] and not _ip(host):
                rec["hosts"].append(host)
    for name, sd in res["subdomains"].items():
        for ip in host_ips.get(name, []):
            if ip not in sd["ips"]:
                sd["ips"].append(ip)
    res["host_ips"] = host_ips
    return res


def _ips_for(host, parsed):
    ip = _ip(host)
    if ip:
        return [ip]
    return list(parsed.get("host_ips", {}).get(host, []))


def to_records(parsed, in_seed, excluded=lambda ip: False):
    """Per-IP pipeline records ({ports, vulns, web, hostname}) for addresses inside the seed only.
    `in_seed(ip)` -> bool decides scope; `excluded(ip)` drops scan_exclusions / attributed addresses.
    Returns (records, skipped_ips)."""
    recs, skipped = {}, set()

    def rec(ip, host):
        r = recs.setdefault(ip, {"ports": [], "vulns": [], "web": [], "hostname": ""})
        if host and not _ip(host) and not r["hostname"]:
            r["hostname"] = host
        return r

    def ok(ip):
        if not in_seed(ip) or excluded(ip):
            skipped.add(ip)
            return False
        return True

    for (host, port), p in parsed["ports"].items():
        for ip in _ips_for(host, parsed):
            if ok(ip):
                r = rec(ip, host)
                if not any(x["port"] == port for x in r["ports"]):
                    r["ports"].append({"port": port, "proto": "tcp", "service": p.get("service") or "",
                                       "product": "", "version": "", "source": "+".join(p["tokens"]) or "bbot"})
    for (host, port), w in parsed["web"].items():
        tech = sorted({t["technology"] for t in parsed["tech"]
                       if t["host"] == host and (t["port"] in (None, port))})
        for ip in _ips_for(host, parsed):
            if ok(ip):
                r = rec(ip, host)
                if not any(x["port"] == port for x in r["web"]):
                    r["web"].append({"port": port, "scheme": w["scheme"], "status": w["status"], "title": w["title"],
                                     "server": w["server"], "tech": tech, "cdn": w["cdn"],
                                     "source": "+".join(w["tokens"]) or "bbot_active"})
    for v in parsed["vulns"]:
        for ip in _ips_for(v["host"], parsed):
            if ok(ip):
                r = rec(ip, v["host"])
                if not any(x["vuln_id"] == v["vuln_id"] and x["port"] == v["port"] for x in r["vulns"]):
                    r["vulns"].append({"port": v["port"], "vuln_id": v["vuln_id"], "name": v["name"],
                                       "severity": v["severity"], "cvss": v["cvss"], "source": v["token"],
                                       "category": v.get("category", ""), "kev": 0, "epss": 0, "remediation": "",
                                       "info": v["info"]})
    return recs, skipped


# ------------------------------------------------------------------ storage of what has no pipeline record
def found_count(parsed):
    """How many different things a run found (the rows it leaves in bbot_events, however often it reported each)."""
    return len({(ev["type"], ev["data"]) for ev in parsed["events"]})


def store_events(target_id, scan_id, parsed):
    c = db.get_conn()
    ensure_schema(c)
    t = db.iso()
    own = not c.in_transaction   # one write transaction: a running BBOT is stored again every 30 s beside the scan
    if own:
        c.execute("BEGIN IMMEDIATE")
    try:
        for ev in parsed["events"]:
            c.execute("""INSERT INTO bbot_events(target_id, type, data, host, module, evidence, tags, detail, scan_id, first_seen, last_seen)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(target_id, type, data) DO UPDATE SET module=excluded.module, evidence=excluded.evidence,
                           tags=excluded.tags, detail=excluded.detail, scan_id=excluded.scan_id, last_seen=excluded.last_seen""",
                      (target_id, ev["type"], ev["data"], ev["host"], ev["module"], ev["evidence"], ev["tags"], ev["detail"],
                       scan_id, t, t))
    except BaseException:
        if own and c.in_transaction:
            c.execute("ROLLBACK")   # never keep the write lock after a failure
        raise
    c.commit()
    return found_count(parsed)


def store_identities(target_id, scan_id, emails):
    c = db.get_conn()
    t = db.iso()
    for em, mod in (emails or {}).items():
        c.execute("""INSERT INTO identities(target_id, value, type, source, context, scan_id, first_seen, last_seen)
                     VALUES (?,?,'Email address','BBOT',?,?,?,?)
                     ON CONFLICT(target_id, value, type, source) DO UPDATE SET last_seen=excluded.last_seen,
                       scan_id=excluded.scan_id, context=excluded.context""",
                  (target_id, em, f"bbot module: {mod}", scan_id, t, t))
    c.commit()
    return len(emails or {})


def store_asn(parsed, in_seed):
    """Label existing in-seed hosts with the ASN BBOT found, only where whois/RDAP has not already."""
    c = db.get_conn()
    n = 0
    for ip, rec in parsed["ips"].items():
        if rec.get("asn") and in_seed(ip):
            cur = c.execute("UPDATE hosts SET asn=?, asn_holder=? WHERE ip=? AND COALESCE(asn,'')=''",
                            (rec["asn"], rec.get("asn_holder") or "", ip))
            n += cur.rowcount or 0
    c.commit()
    return n


# ------------------------------------------------------------------ run one seed
def _read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    except OSError:
        return []


class _Partial(threading.Thread):
    """Hands what a running BBOT has written so far to `store(parsed)` every `every` seconds."""

    def __init__(self, path, store, every, cancel_event=None):
        super().__init__(daemon=True, name="bbot-partial")
        self.path, self.store, self.every, self.cancel, self.done = path, store, every, cancel_event, threading.Event()

    def run(self):
        size, wait = 0, self.every
        while not self.done.wait(wait):
            if self.cancel is not None and self.cancel.is_set():
                return   # a cancelled scan (or a deleted seed) gets no more rows
            t0 = time.monotonic()
            try:
                now = os.path.getsize(self.path)
                if now != size:
                    self.store(parse_events(_read_lines(self.path)))
                    size = now
            except OSError:
                pass   # nothing written yet
            except Exception as e:  # noqa: BLE001 - the final store writes everything again
                logging.getLogger("easm.bbot").warning("storing BBOT results while it runs failed: %s", e)
            wait = max(self.every, 10 * (time.monotonic() - t0))   # a very large output is not re-read back to back

    def stop(self):
        self.done.set()
        if self.is_alive():
            self.join()


def run_seed(seed, settings, allow_active, black=(), runner=None, cancel_event=None, timeout=None, on_partial=None,
             every=None):
    """Run BBOT on one seed. Returns (parsed, error_or_empty, budget_seconds, argv). `on_partial(parsed)` gets
    everything found so far every `every` seconds while it runs."""
    timeout = int(timeout or limit_seconds(settings))
    out_dir = tempfile.mkdtemp(prefix="aether-bbot-")
    name = "aether_" + re.sub(r"[^a-z0-9]+", "_", seed.lower())[:40] + "_" + str(int(time.time()))
    fpath = os.path.join(out_dir, name, "output.json")
    partial = None
    err, budget, stdout, stderr = "", 0, "", ""
    try:
        cmd = build_cmd(seed, settings, allow_active, out_dir, name, black)
        if on_partial is not None:
            partial = _Partial(fpath, on_partial, every or PARTIAL_SECONDS, cancel_event)
            partial.start()
        try:
            proc = runner(cmd, timeout, cancel_event) if runner else procutil.run_bounded(cmd, timeout, cancel_event=cancel_event)
            stdout, stderr = proc.stdout or "", proc.stderr or ""
            if proc.returncode != 0:
                tail = re.sub(r"\x1b\[[0-9;]*m", "", stderr).strip().splitlines()[-3:]
                err = f"bbot exited {proc.returncode}: {' | '.join(tail)[:300]}"
        except subprocess.TimeoutExpired as e:
            budget = timeout
            err = f"bbot reached its {limit_text(timeout)} limit"
            stdout = e.output if isinstance(e.output, str) else ""
        finally:
            if partial is not None:
                partial.stop()
        # the json output module writes as it goes, so a run stopped at its limit still yields what it found
        lines = stdout.splitlines()
        file_lines = _read_lines(fpath)
        if len(file_lines) > len(lines):
            lines = file_lines
        if not os.path.isfile(fpath) and not err:
            # it leaves with exit code 0 when it rejects its arguments: no output file means it never scanned
            said = re.sub(r"\x1b\[[0-9;]*m", "", stderr)
            why = next((ln.strip() for ln in said.splitlines() if ln.startswith("[ERR")), "")
            if why or not any(ln.lstrip().startswith("{") for ln in lines):
                err = f"bbot did not run: {why or 'it wrote no output'}"[:300]
        return parse_events(lines), err, budget, cmd
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def _run_start(scan_id, tid, seed, limit_s):
    c = db.get_conn()
    rid = c.execute("INSERT INTO bbot_runs(scan_id, target_id, seed, status, limit_s, started_at) VALUES (?,?,?,'running',?,?)",
                    (scan_id, tid, seed, limit_s, db.iso())).lastrowid
    c.commit()
    return rid


def _run_end(rid, status, found=None, note=""):
    c = db.get_conn()
    c.execute("UPDATE bbot_runs SET status=?, found=COALESCE(?, found), note=?, finished_at=? WHERE id=?",
              (status, found, str(note)[:300], db.iso(), rid))
    c.commit()


def _known_ips(tid, hosts):
    """{host: [ips]} already stored: BBOT often reports a name without its addresses, which must not blank them."""
    out = {}
    for i in range(0, len(hosts), 500):
        ch = hosts[i:i + 500]
        for r in db.rows(f"SELECT host, ips FROM subdomains WHERE target_id=? AND host IN ({','.join('?' * len(ch))})", [tid] + ch):
            out[r["host"]] = [x for x in str(r["ips"] or "").split(",") if x]
    return out


def _store_names(tid, seed, scan_id, parsed, store_subdomains, store_dns):
    """Sub-domains and DNS records (intelligence for the seed). An upsert, so storing the same run again adds nothing."""
    found = [{"host": h, "ips": sd["ips"], "source": "bbot"} for h, sd in parsed["subdomains"].items() if h != seed]
    bare = [f["host"] for f in found if not f["ips"]]
    known = _known_ips(tid, bare) if bare else {}
    for f in found:
        f["ips"] = f["ips"] or known.get(f["host"], [])
    if found:
        store_subdomains(tid, found, scan_id)
    if store_dns and parsed["dns"]:
        store_dns(tid, parsed["dns"])
    return len(found)


def pipeline_step(by_target, settings, excl, scan_id, tgt_of, merge_into, apply_ip, store_subdomains,
                  store_dns=None, phase=lambda m: None, runner=None, cancel_event=None, checkpoint=lambda: None):
    """The scanner's hook: run BBOT for each eligible seed and land its events.
    Returns (notes, ran_tokens, errors): `errors` are failed runs, which make the scan DEGRADED."""
    notes, ran, errors = [], set(), []
    path = exe()
    if not path:
        return [], ran, ["BBOT is on, but this scanner has no BBOT without callback code — skipped"]
    ensure_schema()
    black = blacklist(excl, attributed_out_hosts())
    settings = safe_settings(settings)   # on every path, a scan without a profile included
    want_active = settings["bbot_active"] == "1"
    totals = {"subdomains": 0, "ports": 0, "vulns": 0, "web": 0, "emails": 0, "events": 0, "skipped": 0}
    dropped = {}
    for tid, (t, _ips) in by_target.items():
        checkpoint()
        seed, why = eligible(t)
        if not seed:
            notes.append(f"BBOT skipped {why}")
            continue
        allow_active = want_active
        kept, drop = extra_modules(settings, allow_active)
        dropped.update(drop)
        if not kept and not _names(settings.get("bbot_modules")):
            notes.append(f"BBOT skipped {seed}: every curated module is already covered by another engine")
            continue
        phase(f"bbot · {seed} · {'active+passive' if allow_active else 'passive'}")
        rid = _run_start(scan_id, tid, seed, limit_seconds(settings))

        def partial(parsed, _tid=tid, _seed=seed, _rid=rid):
            n = store_events(_tid, scan_id, parsed)
            store_identities(_tid, scan_id, parsed["emails"])
            _store_names(_tid, _seed, scan_id, parsed, store_subdomains, store_dns)
            c = db.get_conn()
            c.execute("UPDATE bbot_runs SET found=? WHERE id=?", (n, _rid))
            c.commit()

        try:
            parsed, err, budget, _cmd = run_seed(seed, settings, allow_active, black, runner=runner,
                                                 cancel_event=cancel_event, on_partial=partial)
        except BaseException as e:   # a cancelled scan: what was stored while it ran stays
            stopped = cancel_event is not None and cancel_event.is_set()
            _run_end(rid, "stopped" if stopped else "failed", note="" if stopped else str(e))
            raise
        n_found = found_count(parsed)
        if err and budget:
            # reaching the time limit is not a failure: BBOT writes each result as it is found, so the run is a
            # partial success, and one slow source must not make every scan read as DEGRADED
            notes.append(f"BBOT reached its {limit_text(budget)} limit on {seed}; kept {n_found} result{'' if n_found == 1 else 's'}")
            ran.add("bbot")
            if allow_active:
                ran |= {"bbot_active"}
        elif err:
            errors.append(f"BBOT {seed}: {err}")
            c = db.get_conn()
            c.execute("""INSERT INTO scan_engine_failures(scan_id,target_id,ip,engine,error,status,created_at,updated_at)
                         VALUES (?,?,?,?,?,'failed',?,?) ON CONFLICT(scan_id,ip,engine) DO UPDATE SET error=excluded.error,
                         status='failed',updated_at=excluded.updated_at""",
                      (scan_id, tid, seed, "bbot", err[:300], db.iso(), db.iso()))
            c.commit()
        else:
            ran.add("bbot")
            if allow_active:
                ran |= {"bbot_active", "bbot_portscan"}

        def in_seed(ip, _tid=tid):
            return tgt_of(ip) == _tid
        totals["subdomains"] += _store_names(tid, seed, scan_id, parsed, store_subdomains, store_dns)
        recs, skipped = to_records(parsed, in_seed, excluded=excl.excluded if excl is not None else (lambda ip: False))
        for ip, r in recs.items():
            merge_into(ip, r)
            apply_ip(ip, partial=True)
        store_asn(parsed, in_seed)
        totals["ports"] += sum(len(r["ports"]) for r in recs.values())
        totals["vulns"] += sum(len(r["vulns"]) for r in recs.values())
        totals["web"] += sum(len(r["web"]) for r in recs.values())
        totals["emails"] += store_identities(tid, scan_id, parsed["emails"])
        totals["events"] += store_events(tid, scan_id, parsed)
        totals["skipped"] += len(skipped)
        _run_end(rid, "limit" if budget else "failed" if err else "done", n_found, "" if budget else err)
    notes.append("BBOT: " + ", ".join(f"{v} {k}" for k, v in totals.items() if v) if any(totals.values())
                 else "BBOT: no in-scope events")
    if dropped:
        notes.append("BBOT modules not run, already covered: " +
                     ", ".join(f"{m} ({dropped[m]})" for m in sorted(dropped)))
    return notes, ran, errors


# ------------------------------------------------------------------ why the Recon / Identities pages show what they show
_INSTALLED = {"at": 0.0, "ok": False}


def _installed():
    if time.monotonic() - _INSTALLED["at"] > 60 or not _INSTALLED["at"]:   # exe() reads the whole package
        _INSTALLED.update(at=time.monotonic(), ok=bool(exe()))
    return _INSTALLED["ok"]


def page_state():
    """The facts behind an empty (or still filling) Recon intelligence / Identities page, read from the seeds, the
    profiles, bbot_runs and the scans. `code` is the one reason Recon intelligence gives:
    no_seed | only_ip | running | off | remote | not_installed | failed | not_run | nothing | found."""
    from . import policy, scanner   # lazy: both import this package's db layer first
    ensure_schema()
    seeds = db.rows("SELECT id, label, value, scan_profile FROM targets WHERE enabled=1")
    domains = [t for t in seeds if eligible(t)[0]]
    on, prof = False, None
    cadences = ["ondemand"] + (["weekly"] if db.get_settings().get("weekly_scan_enabled") == "1" else [])
    steps = {}
    for cad in cadences:
        for p in policy.run_plan(domains, "seed", cadence=cad):
            key = (cad, p["profile"] if p["profile_source"] == "seed" else None)
            if key not in steps:
                steps[key] = policy.for_run(*key)
                if prof is None:
                    # a built-in key only describes steps set before profiles existed: Scan Policies has no such tile
                    saved = p["profile"] not in policy.PROFILES and bool(policy.get_profile(p["profile"]))
                    prof = {"key": p["profile"] if saved else "", "name": p["profile_name"] if saved else ""}
            on = on or bool(steps[key].get("bbot"))
    live = db.one("""SELECT r.seed, r.started_at, r.found, r.limit_s FROM bbot_runs r JOIN scans s ON s.id=r.scan_id
                     WHERE r.status='running' AND s.status='running' ORDER BY r.id DESC LIMIT 1""")
    last = db.one("SELECT seed, status, limit_s, found, note, started_at, finished_at FROM bbot_runs WHERE status<>'running' ORDER BY id DESC LIMIT 1")
    scan = db.one("SELECT started_at, scope FROM scans WHERE status='running' ORDER BY id DESC LIMIT 1")
    done = db.one("SELECT finished_at, scope FROM scans WHERE status='ok' ORDER BY id DESC LIMIT 1")
    remote = scanner.remote_only()
    if live:
        code = "running"
    elif not seeds:
        code = "no_seed"
    elif not domains:
        code = "only_ip"
    elif not on:
        code = "off"
    elif remote:
        code = "remote"
    elif not _installed():
        code = "not_installed"
    elif not last or last["status"] == "stopped":
        code = "not_run"
    elif last["status"] == "failed":
        code = "failed"
    else:
        code = "found" if last["found"] else "nothing"
    return {"code": code, "seeds": len(seeds), "domains": len(domains), "domain": domains[0]["value"] if domains else "",
            "bbot_on": on, "profile": prof or {"key": "", "name": ""}, "run": live, "last_run": last, "scan": scan, "last_scan": done}
