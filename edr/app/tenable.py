"""Tenable integration: scans, scan results, assets and findings pulled from the Tenable API, joined to the console.

Three platforms (setting tenable_platform):
  sc      Tenable Security Center (on-prem, formerly Tenable.sc). REST under /rest/..., header
          `x-apikey: accesskey=<a>; secretkey=<s>`. Scan results: GET /rest/scanResult; findings of one result:
          POST /rest/analysis (tool vulndetails, sourceType individual, scanID=<result id>); assets: POST /rest/analysis
          (tool sumip, sourceType cumulative).
  io      Tenable Vulnerability Management (cloud, formerly Tenable.io). Header `X-ApiKeys: accessKey=<a>;secretKey=<s>`.
          Scans: GET /scans, GET /scans/{id}/history, GET /scans/{id}?history_id=; findings of one result: the vulns export
          (POST /vulns/export filtered on scan_uuid, then /status and /chunks/{n}); assets: the assets export.
  nessus  Nessus Manager / Professional. Header `X-ApiKeys`. Scans: GET /scans, GET /scans/{id} (history); findings: the
          .nessus export of one history entry (POST /scans/{id}/export?history_id=, /status, /download), with a per-host
          summary as fallback. Nessus has no asset inventory: assets are the hosts of the scan results pulled.

What a pull does (manual "Sync now" or every tenable_sync_minutes, default 60):
  connect   check the keys (and read the version)
  scans     list scan results; results that finished since the last pull are NEW
  import    each new completed result: its findings are kept as the Tenable view of each host (latest result wins) and
            imported into the VA pipeline (app/vulns.py) exactly like an uploaded scan of that LOB: a VA scan job named
            "Tenable API · <scan name>", new / still open / reopened / fixed against the previous scan of the same LOB
  assets    the Tenable asset list (sc, io), matched to the LOB inventories by IP, then by host name
  match     inventory coverage: which inventory assets Tenable scanned, when last, and which it never scanned
The first pull imports only the latest completed result of each scan (tenable_first_pull); older results stay listed
as history. Paths and page sizes have defaults that match the vendor docs at the time of writing; check them against
your version and override in tenable_paths (JSON {"name": "/path"}) when needed. Fields are mapped leniently by alias.
Sample-data mode (DEMO=1) simulates a Security Center with seven scan results (two finished since the last pull)."""
import hashlib
import io as _io
import json
import random
import re
import threading
import time
import uuid as _uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

import requests
from fastapi import APIRouter, Body, HTTPException, Request

from . import config, db, vulns
from .params import int_param

router = APIRouter()
ISO = "%Y-%m-%dT%H:%M:%SZ"
PLATFORMS = {"sc": "Tenable Security Center", "io": "Tenable Vulnerability Management", "nessus": "Nessus Manager"}
SOURCE = "Tenable API"

SETTINGS = {
    "tenable_platform": "sc",          # sc | io | nessus
    "tenable_ca_path": "",             # CA bundle (PEM) for an internal CA; used when verify is on
    "tenable_sync_minutes": "60",      # scheduled pull; 0 = manual only
    "tenable_lob_mode": "auto",        # auto: each IP into the LOB(s) whose inventory has it | fixed: all into tenable_lob_id
    "tenable_lob_id": "0",             # fixed mode: the LOB; auto mode: LOB for IPs no inventory has (0 = not imported to VA)
    "tenable_import_va": "1",          # import new scan results into Vulnerabilities (VA jobs)
    "tenable_first_pull": "latest",    # first pull: latest result of each scan | none (only later results) | all
    "tenable_lookback_days": "30",     # scan results looked at on each pull
    "tenable_history_per_scan": "5",   # io / nessus: history entries read per scan
    "tenable_page_size": "1000",       # sc analysis page size
    "tenable_stale_days": "30",        # "not scanned in N days"
    "tenable_paths": "{}",             # path overrides, see PATHS
    "tenable_state": "{}",             # last test / pull (internal)
    "tenable_demo_t0": "",             # sample data: the moment the simulated history ends (internal)
}
# the settings table only accepts known keys: register ours (config.py keeps the connection keys)
for _k, _v in SETTINGS.items():
    config.DEFAULT_SETTINGS.setdefault(_k, _v)

PATHS = {
    "sc": {"user": "/rest/currentUser", "system": "/rest/system", "results": "/rest/scanResult", "scans": "/rest/scan",
           "analysis": "/rest/analysis"},
    "io": {"properties": "/server/properties", "session": "/session", "scans": "/scans", "scan": "/scans/{id}",
           "history": "/scans/{id}/history", "vulns_export": "/vulns/export", "assets_export": "/assets/export"},
    "nessus": {"properties": "/server/properties", "session": "/session", "scans": "/scans", "scan": "/scans/{id}",
               "export": "/scans/{id}/export", "export_status": "/scans/{id}/export/{file}/status",
               "export_download": "/scans/{id}/export/{file}/download", "host": "/scans/{id}/hosts/{host}"},
}

STATUS = {"running": False, "started_at": None, "finished_at": None, "steps": [], "error": None, "message": None, "progress": None,
          "log": []}
_LOCK = threading.Lock()


def now():
    return datetime.now(timezone.utc)


def iso(d):
    return d.strftime(ISO)


# ------------------------------------------------------------------ schema
@db.schema_once
def ensure(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS tenable_scans (result_key TEXT PRIMARY KEY, platform TEXT, scan_id TEXT, result_id TEXT, uuid TEXT,
        name TEXT, policy TEXT, scanner TEXT, targets TEXT, status TEXT, started_at TEXT, finished_at TEXT, host_count INTEGER,
        crit INTEGER, high INTEGER, med INTEGER, low INTEGER, info INTEGER, owner TEXT, repository TEXT,
        first_seen_at TEXT, imported INTEGER DEFAULT 0, imported_at TEXT, import_note TEXT, va_jobs TEXT, findings INTEGER,
        new_findings INTEGER, raw TEXT, updated_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_tsc_fin ON tenable_scans(finished_at);
    CREATE TABLE IF NOT EXISTS tenable_scan_hosts (result_key TEXT, ip TEXT, hostname TEXT, scanned_at TEXT,
        crit INTEGER, high INTEGER, med INTEGER, low INTEGER, info INTEGER, PRIMARY KEY (result_key, ip));
    CREATE INDEX IF NOT EXISTS ix_tsh_ip ON tenable_scan_hosts(ip, scanned_at);
    CREATE TABLE IF NOT EXISTS tenable_assets (asset_key TEXT PRIMARY KEY, uuid TEXT, ip TEXT, ip_num INTEGER, ips TEXT,
        hostname TEXT, hostname_norm TEXT, fqdn TEXT, netbios TEXT, os TEXT, mac TEXT, first_seen TEXT, last_seen TEXT,
        last_auth_scan TEXT, last_scan_at TEXT, last_scan_name TEXT, last_scan_key TEXT, exposure_score REAL, acr REAL,
        crit INTEGER DEFAULT 0, high INTEGER DEFAULT 0, med INTEGER DEFAULT 0, low INTEGER DEFAULT 0, repository TEXT,
        in_inventory INTEGER DEFAULT 0, inv_lob TEXT, inv_lob_id INTEGER, inv_node TEXT, matched_by TEXT, updated_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_tas_hn ON tenable_assets(hostname_norm);
    CREATE INDEX IF NOT EXISTS ix_tas_ip ON tenable_assets(ip_num);
    CREATE TABLE IF NOT EXISTS tenable_asset_ips (asset_key TEXT, ip TEXT, PRIMARY KEY (asset_key, ip));
    CREATE INDEX IF NOT EXISTS ix_tai_ip ON tenable_asset_ips(ip);
    CREATE TABLE IF NOT EXISTS tenable_findings (ip TEXT, plugin_id TEXT, port TEXT, protocol TEXT, name TEXT, severity TEXT,
        sev_rank INTEGER, cve TEXT, exploit TEXT, vpr REAL, cvss REAL, first_seen TEXT, last_seen TEXT, result_key TEXT,
        hostname TEXT, PRIMARY KEY (ip, plugin_id, port, protocol));
    CREATE INDEX IF NOT EXISTS ix_tf_rank ON tenable_findings(ip, sev_rank);
    CREATE TABLE IF NOT EXISTS tenable_ip_last (ip TEXT PRIMARY KEY, last_scan_at TEXT, result_key TEXT, scan_name TEXT, scans INTEGER);
    CREATE TABLE IF NOT EXISTS tenable_inv_cov (lob_id INTEGER, item_key TEXT, ip TEXT, ip_num INTEGER, node_name TEXT, msp TEXT,
        node_type TEXT, live TEXT, last_scan_at TEXT, result_key TEXT, scan_name TEXT, matched_by TEXT, PRIMARY KEY (lob_id, item_key));
    CREATE INDEX IF NOT EXISTS ix_tic_last ON tenable_inv_cov(last_scan_at);
    CREATE TABLE IF NOT EXISTS tenable_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT, finished_at TEXT, status TEXT,
        trigger TEXT, new_results INTEGER, imported INTEGER, assets INTEGER, message TEXT, steps TEXT, log TEXT);
    """)


# ------------------------------------------------------------------ settings
def cfg(s=None):
    s = s or db.get_settings()
    paths = dict(PATHS.get(s.get("tenable_platform") or "sc", PATHS["sc"]))
    paths.update({k: v for k, v in (db.jloads(s.get("tenable_paths"), {}) or {}).items() if isinstance(v, str) and v.startswith("/")})

    def num(k, d, lo=0, hi=10 ** 6):
        try:
            return max(lo, min(hi, int(str(s.get(k) or d).strip())))
        except ValueError:
            return d
    platform = s.get("tenable_platform") or "sc"
    return {"platform": platform if platform in PLATFORMS else "sc", "url": (s.get("tenable_url") or "").strip().rstrip("/"),
            "access_key": s.get("tenable_access_key") or "", "secret_key": s.get("tenable_secret_key") or "",
            "verify": (s.get("tenable_verify_ssl") or "1") != "0", "ca_path": (s.get("tenable_ca_path") or "").strip(),
            "minutes": num("tenable_sync_minutes", 60, 0, 7 * 1440), "lob_mode": s.get("tenable_lob_mode") or "auto",
            "lob_id": num("tenable_lob_id", 0), "import_va": (s.get("tenable_import_va") or "1") != "0",
            "first_pull": s.get("tenable_first_pull") or "latest", "lookback_days": num("tenable_lookback_days", 30, 1, 3650),
            "history": num("tenable_history_per_scan", 5, 1, 100), "page_size": num("tenable_page_size", 1000, 50, 10000),
            "stale_days": num("tenable_stale_days", 30, 1, 3650), "paths": paths,
            "state": db.jloads(s.get("tenable_state"), {}) or {}}


def configured(c=None):
    k = c or cfg()
    return bool(k["url"] and k["access_key"] and k["secret_key"])


def _save(vals):
    with db.get_conn() as c:
        c.executemany("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", [(k, str(v)) for k, v in vals.items()])


def _state(**upd):
    with _LOCK:
        cur = db.jloads(db.get_settings().get("tenable_state"), {}) or {}
        cur.update(upd)
        _save({"tenable_state": json.dumps(cur)})
        return cur


def status_brief():
    """For the Connectors page (connectorhub): configured / connected from the last test or pull, never a live call."""
    k = cfg()
    st = k["state"]
    demo = config.DEMO
    last_ok = st.get("pull_ok") if st.get("pull_at") else st.get("test_ok")
    connected = demo or bool(configured(k) and last_ok)
    if demo:
        detail = "Sample data"
    elif not configured(k):
        detail = "Not configured"
    elif st.get("pull_at"):
        detail = ("Last pull " if st.get("pull_ok") else "Last pull failed ") + st["pull_at"][:16].replace("T", " ")
    elif st.get("test_at"):
        detail = "Test passed" if st.get("test_ok") else "Test failed"
    else:
        detail = "Configured, not tested"
    return {"configured": configured(k) or demo, "connected": connected, "detail": detail, "platform": k["platform"],
            "platform_label": PLATFORMS[k["platform"]], "url": k["url"], "verify_ssl": k["verify"],
            "access_key_set": bool(k["access_key"]), "secret_key_set": bool(k["secret_key"]), "last_pull": st.get("pull_at"),
            "last_pull_ok": st.get("pull_ok"), "last_test": st.get("test_at"), "last_test_ok": st.get("test_ok"),
            "error": st.get("error"), "demo": demo}


# ------------------------------------------------------------------ lenient field helpers
def g(d, *paths, default=None):
    """First non-empty value of several dotted paths ('severity.name', 'plugin.id')."""
    for p in paths:
        cur = d
        for part in p.split("."):
            if isinstance(cur, dict):
                cur = cur.get(part)
            else:
                cur = None
                break
        if cur not in (None, "", [], {}):
            return cur
    return default


def ts(v):
    """Epoch seconds / milliseconds (number or digit string) or a date string -> ISO UTC; '' when unknown or 0."""
    if v in (None, "", 0, "0", -1, "-1"):
        return ""
    if isinstance(v, (int, float)) or (isinstance(v, str) and re.fullmatch(r"\d{9,13}(\.\d+)?", v.strip())):
        n = float(v)
        if n > 1e12:
            n /= 1000
        if n <= 0:
            return ""
        return iso(datetime.fromtimestamp(n, tz=timezone.utc))
    s = str(v).strip()
    s = re.sub(r"\.\d+(Z|[+-]\d\d:?\d\d)?$", lambda m: m.group(1) or "", s)
    s = re.sub(r"[+-]00:?00$", "Z", s)
    return db.parse_ts(s) or ""


def first(v):
    if isinstance(v, list):
        return v[0] if v else ""
    return v or ""


def as_list(v):
    if v in (None, ""):
        return []
    if isinstance(v, list):
        out = []
        for x in v:
            out += as_list(x)
        return out
    if isinstance(v, dict):
        return [str(g(v, "value", "name", "id", default="") or "")]
    return [x for x in re.split(r"[\s,;]+", str(v)) if x]


def sev(v):
    if isinstance(v, dict):
        v = g(v, "name", "id", default="")
    return vulns.norm_severity(v)


def exploit_text(v):
    s = str(v or "").strip().lower()
    if s in ("yes", "true", "1", "exploits are available"):
        return "Exploits are available"
    if s in ("no", "false", "0", ""):
        return "No known exploits are available" if s else ""
    return str(v)


def fnum(v):
    try:
        x = float(v)
        return x if x == x else None
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ HTTP
class TenableError(Exception):
    pass


class Http:
    """requests.Session with timeouts, the platform's auth header, verify / CA bundle, and retries on 429 / 5xx
    (Retry-After honoured)."""
    RETRIES = 5

    def __init__(self, k, sleep=time.sleep):
        self.k = k
        self.base = k["url"]
        self.sleep = sleep
        self.s = requests.Session()
        self.s.verify = (k["ca_path"] or True) if k["verify"] else False
        ak, sk = k["access_key"], k["secret_key"]
        if k["platform"] == "sc":
            self.s.headers["x-apikey"] = f"accesskey={ak}; secretkey={sk}"
        else:
            self.s.headers["X-ApiKeys"] = f"accessKey={ak};secretKey={sk}"
        self.s.headers["Accept"] = "application/json"
        self.calls = 0

    def req(self, method, path, timeout=60, **kw):
        url = path if path.startswith("http") else self.base + path
        last = None
        for attempt in range(self.RETRIES):
            self.calls += 1
            try:
                r = self.s.request(method, url, timeout=timeout, **kw)
            except requests.exceptions.SSLError as e:
                raise TenableError(f"TLS certificate check failed ({str(e)[:160]}). Add the CA bundle path, or turn verify off") from e
            except requests.exceptions.RequestException as e:
                last = f"Could not reach Tenable: {str(e)[:200]}"
                self.sleep(min(30, 2 ** attempt))
                continue
            if r.status_code == 429 or r.status_code >= 500:
                last = f"Tenable returned HTTP {r.status_code} on {path}"
                ra = r.headers.get("Retry-After")
                wait = float(ra) if ra and re.fullmatch(r"\d+(\.\d+)?", ra.strip()) else min(30, 2 ** attempt)
                self.sleep(min(wait, 120))
                continue
            if r.status_code in (401, 403):
                raise PermissionError(f"Tenable refused the keys (HTTP {r.status_code} on {path}): {r.text[:160]}")
            if r.status_code >= 400:
                raise TenableError(f"Tenable returned HTTP {r.status_code} on {path}: {r.text[:200]}")
            return r
        raise TenableError(last or f"Tenable did not answer {path}")

    def json(self, method, path, **kw):
        r = self.req(method, path, **kw)
        try:
            return r.json()
        except ValueError as e:
            raise TenableError(f"Tenable answered {path} with something that is not JSON: {r.text[:120]}") from e


def _p(k, name, **fmt):
    return k["paths"][name].format(**fmt)


# ------------------------------------------------------------------ normalised records
def result_rec(platform, **kw):
    r = {"platform": platform, "scan_id": "", "result_id": "", "uuid": "", "name": "", "policy": "", "scanner": "", "targets": "",
         "status": "", "started_at": "", "finished_at": "", "host_count": None, "crit": None, "high": None, "med": None, "low": None,
         "info": None, "owner": "", "repository": "", "raw": {}}
    r.update(kw)
    r["key"] = f"{platform}:{r['scan_id']}:{r['result_id']}" if platform != "sc" else f"sc:{r['result_id']}"
    r["completed"] = str(r["status"]).lower() in ("completed", "complete", "partial", "imported", "finished")
    return r


def finding_rec(ip, plugin_id, name, severity, **kw):
    f = {"ip": db.canon_ip(ip), "plugin_id": str(plugin_id or ""), "name": str(name or "")[:500], "severity": sev(severity),
         "port": "", "protocol": "", "hostname": "", "synopsis": "", "description": "", "solution": "", "plugin_text": "",
         "see_also": "", "cve": "", "exploit_ease": "", "first_seen": "", "last_seen": "", "vuln_pub_date": "", "patch_pub_date": "",
         "os": "", "vpr": None, "cvss": None}
    for k, v in kw.items():
        f[k] = v if v is not None else f.get(k)
    f["port"] = str(f["port"] if f["port"] not in (None, "") else "0")
    f["protocol"] = str(f["protocol"] or "").lower()
    if f["protocol"] in ("6",):
        f["protocol"] = "tcp"
    elif f["protocol"] in ("17",):
        f["protocol"] = "udp"
    elif f["protocol"] in ("1",):
        f["protocol"] = "icmp"
    return f


def asset_rec(**kw):
    a = {"uuid": "", "ips": [], "hostname": "", "fqdn": "", "netbios": "", "os": "", "mac": "", "first_seen": "", "last_seen": "",
         "last_auth_scan": "", "last_scan_at": "", "last_scan_name": "", "last_scan_key": "", "exposure_score": None, "acr": None,
         "crit": None, "high": None, "med": None, "low": None, "repository": ""}
    a.update({k: v for k, v in kw.items() if v is not None})
    a["ips"] = [ip for ip in dict.fromkeys(db.canon_ip(x) for x in a["ips"] if x) if db.is_ip(ip)]
    return a


# ------------------------------------------------------------------ Tenable Security Center
class SCClient:
    def __init__(self, k, http=None):
        self.k, self.h = k, http or Http(k)

    def test(self):
        u = self.h.json("GET", _p(self.k, "user"), timeout=20)
        user = g(u, "response.username", "response.name", default="")
        try:
            v = g(self.h.json("GET", _p(self.k, "system"), timeout=20), "response.version", default="")
        except Exception:  # noqa: BLE001
            v = ""
        return f"Connected to {PLATFORMS['sc']} {v}".strip() + (f" as {user}" if user else "")

    def _scan_defs(self):
        try:
            j = self.h.json("GET", _p(self.k, "scans"), params={"fields": "id,name,policy,ipList,assets,schedule,zone,repository,owner"})
        except (TenableError, PermissionError):
            return {}
        resp = j.get("response") or {}
        rows = (resp.get("usable") or []) + (resp.get("manageable") or []) if isinstance(resp, dict) else resp or []
        return {str(r.get("id")): r for r in rows if isinstance(r, dict)}

    def results(self, known=None):
        end = int(time.time())
        start = end - self.k["lookback_days"] * 86400
        fields = ("id,name,description,status,importStatus,startTime,finishTime,createdTime,totalIPs,scannedIPs,repository,"
                  "details,scan,initiator,owner,policy,dataFormat")
        j = self.h.json("GET", _p(self.k, "results"), params={"fields": fields, "startTime": start, "endTime": end})
        resp = j.get("response") or {}
        rows = (resp.get("usable") or []) + (resp.get("manageable") or []) if isinstance(resp, dict) else resp or []
        defs = self._scan_defs()
        out, seen = [], set()
        for r in rows:
            if not isinstance(r, dict) or str(r.get("id")) in seen:
                continue
            seen.add(str(r.get("id")))
            sid = str(g(r, "scan.id", default="") or "")
            d = defs.get(sid, {})
            status = g(r, "status", default="")
            if str(status).lower() == "completed" and str(g(r, "importStatus", default="Finished")).lower() not in ("finished", "", "no results"):
                status = "Importing"
            out.append(result_rec("sc", scan_id=sid, result_id=str(r.get("id")), name=g(r, "name", "scan.name", default=""),
                                  policy=g(r, "policy.name", "details", default="") or g(d, "policy.name", default=""),
                                  scanner=g(d, "zone.name", default="") or g(r, "repository.name", default=""),
                                  targets=str(g(d, "ipList", default="") or ", ".join(as_list(g(d, "assets", default=[]))))[:2000],
                                  status=status, started_at=ts(g(r, "startTime", "createdTime")), finished_at=ts(g(r, "finishTime")),
                                  host_count=int(g(r, "scannedIPs", "totalIPs", default=0) or 0) or None,
                                  owner=g(r, "owner.username", "initiator.username", default=""),
                                  repository=g(r, "repository.name", default=""), raw=r))
        return out

    def _analysis(self, query, source):
        size, off = self.k["page_size"], 0
        while True:
            body = {"type": "vuln", "sourceType": source.get("sourceType", "cumulative"), "query": {**query, "startOffset": off,
                    "endOffset": off + size}, "sortField": "severity", "sortDir": "desc", "startOffset": off, "endOffset": off + size}
            body.update({k: v for k, v in source.items() if k != "sourceType"})
            j = self.h.json("POST", _p(self.k, "analysis"), json=body, timeout=180)
            resp = j.get("response") or {}
            rows = resp.get("results") or []
            for r in rows:
                yield r
            total = int(resp.get("totalRecords") or 0)
            off += size
            if not rows or len(rows) < size or (total and off >= total):
                break

    def findings(self, res):
        q = {"type": "vuln", "tool": "vulndetails", "filters": []}
        for r in self._analysis(q, {"sourceType": "individual", "scanID": res["result_id"], "view": "all"}):
            yield finding_rec(g(r, "ip", default=""), g(r, "pluginID", "pluginId", default=""), g(r, "pluginName", "name", default=""),
                              g(r, "severity", default=""), port=g(r, "port", default="0"), protocol=g(r, "protocol", default=""),
                              hostname=g(r, "dnsName", "netbiosName", default=""), synopsis=g(r, "synopsis", default=""),
                              description=g(r, "description", default=""), solution=g(r, "solution", default=""),
                              plugin_text=str(g(r, "pluginText", "pluginOutput", default=""))[:8000], see_also=g(r, "seeAlso", default=""),
                              cve=", ".join(as_list(g(r, "cve", default=""))), exploit_ease=exploit_text(g(r, "exploitAvailable", default="")),
                              first_seen=ts(g(r, "firstSeen")), last_seen=ts(g(r, "lastSeen")), vuln_pub_date=ts(g(r, "vulnPubDate")),
                              patch_pub_date=ts(g(r, "patchPubDate")), os=g(r, "operatingSystem", default=""),
                              vpr=fnum(g(r, "vprScore")), cvss=fnum(g(r, "cvssV3BaseScore", "baseScore")))

    def assets(self):
        q = {"type": "vuln", "tool": "sumip", "filters": []}
        for r in self._analysis(q, {"sourceType": "cumulative"}):
            last_auth, last_unauth = ts(g(r, "lastAuthRun")), ts(g(r, "lastUnauthRun"))
            yield asset_rec(uuid=g(r, "uuid", "hostUUID", default=""), ips=[g(r, "ip", default="")], hostname=g(r, "dnsName", default=""),
                            netbios=g(r, "netbiosName", default=""), os=g(r, "operatingSystem", "osCPE", default=""),
                            mac=g(r, "macAddress", default=""), last_seen=max(last_auth, last_unauth, ts(g(r, "lastScan"))),
                            last_auth_scan=last_auth, last_scan_at=max(last_auth, last_unauth, ts(g(r, "lastScan"))),
                            exposure_score=fnum(g(r, "score")), acr=fnum(g(r, "acrScore")),
                            crit=int(g(r, "severityCritical", default=0) or 0), high=int(g(r, "severityHigh", default=0) or 0),
                            med=int(g(r, "severityMedium", default=0) or 0), low=int(g(r, "severityLow", default=0) or 0),
                            repository=g(r, "repository.name", default=""))


# ------------------------------------------------------------------ Tenable Vulnerability Management (cloud)
class IOClient:
    POLL = 5          # seconds between export status checks
    MAX_WAIT = 7200   # an export that is not finished after 2 h is abandoned

    def __init__(self, k, http=None):
        self.k, self.h = k, http or Http(k)

    def test(self):
        try:
            who = g(self.h.json("GET", _p(self.k, "session"), timeout=20), "username", "email", default="")
        except TenableError:  # some deployments do not expose /session to API keys
            who = ""
            self.h.json("GET", _p(self.k, "properties"), timeout=20)
        return f"Connected to {PLATFORMS['io']}" + (f" as {who}" if who else "")

    def _detail(self, sid, hid):
        j = self.h.json("GET", _p(self.k, "scan", id=sid), params={"history_id": hid})
        info = j.get("info") or {}
        hosts = j.get("hosts") or []
        cnt = {k: sum(int(h.get(k) or 0) for h in hosts) for k in ("critical", "high", "medium", "low", "info")}
        return info, hosts, cnt

    def results(self, known=None):
        known = known or {}
        cutoff = time.time() - self.k["lookback_days"] * 86400
        j = self.h.json("GET", _p(self.k, "scans"))
        out = []
        for s in j.get("scans") or []:
            sid = str(s.get("id"))
            mod = fnum(s.get("last_modification_date")) or 0
            if mod and mod < cutoff:
                continue
            hist = self.h.json("GET", _p(self.k, "history", id=sid), params={"limit": self.k["history"], "exclude_rollover": "true"})
            for h in (hist.get("history") or [])[: self.k["history"]]:
                hid = str(h.get("id") or h.get("history_id"))
                r = result_rec("io", scan_id=sid, result_id=hid, uuid=g(h, "scan_uuid", "uuid", default=""), name=s.get("name") or "",
                               status=g(h, "status", default=""), started_at=ts(g(h, "time_start", "creation_date")),
                               finished_at=ts(g(h, "time_end", "last_modification_date")), owner=g(s, "owner", default=""), raw=h)
                old = known.get(r["key"])
                if r["completed"] and not (old and old.get("host_count") is not None):
                    try:  # host count, severities, policy, scanner, targets: only for results not seen before
                        info, hosts, cnt = self._detail(sid, hid)
                        r.update(policy=g(info, "policy", default=""), scanner=g(info, "scanner_name", default=""),
                                 targets=str(g(info, "targets", default=""))[:2000], host_count=int(g(info, "hostcount", default=len(hosts)) or 0),
                                 crit=cnt["critical"], high=cnt["high"], med=cnt["medium"], low=cnt["low"], info=cnt["info"])
                        r["uuid"] = r["uuid"] or g(info, "uuid", "scan_uuid", default="")
                    except TenableError:
                        pass
                out.append(r)
        return out

    def export(self, kind, body):
        """POST /<kind>/export, then poll its status and download every chunk as it becomes available."""
        base = _p(self.k, "vulns_export" if kind == "vulns" else "assets_export")
        uid = self.h.json("POST", base, json=body).get("export_uuid")
        if not uid:
            raise TenableError(f"Tenable did not start the {kind} export")
        done, t0 = set(), time.time()
        while True:
            st = self.h.json("GET", f"{base}/{uid}/status")
            status = str(st.get("status") or "").upper()
            for ch in st.get("chunks_available") or []:
                if ch in done:
                    continue
                for row in self.h.json("GET", f"{base}/{uid}/chunks/{ch}", timeout=300) or []:
                    yield row
                done.add(ch)
            if status in ("ERROR", "CANCELLED"):
                raise TenableError(f"Tenable {kind} export {status.lower()}")
            if status == "FINISHED" and not [c for c in st.get("chunks_available") or [] if c not in done]:
                return
            if time.time() - t0 > self.MAX_WAIT:
                raise TenableError(f"Tenable {kind} export not finished after {self.MAX_WAIT // 60} min")
            self.h.sleep(self.POLL)

    def findings(self, res):
        filt = {"scan_uuid": res["uuid"]} if res.get("uuid") else {}
        if not filt:
            raise TenableError("this scan result has no scan UUID to export")
        for v in self.export("vulns", {"num_assets": 500, "filters": filt}):
            a, p, port = v.get("asset") or {}, v.get("plugin") or {}, v.get("port") or {}
            yield finding_rec(g(a, "ipv4", "ipv6", default=""), g(p, "id", default=""), g(p, "name", default=""), g(v, "severity", default=""),
                              port=g(port, "port", default="0"), protocol=g(port, "protocol", default=""),
                              hostname=g(a, "hostname", "fqdn", "netbios_name", default=""), synopsis=g(p, "synopsis", default=""),
                              description=g(p, "description", default=""), solution=g(p, "solution", default=""),
                              plugin_text=str(g(v, "output", default=""))[:8000], see_also=", ".join(as_list(g(p, "see_also", default=""))),
                              cve=", ".join(as_list(g(p, "cve", default=""))), exploit_ease=exploit_text(g(p, "exploit_available", default="")),
                              first_seen=ts(g(v, "first_found")), last_seen=ts(g(v, "last_found")),
                              vuln_pub_date=ts(g(p, "vuln_publication_date")), patch_pub_date=ts(g(p, "patch_publication_date")),
                              os=first(g(a, "operating_system", default="")), vpr=fnum(g(p, "vpr.score")),
                              cvss=fnum(g(p, "cvss3_base_score", "cvss_base_score")))

    def assets(self):
        for a in self.export("assets", {"chunk_size": 1000}):
            yield asset_rec(uuid=g(a, "id", "uuid", default=""), ips=as_list(g(a, "ipv4s", default=[])) + as_list(g(a, "ipv6s", default=[])),
                            hostname=first(g(a, "hostnames", default="")), fqdn=first(g(a, "fqdns", default="")),
                            netbios=first(g(a, "netbios_names", default="")), os=first(g(a, "operating_systems", default="")),
                            mac=first(g(a, "mac_addresses", default="")), first_seen=ts(g(a, "first_seen")), last_seen=ts(g(a, "last_seen")),
                            last_auth_scan=ts(g(a, "last_authenticated_scan_date")),
                            last_scan_at=ts(g(a, "last_scan_time", "last_licensed_scan_date")),
                            exposure_score=fnum(g(a, "exposure_score")), acr=fnum(g(a, "acr_score")))


# ------------------------------------------------------------------ Nessus Manager / Professional
class NessusClient:
    POLL = 3
    MAX_WAIT = 1800

    def __init__(self, k, http=None):
        self.k, self.h = k, http or Http(k)

    def test(self):
        self.h.json("GET", _p(self.k, "scans"), timeout=20, params={"last_modification_date": int(time.time())})
        try:
            p = self.h.json("GET", _p(self.k, "properties"), timeout=20)
            v = g(p, "server_version", "nessus_ui_version", default="")
        except Exception:  # noqa: BLE001
            v = ""
        return f"Connected to Nessus {v}".strip()

    def results(self, known=None):
        known = known or {}
        cutoff = time.time() - self.k["lookback_days"] * 86400
        out = []
        for s in self.h.json("GET", _p(self.k, "scans")).get("scans") or []:
            sid = str(s.get("id"))
            mod = fnum(s.get("last_modification_date")) or 0
            if mod and mod < cutoff:
                continue
            j = self.h.json("GET", _p(self.k, "scan", id=sid))
            info = j.get("info") or {}
            hist = sorted(j.get("history") or [], key=lambda h: fnum(h.get("creation_date")) or 0, reverse=True)[: self.k["history"]]
            for h in hist:
                hid = str(h.get("history_id"))
                r = result_rec("nessus", scan_id=sid, result_id=hid, uuid=g(h, "uuid", default=""), name=s.get("name") or info.get("name") or "",
                               status=g(h, "status", default=""), started_at=ts(g(h, "creation_date")),
                               finished_at=ts(g(h, "last_modification_date")), owner=g(h, "owner", default="") or g(s, "owner", default=""),
                               policy=g(info, "policy", default=""), scanner=g(info, "scanner_name", default=""),
                               targets=str(g(info, "targets", default=""))[:2000], raw=h)
                old = known.get(r["key"])
                if r["completed"] and not (old and old.get("host_count") is not None):
                    try:
                        d = self.h.json("GET", _p(self.k, "scan", id=sid), params={"history_id": hid})
                        hosts = d.get("hosts") or []
                        di = d.get("info") or {}
                        r.update(host_count=int(g(di, "hostcount", default=len(hosts)) or len(hosts)),
                                 **{k2: sum(int(x.get(k1) or 0) for x in hosts) for k1, k2 in
                                    (("critical", "crit"), ("high", "high"), ("medium", "med"), ("low", "low"), ("info", "info"))})
                        r["policy"] = r["policy"] or g(di, "policy", default="")
                        r["scanner"] = r["scanner"] or g(di, "scanner_name", default="")
                        r["raw"] = {**h, "hosts": [{"host_id": x.get("host_id"), "hostname": x.get("hostname")} for x in hosts][:5000]}
                    except TenableError:
                        pass
                out.append(r)
        return out

    def findings(self, res):
        try:
            data = self._export(res)
        except (TenableError, PermissionError) as e:
            yield from self._host_summary(res, str(e))
            return
        yield from parse_nessus(data)

    def _export(self, res):
        sid, hid = res["scan_id"], res["result_id"]
        j = self.h.json("POST", _p(self.k, "export", id=sid), params={"history_id": hid}, json={"format": "nessus"})
        fid = j.get("file")
        if fid in (None, ""):
            raise TenableError("Nessus did not start the export")
        t0 = time.time()
        while True:
            st = self.h.json("GET", _p(self.k, "export_status", id=sid, file=fid))
            if str(st.get("status")).lower() == "ready":
                break
            if time.time() - t0 > self.MAX_WAIT:
                raise TenableError("Nessus export not ready after 30 min")
            self.h.sleep(self.POLL)
        return self.h.req("GET", _p(self.k, "export_download", id=sid, file=fid), timeout=600).content

    def _host_summary(self, res, why):
        sid, hid = res["scan_id"], res["result_id"]
        d = self.h.json("GET", _p(self.k, "scan", id=sid), params={"history_id": hid})
        for host in d.get("hosts") or []:
            hd = self.h.json("GET", _p(self.k, "host", id=sid, host=host.get("host_id")), params={"history_id": hid})
            info = hd.get("info") or {}
            ip = info.get("host-ip") or host.get("hostname")
            for v in hd.get("vulnerabilities") or []:
                yield finding_rec(ip, v.get("plugin_id"), v.get("plugin_name"), str(v.get("severity")),
                                  hostname=info.get("host-fqdn") or "", os=info.get("operating-system") or "",
                                  last_seen=ts(info.get("host_end")), plugin_text=f"(per-host summary: the .nessus export failed: {why[:120]})")

    def assets(self):
        return None  # Nessus keeps no asset inventory: assets come from the scan results' hosts


def parse_nessus(data):
    """.nessus v2 XML -> findings (one per ReportItem)."""
    src = _io.BytesIO(data if isinstance(data, (bytes, bytearray)) else str(data).encode())
    host = {}
    for ev, el in ET.iterparse(src, events=("start", "end")):
        tag = el.tag
        if ev == "start" and tag == "ReportHost":
            host = {"name": el.get("name") or ""}
        elif ev == "end" and tag == "tag" and el.get("name"):
            host[el.get("name")] = (el.text or "").strip()
        elif ev == "end" and tag == "ReportItem":
            child = {}
            for ch in el:
                child.setdefault(ch.tag, []).append((ch.text or "").strip())
            one = lambda k: (child.get(k) or [""])[0]  # noqa: E731
            yield finding_rec(host.get("host-ip") or host.get("name"), el.get("pluginID"), el.get("pluginName"), el.get("severity"),
                              port=el.get("port") or "0", protocol=el.get("protocol") or "", hostname=host.get("host-fqdn") or host.get("hostname") or "",
                              synopsis=one("synopsis"), description=one("description"), solution=one("solution"),
                              plugin_text=one("plugin_output")[:8000], see_also=one("see_also").replace("\n", ", "),
                              cve=", ".join(child.get("cve") or []), exploit_ease=exploit_text(one("exploit_available")),
                              last_seen=ts(host.get("HOST_END_TIMESTAMP") or host.get("HOST_END")),
                              vuln_pub_date=ts(one("vuln_publication_date")), patch_pub_date=ts(one("patch_publication_date")),
                              os=host.get("operating-system") or "", vpr=fnum(one("vpr_score")), cvss=fnum(one("cvss3_base_score")))
            el.clear()
        elif ev == "end" and tag == "ReportHost":
            el.clear()


# ------------------------------------------------------------------ sample data (DEMO=1): a simulated Security Center
DEMO_SCANS = [  # (name, policy, scanner, share of the inventory, credentialed)
    ("Monthly - Data Centre Servers (credentialed)", "Advanced Scan - Credentialed", "SC-Scanner-MUM-01", 0.45, True),
    ("Weekly - Core Network", "Basic Network Scan", "SC-Scanner-MUM-02", 0.35, False),
    ("DMZ - External Web Tier", "Web App Tests", "SC-Scanner-DMZ-01", 0.12, False),
    ("PCI - Payment Zone (credentialed)", "PCI Quarterly External", "SC-Scanner-MUM-01", 0.10, True),
]
# (scan index, hours before t0 it finished, duration h, status)
DEMO_RESULTS = [(0, 34 * 24, 6, "Completed"), (1, 12 * 24, 3, "Completed"), (2, 9 * 24, 1.5, "Completed"), (1, 5 * 24, 3, "Completed"),
                (1, 2, 3, "Completed"), (3, 0.7, 1.2, "Completed"), (0, -3, 0, "Running")]
DEMO_BASELINE = 4       # results 1-4 were seen by the last pull; 5 and 6 finished after it (new); 7 is still running
DEMO_UNKNOWN = [f"10.250.{i // 20}.{10 + i % 20}" for i in range(18)]


class DemoClient:
    def __init__(self, c, t0=None):
        self.t0 = datetime.strptime(t0, ISO).replace(tzinfo=timezone.utc) if t0 else now()
        rows = db.rows(c, """SELECT ip, MAX(node_name) node_name, MAX(os) os FROM inventory_current WHERE COALESCE(ip,'')<>''
                             GROUP BY ip ORDER BY ip""")
        self.inv = {r["ip"]: r for r in rows}
        ips = sorted(self.inv)
        rng = random.Random(4242)
        rng.shuffle(ips)
        self.never = set(ips[: max(3, len(ips) // 8)])  # inventory assets Tenable never scans (coverage gap)
        pool = ips[len(self.never):]
        self.scope = []
        for i, (_, _, _, share, _) in enumerate(DEMO_SCANS):
            r2 = random.Random(100 + i)
            n = max(4, int(len(pool) * share))
            self.scope.append(sorted(r2.sample(pool, min(n, len(pool))) + DEMO_UNKNOWN[i * 4: i * 4 + 6]))
        from .demo import PLUGINS
        self.plugins = PLUGINS

    def test(self):
        return "Connected to Tenable Security Center 6.4.0 as svc-edr-console (sample data)"

    def _res(self, n):
        si, hrs, dur, status = DEMO_RESULTS[n]
        name, policy, scanner, _, _ = DEMO_SCANS[si]
        fin = self.t0 - timedelta(hours=hrs)
        start = fin - timedelta(hours=dur) if status != "Running" else self.t0 - timedelta(hours=1)
        return result_rec("sc", scan_id=str(10 + si), result_id=str(5000 + n), name=name, policy=policy, scanner=scanner,
                          targets=f"{len(self.scope[si])} IPs (asset list {name.split(' - ')[-1]})", status=status,
                          started_at=iso(start), finished_at=iso(fin) if status != "Running" else "",
                          host_count=len(self.scope[si]) if status != "Running" else None, owner="va.team",
                          repository="Internal - Datacentre" if si != 2 else "DMZ")

    def results(self, known=None):
        return [self._res(n) for n in range(len(DEMO_RESULTS))]

    def findings(self, res):
        n = int(res["result_id"]) - 5000
        si = DEMO_RESULTS[n][0]
        fin = res["finished_at"]
        for ip in self.scope[si]:
            r = random.Random(f"{ip}|{si}")
            plist = r.sample(self.plugins, r.choice([0, 1, 1, 2, 2, 3, 4]))
            rr = random.Random(f"{ip}|{n}")
            if rr.random() < 0.25 and plist:       # remediated before this run
                plist = plist[:-1]
            if rr.random() < 0.2:                  # new in this run
                plist = plist + [rr.choice(self.plugins)]
            inv = self.inv.get(ip) or {}
            host = (inv.get("node_name") or f"unknown-{ip.replace('.', '-')}").lower()
            osn = inv.get("os") or "Linux Kernel 5.4 on Ubuntu 20.04"
            yield finding_rec(ip, "19506", "Nessus Scan Information", "Info", hostname=host, os=osn, last_seen=fin,
                              plugin_text=f"Scan name : {res['name']}\nCredentialed checks : {'yes' if DEMO_SCANS[si][4] else 'no'}")
            for p in dict.fromkeys(plist):
                yield finding_rec(ip, p[0], p[1], p[2], port=p[4], protocol=p[3], hostname=host, os=osn, cve=p[5],
                                  exploit_ease=p[6], synopsis=f"The remote host is affected by: {p[1]}.",
                                  solution="Apply the vendor patch or upgrade to a supported version.",
                                  first_seen=iso(self.t0 - timedelta(days=40 + r.randint(0, 90))), last_seen=fin,
                                  vpr=round(r.uniform(5.5, 9.9) if p[2] == "Critical" else r.uniform(2, 7.4), 1),
                                  cvss=9.8 if p[2] == "Critical" else 7.5 if p[2] == "High" else 5.3)

    def assets(self, upto=None):
        last = {}
        for n in range(len(DEMO_RESULTS)):
            si, hrs, _, status = DEMO_RESULTS[n]
            if status == "Running" or (upto is not None and n >= upto):
                continue
            fin = iso(self.t0 - timedelta(hours=hrs))
            for ip in self.scope[si]:
                if fin > last.get(ip, ("", 0))[0]:
                    last[ip] = (fin, si)
        for ip, (fin, si) in sorted(last.items()):
            inv = self.inv.get(ip) or {}
            r = random.Random(ip)
            host = (inv.get("node_name") or "").lower()
            yield asset_rec(uuid=str(_uuid.UUID(int=r.getrandbits(128))), ips=[ip], hostname=host or ("" if r.random() < 0.5 else f"host-{ip.split('.')[-1]}.corp.local"),
                            os=inv.get("os") or r.choice(["Linux Kernel 3.10 on CentOS Linux release 7", "Microsoft Windows Server 2019"]),
                            last_seen=fin, last_auth_scan=fin if DEMO_SCANS[si][4] else "", last_scan_at=fin,
                            exposure_score=float(r.randint(120, 900)), acr=float(r.randint(3, 9)), repository="Internal - Datacentre")


def client(k=None, c=None, http=None):
    k = k or cfg()
    if config.DEMO and http is None:
        if c is None:
            with db.get_conn() as cc:
                return DemoClient(cc, k["state"].get("demo_t0") or db.get_settings(cc).get("tenable_demo_t0") or None)
        return DemoClient(c, db.get_settings(c).get("tenable_demo_t0") or None)
    return {"sc": SCClient, "io": IOClient, "nessus": NessusClient}[k["platform"]](k, http)


# ------------------------------------------------------------------ storing what a pull returns
SCAN_COLS = ["result_key", "platform", "scan_id", "result_id", "uuid", "name", "policy", "scanner", "targets", "status", "started_at",
             "finished_at", "host_count", "crit", "high", "med", "low", "info", "owner", "repository", "raw", "updated_at"]


def upsert_results(c, results):
    t = iso(now())
    c.executemany(f"""INSERT INTO tenable_scans({', '.join(SCAN_COLS)}, first_seen_at) VALUES ({','.join('?' * (len(SCAN_COLS) + 1))})
        ON CONFLICT(result_key) DO UPDATE SET name=excluded.name, status=excluded.status, started_at=excluded.started_at,
        finished_at=excluded.finished_at, policy=COALESCE(NULLIF(excluded.policy,''), tenable_scans.policy),
        scanner=COALESCE(NULLIF(excluded.scanner,''), tenable_scans.scanner), targets=COALESCE(NULLIF(excluded.targets,''), tenable_scans.targets),
        host_count=COALESCE(excluded.host_count, tenable_scans.host_count), crit=COALESCE(excluded.crit, tenable_scans.crit),
        high=COALESCE(excluded.high, tenable_scans.high), med=COALESCE(excluded.med, tenable_scans.med), low=COALESCE(excluded.low, tenable_scans.low),
        info=COALESCE(excluded.info, tenable_scans.info), uuid=COALESCE(NULLIF(excluded.uuid,''), tenable_scans.uuid),
        owner=excluded.owner, repository=excluded.repository, raw=excluded.raw, updated_at=excluded.updated_at""",
                  [(r["key"], r["platform"], r["scan_id"], r["result_id"], r["uuid"], r["name"], r["policy"], r["scanner"], r["targets"],
                    r["status"], r["started_at"], r["finished_at"], r["host_count"], r["crit"], r["high"], r["med"], r["low"], r["info"],
                    r["owner"], r["repository"], json.dumps(r.get("raw") or {}, default=str)[:20000], t, t) for r in results])


def pick_new(c, results, first_pull):
    """The completed results to import now: never imported before. On the very first pull, first_pull decides."""
    known = {r["result_key"]: r for r in db.rows(c, "SELECT result_key, imported FROM tenable_scans")}
    pulled_before = bool(c.execute("SELECT 1 FROM tenable_scans WHERE imported<>0 LIMIT 1").fetchone())
    done = [r for r in results if r["completed"]]
    new = [r for r in done if not (known.get(r["key"]) and known[r["key"]]["imported"])]
    history = []
    if not pulled_before and first_pull != "all":
        if first_pull == "none":
            new, history = [], new
        else:  # latest result of each scan
            latest = {}
            for r in new:
                if r["finished_at"] >= latest.get(r["scan_id"], {"finished_at": ""})["finished_at"]:
                    latest[r["scan_id"]] = r
            keep = {r["key"] for r in latest.values()}
            history = [r for r in new if r["key"] not in keep]
            new = [r for r in new if r["key"] in keep]
    return sorted(new, key=lambda r: r["finished_at"] or ""), history


def store_tenable_view(c, res, findings):
    """The result's hosts (per scan, which assets) and each host's latest findings (the Tenable view on Asset 360)."""
    hosts, rows = {}, []
    for f in findings:
        h = hosts.setdefault(f["ip"], {"hostname": f["hostname"], "scanned_at": f["last_seen"] or res["finished_at"], "c": [0, 0, 0, 0, 0]})
        h["hostname"] = h["hostname"] or f["hostname"]
        h["c"][4 - vulns.SEV_RANK[f["severity"]]] += 1
        rows.append(f)
    if not hosts:
        return 0, 0
    ips = list(hosts)
    existing = set()
    for i in range(0, len(ips), 500):
        part = ips[i:i + 500]
        existing |= {(r[0], r[1], r[2], r[3]) for r in c.execute(
            f"SELECT ip, plugin_id, port, protocol FROM tenable_findings WHERE ip IN ({','.join('?' * len(part))})", part)}
        c.execute(f"DELETE FROM tenable_findings WHERE ip IN ({','.join('?' * len(part))}) AND COALESCE(last_seen,'') <= ?",
                  [*part, res["finished_at"] or "9999"])
    c.executemany("""INSERT OR REPLACE INTO tenable_findings(ip, plugin_id, port, protocol, name, severity, sev_rank, cve, exploit, vpr, cvss,
                     first_seen, last_seen, result_key, hostname) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  [(f["ip"], f["plugin_id"], f["port"], f["protocol"], f["name"], f["severity"], vulns.SEV_RANK[f["severity"]], f["cve"],
                    f["exploit_ease"], f["vpr"], f["cvss"], f["first_seen"], f["last_seen"] or res["finished_at"], res["key"], f["hostname"])
                   for f in rows])
    new = sum(1 for f in rows if f["severity"] != "Info" and (f["ip"], f["plugin_id"], f["port"], f["protocol"]) not in existing)
    c.execute("DELETE FROM tenable_scan_hosts WHERE result_key=?", (res["key"],))
    c.executemany("INSERT INTO tenable_scan_hosts(result_key, ip, hostname, scanned_at, crit, high, med, low, info) VALUES (?,?,?,?,?,?,?,?,?)",
                  [(res["key"], ip, h["hostname"], res["finished_at"] or h["scanned_at"], *h["c"]) for ip, h in hosts.items()])
    tot = [sum(h["c"][i] for h in hosts.values()) for i in range(5)]
    c.execute("""UPDATE tenable_scans SET crit=?, high=?, med=?, low=?, info=?, host_count=COALESCE(host_count, ?), findings=?,
                 new_findings=? WHERE result_key=?""", (*tot, len(hosts), len(rows), new, res["key"]))
    return len(hosts), new


def _stage_rows(findings, res):
    """vulns.STAGE_COLS tuples; the finding key is built exactly like an uploaded file's (so diffs line up with uploads)."""
    out = {}
    for f in findings:
        key = "|".join([f["ip"], f["plugin_id"] or hashlib.sha1(f["name"].encode()).hexdigest()[:12], f["port"], f["protocol"]])
        if key in out:
            continue
        extra = {"Source": SOURCE, "Tenable scan": res["name"], "Tenable result": res["key"]}
        for k, label in (("hostname", "Tenable host name"), ("vpr", "VPR"), ("cvss", "CVSS v3")):
            if f.get(k) not in (None, ""):
                extra[label] = f[k]
        out[key] = (key, f["ip"], db.ip_to_num(f["ip"]), f["plugin_id"], f["name"], f["severity"], vulns.SEV_RANK[f["severity"]],
                    f["protocol"], f["port"], f["synopsis"], f["description"], f["solution"], f["plugin_text"], f["see_also"], f["cve"],
                    f["exploit_ease"], f["first_seen"], res["finished_at"] or f["last_seen"], f["vuln_pub_date"], f["patch_pub_date"],
                    "", f["os"], json.dumps(extra, default=str))
    return list(out.values())


def lob_split(c, ips, k):
    """{lob_id: set(ips)} for the VA import, and the IPs left out (no LOB)."""
    lobs = {r[0] for r in c.execute("SELECT id FROM lobs")}
    if k["lob_mode"] == "fixed":
        return ({k["lob_id"]: set(ips)}, set()) if k["lob_id"] in lobs else ({}, set(ips))
    by_ip = {}
    ipl = list(ips)
    for i in range(0, len(ipl), 500):
        part = ipl[i:i + 500]
        for ip, lid in c.execute(f"SELECT ip, lob_id FROM inventory_current WHERE ip IN ({','.join('?' * len(part))})", part):
            by_ip.setdefault(ip, set()).add(lid)
    out, left = {}, set()
    for ip in ips:
        lids = by_ip.get(ip) or ({k["lob_id"]} if k["lob_id"] in lobs else set())
        if not lids:
            left.add(ip)
        for lid in lids:
            out.setdefault(lid, set()).add(ip)
    return out, left


def va_import(c, res, findings, k, log=lambda m: None):
    """Import one scan result into Vulnerabilities, per LOB, through the same staging + commit as an uploaded file."""
    by_lob, left = lob_split(c, {f["ip"] for f in findings}, k)
    jobs, warnings_all = [], []
    if left:
        warnings_all.append(f"{len(left):,} IPs in no LOB inventory were not imported into Vulnerabilities"
                            + ("" if k["lob_mode"] == "fixed" else " (pick a default LOB in Tenable settings to import them)"))
    names = {r[0]: r[1] for r in c.execute("SELECT id, name FROM lobs")}
    for lid, ips in sorted(by_lob.items()):
        rows = _stage_rows([f for f in findings if f["ip"] in ips], res)
        if not rows:
            continue
        job_id = _uuid.uuid4().hex[:16]
        vulns._job(job_id, status="committing", lob_id=lid, step="Tenable API import", started_at=db.now_iso())  # keeps its stage table
        tbl = vulns._stage_table(job_id)
        try:
            cols = ", ".join(f"{x} {'INTEGER' if x in ('ip_num', 'sev_rank') else 'TEXT'}" for x in vulns.STAGE_COLS)
            c.execute(f"DROP TABLE IF EXISTS {tbl}")
            c.execute(f"CREATE TABLE {tbl} ({cols})")
            c.executemany(f"INSERT INTO {tbl}({', '.join(vulns.STAGE_COLS)}) VALUES ({','.join('?' * len(vulns.STAGE_COLS))})", rows)
            c.execute(f"CREATE UNIQUE INDEX ix_{tbl}_k ON {tbl}(finding_key)")
            c.execute(f"CREATE INDEX ix_{tbl}_ip ON {tbl}(ip)")
            warnings = list(warnings_all)
            pv = vulns._stage_preview(c, job_id, lid, warnings)
            note = f"{SOURCE} ({PLATFORMS[res['platform']]}): {res['name']} — result {res['result_id']}, finished {res['finished_at'][:16].replace('T', ' ')}"
            r = vulns._commit_stage(c, job_id, lid, f"{SOURCE} · {res['name']}"[:200], note, SOURCE,
                                    {"source": SOURCE, "platform": res["platform"], "scan": res["name"], "result": res["key"]}, warnings, pv=pv)
            c.commit()
            vulns.after_scan(c, lid)
            c.commit()
            jobs.append({"lob_id": lid, "lob": names.get(lid, str(lid)), "scan_id": r["scan_id"], "rows": r["rows"], "hosts": r["hosts"],
                         "new": r["new"], "fixed": r["fixed"], "reopened": r["reopened"]})
            log(f"  VA job #{r['scan_id']} in {names.get(lid, lid)}: {r['hosts']} hosts, {r['new']} new, {r['fixed']} fixed")
            vulns._job(job_id, status="done", result=r, finished_at=db.now_iso())
        except Exception as e:  # noqa: BLE001
            vulns._job(job_id, status="error", error=str(e)[:300], finished_at=db.now_iso())
            c.execute(f"DROP TABLE IF EXISTS {tbl}")
            raise
    return jobs, warnings_all


def store_assets(c, assets):
    t = iso(now())
    rows, ips = [], []
    for a in assets:
        if not a["ips"] and not a["hostname"]:
            continue
        key = a["uuid"] or (a["ips"][0] if a["ips"] else "host:" + db.norm_hostname(a["hostname"]))
        ip = a["ips"][0] if a["ips"] else ""
        rows.append((key, a["uuid"], ip, db.ip_to_num(ip) if ip else None, ", ".join(a["ips"]), a["hostname"] or a["fqdn"],
                     db.norm_hostname(a["hostname"] or a["fqdn"] or a["netbios"]), a["fqdn"], a["netbios"], str(a["os"] or "")[:300],
                     a["mac"], a["first_seen"], a["last_seen"], a["last_auth_scan"], a["last_scan_at"], a["last_scan_name"], a["last_scan_key"],
                     a["exposure_score"], a["acr"], a["crit"], a["high"], a["med"], a["low"], a["repository"], t))
        ips += [(key, x) for x in a["ips"]]
    c.execute("DELETE FROM tenable_assets")
    c.execute("DELETE FROM tenable_asset_ips")
    c.executemany("""INSERT OR REPLACE INTO tenable_assets(asset_key, uuid, ip, ip_num, ips, hostname, hostname_norm, fqdn, netbios, os, mac,
                     first_seen, last_seen, last_auth_scan, last_scan_at, last_scan_name, last_scan_key, exposure_score, acr, crit, high, med,
                     low, repository, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows)
    c.executemany("INSERT OR IGNORE INTO tenable_asset_ips(asset_key, ip) VALUES (?,?)", ips)
    return len(rows)


def assets_from_scan_hosts(c):
    """Nessus (no asset API): the hosts of the results pulled, latest result per IP."""
    out = []
    for r in db.rows(c, """SELECT h.ip, MAX(h.hostname) hostname, MAX(h.scanned_at) last FROM tenable_scan_hosts h GROUP BY h.ip"""):
        out.append(asset_rec(ips=[r["ip"]], hostname=r["hostname"] or "", last_seen=r["last"] or "", last_scan_at=r["last"] or ""))
    return out


def rematch(c):
    """Per-IP last scan, Tenable assets <-> LOB inventory (IP, then host name), inventory coverage."""
    c.execute("DELETE FROM tenable_ip_last")
    c.execute("""INSERT INTO tenable_ip_last(ip, last_scan_at, result_key, scan_name, scans)
                 SELECT h.ip, h.scanned_at, h.result_key, s.name, x.n FROM tenable_scan_hosts h
                 JOIN (SELECT ip, MAX(scanned_at) m, COUNT(*) n FROM tenable_scan_hosts GROUP BY ip) x ON x.ip=h.ip AND x.m=h.scanned_at
                 LEFT JOIN tenable_scans s ON s.result_key=h.result_key GROUP BY h.ip""")
    # assets: their own last-scan dates (sc / io) unless a pulled result is newer
    c.execute("""INSERT OR IGNORE INTO tenable_ip_last(ip, last_scan_at, result_key, scan_name, scans)
                 SELECT i.ip, a.last_scan_at, a.last_scan_key, a.last_scan_name, 0 FROM tenable_asset_ips i JOIN tenable_assets a ON a.asset_key=i.asset_key
                 WHERE COALESCE(a.last_scan_at,'')<>''""")
    # the asset's own date wins when it is newer than every result pulled (a scan not imported, e.g. history)
    c.execute("""UPDATE tenable_ip_last SET last_scan_at=(SELECT MAX(a.last_scan_at) FROM tenable_asset_ips i JOIN tenable_assets a
                 ON a.asset_key=i.asset_key WHERE i.ip=tenable_ip_last.ip), result_key=NULL, scan_name=NULL
                 WHERE last_scan_at < (SELECT MAX(a.last_scan_at) FROM tenable_asset_ips i JOIN tenable_assets a ON a.asset_key=i.asset_key
                 WHERE i.ip=tenable_ip_last.ip)""")
    c.execute("""UPDATE tenable_assets SET last_scan_name=COALESCE((SELECT l.scan_name FROM tenable_ip_last l WHERE l.ip=tenable_assets.ip
                 AND l.scan_name IS NOT NULL), last_scan_name),
                 last_scan_key=COALESCE((SELECT l.result_key FROM tenable_ip_last l WHERE l.ip=tenable_assets.ip AND l.scans>0), last_scan_key),
                 last_scan_at=MAX(COALESCE(last_scan_at,''), COALESCE((SELECT l.last_scan_at FROM tenable_ip_last l WHERE l.ip=tenable_assets.ip),''))""")
    # severity counts from the findings pulled, when the platform gave none (io, nessus)
    c.execute("""UPDATE tenable_assets SET crit=(SELECT COUNT(*) FROM tenable_findings f WHERE f.ip=tenable_assets.ip AND f.sev_rank=4),
                 high=(SELECT COUNT(*) FROM tenable_findings f WHERE f.ip=tenable_assets.ip AND f.sev_rank=3),
                 med=(SELECT COUNT(*) FROM tenable_findings f WHERE f.ip=tenable_assets.ip AND f.sev_rank=2),
                 low=(SELECT COUNT(*) FROM tenable_findings f WHERE f.ip=tenable_assets.ip AND f.sev_rank=1)
                 WHERE crit IS NULL AND EXISTS (SELECT 1 FROM tenable_findings f WHERE f.ip=tenable_assets.ip)""")
    inv_ip, inv_hn = {}, {}
    names = {r[0]: r[1] for r in c.execute("SELECT id, name FROM lobs")}
    inv = db.rows(c, "SELECT lob_id, item_key, ip, node_name, msp, node_type, live FROM inventory_current ORDER BY applicable DESC")
    for r in inv:
        if r["ip"]:
            inv_ip.setdefault(r["ip"], r)
        hn = db.norm_hostname(r["node_name"])
        if hn and not db.is_ip(hn):
            inv_hn.setdefault(hn, r)
    upd = []
    asset_ips = {}
    for key, ip in c.execute("SELECT asset_key, ip FROM tenable_asset_ips"):
        asset_ips.setdefault(key, []).append(ip)
    hn_assets = {}
    for a in db.rows(c, "SELECT asset_key, hostname_norm FROM tenable_assets"):
        hit, by = None, None
        for ip in asset_ips.get(a["asset_key"], []):
            if ip in inv_ip:
                hit, by = inv_ip[ip], "ip"
                break
        if not hit and a["hostname_norm"] and a["hostname_norm"] in inv_hn:
            hit, by = inv_hn[a["hostname_norm"]], "hostname"
        if a["hostname_norm"]:
            hn_assets.setdefault(a["hostname_norm"], a["asset_key"])
        upd.append((1 if hit else 0, names.get(hit["lob_id"]) if hit else None, hit["lob_id"] if hit else None,
                    hit["node_name"] if hit else None, by, a["asset_key"]))
    c.executemany("UPDATE tenable_assets SET in_inventory=?, inv_lob=?, inv_lob_id=?, inv_node=?, matched_by=? WHERE asset_key=?", upd)
    # inventory coverage: last Tenable scan of every inventory row, by IP, else by host name
    last_ip = {r["ip"]: r for r in db.rows(c, "SELECT ip, last_scan_at, result_key, scan_name FROM tenable_ip_last")}
    last_hn = {}
    for r in db.rows(c, """SELECT a.hostname_norm hn, l.last_scan_at, l.result_key, l.scan_name FROM tenable_assets a
                           JOIN tenable_ip_last l ON l.ip=a.ip WHERE COALESCE(a.hostname_norm,'')<>''"""):
        if r["last_scan_at"] and r["last_scan_at"] > (last_hn.get(r["hn"]) or {}).get("last_scan_at", ""):
            last_hn[r["hn"]] = r
    c.execute("DELETE FROM tenable_inv_cov")
    cov = []
    for r in inv:
        hit, by = last_ip.get(r["ip"]) if r["ip"] else None, "ip"
        if not hit:
            hn = db.norm_hostname(r["node_name"])
            hit, by = (last_hn.get(hn), "hostname") if hn else (None, None)
        cov.append((r["lob_id"], r["item_key"], r["ip"], db.ip_to_num(r["ip"]) if r["ip"] else None, r["node_name"], r["msp"], r["node_type"],
                    r["live"], hit["last_scan_at"] if hit else None, hit["result_key"] if hit else None, hit["scan_name"] if hit else None,
                    by if hit else None))
    c.executemany("""INSERT OR REPLACE INTO tenable_inv_cov(lob_id, item_key, ip, ip_num, node_name, msp, node_type, live, last_scan_at,
                     result_key, scan_name, matched_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", cov)
    c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('tenable_match_sig', ?)", (json.dumps(_inv_sig(c)),))


def _inv_sig(c):
    return list(db.sig(c, "SELECT COUNT(*), MAX(rowid) FROM inventory_current", "SELECT COUNT(*), MAX(scanned_at) FROM tenable_scan_hosts",
                       "SELECT COUNT(*), MAX(updated_at) FROM tenable_assets"))


def _fresh_match(c):
    """Re-match when the inventory changed since the last match (an upload between two pulls)."""
    cur = json.dumps(_inv_sig(c))
    if db.get_settings(c).get("tenable_match_sig") != cur:
        rematch(c)


# ------------------------------------------------------------------ the pull
STEPS = [("connect", "Connect to Tenable"), ("scans", "Scan results"), ("import", "Import new results"), ("assets", "Assets"),
         ("match", "Match with inventory")]


def run_sync(trigger="manual", k=None, http=None, wait=False):
    with _LOCK:
        if STATUS["running"]:
            return False
        STATUS.update(running=True, started_at=iso(now()), finished_at=None, error=None, message=None, progress=None, log=[],
                      steps=[{"key": a, "label": b, "status": "pending", "detail": ""} for a, b in STEPS])
    t = threading.Thread(target=_worker, args=(trigger, k, http), daemon=True, name="tenable-sync")
    t.start()
    if wait:
        t.join()
    return True


def _set(key, **kw):
    for s in STATUS["steps"]:
        if s["key"] == key:
            s.update(kw)


def _log(msg):
    STATUS["log"].append(f"{iso(now())[11:19]} {msg}")
    del STATUS["log"][:-500]


def _worker(trigger, k=None, http=None):
    k = k or cfg()
    ok, errs = True, []
    counts = {"new": 0, "imported": 0, "assets": 0}
    with db.get_conn() as c:
        ensure(c)
        rid = c.execute("INSERT INTO tenable_runs(started_at, status, trigger) VALUES (?,?,?)", (STATUS["started_at"], "running", trigger)).lastrowid
    try:
        cl = client(k, http=http)
        _step("connect", lambda: cl.test())
        known = {}
        with db.get_conn() as c:
            known = {r["result_key"]: r for r in db.rows(c, "SELECT result_key, host_count, imported FROM tenable_scans")}
        results = _step("scans", lambda: cl.results(known), detail=lambda rs: f"{len(rs)} results, "
                        f"{sum(1 for r in rs if r['completed'])} completed, {sum(1 for r in rs if not r['completed'])} running / other")
        with db.get_conn() as c:
            new, history = pick_new(c, results, k["first_pull"])
            upsert_results(c, results)
            if history:
                c.executemany("UPDATE tenable_scans SET imported=2, import_note=? WHERE result_key=? AND imported=0",
                              [("History before the first pull: listed, not imported", r["key"]) for r in history])
        counts["new"] = len(new)
        _log(f"{len(new)} new completed scan result(s) since the last pull")
        _set("import", status="running", started=iso(now()))
        t0 = time.time()
        failed = 0
        for n, res in enumerate(new, 1):
            STATUS["progress"] = {"label": f"Importing {res['name']}", "done": n - 1, "total": len(new)}
            _set("import", detail=f"{n}/{len(new)}: {res['name']}")
            try:
                fnd = list(cl.findings(res))
                fnd = [f for f in fnd if f["ip"] and db.is_ip(f["ip"])]
                with db.get_conn() as c:
                    db.bulk(c)
                    hosts, newf = store_tenable_view(c, res, fnd)
                    c.commit()
                    jobs, warns = ([], ["Import into Vulnerabilities is off (Tenable settings)"])
                    if k["import_va"] and fnd:
                        jobs, warns = va_import(c, res, fnd, k, log=_log)
                    note = "; ".join(warns) or ("Imported" if jobs else "No findings")
                    c.execute("UPDATE tenable_scans SET imported=1, imported_at=?, import_note=?, va_jobs=? WHERE result_key=?",
                              (iso(now()), note, json.dumps(jobs), res["key"]))
                counts["imported"] += 1
                _log(f"Imported '{res['name']}' (finished {res['finished_at'][:16].replace('T', ' ')}): {hosts} hosts, "
                     f"{len(fnd)} findings, {newf} new" + (f" — {'; '.join(warns)}" if warns else ""))
            except PermissionError:
                raise
            except Exception as e:  # noqa: BLE001
                failed += 1
                errs.append(f"{res['name']}: {str(e)[:200]}")
                _log(f"Could not import '{res['name']}': {str(e)[:200]}")
                with db.get_conn() as c:
                    c.execute("UPDATE tenable_scans SET import_note=? WHERE result_key=?", (f"Import failed: {str(e)[:300]}", res["key"]))
        _set("import", status="error" if failed else "done", seconds=round(time.time() - t0, 1),
             detail=f"{counts['imported']} imported" + (f", {failed} failed" if failed else "") if new else "nothing new")
        STATUS["progress"] = None

        def assets():
            got = cl.assets()
            with db.get_conn() as c:
                return store_assets(c, assets_from_scan_hosts(c) if got is None else got)
        counts["assets"] = _step("assets", assets, detail=lambda n: f"{n:,} assets")

        def match():
            with db.get_conn() as c:
                db.bulk(c)
                rematch(c)
                a = c.execute("SELECT COUNT(*), SUM(in_inventory=0) FROM tenable_assets").fetchone()
                return f"{a[0] or 0:,} assets, {a[1] or 0:,} not in any inventory"
        _step("match", match)
    except Exception as e:  # noqa: BLE001
        ok = False
        errs.append(str(e)[:300])
        for s in STATUS["steps"]:
            if s["status"] in ("pending", "running"):
                s.update(status="skipped" if s["status"] == "pending" else "error", detail=s["detail"] or "not run")
    if errs and ok:
        ok = len(errs) < max(1, counts["new"])  # some results failed: still a (partial) pull
    msg = "; ".join(errs) if errs else (f"Tenable pull complete: {counts['new']} new result(s) imported, {counts['assets']:,} assets")
    with db.get_conn() as c:
        c.execute("""UPDATE tenable_runs SET finished_at=?, status=?, new_results=?, imported=?, assets=?, message=?, steps=?, log=? WHERE id=?""",
                  (iso(now()), "ok" if ok else "error", counts["new"], counts["imported"], counts["assets"], msg[:2000],
                   json.dumps(STATUS["steps"]), json.dumps(STATUS["log"][-300:]), rid))
        c.execute("DELETE FROM tenable_runs WHERE id < ?", (rid - 200,))
    _state(pull_at=iso(now()), pull_ok=ok, error=None if ok else msg[:300])
    STATUS.update(running=False, finished_at=iso(now()), error=None if ok else msg, message=msg, progress=None)


def _step(key, fn, detail=None):
    t0 = time.time()
    _set(key, status="running", started=iso(now()))
    try:
        out = fn()
        d = detail(out) if detail else (out if isinstance(out, str) else "")
        _set(key, status="done", detail=d, seconds=round(time.time() - t0, 1))
        _log(f"{dict(STEPS)[key]}: {d}")
        return out
    except Exception as e:
        _set(key, status="error", detail=str(e)[:300], seconds=round(time.time() - t0, 1))
        _log(f"{dict(STEPS)[key]} failed: {str(e)[:300]}")
        raise


def start_scheduler():
    """Every minute: pull when one is due (configured or sample data, interval passed)."""
    def loop():
        while True:
            time.sleep(60)
            try:
                k = cfg()
                if (configured(k) or config.DEMO) and k["minutes"] > 0 and not STATUS["running"]:
                    last = k["state"].get("pull_at")
                    if not last or last < iso(now() - timedelta(minutes=k["minutes"])):
                        run_sync(trigger="scheduled")
            except Exception:  # noqa: BLE001
                pass
    threading.Thread(target=loop, daemon=True, name="tenable-scheduler").start()


# ------------------------------------------------------------------ sample data
def seed_demo(c):
    """Sample data: the state of a Security Center pull made three hours ago (results 1-4 seen, their hosts and findings
    in the Tenable view). Results 5 and 6 finished after it: the next pull finds them and imports them into Vulnerabilities."""
    ensure(c)
    if c.execute("SELECT 1 FROM tenable_scans LIMIT 1").fetchone():
        return False
    t0 = iso(now())
    c.executemany("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)",
                  [("tenable_demo_t0", t0), ("tenable_platform", "sc"), ("tenable_url", "https://tenable-sc.corp.local"),
                   ("tenable_state", json.dumps({"pull_at": iso(now() - timedelta(hours=3)), "pull_ok": True, "test_at": iso(now() - timedelta(hours=3)),
                                                 "test_ok": True, "demo_t0": t0}))])
    cl = DemoClient(c, t0)
    res = cl.results()
    base = [r for r in res[:DEMO_BASELINE]]
    upsert_results(c, base)
    for r in base:
        store_tenable_view(c, r, list(cl.findings(r)))
        c.execute("UPDATE tenable_scans SET imported=1, imported_at=?, import_note=?, va_jobs='[]', first_seen_at=? WHERE result_key=?",
                  (r["finished_at"], "Sample data: kept in the Tenable view (VA already holds the uploaded Nessus scans)", r["finished_at"], r["key"]))
    store_assets(c, cl.assets(upto=DEMO_BASELINE))
    rematch(c)
    c.execute("""INSERT INTO tenable_runs(started_at, finished_at, status, trigger, new_results, imported, assets, message, steps, log)
                 VALUES (?,?,?,?,?,?,?,?,?,?)""", (iso(now() - timedelta(hours=3)), iso(now() - timedelta(hours=3) + timedelta(seconds=42)), "ok",
                 "scheduled", 1, 1, c.execute("SELECT COUNT(*) FROM tenable_assets").fetchone()[0],
                 "Tenable pull complete (sample data)", "[]", "[]"))
    return True


def _ready(c):
    ensure(c)
    if config.DEMO and not c.execute("SELECT 1 FROM tenable_scans LIMIT 1").fetchone():
        try:
            seed_demo(c)
        except Exception:  # noqa: BLE001  sample data must never break a page
            pass


# ------------------------------------------------------------------ API
def _public_cfg():
    k = cfg()
    with db.get_conn() as c:
        lobs = db.rows(c, "SELECT id, name FROM lobs ORDER BY name")
    return {**status_brief(), "platforms": [{"id": a, "label": b} for a, b in PLATFORMS.items()], "ca_path": k["ca_path"],
            "interval_minutes": k["minutes"], "lob_mode": k["lob_mode"], "lob_id": k["lob_id"], "import_va": k["import_va"],
            "first_pull": k["first_pull"], "lookback_days": k["lookback_days"], "history_per_scan": k["history"],
            "page_size": k["page_size"], "stale_days": k["stale_days"], "paths": k["paths"], "default_paths": PATHS[k["platform"]],
            "lobs": lobs}


@router.get("/api/tenable/config")
def tenable_config_get():
    return _public_cfg()


def save_config(data):
    vals = {}
    if "platform" in data:
        if data["platform"] not in PLATFORMS:
            raise HTTPException(400, f"platform must be one of {', '.join(PLATFORMS)}")
        vals["tenable_platform"] = data["platform"]
    if "url" in data:
        url = str(data.get("url") or "").strip().rstrip("/")
        if url and not re.match(r"^https?://[^\s/]+", url):
            raise HTTPException(400, "The Tenable URL must start with https:// (or http://)")
        vals["tenable_url"] = url
    for f, key in (("access_key", "tenable_access_key"), ("secret_key", "tenable_secret_key")):
        if data.get(f):
            vals[key] = str(data[f]).strip()
    if "verify_ssl" in data:
        vals["tenable_verify_ssl"] = "1" if data["verify_ssl"] not in (False, "0", 0, "false") else "0"
    if "ca_path" in data:
        vals["tenable_ca_path"] = str(data.get("ca_path") or "").strip()
    for f, key, lo, hi in (("interval_minutes", "tenable_sync_minutes", 0, 7 * 1440), ("lob_id", "tenable_lob_id", 0, 10 ** 9),
                           ("lookback_days", "tenable_lookback_days", 1, 3650), ("history_per_scan", "tenable_history_per_scan", 1, 100),
                           ("page_size", "tenable_page_size", 50, 10000), ("stale_days", "tenable_stale_days", 1, 3650)):
        if f in data and data[f] not in (None, ""):
            vals[key] = str(int_param(data, f, lo=lo, hi=hi))
    if "lob_mode" in data:
        if data["lob_mode"] not in ("auto", "fixed"):
            raise HTTPException(400, "lob_mode must be auto or fixed")
        vals["tenable_lob_mode"] = data["lob_mode"]
    if "import_va" in data:
        vals["tenable_import_va"] = "1" if data["import_va"] not in (False, "0", 0) else "0"
    if "first_pull" in data:
        if data["first_pull"] not in ("latest", "none", "all"):
            raise HTTPException(400, "first_pull must be latest, none or all")
        vals["tenable_first_pull"] = data["first_pull"]
    if isinstance(data.get("paths"), dict):
        vals["tenable_paths"] = json.dumps({k: v for k, v in data["paths"].items() if isinstance(v, str) and v.startswith("/")})
    if any(k in vals for k in ("tenable_url", "tenable_access_key", "tenable_secret_key", "tenable_platform")):
        st = cfg()["state"]
        st.pop("test_ok", None)
        st.pop("test_at", None)
        vals["tenable_state"] = json.dumps(st)
    _save(vals)
    return _public_cfg()


@router.put("/api/tenable/config")
def tenable_config_put(data: dict = Body(...)):
    """{platform, url, access_key, secret_key, verify_ssl, ca_path, interval_minutes, lob_mode, lob_id, import_va, first_pull,
    lookback_days, history_per_scan, page_size, stale_days, paths}. Keys are stored like other secrets and never sent back."""
    return save_config(data)


def test_connection(k=None, http=None):
    k = k or cfg()
    if not config.DEMO or http is not None:
        if not configured(k):
            return {"ok": False, "detail": "Enter the Tenable URL, access key and secret key first"}
    try:
        detail = client(k, http=http).test()
        _state(test_at=iso(now()), test_ok=True, error=None)
        return {"ok": True, "detail": detail}
    except Exception as e:  # noqa: BLE001
        _state(test_at=iso(now()), test_ok=False, error=str(e)[:300])
        return {"ok": False, "detail": str(e)[:300]}


@router.post("/api/tenable/test")
def tenable_test():
    return test_connection()


@router.post("/api/tenable/sync")
def tenable_sync_start():
    if not (configured() or config.DEMO):
        raise HTTPException(400, "Configure the Tenable connection first")
    with db.get_conn() as c:
        _ready(c)
    started = run_sync(trigger="manual")
    return {"started": started, "status": tenable_sync_status()}


@router.get("/api/tenable/sync/status")
def tenable_sync_status():
    return {**{k: v for k, v in STATUS.items() if k != "log"}, "log": STATUS["log"][-80:], "state": cfg()["state"]}


@router.get("/api/tenable/sync/log")
def tenable_sync_log(limit: int = 30):
    with db.get_conn() as c:
        _ready(c)
        rows = db.rows(c, "SELECT * FROM tenable_runs ORDER BY id DESC LIMIT ?", (max(1, min(200, limit)),))
    for r in rows:
        r["steps"] = db.jloads(r["steps"], [])
        r["log"] = db.jloads(r["log"], [])
    return {"rows": rows, "running": STATUS["running"]}


def _since(days):
    return iso(now() - timedelta(days=days))


@router.get("/api/tenable/summary")
def tenable_summary():
    k = cfg()
    with db.get_conn() as c:
        _ready(c)
        _fresh_match(c)
        last = db.one(c, """SELECT result_key, name, scanner, policy, finished_at, started_at, host_count, crit, high, med, low,
            new_findings, findings, va_jobs, status FROM tenable_scans WHERE finished_at<>'' AND status NOT IN ('Running','Error')
            ORDER BY finished_at DESC LIMIT 1""")
        if last:
            last["va_jobs"] = db.jloads(last["va_jobs"], [])
        win = {}
        for d in (7, 30):
            r = c.execute("""SELECT COUNT(*), COUNT(DISTINCT scan_id), SUM(COALESCE(host_count,0)), SUM(COALESCE(new_findings,0))
                             FROM tenable_scans WHERE finished_at>=?""", (_since(d),)).fetchone()
            hosts = c.execute("SELECT COUNT(DISTINCT ip) FROM tenable_scan_hosts WHERE scanned_at>=?", (_since(d),)).fetchone()[0]
            win[f"d{d}"] = {"results": r[0] or 0, "scans": r[1] or 0, "host_scans": r[2] or 0, "new_findings": r[3] or 0, "hosts": hosts}
        running = c.execute("SELECT COUNT(*) FROM tenable_scans WHERE LOWER(status) IN ('running','pending','queued','importing','paused')").fetchone()[0]
        stale = _since(k["stale_days"])
        cov = db.one(c, """SELECT COUNT(*) total, SUM(last_scan_at IS NOT NULL) scanned, SUM(last_scan_at>=?) recent,
            SUM(last_scan_at IS NULL) never, SUM(last_scan_at IS NOT NULL AND last_scan_at<?) stale FROM tenable_inv_cov""", (stale, stale))
        live = db.one(c, """SELECT COUNT(*) total, SUM(last_scan_at>=?) recent FROM tenable_inv_cov WHERE live='Live'""", (stale,))
        assets = db.one(c, """SELECT COUNT(*) total, SUM(in_inventory=1) matched, SUM(in_inventory=0) not_in_inventory,
            SUM(COALESCE(last_scan_at,'')<?) stale, SUM(COALESCE(last_auth_scan,'')<>'') authenticated FROM tenable_assets""", (stale,))
        sev = db.one(c, """SELECT SUM(sev_rank=4) critical, SUM(sev_rank=3) high, SUM(sev_rank=2) medium, SUM(sev_rank=1) low,
            COUNT(DISTINCT CASE WHEN sev_rank>=3 THEN ip END) hosts_crit_high FROM tenable_findings""")
        recent = db.rows(c, """SELECT result_key, name, scanner, status, started_at, finished_at, host_count, crit, high, med, low,
            new_findings, imported, import_note FROM tenable_scans ORDER BY COALESCE(NULLIF(finished_at,''), started_at) DESC LIMIT 8""")
        by_lob = db.rows(c, """SELECT v.lob_id, l.name lob, COUNT(*) total, SUM(v.last_scan_at>=?) recent, SUM(v.last_scan_at IS NULL) never
            FROM tenable_inv_cov v JOIN lobs l ON l.id=v.lob_id GROUP BY v.lob_id ORDER BY l.name""", (stale,))
        top = db.rows(c, """SELECT plugin_id, MAX(name) name, MAX(severity) severity, MAX(sev_rank) sev_rank, COUNT(DISTINCT ip) hosts,
            MAX(vpr) vpr FROM tenable_findings WHERE sev_rank>=3 GROUP BY plugin_id ORDER BY sev_rank DESC, hosts DESC LIMIT 10""")
    z = lambda d: {a: (b or 0) for a, b in (d or {}).items()}  # noqa: E731
    return {"status": status_brief(), "last_scan": last, "windows": win, "running": running, "coverage": z(cov), "live": z(live),
            "assets": z(assets), "severity": z(sev), "recent": recent, "by_lob": by_lob, "top": top, "stale_days": k["stale_days"],
            "sync": {"running": STATUS["running"], "started_at": STATUS["started_at"]}}


SCAN_SORTS = {"finished_at": "COALESCE(NULLIF(finished_at,''), started_at)", "name": "name COLLATE NOCASE", "host_count": "host_count",
              "crit": "crit", "high": "high", "new_findings": "new_findings", "status": "status", "scanner": "scanner"}


@router.get("/api/tenable/scans")
def tenable_scans(request: Request):
    p = dict(request.query_params)
    page, size = db.page_args(p)
    w, params = [], []
    q = (p.get("q") or "").strip()
    if q:
        w.append("(name LIKE ? OR policy LIKE ? OR scanner LIKE ? OR targets LIKE ?)")
        params += [f"%{q}%"] * 4
    st = p.get("status") or ""
    if st == "completed":
        w.append("LOWER(status) IN ('completed','complete','partial','imported','finished')")
    elif st == "running":
        w.append("LOWER(status) IN ('running','pending','queued','importing','paused')")
    elif st == "other":
        w.append("LOWER(status) NOT IN ('completed','complete','partial','imported','finished','running','pending','queued','importing','paused')")
    if p.get("imported") in ("0", "1", "2"):
        w.append("imported=?")
        params.append(int(p["imported"]))
    if p.get("days"):
        w.append("COALESCE(NULLIF(finished_at,''), started_at)>=?")
        params.append(_since(int_param(p, "days", lo=1, hi=3650)))
    where = ("WHERE " + " AND ".join(w)) if w else ""
    order = f"ORDER BY {SCAN_SORTS.get(p.get('sort') or '', SCAN_SORTS['finished_at'])} {'ASC' if p.get('dir') == 'asc' else 'DESC'}, result_key DESC"
    cols = """result_key, platform, scan_id, result_id, name, policy, scanner, targets, status, started_at, finished_at, host_count, crit, high,
              med, low, info, owner, repository, first_seen_at, imported, imported_at, import_note, va_jobs, findings, new_findings"""
    with db.get_conn() as c:
        _ready(c)
        total = c.execute(f"SELECT COUNT(*) FROM tenable_scans {where}", params).fetchone()[0]
        rows = db.rows(c, f"SELECT {cols} FROM tenable_scans {where} {order} LIMIT ? OFFSET ?", params + [size, (page - 1) * size])
    for r in rows:
        r["va_jobs"] = db.jloads(r["va_jobs"], [])
    return {"total": total, "rows": rows}


@router.get("/api/tenable/scans/{key}")
def tenable_scan_detail(key: str):
    with db.get_conn() as c:
        _ready(c)
        r = db.one(c, "SELECT * FROM tenable_scans WHERE result_key=?", (key,))
        if not r:
            raise HTTPException(404, "Unknown scan result")
        r["va_jobs"] = db.jloads(r["va_jobs"], [])
        r.pop("raw", None)
        r["hosts_in_inventory"] = c.execute("""SELECT COUNT(*) FROM tenable_scan_hosts h WHERE h.result_key=?
            AND EXISTS (SELECT 1 FROM inventory_current i WHERE i.ip=h.ip)""", (key,)).fetchone()[0]
        r["hosts_pulled"] = c.execute("SELECT COUNT(*) FROM tenable_scan_hosts WHERE result_key=?", (key,)).fetchone()[0]
        r["previous"] = db.one(c, """SELECT result_key, finished_at, host_count, crit, high FROM tenable_scans WHERE scan_id=? AND platform=?
            AND finished_at<? AND finished_at<>'' ORDER BY finished_at DESC LIMIT 1""", (r["scan_id"], r["platform"], r["finished_at"] or "9"))
        r["top"] = db.rows(c, """SELECT f.plugin_id, MAX(f.name) name, MAX(f.severity) severity, MAX(f.sev_rank) sev_rank, COUNT(DISTINCT f.ip) hosts
            FROM tenable_findings f WHERE f.result_key=? AND f.sev_rank>=2 GROUP BY f.plugin_id ORDER BY sev_rank DESC, hosts DESC LIMIT 15""", (key,))
    return r


HOST_SORTS = {"ip": "h.ip", "crit": "h.crit", "high": "h.high", "hostname": "h.hostname COLLATE NOCASE", "scanned_at": "h.scanned_at"}


@router.get("/api/tenable/scans/{key}/hosts")
def tenable_scan_hosts(key: str, request: Request):
    """Per scan result: which assets it covered, with their inventory match."""
    p = dict(request.query_params)
    page, size = db.page_args(p)
    w, params = ["h.result_key=?"], [key]
    q = (p.get("q") or "").strip()
    if q:
        w.append("(h.ip LIKE ? OR h.hostname LIKE ?)")
        params += [q + "%", f"%{q}%"]
    if p.get("in_inventory") == "0":
        w.append("NOT EXISTS (SELECT 1 FROM inventory_current i WHERE i.ip=h.ip)")
    order = f"ORDER BY {HOST_SORTS.get(p.get('sort') or '', 'h.crit DESC, h.high')} {'ASC' if p.get('dir') == 'asc' else 'DESC'}, h.ip"
    with db.get_conn() as c:
        _ready(c)
        where = "WHERE " + " AND ".join(w)
        total = c.execute(f"SELECT COUNT(*) FROM tenable_scan_hosts h {where}", params).fetchone()[0]
        rows = db.rows(c, f"""SELECT h.*, (SELECT l.name FROM inventory_current i JOIN lobs l ON l.id=i.lob_id WHERE i.ip=h.ip LIMIT 1) lob,
            (SELECT i.node_name FROM inventory_current i WHERE i.ip=h.ip LIMIT 1) node_name
            FROM tenable_scan_hosts h {where} {order} LIMIT ? OFFSET ?""", params + [size, (page - 1) * size])
    for r in rows:
        r["in_inventory"] = 1 if r["lob"] else 0
    return {"total": total, "rows": rows}


ASSET_SORTS = {"ip": "a.ip_num", "hostname": "a.hostname COLLATE NOCASE", "last_scan_at": "a.last_scan_at", "last_seen": "a.last_seen",
               "crit": "a.crit", "high": "a.high", "exposure_score": "a.exposure_score", "acr": "a.acr", "os": "a.os",
               "last_auth_scan": "a.last_auth_scan", "inv_lob": "a.inv_lob"}


@router.get("/api/tenable/assets")
def tenable_assets(request: Request):
    """Tenable assets. view: all | not_in_inventory | matched | stale (not scanned in stale_days, default the setting)."""
    p = dict(request.query_params)
    page, size = db.page_args(p)
    k = cfg()
    days = int_param(p, "stale_days", k["stale_days"], lo=1, hi=3650)
    w, params = [], []
    view = p.get("view") or "all"
    if view == "not_in_inventory":
        w.append("a.in_inventory=0")
    elif view == "matched":
        w.append("a.in_inventory=1")
    elif view == "stale":
        w.append("COALESCE(a.last_scan_at,'')<?")
        params.append(_since(days))
    if p.get("auth") == "1":
        w.append("COALESCE(a.last_auth_scan,'')<>''")
    elif p.get("auth") == "0":
        w.append("COALESCE(a.last_auth_scan,'')=''")
    if p.get("vulnerable") == "1":
        w.append("(COALESCE(a.crit,0)+COALESCE(a.high,0))>0")
    q = (p.get("q") or "").strip()
    if q:
        w.append("(a.ips LIKE ? OR a.hostname LIKE ? OR a.fqdn LIKE ? OR a.netbios LIKE ? OR a.os LIKE ? OR a.inv_node LIKE ?)")
        params += [q + "%"] + [f"%{q}%"] * 5
    where = ("WHERE " + " AND ".join(w)) if w else ""
    order = f"ORDER BY {ASSET_SORTS.get(p.get('sort') or '', 'a.crit DESC, a.high')} {'ASC' if p.get('dir') == 'asc' else 'DESC'}, a.ip_num"
    with db.get_conn() as c:
        _ready(c)
        _fresh_match(c)
        total = c.execute(f"SELECT COUNT(*) FROM tenable_assets a {where}", params).fetchone()[0]
        rows = db.rows(c, f"SELECT a.* FROM tenable_assets a {where} {order} LIMIT ? OFFSET ?", params + [size, (page - 1) * size])
    return {"total": total, "rows": rows}


COV_SORTS = {"ip": "v.ip_num", "node_name": "v.node_name COLLATE NOCASE", "last_scan_at": "v.last_scan_at", "lob": "l.name", "msp": "v.msp"}


@router.get("/api/tenable/coverage")
def tenable_coverage(request: Request):
    """Inventory assets and their last Tenable scan. view: never | stale (not in stale_days) | scanned | all; live=1, lob=<id>."""
    p = dict(request.query_params)
    page, size = db.page_args(p)
    k = cfg()
    days = int_param(p, "stale_days", k["stale_days"], lo=1, hi=3650)
    w, params = [], []
    view = p.get("view") or "stale"
    if view == "never":
        w.append("v.last_scan_at IS NULL")
    elif view == "stale":
        w.append("(v.last_scan_at IS NULL OR v.last_scan_at<?)")
        params.append(_since(days))
    elif view == "scanned":
        w.append("v.last_scan_at>=?")
        params.append(_since(days))
    if p.get("live") == "1":
        w.append("v.live='Live'")
    if p.get("lob"):
        w.append("v.lob_id=?")
        params.append(int_param(p, "lob", lo=0))
    q = (p.get("q") or "").strip()
    if q:
        w.append("(v.ip LIKE ? OR v.node_name LIKE ? OR v.msp LIKE ?)")
        params += [q + "%", f"%{q}%", f"%{q}%"]
    where = ("WHERE " + " AND ".join(w)) if w else ""
    order = f"ORDER BY {COV_SORTS.get(p.get('sort') or '', 'v.last_scan_at')} {'DESC' if p.get('dir') == 'desc' else 'ASC'}, v.ip_num"
    with db.get_conn() as c:
        _ready(c)
        _fresh_match(c)
        frm = "tenable_inv_cov v JOIN lobs l ON l.id=v.lob_id"
        total = c.execute(f"SELECT COUNT(*) FROM {frm} {where}", params).fetchone()[0]
        rows = db.rows(c, f"SELECT v.*, l.name lob FROM {frm} {where} {order} LIMIT ? OFFSET ?", params + [size, (page - 1) * size])
    return {"total": total, "rows": rows}


def asset_view(c, ips, hosts):
    """Contract used by Asset 360: {configured, last_scan:{name, finished_at, scanner}, counts:{critical,high,medium,low},
    findings:[top 50], tenable_asset:{...}} (+ scans: the results that covered these IPs, newest first)."""
    _ready(c)
    ipl = [x for x in dict.fromkeys(db.canon_ip(i) for i in ips if i) if x]
    hns = [x for x in dict.fromkeys(db.norm_hostname(h) for h in hosts if h) if x]
    asset = None
    if ipl:
        asset = db.one(c, f"""SELECT a.* FROM tenable_asset_ips i JOIN tenable_assets a ON a.asset_key=i.asset_key
                              WHERE i.ip IN ({','.join('?' * len(ipl))}) ORDER BY a.last_seen DESC LIMIT 1""", ipl)
    if not asset and hns:
        asset = db.one(c, f"SELECT * FROM tenable_assets WHERE hostname_norm IN ({','.join('?' * len(hns))}) ORDER BY last_seen DESC LIMIT 1", hns)
    if asset:
        ipl = list(dict.fromkeys(ipl + [x.strip() for x in (asset.get("ips") or "").split(",") if x.strip()]))
    if not ipl and hns:
        ipl = [r[0] for r in c.execute(f"SELECT DISTINCT ip FROM tenable_scan_hosts WHERE LOWER(hostname) IN ({','.join('?' * len(hns))})", hns)]
    k = cfg()
    out = {"configured": configured(k) or config.DEMO, "platform": PLATFORMS[k["platform"]], "last_scan": None,
           "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0}, "findings": [], "tenable_asset": asset, "scans": []}
    if not ipl:
        return out
    ph = ",".join("?" * len(ipl))
    out["scans"] = db.rows(c, f"""SELECT h.ip, h.scanned_at, h.crit, h.high, h.med, h.low, s.result_key, s.name, s.scanner, s.policy, s.finished_at
        FROM tenable_scan_hosts h LEFT JOIN tenable_scans s ON s.result_key=h.result_key WHERE h.ip IN ({ph})
        ORDER BY h.scanned_at DESC LIMIT 20""", ipl)
    last = out["scans"][0] if out["scans"] else None
    if last:
        out["last_scan"] = {"name": last["name"], "finished_at": last["finished_at"] or last["scanned_at"], "scanner": last["scanner"],
                            "policy": last["policy"], "result_key": last["result_key"], "ip": last["ip"]}
    elif asset and asset.get("last_scan_at"):
        out["last_scan"] = {"name": asset.get("last_scan_name"), "finished_at": asset["last_scan_at"], "scanner": None, "policy": None,
                            "result_key": asset.get("last_scan_key"), "ip": asset.get("ip")}
    cnt = c.execute(f"""SELECT SUM(sev_rank=4), SUM(sev_rank=3), SUM(sev_rank=2), SUM(sev_rank=1) FROM tenable_findings WHERE ip IN ({ph})""",
                    ipl).fetchone()
    out["counts"] = {"critical": cnt[0] or 0, "high": cnt[1] or 0, "medium": cnt[2] or 0, "low": cnt[3] or 0}
    if not any(out["counts"].values()) and asset:
        out["counts"] = {"critical": asset.get("crit") or 0, "high": asset.get("high") or 0, "medium": asset.get("med") or 0,
                         "low": asset.get("low") or 0}
    out["findings"] = db.rows(c, f"""SELECT ip, plugin_id, name, severity, sev_rank, port, protocol, cve, exploit, vpr, cvss, first_seen, last_seen,
        result_key FROM tenable_findings WHERE ip IN ({ph}) AND sev_rank>=1 ORDER BY sev_rank DESC, COALESCE(vpr,0) DESC, name LIMIT 50""", ipl)
    return out


@router.get("/api/tenable/asset")
def tenable_asset(ips: str = "", hosts: str = ""):
    split = lambda v: [x for x in re.split(r"[\s,;|]+", v or "") if x][:50]  # noqa: E731
    with db.get_conn() as c:
        return asset_view(c, split(ips), split(hosts))
