"""Seceon aiXDR / OTM over its REST API, NEDR (network detection and response) included: alerts, incidents, the network
assets NEDR sees, threat indicators, top talkers and collector health — pulled on a schedule, stored, and joined with the
asset registry so the console can answer "seen on the network but not in the inventory", "seen by NDR but no EDR agent"
and "inventory assets NDR has not seen for N days".

Seceon does not publish its REST API, and paths / field names differ between versions and deployments. So everything about
the API is configurable (Seceon NDR page → Settings):
  * base URL, auth (API key in a header whose name you choose / bearer token / basic user + password / OAuth 2 client
    credentials with a token URL), tenant / organisation id (sent as a header and substituted for {tenant} in paths),
    verify TLS + an optional CA bundle path
  * per dataset: on / off, endpoint path, the JSON path of the list in the response, the "since" query parameter for
    incremental pulls and extra query parameters
  * paging: page number / offset / cursor (or none), parameter names, page size, page limit, and the time format of "since"
The paths in DATASETS are DEFAULTS TO CHECK against the customer's Seceon API documentation (or ask Seceon support for the
REST API guide of the installed version). Field names are mapped leniently by alias (ALIASES here, seceon.ALIASES for alerts),
so a different spelling of a field usually needs no change.

Alerts pulled over the API go to the same ndr_alerts table as the webhook / upload ones and are de-duplicated with them by
Seceon's alert id. Nothing is ever sent anywhere except the Seceon URL configured here. Sample-data mode (DEMO=1, Seceon not
configured) simulates every dataset, matched to the sample inventory plus unknown devices."""
import hashlib
import ipaddress
import json
import os
import random
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlparse

import requests
from fastapi import APIRouter, Body, HTTPException, Request

from . import config, db
from .params import int_param
from . import seceon

router = APIRouter()
ISO = "%Y-%m-%dT%H:%M:%SZ"
UA = "aether-edr-console/seceon"

# ------------------------------------------------------------------ settings (registered with the app's settings table)
SETTINGS = {
    "seceon_url": "", "seceon_auth": "apikey", "seceon_api_key_header": "X-API-Key", "seceon_api_key": "",
    "seceon_token": "", "seceon_user": "", "seceon_password": "",
    "seceon_oauth_url": "", "seceon_client_id": "", "seceon_client_secret": "", "seceon_oauth_scope": "",
    "seceon_tenant": "", "seceon_tenant_header": "X-Tenant-Id",
    "seceon_verify_ssl": "1", "seceon_ca_path": "",
    "seceon_pull_minutes": "15", "seceon_page_size": "500", "seceon_max_pages": "40", "seceon_first_days": "7",
    "seceon_page_style": "page",          # page | offset | cursor | none
    "seceon_page_param": "page", "seceon_page_start": "1", "seceon_size_param": "limit", "seceon_offset_param": "offset",
    "seceon_cursor_param": "cursor", "seceon_cursor_field": "",
    "seceon_since_format": "iso",         # iso | epoch | epoch_ms
    "seceon_unseen_days": "7",            # an inventory asset NEDR has not seen for this long is a gap
    "seceon_datasets": "{}",              # per-dataset overrides (JSON)
    "seceon_state": "{}",                 # cursors, last pull / test / webhook times (JSON, written by the console)
}
SECRETS = {"seceon_api_key", "seceon_token", "seceon_password", "seceon_client_secret"}
for _k, _v in SETTINGS.items():
    config.DEFAULT_SETTINGS.setdefault(_k, _v)
config.SECRET_SETTINGS.update(SECRETS)
AUTH_TYPES = ("apikey", "bearer", "basic", "oauth")
PAGE_STYLES = ("page", "offset", "cursor", "none")
SINCE_FORMATS = ("iso", "epoch", "epoch_ms")

# Default endpoint per dataset: CHECK THESE against the Seceon REST API guide of the installed version.
DATASETS = {
    "alerts": {"label": "Alerts / detections", "path": "/api/v1/alerts", "list_path": "", "since_param": "start_time", "params": ""},
    "incidents": {"label": "Incidents / cases", "path": "/api/v1/incidents", "list_path": "", "since_param": "updated_after", "params": ""},
    "assets": {"label": "NEDR network assets", "path": "/api/v1/nedr/assets", "list_path": "", "since_param": "last_seen_after", "params": ""},
    "indicators": {"label": "Threat indicators", "path": "/api/v1/nedr/threat-indicators", "list_path": "", "since_param": "last_seen_after",
                   "params": ""},
    "flows": {"label": "Top talkers / flows", "path": "/api/v1/nedr/top-talkers", "list_path": "", "since_param": "", "params": "window=24h"},
    "collectors": {"label": "Collector / sensor health", "path": "/api/v1/collectors", "list_path": "", "since_param": "", "params": ""},
}
ORDER = list(DATASETS)
STEPS = [(k, DATASETS[k]["label"]) for k in ORDER] + [("match", "Match with the asset registry"), ("trend", "Daily trend")]
KEEP_DAYS = 14   # flow snapshots and collector history
STATUS = {"running": False, "started_at": None, "finished_at": None, "steps": [], "error": None, "message": None, "trigger": None}
_LOCK = threading.Lock()
_STATE_LOCK = threading.Lock()
_sleep = time.sleep   # tests replace it

# Field aliases (normalised: lower case, letters and digits only). Alerts use seceon.ALIASES.
ALIASES = {
    "incident": {
        "id": ["incidentid", "caseid", "id", "uuid", "ticketid", "number", "incidentno"],
        "title": ["title", "name", "incidentname", "casename", "summary", "headline"],
        "severity": ["severity", "severityname", "priority", "risk", "risklevel", "threatlevel", "score"],
        "status": ["status", "state", "stage", "workflowstatus"],
        "owner": ["owner", "assignee", "assignedto", "analyst", "assigneduser", "ownername"],
        "tactic": ["tactic", "mitretactic", "killchainphase", "killchain", "category"],
        "technique": ["technique", "mitretechnique", "techniqueid", "mitreid", "mitre"],
        "created_at": ["createdat", "created", "createdtime", "opentime", "openedat", "starttime", "firstseen", "time", "timestamp"],
        "updated_at": ["updatedat", "updated", "modified", "modifiedat", "lastupdated", "lastseen", "closedat", "endtime"],
        "alert_count": ["alertcount", "numalerts", "alertscount", "eventcount", "count"],
        "description": ["description", "details", "narrative", "summary"],
    },
    "asset": {
        "ip": ["ip", "ipaddress", "ipaddr", "ipv4", "address", "hostip", "entityip", "assetip"],
        "hostname": ["hostname", "host", "fqdn", "dnsname", "devicename", "name", "entityname", "assetname"],
        "mac": ["mac", "macaddress", "macaddr", "hwaddress"],
        "os": ["os", "osname", "operatingsystem", "platform", "osversion"],
        "device_type": ["devicetype", "assettype", "deviceclass", "entitytype", "type", "category", "role"],
        "risk_score": ["riskscore", "risk", "score", "threatscore", "riskrating"],
        "first_seen": ["firstseen", "firstseenat", "discovered", "discoveredat", "created", "createdat"],
        "last_seen": ["lastseen", "lastseenat", "lastactivity", "lastactive", "lasttime", "updated", "updatedat"],
        "vendor": ["vendor", "manufacturer", "macvendor"],
        "zone": ["zone", "segment", "subnet", "vlan", "network", "site", "location"],
    },
    "indicator": {
        "value": ["indicator", "ioc", "value", "observable", "ip", "domain", "url", "hash", "address"],
        "type": ["indicatortype", "ioctype", "type", "kind", "observabletype"],
        "threat_type": ["threattype", "threat", "category", "malwarefamily", "classification", "tags"],
        "confidence": ["confidence", "reputation", "score"],
        "severity": ["severity", "risk", "threatlevel", "priority"],
        "source": ["source", "feed", "provider", "intelsource"],
        "first_seen": ["firstseen", "firstseenat", "created", "createdat"],
        "last_seen": ["lastseen", "lastseenat", "lasthit", "updated", "updatedat"],
        "hits": ["hits", "hitcount", "matches", "occurrences", "eventcount", "count"],
    },
    "flow": {
        "src_ip": ["srcip", "sourceip", "src", "source", "clientip", "internalip", "localip", "ip"],
        "dst_ip": ["dstip", "destinationip", "dst", "destination", "serverip", "remoteip", "externalip", "peerip", "peer"],
        "bytes_out": ["bytesout", "txbytes", "sentbytes", "bytessent", "outbytes", "upload", "egressbytes"],
        "bytes_in": ["bytesin", "rxbytes", "receivedbytes", "bytesreceived", "inbytes", "download", "ingressbytes"],
        "bytes": ["bytes", "totalbytes", "volume", "traffic"],
        "packets": ["packets", "pkts", "totalpackets"],
        "sessions": ["sessions", "flows", "flowcount", "connections", "conncount", "count"],
        "ports": ["ports", "dstports", "dstport", "destinationport", "port", "service", "services"],
        "protocol": ["protocol", "proto", "application", "app", "appname"],
        "country": ["country", "dstcountry", "geo", "geolocation", "countrycode"],
    },
    "collector": {
        "name": ["name", "collectorname", "sensorname", "hostname", "host", "id"],
        "ip": ["ip", "ipaddress", "address", "collectorip"],
        "type": ["type", "collectortype", "sensortype", "kind", "role"],
        "status": ["status", "state", "health", "healthstatus", "connectionstatus"],
        "eps": ["eps", "eventspersecond", "rate", "fps", "flowspersecond"],
        "last_data": ["lastdata", "lastdataat", "lasteventtime", "lastevent", "lastseen", "lastheartbeat", "lastcontact", "updated"],
        "version": ["version", "softwareversion", "build"],
    },
}
LIST_KEYS = ("data", "items", "results", "records", "rows", "hits", "alerts", "incidents", "cases", "assets", "entities", "devices",
             "indicators", "iocs", "flows", "talkers", "toptalkers", "collectors", "sensors", "content", "list", "value")
CURSOR_KEYS = ("nextcursor", "cursor", "next", "nextpagetoken", "nexttoken", "scrollid", "nextpage", "continuationtoken")
_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
                                              "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]


def now():
    return datetime.now(timezone.utc)


def iso(d):
    return d.strftime(ISO)


def _n(h):
    return re.sub(r"[^a-z0-9]", "", str(h or "").lower())


@db.schema_once
def ensure(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS seceon_incidents (id TEXT PRIMARY KEY, title TEXT, severity TEXT, status TEXT, owner TEXT, tactic TEXT,
        technique TEXT, created_at TEXT, updated_at TEXT, alert_count INTEGER, alert_ids TEXT, ips TEXT, hosts TEXT, description TEXT,
        raw TEXT, fetched_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_sci_updated ON seceon_incidents(updated_at);
    CREATE INDEX IF NOT EXISTS ix_sci_created ON seceon_incidents(created_at);
    CREATE INDEX IF NOT EXISTS ix_sci_status ON seceon_incidents(status);
    CREATE TABLE IF NOT EXISTS seceon_incident_assets (incident_id TEXT, ip TEXT, PRIMARY KEY (incident_id, ip));
    CREATE INDEX IF NOT EXISTS ix_scia_ip ON seceon_incident_assets(ip);
    CREATE TABLE IF NOT EXISTS seceon_assets (key TEXT PRIMARY KEY, ip TEXT, hostname TEXT, hostname_norm TEXT, mac TEXT, os TEXT,
        device_type TEXT, risk_score REAL, first_seen TEXT, last_seen TEXT, vendor TEXT, zone TEXT, internal INTEGER,
        reg_key TEXT, reg_name TEXT, lob TEXT, in_inventory INTEGER DEFAULT 0, in_edr INTEGER DEFAULT 0, edr_status TEXT, matched_by TEXT,
        raw TEXT, fetched_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_sca_ip ON seceon_assets(ip, last_seen);
    CREATE INDEX IF NOT EXISTS ix_sca_host ON seceon_assets(hostname_norm);
    CREATE INDEX IF NOT EXISTS ix_sca_seen ON seceon_assets(last_seen);
    CREATE INDEX IF NOT EXISTS ix_sca_gap ON seceon_assets(in_inventory, in_edr);
    CREATE TABLE IF NOT EXISTS seceon_indicators (key TEXT PRIMARY KEY, type TEXT, value TEXT, threat_type TEXT, confidence TEXT,
        severity TEXT, source TEXT, first_seen TEXT, last_seen TEXT, hits INTEGER, internal_ips TEXT, raw TEXT, fetched_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_sciv_seen ON seceon_indicators(last_seen);
    CREATE INDEX IF NOT EXISTS ix_sciv_value ON seceon_indicators(value);
    CREATE TABLE IF NOT EXISTS seceon_indicator_hits (indicator_key TEXT, ip TEXT, last_seen TEXT, PRIMARY KEY (indicator_key, ip));
    CREATE INDEX IF NOT EXISTS ix_scih_ip ON seceon_indicator_hits(ip);
    CREATE TABLE IF NOT EXISTS seceon_flows (pulled_at TEXT, src_ip TEXT, dst_ip TEXT, direction TEXT, bytes_out INTEGER, bytes_in INTEGER,
        bytes INTEGER, packets INTEGER, sessions INTEGER, ports TEXT, protocol TEXT, country TEXT, raw TEXT);
    CREATE INDEX IF NOT EXISTS ix_scf_at ON seceon_flows(pulled_at, bytes);
    CREATE INDEX IF NOT EXISTS ix_scf_src ON seceon_flows(src_ip, pulled_at);
    CREATE INDEX IF NOT EXISTS ix_scf_dst ON seceon_flows(dst_ip, pulled_at);
    CREATE TABLE IF NOT EXISTS seceon_collectors (name TEXT PRIMARY KEY, ip TEXT, type TEXT, status TEXT, eps REAL, last_data TEXT,
        version TEXT, raw TEXT, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS seceon_collector_history (at TEXT, name TEXT, status TEXT, eps REAL, PRIMARY KEY (at, name));
    CREATE TABLE IF NOT EXISTS seceon_daily (day TEXT, metric TEXT, n REAL, PRIMARY KEY (day, metric));
    CREATE TABLE IF NOT EXISTS seceon_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT, finished_at TEXT, status TEXT,
        trigger TEXT, steps TEXT, message TEXT);
    """)


# ------------------------------------------------------------------ configuration
def state():
    return db.jloads(db.get_settings().get("seceon_state"), {}) or {}


def remember(upd, c=None):
    """Merge values into the stored sync state (cursors, last pull / test / webhook times). Pass the connection when the caller
    holds an open write on it (a second connection would wait for that write)."""
    with _STATE_LOCK:
        cur = db.jloads(db.get_settings(c).get("seceon_state"), {}) or {}
        cur.update(upd)
        _put({"seceon_state": json.dumps(cur, default=str)}, c)


def _put(vals, c=None):
    if c is None:
        with db.get_conn() as c2:
            return _put(vals, c2)
    for k, v in vals.items():
        c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (k, str(v)))


def datasets(s=None):
    s = s if s is not None else db.get_settings()
    over = db.jloads(s.get("seceon_datasets"), {}) or {}
    out = {}
    for k in ORDER:
        d = dict(DATASETS[k], enabled=True)
        for f in ("enabled", "path", "list_path", "since_param", "params"):
            if f in (over.get(k) or {}):
                d[f] = over[k][f]
        d["enabled"] = bool(d["enabled"]) and str(d["enabled"]) not in ("0", "false", "False")
        d["default_path"] = DATASETS[k]["path"]
        out[k] = d
    return out


def cfg():
    s = db.get_settings()

    def num(key, lo, hi):
        try:
            return max(lo, min(hi, int(float(s.get(key) or SETTINGS[key]))))
        except ValueError:
            return int(SETTINGS[key])
    return {
        "url": (s.get("seceon_url") or "").rstrip("/"), "auth": s.get("seceon_auth") or "apikey",
        "api_key_header": s.get("seceon_api_key_header") or "X-API-Key", "api_key": s.get("seceon_api_key") or "",
        "token": s.get("seceon_token") or "", "user": s.get("seceon_user") or "", "password": s.get("seceon_password") or "",
        "oauth_url": s.get("seceon_oauth_url") or "", "client_id": s.get("seceon_client_id") or "",
        "client_secret": s.get("seceon_client_secret") or "", "scope": s.get("seceon_oauth_scope") or "",
        "tenant": s.get("seceon_tenant") or "", "tenant_header": s.get("seceon_tenant_header") or "",
        "verify_ssl": (s.get("seceon_verify_ssl") or "1") != "0", "ca_path": s.get("seceon_ca_path") or "",
        "minutes": num("seceon_pull_minutes", 0, 1440), "page_size": num("seceon_page_size", 1, 5000),
        "max_pages": num("seceon_max_pages", 1, 1000), "first_days": num("seceon_first_days", 1, 90),
        "page_style": s.get("seceon_page_style") or "page", "page_param": s.get("seceon_page_param") or "page",
        "page_start": num("seceon_page_start", 0, 1), "size_param": s.get("seceon_size_param") or "limit",
        "offset_param": s.get("seceon_offset_param") or "offset", "cursor_param": s.get("seceon_cursor_param") or "cursor",
        "cursor_field": s.get("seceon_cursor_field") or "", "since_format": s.get("seceon_since_format") or "iso",
        "unseen_days": num("seceon_unseen_days", 1, 365), "datasets": datasets(s),
    }


def _has_auth(c):
    return {"apikey": bool(c["api_key"]), "bearer": bool(c["token"]), "basic": bool(c["user"] and c["password"]),
            "oauth": bool(c["oauth_url"] and c["client_id"] and c["client_secret"])}.get(c["auth"], False)


def configured(c=None):
    c = c or cfg()
    return bool(c["url"]) and _has_auth(c)


def simulated(c=None):
    return config.DEMO and not configured(c)


def public_config():
    """The API settings for the browser: secrets reported as *_set booleans, never their values."""
    c, st = cfg(), state()
    out = {k: v for k, v in c.items() if k not in ("api_key", "token", "password", "client_secret", "datasets")}
    out.update(api_key_set=bool(c["api_key"]), token_set=bool(c["token"]), password_set=bool(c["password"]),
               client_secret_set=bool(c["client_secret"]), configured=configured(c), simulated=simulated(c), demo=config.DEMO,
               datasets=[{"key": k, **{f: d[f] for f in ("label", "enabled", "path", "default_path", "list_path", "since_param", "params")}}
                         for k, d in c["datasets"].items()],
               last_pull=st.get("sync_at"), last_pull_ok=st.get("sync_ok"), last_test=st.get("test_at"), last_test_ok=st.get("test_ok"),
               last_test_detail=st.get("test_detail"), last_webhook=st.get("webhook_at"),
               auth_types=list(AUTH_TYPES), page_styles=list(PAGE_STYLES), since_formats=list(SINCE_FORMATS))
    return out


# ------------------------------------------------------------------ HTTP client
class SeceonError(Exception):
    pass


class Client:
    """A small Seceon REST client: auth, tenant header, TLS options, retries on 429 / 5xx, paging."""

    def __init__(self, c):
        if not c["url"]:
            raise SeceonError("Seceon is not configured: enter the Seceon URL")
        if urlparse(c["url"]).scheme not in ("http", "https"):
            raise SeceonError("The Seceon URL must start with https:// (or http://)")
        if not _has_auth(c):
            raise SeceonError(f"Enter the credentials for the chosen authentication ({c['auth']})")
        self.c = c
        self.host = urlparse(c["url"]).netloc.lower()
        self.verify = c["ca_path"] if (c["verify_ssl"] and c["ca_path"]) else c["verify_ssl"]
        self.timeout = (10, 90)
        self._tok, self._tok_exp = None, 0.0
        self.requests = 0

    # -- auth
    def _oauth_token(self, force=False):
        if self._tok and not force and time.time() < self._tok_exp:
            return self._tok
        data = {"grant_type": "client_credentials", "client_id": self.c["client_id"], "client_secret": self.c["client_secret"]}
        if self.c["scope"]:
            data["scope"] = self.c["scope"]
        r = self._send("POST", self.c["oauth_url"], data=data, auth_ok=False)
        try:
            j = r.json()
        except ValueError:
            raise SeceonError(f"OAuth token URL did not return JSON (HTTP {r.status_code})")
        tok = j.get("access_token") or j.get("token") or (j.get("data") or {}).get("access_token") if isinstance(j, dict) else None
        if not tok:
            raise PermissionError("OAuth: no access_token in the token response")
        try:
            ttl = float(j.get("expires_in") or 3600)
        except (TypeError, ValueError):
            ttl = 3600
        self._tok, self._tok_exp = tok, time.time() + max(30, ttl - 60)
        return tok

    def headers(self):
        h = {"Accept": "application/json", "User-Agent": UA}
        a = self.c["auth"]
        if a == "apikey":
            h[self.c["api_key_header"] or "X-API-Key"] = self.c["api_key"]
        elif a == "bearer":
            h["Authorization"] = f"Bearer {self.c['token']}"
        elif a == "oauth":
            h["Authorization"] = f"Bearer {self._oauth_token()}"
        if self.c["tenant"] and self.c["tenant_header"]:
            h[self.c["tenant_header"]] = self.c["tenant"]
        return h

    def _send(self, method, url, params=None, data=None, auth_ok=True):
        """One request with up to 3 retries on 429 / 5xx / connection resets (Retry-After honoured, 30 s at most)."""
        if urlparse(url).netloc.lower() != self.host and url != self.c["oauth_url"]:
            raise SeceonError("Refusing to call a host other than the configured Seceon URL")
        refreshed = False
        for attempt in range(4):
            kw = {"params": params, "timeout": self.timeout, "verify": self.verify}
            if data is not None:
                kw["data"] = data
            if auth_ok:
                kw["headers"] = self.headers()
                if self.c["auth"] == "basic":
                    kw["auth"] = (self.c["user"], self.c["password"])
            else:
                kw["headers"] = {"Accept": "application/json", "User-Agent": UA}
            self.requests += 1
            try:
                r = requests.request(method, url, **kw)
            except (requests.ConnectionError, requests.Timeout) as e:
                if attempt < 3:
                    _sleep(min(2 ** attempt, 30))
                    continue
                raise SeceonError(f"Could not reach Seceon: {str(e)[:200]}") from e
            if r.status_code == 401 and auth_ok and self.c["auth"] == "oauth" and not refreshed:
                refreshed = True
                self._oauth_token(force=True)
                continue
            if (r.status_code == 429 or r.status_code >= 500) and attempt < 3:
                try:
                    wait = float(r.headers.get("Retry-After") or 0)
                except (TypeError, ValueError):
                    wait = 0
                _sleep(min(30, wait or 2 ** attempt))
                continue
            break
        if r.status_code in (401, 403):
            raise PermissionError(f"Seceon refused the request (HTTP {r.status_code}): check the credentials, tenant and the "
                                  f"account's API permissions")
        if r.status_code == 404:
            raise LookupError(f"{urlparse(url).path} was not found (HTTP 404): check this endpoint path against your Seceon API guide")
        if r.status_code >= 400:
            raise SeceonError(f"Seceon returned HTTP {r.status_code}: {r.text[:160]}")
        return r

    def get_json(self, url, params=None):
        r = self._send("GET", url, params=params)
        try:
            return r.json()
        except ValueError:
            raise SeceonError(f"Seceon did not return JSON for {urlparse(url).path} (content-type {r.headers.get('content-type')})")

    # -- datasets
    def url_for(self, path):
        path = (path or "").replace("{tenant}", self.c["tenant"])
        if path.startswith(("http://", "https://")):
            return path
        return self.c["url"] + "/" + path.lstrip("/")

    def fetch(self, ds, since=None, limit=None):
        """Every item of one dataset (all pages, up to max_pages). Returns (items, pages, truncated)."""
        c = self.c
        url = self.url_for(ds["path"])
        base = dict(parse_qsl(ds.get("params") or "", keep_blank_values=True))
        if since is not None and ds.get("since_param"):
            base[ds["since_param"]] = fmt_since(since, c["since_format"])
        size = limit or c["page_size"]
        style = c["page_style"] if c["page_style"] in PAGE_STYLES else "page"
        page, offset, cursor, next_url = c["page_start"], 0, None, None
        items, pages = [], 0
        for _ in range(1 if limit else c["max_pages"]):
            p = dict(base)
            if style == "page":
                p.update({c["page_param"]: page, c["size_param"]: size})
            elif style == "offset":
                p.update({c["offset_param"]: offset, c["size_param"]: size})
            elif style == "cursor":
                p[c["size_param"]] = size
                if cursor:
                    p[c["cursor_param"]] = cursor
            body = self.get_json(next_url, None) if next_url else self.get_json(url, p)
            pages += 1
            got = extract_list(body, ds.get("list_path"))
            items += got
            if style == "none" or not got or limit:
                return items, pages, False
            if style == "cursor":
                nxt = find_cursor(body, c["cursor_field"])
                if not nxt:
                    return items, pages, False
                if str(nxt).startswith(("http://", "https://", "/")):
                    next_url = self.url_for(str(nxt)) if str(nxt).startswith("/") else str(nxt)
                    if urlparse(next_url).netloc.lower() != self.host:
                        return items, pages, False   # a "next" link to another host is never followed
                else:
                    cursor = nxt
                continue
            total = _total(body)
            offset += len(got)
            page += 1
            if len(got) < size or (total is not None and offset >= total):
                return items, pages, False
        return items, pages, True


def fmt_since(d, f):
    if f == "epoch":
        return str(int(d.timestamp()))
    if f == "epoch_ms":
        return str(int(d.timestamp() * 1000))
    return iso(d)


def _dig(obj, path):
    for part in [p for p in str(path).split(".") if p]:
        if isinstance(obj, dict):
            obj = obj.get(part)
        elif isinstance(obj, list) and part.isdigit() and int(part) < len(obj):
            obj = obj[int(part)]
        else:
            return None
    return obj


def extract_list(body, list_path=""):
    """The list of records in a response: at list_path when set, else the body itself (a list) or the first list found under a
    common key (data / items / results / …), one level deep (data.items)."""
    if list_path:
        got = _dig(body, list_path)
        return [x for x in got if isinstance(x, dict)] if isinstance(got, list) else []
    if isinstance(body, list):
        return [x for x in body if isinstance(x, dict)]
    if not isinstance(body, dict):
        return []
    norm = {_n(k): v for k, v in body.items()}
    for k in LIST_KEYS:
        v = norm.get(k)
        if isinstance(v, list):
            return [x for x in v if isinstance(x, dict)]
    for k in LIST_KEYS:
        v = norm.get(k)
        if isinstance(v, dict):
            inner = extract_list(v)
            if inner:
                return inner
    return []


def find_cursor(body, field=""):
    if not isinstance(body, dict):
        return None
    if field:
        v = _dig(body, field)
        return v if v not in (None, "", False) else None
    for scope in (body, body.get("meta"), body.get("paging"), body.get("pagination"), body.get("links"), body.get("_links")):
        if isinstance(scope, dict):
            norm = {_n(k): v for k, v in scope.items()}
            for k in CURSOR_KEYS:
                v = norm.get(k)
                if isinstance(v, dict):
                    v = v.get("href")
                if v not in (None, "", False) and not isinstance(v, (dict, list, bool)):
                    return v
    return None


def _total(body):
    if not isinstance(body, dict):
        return None
    for scope in (body, body.get("meta"), body.get("paging"), body.get("pagination")):
        if isinstance(scope, dict):
            for k, v in scope.items():
                if _n(k) in ("total", "totalcount", "totalrecords", "totalitems", "totalhits") and isinstance(v, (int, float)) and not isinstance(v, bool):
                    return int(v)
    return None


# ------------------------------------------------------------------ lenient field mapping
def flat(obj):
    """Scalar fields of a record keyed by normalised name, as (primary, nested). Primary: top-level fields, nested fields under their
    parent's name ({"mitre": {"tactic": x}} -> mitretactic) and an object field by its name / value / id ({"assignee": {"name": x}}
    -> assignee). Nested: inner fields by their own name (outer ones first), used only when no primary field matches."""
    prim, sec = {}, {}

    def walk(o, depth, prefix):
        for k, v in o.items():
            nk = _n(k)
            if isinstance(v, dict):
                inner = {_n(a): b for a, b in v.items() if not isinstance(b, (dict, list))}
                rep = next((inner[x] for x in ("name", "displayname", "value", "ip", "address", "id") if inner.get(x) not in (None, "")), None)
                if rep is not None:
                    prim.setdefault(prefix + nk, rep)
            elif not isinstance(v, list):
                if prefix:
                    prim.setdefault(prefix + nk, v)
                    sec.setdefault(nk, v)
                else:
                    prim[nk] = v
        if depth < 3:
            for k, v in o.items():
                if isinstance(v, dict):
                    walk(v, depth + 1, prefix + _n(k))
    if isinstance(obj, dict):
        walk(obj, 0, "")
    return prim, sec


def pick(fl, keys):
    prim, sec = fl
    for scope in (prim, sec):
        v = next((scope[a] for a in keys if a in scope and scope[a] not in (None, "")), None)
        if v is not None:
            return v
    return ""


def mapped(kind, obj):
    fl = flat(obj)
    return {k: pick(fl, keys) for k, keys in ALIASES[kind].items()}


def _list_vals(obj, keys, want=("ip", "ipaddress", "address", "value", "id", "hostname", "name")):
    """Values of list fields (a list of strings, or of objects whose ip / id / name is taken), from the record and one level down."""
    out = []

    def scan(o, depth):
        if not isinstance(o, dict) or depth > 1:
            return
        for k, v in o.items():
            if isinstance(v, list) and _n(k) in keys:
                for x in v:
                    if isinstance(x, dict):
                        fx = {_n(a): b for a, b in x.items() if not isinstance(b, (dict, list))}
                        val = next((fx[w] for w in want if fx.get(w) not in (None, "")), None)
                        if val is not None:
                            out.append(str(val))
                    elif x not in (None, ""):
                        out.append(str(x))
            elif isinstance(v, dict):
                scan(v, depth + 1)
    scan(obj, 0)
    return out


def ts(v):
    """Any timestamp (ISO text, epoch seconds or milliseconds) -> ISO UTC, '' when unknown."""
    if v in (None, ""):
        return ""
    if isinstance(v, (int, float)) and not isinstance(v, bool) or re.fullmatch(r"\d{9,13}(\.\d+)?", str(v).strip()):
        x = float(v)
        x = x / 1000 if x > 1e11 else x
        try:
            return iso(datetime.fromtimestamp(x, timezone.utc))
        except (OverflowError, OSError, ValueError):
            return ""
    return db.parse_ts(str(v))


def _num(v):
    try:
        return float(str(v).replace(",", "").strip())
    except (TypeError, ValueError):
        return None


def _int(v):
    x = _num(v)
    return int(x) if x is not None else None


def is_ip(v):
    return bool(v) and db.is_ip(v)


def internal_ip(ip, known=()):
    if not ip:
        return False
    if ip in known:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in _INTERNAL if n.version == a.version)


def _raw(obj):
    return json.dumps(obj, default=str)[:6000]


# ------------------------------------------------------------------ store each dataset
def store_alerts(c, items, source="api"):
    stamp, rows = db.now_iso(), []
    for a in items:
        fl = flat(a)
        d = {k: pick(fl, keys) for k, keys in seceon.WEBHOOK_KEYS.items()}
        if not (d["name"] or d["src_ip"] or d["dst_ip"]):
            continue
        if isinstance(d["created_at"], (int, float)) or re.fullmatch(r"\d{9,13}", str(d["created_at"] or "")):
            d["created_at"] = ts(d["created_at"])
        d["_raw"] = a
        rows.append(seceon._row(d, stamp, source))
    seceon._store(c, rows)
    return len(rows)


def store_incidents(c, items):
    stamp, n = db.now_iso(), 0
    for obj in items:
        m = mapped("incident", obj)
        if not (m["id"] or m["title"]):
            continue
        iid = str(m["id"] or hashlib.sha1(json.dumps([m["title"], m["created_at"]], default=str).encode()).hexdigest()[:16])
        alert_ids = _list_vals(obj, {"alerts", "alertids", "alertlist", "relatedalerts", "detections"}, ("id", "alertid", "uuid", "value"))
        ip_vals = _list_vals(obj, {"ips", "ipaddresses", "assets", "entities", "hosts", "srcips", "sourceips", "dstips", "destinationips",
                                   "affectedassets", "affectedhosts", "victims", "attackers", "devices"})
        fl = flat(obj)
        for keys in (seceon.ALIASES["src_ip"], seceon.ALIASES["dst_ip"]):
            v = pick(fl, keys)
            if v:
                ip_vals.append(str(v))
        ips = sorted({db.canon_ip(v) for v in ip_vals if is_ip(v)})
        hosts = sorted({v for v in ip_vals if not is_ip(v)})[:50]
        created = ts(m["created_at"])
        cnt = _int(m["alert_count"])
        c.execute("""INSERT INTO seceon_incidents(id, title, severity, status, owner, tactic, technique, created_at, updated_at, alert_count,
                         alert_ids, ips, hosts, description, raw, fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(id) DO UPDATE SET title=excluded.title, severity=excluded.severity, status=excluded.status,
                         owner=excluded.owner, tactic=excluded.tactic, technique=excluded.technique,
                         created_at=COALESCE(NULLIF(excluded.created_at,''), seceon_incidents.created_at), updated_at=excluded.updated_at,
                         alert_count=excluded.alert_count, alert_ids=excluded.alert_ids, ips=excluded.ips, hosts=excluded.hosts,
                         description=excluded.description, raw=excluded.raw, fetched_at=excluded.fetched_at""",
                  (iid, str(m["title"] or "")[:300], seceon.norm_sev(m["severity"]) if m["severity"] != "" else "Medium",
                   str(m["status"] or "Open")[:40], str(m["owner"] or "")[:120], str(m["tactic"] or "")[:200], str(m["technique"] or "")[:200],
                   created, ts(m["updated_at"]) or created or stamp, cnt if cnt is not None else len(alert_ids), json.dumps(alert_ids[:500]),
                   json.dumps(ips[:500]), json.dumps(hosts), str(m["description"] or "")[:2000], _raw(obj), stamp))
        c.execute("DELETE FROM seceon_incident_assets WHERE incident_id=?", (iid,))
        c.executemany("INSERT OR IGNORE INTO seceon_incident_assets(incident_id, ip) VALUES (?,?)", [(iid, ip) for ip in ips])
        n += 1
    return n


def store_assets(c, items, known=()):
    stamp, rows = db.now_iso(), []
    for obj in items:
        m = mapped("asset", obj)
        ip = db.canon_ip(m["ip"]) if is_ip(m["ip"]) else ""
        host = str(m["hostname"] or "").strip()
        if is_ip(host) and not ip:
            ip, host = db.canon_ip(host), ""
        mac = str(m["mac"] or "").strip().lower().replace("-", ":")
        key = ip or (f"host:{db.norm_hostname(host)}" if host else f"mac:{mac}" if mac else "")
        if not key:
            continue
        risk = _num(m["risk_score"])
        rows.append((key, ip, host[:200], db.norm_hostname(host), mac[:40], str(m["os"] or "")[:120], str(m["device_type"] or "")[:80],
                     risk, ts(m["first_seen"]), ts(m["last_seen"]) or stamp, str(m["vendor"] or "")[:80], str(m["zone"] or "")[:120],
                     1 if internal_ip(ip, known) else 0 if ip else None, _raw(obj), stamp))
    c.executemany("""INSERT INTO seceon_assets(key, ip, hostname, hostname_norm, mac, os, device_type, risk_score, first_seen, last_seen,
                         vendor, zone, internal, raw, fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(key) DO UPDATE SET hostname=COALESCE(NULLIF(excluded.hostname,''), seceon_assets.hostname),
                         hostname_norm=COALESCE(NULLIF(excluded.hostname_norm,''), seceon_assets.hostname_norm),
                         mac=COALESCE(NULLIF(excluded.mac,''), seceon_assets.mac), os=COALESCE(NULLIF(excluded.os,''), seceon_assets.os),
                         device_type=COALESCE(NULLIF(excluded.device_type,''), seceon_assets.device_type),
                         risk_score=COALESCE(excluded.risk_score, seceon_assets.risk_score),
                         first_seen=CASE WHEN seceon_assets.first_seen IS NULL OR seceon_assets.first_seen='' OR
                             (excluded.first_seen<>'' AND excluded.first_seen < seceon_assets.first_seen) THEN excluded.first_seen ELSE seceon_assets.first_seen END,
                         last_seen=MAX(COALESCE(seceon_assets.last_seen,''), excluded.last_seen),
                         vendor=COALESCE(NULLIF(excluded.vendor,''), seceon_assets.vendor), zone=COALESCE(NULLIF(excluded.zone,''), seceon_assets.zone),
                         internal=excluded.internal, raw=excluded.raw, fetched_at=excluded.fetched_at""", rows)
    return len(rows)


def _ioc_type(v, t):
    t = _n(t)
    for want, names in (("ip", ("ip", "ipv4", "ipv6", "ipaddress", "address")), ("domain", ("domain", "fqdn", "hostname", "dns")),
                        ("url", ("url", "uri", "link")), ("hash", ("hash", "md5", "sha1", "sha256", "filehash"))):
        if t in names:
            return want
    v = str(v or "")
    if is_ip(v):
        return "ip"
    if re.fullmatch(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", v):
        return "hash"
    if re.match(r"^[a-z]+://", v, re.I):
        return "url"
    return "domain" if "." in v else (t or "other")


def store_indicators(c, items):
    stamp, n = db.now_iso(), 0
    for obj in items:
        m = mapped("indicator", obj)
        val = str(m["value"] or "").strip()
        if not val:
            continue
        typ = _ioc_type(val, m["type"])
        if typ == "ip":
            val = db.canon_ip(val)
        key = f"{typ}:{val.lower()}"
        internal = sorted({db.canon_ip(v) for v in _list_vals(obj, {"internalips", "assets", "victims", "hosts", "internalhosts", "sourceips",
                                                                     "seenby", "affectedassets", "devices", "entities"}) if is_ip(v)})
        last = ts(m["last_seen"]) or stamp
        threat = m["threat_type"]
        if isinstance(threat, list):
            threat = ", ".join(map(str, threat))
        c.execute("""INSERT INTO seceon_indicators(key, type, value, threat_type, confidence, severity, source, first_seen, last_seen, hits,
                         internal_ips, raw, fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(key) DO UPDATE SET threat_type=excluded.threat_type, confidence=excluded.confidence, severity=excluded.severity,
                         source=excluded.source, first_seen=COALESCE(NULLIF(seceon_indicators.first_seen,''), excluded.first_seen),
                         last_seen=MAX(COALESCE(seceon_indicators.last_seen,''), excluded.last_seen), hits=excluded.hits,
                         internal_ips=excluded.internal_ips, raw=excluded.raw, fetched_at=excluded.fetched_at""",
                  (key, typ, val[:500], str(threat or "")[:200], str(m["confidence"] or "")[:40],
                   seceon.norm_sev(m["severity"]) if m["severity"] != "" else "", str(m["source"] or "")[:120], ts(m["first_seen"]), last,
                   _int(m["hits"]) or 0, json.dumps(internal[:200]), _raw(obj), stamp))
        c.executemany("""INSERT INTO seceon_indicator_hits(indicator_key, ip, last_seen) VALUES (?,?,?)
                         ON CONFLICT(indicator_key, ip) DO UPDATE SET last_seen=MAX(seceon_indicator_hits.last_seen, excluded.last_seen)""",
                      [(key, ip, last) for ip in internal])
        n += 1
    return n


def direction(src, dst, known=()):
    si, di = internal_ip(src, known), internal_ip(dst, known)
    return "internal" if si and di else "outbound" if si else "inbound" if di else "external"


def store_flows(c, items, known=(), at=None):
    at = at or db.now_iso()
    rows = []
    for obj in items:
        m = mapped("flow", obj)
        src = db.canon_ip(m["src_ip"]) if is_ip(m["src_ip"]) else str(m["src_ip"] or "")[:200]
        dst = db.canon_ip(m["dst_ip"]) if is_ip(m["dst_ip"]) else str(m["dst_ip"] or "")[:200]
        if not (src or dst):
            continue
        bo, bi, b = _int(m["bytes_out"]), _int(m["bytes_in"]), _int(m["bytes"])
        total = b if b is not None else (bo or 0) + (bi or 0)
        ports = m["ports"]
        if not ports:
            ports = ", ".join(_list_vals(obj, {"ports", "dstports", "services"}, ("port", "value", "name")))
        rows.append((at, src, dst, direction(src, dst, known), bo, bi, total, _int(m["packets"]), _int(m["sessions"]),
                     str(ports)[:200], str(m["protocol"] or "")[:60], str(m["country"] or "")[:60], _raw(obj)))
    c.executemany("INSERT INTO seceon_flows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    c.execute("DELETE FROM seceon_flows WHERE pulled_at < ?", (iso(now() - timedelta(days=KEEP_DAYS)),))
    return len(rows)


def store_collectors(c, items, at=None):
    at = at or db.now_iso()
    n = 0
    for obj in items:
        m = mapped("collector", obj)
        name = str(m["name"] or m["ip"] or "").strip()
        if not name:
            continue
        eps = _num(m["eps"])
        status = str(m["status"] or "").strip() or "Unknown"
        c.execute("""INSERT OR REPLACE INTO seceon_collectors(name, ip, type, status, eps, last_data, version, raw, updated_at)
                     VALUES (?,?,?,?,?,?,?,?,?)""", (name[:200], db.canon_ip(m["ip"]) if is_ip(m["ip"]) else "", str(m["type"] or "")[:80],
                                                     status[:40], eps, ts(m["last_data"]), str(m["version"] or "")[:60], _raw(obj), at))
        c.execute("INSERT OR REPLACE INTO seceon_collector_history(at, name, status, eps) VALUES (?,?,?,?)", (at, name[:200], status[:40], eps))
        n += 1
    c.execute("DELETE FROM seceon_collector_history WHERE at < ?", (iso(now() - timedelta(days=KEEP_DAYS)),))
    return n


def collector_health(r, stale_minutes=30):
    s = str(r.get("status") or "").lower()
    if re.search(r"down|offline|error|fail|disconnect|stopped|critical|inactive", s):
        return "down"
    if r.get("last_data") and r["last_data"] < iso(now() - timedelta(minutes=stale_minutes)):
        return "stale"
    if re.search(r"warn|degrad|slow|lag|partial", s):
        return "degraded"
    return "healthy"


# ------------------------------------------------------------------ join with the asset registry
def _registry(c):
    by_ip, by_name = {}, {}
    for r in c.execute("SELECT asset_key, ip, name, cs_hostname, lobs, in_inventory, in_edr, edr_status FROM asset_registry"):
        r = tuple(r)
        if r[1]:
            by_ip[r[1]] = r
        for nm in (r[2], r[3]):
            n = db.norm_hostname(nm)
            if n and n not in by_name:
                by_name[n] = r
    return by_ip, by_name


def known_ips(c):
    return {r[0] for r in c.execute("SELECT ip FROM asset_registry WHERE ip IS NOT NULL AND ip<>''")}


def rematch(c):
    """Match every NEDR asset to the asset registry by IP, else by host name: in the inventory? has an EDR agent? which LOB?"""
    by_ip, by_name = _registry(c)
    ups, hit = [], 0
    for key, ip, hn in c.execute("SELECT key, ip, hostname_norm FROM seceon_assets").fetchall():
        r, how = (by_ip.get(ip), "ip") if ip and ip in by_ip else (by_name.get(hn), "hostname") if hn and hn in by_name else (None, "")
        if r:
            hit += 1
            ups.append((r[0], r[2] or r[3] or "", r[4] or "", 1 if r[5] else 0, 1 if r[6] else 0, r[7] or "", how, key))
        else:
            ups.append((None, "", "", 0, 0, "", "", key))
    c.executemany("""UPDATE seceon_assets SET reg_key=?, reg_name=?, lob=?, in_inventory=?, in_edr=?, edr_status=?, matched_by=?
                     WHERE key=?""", ups)
    sig = c.execute("SELECT COUNT(*), MAX(rowid) FROM asset_registry").fetchone()
    return hit, len(ups), list(sig)


def gap_counts(c, unseen_days):
    cut = iso(now() - timedelta(days=unseen_days))
    g = db.one(c, """SELECT COUNT(*) total, SUM(in_inventory=0 AND COALESCE(internal,1)=1) not_in_inventory,
                            SUM(in_edr=0 AND COALESCE(internal,1)=1) no_edr, SUM(risk_score>=70) risky,
                            SUM(last_seen >= ?) seen_recent FROM seceon_assets""", (iso(now() - timedelta(days=1)),))
    nedr_any = c.execute("SELECT 1 FROM seceon_assets LIMIT 1").fetchone() is not None
    unseen = c.execute("""SELECT COUNT(*) FROM asset_registry r WHERE r.in_inventory=1 AND COALESCE(r.ip,'')<>''
                          AND NOT EXISTS (SELECT 1 FROM seceon_assets s WHERE s.ip=r.ip AND s.last_seen >= ?)""", (cut,)).fetchone()[0] \
        if nedr_any else 0
    return {k: g[k] or 0 for k in g} | {"inventory_not_seen": unseen, "unseen_days": unseen_days}


# ------------------------------------------------------------------ sync
def _since(ds, st, c, full):
    """The "since" time of an incremental pull: the start of the last good pull of this dataset (5 minutes of overlap), or the first
    pull's look-back. None when the dataset has no since parameter (pulled whole every time)."""
    if not c["datasets"][ds].get("since_param"):
        return None
    last = None if full else st.get(f"{ds}_since")
    if last:
        try:
            return datetime.strptime(last, ISO).replace(tzinfo=timezone.utc) - timedelta(minutes=5)   # 5 min overlap: late arrivals
        except ValueError:
            pass
    return now() - timedelta(days=c["first_days"])


def _set(key, **kw):
    for s in STATUS["steps"]:
        if s["key"] == key:
            s.update(kw)


def run_sync(full=False, trigger="manual", wait=False):
    with _LOCK:
        if STATUS["running"]:
            return False
        STATUS.update(running=True, started_at=db.now_iso(), finished_at=None, error=None, message=None, trigger=trigger,
                      steps=[{"key": k, "label": l, "status": "pending", "detail": ""} for k, l in STEPS])
    if wait:
        _worker(full, trigger)
    else:
        threading.Thread(target=_worker, args=(full, trigger), daemon=True, name="seceon-sync").start()
    return True


def _worker(full, trigger):
    c = cfg()
    sim = simulated(c)
    st = state()
    errs, ok, upd = [], True, {}
    with db.get_conn() as d:
        ensure(d)
        rid = d.execute("INSERT INTO seceon_runs(started_at, status, trigger) VALUES (?,?,?)", (STATUS["started_at"], "running", trigger)).lastrowid
        known = known_ips(d)
    client, dead = None, None
    try:
        if not sim:
            client = Client(c)
    except SeceonError as e:
        dead = str(e)
    rng = random.Random(int(time.time() // 60))
    if sim:
        with db.get_conn() as d:
            pool = demo_pool(d)
    for ds in ORDER:
        d_cfg = c["datasets"][ds]
        if not d_cfg["enabled"]:
            _set(ds, status="skipped", detail="switched off")
            continue
        if dead:
            _set(ds, status="skipped", detail=dead)
            continue
        t0, started = time.time(), now()
        _set(ds, status="running")
        try:
            if sim:
                items, pages, trunc = DEMO_FNS[ds](rng, *pool), 1, False
            else:
                since = _since(ds, st, c, full)
                items, pages, trunc = client.fetch(d_cfg, since)
            with db.get_conn() as d:
                ensure(d)
                n = STORE[ds](d, items, known)
            detail = f"{n:,} stored from {len(items):,} records" + (f" ({pages} pages, page limit reached)" if trunc else f" ({pages} page{'s' * (pages != 1)})")
            _set(ds, status="done", detail=detail, seconds=round(time.time() - t0, 1), records=len(items))
            upd[f"{ds}_since"] = iso(started)
            upd[f"{ds}_ok"] = db.now_iso()
        except (requests.ConnectionError, requests.Timeout, SeceonError) as e:
            _set(ds, status="error", detail=str(e)[:300], seconds=round(time.time() - t0, 1))
            errs.append(f"{DATASETS[ds]['label']}: {str(e)[:200]}")
            ok = False
            if "Could not reach" in str(e) or isinstance(e, (requests.ConnectionError, requests.Timeout)):
                dead = "not reachable"
        except (PermissionError, LookupError) as e:
            _set(ds, status="error", detail=str(e)[:300], seconds=round(time.time() - t0, 1))
            errs.append(f"{DATASETS[ds]['label']}: {str(e)[:200]}")
            ok = False
        except Exception as e:  # noqa: BLE001
            _set(ds, status="error", detail=f"{type(e).__name__}: {str(e)[:250]}", seconds=round(time.time() - t0, 1))
            errs.append(f"{DATASETS[ds]['label']}: {str(e)[:200]}")
            ok = False
    with db.get_conn() as d:
        t0 = time.time()
        hit, total, sig = rematch(d)
        _set("match", status="done", detail=f"{hit:,} of {total:,} NEDR assets matched to the registry", seconds=round(time.time() - t0, 2))
        upd["reg_sig"] = sig
        capture_daily(d, c)
        _set("trend", status="done", detail="daily counts saved")
    if client is not None:
        upd["requests"] = client.requests
    msg = "; ".join(errs) if errs else ("Seceon sync complete (sample data)" if sim else "Seceon sync complete")
    upd.update(sync_at=db.now_iso(), sync_ok=ok, sync_message=msg[:500])
    remember(upd)
    with db.get_conn() as d:
        d.execute("UPDATE seceon_runs SET finished_at=?, status=?, steps=?, message=? WHERE id=?",
                  (db.now_iso(), "ok" if ok else "error", json.dumps(STATUS["steps"]), msg, rid))
        d.execute("DELETE FROM seceon_runs WHERE id < ?", (rid - 200,))
    STATUS.update(running=False, finished_at=db.now_iso(), error=None if ok else msg, message=msg)


def capture_daily(c, cf=None, day=None):
    cf = cf or cfg()
    day = day or now().strftime("%Y-%m-%d")
    g = gap_counts(c, cf["unseen_days"])
    a = db.one(c, "SELECT COUNT(*) n, SUM(severity IN ('Critical','High')) ch FROM ndr_alerts WHERE created_at >= ?", (iso(now() - timedelta(days=1)),))
    inc = c.execute("SELECT COUNT(*) FROM seceon_incidents WHERE LOWER(COALESCE(status,'')) NOT IN ('closed','resolved')").fetchone()[0]
    col = db.rows(c, "SELECT status, last_data FROM seceon_collectors")
    vals = {"nedr_assets": g["total"], "not_in_inventory": g["not_in_inventory"], "no_edr": g["no_edr"],
            "inventory_not_seen": g["inventory_not_seen"], "alerts_24h": a["n"] or 0, "alerts_crit_high_24h": a["ch"] or 0,
            "open_incidents": inc, "collectors_unhealthy": sum(1 for r in col if collector_health(r) != "healthy")}
    c.executemany("INSERT OR REPLACE INTO seceon_daily(day, metric, n) VALUES (?,?,?)", [(day, k, v) for k, v in vals.items()])
    c.execute("DELETE FROM seceon_daily WHERE day < ?", ((now() - timedelta(days=180)).strftime("%Y-%m-%d"),))


def start_scheduler():
    """Every minute: pull when one is due (Seceon API configured, interval passed). Never on the read-only VM copy."""
    def loop():
        while True:
            _sleep(60)
            try:
                from . import mirror
                if mirror.is_mirror():
                    continue
                c = cfg()
                if configured(c) and c["minutes"] > 0 and not STATUS["running"]:
                    last = state().get("sync_at")
                    if not last or last < iso(now() - timedelta(minutes=c["minutes"])):
                        run_sync(trigger="scheduled")
            except Exception:  # noqa: BLE001
                pass
    threading.Thread(target=loop, daemon=True, name="seceon-scheduler").start()


def _prep(c):
    """Before a read: sample data on a sample database that has none yet; re-match when the asset registry was rebuilt."""
    ensure(c)
    from . import mirror
    if mirror.is_mirror():
        return
    if config.DEMO and not configured() and c.execute("SELECT 1 FROM seceon_runs LIMIT 1").fetchone() is None:
        seed_demo(c)
        return
    if c.execute("SELECT 1 FROM seceon_assets LIMIT 1").fetchone() is None:
        return
    sig = list(c.execute("SELECT COUNT(*), MAX(rowid) FROM asset_registry").fetchone())
    if (db.jloads(db.get_settings(c).get("seceon_state"), {}) or {}).get("reg_sig") != sig:
        rematch(c)
        remember({"reg_sig": sig}, c)


# ------------------------------------------------------------------ connector hub
def hub_status(s=None, demo=None):
    """The Seceon entry of the Connectors overview: connected when the API test passed or a pull succeeded recently, or a webhook
    alert arrived in the last day."""
    demo = config.DEMO if demo is None else demo
    c, st = cfg(), state()
    recent = iso(now() - timedelta(hours=24))
    pull_window = iso(now() - timedelta(minutes=max(60, 3 * (c["minutes"] or 15))))
    api_ok = configured(c) and (bool(st.get("test_ok") and (st.get("test_at") or "") >= recent)
                                or bool(st.get("sync_ok") and (st.get("sync_at") or "") >= pull_window))
    hook_ok = bool(st.get("webhook_at") and st["webhook_at"] >= recent)
    token = bool((s or db.get_settings()).get("seceon_webhook_token"))
    connected = api_ok or hook_ok or demo
    if demo and not configured(c):
        detail = "Sample data"
    elif api_ok:
        detail = f"API · last pull {(st.get('sync_at') or st.get('test_at') or '')[:16].replace('T', ' ')} UTC"
    elif configured(c):
        detail = "API configured · last pull failed" if st.get("sync_at") and not st.get("sync_ok") else "API configured · not pulled yet"
    elif hook_ok:
        detail = f"Webhook · last alert {st['webhook_at'][:16].replace('T', ' ')} UTC"
    else:
        detail = "Webhook ready" if token else "Not configured"
    return {"configured": configured(c) or token or demo, "connected": connected, "detail": detail, "api_configured": configured(c),
            "webhook_ready": token, "last_pull": st.get("sync_at"), "last_pull_ok": st.get("sync_ok"), "last_test": st.get("test_at"),
            "last_test_ok": st.get("test_ok"), "last_webhook": st.get("webhook_at")}


# ------------------------------------------------------------------ API: configuration, test, sync
def _bool(v):
    return "1" if v in (True, 1, "1", "true", "True", "yes", "on") else "0"


@router.put("/api/seceon/config")
def seceon_put_config(data: dict = Body(...)):
    """Save the API settings. Secrets are written only when a value is sent (blank keeps the stored one); `clear` lists secret
    names to remove (api_key, token, password, client_secret)."""
    vals = {}
    text = {"url": "seceon_url", "api_key_header": "seceon_api_key_header", "user": "seceon_user", "oauth_url": "seceon_oauth_url",
            "client_id": "seceon_client_id", "scope": "seceon_oauth_scope", "tenant": "seceon_tenant", "tenant_header": "seceon_tenant_header",
            "ca_path": "seceon_ca_path", "page_param": "seceon_page_param", "size_param": "seceon_size_param",
            "offset_param": "seceon_offset_param", "cursor_param": "seceon_cursor_param", "cursor_field": "seceon_cursor_field"}
    for k, key in text.items():
        if k in data:
            vals[key] = str(data.get(k) or "").strip()
    for k in ("url", "oauth_url"):
        v = vals.get(text[k])
        if v:
            v = v.rstrip("/") if k == "url" else v
            if urlparse(v).scheme not in ("http", "https") or not urlparse(v).netloc:
                raise HTTPException(400, f"{'Seceon URL' if k == 'url' else 'OAuth token URL'} must be a full https:// address")
            vals[text[k]] = v
    if vals.get("seceon_ca_path") and not os.path.isfile(vals["seceon_ca_path"]):
        raise HTTPException(400, "CA bundle path: no such file on the console's server")
    for k, header in (("api_key_header", "seceon_api_key_header"), ("tenant_header", "seceon_tenant_header")):
        if vals.get(header) and not re.fullmatch(r"[A-Za-z0-9-]{1,64}", vals[header]):
            raise HTTPException(400, f"{k}: a header name has letters, digits and - only")
    choice = {"auth": ("seceon_auth", AUTH_TYPES), "page_style": ("seceon_page_style", PAGE_STYLES),
              "since_format": ("seceon_since_format", SINCE_FORMATS)}
    for k, (key, allowed) in choice.items():
        if k in data:
            if data[k] not in allowed:
                raise HTTPException(400, f"{k} must be one of {', '.join(allowed)}")
            vals[key] = data[k]
    nums = {"pull_minutes": ("seceon_pull_minutes", 0, 1440), "page_size": ("seceon_page_size", 1, 5000),
            "max_pages": ("seceon_max_pages", 1, 1000), "first_days": ("seceon_first_days", 1, 90),
            "unseen_days": ("seceon_unseen_days", 1, 365), "page_start": ("seceon_page_start", 0, 1)}
    for k, (key, lo, hi) in nums.items():
        if k in data and data[k] not in (None, ""):
            vals[key] = str(int_param(data, k, lo=lo, hi=hi))
    if "verify_ssl" in data:
        vals["seceon_verify_ssl"] = _bool(data["verify_ssl"])
    for k in ("api_key", "token", "password", "client_secret"):
        if data.get(k):
            vals[f"seceon_{k}"] = str(data[k]).strip()
    for k in data.get("clear") or []:
        if k in ("api_key", "token", "password", "client_secret"):
            vals[f"seceon_{k}"] = ""
    if isinstance(data.get("datasets"), (dict, list)):
        cur = db.jloads(db.get_settings().get("seceon_datasets"), {}) or {}
        items = data["datasets"].items() if isinstance(data["datasets"], dict) else [(x.get("key"), x) for x in data["datasets"]]
        for k, v in items:
            if k not in DATASETS or not isinstance(v, dict):
                continue
            o = cur.setdefault(k, {})
            if "enabled" in v:
                o["enabled"] = bool(v["enabled"])
            for f in ("path", "list_path", "since_param", "params"):
                if f in v:
                    s = str(v.get(f) or "").strip()
                    if f == "path" and s and (s.startswith(("http://", "https://")) or ".." in s):
                        raise HTTPException(400, f"{k}: the path is relative to the Seceon URL (e.g. /api/v1/alerts)")
                    if f == "path" and not s:
                        o.pop("path", None)
                        continue
                    o[f] = s
        vals["seceon_datasets"] = json.dumps(cur)
    if vals:
        _put(vals)
    if any(k in vals for k in ("seceon_url", "seceon_tenant")):
        remember({f"{k}_since": None for k in ORDER} | {"test_ok": None, "test_at": None})   # another server: pull from the start again
    return public_config()


@router.post("/api/seceon/test")
def seceon_test(data: dict = Body(default={})):
    """Authenticate and read one record of every switched-on dataset: which endpoints answer, how many records, which field
    names the first record has (to check the mapping)."""
    c = cfg()
    if simulated(c):
        return {"ok": True, "simulated": True, "detail": "Sample data: Seceon is simulated (set the URL and credentials to connect)",
                "checks": [{"dataset": k, "label": d["label"], "ok": True, "detail": "simulated"} for k, d in c["datasets"].items() if d["enabled"]]}
    try:
        cl = Client(c)
    except SeceonError as e:
        return {"ok": False, "detail": str(e), "checks": []}
    checks, ok_n = [], 0
    try:
        if c["auth"] == "oauth":
            cl._oauth_token()
    except (PermissionError, SeceonError) as e:
        remember({"test_at": db.now_iso(), "test_ok": False, "test_detail": str(e)[:300]})
        return {"ok": False, "detail": f"OAuth token: {str(e)[:300]}", "checks": []}
    only = (data or {}).get("dataset")
    for k, d in c["datasets"].items():
        if not d["enabled"] or (only and k != only):
            continue
        try:
            items, _, _ = cl.fetch(d, None, limit=1)
            fields = sorted({_n(x) for x in (items[0].keys() if items else [])})[:40]
            checks.append({"dataset": k, "label": d["label"], "ok": True, "path": d["path"], "records": len(items), "fields": fields,
                           "detail": "answered" + ("" if items else " (no records — check the list path if there should be some)")})
            ok_n += 1
        except (PermissionError, LookupError, SeceonError, requests.RequestException) as e:
            checks.append({"dataset": k, "label": d["label"], "ok": False, "path": d["path"], "detail": str(e)[:300]})
            if isinstance(e, SeceonError) and "Could not reach" in str(e):
                break
    ok = ok_n > 0
    detail = f"{ok_n} of {len(checks)} endpoints answered" if checks else "No dataset switched on"
    remember({"test_at": db.now_iso(), "test_ok": ok, "test_detail": detail})
    return {"ok": ok, "detail": detail, "checks": checks}


@router.post("/api/seceon/sync")
def seceon_sync(data: dict = Body(default={})):
    c = cfg()
    if not configured(c) and not config.DEMO:
        raise HTTPException(400, "Connect Seceon first: URL and credentials (Seceon NDR → Settings)")
    if not run_sync(full=bool((data or {}).get("full")), trigger="manual"):
        return {"ok": False, "message": "A Seceon pull is already running"}
    return {"ok": True, "message": "Seceon pull started"}


@router.get("/api/seceon/sync/status")
def seceon_sync_status():
    c, st = cfg(), state()
    with db.get_conn() as d:
        ensure(d)
        runs = db.rows(d, "SELECT id, started_at, finished_at, status, trigger, message FROM seceon_runs ORDER BY id DESC LIMIT 10")
    nxt = None
    if configured(c) and c["minutes"]:
        base = st.get("sync_at")
        nxt = iso(datetime.strptime(base, ISO).replace(tzinfo=timezone.utc) + timedelta(minutes=c["minutes"])) if base else db.now_iso()
    return {**STATUS, "configured": configured(c), "simulated": simulated(c), "demo": config.DEMO, "minutes": c["minutes"],
            "last": {k: st.get(k) for k in ("sync_at", "sync_ok", "sync_message", "test_at", "test_ok", "webhook_at", "requests")
                     } | {f"{k}_ok": st.get(f"{k}_ok") for k in ORDER},
            "next": nxt, "runs": runs}


@router.get("/api/seceon/sync/log")
def seceon_sync_log(limit: int = 30):
    with db.get_conn() as d:
        ensure(d)
        rows = db.rows(d, "SELECT * FROM seceon_runs ORDER BY id DESC LIMIT ?", (max(1, min(200, limit)),))
    for r in rows:
        r["steps"] = db.jloads(r.get("steps"), []) or []
    return {"rows": rows}


# ------------------------------------------------------------------ API: lists
def _paged(d, sql, params, p, order):
    page, size = db.page_args(p)
    total = d.execute(f"SELECT COUNT(*) FROM ({sql})", params).fetchone()[0]
    rows = db.rows(d, f"{sql} ORDER BY {order} LIMIT ? OFFSET ?", list(params) + [size, (page - 1) * size])
    return {"total": total, "rows": rows}


def _time_filter(p, col, w, prm):
    if p.get("days"):
        w.append(f"{col} >= ?")
        prm.append(iso(now() - timedelta(days=int_param(p, "days", lo=0, hi=3650))))
    if p.get("hours"):
        w.append(f"{col} >= ?")
        prm.append(iso(now() - timedelta(hours=int_param(p, "hours", lo=0, hi=87600))))
    for k, op in (("from", ">="), ("to", "<")):
        v = str(p.get(k) or "").strip()[:10]
        if v:
            try:
                dt = datetime.strptime(v, "%Y-%m-%d") + (timedelta(days=1) if k == "to" else timedelta())
            except ValueError:
                raise HTTPException(400, f"{k} must be a date (YYYY-MM-DD)")
            w.append(f"{col} {op} ?")
            prm.append(dt.strftime("%Y-%m-%d"))


def _dir(p):
    return "ASC" if p.get("dir") == "asc" else "DESC"


OPEN_SQL = "LOWER(COALESCE({c},'')) NOT IN ('closed','resolved','false positive','dismissed')"


@router.get("/api/seceon/alerts")
def seceon_alerts(request: Request):
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if db.multi(p, "severity"):
        s, v = db.in_clause("a.severity", db.multi(p, "severity"))
        w.append(s)
        prm += v
    if db.multi(p, "status"):
        s, v = db.in_clause("COALESCE(a.status,'')", db.multi(p, "status"))
        w.append(s)
        prm += v
    if p.get("open") == "1":
        w.append(OPEN_SQL.format(c="a.status"))
    if p.get("source"):
        w.append("a.source LIKE ?")
        prm.append(p["source"] + "%")
    if p.get("ip"):
        ip = db.canon_ip(p["ip"])
        w.append("(a.src_ip=? OR a.dst_ip=?)")
        prm += [ip, ip]
    _time_filter(p, "a.created_at", w, prm)
    if p.get("q"):
        w.append("(a.name LIKE ? OR a.src_ip LIKE ? OR a.dst_ip LIKE ? OR a.host LIKE ? OR a.category LIKE ?)")
        prm += [f"%{p['q']}%"] * 5
    sort = {"created_at": "a.created_at", "severity": "CASE a.severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 "
                                                      "WHEN 'Low' THEN 1 ELSE 0 END", "name": "a.name", "status": "a.status"
            }.get(p.get("sort") or "", "a.created_at")
    with db.get_conn() as d:
        _prep(d)
        out = _paged(d, f"""SELECT a.id, a.created_at, a.severity, a.name, a.category, a.src_ip, a.dst_ip, a.host, a.description, a.status,
                                   a.source, a.received_at FROM ndr_alerts a WHERE {' AND '.join(w)}""", prm, p, f"{sort} {_dir(p)}, a.id")
        ips = {x for r in out["rows"] for x in (r["src_ip"], r["dst_ip"]) if x}
        reg = {}
        if ips:
            ph = ",".join("?" * len(ips))
            reg = {r["ip"]: r for r in db.rows(d, f"SELECT ip, name, lobs, edr_status, in_inventory FROM asset_registry WHERE ip IN ({ph})", list(ips))}
        for r in out["rows"]:
            a = reg.get(r["dst_ip"]) or reg.get(r["src_ip"])
            r["asset_ip"] = a["ip"] if a else ""
            r["asset_name"] = a["name"] if a else ""
            r["lob"] = (a or {}).get("lobs") or ""
            r["edr_status"] = (a or {}).get("edr_status") or ""
    return out


@router.get("/api/seceon/incidents")
def seceon_incidents(request: Request):
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if db.multi(p, "severity"):
        s, v = db.in_clause("severity", db.multi(p, "severity"))
        w.append(s)
        prm += v
    if db.multi(p, "status"):
        s, v = db.in_clause("status", db.multi(p, "status"))
        w.append(s)
        prm += v
    if p.get("open") == "1":
        w.append(OPEN_SQL.format(c="status"))
    if p.get("owner"):
        w.append("owner = ?" if p["owner"] != "none" else "COALESCE(owner,'')=''")
        prm += [p["owner"]] if p["owner"] != "none" else []
    if p.get("ip"):
        w.append("id IN (SELECT incident_id FROM seceon_incident_assets WHERE ip=?)")
        prm.append(db.canon_ip(p["ip"]))
    _time_filter(p, "updated_at", w, prm)
    if p.get("q"):
        w.append("(title LIKE ? OR tactic LIKE ? OR technique LIKE ? OR owner LIKE ? OR ips LIKE ? OR id LIKE ?)")
        prm += [f"%{p['q']}%"] * 6
    sort = {"updated_at": "updated_at", "created_at": "created_at", "alert_count": "alert_count", "title": "title", "status": "status",
            "severity": "CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END"
            }.get(p.get("sort") or "", "updated_at")
    with db.get_conn() as d:
        _prep(d)
        out = _paged(d, f"""SELECT id, title, severity, status, owner, tactic, technique, created_at, updated_at, alert_count, ips, hosts,
                                   description FROM seceon_incidents WHERE {' AND '.join(w)}""", prm, p, f"{sort} {_dir(p)}, id")
        out["owners"] = [r[0] for r in d.execute("SELECT DISTINCT owner FROM seceon_incidents WHERE COALESCE(owner,'')<>'' ORDER BY 1 LIMIT 100")]
    for r in out["rows"]:
        r["ips"] = db.jloads(r["ips"], []) or []
        r["hosts"] = db.jloads(r["hosts"], []) or []
    return out


@router.get("/api/seceon/incidents/{iid}")
def seceon_incident(iid: str):
    with db.get_conn() as d:
        _prep(d)
        inc = db.one(d, "SELECT * FROM seceon_incidents WHERE id=?", (iid,))
        if not inc:
            raise HTTPException(404, "No such incident")
        ids = db.jloads(inc.get("alert_ids"), []) or []
        alerts = []
        if ids:
            keys = [f"seceon:{x}" for x in ids[:500]]
            alerts = db.rows(d, f"""SELECT id, created_at, severity, name, category, src_ip, dst_ip, host, status FROM ndr_alerts
                                     WHERE id IN ({','.join('?' * len(keys))}) ORDER BY created_at DESC""", keys)
        assets = db.rows(d, """SELECT i.ip, r.name, r.lobs, r.edr_status, r.in_inventory, s.device_type, s.risk_score, s.last_seen
                               FROM seceon_incident_assets i LEFT JOIN asset_registry r ON r.ip=i.ip LEFT JOIN seceon_assets s ON s.key=i.ip
                               WHERE i.incident_id=? ORDER BY i.ip""", (iid,))
    inc.pop("raw", None)
    for k in ("alert_ids", "ips", "hosts"):
        inc[k] = db.jloads(inc.get(k), []) or []
    return {"incident": inc, "alerts": alerts, "assets": assets}


@router.get("/api/seceon/nedr/assets")
def seceon_nedr_assets(request: Request):
    """NEDR network assets. gap = not_in_inventory | no_edr | risky | inventory_not_seen (inventory assets NEDR has not seen for N
    days: these rows come from the asset registry)."""
    p = dict(request.query_params)
    c = cfg()
    gap = p.get("gap") or ""
    days = int_param(p, "unseen_days", c["unseen_days"], lo=1, hi=365)
    with db.get_conn() as d:
        _prep(d)
        if gap == "inventory_not_seen":
            w, prm = ["r.in_inventory=1", "COALESCE(r.ip,'')<>''"], [iso(now() - timedelta(days=days))]
            if p.get("q"):
                w.append("(r.ip LIKE ? OR r.name LIKE ? OR r.lobs LIKE ?)")
                prm += [f"%{p['q']}%"] * 3
            if p.get("lob"):
                w.append("r.lobs LIKE ?")
                prm.append(f"%{p['lob']}%")
            out = _paged(d, f"""SELECT r.ip, r.name, r.lobs lob, r.node_type, r.edr_status, r.in_edr, r.live,
                                       (SELECT MAX(s.last_seen) FROM seceon_assets s WHERE s.ip=r.ip) nedr_last_seen
                                FROM asset_registry r WHERE {' AND '.join(w)}
                                AND NOT EXISTS (SELECT 1 FROM seceon_assets s WHERE s.ip=r.ip AND s.last_seen >= ?)""",
                         prm[1:] + prm[:1], p, {"ip": "r.ip_num", "name": "r.name", "lob": "r.lobs"}.get(p.get("sort") or "", "r.ip_num") + " " + (
                             "DESC" if p.get("dir") == "desc" else "ASC"))
            out.update(kind="registry", unseen_days=days)
            return out
        w, prm = ["1=1"], []
        if gap == "not_in_inventory":
            w.append("in_inventory=0 AND COALESCE(internal,1)=1")
        elif gap == "no_edr":
            w.append("in_edr=0 AND COALESCE(internal,1)=1")
        elif gap == "risky":
            w.append("risk_score >= 70")
        if p.get("device_type"):
            w.append("device_type = ?")
            prm.append(p["device_type"])
        if p.get("lob"):
            w.append("lob LIKE ?")
            prm.append(f"%{p['lob']}%")
        _time_filter(p, "last_seen", w, prm)
        if p.get("q"):
            w.append("(ip LIKE ? OR hostname LIKE ? OR mac LIKE ? OR os LIKE ? OR reg_name LIKE ? OR vendor LIKE ?)")
            prm += [f"%{p['q']}%"] * 6
        sort = {"last_seen": "last_seen", "first_seen": "first_seen", "risk_score": "COALESCE(risk_score,-1)", "ip": "ip", "hostname": "hostname",
                "device_type": "device_type", "lob": "lob"}.get(p.get("sort") or "", "last_seen")
        out = _paged(d, f"""SELECT key, ip, hostname, mac, os, device_type, risk_score, first_seen, last_seen, vendor, zone, internal,
                                   reg_name, lob, in_inventory, in_edr, edr_status, matched_by FROM seceon_assets WHERE {' AND '.join(w)}""",
                     prm, p, f"{sort} {_dir(p)}, key")
        out["device_types"] = [r[0] for r in d.execute("""SELECT device_type, COUNT(*) FROM seceon_assets WHERE COALESCE(device_type,'')<>''
                                                          GROUP BY 1 ORDER BY 2 DESC LIMIT 30""")]
        out.update(kind="nedr", gaps=gap_counts(d, days))
    return out


@router.get("/api/seceon/indicators")
def seceon_indicators(request: Request):
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("type"):
        w.append("type = ?")
        prm.append(p["type"])
    if p.get("touched") == "1":
        w.append("internal_ips <> '[]'")
    if db.multi(p, "severity"):
        s, v = db.in_clause("severity", db.multi(p, "severity"))
        w.append(s)
        prm += v
    if p.get("ip"):
        w.append("key IN (SELECT indicator_key FROM seceon_indicator_hits WHERE ip=?)")
        prm.append(db.canon_ip(p["ip"]))
    _time_filter(p, "last_seen", w, prm)
    if p.get("q"):
        w.append("(value LIKE ? OR threat_type LIKE ? OR source LIKE ? OR internal_ips LIKE ?)")
        prm += [f"%{p['q']}%"] * 4
    sort = {"last_seen": "last_seen", "hits": "hits", "value": "value", "type": "type", "first_seen": "first_seen"}.get(p.get("sort") or "", "last_seen")
    with db.get_conn() as d:
        _prep(d)
        out = _paged(d, f"""SELECT key, type, value, threat_type, confidence, severity, source, first_seen, last_seen, hits, internal_ips
                            FROM seceon_indicators WHERE {' AND '.join(w)}""", prm, p, f"{sort} {_dir(p)}, key")
        out["types"] = db.rows(d, "SELECT type, COUNT(*) n FROM seceon_indicators GROUP BY 1 ORDER BY 2 DESC")
    for r in out["rows"]:
        r["internal_ips"] = db.jloads(r["internal_ips"], []) or []
    return out


def _latest_flow(d):
    r = d.execute("SELECT MAX(pulled_at) FROM seceon_flows").fetchone()
    return r[0] if r else None


@router.get("/api/seceon/flows")
def seceon_flows(request: Request):
    """Top talkers of the latest pull (or ?at= an earlier one): who talks to whom, how much, on which ports."""
    p = dict(request.query_params)
    with db.get_conn() as d:
        _prep(d)
        at = p.get("at") or _latest_flow(d)
        snaps = [r[0] for r in d.execute("SELECT DISTINCT pulled_at FROM seceon_flows ORDER BY 1 DESC LIMIT 50")]
        if not at:
            return {"rows": [], "total": 0, "at": None, "snapshots": [], "by_direction": []}
        w, prm = ["f.pulled_at = ?"], [at]
        if db.multi(p, "direction"):
            s, v = db.in_clause("f.direction", db.multi(p, "direction"))
            w.append(s)
            prm += v
        if p.get("ip"):
            ip = db.canon_ip(p["ip"])
            w.append("(f.src_ip=? OR f.dst_ip=?)")
            prm += [ip, ip]
        if p.get("q"):
            w.append("(f.src_ip LIKE ? OR f.dst_ip LIKE ? OR f.ports LIKE ? OR f.protocol LIKE ? OR f.country LIKE ?)")
            prm += [f"%{p['q']}%"] * 5
        sort = {"bytes": "f.bytes", "bytes_out": "f.bytes_out", "bytes_in": "f.bytes_in", "sessions": "f.sessions", "src_ip": "f.src_ip",
                "dst_ip": "f.dst_ip"}.get(p.get("sort") or "", "f.bytes")
        out = _paged(d, f"""SELECT f.src_ip, f.dst_ip, f.direction, f.bytes_out, f.bytes_in, f.bytes, f.packets, f.sessions, f.ports, f.protocol,
                                   f.country, rs.name src_name, rs.lobs src_lob, rd.name dst_name, rd.lobs dst_lob
                            FROM seceon_flows f LEFT JOIN asset_registry rs ON rs.ip=f.src_ip LEFT JOIN asset_registry rd ON rd.ip=f.dst_ip
                            WHERE {' AND '.join(w)}""", prm, p, f"{sort} {_dir(p)}")
        out["by_direction"] = db.rows(d, """SELECT direction, COUNT(*) n, SUM(bytes) bytes FROM seceon_flows WHERE pulled_at=?
                                            GROUP BY 1 ORDER BY 3 DESC""", (at,))
        out["top_internal"] = db.rows(d, """SELECT ip, SUM(b) bytes, COUNT(*) peers FROM (
                                               SELECT src_ip ip, bytes b FROM seceon_flows WHERE pulled_at=? AND direction IN ('outbound','internal')
                                               UNION ALL SELECT dst_ip, bytes FROM seceon_flows WHERE pulled_at=? AND direction='inbound')
                                            GROUP BY ip ORDER BY bytes DESC LIMIT 10""", (at, at))
        out["trend"] = db.rows(d, """SELECT substr(pulled_at,1,10) day, MAX(t) bytes FROM (SELECT pulled_at, SUM(bytes) t FROM seceon_flows
                                     WHERE direction='outbound' GROUP BY pulled_at) GROUP BY 1 ORDER BY 1""")
    out.update(at=at, snapshots=snaps)
    return out


@router.get("/api/seceon/collectors")
def seceon_collectors():
    with db.get_conn() as d:
        _prep(d)
        rows = db.rows(d, "SELECT name, ip, type, status, eps, last_data, version, updated_at FROM seceon_collectors ORDER BY name")
        hist = db.rows(d, """SELECT substr(at,1,13) hour, name, AVG(eps) eps FROM seceon_collector_history WHERE at >= ?
                             GROUP BY 1, 2 ORDER BY 1""", (iso(now() - timedelta(days=3)),))
    for r in rows:
        r["health"] = collector_health(r)
    by_hour = {}
    for h in hist:
        by_hour.setdefault(h["hour"], {"hour": h["hour"].replace("T", " ") + ":00"})[h["name"]] = round(h["eps"] or 0, 1)
    return {"rows": rows, "names": [r["name"] for r in rows], "eps_trend": list(by_hour.values()),
            "counts": {k: sum(1 for r in rows if r["health"] == k) for k in ("healthy", "degraded", "stale", "down")}}


def alerts_by_lob(d, since):
    hits = d.execute("""SELECT a.id, r.lobs FROM ndr_alerts a JOIN asset_registry r ON r.ip=a.src_ip WHERE a.created_at >= ?
                        UNION SELECT a.id, r.lobs FROM ndr_alerts a JOIN asset_registry r ON r.ip=a.dst_ip WHERE a.created_at >= ?""",
                     (since, since)).fetchall()
    per = {}
    for aid, lobs in hits:
        for lob in [x.strip() for x in str(lobs or "").split(",") if x.strip()] or ["(no LOB)"]:
            per.setdefault(lob, set()).add(aid)
    return sorted(({"lob": k, "n": len(v)} for k, v in per.items()), key=lambda x: -x["n"])


@router.get("/api/seceon/summary")
def seceon_summary():
    c, st = cfg(), state()
    t24, t7 = iso(now() - timedelta(hours=24)), iso(now() - timedelta(days=7))
    with db.get_conn() as d:
        _prep(d)
        sev = {}
        for win, cut in (("24h", t24), ("7d", t7)):
            sev[win] = {r["severity"]: r["n"] for r in db.rows(d, "SELECT severity, COUNT(*) n FROM ndr_alerts WHERE created_at >= ? GROUP BY 1", (cut,))}
        open_alerts = d.execute(f"SELECT COUNT(*) FROM ndr_alerts WHERE created_at >= ? AND {OPEN_SQL.format(c='status')}", (t7,)).fetchone()[0]
        per_day = db.rows(d, """SELECT substr(created_at,1,10) day, severity, COUNT(*) n FROM ndr_alerts WHERE created_at >= ?
                                GROUP BY 1, 2 ORDER BY 1""", ((now() - timedelta(days=13)).strftime("%Y-%m-%d"),))
        trend = {}
        for r in per_day:
            trend.setdefault(r["day"], {"day": r["day"]})[r["severity"]] = r["n"]
        inc_open = db.rows(d, f"""SELECT severity, COUNT(*) n FROM seceon_incidents WHERE {OPEN_SQL.format(c='status')} GROUP BY 1""")
        inc_recent = db.rows(d, f"""SELECT id, title, severity, status, owner, tactic, updated_at, alert_count FROM seceon_incidents
                                    WHERE {OPEN_SQL.format(c='status')}
                                    ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END DESC,
                                    updated_at DESC LIMIT 8""")
        unassigned = d.execute(f"SELECT COUNT(*) FROM seceon_incidents WHERE {OPEN_SQL.format(c='status')} AND COALESCE(owner,'')=''").fetchone()[0]
        top = db.rows(d, """SELECT x.ip, COUNT(DISTINCT x.id) n, SUM(x.severity IN ('Critical','High')) ch, MAX(x.created_at) last,
                                   r.name, r.lobs lob, r.edr_status, r.in_inventory
                            FROM (SELECT id, src_ip ip, severity, created_at FROM ndr_alerts WHERE created_at >= ?
                                  UNION ALL SELECT id, dst_ip, severity, created_at FROM ndr_alerts WHERE created_at >= ?) x
                            JOIN asset_registry r ON r.ip=x.ip
                            GROUP BY x.ip ORDER BY ch DESC, n DESC LIMIT 10""", (t7, t7))
        cols = db.rows(d, "SELECT name, ip, type, status, eps, last_data, version FROM seceon_collectors ORDER BY name")
        for r in cols:
            r["health"] = collector_health(r)
        gaps = gap_counts(d, c["unseen_days"])
        lobs = alerts_by_lob(d, t7)
        ioc = db.one(d, "SELECT COUNT(*) n, SUM(internal_ips<>'[]') touched, SUM(last_seen >= ?) recent FROM seceon_indicators", (t24,))
        ioc_types = db.rows(d, """SELECT COALESCE(NULLIF(threat_type,''), type) t, COUNT(*) n FROM seceon_indicators
                                  WHERE internal_ips<>'[]' GROUP BY 1 ORDER BY 2 DESC LIMIT 6""")
        at = _latest_flow(d)
        talkers = db.rows(d, """SELECT f.src_ip, f.dst_ip, f.bytes, f.ports, f.country, r.name src_name FROM seceon_flows f
                                LEFT JOIN asset_registry r ON r.ip=f.src_ip WHERE f.pulled_at=? AND f.direction='outbound'
                                ORDER BY f.bytes DESC LIMIT 5""", (at,)) if at else []
        daily = db.rows(d, "SELECT day, metric, n FROM seceon_daily WHERE day >= ? ORDER BY day", ((now() - timedelta(days=29)).strftime("%Y-%m-%d"),))
        last_alert = d.execute("SELECT MAX(created_at), MAX(received_at), COUNT(*) FROM ndr_alerts").fetchone()
    cov = {}
    for r in daily:
        cov.setdefault(r["day"], {"day": r["day"]})[r["metric"]] = r["n"]
    return {"configured": configured(c), "simulated": simulated(c), "demo": config.DEMO, "minutes": c["minutes"],
            "last_pull": st.get("sync_at"), "last_pull_ok": st.get("sync_ok"), "last_message": st.get("sync_message"),
            "last_webhook": st.get("webhook_at"), "hub": hub_status(),
            "alerts": {"by_severity": sev, "open_7d": open_alerts, "trend": [trend[k] for k in sorted(trend)], "newest": last_alert[0],
                       "stored": last_alert[2]},
            "incidents": {"open_by_severity": {r["severity"]: r["n"] for r in inc_open}, "open": sum(r["n"] for r in inc_open),
                          "unassigned": unassigned, "recent": inc_recent},
            "collectors": {"rows": cols, "counts": {k: sum(1 for r in cols if r["health"] == k) for k in ("healthy", "degraded", "stale", "down")}},
            "top_assets": top, "gaps": gaps, "by_lob": lobs[:12],
            "indicators": {"total": ioc["n"] or 0, "touched": ioc["touched"] or 0, "recent": ioc["recent"] or 0, "types": ioc_types},
            "talkers": talkers, "flows_at": at, "coverage_trend": [cov[k] for k in sorted(cov)]}


# ------------------------------------------------------------------ Asset 360
def asset_context(c, ips, hosts, d_from, upto):
    """Extra Seceon context for one asset (Asset 360 / evidence pack): the NEDR record, incidents, indicators touched, top peers."""
    ensure(c)
    if not ips and not hosts:
        return {"incidents": [], "nedr": [], "indicators": [], "peers": []}
    nedr, prm, w = [], [], []
    if ips:
        w.append(f"ip IN ({','.join('?' * len(ips))})")
        prm += ips
    if hosts:
        w.append(f"hostname_norm IN ({','.join('?' * len(hosts))})")
        prm += hosts
    nedr = db.rows(c, f"""SELECT ip, hostname, mac, os, device_type, risk_score, first_seen, last_seen, vendor, zone, in_inventory, in_edr,
                                 edr_status, matched_by FROM seceon_assets WHERE {' OR '.join(w)} ORDER BY last_seen DESC LIMIT 20""", prm)
    incidents, indicators, peers = [], [], []
    if ips:
        ph = ",".join("?" * len(ips))
        incidents = db.rows(c, f"""SELECT DISTINCT i.id, i.title, i.severity, i.status, i.owner, i.tactic, i.technique, i.created_at, i.updated_at,
                                          i.alert_count FROM seceon_incident_assets a JOIN seceon_incidents i ON i.id=a.incident_id
                                   WHERE a.ip IN ({ph}) ORDER BY i.updated_at DESC LIMIT 100""", ips)
        indicators = db.rows(c, f"""SELECT DISTINCT v.type, v.value, v.threat_type, v.severity, v.confidence, v.source, h.ip, h.last_seen
                                    FROM seceon_indicator_hits h JOIN seceon_indicators v ON v.key=h.indicator_key
                                    WHERE h.ip IN ({ph}) ORDER BY h.last_seen DESC LIMIT 100""", ips)
        at = _latest_flow(c)
        if at:
            peers = db.rows(c, f"""SELECT src_ip, dst_ip, direction, bytes, sessions, ports, protocol, country FROM seceon_flows
                                   WHERE pulled_at=? AND (src_ip IN ({ph}) OR dst_ip IN ({ph})) ORDER BY bytes DESC LIMIT 20""", [at] + ips + ips)
    return {"incidents": incidents, "nedr": nedr, "indicators": indicators, "peers": peers,
            "nedr_last_seen": max((r["last_seen"] or "" for r in nedr), default="") or None,
            "nedr_risk": max((r["risk_score"] for r in nedr if r["risk_score"] is not None), default=None)}


# ------------------------------------------------------------------ sample data (DEMO=1, Seceon not configured)
_EXT = [f"203.0.113.{i}" for i in range(200, 250)] + [f"192.0.2.{i}" for i in range(10, 60)]
_ALERT_TYPES = [("Outbound C2 beaconing", "High", "Command and Control", "T1071"), ("SMB brute force", "Medium", "Credential Access", "T1110"),
                ("Port scan from internal host", "Low", "Discovery", "T1046"), ("Data exfiltration over DNS", "Critical", "Exfiltration", "T1048"),
                ("Connection to known malicious IP", "High", "Command and Control", "T1071"),
                ("Lateral movement over RDP", "High", "Lateral Movement", "T1021"), ("Anomalous SSH login volume", "Medium", "Credential Access", "T1110"),
                ("TOR exit node communication", "High", "Command and Control", "T1090"), ("Large upload to rare destination", "High", "Exfiltration", "T1567"),
                ("Cleartext credentials on the wire", "Medium", "Credential Access", "T1040")]


def demo_pool(c):
    """Internal IPs (and names) of the sample inventory the simulated Seceon data is built on."""
    ips = [r[0] for r in c.execute("SELECT ip FROM asset_registry WHERE ip LIKE '10.%' OR ip LIKE '172.16.%' ORDER BY ip")]
    if not ips:
        ips = [r[0] for r in c.execute("SELECT ip FROM inventory_current WHERE ip LIKE '10.%' ORDER BY ip")]
    names = {r[0]: r[1] for r in c.execute("SELECT ip, name FROM asset_registry WHERE ip LIKE '10.%'")}
    if not names:
        names = {r[0]: r[1] for r in c.execute("SELECT ip, node_name FROM inventory_current WHERE ip LIKE '10.%'")}
    return sorted(set(ips)) or [f"10.10.0.{i}" for i in range(10, 60)], names


def _ago(rng, days):
    return now() - timedelta(seconds=rng.uniform(0, days * 86400))


def demo_alerts(rng, ips, names):
    out = []
    for k in range(90):
        name, sev, tactic, tech = rng.choice(_ALERT_TYPES)
        ip = rng.choice(ips) if rng.random() < 0.85 else f"10.99.{rng.randrange(1, 20)}.{rng.randrange(2, 250)}"
        ext = rng.choice(_EXT)
        lateral = tactic in ("Lateral Movement", "Credential Access", "Discovery")
        peer = rng.choice(ips) if lateral else ext
        out.append({"alertId": f"NDR-{rng.randrange(10**6, 10**7)}" if k % 3 else f"NDR-demo-{k}", "detectedAt": iso(_ago(rng, 14)),
                    "severity": sev.lower(), "alertName": name, "mitre": {"tactic": tactic, "technique": tech},
                    "source": {"ip": ip}, "sourceIp": ip, "destinationIp": peer, "status": rng.choice(["Open", "Open", "In Progress", "Closed"]),
                    "description": f"{name}: {ip} → {peer}"})
    return out


def demo_incidents(rng, ips, names):
    owners = ["Priya Sharma", "Arjun Mehta", "Wei Chen", "", ""]
    out = []
    for k in range(24):
        name, sev, tactic, tech = rng.choice(_ALERT_TYPES)
        involved = rng.sample(ips, min(len(ips), rng.randrange(1, 5)))
        created = _ago(rng, 20)
        out.append({"caseId": f"INC-{2400 + k}", "title": f"{name} — {len(involved)} host{'s' * (len(involved) > 1)}", "priority": sev,
                    "state": rng.choice(["Open", "Open", "Investigating", "Closed", "Resolved"]), "assignee": rng.choice(owners),
                    "killChainPhase": tactic, "techniqueId": tech, "createdAt": iso(created),
                    "updatedAt": iso(min(now(), created + timedelta(hours=rng.uniform(1, 72)))),
                    "alertCount": rng.randrange(2, 40), "affectedAssets": [{"ip": ip} for ip in involved] + [{"ip": rng.choice(_EXT)}],
                    "description": f"Correlated {tactic.lower()} activity across {len(involved)} internal hosts."})
    return out


def demo_assets(rng, ips, names):
    types = ["Server", "Workstation", "Network Device", "Printer", "IoT", "VoIP Phone", "Hypervisor"]
    out = []
    seen = rng.sample(ips, int(len(ips) * 0.82))
    for ip in seen:
        out.append({"ipAddress": ip, "hostName": names.get(ip, ""), "macAddress": "00:50:56:%02x:%02x:%02x" % (rng.randrange(256), rng.randrange(256), rng.randrange(256)),
                    "osName": rng.choice(["Windows Server 2019", "RHEL 8", "Ubuntu 22.04", "Windows 10", "Cisco IOS", ""]),
                    "deviceType": rng.choice(types[:3]), "riskScore": round(rng.uniform(5, 95), 1),
                    "firstSeen": iso(_ago(rng, 200) - timedelta(days=30)),
                    "lastSeen": iso(_ago(rng, 1) if rng.random() < 0.85 else _ago(rng, 40) - timedelta(days=8)), "zone": "DC-" + ip.split(".")[1]})
    for k in range(70):   # devices on the network that no inventory lists
        ip = f"10.99.{k // 20 + 1}.{k % 200 + 20}"
        out.append({"ipAddress": ip, "hostName": rng.choice(["", "", f"unknown-{k:03d}", f"DESKTOP-{rng.randrange(1000, 9999)}"]),
                    "macAddress": "3c:22:fb:%02x:%02x:%02x" % (rng.randrange(256), rng.randrange(256), rng.randrange(256)),
                    "osName": rng.choice(["Windows 11", "Android", "Linux", "Embedded", ""]), "deviceType": rng.choice(types),
                    "riskScore": round(rng.uniform(10, 99), 1), "firstSeen": iso(_ago(rng, 30)), "lastSeen": iso(_ago(rng, 2)),
                    "vendor": rng.choice(["HP", "Dell", "Hikvision", "Cisco", "Raspberry Pi", "Apple"]), "zone": "Office-LAN"})
    return out


def demo_indicators(rng, ips, names):
    out = []
    kinds = ["Botnet C2", "Malware download", "Phishing", "TOR exit node", "Crypto mining pool", "Scanner"]
    for k, ext in enumerate(rng.sample(_EXT, 40)):
        out.append({"indicator": ext, "indicatorType": "ip", "threatType": rng.choice(kinds), "confidence": rng.choice(["high", "medium", "low"]),
                    "severity": rng.choice(["High", "Medium", "Critical", "Low"]), "feed": rng.choice(["Seceon TI", "Abuse feed", "OTX"]),
                    "firstSeen": iso(_ago(rng, 60)), "lastSeen": iso(_ago(rng, 7)), "hitCount": rng.randrange(1, 400),
                    "internalIps": rng.sample(ips, rng.randrange(0, 4)) if k % 3 else []})
    for k in range(25):
        dom = f"{rng.choice(['update', 'cdn', 'login', 'files', 'sync'])}-{rng.randrange(100, 999)}.{rng.choice(['example', 'test', 'invalid'])}"
        out.append({"ioc": dom, "type": "domain", "category": rng.choice(kinds), "confidence": "medium", "severity": rng.choice(["High", "Medium"]),
                    "source": "Seceon TI", "lastSeen": iso(_ago(rng, 10)), "hits": rng.randrange(1, 90),
                    "victims": [{"ip": ip} for ip in rng.sample(ips, rng.randrange(0, 3))]})
    return out


def demo_flows(rng, ips, names):
    out = []
    for _ in range(80):
        src = rng.choice(ips)
        if rng.random() < 0.6:
            dst, port = rng.choice(_EXT), rng.choice(["443", "443", "80", "53", "22", "8443", "3389"])
        else:
            dst, port = rng.choice(ips), rng.choice(["445", "3389", "1433", "22", "389", "88"])
        bo = int(rng.lognormvariate(17, 1.6))
        out.append({"srcIp": src, "dstIp": dst, "bytesOut": bo, "bytesIn": int(bo * rng.uniform(0.05, 2)), "sessions": rng.randrange(1, 900),
                    "packets": rng.randrange(100, 10**6), "dstPort": port, "protocol": "TCP" if port not in ("53",) else "UDP",
                    "country": rng.choice(["", "US", "NL", "DE", "SG", "RU", "CN"]) if dst in _EXT else ""})
    return out


def demo_collectors(rng, ips=None, names=None):
    out = []
    for name, ip, typ in (("NDR-COLL-MUM-01", "10.40.0.5", "Flow collector"), ("NDR-COLL-MUM-02", "10.40.0.6", "Flow collector"),
                          ("NDR-COLL-BLR-01", "10.40.1.5", "Flow collector"), ("LOG-COLL-DC-01", "10.40.0.9", "Log collector"),
                          ("SENSOR-DMZ-01", "10.40.2.4", "Packet sensor")):
        st = "Healthy" if rng.random() > 0.18 else rng.choice(["Degraded", "Disconnected"])
        last = now() - timedelta(minutes=rng.uniform(0, 4) if st != "Disconnected" else rng.uniform(70, 300))
        out.append({"collectorName": name, "ipAddress": ip, "collectorType": typ, "healthStatus": st,
                    "eps": round(rng.uniform(800, 9000), 1) if st != "Disconnected" else 0, "lastEventTime": iso(last), "version": "9.4.2"})
    return out


DEMO_FNS = {"alerts": demo_alerts, "incidents": demo_incidents, "assets": demo_assets, "indicators": demo_indicators,
            "flows": demo_flows, "collectors": demo_collectors}
STORE = {"alerts": lambda d, items, known: store_alerts(d, items, "api"), "incidents": lambda d, items, known: store_incidents(d, items),
         "assets": store_assets, "indicators": lambda d, items, known: store_indicators(d, items),
         "flows": lambda d, items, known: store_flows(d, items, known), "collectors": lambda d, items, known: store_collectors(d, items)}


def seed_demo(c):
    """Sample data for every dataset (DEMO=1): history (flow snapshots, collector EPS, daily coverage) for the last two weeks, then
    the latest pull. Runs inside the caller's connection."""
    ensure(c)
    if c.execute("SELECT 1 FROM seceon_runs LIMIT 1").fetchone() is not None:
        return False
    rng = random.Random(42)
    known = known_ips(c)
    ips, names = demo_pool(c)
    store_alerts(c, demo_alerts(rng, ips, names), "api")
    store_incidents(c, demo_incidents(rng, ips, names))
    store_assets(c, demo_assets(rng, ips, names), known)
    store_indicators(c, demo_indicators(rng, ips, names))
    for h in range(13, -1, -1):   # one flow snapshot and collector reading per day back to 13 days ago
        at = iso(now() - timedelta(days=h, minutes=rng.uniform(0, 30)))
        store_flows(c, demo_flows(rng, ips, names), known, at=at)
        store_collectors(c, demo_collectors(rng), at=at)
    rematch(c)
    g = gap_counts(c, 7)
    for k in range(29, 0, -1):
        day = (now() - timedelta(days=k)).strftime("%Y-%m-%d")
        drift = 1 + (k / 60)
        c.executemany("INSERT OR REPLACE INTO seceon_daily(day, metric, n) VALUES (?,?,?)",
                      [(day, "nedr_assets", int(g["total"] / drift)), (day, "not_in_inventory", int(g["not_in_inventory"] * drift)),
                       (day, "no_edr", int(g["no_edr"] * drift)), (day, "inventory_not_seen", int(g["inventory_not_seen"] * drift)),
                       (day, "alerts_24h", rng.randrange(3, 14)), (day, "open_incidents", rng.randrange(6, 16))])
    capture_daily(c, cfg())
    stamp = db.now_iso()
    c.execute("INSERT INTO seceon_runs(started_at, finished_at, status, trigger, steps, message) VALUES (?,?,?,?,?,?)",
              (stamp, stamp, "ok", "sample", "[]", "Sample data loaded"))
    sig = list(c.execute("SELECT COUNT(*), MAX(rowid) FROM asset_registry").fetchone())
    cur = db.jloads(db.get_settings(c).get("seceon_state"), {}) or {}
    cur.update(sync_at=stamp, sync_ok=True, sync_message="Sample data loaded", reg_sig=sig)
    c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('seceon_state', ?)", (json.dumps(cur),))
    return True
