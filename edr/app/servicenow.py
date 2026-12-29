"""ServiceNow CMDB -> LOB inventories (a new inventory source next to manual uploads).

Read-only pull through the ServiceNow Table API:
    GET {instance}/api/now/table/{table}?sysparm_query=...&sysparm_fields=...&sysparm_limit=N&sysparm_offset=K
        &sysparm_display_value=true&sysparm_exclude_reference_link=true
Auth: basic (integration user + password) or a bearer (OAuth) token. Paging by sysparm_limit / sysparm_offset until a page
comes back short (or X-Total-Count is reached). Retries on HTTP 429 / 5xx with back-off (Retry-After honoured).

Each CI becomes one inventory row (the standard inventory columns, through a configurable field map; unmapped useful fields
go to the row's extra columns, with "Source" = "ServiceNow CMDB" and the CI's sys_id). Rows are de-duplicated by sys_id.
A LOB rule picks the LOB of each CI from one CMDB field (support group, business service, company, location, a custom
u_ field ...): explicit value -> LOB rules first (exact, or * wildcards), then a LOB whose name equals the value, then the
default LOB; CIs that map to no LOB are counted as unmapped and skipped.

Every LOB that receives CIs gets an inventory type "ServiceNow CMDB" (its own stream with version control, separate from the
manual main inventory, so a manual upload never removes ServiceNow rows and a pull never removes manual rows). CIs already in the LOB's
other inventories (same IP, else same hostname) are not added again by default (skip_known): the node would count twice;
they are counted as "already in inventory" in the run log. A pull
commits a new version of that stream only when something changed (added / removed / modified CIs), through
inventory.commit_version, so History, Compare versions and change tags work as for uploads. Then matching with CrowdStrike
runs in the background.

Defaults to check against the ServiceNow docs of your release: the table (cmdb_ci_server), the field names in DEFAULT_MAP
(ip_address, name, sys_class_name, os, dns_domain, operational_status, support_group ...). All are settings.

DEMO mode: no HTTP; a simulated CMDB (built from the sample inventories plus CIs that are in no inventory) is pulled instead.
The read-only VM copy (EDR_ROLE=mirror) runs no schedule.
"""
from __future__ import annotations

import fnmatch
import json
import random
import threading
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, HTTPException, Request

from . import config, db, inventory
from .params import int_param

router = APIRouter()

TYPE_NAME = "ServiceNow CMDB"
SOURCE = "ServiceNow CMDB"
UPLOADED_BY = "ServiceNow sync"
DEFAULT_TABLE = "cmdb_ci_server"
# inventory column -> CMDB field (defaults; editable). Blank = not mapped.
DEFAULT_MAP = {"ip": "ip_address", "node_name": "name", "msp": "", "node_type": "sys_class_name", "domain": "dns_domain",
               "live": "operational_status", "os": "os", "edr_feasible": "", "edr_installed": "", "remarks": "short_description",
               "niam_integrated": "", "ne_id": ""}
# lenient fall-backs when the mapped field is absent from a record (custom tables / older releases)
ALIASES = {"ip": ["ip_address", "u_ip_address", "ip", "host_ip", "mgmt_ip"],
           "node_name": ["name", "host_name", "u_hostname", "fqdn", "dns_name"],
           "node_type": ["sys_class_name", "model_category", "u_node_type", "category"],
           "domain": ["dns_domain", "u_domain", "domain"],
           "live": ["operational_status", "install_status", "u_live"],
           "os": ["os", "u_os", "operating_system", "os_version"],
           "remarks": ["short_description", "comments"]}
EXTRA_FIELDS = ["sys_class_name", "support_group", "business_service", "u_business_service", "company", "location", "environment",
                "install_status", "operational_status", "os_version", "serial_number", "fqdn", "assigned_to", "managed_by",
                "sys_updated_on"]
OPERATIONAL = {"1", "operational", "live", "in use", "installed", "on", "active", "production"}
NOT_OPERATIONAL = {"2", "non-operational", "non operational", "retired", "7", "decommissioned", "disposed", "absent",
                   "stolen", "off", "pipeline", "in maintenance", "repair in progress", "dr standby", "ready"}
SETTING_KEYS = ("servicenow_url", "servicenow_table", "servicenow_user", "servicenow_token", "servicenow_auth", "servicenow_query",
                "servicenow_fields", "servicenow_page_size", "servicenow_max_records", "servicenow_mapping", "servicenow_lob_field",
                "servicenow_lob_rules", "servicenow_default_lob", "servicenow_sync_minutes", "servicenow_verify_ssl",
                "servicenow_ca_path", "servicenow_last", "servicenow_skip_known")
STATUS = {"running": False, "started_at": None, "finished_at": None, "message": "", "error": None, "fetched": 0, "trigger": None}
_LOCK = threading.Lock()
_SCHED = {"thread": None}
RETRY_STATUS = {429, 500, 502, 503, 504}


# ------------------------------------------------------------------ storage
@db.schema_once
def ensure(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS servicenow_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        started_at TEXT, finished_at TEXT, status TEXT, trigger TEXT,
        records INTEGER, unmapped INTEGER, lobs INTEGER, versions INTEGER,
        added INTEGER, removed INTEGER, modified INTEGER, message TEXT, details TEXT
    );
    """)


def _iso(d=None):
    return (d or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _put(vals):
    """Store settings directly (the module keeps its own keys; secrets are blanked in the VM snapshot by name)."""
    with db.get_conn() as c:
        for k, v in vals.items():
            c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (k, "" if v is None else str(v)))


def settings():
    s = db.get_settings()
    mapping = {**DEFAULT_MAP, **(db.jloads(s.get("servicenow_mapping"), {}) or {})}
    mapping = {k: str(v or "").strip() for k, v in mapping.items() if k in DEFAULT_MAP}
    rules = db.jloads(s.get("servicenow_lob_rules"), []) or []

    def num(key, default, lo, hi):
        try:
            return max(lo, min(hi, int(float(s.get(key) or default))))
        except (TypeError, ValueError):
            return default
    return {"url": (s.get("servicenow_url") or "").strip().rstrip("/"), "table": (s.get("servicenow_table") or DEFAULT_TABLE).strip(),
            "user": s.get("servicenow_user") or "", "token": s.get("servicenow_token") or "",
            "auth": "bearer" if (s.get("servicenow_auth") or "basic") == "bearer" else "basic",
            "query": s.get("servicenow_query") or "", "fields": s.get("servicenow_fields") or "",
            "page_size": num("servicenow_page_size", 1000, 1, 10000), "max_records": num("servicenow_max_records", 0, 0, 5_000_000),
            "mapping": mapping, "lob_field": (s.get("servicenow_lob_field") or "support_group").strip(),
            "lob_rules": [r for r in rules if isinstance(r, dict)], "default_lob": num("servicenow_default_lob", 0, 0, 10**9),
            "minutes": num("servicenow_sync_minutes", 360, 0, 10080),
            "verify": (s.get("servicenow_verify_ssl") or "1") != "0", "ca_path": (s.get("servicenow_ca_path") or "").strip(),
            "skip_known": (s.get("servicenow_skip_known") or "1") != "0",
            "last": db.jloads(s.get("servicenow_last"), {}) or {}}


def configured(cfg=None):
    cfg = cfg or settings()
    if config.DEMO:
        return True
    if not cfg["url"] or not cfg["token"]:
        return False
    return cfg["auth"] == "bearer" or bool(cfg["user"])


def _remember(upd):
    with _LOCK:
        cur = settings()["last"]
        cur.update(upd)
        _put({"servicenow_last": json.dumps(cur)})
        return cur


# ------------------------------------------------------------------ HTTP client
class Client:
    def __init__(self, cfg, session=None, sleep=time.sleep):
        import requests
        if not cfg["url"] or not cfg["token"] or (cfg["auth"] == "basic" and not cfg["user"]):
            raise ValueError("ServiceNow is not configured: enter the instance URL, the integration user and password (or a bearer token)")
        if not cfg["url"].startswith(("https://", "http://")):
            raise ValueError("The ServiceNow instance URL must start with https://")
        self.cfg, self.sleep = cfg, sleep
        self.s = session or requests.Session()
        self.s.headers.update({"Accept": "application/json"})
        if cfg["auth"] == "bearer":
            self.s.headers["Authorization"] = f"Bearer {cfg['token']}"
        else:
            self.s.auth = (cfg["user"], cfg["token"])
        self.s.verify = cfg["ca_path"] if (cfg["verify"] and cfg["ca_path"]) else cfg["verify"]

    def get(self, params, retries=4):
        url = f"{self.cfg['url']}/api/now/table/{self.cfg['table']}"
        delay = 2.0
        for attempt in range(retries + 1):
            r = self.s.get(url, params=params, timeout=(10, 90))
            if r.status_code in RETRY_STATUS and attempt < retries:
                try:
                    wait = float(r.headers.get("Retry-After") or delay)
                except ValueError:
                    wait = delay
                self.sleep(min(60.0, wait))
                delay *= 2
                continue
            if r.status_code == 401:
                raise ValueError("ServiceNow: authentication failed (HTTP 401) - check the user and password / token")
            if r.status_code == 403:
                raise ValueError(f"ServiceNow: access denied (HTTP 403) to {self.cfg['table']} - the user needs the itil / cmdb_read role (read on the table)")
            if r.status_code == 404:
                raise ValueError(f"ServiceNow: table {self.cfg['table']} not found (HTTP 404)")
            if r.status_code != 200:
                raise ValueError(f"ServiceNow returned HTTP {r.status_code}: {r.text[:200]}")
            try:
                body = r.json()
            except ValueError:
                raise ValueError("ServiceNow did not answer with JSON (is this the instance URL, not a login / SSO page?)")
            return body.get("result") or [], r.headers
        raise ValueError("ServiceNow kept answering HTTP 429 / 5xx; try again later")

    def fields(self):
        if self.cfg["fields"].strip():
            return self.cfg["fields"].strip()
        want = {"sys_id", self.cfg["lob_field"]} | {v for v in self.cfg["mapping"].values() if v} | set(EXTRA_FIELDS)
        for k, al in ALIASES.items():
            if self.cfg["mapping"].get(k):
                want |= set(al)
        return ",".join(sorted(f for f in want if f))

    def pages(self, progress=None):
        size, off, cap = self.cfg["page_size"], 0, self.cfg["max_records"]
        base = {"sysparm_limit": size, "sysparm_display_value": "true", "sysparm_exclude_reference_link": "true",
                "sysparm_fields": self.fields()}
        if self.cfg["query"]:
            base["sysparm_query"] = self.cfg["query"]
        total = None
        while True:
            res, hdr = self.get({**base, "sysparm_offset": off})
            if total is None:
                try:
                    total = int(hdr.get("X-Total-Count")) if hdr.get("X-Total-Count") else None
                except (TypeError, ValueError):
                    total = None
            yield from res
            off += len(res)
            if progress:
                progress(off, total)
            if len(res) < size or (total is not None and off >= total) or (cap and off >= cap):
                return

    def test(self):
        res, hdr = self.get({"sysparm_limit": 1, "sysparm_display_value": "true", "sysparm_exclude_reference_link": "true"}, retries=1)
        total = hdr.get("X-Total-Count")
        return f"Connected to {self.cfg['table']}" + (f" ({int(total):,} CIs)" if total and str(total).isdigit() else f" ({len(res)} record read)")


# ------------------------------------------------------------------ mapping
def val(rec, field):
    """A field's value, lenient: display_value / value dicts, missing -> ''."""
    if not field:
        return ""
    v = rec.get(field)
    if isinstance(v, dict):
        v = v.get("display_value") or v.get("value") or ""
    return "" if v is None else str(v).strip()


def field_value(rec, key, mapping):
    f = mapping.get(key) or ""
    if not f:
        return ""
    if f in rec:
        return val(rec, f)
    for alt in ALIASES.get(key, []):
        if alt in rec and val(rec, alt):
            return val(rec, alt)
    return ""


def live_value(v):
    low = str(v or "").strip().lower()
    if not low:
        return ""
    if low in OPERATIONAL:
        return "Live"
    if low in NOT_OPERATIONAL:
        return "Non Live"
    return inventory.norm_live(v)


def lob_for(rec, cfg, lobs_by_name, lob_ids):
    """LOB id of a CI: explicit rules, then a LOB named like the value, then the default LOB. None = unmapped."""
    v = val(rec, cfg["lob_field"])
    low = v.lower()
    for r in cfg["lob_rules"]:
        pat = str(r.get("value") or "").strip().lower()
        lid = int(r.get("lob_id") or 0)
        if not pat or lid not in lob_ids:
            continue
        field = str(r.get("field") or "").strip()
        sub = val(rec, field).lower() if field else low
        if (("*" in pat or "?" in pat) and fnmatch.fnmatchcase(sub, pat)) or sub == pat:
            return lid
    if low and low in lobs_by_name:
        return lobs_by_name[low]
    return cfg["default_lob"] if cfg["default_lob"] in lob_ids else None


def build_records(records, cfg, lobs):
    """CMDB records -> {lob_id: OrderedDict(sys key -> item)}, unmapped count, duplicate sys_id count."""
    lobs_by_name = {l["name"].strip().lower(): l["id"] for l in lobs}
    lob_ids = {l["id"] for l in lobs}
    out, unmapped, seen, dup = {}, 0, {}, 0
    for rec in records:
        sid = val(rec, "sys_id")
        if sid and sid in seen:
            dup += 1      # paging overlap / the same CI twice: the later copy wins (de-dup by sys_id)
        lid = lob_for(rec, cfg, lobs_by_name, lob_ids)
        if lid is None:
            unmapped += 1
            continue
        it = {}
        for k in DEFAULT_MAP:
            it[k] = field_value(rec, k, cfg["mapping"])
        it["ip"] = inventory.norm_ip(it["ip"])
        it["live"] = live_value(it["live"])
        for k in ("edr_feasible", "edr_installed", "niam_integrated"):
            it[k] = inventory.norm_yes_no(it[k])
        mapped = {v for v in cfg["mapping"].values() if v}
        extra = {"Source": SOURCE}
        if sid:
            extra["sys_id"] = sid
        for f in EXTRA_FIELDS + [cfg["lob_field"]]:
            if f and f not in mapped and val(rec, f) and f != "sys_updated_on":
                extra[(f[2:] if f.startswith("u_") else f).replace("_", " ").capitalize()] = val(rec, f)
        key_base = f"sn:{sid}" if sid else (it["ip"] or db.norm_hostname(it["node_name"]) or "")
        if not key_base:
            continue
        if sid:
            if sid in seen and seen[sid] != lid:
                out.get(seen[sid], {}).pop(key_base, None)   # moved LOB inside one pull: keep the later copy only
            seen[sid] = lid
        it["extra"] = extra
        it["_base"] = inventory.make_key(it, "ip")             # same IP twice in the CMDB -> tagged duplicate, not merged
        out.setdefault(lid, OrderedDict())[key_base] = it
    return out, unmapped, dup


def _type_id(c, lob_id, create):
    t = db.one(c, "SELECT id FROM lob_types WHERE lob_id=? AND name=? COLLATE NOCASE", (lob_id, TYPE_NAME))
    if t:
        return t["id"]
    if not create:
        return None
    return c.execute("INSERT INTO lob_types(lob_id, name, description, created_at) VALUES (?,?,?,?)",
                     (lob_id, TYPE_NAME, "CIs pulled from ServiceNow CMDB (Inventory sources)", db.now_iso())).lastrowid


def apply(c, records, cfg, trigger="manual", complete=True, refresh=True):
    """Write one pull into the LOB inventories. Returns the counts. A version is committed only when a LOB's CIs changed.
    complete=False (the pull stopped early): LOBs that got no CI are left as they are."""
    lobs = db.rows(c, "SELECT id, name FROM lobs")
    by_lob, unmapped, dup = build_records(records, cfg, lobs)
    tot = {"records": len(records), "unmapped": unmapped, "duplicate_sys_ids": dup, "lobs": 0, "versions": 0,
           "added": 0, "removed": 0, "modified": 0, "already_in_inventory": 0, "per_lob": []}
    targets = set(by_lob)
    if complete:   # LOBs that had ServiceNow rows and now get none: their stream goes empty (CIs retired / moved)
        targets |= {r["lob_id"] for r in c.execute(
            "SELECT t.lob_id FROM lob_types t WHERE t.name=? COLLATE NOCASE AND t.current_version_id IS NOT NULL", (TYPE_NAME,))}
    names = {l["id"]: l["name"] for l in lobs}
    mapping = {k: v for k, v in cfg["mapping"].items() if v}
    for lid in sorted(targets):
        tid = _type_id(c, lid, create=lid in by_lob)
        if not tid:
            continue
        pre = inventory.type_key_prefix(tid)
        src = by_lob.get(lid, OrderedDict())
        known = 0
        if cfg.get("skip_known", True) and src:
            # a CI already in the LOB's other inventories (manual main inventory / other types) is not added again:
            # the node would count twice. Matched by IP, else (no IP) by hostname.
            ips, hns = set(), set()
            for r in c.execute("SELECT ip, node_name FROM inventory_current WHERE lob_id=? AND type_id IS NOT ?", (lid, tid)):
                if r["ip"]:
                    ips.add(r["ip"].lower())
                elif r["node_name"]:
                    hns.add(db.norm_hostname(r["node_name"]))
            keep = OrderedDict()
            for k, it in src.items():
                if (it["ip"] and it["ip"].lower() in ips) or (not it["ip"] and db.norm_hostname(it["node_name"]) in hns):
                    known += 1
                else:
                    keep[k] = it
            src = keep
        tot["already_in_inventory"] += known
        items = OrderedDict((pre + k, {**it, "_base": pre + it["_base"] if it.get("_base") else ""}) for k, it in src.items())
        inventory.mark_file_dups(items)
        for it in items.values():
            it["node_type"] = it.get("node_type") or TYPE_NAME
        t = db.one(c, "SELECT current_version_id FROM lob_types WHERE id=?", (tid,))
        prev = inventory.load_version_items(c, t["current_version_id"])
        added, removed, modified, _ = inventory.diff_items(prev, items)
        tot["lobs"] += 1 if items else 0
        row = {"lob_id": lid, "lob": names.get(lid), "type_id": tid, "cis": len(items), "already_in_inventory": known, "added": len(added),
               "removed": len(removed), "modified": len(modified), "version_no": None}
        if t["current_version_id"] and not (added or removed or modified):
            tot["per_lob"].append(row)
            continue                      # nothing changed: no new version
        if not t["current_version_id"] and not items:
            continue
        res = inventory.commit_version(
            c, lid, items, filename=f"ServiceNow CMDB · {cfg['table']}", note=f"{trigger.capitalize()} pull: {len(items):,} CIs",
            uploaded_by=UPLOADED_BY, template_id=None, key_field="ip", mapping=mapping,
            warnings=[f"{dup} duplicate sys_id record(s) in the pull, de-duplicated"] if dup else [], type_id=tid, defer_refresh=True)
        row["version_no"] = res["version_no"]
        tot["versions"] += 1
        for k in ("added", "removed", "modified"):
            tot[k] += row[k]
        tot["per_lob"].append(row)
    if tot["versions"]:
        inventory.sync_msps(c)
    if tot["versions"] and refresh:
        db.after_commit(lambda: inventory.refresh_async(f"Matching ServiceNow CMDB CIs with CrowdStrike ({tot['versions']} LOB update(s))"))
    return tot


# ------------------------------------------------------------------ demo data
def demo_records(c, seed=11, drift=None):
    """A simulated CMDB: most inventory nodes of each LOB as CIs (support group = LOB name), some in no inventory, a few
    retired, one duplicate sys_id (paging overlap) and a few with no support group (unmapped)."""
    rng = random.Random(seed)
    lobs = db.rows(c, "SELECT id, name FROM lobs ORDER BY id")
    out, n = [], 0
    classes = ["cmdb_ci_linux_server", "cmdb_ci_win_server", "cmdb_ci_unix_server", "cmdb_ci_esx_server"]
    for l in lobs:
        rows = db.rows(c, """SELECT ip, node_name, os, domain FROM inventory_current WHERE lob_id=? AND type_id IS NULL
                             AND COALESCE(ip,'')<>'' ORDER BY item_key LIMIT 400""", (l["id"],))
        for r in rows[::3]:
            n += 1
            os_ = r["os"] or rng.choice(["Red Hat Enterprise Linux 8", "Windows Server 2019", "Oracle Linux 7"])
            out.append({"sys_id": f"{n:032x}", "name": (r["node_name"] or f"srv{n:05d}").lower(), "ip_address": r["ip"],
                        "sys_class_name": rng.choice(classes), "os": os_, "dns_domain": r["domain"] or "corp.example",
                        "operational_status": rng.choice(["Operational"] * 9 + ["Non-Operational"]),
                        "support_group": l["name"], "business_service": f"{l['name']} platform",
                        "short_description": "CMDB CI", "install_status": "Installed", "environment": rng.choice(["Production", "Production", "DR"]),
                        "company": "Example Telco", "location": rng.choice(["DC-North", "DC-South", "DC-West"]),
                        "sys_updated_on": _iso(datetime.now(timezone.utc) - timedelta(days=rng.randint(0, 60)))})
        for j in range(6):   # CIs in no inventory yet: the gap a CMDB pull makes visible
            n += 1
            out.append({"sys_id": f"{n:032x}", "name": f"{l['name'].split()[0].lower()}-cmdb-{j + 1:02d}",
                        "ip_address": f"10.{200 + l['id'] % 50}.{j}.{10 + j}", "sys_class_name": rng.choice(classes),
                        "os": "Red Hat Enterprise Linux 9", "dns_domain": "corp.example", "operational_status": "Operational",
                        "support_group": l["name"], "short_description": "In CMDB, not in the LOB inventory", "install_status": "Installed",
                        "company": "Example Telco", "location": "DC-North"})
    if drift is not None and out:                     # a later pull: a few CIs changed in the CMDB
        d = random.Random(drift)
        for rec in d.sample(out, min(3, len(out))):
            rec["os"] = d.choice(["Red Hat Enterprise Linux 9", "Windows Server 2022"])
    if out:
        out.append(dict(out[0]))                      # the same CI twice (paging overlap) -> de-duplicated by sys_id
    for j in range(3):
        out.append({"sys_id": f"f{j:031x}", "name": f"lab-unassigned-{j}", "ip_address": f"172.31.9.{j + 5}",
                    "sys_class_name": "cmdb_ci_linux_server", "operational_status": "Operational", "support_group": "",
                    "short_description": "No support group: not mapped to a LOB"})
    return out


def seed_demo(c):
    """Sample data: one simulated pull so the ServiceNow inventory type, its version and the run log are not empty."""
    ensure(c)
    cfg = settings()
    for k, v in {"servicenow_url": "https://example.service-now.com", "servicenow_user": "svc_edr_cmdb_read",
                 "servicenow_lob_field": "support_group"}.items():
        c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (k, v))
    cfg.update(url="https://example.service-now.com", user="svc_edr_cmdb_read", lob_field="support_group")
    t0 = _iso()
    recs = demo_records(c)
    tot = apply(c, recs, cfg, trigger="sample", refresh=False)   # the demo seed re-matches everything afterwards
    _log_run(c, t0, "ok", "sample", tot, f"Sample pull: {tot['records']:,} CIs · {tot['added']:,} new to the LOB inventories · "
                                        f"{tot['already_in_inventory']:,} already in them · {tot['unmapped']} mapped to no LOB")
    c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('servicenow_last', ?)", (json.dumps(
        {"sync_at": _iso(), "sync_ok": True, "sync_detail": f"{tot['records']:,} CIs (sample data)", "records": tot["records"],
         "test_at": _iso(), "test_ok": True, "test_detail": "Sample data"}),))
    return tot


# ------------------------------------------------------------------ sync
def _log_run(c, started, status, trigger, tot, msg):
    ensure(c)
    c.execute("""INSERT INTO servicenow_runs(started_at, finished_at, status, trigger, records, unmapped, lobs, versions, added, removed,
                 modified, message, details) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (started, _iso(), status, trigger, tot.get("records", 0), tot.get("unmapped", 0), tot.get("lobs", 0), tot.get("versions", 0),
               tot.get("added", 0), tot.get("removed", 0), tot.get("modified", 0), msg[:500], json.dumps(tot.get("per_lob") or [])))
    c.execute("DELETE FROM servicenow_runs WHERE id NOT IN (SELECT id FROM servicenow_runs ORDER BY id DESC LIMIT 200)")


def sync_once(trigger="manual", client=None):
    """One pull, synchronously (the background thread and the tests call it). Returns the counts."""
    cfg = settings()
    t0 = _iso()
    STATUS.update(started_at=t0, finished_at=None, message="Reading the CMDB…", error=None, fetched=0, trigger=trigger)
    try:
        if config.DEMO and client is None:
            with db.get_conn() as c:
                records = demo_records(c, drift=int(time.time()) // 3600)
        else:
            cli = client or Client(cfg)

            def prog(n, total):
                STATUS.update(fetched=n, message=f"Read {n:,}{f' of {total:,}' if total else ''} CIs…")
            records = list(cli.pages(prog))
        STATUS["message"] = f"Writing {len(records):,} CIs into the LOB inventories…"
        with db.get_conn() as c:
            tot = apply(c, records, cfg, trigger=trigger)
            msg = (f"{tot['records']:,} CIs read · {tot['versions']} LOB inventory version(s) · +{tot['added']:,} / −{tot['removed']:,} / "
                   f"~{tot['modified']:,}" + (f" · {tot['already_in_inventory']:,} already in the LOB inventory" if tot["already_in_inventory"] else "")
                   + (f" · {tot['unmapped']:,} CIs mapped to no LOB" if tot["unmapped"] else ""))
            _log_run(c, t0, "ok", trigger, tot, msg)
        _remember({"sync_at": _iso(), "sync_ok": True, "sync_detail": msg, "records": tot["records"], "error": ""})
        STATUS.update(message=msg)
        return tot
    except Exception as e:  # noqa: BLE001 - recorded in the log and the status
        msg = str(e)[:400]
        with db.get_conn() as c:
            _log_run(c, t0, "error", trigger, {}, msg)
        _remember({"sync_at": _iso(), "sync_ok": False, "sync_detail": msg, "error": msg})
        STATUS.update(error=msg, message=msg)
        raise
    finally:
        STATUS.update(running=False, finished_at=_iso())


def run_async(trigger="manual"):
    with _LOCK:
        if STATUS["running"]:
            return False
        STATUS["running"] = True

    def work():
        try:
            sync_once(trigger)
        except Exception:  # noqa: BLE001 - already recorded
            pass
    threading.Thread(target=work, daemon=True, name="servicenow-sync").start()
    return True


def due(cfg=None, now=None):
    cfg = cfg or settings()
    if not cfg["minutes"] or not configured(cfg) or config.DEMO:
        return False
    last = cfg["last"].get("sync_at")
    now = now or datetime.now(timezone.utc)
    return not last or last < _iso(now - timedelta(minutes=cfg["minutes"]))


def next_run(cfg):
    if not cfg["minutes"] or not configured(cfg) or config.DEMO:
        return None
    last = cfg["last"].get("sync_at")
    if not last:
        return _iso()
    try:
        return _iso(datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) + timedelta(minutes=cfg["minutes"]))
    except ValueError:
        return None


def start_scheduler():
    """Every minute: pull when one is due (configured, interval set, interval passed). Not started on the VM copy."""
    if _SCHED["thread"] and _SCHED["thread"].is_alive():
        return False

    def loop():
        while True:
            time.sleep(60)
            try:
                if not STATUS["running"] and due():
                    run_async("scheduled")
            except Exception:  # noqa: BLE001 - never let the loop die
                pass
    th = threading.Thread(target=loop, daemon=True, name="servicenow-scheduler")
    th.start()
    _SCHED["thread"] = th
    return True


def test_connection(client=None):
    cfg = settings()
    if config.DEMO and client is None:
        res = {"ok": True, "detail": "Sample data mode: the CMDB is simulated"}
    else:
        try:
            res = {"ok": True, "detail": (client or Client(cfg)).test()}
        except Exception as e:  # noqa: BLE001
            msg = str(e)
            if "ConnectionError" in type(e).__name__ or "Max retries" in msg:
                msg = f"Could not reach ServiceNow: {msg[:200]}"
            res = {"ok": False, "detail": msg[:400]}
    _remember({"test_at": _iso(), "test_ok": res["ok"], "test_detail": res["detail"]})
    return res


def connector_state(cfg=None):
    """Connected = the last test or sync (whichever is newer) succeeded. For the Connectors overview."""
    cfg = cfg or settings()
    last = cfg["last"]
    is_cfg = bool(cfg["url"] and cfg["token"] and (cfg["auth"] == "bearer" or cfg["user"])) or config.DEMO
    events = [(last.get("sync_at") or "", bool(last.get("sync_ok")), last.get("sync_detail") or "", "sync"),
              (last.get("test_at") or "", bool(last.get("test_ok")), last.get("test_detail") or "", "test")]
    events = [e for e in events if e[0]]
    newest = max(events) if events else None
    connected = bool(is_cfg and newest and newest[1])
    if config.DEMO:
        detail = "Sample data"
    elif not is_cfg:
        detail = "Not configured"
    elif not newest:
        detail = "Saved — not tested yet"
    else:
        detail = newest[2]
    return {"configured": is_cfg, "connected": connected, "detail": detail, "last_at": newest[0] if newest else None,
            "last_kind": newest[3] if newest else None, "last_ok": newest[1] if newest else None,
            "last_sync_at": last.get("sync_at"), "last_sync_ok": last.get("sync_ok"), "error": last.get("error") or ""}


def public_config():
    cfg = settings()
    with db.get_conn() as c:
        ensure(c)
        lobs = db.rows(c, "SELECT id, name FROM lobs ORDER BY name")
        cis = c.execute("""SELECT COUNT(*) FROM inventory_current ic JOIN lob_types t ON t.id=ic.type_id
                           WHERE t.name=? COLLATE NOCASE""", (TYPE_NAME,)).fetchone()[0]
        per = db.rows(c, """SELECT t.lob_id, l.name lob, t.id type_id, COUNT(ic.item_key) cis, v.version_no, v.uploaded_at
                            FROM lob_types t JOIN lobs l ON l.id=t.lob_id LEFT JOIN inventory_current ic ON ic.type_id=t.id
                            LEFT JOIN inventory_versions v ON v.id=t.current_version_id
                            WHERE t.name=? COLLATE NOCASE GROUP BY t.id ORDER BY l.name""", (TYPE_NAME,))
    return {"url": cfg["url"], "table": cfg["table"], "user": cfg["user"], "token_set": bool(cfg["token"]), "auth": cfg["auth"],
            "query": cfg["query"], "fields": cfg["fields"], "page_size": cfg["page_size"], "max_records": cfg["max_records"],
            "mapping": cfg["mapping"], "default_mapping": DEFAULT_MAP, "lob_field": cfg["lob_field"], "lob_rules": cfg["lob_rules"],
            "default_lob": cfg["default_lob"] or None, "skip_known": cfg["skip_known"], "sync_minutes": cfg["minutes"], "verify_ssl": cfg["verify"], "ca_path": cfg["ca_path"],
            "fields_label": dict(config.INVENTORY_FIELDS), "lobs": lobs, "cis": cis, "per_lob": per, "demo": config.DEMO,
            "status": {**STATUS}, "state": connector_state(cfg), "last": cfg["last"], "next_run": next_run(cfg)}


def save_config(data):
    vals = {}
    if "url" in data:
        url = str(data.get("url") or "").strip().rstrip("/")
        if url and not url.startswith(("https://", "http://")):
            raise HTTPException(400, "The ServiceNow instance URL must start with https://")
        vals["servicenow_url"] = url
    if "table" in data:
        t = str(data.get("table") or DEFAULT_TABLE).strip()
        if not t.replace("_", "").isalnum():
            raise HTTPException(400, "The table name may hold letters, digits and _ only (e.g. cmdb_ci_server)")
        vals["servicenow_table"] = t
    for k, key in (("user", "servicenow_user"), ("query", "servicenow_query"), ("fields", "servicenow_fields"),
                   ("lob_field", "servicenow_lob_field"), ("ca_path", "servicenow_ca_path")):
        if k in data:
            vals[key] = str(data.get(k) or "").strip()
    if data.get("token"):
        vals["servicenow_token"] = str(data["token"]).strip()
    if "auth" in data:
        vals["servicenow_auth"] = "bearer" if data.get("auth") == "bearer" else "basic"
    for k, key, lo, hi in (("page_size", "servicenow_page_size", 1, 10000), ("max_records", "servicenow_max_records", 0, 5_000_000),
                           ("sync_minutes", "servicenow_sync_minutes", 0, 10080), ("default_lob", "servicenow_default_lob", 0, 10**9)):
        if k in data:
            vals[key] = str(int_param({k: data.get(k) if data.get(k) is not None else ""}, k, 0, lo=lo, hi=hi))
    if "skip_known" in data:
        vals["servicenow_skip_known"] = "0" if data.get("skip_known") is False else "1"
    for k in ("verify_ssl", "verify"):
        if k in data:
            vals["servicenow_verify_ssl"] = "0" if data.get(k) is False else "1"
    if "mapping" in data:
        m = data.get("mapping") or {}
        if not isinstance(m, dict):
            raise HTTPException(400, "mapping must be an object {inventory column: CMDB field}")
        vals["servicenow_mapping"] = json.dumps({k: str(v or "").strip() for k, v in m.items() if k in DEFAULT_MAP})
    if "lob_rules" in data:
        rules = data.get("lob_rules") or []
        if not isinstance(rules, list):
            raise HTTPException(400, "lob_rules must be a list of {value, lob_id}")
        vals["servicenow_lob_rules"] = json.dumps([{"field": str(r.get("field") or "").strip(), "value": str(r.get("value") or "").strip(),
                                                    "lob_id": int(r.get("lob_id") or 0)} for r in rules
                                                   if isinstance(r, dict) and str(r.get("value") or "").strip() and r.get("lob_id")])
    if vals:
        _put(vals)
    return public_config()


# ------------------------------------------------------------------ API
@router.get("/api/servicenow/config")
def api_config():
    return public_config()


@router.put("/api/servicenow/config")
def api_config_save(data: dict = Body(...)):
    """Secrets are stored and never sent back (token_set only). A blank token keeps the saved one."""
    return save_config(data or {})


@router.post("/api/servicenow/test")
def api_test():
    return test_connection()


@router.post("/api/servicenow/sync")
def api_sync():
    if not configured():
        raise HTTPException(409, "Set up the ServiceNow connection first (instance URL, user and password, or a bearer token)")
    started = run_async("manual")
    return {"ok": True, "started": started, "running": True, "message": "Sync started" if started else "A sync is already running"}


@router.get("/api/servicenow/status")
def api_status():
    cfg = settings()
    return {**STATUS, "state": connector_state(cfg), "last": cfg["last"], "next_run": next_run(cfg), "minutes": cfg["minutes"],
            "configured": configured(cfg), "demo": config.DEMO}


@router.get("/api/servicenow/runs")
def api_runs(request: Request):
    p = dict(request.query_params)
    limit = int_param(p, "limit", 30, lo=1, hi=200)
    with db.get_conn() as c:
        ensure(c)
        rows = db.rows(c, "SELECT * FROM servicenow_runs ORDER BY id DESC LIMIT ?", (limit,))
    for r in rows:
        r["details"] = db.jloads(r["details"], [])
    return {"rows": rows}


@router.get("/api/servicenow/preview")
def api_preview():
    """Map the first records of the table without saving anything: how the CIs land in the inventory and which LOB."""
    cfg = settings()
    if config.DEMO:
        with db.get_conn() as c:
            recs = demo_records(c)[:25]
    else:
        try:
            cli = Client({**cfg, "page_size": 25, "max_records": 25})
            recs = list(cli.pages())[:25]
        except Exception as e:  # noqa: BLE001
            raise HTTPException(400, str(e)[:300])
    with db.get_conn() as c:
        lobs = db.rows(c, "SELECT id, name FROM lobs")
    by, unmapped, _ = build_records(recs, cfg, lobs)
    names = {l["id"]: l["name"] for l in lobs}
    rows = [{"lob": names.get(lid), **{k: it.get(k) for k in DEFAULT_MAP}, "sys_id": it["extra"].get("sys_id", "")}
            for lid, items in by.items() for it in items.values()]
    return {"rows": rows, "unmapped": unmapped, "read": len(recs)}
