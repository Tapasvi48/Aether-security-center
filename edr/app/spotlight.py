"""CrowdStrike Spotlight vulnerabilities as their own section (CrowdStrike → Spotlight vulnerabilities).

Read-only view of spotlight_vulns (fetched on each sync with the "Vulnerabilities: Read" scope). It is deliberately kept
apart from the VA-scan vulnerabilities: nothing here is written to vuln_findings / vuln_assets, so vulnerability counts,
risk scores, exposure and the Overview stay exactly as they were. Each finding is linked to its agent (hostname, connection
IP, LOB) and says whether the VA scan reports the same CVE on that IP."""
import threading
from collections import OrderedDict

from fastapi import APIRouter, Request

from . import config, db
from .params import int_list
from .exporter import xlsx_response

router = APIRouter()
SEV_ORDER = "CASE s.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END"
EXPLOITABLE = ("Available", "Easily accessible", "Actively used")


VA_SIG = ("SELECT COUNT(*), SUM(status='open'), MAX(rowid) FROM vuln_findings",)


def _scanner_cves(c):
    """{ip: {CVE, ...}} of open VA-scan findings (for the 'also in VA scan' column). Kept until the VA findings change."""
    return db.memo("spot_scanner", db.sig(c, *VA_SIG), lambda: _scanner_cves_build(c))


def _scanner_cves_build(c):
    out = {}
    for r in c.execute("SELECT ip, cve FROM vuln_findings WHERE status='open' AND COALESCE(cve,'')<>''"):
        out.setdefault(r["ip"], set()).update(x.strip().upper() for x in r["cve"].split(",") if x.strip())
    return out


def _va_names(c):
    """{CVE: VA-scan finding name}: a readable name for Spotlight findings that come without one."""
    return db.memo("spot_va_names", db.sig(c, *VA_SIG), lambda: _va_names_build(c))


def _va_names_build(c):
    out = {}
    for r in c.execute("SELECT cve, name FROM vuln_findings WHERE COALESCE(cve,'')<>'' AND COALESCE(name,'')<>''"):
        for x in r["cve"].split(","):
            out.setdefault(x.strip().upper(), r["name"])
    return out


def _where(p, need_host=False):
    """(WHERE sql, params, joins hosts?) for the filters. The hosts join is only needed by the text search (connection IP)."""
    w, params = [], []
    if p.get("severity"):
        vals = [v.upper() for v in p["severity"].split("|")]
        w.append(f"UPPER(s.severity) IN ({','.join('?' * len(vals))})")  # index ix_spot_usev
        params += vals
    if p.get("exprt"):
        vals = [v.upper() for v in p["exprt"].split("|")]
        w.append(f"UPPER(s.exprt) IN ({','.join('?' * len(vals))})")
        params += vals
    if p.get("exploit") == "1":
        w.append(f"s.exploit_status IN ({','.join('?' * len(EXPLOITABLE))})")
        params += list(EXPLOITABLE)
    if p.get("cve"):
        w.append("UPPER(s.cve)=?")  # index ix_spot_ucve
        params.append(p["cve"].upper())
    if p.get("aid"):
        w.append("s.aid=?")
        params.append(p["aid"])
    lobs = int_list(p, "lob")
    if lobs:
        w.append(f"EXISTS (SELECT 1 FROM host_map hm WHERE hm.aid=s.aid AND hm.lob_id IN ({','.join('?' * len(lobs))}))")
        params += lobs
    if p.get("q"):
        like = f"%{p['q']}%"
        w.append("(s.cve LIKE ? OR s.hostname LIKE ? OR h.connection_ip LIKE ? OR s.product LIKE ? OR s.remediation LIKE ? OR s.title LIKE ? "
                 "OR s.description LIKE ?)")
        params += [like] * 7
        need_host = True
    return ("WHERE " + " AND ".join(w)) if w else "", params, need_host


BASE = """FROM spotlight_vulns s LEFT JOIN hosts h ON h.aid=s.aid"""
ROW_COLS = """s.id, s.aid, s.hostname, COALESCE(NULLIF(h.connection_ip,''), s.ip) ip, s.cve, s.severity, s.score, s.exprt, s.exploit_status,
          s.product, s.remediation, s.status, s.created_at, s.updated_at, h.online_state, h.console_state, s.title, s.published, s.kev,
          s.app_vendor, s.vector"""
# one finding (detail sheet): the LOB names as a subquery is fine for a single row
COLS = ROW_COLS + """,
          (SELECT GROUP_CONCAT(DISTINCT l.name) FROM host_map hm JOIN lobs l ON l.id=hm.lob_id WHERE hm.aid=s.aid) lob"""
ORDER = f"{SEV_ORDER}, s.score DESC, s.hostname"  # matches the expression index ix_spot_order (app/db.py)


def _lob_names(c, aids):
    """{aid: 'LOB a,LOB b'} for the agents of the rows shown: one grouped query for the page instead of a correlated
    GROUP_CONCAT per row (which made every page and export read host_map once per finding)."""
    aids = list({a for a in aids if a})
    if not aids:
        return {}
    if len(aids) > 2000:  # an export: every agent's LOBs at once, kept until anything changes
        return db.memo("spot_lob_names", db.GEN[0], lambda: {r[0]: r[1] for r in c.execute(
            "SELECT hm.aid, GROUP_CONCAT(DISTINCT l.name) FROM host_map hm JOIN lobs l ON l.id=hm.lob_id GROUP BY hm.aid")})
    out = {}
    for i in range(0, len(aids), 500):
        chunk = aids[i:i + 500]
        out.update({r[0]: r[1] for r in c.execute(f"""SELECT hm.aid, GROUP_CONCAT(DISTINCT l.name) FROM host_map hm JOIN lobs l ON l.id=hm.lob_id
                                                      WHERE hm.aid IN ({','.join('?' * len(chunk))}) GROUP BY hm.aid""", chunk)})
    return out


def _decorate(c, rows):
    scan = _scanner_cves(c)
    names = _va_names(c)
    lobs = _lob_names(c, [r["aid"] for r in rows])
    for r in rows:
        r["lob"] = lobs.get(r["aid"])
        r["in_scanner"] = (r["cve"] or "").upper() in scan.get(r["ip"] or "", set())
        r["title"] = r.get("title") or names.get((r["cve"] or "").upper()) or display_name(r)
    return rows


_SCAN_IDS, _SCAN_IDS_MAX = OrderedDict(), 8
_SCAN_LOCK = threading.Lock()


def _scanner_ids(c, p):
    """Ids (in list order) of the findings that match the filters and the 'also in VA scan' choice. The VA-scan check is a
    set look-up per (IP, CVE), so only id / IP / CVE of each finding are read (not every column of every finding as before),
    and the list is kept per filter until Spotlight, the hosts or the VA scan change, so paging is a slice."""
    where, params, _ = _where(p)
    want = p["in_scanner"] == "1"
    key = (where, tuple(params), want, db.sig(c, "SELECT COUNT(*), MAX(fetched_at) FROM spotlight_vulns",
                                              "SELECT COUNT(*), MAX(last_seen) FROM hosts", *VA_SIG))
    with _SCAN_LOCK:
        hit = _SCAN_IDS.get(key)
        if hit is not None:
            _SCAN_IDS.move_to_end(key)
            return hit
    scan = _scanner_cves(c)
    ids = [r[0] for r in c.execute(f"SELECT s.id, COALESCE(NULLIF(h.connection_ip,''), s.ip) ip, s.cve {BASE} {where} ORDER BY {ORDER}", params)
           if ((r[2] or "").upper() in scan.get(r[1] or "", set())) == want]
    with _SCAN_LOCK:
        _SCAN_IDS[key] = ids
        while len(_SCAN_IDS) > _SCAN_IDS_MAX:
            _SCAN_IDS.popitem(last=False)
    return ids


def _by_ids(c, ids):
    out = []
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        got = {r["id"]: r for r in db.rows(c, f"SELECT {ROW_COLS} {BASE} WHERE s.id IN ({','.join('?' * len(chunk))})", chunk)}
        out += [got[x] for x in chunk if x in got]
    return out


def _rows(c, p, limit=None, offset=0):
    if p.get("in_scanner") in ("0", "1"):  # filtered on the join with the VA scan, before paging
        ids = _scanner_ids(c, p)
        return _decorate(c, _by_ids(c, ids[offset:offset + limit] if limit else ids))
    where, params, _ = _where(p)
    lim = f"LIMIT {int(limit)} OFFSET {int(offset)}" if limit else ""
    return _decorate(c, db.rows(c, f"SELECT {ROW_COLS} {BASE} {where} ORDER BY {ORDER} {lim}", params))


@router.get("/api/spotlight/summary")
def spotlight_summary():
    with db.get_conn() as c:  # 200,000 findings x the VA scan: kept until Spotlight, the hosts, the LOB map or the VA scan change
        key = db.sig(c, "SELECT COUNT(*), MAX(fetched_at) FROM spotlight_vulns", "SELECT COUNT(*), MAX(last_seen) FROM hosts",
                     "SELECT COUNT(*) FROM host_map", *VA_SIG)
        return db.memo("spot_summary", key, lambda: _summary(c))


def _summary(c):
    s = db.one(c, f"""SELECT COUNT(*) findings, COUNT(DISTINCT aid) hosts, COUNT(DISTINCT cve) cves,
        SUM(UPPER(severity)='CRITICAL') critical, SUM(UPPER(severity)='HIGH') high, SUM(UPPER(severity)='MEDIUM') medium,
        SUM(UPPER(severity)='LOW') low, SUM(exploit_status IN ({','.join('?' * len(EXPLOITABLE))})) exploitable,
        SUM(UPPER(exprt) IN ('CRITICAL','HIGH')) exprt_high, MAX(fetched_at) fetched_at FROM spotlight_vulns""", list(EXPLOITABLE))
    scan = _scanner_cves(c)
    both = only_spot = 0
    for r in c.execute("SELECT COALESCE(NULLIF(h.connection_ip,''), s.ip) ip, s.cve FROM spotlight_vulns s LEFT JOIN hosts h ON h.aid=s.aid"):
        if (r["cve"] or "").upper() in scan.get(r["ip"] or "", set()):
            both += 1
        else:
            only_spot += 1
    lobs = db.rows(c, """SELECT l.id, l.name, COUNT(*) n FROM spotlight_vulns s JOIN host_map hm ON hm.aid=s.aid JOIN lobs l ON l.id=hm.lob_id
                         GROUP BY l.id ORDER BY n DESC""")
    return {**{k: (v or 0) if k != "fetched_at" else v for k, v in s.items()}, "in_scanner": both, "spotlight_only": only_spot,
            "lobs": lobs, "demo": config.DEMO}


@router.get("/api/spotlight")
def spotlight_list(request: Request):
    p = dict(request.query_params)
    page, size = db.page_args(p)
    with db.get_conn() as c:
        if p.get("in_scanner") in ("0", "1"):
            total = len(_scanner_ids(c, p))
        else:
            where, params, need_host = _where(p)
            total = c.execute(f"SELECT COUNT(*) {BASE if need_host else 'FROM spotlight_vulns s'} {where}", params).fetchone()[0]
        return {"total": total, "rows": _rows(c, p, size, (page - 1) * size)}


SEV_NAMES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
RANK = lambda col: f"MIN(CASE UPPER({col}) WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END)"  # noqa: E731
# sort key -> (column, True when a bigger value is "worse" / comes first on desc)
CVE_SORTS = {"cve": ("cve", False), "severity": ("sev_rank", True), "score": ("score", False), "exprt": ("exprt_rank", True), "hosts": ("hosts", False)}
HOST_SORTS = {"hostname": ("hostname", False), "findings": ("findings", False), "critical": ("critical", False), "high": ("high", False),
              "exploitable": ("exploitable", False)}
_GROUPED, _GROUPED_MAX = OrderedDict(), 6


def _grouped(c, kind, sql, params):
    """(columns, rows) of a grouped Spotlight query, kept per filter until Spotlight / the hosts / the LOB map change: paging
    and sorting the By CVE / By host lists is then a sort + slice in memory instead of re-grouping every finding per page."""
    key = (kind, sql, tuple(params), db.sig(c, "SELECT COUNT(*), MAX(fetched_at) FROM spotlight_vulns",
                                            "SELECT COUNT(*), MAX(last_seen) FROM hosts", "SELECT COUNT(*) FROM host_map"))
    with _SCAN_LOCK:
        hit = _GROUPED.get(key)
        if hit is not None:
            _GROUPED.move_to_end(key)
            return hit
    cur = c.execute(sql, params)
    out = ([d[0] for d in cur.description], cur.fetchall())
    with _SCAN_LOCK:
        _GROUPED[key] = out
        while len(_GROUPED) > _GROUPED_MAX:
            _GROUPED.popitem(last=False)
    return out


def _page_sorted(p, cols, rows, sorts, default):
    """Sort (sort / dir, then the default order as tie-break) and cut the page. default: [(column, descending)]."""
    page, size = db.page_args(p)
    ix = {c: i for i, c in enumerate(cols)}
    order = list(default)
    want = sorts.get(p.get("sort") or "")
    if want:
        col, rank = want
        desc = p.get("dir") != "asc"
        order = [(col, desc != rank)] + [o for o in order if o[0] != col]  # rank 0 = critical: worst first is ascending rank
    rows = list(rows)
    for col, desc in reversed(order):  # stable sorts, last key first; empty values always last
        i = ix[col]
        filled = [r for r in rows if r[i] is not None]
        empty = [r for r in rows if r[i] is None]
        filled.sort(key=lambda r: r[i].lower() if isinstance(r[i], str) else r[i], reverse=desc)
        rows = filled + empty
    return len(rows), [dict(zip(cols, r)) for r in rows[(page - 1) * size: page * size]]


def _worst(rank, fallback=None):
    return SEV_NAMES[rank] if rank is not None and 0 <= rank < len(SEV_NAMES) else fallback


@router.get("/api/spotlight/by-cve")
def spotlight_by_cve(request: Request):
    """One row per CVE, paged and sorted on the server (page / size / sort / dir) with the true number of CVEs as total."""
    p = dict(request.query_params)
    where, params, need_host = _where(p)
    src = BASE if need_host else "FROM spotlight_vulns s"
    with db.get_conn() as c:
        names = _va_names(c)
        # severity / ExPRT: the worst of the CVE's findings (MAX() of the text picked 'MEDIUM' over 'CRITICAL').
        # GROUP BY +s.cve: one pass over the table and a sort, ~2x faster than walking the cve index (a row look-up each)
        cols, rows = _grouped(c, "cve", f"""SELECT s.cve, MAX(s.title) title, MAX(s.kev) kev, {RANK('s.severity')} sev_rank,
            MAX(s.severity) severity_any, MAX(s.score) score, {RANK('s.exprt')} exprt_rank, MAX(s.exprt) exprt_any,
            MAX(CASE WHEN s.exploit_status IN ('Actively used','Easily accessible','Available') THEN s.exploit_status END) exploit_status,
            COUNT(DISTINCT s.aid) hosts, GROUP_CONCAT(DISTINCT s.product) product, MAX(s.remediation) remediation
            {src} {where} GROUP BY +s.cve""", params)
    total, out = _page_sorted(p, cols, rows, CVE_SORTS, [("hosts", True), ("score", True), ("cve", False)])
    for r in out:
        r["severity"] = _worst(r.pop("sev_rank"), r.pop("severity_any"))
        r["exprt"] = _worst(r.pop("exprt_rank"), r.pop("exprt_any"))
        r["title"] = r["title"] or names.get((r["cve"] or "").upper()) or display_name(r)
    return {"total": total, "rows": out}


def display_name(r):
    """CrowdStrike often sends no vulnerability name: show the CVE with the affected product (first one) instead of a blank."""
    prod = (r.get("product") or "").split(",")[0].strip()
    return f"{r.get('cve') or 'Unnamed vulnerability'}" + (f" · {prod}" if prod else "")


@router.get("/api/spotlight/by-host")
def spotlight_by_host(request: Request):
    """One row per agent, paged and sorted on the server (page / size / sort / dir) with the true number of agents as total.
    The host (connection IP, agent state) and LOB are looked up for the page's agents only."""
    p = dict(request.query_params)
    where, params, need_host = _where(p)
    src = BASE if need_host else "FROM spotlight_vulns s"
    with db.get_conn() as c:
        cols, rows = _grouped(c, "host", f"""SELECT s.aid, MAX(s.hostname) hostname, MAX(s.ip) sip, COUNT(*) findings,
            SUM(UPPER(s.severity)='CRITICAL') critical, SUM(UPPER(s.severity)='HIGH') high,
            SUM(s.exploit_status IN ('Actively used','Easily accessible','Available')) exploitable
            {src} {where} GROUP BY s.aid""", params)
        total, out = _page_sorted(p, cols, rows, HOST_SORTS, [("critical", True), ("high", True), ("findings", True), ("aid", False)])
        aids = [r["aid"] for r in out if r["aid"]]
        hosts = {r["aid"]: r for r in db.rows(c, f"SELECT aid, connection_ip, online_state FROM hosts WHERE aid IN ({','.join('?' * len(aids))})",
                                              aids)} if aids else {}
        lobs = _lob_names(c, aids)
    for r in out:
        h = hosts.get(r["aid"]) or {}
        r["ip"] = h.get("connection_ip") or r.pop("sip")
        r.pop("sip", None)
        r["online_state"] = h.get("online_state")
        r["lob"] = lobs.get(r["aid"])
    return {"total": total, "rows": out}


EXPORT = [("hostname", "Hostname"), ("ip", "Connection IP"), ("lob", "LOB"), ("cve", "CVE"), ("title", "Vulnerability"), ("severity", "Severity"), ("score", "CVSS"),
          ("exprt", "ExPRT rating"), ("exploit_status", "Exploit status"), ("product", "Product"), ("remediation", "Remediation"),
          ("in_scanner_text", "Also in VA scan"), ("created_at", "First seen"), ("updated_at", "Updated"), ("aid", "Agent ID")]


@router.get("/api/spotlight/export")
def spotlight_export(request: Request):
    with db.get_conn() as c:
        rows = _rows(c, dict(request.query_params))
    for r in rows:
        r["in_scanner_text"] = "Yes" if r["in_scanner"] else "No"
    return xlsx_response([("Spotlight vulnerabilities", EXPORT, rows)], "crowdstrike_spotlight")


@router.get("/api/spotlight/item")
def spotlight_item(id: str):
    """One Spotlight finding in full: the vulnerability (name, description, CVSS vector, ExPRT, exploit status, CISA KEV,
    published), the affected software, how to fix it, the host, the VA scan's view of the same CVE, and the raw record."""
    with db.get_conn() as c:
        r = db.one(c, f"SELECT {COLS}, s.description, s.kev_due, s.vendor_advisory, s.refs, s.remediation_link, s.raw {BASE} WHERE s.id=?", (id,))
        if not r:
            from fastapi import HTTPException
            raise HTTPException(404, "Finding not found")
        names = _va_names(c)
        va = db.rows(c, """SELECT name, severity, port, protocol, status, last_observed, solution FROM vuln_findings
                           WHERE ip=? AND (',' || REPLACE(UPPER(cve),' ','') || ',') LIKE ? ORDER BY sev_rank DESC LIMIT 10""",
                     (r["ip"] or "", f"%,{(r['cve'] or '').upper()},%"))
        others = db.one(c, "SELECT COUNT(DISTINCT aid) n FROM spotlight_vulns WHERE cve=?", (r["cve"],))["n"]
        host = db.one(c, """SELECT aid, hostname, connection_ip, platform_name, os_version, agent_version, online_state, last_seen FROM hosts WHERE aid=?""",
                      (r["aid"],))
    raw = db.jloads(r.pop("raw", None), {}) or {}
    cve = raw.get("cve") or {}
    apps = raw.get("apps") or []
    r["title"] = r.get("title") or names.get((r["cve"] or "").upper()) or display_name(r)
    vuln = {k: v for k, v in {
        "Vulnerability": r["title"], "CVE": r["cve"], "Description": r.get("description"), "Severity": r["severity"], "CVSS": r["score"],
        "CVSS vector": r.get("vector"), "ExPRT rating": r["exprt"], "Exploit status": r["exploit_status"],
        "CISA known exploited": ("Yes" + (f" · fix by {r['kev_due']}" if r.get("kev_due") else "")) if r.get("kev") else None,
        "Published": r.get("published"), "Exploitability score": cve.get("exploitability_score"), "Impact score": cve.get("impact_score"),
        "Types": ", ".join(cve.get("types") or []) if isinstance(cve.get("types"), list) else None,
        "Threat actors": ", ".join(cve.get("actors") or []) if isinstance(cve.get("actors"), list) else None,
        "Vendor advisory": r.get("vendor_advisory"), "References": r.get("refs"),
    }.items() if v not in (None, "", [])}
    software = [{k: v for k, v in {"Software": a.get("product_name_version"), "Vendor": a.get("vendor_normalized"),
                                   "Product": a.get("product_name_normalized"), "Status": a.get("sub_status"),
                                   "Fix": (a.get("remediation") or {}).get("ids") and ", ".join((a.get("remediation") or {}).get("ids") or [])}.items() if v}
                for a in apps] or ([{"Software": r["product"], "Vendor": r.get("app_vendor")}] if r["product"] else [])
    fix = {k: v for k, v in {"Remediation": r["remediation"], "Links": r.get("remediation_link")}.items() if v}
    finding = {k: v for k, v in {"Status": r["status"], "First seen": r["created_at"], "Updated": r["updated_at"], "Finding ID": r["id"],
                                 "Hosts with this CVE": others}.items() if v not in (None, "")}
    return {"row": r, "vuln": vuln, "software": software, "fix": fix, "finding": finding, "host": host, "va": va, "raw": raw}
