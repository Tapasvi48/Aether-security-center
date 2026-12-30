"""Global search: one box for a hostname, IP, serial number, logged-in user, agent ID or MAC address, across every
source the console holds — CrowdStrike agents (current and removed, with their IP history), the LOB inventories (also
their extra columns, e.g. a "Serial No" column), the asset registry and Tenable assets. Answers are grouped into assets
(by IP, else by hostname) and each opens Asset 360 (/ip-search/?q=<ip or hostname>). Read only; nothing leaves the
console."""
import json
import re

from fastapi import APIRouter, HTTPException, Request

from . import db
from .params import int_param

router = APIRouter()

_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_MAC = re.compile(r"^([0-9a-f]{2}[:\-.]?){5}[0-9a-f]{2}$")
_IPISH = re.compile(r"^[0-9a-f.:/]+$", re.I)
PER_SOURCE = 60
SERIAL_COLS = re.compile(r"serial|asset ?tag|service ?tag|s/?n$", re.I)


def _tables(c):
    return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _like(q):
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _rank(field_value, q):
    v = (field_value or "").lower()
    if v == q:
        return 0
    if v.startswith(q):
        return 1
    return 2


class _Acc:
    """Groups hits into assets: same IP (or, with no IP, same short hostname) = one asset."""

    def __init__(self):
        self.items, self.by_ip, self.by_name = [], {}, {}

    def add(self, *, ip=None, hostname=None, source, field, value, rank, **facts):
        ip = db.canon_ip(ip) if ip else None
        hn = db.norm_hostname(hostname) if hostname else ""
        it = (self.by_ip.get(ip) if ip else None) or (self.by_name.get(hn) if hn else None)
        if it is None:
            it = {"ip": ip, "hostnames": [], "sources": [], "matches": [], "rank": rank, "serial": None, "user": None, "lob": None,
                  "edr_status": None, "aid": None, "os": None, "last_seen": None}
            self.items.append(it)
        if ip and not it["ip"]:
            it["ip"] = ip
        if ip:
            self.by_ip.setdefault(ip, it)
        if hn:
            self.by_name.setdefault(hn, it)
        if hostname and hostname.lower() not in {h.lower() for h in it["hostnames"]}:
            it["hostnames"].append(hostname)
        if source not in it["sources"]:
            it["sources"].append(source)
        m = {"source": source, "field": field, "value": value}
        if m not in it["matches"] and len(it["matches"]) < 6:
            it["matches"].append(m)
        it["rank"] = min(it["rank"], rank)
        for k, v in facts.items():
            if v and not it.get(k):
                it[k] = v

    def result(self, limit):
        for it in self.items:
            it["title"] = (it["hostnames"] or [it["ip"] or ""])[0]
            it["open"] = it["ip"] or (it["hostnames"][0] if it["hostnames"] else "")
            it["href"] = "/ip-search/?q=" + (it["open"] or "")
        rows = sorted(self.items, key=lambda x: (x["rank"], -len(x["sources"]), x["title"].lower()))
        return rows[:limit], len(rows)


def search(c, q, limit=25):
    q = (q or "").strip()
    ql = q.lower()
    acc = _Acc()
    have = _tables(c)
    like = _like(ql)
    ip_q = db.canon_ip(q) if db.is_ip(q) else None
    ipish = bool(_IPISH.match(q)) and any(ch.isdigit() for ch in q) and ("." in q or ":" in q)

    def agent(r, field, value, rank):
        st = "Online" if r["console_state"] == "active" and r["online_state"] == "online" else \
            "Offline" if r["console_state"] == "active" else "Removed" if r["console_state"] == "removed" else (r["console_state"] or "").title()
        acc.add(ip=r["connection_ip"] or r["local_ip"], hostname=r["hostname"], source="CrowdStrike", field=field, value=value, rank=rank,
                serial=r["serial_number"], user=r["last_login_user"], edr_status=st, aid=r["aid"], os=r["os_version"], last_seen=r["last_seen"])

    hcols = "aid, hostname, local_ip, connection_ip, external_ip, serial_number, last_login_user, mac_address, console_state, online_state, os_version, last_seen"
    # ---- IP: exact (also every earlier IP of an agent), or a prefix such as "10.20.30."
    if ip_q:
        for r in db.rows(c, f"SELECT {hcols} FROM hosts WHERE local_ip=? OR connection_ip=? OR external_ip=? ORDER BY last_seen DESC LIMIT ?",
                         (ip_q, ip_q, ip_q, PER_SOURCE)):
            which = "Connection IP" if r["connection_ip"] == ip_q else "Local IP" if r["local_ip"] == ip_q else "External IP"
            agent(r, which, ip_q, 0)
        for r in db.rows(c, f"""SELECT {', '.join('h.' + x.strip() for x in hcols.split(','))}, ih.kind FROM ip_history ih JOIN hosts h ON h.aid=ih.aid
                                WHERE ih.ip=? LIMIT ?""", (ip_q, PER_SOURCE)):
            if ip_q not in (r["local_ip"], r["connection_ip"], r["external_ip"]):
                agent(r, f"Earlier {r['kind'] or ''} IP".replace("  ", " "), ip_q, 1)
        for r in db.rows(c, """SELECT ic.ip, ic.node_name, l.name lob, ic.coverage_status, ic.os FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id
                               WHERE ic.ip=? LIMIT ?""", (ip_q, PER_SOURCE)):
            acc.add(ip=r["ip"], hostname=r["node_name"], source="Inventory", field="IP", value=ip_q, rank=0, lob=r["lob"],
                    edr_status=r["coverage_status"], os=r["os"])
    elif ipish and len(q) >= 3:
        pre = q.replace("%", "") + "%"
        for r in db.rows(c, f"SELECT {hcols} FROM hosts WHERE connection_ip LIKE ? OR local_ip LIKE ? ORDER BY last_seen DESC LIMIT ?",
                         (pre, pre, PER_SOURCE)):
            agent(r, "IP", r["connection_ip"] if (r["connection_ip"] or "").startswith(q) else r["local_ip"], 1)
        for r in db.rows(c, """SELECT ic.ip, ic.node_name, l.name lob, ic.coverage_status, ic.os FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id
                               WHERE ic.ip LIKE ? LIMIT ?""", (pre, PER_SOURCE)):
            acc.add(ip=r["ip"], hostname=r["node_name"], source="Inventory", field="IP", value=r["ip"], rank=1, lob=r["lob"],
                    edr_status=r["coverage_status"], os=r["os"])
    # ---- agent ID / MAC
    if _HEX32.match(ql):
        for r in db.rows(c, f"SELECT {hcols} FROM hosts WHERE aid=?", (ql,)):
            agent(r, "Agent ID", r["aid"], 0)
    if _MAC.match(ql):
        hexonly = re.sub(r"[^0-9a-f]", "", ql)
        for r in db.rows(c, f"""SELECT {hcols} FROM hosts WHERE REPLACE(REPLACE(REPLACE(LOWER(mac_address),'-',''),':',''),'.','')=? LIMIT ?""",
                         (hexonly, PER_SOURCE)):
            agent(r, "MAC address", r["mac_address"], 0)
    if not ip_q and len(ql) >= 2:
        # ---- hostname (CrowdStrike, inventory node name, registry, Tenable)
        for r in db.rows(c, f"""SELECT {hcols} FROM hosts WHERE hostname_norm LIKE ? ESCAPE '\\' OR LOWER(hostname) LIKE ? ESCAPE '\\'
                                ORDER BY (console_state='active') DESC, last_seen DESC LIMIT ?""", (like, like, PER_SOURCE)):
            agent(r, "Hostname", r["hostname"], _rank(r["hostname"], ql) if _rank(r["hostname"], ql) < 2 else _rank(db.norm_hostname(r["hostname"]), ql))
        for r in db.rows(c, """SELECT ic.ip, ic.node_name, l.name lob, ic.coverage_status, ic.os FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id
                               WHERE LOWER(ic.node_name) LIKE ? ESCAPE '\\' LIMIT ?""", (like, PER_SOURCE)):
            acc.add(ip=r["ip"], hostname=r["node_name"], source="Inventory", field="Node name", value=r["node_name"], rank=_rank(r["node_name"], ql),
                    lob=r["lob"], edr_status=r["coverage_status"], os=r["os"])
        if "tenable_assets" in have:
            for r in db.rows(c, """SELECT ip, hostname, fqdn, os, last_seen FROM tenable_assets WHERE hostname_norm LIKE ? ESCAPE '\\'
                                   OR LOWER(fqdn) LIKE ? ESCAPE '\\' LIMIT ?""", (like, like, PER_SOURCE)):
                acc.add(ip=r["ip"], hostname=r["hostname"] or r["fqdn"], source="Tenable", field="Hostname", value=r["fqdn"] or r["hostname"],
                        rank=_rank(r["hostname"] or r["fqdn"], ql), os=r["os"])
        # ---- serial number and logged-in user (CrowdStrike)
        for r in db.rows(c, f"SELECT {hcols} FROM hosts WHERE LOWER(serial_number) LIKE ? ESCAPE '\\' LIMIT ?", (like, PER_SOURCE)):
            agent(r, "Serial number", r["serial_number"], _rank(r["serial_number"], ql))
        for r in db.rows(c, f"SELECT {hcols} FROM hosts WHERE LOWER(last_login_user) LIKE ? ESCAPE '\\' ORDER BY last_seen DESC LIMIT ?",
                         (like, PER_SOURCE)):
            user = r["last_login_user"] or ""
            agent(r, "Last logged-in user", user, min(_rank(user, ql), _rank(user.split("\\")[-1], ql)))
        # ---- serial / asset tag in an inventory's extra columns
        if len(ql) >= 4:
            for r in db.rows(c, """SELECT ic.ip, ic.node_name, ic.extra, l.name lob, ic.coverage_status, ic.os FROM inventory_current ic
                                   JOIN lobs l ON l.id=ic.lob_id WHERE LOWER(ic.extra) LIKE ? ESCAPE '\\' LIMIT ?""", (like, PER_SOURCE * 3)):
                try:
                    extra = json.loads(r["extra"] or "{}")
                except ValueError:
                    continue
                if not isinstance(extra, dict):
                    continue
                for k, v in extra.items():
                    if SERIAL_COLS.search(str(k)) and ql in str(v).lower():
                        acc.add(ip=r["ip"], hostname=r["node_name"], source="Inventory", field=str(k)[:40], value=str(v)[:80],
                                rank=_rank(str(v), ql), lob=r["lob"], edr_status=r["coverage_status"], os=r["os"], serial=str(v)[:80])
                        break
    # registry facts (LOB, EDR status) for the assets found by IP
    ips = [it["ip"] for it in acc.items if it["ip"]][:400]
    if ips:
        for r in db.rows(c, f"SELECT ip, name, lobs, edr_status, os FROM asset_registry WHERE ip IN ({','.join('?' * len(ips))})", ips):
            it = acc.by_ip.get(r["ip"])
            if it:
                it["lob"] = it["lob"] or r["lobs"]
                it["edr_status"] = r["edr_status"] or it["edr_status"]
                it["os"] = it["os"] or r["os"]
                if "Registry" not in it["sources"]:
                    it["sources"].append("Registry")
    return acc.result(limit)


@router.get("/api/search")
def global_search(request: Request, q: str = ""):
    """Assets matching a hostname, IP (exact or prefix), serial number, logged-in user, agent ID or MAC address."""
    p = dict(request.query_params)
    limit = int_param(p, "limit", 25, lo=1, hi=200)
    q = (q or "").strip()
    if len(q) > 200:
        raise HTTPException(400, "The search text is too long")
    if len(q) < 2:
        return {"q": q, "rows": [], "total": 0}
    with db.get_conn() as c:
        rows, total = search(c, q, limit)
    return {"q": q, "rows": rows, "total": total}
