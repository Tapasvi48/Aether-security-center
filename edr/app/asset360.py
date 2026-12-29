"""Asset 360: one answer per IP / hostname / AID across Falcon, LOB inventories, old EDR imports and vulnerability scans."""
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter

from . import commatrix, db, queries
from .exporter import xlsx_response

router = APIRouter()

EDR_ORDER = {"Online": 0, "Offline": 1, "Not Installed": 5}


def agent_status(h):
    """Two states: Online, or Offline (offline in the console, or the agent has left it)."""
    if not h:
        return "Not Installed"
    return "Online" if h["console_state"] == "active" and h["online_state"] == "online" else "Offline"


def agent_detail(h):
    if not h:
        return ""
    if h["console_state"] == "active":
        return "in console"
    if h["console_state"] == "hidden":
        return "hidden in console"
    return {"imported": "old EDR inventory upload", "auto_inactive": "removed from console (inactive)",
            "deleted": "deleted from console"}.get(h.get("removal_type") or "", "removed from console")


def agent_rank(h):
    """Best agent first: online, offline in console, hidden, removed / old import; then most recently seen."""
    st = 0 if agent_status(h) == "Online" else 1 if h["console_state"] == "active" else 2 if h["console_state"] == "hidden" else 3
    return (st, -int(re.sub(r"\D", "", h["last_seen"] or "") or 0))


AGENT_COLS = """h.aid, h.hostname, h.hostname_norm, h.local_ip, h.external_ip, h.connection_ip, h.mac_address, h.platform_name, h.os_version,
    h.agent_version, h.product_type_desc, h.console_state, h.online_state, h.removal_type, h.removed_at, h.source,
    h.first_seen, h.last_seen, h.is_reinstall, h.rfm, h.serial_number, h.last_login_user,
    (SELECT GROUP_CONCAT(DISTINCT l.name) FROM host_map x JOIN lobs l ON l.id=x.lob_id WHERE x.aid=h.aid) lobs,
    (SELECT GROUP_CONCAT(DISTINCT m.name) FROM host_map x JOIN msps m ON m.id=x.msp_id WHERE x.aid=h.aid) msps"""


def _in(n):
    return ",".join("?" * n)


def profile(c, q):
    q = q.strip()
    ip_q = db.is_ip(q)
    if ip_q:
        q = db.canon_ip(q)
    hn = "" if ip_q else db.norm_hostname(q)
    ips = {q} if ip_q else set()
    agents = []
    if ip_q:
        agents = db.rows(c, f"SELECT {AGENT_COLS} FROM hosts h WHERE h.console_state<>'hidden' AND h.connection_ip=?", (q,))
    else:
        agents = db.rows(c, f"SELECT {AGENT_COLS} FROM hosts h WHERE h.console_state<>'hidden' AND (h.aid=? OR h.hostname_norm=?)", (q.lower(), hn))
        ips |= {a["connection_ip"] for a in agents if a["connection_ip"]}
    inv = db.rows(c, f"""SELECT l.name lob, l.id lob_id, ic.* FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id
        WHERE {'ic.ip=?' if ip_q else 'LOWER(ic.node_name)=? OR LOWER(ic.node_name) LIKE ?'}""",
                     (q,) if ip_q else (q.lower(), hn + ".%"))
    if not ip_q:
        ips |= {r["ip"] for r in inv if r["ip"]}
        # an NE ID from the NIAM dump resolves to its host IPs
        ips |= {r["ip"] for r in db.rows(c, "SELECT ip FROM niam_nodes WHERE ne_id=? COLLATE NOCASE AND ip<>''", (q,))}
        if not inv and ips:
            inv = db.rows(c, f"""SELECT l.name lob, l.id lob_id, ic.* FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id
                WHERE ic.ip IN ({_in(len(ips))})""", list(ips))
        if not agents and ips:  # found only via inventory / NIAM -> agents on its IPs
            agents = db.rows(c, f"""SELECT {AGENT_COLS} FROM hosts h WHERE h.console_state<>'hidden'
                                    AND h.connection_ip IN ({_in(len(ips))})""", list(ips))
    ipl = sorted(ips)
    vulns, counts, scans, history, niam, risk, ports = [], {}, [], [], [], [], []
    if ipl:
        vulns = db.rows(c, f"""SELECT f.id, l.name lob, f.lob_id, f.ip, f.severity, f.sev_rank, f.name, f.plugin_id, f.port, f.protocol,
            f.cve, f.exploit_ease, f.first_discovered, f.last_observed, f.status, f.fixed_at
            FROM vuln_findings f JOIN lobs l ON l.id=f.lob_id WHERE f.ip IN ({_in(len(ipl))})
            ORDER BY f.status='open' DESC, f.sev_rank DESC, f.name LIMIT 1000""", ipl)
        # counted in SQL, not from the list above (capped at 1000 rows). Accepted (SOD exception) is neither open nor fixed —
        # the same rule as the registry and the risk score.
        for r in c.execute(f"""SELECT CASE WHEN status='open' THEN severity WHEN status='accepted' THEN 'accepted' ELSE 'fixed' END k, COUNT(*)
                               FROM vuln_findings WHERE ip IN ({_in(len(ipl))}) GROUP BY 1""", ipl):
            counts[r[0]] = r[1]
        scans = db.rows(c, f"""SELECT sh.ip, l.name lob, sh.scanned_at, s.filename FROM vuln_scan_hosts sh JOIN lobs l ON l.id=sh.lob_id
            LEFT JOIN vuln_scans s ON s.id=sh.scan_id WHERE sh.ip IN ({_in(len(ipl))}) ORDER BY sh.scanned_at DESC""", ipl)
        risk = db.rows(c, f"""SELECT r.lob_id, l.name lob, r.ip, r.score, r.level, r.factors FROM asset_risk r JOIN lobs l ON l.id=r.lob_id
            WHERE r.ip IN ({_in(len(ipl))}) ORDER BY r.score DESC""", ipl)
        for x in risk:
            x["factors"] = [f for f in json.loads(x["factors"] or "[]")]
        niam = db.rows(c, f"""SELECT ne_id, host, ip, present, first_seen_at, last_seen_at, removed_at, extra FROM niam_nodes
            WHERE ip IN ({_in(len(ipl))}) ORDER BY present DESC, ne_id""", ipl)
        for n in niam:
            n["extra"] = db.jloads(n["extra"], {})
        history = db.rows(c, f"""SELECT ih.ip, ih.kind, ih.source, ih.first_seen, ih.last_seen, h.aid, h.hostname, h.console_state,
            h.online_state, h.removal_type FROM ip_history ih JOIN hosts h ON h.aid=ih.aid WHERE ih.ip IN ({_in(len(ipl))})
            ORDER BY ih.last_seen DESC LIMIT 500""", ipl)
    # open ports seen by the vulnerability scanner (every finding carries its port / protocol)
    sev_name = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Info"}
    by_port = {}
    for v in vulns:
        if str(v.get("port") or "") in ("", "0"):
            continue
        k = (v["ip"], v["port"], v["protocol"] or "")
        pt = by_port.setdefault(k, {"ip": v["ip"], "port": v["port"], "protocol": v["protocol"] or "", "findings": 0, "open_findings": 0,
                                    "max_rank": None, "last_observed": None, "names": []})
        pt["findings"] += 1
        pt["last_observed"] = max(pt["last_observed"] or "", v["last_observed"] or "") or None
        if v["status"] == "open":
            pt["open_findings"] += 1
            pt["max_rank"] = max(pt["max_rank"] if pt["max_rank"] is not None else -1, v["sev_rank"])
            if v["sev_rank"] >= 1 and v["name"] not in pt["names"]:
                pt["names"].append(v["name"])
    ports = sorted(by_port.values(), key=lambda x: (int(re.sub(r"\D", "", str(x["port"])) or 0), x["protocol"], x["ip"]))
    for pt in ports:
        pt["max_severity"] = sev_name.get(pt["max_rank"]) if pt["max_rank"] is not None else None
    for a in agents:
        a["edr_status"] = agent_status(a)
        a["edr_detail"] = agent_detail(a)
    agents.sort(key=agent_rank)
    best = agents[0] if agents else None
    flows = commatrix.flows_for(c, ipl) if ipl else []
    in_registry = bool(ipl) and c.execute(f"SELECT 1 FROM asset_registry WHERE ip IN ({_in(len(ipl))}) LIMIT 1", ipl).fetchone() is not None
    summary = {
        # found also when only the communication matrix knows the IP (its rows and exposure are still worth showing)
        "query": q, "found": bool(agents or inv or vulns or niam or flows or in_registry), "in_matrix": bool(flows),
        "ips": ipl, "hostnames": sorted({a["hostname"] for a in agents if a["hostname"]} | {r["node_name"] for r in inv if r["node_name"]}),
        "edr_status": best["edr_status"] if best else "Not Installed",
        "edr_agent": best, "edr_detail": best["edr_detail"] if best else "", "active_agents": sum(1 for a in agents if a["console_state"] == "active"),
        "lobs": sorted({r["lob"] for r in inv} | {x for a in agents for x in (a["lobs"] or "").split(",") if x}),
        "msps": sorted({r["msp"] for r in inv if r["msp"]} | {x for a in agents for x in (a["msps"] or "").split(",") if x}),
        "in_inventory": bool(inv),
        "inventory_claim": sorted({r["edr_installed"] for r in inv if r["edr_installed"]}),
        "vulns": {k: counts.get(k, 0) for k in ("Critical", "High", "Medium", "Low", "Info", "fixed", "accepted")},
        "last_scan": scans[0]["scanned_at"] if scans else None,
        "risk": risk[0] if risk else None,
        "exposure": [e for r in (db.rows(c, f"SELECT exposure FROM asset_registry WHERE ip IN ({_in(len(ipl))}) AND exposed=1", ipl) if ipl else [])
                     for e in json.loads(r["exposure"] or "[]")],
        "ne_ids": sorted({n["ne_id"] for n in niam if n["present"] and n["ne_id"]}),
    }
    reg = db.one(c, f"""SELECT os, os_source, feasibility, feasibility_reason FROM asset_registry WHERE ip IN ({_in(len(ipl))})
                       ORDER BY in_inventory DESC, COALESCE(os,'')='' LIMIT 1""", ipl) if ipl else None
    summary.update(os=reg["os"] if reg else None, os_source=reg["os_source"] if reg else None,
                   feasibility=reg["feasibility"] if reg else None, feasibility_reason=reg["feasibility_reason"] if reg else None)
    from .satellite import cve_fixes, fix_for
    fixes = cve_fixes(c, ipl)
    for v in vulns:  # Nessus CVE -> the Satellite erratum that fixes it on this host
        v["fix"] = fix_for(fixes, v["ip"], v.get("cve"))
    for r in inv:  # where each inventory record comes from (manual upload today; ServiceNow CMDB / Jaspersoft later)
        v = db.one(c, """SELECT v.version_no, v.filename, v.uploaded_at, v.uploaded_by FROM inventory_versions v
                         JOIN inventory_current ic ON ic.lob_id=v.lob_id WHERE v.lob_id=? AND ic.item_key=?
                         AND v.version_no=ic.last_changed_version_no AND COALESCE(v.type_id,0)=COALESCE(ic.type_id,0) LIMIT 1""",
                   (r["lob_id"], r["item_key"]))
        r["source"] = {"kind": "manual", "label": "Manual upload", **(v or {})}
        # which inventory of the LOB (main or a type) and its current version
        t = db.one(c, "SELECT name, current_version_id FROM lob_types WHERE id=?", (r["type_id"],)) if r.get("type_id") else None
        cur = db.one(c, "SELECT version_no, uploaded_at, filename FROM inventory_versions WHERE id=?",
                     (t["current_version_id"] if t else db.one(c, "SELECT current_version_id v FROM lobs WHERE id=?", (r["lob_id"],))["v"],))
        r["inventory_name"] = f"{t['name']} inventory" if t else "Main inventory"
        r["current_version"] = cur
        r["extra"] = db.jloads(r.get("extra"), {}) if isinstance(r.get("extra"), str) else (r.get("extra") or {})
        r["niam_eff"] = r.get("niam_integrated") or ("Yes" if (r.get("ip") and c.execute(
            "SELECT 1 FROM niam_nodes WHERE present=1 AND ip=?", (r["ip"],)).fetchone()) else "No")
    return {"mode": "single", "summary": summary, "agents": agents, "inventory": inv, "vulns": vulns, "scans": scans, "history": history,
            "niam": niam, "ports": ports, "flows": flows, "internet": internet_detail(c, ipl, agents, flows)}


# ------------------------------------------------------------------ SOD exceptions, related assets, last known good
@router.get("/api/asset/context")
def asset_context(ips: str = "", names: str = "", aids: str = ""):
    """Exceptions touching the asset, related assets and 'last known good' timestamps (loaded after the main profile)."""
    ipl = [db.canon_ip(i) for i in ips.split(",") if i]
    hn = [db.norm_hostname(h) for h in names.split(",") if h]
    aid_l = [a for a in aids.split(",") if a]
    with db.get_conn() as c:
        from .subnets import neighbours
        subnet = next((n for n in (neighbours(c, ip) for ip in ipl) if n), None)
        return {"exceptions": asset_exceptions(c, ipl), "related": related_assets(c, ipl, hn), "subnet": subnet,
                "last_good": last_known_good(c, ipl, hn, aid_l)}


def asset_exceptions(c, ipl):
    """SOD exceptions covering at least one finding of this asset (active or expired), with days left."""
    import ipaddress
    from .sod import _cves, _status, today
    if not ipl:
        return []
    fnd = db.rows(c, f"""SELECT f.id, f.ip, f.lob_id, l.name lob, f.plugin_id, f.cve, f.name, f.port, f.status, f.exception_ref
                         FROM vuln_findings f JOIN lobs l ON l.id=f.lob_id WHERE f.ip IN ({_in(len(ipl))}) AND f.status<>'fixed'""", ipl)
    now = today()
    soon = (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%d")
    out = []
    for e in db.rows(c, "SELECT * FROM vuln_exceptions"):
        net = db.parse_net(e["target"]) if e["scope"] == "Subnet" else None
        hits = []
        for f in fnd:
            same = ((e["plugin_id"] and e["plugin_id"] == f["plugin_id"]) or (set(_cves(e["cve"])) & set(_cves(f["cve"])))
                    or (e["name"] and e["name"].strip().lower() == (f["name"] or "").strip().lower()))
            if not same or (e["port"] and e["port"] != str(f["port"] or "")):
                continue
            if e["scope"] == "IP" and f["ip"] != e["target"]:
                continue
            if e["scope"] == "Subnet":
                try:
                    if not net or ipaddress.ip_address(f["ip"]) not in net:
                        continue
                except ValueError:
                    continue
            if e["scope"] == "LOB" and (f["lob"] or "").lower() != (e["lob"] or "").strip().lower():
                continue
            hits.append(f)
        if not hits:
            continue
        days = None
        if e["valid_till"]:
            try:
                days = (datetime.strptime(e["valid_till"][:10], "%Y-%m-%d").date() - datetime.now(timezone.utc).date()).days
            except ValueError:
                pass
        out.append({**{k: e[k] for k in ("exception_id", "scope", "target", "lob", "plugin_id", "cve", "name", "justification", "control",
                                         "approved_by", "valid_till", "ticket")},
                    "status": _status(e, now, soon), "days_left": days, "findings": len(hits),
                    "accepted": sum(1 for f in hits if f["status"] == "accepted" and f["exception_ref"] == e["exception_id"]),
                    "finding_names": sorted({f["name"] for f in hits})[:5]})
    return sorted(out, key=lambda x: (x["days_left"] if x["days_left"] is not None else 99999))


def related_assets(c, ipl, hn):
    """Assets worth looking at alongside this one during an incident."""
    import ipaddress
    out = []

    def add(kind, why, rows):
        for r in rows:
            if r["ip"] in ipl:
                continue
            out.append({"kind": kind, "why": why, **r})

    cols = "r.ip, r.name, r.lobs, r.edr_status, r.crit, r.high, r.exposed"
    for ip in ipl:  # same subnet (/24 IPv4, /64 IPv6)
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        net = ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 64}", strict=False)
        if a.version == 4:
            rows = db.rows(c, f"SELECT {cols} FROM asset_registry r WHERE r.ip_num BETWEEN ? AND ? ORDER BY (r.crit + r.high) DESC, r.ip_num LIMIT 40",
                           (int(net.network_address), int(net.broadcast_address)))
        else:
            rows = db.rows(c, f"SELECT {cols} FROM asset_registry r WHERE ip_in(r.ip, ?) LIMIT 40", (str(net),))
        add("Same subnet", str(net), rows)
    for h in hn:  # same hostname family: abc -> abc1, abc2 ...
        stem = re.sub(r"[-_]?\d+$", "", h)
        if len(stem) >= 3:
            rows = db.rows(c, f"""SELECT {cols} FROM asset_registry r WHERE LOWER(r.name) LIKE ? AND r.ip IS NOT NULL LIMIT 30""", (stem + "%",))
            add("Same name family", f"{stem}*", [r for r in rows if db.norm_hostname((r["name"] or "").split(",")[0]) != h])
    if ipl:  # shares a public / NAT IP
        reg = db.rows(c, f"SELECT public_ips FROM asset_registry WHERE ip IN ({_in(len(ipl))})", ipl)
        for p in {x for r in reg for x in (r["public_ips"] or "").split(", ") if x}:
            add("Same public / NAT IP", p, db.rows(c, f"SELECT {cols} FROM asset_registry r WHERE r.public_ips LIKE ?", (f"%{p}%",)))
        # can talk to it / it can talk to: communication-matrix peers (single IPs only)
        for f in commatrix.flows_for(c, ipl)[:100]:
            other = f["src"] if f["role"] == "Destination" else f["dst"]
            for ip in db.all_ips(other)[:5]:
                if "/" in str(other) and ip == str(other).split("/")[0]:
                    continue
                add("Talks to it" if f["role"] == "Destination" else "It talks to", f"rule {f['rule_id']} {(f['protocol'] or 'any').upper()} {f['ports'] or 'any'}",
                    db.rows(c, f"SELECT {cols} FROM asset_registry r WHERE r.ip=?", (ip,)))
    seen, uniq = set(), []
    for r in out:
        k = (r["kind"], r["ip"])
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq[:200]


def last_known_good(c, ipl, hn, aids):
    """When each source last saw the host - the 'last known good' baseline for an incident timeline."""
    q = lambda sql, p: (db.one(c, sql, p) or {}).get("v")  # noqa: E731
    ip_ph, aid_ph = _in(max(len(ipl), 1)), _in(max(len(aids), 1))
    ipx, aidx = (ipl or [""]), (aids or [""])
    items = [
        ("CrowdStrike check-in", q(f"SELECT MAX(last_seen) v FROM hosts WHERE aid IN ({aid_ph})", aidx), "agent last reported to the Falcon cloud"),
        ("Last CrowdStrike detection", q(f"SELECT MAX(created_at) v FROM detections WHERE aid IN ({aid_ph})", aidx), "most recent alert on the agent"),
        ("Last Seceon NDR alert", q(f"SELECT MAX(created_at) v FROM ndr_alerts WHERE src_ip IN ({ip_ph}) OR dst_ip IN ({ip_ph})", ipx + ipx), "network detection"),
        ("Last VA scan", q(f"SELECT MAX(scanned_at) v FROM vuln_scan_hosts WHERE ip IN ({ip_ph})", ipx), "vulnerability scanner reached it"),
        ("Satellite check-in", q(f"SELECT MAX(last_checkin) v FROM satellite_hosts WHERE ip IN ({ip_ph})", ipx), "patching agent reported"),
        ("Last MBSS report", q(f"SELECT MAX(compliance_at) v FROM satellite_hosts WHERE ip IN ({ip_ph})", ipx), "OpenSCAP compliance run"),
        ("In NIAM dump", q(f"SELECT MAX(last_seen_at) v FROM niam_nodes WHERE ip IN ({ip_ph}) AND present=1", ipx), "network element inventory"),
    ]
    return [{"label": l, "at": v, "hint": h} for l, v, h in items]


def internet_detail(c, ipl, agents, flows):
    """How (and whether) the asset is reachable from the internet, method by method."""
    from .registry import exposed_by_itself, is_cgnat, is_public
    reg = db.rows(c, f"""SELECT ip, exposed, whitelisted, cgnat, exposure, public_ips, nat_of FROM asset_registry
                         WHERE ip IN ({_in(len(ipl))})""", ipl) if ipl else []
    reasons = [e for r in reg for e in json.loads(r["exposure"] or "[]")]
    public = sorted({p for r in reg for p in (r["public_ips"] or "").split(", ") if p} | {ip for ip in ipl if exposed_by_itself(ip)})
    verdict = ("exposed" if any(r["exposed"] for r in reg) else "whitelisted" if any(r["whitelisted"] for r in reg)
               else "cgnat" if any(r["cgnat"] for r in reg) else "not_exposed")
    # method 1: communication matrix - inbound Internet / ISP rules, via which firewall / ISP link, zones and NAT
    matrix = [{k: f.get(k) for k in ("rule_id", "direction", "src_zone", "src", "src_nat", "isp", "firewall", "fw_rule", "dst_zone",
                                     "dst_nat", "dst", "protocol", "ports", "service", "action", "cr", "valid_till", "remarks")}
              | {"path": "Source NAT" if not f.get("inbound_internet") else "ISP link" if f.get("isp") else "Firewall" if f.get("firewall") else "Rule"}
              for f in flows if f.get("inbound_internet") or (f.get("src_nat") and f.get("role") == "Source")]
    # method 2: a VA scan caught a public IP of the asset (its own, or its public / NAT IP)
    scanned = []
    for ip in public:
        a = db.one(c, """SELECT MAX(last_scanned_at) at, SUM(crit) crit, SUM(high) high, SUM(med) med, SUM(low) low
                         FROM vuln_assets WHERE ip=?""", (ip,))
        scanned.append({"ip": ip, "cgnat": is_cgnat(ip), "scanned": bool(a and a["at"]), "last_scan": a["at"] if a else None,
                        **{k: (a[k] or 0) if a else 0 for k in ("crit", "high", "med", "low")}})
    # method 3: what CrowdStrike reports - the agent's own interface IPs and the public (egress) IP it connects from
    cs = [{"aid": a["aid"], "hostname": a["hostname"], "local_ip": a["local_ip"], "connection_ip": a.get("connection_ip"),
           "external_ip": a["external_ip"], "public_on_nic": exposed_by_itself(a.get("connection_ip")),
           "egress_public": bool(a["external_ip"] and is_public(a["external_ip"]))} for a in agents]
    # real exposure check: ports the scan saw open on each public IP vs the ports the inbound rules allow
    shadow = []
    for ip in public:
        ports, _ = commatrix.shadow_ports(c, ip, ipl)
        shadow += ports
    return {"verdict": verdict, "reasons": reasons, "public_ips": public, "internal_ip": next((ip for ip in ipl if not is_public(ip)), None), "matrix": matrix, "scan": scanned, "crowdstrike": cs,
            "inventory": [e for e in reasons if e.get("src") == "inventory"], "ports": shadow,
            "shadow": sum(1 for p in shadow if p["shadow"])}


def ip_sort_key(r):
    try:
        a = ipaddress.ip_address(r["ip"])
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


def is_range(q):
    """CIDR (v4/v6), IPv4 prefix ("10.1."), or an IPv6 text prefix ending in ':' ("2001:db8:")."""
    return db.is_range_query(q) or (not db.is_ip(q) and bool(re.fullmatch(r"[0-9a-fA-F:]+:", q)))


def range_rows(c, q):
    q = q.strip()
    lo, hi = queries.cidr_range(q)
    if lo is not None:  # IPv4 network or prefix: indexed integer range
        cond_h, cond_i, cond_v, prm = "h.connection_ip_num BETWEEN ? AND ?", "ic.ip IS NOT NULL", "a.ip_num BETWEEN ? AND ?", [lo, hi]
    elif db.parse_net(q):  # IPv6 network
        cond_h, cond_i, cond_v, prm = "ip_in(h.connection_ip, ?)", "ip_in(ic.ip, ?)", "ip_in(a.ip, ?)", [q]
    else:  # IPv6 text prefix such as "2001:db8:"
        pre = q.lower()
        cond_h, cond_i, cond_v, prm = "h.connection_ip LIKE ?", "ic.ip LIKE ?", "a.ip LIKE ?", [pre + "%"]
    ips = {}

    def slot(ip):
        return ips.setdefault(ip, {"ip": ip, "hostname": None, "edr_status": "Not Installed", "agents": 0, "aid": None, "lobs": set(),
                                   "msps": set(), "in_inventory": False, "crit": 0, "high": 0, "med": 0, "low": 0, "last_scan": None,
                                   "node_name": None, "last_seen": None, "ne_ids": set(), "risk": None})
    for h in db.rows(c, f"""SELECT aid, hostname, connection_ip, console_state, online_state, removal_type, last_seen FROM hosts h
                            WHERE h.console_state<>'hidden' AND {cond_h} ORDER BY console_state='active' DESC, online_state='online' DESC, last_seen DESC LIMIT 20000""", prm):
        s = slot(h["connection_ip"])
        s["agents"] += 1 if h["console_state"] == "active" else 0
        st = agent_status(h)
        if s.get("_rank") is None or agent_rank(h) < s["_rank"]:
            s.update(edr_status=st, hostname=h["hostname"], aid=h["aid"], last_seen=h["last_seen"], _rank=agent_rank(h))
    inv_rows = db.rows(c, f"""SELECT ic.ip, ic.node_name, l.name lob, ic.msp FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id
                             WHERE {cond_i}""", [] if lo is not None else prm)
    for r in inv_rows:
        n = db.ip_to_num(r["ip"])
        if lo is not None and (n is None or not lo <= n <= hi):
            continue
        s = slot(r["ip"])
        s["in_inventory"] = True
        s["node_name"] = s["node_name"] or r["node_name"]
        s["lobs"].add(r["lob"])
        if r["msp"]:
            s["msps"].add(r["msp"])
    for a in db.rows(c, f"""SELECT a.ip, l.name lob, a.msp, a.crit, a.high, a.med, a.low, a.last_scanned_at FROM vuln_assets a
                            JOIN lobs l ON l.id=a.lob_id WHERE {cond_v}""", prm):
        s = slot(a["ip"])
        for k in ("crit", "high", "med", "low"):
            s[k] += a[k] or 0
        s["lobs"].add(a["lob"])
        if a["msp"]:
            s["msps"].add(a["msp"])
        s["last_scan"] = max(s["last_scan"] or "", a["last_scanned_at"] or "") or None
    for x in db.rows(c, f"SELECT a.ip, MAX(a.score) score FROM asset_risk a WHERE a.ip IS NOT NULL AND {cond_v} GROUP BY a.ip", prm):
        s = slot(x["ip"])
        s["risk"] = x["score"]
    for n in db.rows(c, f"SELECT n.ip, n.ne_id FROM niam_nodes n WHERE n.present=1 AND {cond_v.replace('a.', 'n.')}", prm):
        s = slot(n["ip"])
        s["ne_ids"].add(n["ne_id"])
    out = sorted(ips.values(), key=ip_sort_key)
    for r in out:
        r.pop("_rank", None)
        r["lobs"], r["msps"], r["ne_ids"] = ", ".join(sorted(r["lobs"])), ", ".join(sorted(r["msps"])), ", ".join(sorted(r["ne_ids"]))
    return out[:5000]


@router.get("/api/asset")
def asset(q: str = ""):
    q = (q or "").strip()
    if not q:
        return {"mode": "empty"}
    with db.get_conn() as c:
        if is_range(q):
            rows = range_rows(c, q)
            return {"mode": "range", "rows": rows, "total": len(rows)}
        p = profile(c, q)
        if db.is_ip(q):
            behind = nat_rows(c, db.canon_ip(q))
            if behind and not p["summary"]["found"]:  # a NAT / egress IP only: list the hosts behind it
                return {"mode": "range", "rows": behind, "total": len(behind), "by_nat": db.canon_ip(q)}
            if behind:
                p["behind_nat"] = behind
        if not p["summary"]["found"] and not db.is_ip(q) and len(q) >= 2:
            rows = name_rows(c, q)  # part of a hostname / node name: pick from the list
            if rows:
                return {"mode": "range", "rows": rows, "total": len(rows), "by_name": True}
        return p


def nat_rows(c, ip):
    """Hosts behind a public / NAT IP: registry rows that list it as their public / NAT IP (matrix destination or source
    NAT, inventory NAT column) and CrowdStrike agents that leave through it (external IP)."""
    ips = {r["ip"] for r in c.execute("SELECT ip FROM asset_registry WHERE ip IS NOT NULL AND ip<>? AND (', ' || public_ips || ', ') LIKE ?",
                                      (ip, f"%, {ip}, %"))}
    ips |= {r["ip"] for r in c.execute("""SELECT connection_ip ip FROM hosts WHERE console_state='active' AND external_ip=?
                                        AND COALESCE(connection_ip, '') NOT IN ('', ?) LIMIT 2000""", (ip, ip))}
    out = []
    for x in sorted(ips, key=lambda i: ip_sort_key({"ip": i}))[:500]:
        out += range_rows(c, _exact(x))
    return out


def _exact(ip):
    """A single IP as a one-address network, so range_rows does not read 10.20.0.11 as the prefix 10.20.0.11x."""
    return ip + ("/128" if ":" in ip else "/32")


def name_rows(c, q):
    like = f"%{q.lower()}%"
    ips = {r["connection_ip"] for r in c.execute("""SELECT connection_ip FROM hosts WHERE console_state<>'hidden' AND LOWER(hostname) LIKE ?
                                              AND COALESCE(connection_ip,'')<>'' LIMIT 300""", (like,))}
    ips |= {r["ip"] for r in c.execute("SELECT ip FROM inventory_current WHERE LOWER(node_name) LIKE ? AND COALESCE(ip,'')<>'' LIMIT 300", (like,))}
    out = []
    for ip in sorted(ips, key=lambda i: ip_sort_key({"ip": i}))[:300]:
        out += range_rows(c, _exact(ip))
    return out


RANGE_COLS = [("ip", "IP"), ("risk", "Risk Score"), ("ne_ids", "NE ID"), ("hostname", "Falcon Hostname"), ("node_name", "Inventory Node Name"), ("edr_status", "EDR Status"),
              ("agents", "Active Agents"), ("lobs", "LOB"), ("msps", "MSP"), ("in_inventory", "In Inventory"), ("crit", "Critical"),
              ("high", "High"), ("med", "Medium"), ("low", "Low"), ("last_scan", "Last Scan"), ("last_seen", "EDR Last Seen")]


@router.get("/api/asset/export")
def asset_export(q: str = "", days: int = 90, kind: str = ""):
    """Range / name search: the list. One asset: the evidence pack (its activity timeline uses days / kind, as on the page)."""
    with db.get_conn() as c:
        if is_range(q.strip()):
            rows = range_rows(c, q)
            for r in rows:
                r["in_inventory"] = "Yes" if r["in_inventory"] else "No"
            return xlsx_response([("Assets", RANGE_COLS, rows)], "asset_search")
        p = profile(c, q)
        tl = _timeline_rows(c, p["summary"]["ips"], [a["aid"] for a in p["agents"]], p["summary"]["hostnames"], [q.strip()], days, kind) \
            if p["summary"]["found"] else []
    return evidence_pack(q, p, tl, days)


def _safe(fn):
    try:
        return fn() or {}
    except Exception as e:  # noqa: BLE001
        import logging
        logging.getLogger(__name__).warning("evidence pack: a source failed: %s", e)
        return {"rows": [], "error": str(e)}


def evidence_pack(q, p, timeline=None, days=90):
    """One workbook with everything Asset 360 shows, for audits and incident tickets."""
    from .cs_posture import asset_crowdstrike
    from .detections import asset_detections
    from .satellite import asset_satellite
    from .splunk import asset_splunk
    s, i = p["summary"], p["internet"]
    aids = ",".join(a["aid"] for a in p["agents"])
    names = ",".join(h for h in s["hostnames"] if h)
    det = asset_detections(aids=aids, hostnames=names, date_from=(datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%d"), date_to="")
    sat = asset_satellite(ips=",".join(s["ips"]), names=names, errata="all")
    cs = asset_crowdstrike(aids=aids, ips=",".join(s["ips"]))
    from .seceon import asset_ndr
    from .splunk import asset_splunk_detections
    d90 = (datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%d")
    # optional sources (Splunk / Seceon may be unreachable or mid-upgrade): one failing source leaves its sheet empty, not the pack
    spl = _safe(lambda: asset_splunk(hosts=names, ips=",".join(s["ips"])))
    ndr = _safe(lambda: asset_ndr(ips=",".join(s["ips"]), hosts=names, date_from=d90, date_to=""))
    snot = _safe(lambda: asset_splunk_detections(hosts=names, ips=",".join(s["ips"]), date_from=d90, date_to=""))
    ctx = asset_context(ips=",".join(s["ips"]), names=names, aids=aids)
    sh = (sat["hosts"] or [{}])[0]
    pol = (cs["posture"] or [{}])[0]
    summary = [{"k": k, "v": v} for k, v in [
        ("Evidence pack generated", db.now_iso()), ("Query", s["query"]), ("IPs", ", ".join(s["ips"])), ("Hostnames", ", ".join(s["hostnames"])),
        ("OS", s.get("os")), ("EDR status", s["edr_status"]), ("Agent ID", (s["edr_agent"] or {}).get("aid")),
        ("Sensor version", (s["edr_agent"] or {}).get("agent_version")), ("Prevention policy", pol.get("policy")),
        ("Policy applied", pol.get("applied")), ("EDR feasibility", s.get("feasibility")),
        ("LOB", ", ".join(s["lobs"])), ("MSP", ", ".join(s["msps"])), ("In inventory", "Yes" if s["in_inventory"] else "No"),
        ("NE ID (NIAM)", ", ".join(s["ne_ids"])), ("Internet exposure", i["verdict"]), ("Public / NAT IPs", ", ".join(i["public_ips"])),
        ("Shadow-exposed ports", i["shadow"]), ("Open critical", s["vulns"]["Critical"]), ("Open high", s["vulns"]["High"]),
        ("Open medium", s["vulns"]["Medium"]), ("Open low", s["vulns"]["Low"]), ("Last VA scan", s["last_scan"]),
        ("CrowdStrike detections (90 days)", len(det["rows"])), ("Splunk notables (90 days)", len(snot.get("rows") or [])),
        ("Seceon NDR alerts (90 days)", len(ndr.get("rows") or [])), (f"Timeline events ({days} days)", len(timeline or [])),
        ("Accepted findings (SOD)", s["vulns"].get("accepted", 0)),
        ("SOD exceptions covering it", len(ctx["exceptions"])), ("Spotlight open vulnerabilities", len(cs["spotlight"])),
        ("Satellite: security errata applicable", sh.get("errata_security")), ("Satellite: fixes installable now", sh.get("installable_security")),
        ("MBSS compliance %", sh.get("compliance_pct")), ("Splunk: indexes with logs", len(spl.get("rows") or [])),
        ("Risk score", (s["risk"] or {}).get("score")), ("Risk level", (s["risk"] or {}).get("level")),
        ("Risk factors", "; ".join(f"{n} (+{pt})" if pt else n for n, pt in (s["risk"] or {}).get("factors", [])))]]
    for v in p["vulns"]:
        v["fix_text"] = ", ".join(e["id"] for e in v.get("fix") or [])
    for x in i["ports"]:
        x["shadow_text"] = "SHADOW - no rule" if x["shadow"] else "allowed"
        x["rules_text"] = ", ".join(x["rules"])
    exposure = [{"method": e["src"], "evidence": e["text"]} for e in i["reasons"]]
    return xlsx_response([
        ("Summary", [("k", "Field"), ("v", "Value")], summary),
        ("Internet exposure", [("method", "Method"), ("evidence", "Evidence")], exposure),
        ("Matrix rules", [("rule_id", "Rule"), ("path", "Path"), ("isp", "ISP / Link"), ("firewall", "Firewall"), ("fw_rule", "FW Rule"),
                          ("src_zone", "Source Zone"), ("src", "Source"), ("dst_zone", "Destination Zone"), ("dst_nat", "Public / NAT IP"),
                          ("dst", "Destination"), ("protocol", "Protocol"), ("ports", "Ports"), ("service", "Service"), ("cr", "CR"),
                          ("valid_till", "Valid Till")], i["matrix"]),
        ("Public ports vs rules", [("ip", "Public IP"), ("port", "Port"), ("protocol", "Protocol"), ("open", "Open Findings"),
                                   ("shadow_text", "Result"), ("rules_text", "Allowed By")], i["ports"]),
        ("Detections 90d", [("created_at", "Created"), ("severity", "Severity"), ("name", "Detection"), ("tactic", "Tactic"),
                            ("technique", "Technique"), ("hostname", "Host"), ("filename", "Process"), ("cmdline", "Command Line"),
                            ("disposition", "Action Taken"), ("status", "Status")], det["rows"]),
        ("Splunk notables 90d", [("created_at", "Time"), ("severity", "Urgency"), ("name", "Rule"), ("category", "Domain"), ("src", "Source"),
                                 ("dest", "Destination"), ("host", "Host"), ("status", "Status")], snot.get("rows") or []),
        ("Seceon NDR 90d", [("created_at", "Time"), ("severity", "Severity"), ("name", "Alert"), ("category", "Category"), ("src_ip", "Source IP"),
                            ("dst_ip", "Destination IP"), ("host", "Host"), ("status", "Status"), ("source", "Received via")], ndr.get("rows") or []),
        ("SOD exceptions", [("exception_id", "Exception"), ("status", "Status"), ("valid_till", "Valid Till"), ("days_left", "Days Left"),
                            ("scope", "Scope"), ("target", "IP / Subnet"), ("lob", "LOB"), ("findings", "Findings Covered"),
                            ("accepted", "Accepted Now"), ("approved_by", "Approved By"), ("justification", "Justification"),
                            ("ticket", "Ticket")], ctx["exceptions"]),
        (f"Timeline {days}d", TL_COLS, timeline or []),
        ("Last known good", [("label", "Source"), ("at", "Last Seen"), ("hint", "Meaning")], ctx["last_good"]),
        ("Related assets", [("kind", "Relation"), ("why", "Why"), ("ip", "IP"), ("name", "Name"), ("lobs", "LOB"), ("edr_status", "EDR"),
                            ("crit", "Critical"), ("high", "High"), ("exposed", "Internet Exposed")], ctx["related"]),
        ("Vulnerabilities", [("lob", "LOB"), ("ip", "IP"), ("severity", "Severity"), ("name", "Vulnerability"), ("plugin_id", "Plugin ID"),
                             ("port", "Port"), ("cve", "CVE"), ("status", "Status"), ("fix_text", "Fix Available (Satellite)"),
                             ("first_discovered", "First Discovered"), ("last_observed", "Last Observed")], p["vulns"]),
        ("Open ports", [("ip", "IP"), ("port", "Port"), ("protocol", "Protocol"), ("max_severity", "Worst Open Finding"),
                        ("open_findings", "Open Findings"), ("last_observed", "Last Observed")], p["ports"]),
        ("Spotlight", [("cve", "CVE"), ("severity", "Severity"), ("score", "CVSS"), ("exprt", "ExPRT"), ("product", "Product"),
                       ("remediation", "Remediation"), ("in_scanner", "Also in VA scan"), ("created_at", "Found")], cs["spotlight"]),
        ("Satellite errata", [("errata_id", "Erratum"), ("severity", "Severity"), ("type", "Type"), ("title", "Title"), ("cves", "CVEs"),
                              ("installable", "Installable Now"), ("issued", "Issued")], sat["errata"]),
        ("MBSS failed rules", [("control", "Control"), ("rule_id", "Rule"), ("title", "Title"), ("severity", "Severity"), ("fix", "Remediation")],
         sat.get("mbss") or []),
        ("Splunk logging", [("host", "Host"), ("index", "Index"), ("sourcetype", "Sourcetype"), ("count", "Events"), ("last_seen", "Last Event")],
         spl.get("rows") or []),
        ("EDR agents", [("hostname", "Hostname"), ("aid", "Agent ID"), ("connection_ip", "Connection IP"), ("local_ip", "Local IP"), ("edr_status", "Status"), ("os_version", "OS"),
                        ("agent_version", "Sensor"), ("lobs", "LOB"), ("msps", "MSP"), ("first_seen", "First Seen"), ("last_seen", "Last Seen")], p["agents"]),
        ("Inventory", [("lob", "LOB"), ("msp", "MSP"), ("ip", "IP"), ("node_name", "Node Name"), ("node_type", "Node Type"), ("live", "Live"),
                       ("edr_feasible", "EDR Feasible"), ("edr_installed", "EDR Installed"), ("coverage_status", "EDR Status")], p["inventory"]),
    ], "evidence_" + re.sub(r"[^A-Za-z0-9._-]", "_", q)[:40])


# ------------------------------------------------------------------ activity timeline: inventory versions, analyst actions, export
@db.schema_once
def ensure(c):
    # finds the inventory rows (every version, also removed ones) that listed an IP — for inventory change events
    c.execute("CREATE INDEX IF NOT EXISTS ix_invrows_ip ON inventory_rows(ip)")


def inventory_events(c, ips, names=()):
    """One timeline event per LOB inventory version that added, removed or changed this asset's record."""
    ensure(c)
    keys = set()
    if ips:
        ph = _in(len(ips))
        keys |= {(r[0], r[1]) for r in c.execute(f"SELECT lob_id, item_key FROM inventory_current WHERE ip IN ({ph})", ips)}
        keys |= {(r[0], r[1]) for r in c.execute(f"""SELECT DISTINCT v.lob_id, ir.item_key FROM inventory_rows ir
                                                    JOIN inventory_versions v ON v.id=ir.version_id WHERE ir.ip IN ({ph})""", ips)}
    nn = sorted({n.lower() for n in names if n})
    if nn:
        keys |= {(r[0], r[1]) for r in c.execute(f"SELECT lob_id, item_key FROM inventory_current WHERE LOWER(node_name) IN ({_in(len(nn))})", nn)}
    if not keys:
        return []
    keys = sorted(keys)[:200]
    rows = db.rows(c, f"""SELECT ch.version_id, ch.item_key, ch.change_type, ch.field, ch.old_value, ch.new_value, v.version_no, v.uploaded_at,
                              v.uploaded_by, v.filename, v.restored_from, l.name lob, t.name type_name
                          FROM inventory_changes ch JOIN inventory_versions v ON v.id=ch.version_id JOIN lobs l ON l.id=ch.lob_id
                          LEFT JOIN lob_types t ON t.id=v.type_id
                          WHERE {' OR '.join('(ch.lob_id=? AND ch.item_key=?)' for _ in keys)}
                          ORDER BY v.uploaded_at DESC, ch.id LIMIT 2000""", [x for k in keys for x in k])
    ev = {}
    for r in rows:
        e = ev.setdefault((r["version_id"], r["item_key"]), {"at": r["uploaded_at"], "kind": "inventory", "change": r["change_type"], "fields": [],
                                                             "lob": r["lob"], "inv": f"{r['type_name']} inventory" if r["type_name"] else "main inventory",
                                                             "v": r["version_no"], "by": r["uploaded_by"], "file": r["filename"],
                                                             "restored": r["restored_from"]})
        if r["change_type"] == "modified" and r["field"]:
            e["fields"].append(f"{r['field']}: {r['old_value'] or '∅'} → {r['new_value'] or '∅'}")
    out = []
    for e in ev.values():
        where = f"{e['lob']} {e['inv']} v{e['v']}"
        what = {"added": f"Added to {where}", "removed": f"Removed from {where}"}.get(e["change"], f"Changed in {where}")
        detail = "; ".join(e["fields"][:8]) + (f" (+{len(e['fields']) - 8} more)" if len(e["fields"]) > 8 else "")
        src = " · ".join(x for x in (e["file"], e["by"] and f"by {e['by']}", e["restored"] and "restored version") if x)
        out.append({"at": e["at"], "kind": "inventory", "what": what, "detail": detail, "source": src or "Inventory upload"})
    return out


def meta_events(c, keys):
    """Analyst notes, tags and watchlist changes on the asset (app/asset_meta.py) as timeline events."""
    from .asset_meta import ACTION_TEXT, history
    out = []
    for r in history(c, keys):
        label = ACTION_TEXT.get(r["action"], r["action"])
        d = r.get("detail") or ""
        what = f"{label} “{d}”" if r["action"].startswith("tag") else label
        out.append({"at": r["at"], "kind": "analyst", "what": what, "detail": d if r["action"].startswith("note") or r["action"] == "watch_on" else "",
                    "source": f"Analyst · {r['author']}" if r.get("author") else "Analyst"})
    return out


TL_LABEL = {"detection": "CrowdStrike detection", "ndr": "Seceon NDR alert", "notable": "Splunk notable", "vulnerability": "Spotlight vulnerability",
            "scan": "VA scan", "agent": "Agent event", "inventory": "Inventory change", "analyst": "Analyst activity"}
TL_COLS = [("at", "Time (UTC)"), ("kind_label", "Type"), ("what", "Event"), ("detail", "Detail"), ("source", "Source")]


def _timeline_rows(c, ips, aids, names, keys, days, kind):
    from .fabric import TIMELINE_KINDS, timeline_for
    kinds = [k for k in (kind or "").split(",") if k in TIMELINE_KINDS] or None
    rows = timeline_for(c, ips, aids, names, keys, days, kinds)
    for r in rows:
        r["kind_label"] = TL_LABEL.get(r["kind"], r["kind"])
        r.setdefault("detail", "")
    return rows


@router.get("/api/asset/timeline/export")
def timeline_export(q: str = "", ips: str = "", aids: str = "", names: str = "", days: int = 90, kind: str = "", fmt: str = "xlsx"):
    """The activity timeline as Excel (default) or CSV, for the selected range and kind filter."""
    from .exporter import _csv
    with db.get_conn() as c:
        if not (ips or aids or names):
            if not q.strip():
                return xlsx_response([("Timeline", TL_COLS, [])], "timeline")
            p = profile(c, q)
            ipl, aidl, nl = p["summary"]["ips"], [a["aid"] for a in p["agents"]], p["summary"]["hostnames"]
        else:
            ipl = [db.canon_ip(i) for i in ips.split(",") if i.strip()]
            aidl, nl = [a for a in aids.split(",") if a], [n for n in names.split(",") if n]
        rows = _timeline_rows(c, ipl, aidl, nl, [q.strip()], days, kind)
    name = "timeline_" + re.sub(r"[^A-Za-z0-9._-]", "_", q or (nl or ipl or ["asset"])[0])[:40]
    if fmt == "csv":
        return _csv(("Timeline", TL_COLS, rows), name)
    return xlsx_response([("Timeline", TL_COLS, rows)], name)


# ------------------------------------------------------------------ last seen by each source (light; for the overview)
@router.get("/api/asset/last-seen")
def asset_last_seen(ips: str = "", names: str = "", aids: str = ""):
    ipl = [db.canon_ip(i) for i in ips.split(",") if i]
    hn = [db.norm_hostname(h) for h in names.split(",") if h]
    with db.get_conn() as c:
        return {"rows": last_known_good(c, ipl, hn, [a for a in aids.split(",") if a])}


# ------------------------------------------------------------------ compare two assets side by side
def compare_side(c, q):
    """The facts an analyst compares between two assets, each as a plain value (the page highlights the differences)."""
    q = (q or "").strip()
    if not q:
        return {"query": q, "found": False}
    p = profile(c, q)
    s = p["summary"]
    if not s["found"]:
        return {"query": q, "found": False}
    ipl, aids, names = s["ips"], [a["aid"] for a in p["agents"]], s["hostnames"]
    a = s["edr_agent"] or {}
    d90 = (datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%d")
    det = {"n": 0, "ch": 0, "open": 0, "last": None}
    pol = None
    spot = {"n": 0, "crit": 0, "kev": 0}
    if aids:
        ph = _in(len(aids))
        det = db.one(c, f"""SELECT COUNT(*) n, COALESCE(SUM(severity IN ('Critical','High')),0) ch, MAX(created_at) last,
                            COALESCE(SUM(LOWER(COALESCE(status,'new')) NOT IN ('closed','resolved')),0) open FROM detections
                            WHERE aid IN ({ph}) AND created_at >= ?""", aids + [d90])
        pol = db.one(c, f"""SELECT pp.name, h.prevention_applied FROM hosts h LEFT JOIN prevention_policies pp ON pp.id=h.prevention_policy_id
                            WHERE h.aid IN ({ph}) ORDER BY h.online_state='online' DESC LIMIT 1""", aids)
        spot = db.one(c, f"""SELECT COUNT(*) n, COALESCE(SUM(UPPER(severity)='CRITICAL'),0) crit, COALESCE(SUM(COALESCE(kev,0)),0) kev
                             FROM spotlight_vulns WHERE aid IN ({ph})""", aids)
    ndr = {"n": 0, "high": 0}
    if ipl:
        ph = _in(len(ipl))
        ndr = db.one(c, f"""SELECT COUNT(*) n, COALESCE(SUM(severity IN ('Critical','High')),0) high FROM ndr_alerts
                            WHERE (src_ip IN ({ph}) OR dst_ip IN ({ph})) AND created_at >= ?""", ipl + ipl + [d90])
    from .splunk import asset_splunk
    try:
        spl = asset_splunk(hosts=",".join(names), ips=",".join(ipl))
    except Exception as e:  # noqa: BLE001 - a Splunk error must not break the comparison
        spl = {"configured": True, "error": str(e), "rows": []}
    logging = ("not connected" if not spl.get("configured") else f"error: {spl['error']}" if spl.get("error")
               else f"yes · {len(spl['rows'])} source(s)" if spl.get("rows") else "no logs")
    last = {x["label"]: x["at"] for x in last_known_good(c, ipl, [db.norm_hostname(h) for h in names], aids)}
    if spl.get("rows"):
        last["Last Splunk event"] = max(r["last_seen"] or "" for r in spl["rows"]) or None
    v, i = s["vulns"], p["internet"]
    risk = s.get("risk") or {}
    return {
        "query": q, "found": True, "title": names[0] if names else (ipl[0] if ipl else q), "ips": ipl, "hostnames": names, "aids": aids,
        "identity": {"Hostname": ", ".join(names[:3]) or None, "IPs": ", ".join(ipl[:6]) or None, "OS": s.get("os"),
                     "NE ID": ", ".join(s["ne_ids"]) or None, "Agent ID": a.get("aid")},
        "ownership": {"LOB": ", ".join(s["lobs"]) or None, "MSP": ", ".join(s["msps"]) or None, "In inventory": "Yes" if s["in_inventory"] else "No",
                      "Inventory says EDR": ", ".join(s["inventory_claim"]) or None, "EDR feasible": s.get("feasibility")},
        "edr": {"EDR status": s["edr_status"], "Detail": s.get("edr_detail") or None, "Sensor": a.get("agent_version"),
                "Platform": a.get("platform_name"), "Active agents": s["active_agents"],
                "Prevention policy": (pol["name"] + ("" if pol["prevention_applied"] != 0 else " (not applied)")) if pol and pol.get("name") else None,
                "Reduced functionality": ("Yes" if a.get("rfm") else "No") if a else None},
        "exposure": {"Internet": i["verdict"].replace("_", " "), "Public / NAT IPs": ", ".join(i["public_ips"]) or None,
                     "Inbound matrix rules": len(i["matrix"]), "Shadow ports": i["shadow"]},
        "vulns": {"Critical": v["Critical"], "High": v["High"], "Medium": v["Medium"], "Low": v["Low"], "Accepted (SOD)": v.get("accepted", 0),
                  "Spotlight open": spot["n"], "Spotlight critical": spot["crit"], "CISA KEV": spot["kev"], "Last VA scan": s["last_scan"],
                  "VA risk score": risk.get("score"), "VA risk level": risk.get("level")},
        "detections": {"CrowdStrike (90 d)": det["n"], "Critical / high": det["ch"], "Still open": det["open"], "Last detection": det["last"],
                       "Seceon NDR (90 d)": ndr["n"], "NDR critical / high": ndr["high"]},
        "logging": {"Splunk logging": logging, "Last Splunk event": last.get("Last Splunk event")},
        "last_seen": last,
    }


@router.get("/api/asset/compare")
def asset_compare(a: str = "", b: str = ""):
    """Two assets side by side: identity, owner, EDR + sensor + policy, exposure, vulnerabilities, detections, logging, last seen."""
    with db.get_conn() as c:
        return {"a": compare_side(c, a), "b": compare_side(c, b)}
