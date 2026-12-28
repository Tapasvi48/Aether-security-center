"""Overview (landing page) insights API: everything the Overview adds on top of /api/easm/overview, in one call.

GET /api/easm/overview/insights — read-only, aggregated in SQL (plus one pass over the certificates, shared with the
Certificates page so both count the same rows). It answers in a few tens of milliseconds on thousands of hosts.

  insights   top observations on the surface, grouped by severity, each with the rows it covers, the distinct hosts
             it touches and the deep link (#route?filter) of the list page that shows exactly those rows:
             known-exploited CVEs, critical findings, expired / expiring / self-signed certificates, deprecated TLS,
             risky exposed services (remote desktop, Telnet, databases, in-memory stores, file sharing, SNMP),
             login / admin panels, cleartext HTTP, and services no engine is recorded for.
  trend      the surface as it stood when each of the last scans ended: live hosts, open ports, open findings.
             Rebuilt from first_seen / last_seen, so a port that is closed now still counts at the scans that saw it
             open; the last point equals today's totals. Each point also carries what that scan itself recorded.
  since      changes written by each seed's latest ended scan, grouped (new hosts, new / closed ports, new / fixed
             findings, certificate changes), with the scan ids so the Changes page can show exactly those rows.
  inventory  asset counts by type (IP addresses, services, web apps, certificates, domains, sub-domains, identities)
             and the on-premises / cloud split over every live host.
             What a host's first scan found is not new and not counted (easm/firstscan.py; #changes?after_first=1).
  findings   open findings side by side: active (confirmed by our engines) and passive (only reported by databases),
             each with its severities and KEV count (vulnview.split). Never added together.
  attention  the known-exploited and the critical open findings behind those counts, confirmed and passive apart: the
             worst few by name, and how many of the critical ones are also known-exploited.
  seeds      per seed: live hosts, open services, open findings (critical, high, KEV; passive beside them), last scan.
  week       what is new in the last 7 days, each number equal to the list its link opens: new hosts and new / reopened
             services (#changes, after the host's first scan), new confirmed findings and, apart, new passive claims
             (#vulns?new=1&first_days=7), fixed findings.
  exposure   live hosts with a confirmed critical finding or a high-risk service open (#qips?critical=1), with the parts
             behind it; hosts whose only critical findings are passive claims are counted on their own, never as exposed.
  top_assets the live hosts with the most confirmed critical / known-exploited / high findings: plain counts, sorted by
             severity (no priority score), with their open services and passive claims beside them.
  recent     the latest changes, first-scan sightings left out; a finding change says whether the finding is confirmed
             or only a passive claim today.
  coverage   seeds enabled / never scanned / not scanned for 7 days, scans ended in the last 7 days, last and running scans.

Every finding number counts the ?evidence= kind of easm/vulnview.py: active (default) | passive | all; the trend's
`now`, each seed and the response carry findings_active / findings_all beside it.
"""
import json
from datetime import timedelta

from fastapi import APIRouter, Request

from . import db, firstscan, ui_certweb, ui_exposure, vulnview

router = APIRouter()

_NOT_TELCO = "vuln_id NOT LIKE 'telco-exposure-%'"
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# exposed services that should rarely face the internet: (key, severity, title, detail, ports)
RISKY_SERVICES = [
    ("svc-remote", "high", "Remote desktop exposed", "RDP or VNC reachable from the internet", (3389, 5900, 5901)),
    ("svc-telnet", "high", "Telnet exposed", "Cleartext remote login on port 23", (23, 2323)),
    ("svc-db", "high", "Databases exposed", "MySQL, PostgreSQL, MSSQL, Oracle, MongoDB, Elasticsearch, CouchDB",
     (3306, 5432, 1433, 1521, 27017, 27018, 9200, 9300, 5984, 9042)),
    ("svc-cache", "high", "In-memory stores exposed", "Redis or Memcached reachable from the internet", (6379, 11211)),
    ("svc-files", "medium", "File sharing exposed", "SMB, NetBIOS, FTP or NFS", (445, 139, 21, 2049)),
    ("svc-mgmt", "medium", "Legacy management protocols", "SNMP or PPTP reachable from the internet", (161, 1723)),
]

# hosting providers whose address space counts as cloud in the on-premises / cloud split (org or ASN holder)
_CLOUD_WORDS = ("amazon", "aws", "google", "azure", "microsoft", "cloudflare", "oracle", "alibaba", "digitalocean",
                "hetzner", "ibm", "akamai", "fastly", "linode", "ovh", "vultr", "tencent")
_PRIV_LOCAL = {"root", "admin", "administrator", "postmaster", "webmaster", "hostmaster", "abuse", "sysadmin", "devops",
               "security"}


def _int(v):
    return int(v or 0)


def _q(route, **kw):
    """#route?k=v deep link; values with | are kept as-is (the list pages split them)."""
    qs = "&".join(f"{k}={v}" for k, v in kw.items() if v not in (None, ""))
    return f"#{route}" + (f"?{qs}" if qs else "")


# change rows that say "this showed up": on a host's first scan they only describe what is there
SIGHTING_KINDS = ("new_port", "port_open", "new_vuln", "vuln_confirmed")


def after_first_scan(where="1=1", params=()):
    """(SQL, params) over `changes c`: drops the port / finding sightings of a host's first scan (easm/firstscan.py) and
    keeps every other change. `where` is the caller's own filter, so only its rows are judged: each host's first scan is
    looked up once, not once per row and query."""
    rows = db.rows(f"""SELECT c.id, c.ip, c.at FROM changes c WHERE c.kind IN ({','.join('?' * len(SIGHTING_KINDS))}) AND {where}""",
                   [*SIGHTING_KINDS, *params])
    ips, ends = sorted({r["ip"] for r in rows if r["ip"]}), {}
    for i in range(0, len(ips), 900):
        ch = ips[i:i + 900]
        ends.update({r["ip"]: r["e"] for r in db.rows(
            f"SELECT h.ip, {firstscan.end_sql()} e FROM hosts h WHERE h.ip IN ({','.join('?' * len(ch))})", ch)})
    first = [r["id"] for r in rows if not (ends.get(r["ip"]) and (r["at"] or "") > ends[r["ip"]])]
    return ("c.id NOT IN (SELECT value FROM json_each(?))", [json.dumps(first)]) if first else ("1=1", [])


def _insights(c, kind="active"):
    out = []
    vk = vulnview.sql(kind, "")

    def add(key, sev, title, detail, count, assets, href, noun):
        if count:
            out.append({"key": key, "severity": sev, "title": title, "detail": detail, "count": _int(count),
                        "assets": _int(assets), "noun": noun, "href": href})

    # findings of the kind (the Vulnerabilities page with the same evidence= counts the same rows)
    k = c.execute(f"""SELECT COUNT(*), COUNT(DISTINCT ip), COUNT(DISTINCT vuln_id) FROM vulns
                      WHERE {vk} AND kev=1""").fetchone()
    add("kev", "critical", "Known-exploited vulnerabilities",
        f"{_int(k[2])} CVE{'s' if _int(k[2]) != 1 else ''} on the CISA KEV list — remediate first", k[0], k[1],
        _q("vulns", kev=1, evidence=kind, status=vulnview.OPEN_STATUS_PARAM), "finding")
    cr = c.execute(f"""SELECT COUNT(*), COUNT(DISTINCT ip) FROM vulns
                       WHERE {vk} AND severity='critical'""").fetchone()
    add("critical", "critical", "Critical findings", "Open findings rated critical", cr[0], cr[1],
        _q("vulns", severity="critical", evidence=kind, status=vulnview.OPEN_STATUS_PARAM), "finding")

    # certificates: the Certificates page's own loader, so the counts match its tiles and filters
    certs, _groups, _icpt = ui_certweb._load_certs()
    exp = [x for x in certs if x["bucket"] == "expired"]
    soon = [x for x in certs if x["bucket"] in ("d7", "d30")]
    weak = [x for x in certs if x["weak"]]
    selfs = [x for x in certs if x["self_signed"]]
    hosts = lambda xs: len({x["ip"] for x in xs})   # noqa: E731
    add("cert-expired", "high", "Expired certificates", "Browsers and clients reject these endpoints", len(exp), hosts(exp),
        _q("certificates", bucket="expired"), "certificate")

    # risky services: one grouped pass over the open ports of every listed port number
    allports = sorted({p for *_x, ports in RISKY_SERVICES for p in ports})
    per = {r[0]: (r[1], r[2]) for r in c.execute(
        f"""SELECT port, COUNT(*), COUNT(DISTINCT ip) FROM ports WHERE state='open' AND port IN ({','.join('?' * len(allports))})
            GROUP BY port""", allports)}
    ip_rows = {}
    if per:
        for ip, port in c.execute(f"SELECT ip, port FROM ports WHERE state='open' AND port IN ({','.join('?' * len(allports))})",
                                  allports):
            ip_rows.setdefault(port, set()).add(ip)
    for key, sev, title, detail, ports in RISKY_SERVICES:
        n = sum(per.get(p, (0, 0))[0] for p in ports)
        h = len(set().union(*[ip_rows.get(p, set()) for p in ports])) if n else 0
        present = [p for p in ports if per.get(p)]
        add(key, sev, title, detail, n, h, _q("qservices", port="|".join(str(p) for p in present)), "service")

    add("cert-weak", "medium", "Deprecated TLS protocols", "TLS 1.0 / 1.1 or SSL still offered", len(weak), hosts(weak),
        _q("certificates", weak=1), "certificate")
    add("cert-soon", "medium", "Certificates expiring within 30 days", "Renew before they lapse", len(soon), hosts(soon),
        _q("certificates", bucket="soon"), "certificate")

    # web: login / admin panels (same title pattern as Web exposure) and cleartext HTTP answering 2xx
    pn, ph_ = 0, set()
    for title, n, ips in c.execute("""SELECT TRIM(title), COUNT(*), GROUP_CONCAT(DISTINCT ip) FROM web
                                      WHERE COALESCE(TRIM(title),'')<>'' GROUP BY TRIM(title)"""):
        if ui_certweb.PANEL_RE.search(title):
            pn += n
            ph_.update(str(ips or "").split(","))
    add("web-panels", "medium", "Login and admin panels", "Sign-in or administration pages reachable from the internet",
        pn, len(ph_ - {""}), _q("webexposure", panel=1), "web app")
    ct = c.execute("SELECT COUNT(*), COUNT(DISTINCT ip) FROM web WHERE scheme='http' AND status BETWEEN 200 AND 299").fetchone()
    add("web-cleartext", "low", "Cleartext HTTP", "Pages served over http:// without a redirect to HTTPS", ct[0], ct[1],
        _q("webexposure", cleartext=1), "web app")
    add("cert-self", "low", "Self-signed certificates", "Not issued by a public certificate authority", len(selfs), hosts(selfs),
        _q("certificates", self_signed=1), "certificate")
    # most severe first; known-exploited always leads, then the observations that touch the most hosts
    out.sort(key=lambda r: (_SEV_ORDER.get(r["severity"], 9), r["key"] != "kev", -r["assets"], -r["count"]))
    return out, {"total": len(certs), "expired": len(exp), "soon": len(soon)}


def _trend(c, limit=12, kind="active"):
    hist = f"status<>'{vulnview.RETIRED}' AND {vulnview.evidence_sql(kind, '')}"   # the kind, at any past time
    pts = [dict(r) for r in c.execute(
        f"""SELECT s.id, s.finished_at, s.started_at, s.status, s.scope, s.ips_up, s.ports_found, s.vulns_found, s.vulns_found_all, s.changes,
                   t.label target_label FROM scans s LEFT JOIN targets t ON t.id=s.target_id
            WHERE {ui_exposure._ended('s.')} ORDER BY s.finished_at DESC, s.id DESC LIMIT ?""", (limit,))]
    pts.reverse()
    for p in pts:
        t = p["finished_at"]
        p["hosts"] = c.execute("SELECT COUNT(*) FROM hosts WHERE first_seen<=? AND (up=1 OR last_seen>=?)", (t, t)).fetchone()[0]
        p["ports"] = c.execute("""SELECT COUNT(*) FROM ports WHERE first_seen<=? AND
                                  (state='open' OR (state NOT IN ('claimed','unverified') AND last_seen>=?))""", (t, t)).fetchone()[0]
        p["findings"] = c.execute(f"""SELECT COUNT(*) FROM vulns WHERE {_NOT_TELCO} AND {hist} AND first_seen<=? AND
                                     (status IN ('open','in-progress') OR last_seen>=?)""", (t, t)).fetchone()[0]
    now = {"hosts": c.execute("SELECT COUNT(*) FROM hosts WHERE up=1").fetchone()[0],
           "ports": c.execute("SELECT COUNT(*) FROM ports WHERE state='open'").fetchone()[0],
           "findings": c.execute(f"SELECT COUNT(*) FROM vulns WHERE {vulnview.sql(kind, '')}").fetchone()[0]}
    vt = vulnview.totals()
    now.update(findings_active=vt["active"], findings_all=vt["all"])
    return {"points": pts, "now": now}


def _since(c):
    ids = ui_exposure._latest_scans(c, None)
    groups = {k: {"n": 0, "kinds": list(v)} for k, v in ui_exposure._CHANGE_GROUPS.items()}
    out = {"scan_ids": ids, "total": 0, "groups": groups, "last_scan": None, "previous_finished_at": None}
    if not ids:
        return out
    qm = ",".join("?" * len(ids))
    known = {k: g for g, ks in ui_exposure._CHANGE_GROUPS.items() for k in ks}
    late, lp = after_first_scan(f"c.scan_id IN ({qm})", ids)
    for kind, n in c.execute(f"SELECT kind, COUNT(*) FROM changes c WHERE scan_id IN ({qm}) AND {late} GROUP BY kind", [*ids, *lp]):
        g = known.get(kind)
        if g:
            groups[g]["n"] += n
        out["total"] += n
    r = c.execute(f"""SELECT s.id, s.status, s.started_at, s.finished_at, s.scope, t.label target_label FROM scans s
                      LEFT JOIN targets t ON t.id=s.target_id WHERE s.id IN ({qm})
                      ORDER BY s.finished_at DESC, s.id DESC LIMIT 1""", ids).fetchone()
    out["last_scan"] = dict(r) if r else None
    out["previous_finished_at"] = c.execute(
        f"SELECT MAX(finished_at) FROM scans WHERE {ui_exposure._ENDED} AND id NOT IN ({qm})", ids).fetchone()[0]
    return out


def _inventory(c, certs_total):
    cloud_sql = " OR ".join(["LOWER(COALESCE(org,'') || ' ' || COALESCE(asn_holder,'')) LIKE ?"] * len(_CLOUD_WORDS))
    h = c.execute(f"SELECT COUNT(*), SUM(CASE WHEN {cloud_sql} THEN 1 ELSE 0 END) FROM hosts WHERE up=1",
                  [f"%{w}%" for w in _CLOUD_WORDS]).fetchone()
    names = {str(r[0]).lower() for r in c.execute(
        "SELECT value FROM identities UNION SELECT account FROM leaked_creds") if r[0]}
    priv = sum(1 for n in names if n.split("@")[0] in _PRIV_LOCAL)
    one = lambda sql: _int(c.execute(sql).fetchone()[0])   # noqa: E731
    return {
        "hosts": _int(h[0]), "cloud": _int(h[1]), "on_prem": _int(h[0]) - _int(h[1]),
        "services": one("SELECT COUNT(*) FROM ports WHERE state='open'"),
        "web": one("SELECT COUNT(*) FROM web"),
        "certificates": certs_total,
        "domains": one("SELECT COUNT(DISTINCT value) FROM targets WHERE kind IN ('domain','host')"),
        "subdomains": one("SELECT COUNT(*) FROM subdomains"),
        "identities": len(names), "privileged_identities": priv,
        "seeds": one("SELECT COUNT(*) FROM targets WHERE enabled=1"),
    }


def _seeds(c, kind="active"):
    seeds = [dict(r) for r in c.execute("""SELECT id, label, kind, value, enabled, last_scan_at, COALESCE(NULLIF(surface,''),'external') surface
                                           FROM targets ORDER BY id""")]
    # a seed's hosts are those the lists show for it (db.seed_host_sql: found first by it, or inside its range / domain),
    # so each number equals the list it links to
    up = {r[0] for r in c.execute("SELECT ip FROM hosts WHERE up=1")}
    pc = dict(c.execute("SELECT ip, COUNT(*) FROM ports WHERE state='open' GROUP BY ip").fetchall())
    vkv = vulnview.sql(kind, "v")
    cols = ("findings", "critical", "high", "kev", "critical_passive", "kev_passive", "findings_active", "findings_passive", "findings_all")
    pasv = vulnview.sql("passive", "v")
    vc = {r[0]: r[1:] for r in c.execute(f"""SELECT v.ip, SUM(CASE WHEN {vkv} THEN 1 ELSE 0 END),
                                                    SUM(CASE WHEN {vkv} AND v.severity='critical' THEN 1 ELSE 0 END),
                                                    SUM(CASE WHEN {vkv} AND v.severity='high' THEN 1 ELSE 0 END),
                                                    SUM(CASE WHEN {vkv} AND v.kev=1 THEN 1 ELSE 0 END),
                                                    SUM(CASE WHEN {pasv} AND v.severity='critical' THEN 1 ELSE 0 END),
                                                    SUM(CASE WHEN {pasv} AND v.kev=1 THEN 1 ELSE 0 END),
                                                    {vulnview.count_cols('v', 'findings')}
                                             FROM vulns v WHERE {vulnview.open_sql('v')} GROUP BY v.ip""")}
    for s in seeds:
        msql, mprm = db.seed_host_sql(s["id"], "h")
        ips = [r[0] for r in c.execute(f"SELECT h.ip FROM hosts h WHERE {msql}", mprm)]
        s.update(hosts=sum(1 for ip in ips if ip in up), services=sum(pc.get(ip, 0) for ip in ips))
        rows = [vc[ip] for ip in ips if ip in vc]
        s.update({k: sum(_int(r[i]) for r in rows) for i, k in enumerate(cols)})
    seeds.sort(key=lambda s: (-s["critical"], -s["findings"], -s["hosts"], s["id"]))
    return seeds


def _attention(c, limit=3):
    """{"active" | "passive": {"kev": [finding], "critical": [finding], "critical_kev": n}}: the worst findings behind the
    KEV and critical counts of vulnview.split, so the Overview can name them. Same rows as the lists they link to."""
    out = {}
    for side in ("active", "passive"):
        where = vulnview.sql(side, "v")
        out[side] = {"critical_kev": _int(c.execute(
            f"SELECT COUNT(*) FROM vulns v WHERE {where} AND v.severity='critical' AND v.kev=1").fetchone()[0])}
        for key, cond in (("kev", "v.kev=1"), ("critical", "v.severity='critical'")):
            out[side][key] = [dict(r) for r in c.execute(
                f"""SELECT v.id, v.vuln_id, v.name, v.ip, v.port, v.severity, h.hostname FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip
                    WHERE {where} AND {cond}
                    ORDER BY COALESCE(v.kev,0) DESC, COALESCE(v.cvss,0) DESC, COALESCE(v.epss,0) DESC, v.id LIMIT ?""", (limit,))]
    return out


# ------------------------------------------------------------------ executive tiles: new this week, exposure, assets
def _week(c, days=7):
    """New in the last `days` days. Hosts and services are rows of the Changes page (what a host's first scan found is not
    new: after_first_scan); findings are the Vulnerabilities page's own `new` rows first seen in the window, confirmed and
    passive apart."""
    cut = db.iso(db.now() - timedelta(days=days))
    G = ui_exposure._CHANGE_GROUPS

    def changes(kinds):
        qm = ",".join("?" * len(kinds))
        late, lp = after_first_scan(f"c.at>=? AND c.kind IN ({qm})", [cut, *kinds])
        return _int(c.execute(f"SELECT COUNT(*) FROM changes c WHERE c.at>=? AND c.kind IN ({qm}) AND {late}",
                              [cut, *kinds, *lp]).fetchone()[0])

    def findings(kind):
        r = c.execute(f"""SELECT COUNT(*), SUM(v.severity='critical'), SUM(v.severity='high'), SUM(v.kev=1)
                          FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip
                          WHERE {vulnview.sql(kind, 'v')} AND v.first_seen>=? AND {firstscan.new_sql('v')}""", (cut,)).fetchone()
        return {"total": _int(r[0]), "critical": _int(r[1]), "high": _int(r[2]), "kev": _int(r[3]),
                "href": _q("vulns", new=1, first_days=days, evidence=kind, status=vulnview.OPEN_STATUS_PARAM)}

    out = {"days": days}
    for key, kinds in (("new_hosts", ("new_host",)), ("new_services", G["new_ports"]), ("fixed_findings", G["fixed_findings"])):
        out[key] = {"n": changes(kinds), "href": _q("changes", days=days, kind="|".join(kinds), after_first=1)}
    out["closed_ports"] = {"n": changes(G["closed_ports"]), "href": _q("changes", days=days, kind="|".join(G["closed_ports"]), after_first=1)}
    out["all"] = _q("changes", days=days, after_first=1)
    out["findings"] = findings("active")
    out["findings_passive"] = findings("passive")

    # the rows behind the numbers, worst first, so the Overview can name what is new
    kinds = G["new_ports"]
    late, lp = after_first_scan(f"c.at>=? AND c.kind IN ({','.join('?' * len(kinds))})", [cut, *kinds])
    out["ports"] = [dict(r) for r in c.execute(
        f"""SELECT c.ip, c.port, MAX(c.at) at, h.hostname, p.proto, p.service, p.state, COALESCE(p.risk,0) risk
            FROM changes c LEFT JOIN hosts h ON h.ip=c.ip LEFT JOIN ports p ON p.ip=c.ip AND p.port=c.port
            WHERE c.at>=? AND c.kind IN ({','.join('?' * len(kinds))}) AND {late}
            GROUP BY c.ip, c.port ORDER BY risk DESC, at DESC LIMIT 4""", [cut, *kinds, *lp])]

    def newest(kind, limit):
        return [dict(r, evidence=kind) for r in c.execute(
            f"""SELECT v.id, v.vuln_id, v.name, v.ip, v.port, v.severity, COALESCE(v.kev,0) kev, v.first_seen at, h.hostname
                FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip
                WHERE {vulnview.sql(kind, 'v')} AND v.first_seen>=? AND {firstscan.new_sql('v')}
                ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                         COALESCE(v.kev,0) DESC, COALESCE(v.cvss,0) DESC, v.first_seen DESC, v.id LIMIT ?""", (cut, limit))]
    # confirmed ones lead; a passive one fills the room that is left
    mine = newest("active", 4)
    out["vulns"] = mine + (newest("passive", 4 - len(mine)) if len(mine) < 4 else [])
    return out


def _exposure(c):
    """Live hosts and how many of them are exposed: a confirmed critical finding or a high-risk service open (risk >= 80),
    the Hosts list's own `critical=1` filter. Passive claims never make a host exposed: hosts whose critical findings
    are only claims are counted apart (passive_only)."""
    act, pas = vulnview.sql("active", "v"), vulnview.sql("passive", "v")
    r = c.execute(f"""SELECT COUNT(*) live,
                             SUM(COALESCE(vv.crit,0)>0 OR COALESCE(pp.risky,0)>0) exposed,
                             SUM(COALESCE(vv.crit,0)>0) critical, SUM(COALESCE(vv.kev,0)>0) kev,
                             SUM(COALESCE(vv.high,0)>0) high, SUM(COALESCE(pp.risky,0)>0) risky,
                             SUM(COALESCE(vv.n,0)>0) with_findings,
                             SUM(COALESCE(vv.pcrit,0)>0 AND COALESCE(vv.crit,0)=0 AND COALESCE(pp.risky,0)=0) passive_only
                      FROM hosts h
                      LEFT JOIN (SELECT v.ip,
                                        SUM(CASE WHEN {act} THEN 1 ELSE 0 END) n,
                                        SUM(CASE WHEN {act} AND v.severity='critical' THEN 1 ELSE 0 END) crit,
                                        SUM(CASE WHEN {act} AND v.severity='high' THEN 1 ELSE 0 END) high,
                                        SUM(CASE WHEN {act} AND v.kev=1 THEN 1 ELSE 0 END) kev,
                                        SUM(CASE WHEN {pas} AND v.severity='critical' THEN 1 ELSE 0 END) pcrit
                                 FROM vulns v WHERE {vulnview.open_sql('v')} GROUP BY v.ip) vv ON vv.ip=h.ip
                      LEFT JOIN (SELECT ip, COUNT(*) risky FROM ports WHERE state='open' AND risk>=80 GROUP BY ip) pp ON pp.ip=h.ip
                      WHERE h.up=1""").fetchone()
    keys = ("live", "exposed", "critical", "kev", "high", "risky", "with_findings", "passive_only")
    out = {k: _int(r[i]) for i, k in enumerate(keys)}
    out["href"] = _q("qips", critical=1)
    return out


def _top_assets(c, limit=6):
    """Live hosts with confirmed open findings, most critical / known-exploited / high first: counts only, no score."""
    act = vulnview.sql("active", "v")
    rows = [dict(r) for r in c.execute(
        f"""SELECT v.ip, h.hostname, COALESCE(NULLIF(h.org,''), NULLIF(h.asn_holder,''), '') network, h.target_id,
                   COUNT(*) findings, SUM(v.severity='critical') critical, SUM(v.severity='high') high,
                   SUM(v.severity='medium') medium, SUM(v.kev=1) kev
            FROM vulns v JOIN hosts h ON h.ip=v.ip AND h.up=1 WHERE {act}
            GROUP BY v.ip ORDER BY critical DESC, kev DESC, high DESC, findings DESC, h.ip_num, v.ip LIMIT ?""", (limit,))]
    if not rows:
        return []
    ips = [r["ip"] for r in rows]
    qm = ",".join("?" * len(ips))
    svc = {r[0]: (r[1], r[2]) for r in c.execute(
        f"SELECT ip, COUNT(*), SUM(risk>=80) FROM ports WHERE state='open' AND ip IN ({qm}) GROUP BY ip", ips)}
    pas = dict(c.execute(f"SELECT v.ip, COUNT(*) FROM vulns v WHERE {vulnview.sql('passive', 'v')} AND v.ip IN ({qm}) GROUP BY v.ip",
                         ips).fetchall())
    for r in rows:
        for k in ("findings", "critical", "high", "medium", "kev"):
            r[k] = _int(r[k])
        s = svc.get(r["ip"], (0, 0))
        r.update(services=_int(s[0]), risky_services=_int(s[1]), passive=_int(pas.get(r["ip"])))
    return rows


_FINDING_CHANGES = ("new_vuln", "vuln_confirmed", "vuln_reopened", "vuln_fixed")


def _recent(c, limit=8, window=400):
    """The latest `limit` changes (newest first), the port / finding sightings of a host's first scan left out. Only the
    newest `window` rows are looked at, so the call stays cheap on a long log. A finding change carries `evidence`:
    active | passive for what the finding is today (a new_vuln row may come from a passive database)."""
    ids = [r[0] for r in c.execute("SELECT id FROM changes ORDER BY id DESC LIMIT ?", (window,))]
    if not ids:
        return []
    js = json.dumps(ids)
    late, lp = after_first_scan("c.id IN (SELECT value FROM json_each(?))", [js])
    rows = [dict(r) for r in c.execute(
        f"""SELECT c.id, c.at, c.ip, c.port, c.kind, c.severity, c.detail, c.scan_id, h.hostname FROM changes c
            LEFT JOIN hosts h ON h.ip=c.ip WHERE c.id IN (SELECT value FROM json_each(?)) AND {late}
            ORDER BY c.at DESC, c.id DESC LIMIT ?""", [js, *lp, limit])]
    known = {k: g for g, ks in ui_exposure._CHANGE_GROUPS.items() for k in ks}
    known["vuln_confirmed"] = "new_findings"
    for r in rows:
        r["group"] = known.get(r["kind"], "other")
        r["evidence"] = None
        if r["kind"] in _FINDING_CHANGES and r["ip"]:
            vid = str(r["detail"] or "").split(":", 1)[0].split(" ", 1)[0].strip()
            v = c.execute("""SELECT source, confidence FROM vulns WHERE ip=? AND COALESCE(port,-1)=COALESCE(?,-1) AND vuln_id=?
                             LIMIT 1""", (r["ip"], r["port"], vid)).fetchone() if vid else None
            if v:
                r["evidence"] = vulnview.row_kind(dict(v))
    return rows


def _coverage(c):
    """How far discovery reaches: seeds (enabled, never scanned, not scanned for 7 days), scans ended in the last 7 days,
    the last ended scan and the scans running now."""
    cut = db.iso(db.now() - timedelta(days=7))
    t = c.execute("""SELECT COUNT(*), SUM(enabled=1), SUM(enabled=1 AND COALESCE(last_scan_at,'')=''),
                            SUM(enabled=1 AND COALESCE(last_scan_at,'')<>'' AND last_scan_at<?) FROM targets""", (cut,)).fetchone()
    last = c.execute(f"""SELECT s.id, s.finished_at, s.status, t.label target_label FROM scans s LEFT JOIN targets t ON t.id=s.target_id
                         WHERE {ui_exposure._ended('s.')} ORDER BY s.finished_at DESC, s.id DESC LIMIT 1""").fetchone()
    return {
        "seeds": _int(t[0]), "seeds_enabled": _int(t[1]), "seeds_never_scanned": _int(t[2]), "seeds_stale": _int(t[3]),
        "scans_7d": _int(c.execute(f"SELECT COUNT(*) FROM scans WHERE {ui_exposure._ENDED} AND finished_at>=?", (cut,)).fetchone()[0]),
        "running": _int(c.execute("SELECT COUNT(*) FROM scans WHERE status IN ('running','queued','pending')").fetchone()[0]),
        "last_scan": dict(last) if last else None,
    }


def build(kind="active"):
    c = db.get_conn()
    insights, certs = _insights(c, kind)
    vt = vulnview.totals()
    return {
        "generated_at": db.iso(),
        "evidence_kind": kind, "findings_active": vt["active"], "findings_all": vt["all"],
        "insights": insights,
        "certs": certs,
        "findings": vulnview.split(),
        "attention": _attention(c),
        "trend": _trend(c, kind=kind),
        "since": _since(c),
        "inventory": _inventory(c, certs["total"]),
        "seeds": _seeds(c, kind),
        "week": _week(c),
        "exposure": _exposure(c),
        "top_assets": _top_assets(c),
        "recent": _recent(c),
        "coverage": _coverage(c),
    }


@router.get("/api/easm/overview/insights")
def overview_insights(request: Request):
    return build(vulnview.kind(dict(request.query_params)))

