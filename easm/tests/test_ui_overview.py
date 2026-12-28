"""Overview insights API (easm/ui_overview.py), the evidence roll-up behind the Overview's "Source" strip, and the
/changes deep-link filters the Overview's numbers link to. Throw-away SQLite only.
Run:  python -m pytest -q easm/tests/test_ui_overview.py"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import auth, db

PW = "correct-horse-battery"
_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-overview-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG_DB
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _fresh_db():
    _close()
    db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
    db._FERNET["checked"] = False
    db.init_db()


def _ago(days=0, hours=0):
    return db.iso(db.now() - timedelta(days=days, hours=hours))


def _tls(days, **kw):
    t = {"subject": "CN=x.example", "issuer": "Demo CA", "serial": f"s{days}{kw.get('serial', '')}",
         "expires": db.iso(db.now() + timedelta(days=days, hours=12)), "protocols": ["TLSv1.2"]}
    t.update(kw)
    return json.dumps(t)


def _seed():
    """Two seeds, three ended scans (#1 four days ago, #2 two days ago, #3 an hour ago) and a running #4.
    Hosts: .1 (since 10 d, telnet + https with an expired cert + RDP), .2 (since 3 d, MySQL + https expiring in 10 d
    on TLS 1.0 + a login page), .3 (cloud, since 1 h), .4 (down since 3 d; was up at scan #1)."""
    c = db.get_conn()
    x = c.execute
    x("INSERT INTO targets(id,label,kind,value,enabled,last_scan_id) VALUES (1,'Core','cidr','10.0.0.0/29',1,3)")
    x("INSERT INTO targets(id,label,kind,value,enabled,last_scan_id) VALUES (2,'Web','domain','demo.example',1,2)")
    for sid, tid, st, start, end in ((1, 1, "ok", _ago(4, 1), _ago(4)), (2, 2, "ok", _ago(2, 1), _ago(2)),
                                     (3, 1, "ok", _ago(0, 2), _ago(0, 1)), (4, 1, "running", _ago(0, 0), None)):
        x("INSERT INTO scans(id,target_id,status,started_at,finished_at,scope,ips_up,ports_found,vulns_found) VALUES (?,?,?,?,?,?,?,?,?)",
          (sid, tid, st, start, end, "10.0.0.0/29", 3, 5, 2))
    hosts = [("10.0.0.1", 1, 1, _ago(10), _ago(0), "Demo Telco", ""), ("10.0.0.2", 1, 1, _ago(3), _ago(0), "Demo Telco", ""),
             ("10.0.0.3", 2, 1, _ago(0, 0.5), _ago(0), "", "AMAZON-02"), ("10.0.0.4", 1, 0, _ago(10), _ago(3), "", "")]
    for i, (ip, tid, up, first, last, org, holder) in enumerate(hosts, 1):
        x("INSERT INTO hosts(ip,ip_num,target_id,up,first_seen,last_seen,org,asn_holder) VALUES (?,?,?,?,?,?,?,?)",
          (ip, 167772160 + i, tid, up, first, last, org, holder))
    ports = [("10.0.0.1", 23, "telnet", "open", None, "masscan+nmap", _ago(10), _ago(0)),
             ("10.0.0.1", 443, "https", "open", _tls(-5), "masscan+nmap", _ago(10), _ago(0)),
             ("10.0.0.1", 3389, "ms-wbt-server", "open", None, "nmap", _ago(3), _ago(0)),
             ("10.0.0.2", 3306, "mysql", "open", None, None, _ago(3), _ago(0)),                       # no engine recorded
             ("10.0.0.2", 443, "https", "open", _tls(10, protocols=["TLSv1.0", "TLSv1.2"]), "nmap", _ago(3), _ago(0)),
             ("10.0.0.3", 80, "http", "claimed", None, "internetdb", _ago(0, 0.5), _ago(0)),         # passive claim
             ("10.0.0.4", 22, "ssh", "closed", None, "nmap", _ago(10), _ago(3, -0.5))]               # closed after scan #1
    for ip, port, svc, st, tls, src, first, last in ports:
        x("INSERT INTO ports(ip,port,proto,service,state,tls,source,risk,first_seen,last_seen) VALUES (?,?,'tcp',?,?,?,?,10,?,?)",
          (ip, port, svc, st, tls, src, first, last))
    x("INSERT INTO web(ip,port,scheme,url,status,title,source) VALUES ('10.0.0.2',443,'https','https://10.0.0.2/',200,'Router Login','curl')")
    x("INSERT INTO web(ip,port,scheme,url,status,title,source) VALUES ('10.0.0.1',80,'http','http://10.0.0.1/',200,'Welcome','curl')")
    vulns = [("10.0.0.1", 23, "CVE-1", "critical", "open", 1, _ago(10), _ago(0)),
             ("10.0.0.1", 443, "CVE-1", "critical", "open", 1, _ago(3), _ago(0)),
             ("10.0.0.2", 3306, "CVE-2", "critical", "open", 0, _ago(3), _ago(0)),
             ("10.0.0.2", 443, "CVE-3", "medium", "fixed", 1, _ago(10), _ago(1)),     # fixed a day ago: open at #1, #2
             ("10.0.0.1", 23, "telco-exposure-ss7", "critical", "open", 0, _ago(10), _ago(0))]
    for ip, port, vid, sev, st, kev, first, last in vulns:
        x("INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,'nmap',?,?)",
          (ip, port, vid, vid, sev, st, kev, first, last))
    for sid, kind in ((1, "new_host"), (3, "new_port"), (3, "port_open"), (3, "closed_port"), (3, "new_vuln"),
                      (2, "vuln_fixed"), (2, "cert_change"), (4, "new_port")):
        x("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES (?,?,?,?,'medium',?,?)",
          (_ago(0), "10.0.0.1", 23, kind, kind + " on 10.0.0.1", sid))
    x("INSERT INTO subdomains(target_id,host,ips,source) VALUES (2,'www.demo.example','[]','crtsh')")
    x("INSERT INTO subdomains(target_id,host,ips,source) VALUES (2,'vpn.demo.example','[]','crtsh')")
    x("INSERT INTO identities(target_id,value,type,source) VALUES (2,'admin@demo.example','email','theharvester')")
    x("INSERT INTO identities(target_id,value,type,source) VALUES (2,'j.doe@demo.example','email','theharvester')")
    x("INSERT INTO leaked_creds(account,domain,source) VALUES ('ADMIN@demo.example','demo.example','breach')")   # same person
    c.commit()


class OverviewInsightsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls.TestClient = TestClient
        cls.server = server

    def setUp(self):
        _fresh_db()
        auth.reset_rate_limits()
        self._env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "", "EASM_COOKIE_SECURE": "auto"})
        self._env.start()
        auth.create_user("viewer1", PW, "viewer", must_change=False)
        self.server._OV_CACHE.update(at=0, data=None)

    def tearDown(self):
        self._env.stop()

    def login(self):
        c = self.TestClient(self.server.app)
        r = c.post("/api/easm/auth/login", json={"username": "viewer1", "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def get(self, path):
        r = self.login().get("/api/easm" + path)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    # ------------------------------------------------------------------ insights endpoint
    def test_needs_sign_in(self):
        self.assertEqual(self.TestClient(self.server.app).get("/api/easm/overview/insights").status_code, 401)

    def test_empty_console(self):
        d = self.get("/overview/insights")
        self.assertEqual(d["insights"], [])
        self.assertEqual(d["trend"]["points"], [])
        self.assertEqual(d["trend"]["now"], {"hosts": 0, "ports": 0, "findings": 0, "findings_active": 0, "findings_all": 0})
        self.assertIsNone(d["since"]["last_scan"])
        self.assertEqual(d["since"]["total"], 0)
        self.assertEqual(d["inventory"]["hosts"], 0)
        self.assertEqual(d["seeds"], [])
        # the executive tiles: zeros and empty lists, never an error, on a new console
        W = d["week"]
        self.assertEqual((W["new_hosts"]["n"], W["new_services"]["n"], W["fixed_findings"]["n"], W["findings"]["total"],
                          W["findings_passive"]["total"]), (0, 0, 0, 0, 0))
        self.assertEqual(d["exposure"], {"live": 0, "exposed": 0, "critical": 0, "kev": 0, "high": 0, "risky": 0,
                                         "with_findings": 0, "passive_only": 0, "href": "#qips?critical=1"})
        self.assertEqual((d["top_assets"], d["recent"]), ([], []))
        self.assertEqual(d["coverage"], {"seeds": 0, "seeds_enabled": 0, "seeds_never_scanned": 0, "seeds_stale": 0,
                                         "scans_7d": 0, "running": 0, "last_scan": None})

    def test_insights_counts_and_links(self):
        _seed()
        ins = {r["key"]: r for r in self.get("/overview/insights")["insights"]}
        # KEV: open, non-telco rows only (the fixed CVE-3 and the telco roll-up are left out)
        self.assertEqual((ins["kev"]["count"], ins["kev"]["assets"]), (2, 1))
        self.assertEqual(ins["kev"]["href"], "#vulns?kev=1&evidence=active&status=open|in-progress")   # active by default (easm/vulnview.py)
        self.assertIn("1 CVE on", ins["kev"]["detail"])
        self.assertEqual((ins["critical"]["count"], ins["critical"]["assets"]), (3, 2))
        self.assertEqual(ins["critical"]["href"], "#vulns?severity=critical&evidence=active&status=open|in-progress")
        # risky services: link names only the ports that are actually open
        self.assertEqual((ins["svc-telnet"]["count"], ins["svc-telnet"]["href"]), (1, "#qservices?port=23"))
        self.assertEqual((ins["svc-remote"]["count"], ins["svc-remote"]["href"]), (1, "#qservices?port=3389"))
        self.assertEqual((ins["svc-db"]["count"], ins["svc-db"]["href"]), (1, "#qservices?port=3306"))
        self.assertNotIn("svc-cache", ins)                       # nothing open: no row
        # certificates come from the Certificates page's own loader
        self.assertEqual((ins["cert-expired"]["count"], ins["cert-expired"]["href"]), (1, "#certificates?bucket=expired"))
        self.assertEqual((ins["cert-soon"]["count"], ins["cert-soon"]["href"]), (1, "#certificates?bucket=soon"))
        self.assertEqual((ins["cert-weak"]["count"], ins["cert-weak"]["href"]), (1, "#certificates?weak=1"))
        self.assertEqual((ins["web-panels"]["count"], ins["web-panels"]["href"]), (1, "#webexposure?panel=1"))
        self.assertEqual((ins["web-cleartext"]["count"], ins["web-cleartext"]["href"]), (1, "#webexposure?cleartext=1"))
        # ordered by severity, KEV first among the criticals
        order = [r["severity"] for r in self.get("/overview/insights")["insights"]]
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        self.assertEqual(order, sorted(order, key=rank.get))
        self.assertEqual(self.get("/overview/insights")["insights"][0]["key"], "kev")

    def test_insight_counts_match_list_endpoints(self):
        _seed()
        c = self.login()
        ins = {r["key"]: r for r in c.get("/api/easm/overview/insights").json()["insights"]}
        certs = c.get("/api/easm/certificates?bucket=expired").json()
        self.assertEqual(certs["total"], ins["cert-expired"]["count"])
        web = c.get("/api/easm/web/exposure?panel=1").json()
        self.assertEqual(web["total"], ins["web-panels"]["count"])
        svc = c.get("/api/easm/explore/services?port=23&facets=0").json()
        self.assertEqual(svc["total"], ins["svc-telnet"]["count"])

    def test_trend_rebuilt_per_scan(self):
        _seed()
        T = self.get("/overview/insights")["trend"]
        pts = T["points"]
        self.assertEqual([p["id"] for p in pts], [1, 2, 3])      # ended scans, oldest first; the running #4 is left out
        # scan #1 (4 days ago): .1 and .4 existed (.4 still up then); .2 and .3 not yet
        self.assertEqual((pts[0]["hosts"], pts[0]["ports"], pts[0]["findings"]), (2, 3, 2))   # CVE-1 on .1:23 + the since-fixed CVE-3
        # scan #3 (an hour ago): .4 is down, .3 not yet seen; the fixed CVE-3 was last seen a day ago
        self.assertEqual((pts[2]["hosts"], pts[2]["ports"], pts[2]["findings"]), (2, 5, 3))
        self.assertEqual(T["now"], {"hosts": 3, "ports": 5, "findings": 3, "findings_active": 3, "findings_all": 3})
        self.assertEqual(pts[0]["target_label"], "Core")

    def test_since_last_scan(self):
        _seed()
        s = self.get("/overview/insights")["since"]
        self.assertEqual(s["scan_ids"], [2, 3])                  # each seed's latest ended scan
        G = s["groups"]
        self.assertEqual(G["new_ports"]["n"], 2)                 # new_port + port_open, the running #4 not yet
        self.assertEqual(G["new_ports"]["kinds"], ["new_port", "port_open"])
        self.assertEqual((G["closed_ports"]["n"], G["new_findings"]["n"], G["fixed_findings"]["n"], G["cert_changes"]["n"]), (1, 1, 1, 1))
        self.assertEqual(G["new_hosts"]["n"], 0)                 # scan #1's new host is older
        self.assertEqual(s["total"], 6)
        self.assertEqual(s["last_scan"]["id"], 3)

    def test_what_changed_names_the_new_ports_and_vulnerabilities(self):
        _seed()
        c = db.get_conn()
        c.execute("UPDATE changes SET at=? WHERE kind='port_open'", (_ago(9),))                 # outside the week
        c.execute("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES (?,'10.0.0.1',3389,'new_port','high','x',3)", (_ago(0),))
        for vid, src, sev in (("CVE-7", "nuclei", "low"), ("CVE-8", "internetdb", "critical")):
            c.execute("INSERT INTO vulns(ip,port,vuln_id,name,severity,status,source,confidence,first_seen,last_seen) VALUES"
                      " ('10.0.0.1',443,?,?,?,'open',?,?,?,?)", (vid, vid, sev, src, "passive" if src == "internetdb" else "confirmed", _ago(0), _ago(0)))
        c.commit()
        w = self.get("/overview/insights")["week"]
        self.assertEqual({(x["ip"], x["port"], x["service"], x["state"]) for x in w["ports"]},
                         {("10.0.0.1", 23, "telnet", "open"), ("10.0.0.1", 3389, "ms-wbt-server", "open")})
        new = [(x["vuln_id"], x["evidence"]) for x in w["vulns"]]
        self.assertIn(("CVE-7", "active"), new)
        self.assertEqual(new[-1], ("CVE-8", "passive"))          # confirmed first, however severe the passive one is
        self.assertEqual(w["findings_passive"]["total"], 1)
        self.assertEqual(len(w["vulns"]), min(4, w["findings"]["total"] + 1))
        self.assertIn("after_first=1", w["all"])
        self.assertEqual(w["closed_ports"]["n"], 1)

    def test_inventory_and_seeds(self):
        _seed()
        d = self.get("/overview/insights")
        inv = d["inventory"]
        self.assertEqual((inv["hosts"], inv["cloud"], inv["on_prem"]), (3, 1, 2))
        self.assertEqual((inv["services"], inv["web"], inv["certificates"]), (5, 2, 2))
        self.assertEqual((inv["domains"], inv["subdomains"]), (1, 2))
        self.assertEqual((inv["identities"], inv["privileged_identities"]), (2, 1))   # admin@ counted once
        seeds = {s["id"]: s for s in d["seeds"]}
        self.assertEqual((seeds[1]["hosts"], seeds[1]["services"], seeds[1]["findings"], seeds[1]["critical"], seeds[1]["kev"]),
                         (3, 5, 3, 3, 2))      # .3 lies in the seed's range though seed 2 found it first, as #qips?target=1 lists it
        self.assertEqual(seeds[2]["hosts"], 1)

    # ------------------------------------------------------------------ confirmed and passive side by side
    def test_confirmed_and_passive_equal_the_lists_they_link_to(self):
        """Every number of the split equals the Vulnerabilities list with the parameters its link sends."""
        _seed()
        x = db.get_conn().execute
        n = 0
        for src, conf in (("internetdb", ""), ("nuclei", "confirmed"), ("", "")):
            for st in ("open", "open", "in-progress", "accepted", "fixed"):
                for sev, kev, epss in (("critical", 1, .9), ("high", 0, .7), ("low", 0, .01), ("unknown", 0, None)):
                    n += 1
                    x("INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,epss,source,confidence,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                      (f"10.0.0.{n % 3 + 1}", 443, f"CVE-2024-{n:04}", "n", sev, st, kev, epss, src, conf, _ago(1), _ago(0)))
        db.get_conn().commit()
        c = self.login()
        tot = lambda **p: c.get("/api/easm/explore/findings", params=dict(p, status="open|in-progress", facets=0)).json()["total"]   # noqa: E731
        d = c.get("/api/easm/overview/insights").json()
        F = d["findings"]
        self.assertEqual((F["active"]["total"], F["passive"]["total"]), (15, 24))
        for side in ("active", "passive"):
            f = F[side]
            self.assertEqual(f["total"], tot(evidence=side))
            self.assertEqual(f["total"], sum(f[k] for k in ("critical", "high", "medium", "low", "info")))
            for sev in ("critical", "high", "medium", "low"):
                self.assertEqual(f[sev], tot(evidence=side, severity=sev), (side, sev))
            self.assertEqual(f["info"], tot(evidence=side, severity="info|unknown"))
            self.assertEqual(f["kev"], tot(evidence=side, kev=1))
            self.assertEqual(f["likely"], tot(evidence=side, exploit="likely"))
        self.assertEqual(F["active"]["total"] + F["passive"]["total"], tot(evidence="all"))    # nothing in both, nothing lost
        for s in d["seeds"]:
            self.assertEqual(s["findings"], tot(evidence="active", target=s["id"]))
            self.assertEqual(s["critical"], tot(evidence="active", target=s["id"], severity="critical"))
            self.assertEqual(s["findings_passive"], tot(evidence="passive", target=s["id"]))
            self.assertEqual(s["critical_passive"], tot(evidence="passive", target=s["id"], severity="critical"))
            self.assertEqual(s["kev_passive"], tot(evidence="passive", target=s["id"], kev=1))
        # the findings named under Priority Actions are rows of the same lists
        ids = lambda **p: {r["id"] for r in c.get("/api/easm/explore/findings", params=dict(p, status="open|in-progress", facets=0, size=100)).json()["rows"]}   # noqa: E731
        for side in ("active", "passive"):
            A = d["attention"][side]
            for key, p in (("kev", {"kev": 1}), ("critical", {"severity": "critical"})):
                self.assertEqual(len(A[key]), min(3, F[side][key]), (side, key))
                self.assertLessEqual({r["id"] for r in A[key]}, ids(evidence=side, **p))
            self.assertEqual(A["critical_kev"], tot(evidence=side, severity="critical", kev=1))
        for r in d["insights"]:
            if r["key"] in ("kev", "critical"):
                p = dict(kv.split("=") for kv in r["href"].split("?")[1].split("&"))
                self.assertEqual(r["count"], c.get("/api/easm/explore/findings", params=dict(p, facets=0)).json()["total"])

    def test_one_passive_kev_is_named_and_kept_apart(self):
        """A known-exploited CVE only a database reports is named with its asset under passive, never under confirmed."""
        c = db.get_conn()
        c.execute("INSERT INTO hosts(ip,ip_num,up,hostname) VALUES ('192.0.2.42',1,1,'host.example.net')")
        c.execute("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source)
                     VALUES ('192.0.2.42',443,'CVE-2021-41773','Path traversal','critical','open',1,'internetdb')""")
        c.commit()
        A = self.get("/overview/insights")["attention"]
        self.assertEqual(A["active"], {"kev": [], "critical": [], "critical_kev": 0})
        self.assertEqual(A["passive"]["critical_kev"], 1)
        r = A["passive"]["kev"][0]
        self.assertEqual((r["vuln_id"], r["name"], r["ip"], r["port"], r["hostname"]),
                         ("CVE-2021-41773", "Path traversal", "192.0.2.42", 443, "host.example.net"))

    # ------------------------------------------------------------------ executive tiles (week, exposure, assets, recent, coverage)
    def test_exposure_counts_confirmed_only_and_matches_hosts_list(self):
        _seed()
        c = self.login()
        hosts = lambda **p: c.get("/api/easm/explore/hosts", params=dict(p, facets=0)).json()["total"]   # noqa: E731
        E = c.get("/api/easm/overview/insights").json()["exposure"]
        # .1 and .2 carry confirmed criticals (.1's also KEV); .3 is live with nothing confirmed; .4 is down
        self.assertEqual({k: E[k] for k in ("live", "exposed", "critical", "kev", "high", "risky", "with_findings", "passive_only")},
                         {"live": 3, "exposed": 2, "critical": 2, "kev": 1, "high": 0, "risky": 0, "with_findings": 2, "passive_only": 0})
        self.assertEqual(E["exposed"], hosts(critical=1))
        self.assertEqual(E["live"], hosts())
        # a critical claim only a database makes: never exposure, counted apart
        x = db.get_conn().execute
        x("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
             VALUES ('10.0.0.3',80,'CVE-2021-41773','Path traversal','critical','open',1,'internetdb',?,?)""", (_ago(1), _ago(0)))
        db.get_conn().commit()
        E = c.get("/api/easm/overview/insights").json()["exposure"]
        self.assertEqual((E["exposed"], E["critical"], E["kev"], E["passive_only"]), (2, 2, 1, 1))
        self.assertEqual(E["exposed"], hosts(critical=1))
        # a high-risk service open on .3 makes it exposed (and no longer passive-only)
        x("INSERT INTO ports(ip,port,proto,service,state,source,risk,first_seen,last_seen) VALUES ('10.0.0.3',6379,'tcp','redis','open','nmap',90,?,?)",
          (_ago(1), _ago(0)))
        db.get_conn().commit()
        E = c.get("/api/easm/overview/insights").json()["exposure"]
        self.assertEqual((E["exposed"], E["risky"], E["passive_only"]), (3, 1, 0))
        self.assertEqual(E["exposed"], hosts(critical=1))

    def test_top_assets_are_confirmed_counts_without_a_score(self):
        _seed()
        x = db.get_conn().execute
        x("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
             VALUES ('10.0.0.2',443,'CVE-2019-0708','BlueKeep','critical','open',1,'internetdb',?,?)""", (_ago(1), _ago(0)))
        x("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
             VALUES ('10.0.0.3',80,'CVE-2021-41773','Path traversal','critical','open',1,'internetdb',?,?)""", (_ago(1), _ago(0)))
        db.get_conn().commit()
        c = self.login()
        T = c.get("/api/easm/overview/insights").json()["top_assets"]
        self.assertEqual([r["ip"] for r in T], ["10.0.0.1", "10.0.0.2"])      # .3 has only a passive claim: not listed
        a, b = T
        self.assertEqual((a["findings"], a["critical"], a["high"], a["kev"], a["services"], a["risky_services"], a["passive"]),
                         (2, 2, 0, 2, 3, 0, 0))                                   # the telco roll-up row is not a finding
        self.assertEqual((b["findings"], b["critical"], b["kev"], b["passive"]), (1, 1, 0, 1))   # passive beside, not in
        self.assertNotIn("priority", a)
        self.assertNotIn("risk", a)
        tot = lambda **p: c.get("/api/easm/explore/findings", params=dict(p, status="open|in-progress", facets=0)).json()["total"]   # noqa: E731
        for r in T:
            self.assertEqual(r["findings"], tot(evidence="active", asset=r["ip"]))
            self.assertEqual(r["critical"], tot(evidence="active", asset=r["ip"], severity="critical"))
            self.assertEqual(r["passive"], tot(evidence="passive", asset=r["ip"]))

    def test_week_numbers_equal_the_lists_they_link_to(self):
        _seed()
        x = db.get_conn().execute
        # a confirmed and a passive finding that appeared after .1's first scan (scan #1, four days ago)
        x("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
             VALUES ('10.0.0.1',443,'CVE-2024-0001','n','high','open',0,'nuclei',?,?)""", (_ago(1), _ago(0)))
        x("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
             VALUES ('10.0.0.1',443,'CVE-2024-0002','n','critical','open',1,'internetdb',?,?)""", (_ago(1), _ago(0)))
        db.get_conn().commit()
        c = self.login()
        W = c.get("/api/easm/overview/insights").json()["week"]
        self.assertEqual(W["new_hosts"]["href"], "#changes?days=7&kind=new_host&after_first=1")
        for key in ("new_hosts", "new_services", "fixed_findings"):
            q = W[key]["href"].split("?", 1)[1]
            self.assertEqual(W[key]["n"], c.get("/api/easm/changes?" + q).json()["total"], key)
        self.assertEqual((W["new_hosts"]["n"], W["new_services"]["n"], W["fixed_findings"]["n"]), (1, 3, 1))
        for key, ev in (("findings", "active"), ("findings_passive", "passive")):
            f = W[key]
            self.assertEqual(f["href"], f"#vulns?new=1&first_days=7&evidence={ev}&status=open|in-progress")
            p = dict(kv.split("=") for kv in f["href"].split("?")[1].split("&"))
            self.assertEqual(f["total"], c.get("/api/easm/explore/findings", params=dict(p, facets=0)).json()["total"], key)
        self.assertGreaterEqual(W["findings"]["total"], 1)
        self.assertEqual((W["findings_passive"]["total"], W["findings_passive"]["kev"]), (1, 1))    # never in the confirmed count
        self.assertEqual(W["findings"]["kev"] + W["findings_passive"]["kev"],
                         c.get("/api/easm/explore/findings", params={"new": 1, "first_days": 7, "evidence": "all", "kev": 1,
                                                                     "status": "open|in-progress", "facets": 0}).json()["total"])

    def test_recent_changes_say_confirmed_or_passive(self):
        _seed()
        x = db.get_conn().execute
        x("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
             VALUES ('10.0.0.2',443,'CVE-2019-0708','BlueKeep','critical','open',1,'internetdb',?,?)""", (_ago(0), _ago(0)))
        x("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES (?,'10.0.0.1',23,'new_vuln','critical','CVE-1: CVE-1 (critical) [KEV]',3)", (_ago(0, -0.1),))
        x("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES (?,'10.0.0.2',443,'new_vuln','critical','CVE-2019-0708: BlueKeep (critical)',3)", (_ago(0, -0.2),))
        db.get_conn().commit()
        R = self.get("/overview/insights")["recent"]
        self.assertLessEqual(len(R), 8)
        self.assertEqual([r["detail"] for r in R[:2]], ["CVE-2019-0708: BlueKeep (critical)", "CVE-1: CVE-1 (critical) [KEV]"])   # newest first
        self.assertEqual((R[0]["evidence"], R[0]["group"]), ("passive", "new_findings"))
        self.assertEqual(R[1]["evidence"], "active")
        self.assertTrue(all(r["evidence"] is None for r in R if r["kind"] not in ("new_vuln", "vuln_confirmed", "vuln_reopened", "vuln_fixed")))
        self.assertEqual(R, sorted(R, key=lambda r: (r["at"], r["id"]), reverse=True))

    def test_coverage(self):
        _seed()
        db.get_conn().execute("UPDATE targets SET last_scan_at=? WHERE id=1", (_ago(0, 1),))
        db.get_conn().execute("INSERT INTO targets(id,label,kind,value,enabled,last_scan_at) VALUES (3,'Old','domain','old.example',1,?)", (_ago(30),))
        db.get_conn().execute("INSERT INTO targets(id,label,kind,value,enabled) VALUES (4,'Off','domain','off.example',0)")
        db.get_conn().commit()
        C = self.get("/overview/insights")["coverage"]
        self.assertEqual((C["seeds"], C["seeds_enabled"], C["seeds_never_scanned"], C["seeds_stale"]), (4, 3, 1, 1))
        self.assertEqual((C["scans_7d"], C["running"]), (3, 1))                 # the running #4 has not ended
        self.assertEqual((C["last_scan"]["id"], C["last_scan"]["target_label"]), (3, "Core"))

    # ------------------------------------------------------------------ what "new" means (easm/firstscan.py)
    def test_first_scan_of_a_host_is_not_new(self):
        c, x = db.get_conn(), db.get_conn().execute
        x("INSERT INTO targets(id,label,kind,value,enabled,last_scan_id) VALUES (1,'S','cidr','10.0.0.0/29',1,4)")
        # (id, status, kind, started, ended, addresses): an engine retry, a cancelled run and a scan of .9 only do not
        # count as .1's first scan; #4 is it, and also the first scan .2 was ever in
        for sid, st, kind, a, b, ips in ((1, "ok", "engine-retry", 9, 8, "[]"), (2, "cancelled", "full", 7, 6.5, "[]"),
                                         (3, "ok", "full", 6, 5, '["10.0.0.9"]'), (4, "ok", "full", 4, 3, "[]")):
            x("INSERT INTO scans(id,target_id,status,kind,started_at,finished_at,asset_ips) VALUES (?,1,?,?,?,?,?)", (sid, st, kind, _ago(a), _ago(b), ips))
        x("INSERT INTO hosts(ip,ip_num,target_id,up,first_seen,last_seen) VALUES ('10.0.0.1',167772161,1,1,?,?)", (_ago(8.5), _ago(0)))
        x("INSERT INTO hosts(ip,ip_num,target_id,up,first_seen,last_seen) VALUES ('10.0.0.2',167772162,1,1,?,?)", (_ago(3.5), _ago(0)))

        def sight(ip, port, days, sid):
            x("INSERT INTO ports(ip,port,proto,state,source,baselined,first_seen,last_seen) VALUES (?,?,'tcp','open','nmap',0,?,?)", (ip, port, _ago(days), _ago(0)))
            for kind in ("new_port", "new_vuln"):
                x("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES (?,?,?,?,'low','d',?)", (_ago(days), ip, port, kind, sid))
        sight("10.0.0.1", 80, 6.8, 2)
        sight("10.0.0.1", 81, 3.5, 4)
        sight("10.0.0.2", 80, 3.5, 4)
        c.commit()
        cl = self.login()
        get = lambda p: cl.get("/api/easm" + p).json()   # noqa: E731
        G = get("/overview/insights")["since"]
        self.assertEqual((G["groups"]["new_ports"]["n"], G["groups"]["new_findings"]["n"], G["total"]), (0, 0, 0))
        ins = get("/overview/insights")
        self.assertEqual(ins["recent"], [])                                       # every row so far is a first-scan sighting
        self.assertEqual((ins["week"]["new_services"]["n"], ins["week"]["findings"]["total"]), (0, 0))
        self.assertEqual(get("/dashboards/tabs/summary")["kpis"]["new_services"], 0)
        self.assertEqual(get("/dashboards/tabs/summary")["kpis"]["new_ips_30d"], 0)
        self.assertEqual(get("/dashboards/tabs/changes")["kpis"]["ports_new"], 0)
        # the second scan: a new port on .1 is new; .3 is a new host, but its own ports are its first scan
        x("INSERT INTO scans(id,target_id,status,kind,started_at,finished_at,asset_ips) VALUES (5,1,'ok','full',?,?,'[]')", (_ago(2), _ago(1)))
        x("INSERT INTO hosts(ip,ip_num,target_id,up,first_seen,last_seen) VALUES ('10.0.0.3',167772163,1,1,?,?)", (_ago(1.5), _ago(0)))
        x("INSERT INTO changes(at,ip,kind,severity,detail,scan_id) VALUES (?,'10.0.0.3','new_host','info','d',5)", (_ago(1.5),))
        sight("10.0.0.1", 8443, 1.5, 5)
        sight("10.0.0.3", 22, 1.5, 5)
        c.commit()
        S = get("/overview/insights")["since"]
        g = S["groups"]
        self.assertEqual((g["new_hosts"]["n"], g["new_ports"]["n"], g["new_findings"]["n"], S["total"]), (1, 1, 1, 3))
        self.assertEqual(S["total"], get("/changes?scan=5&after_first=1")["total"])
        self.assertEqual(g["new_ports"]["n"], get("/changes?scan=5&kind=new_port|port_open&after_first=1")["total"])
        self.assertEqual(get("/changes?scan=5")["total"], 5)            # the full log keeps every row
        k = get("/dashboards/tabs/summary")["kpis"]
        self.assertEqual((k["new_services"], k["new_ips_30d"]), (1, 1))
        d = get("/dashboards/tabs/changes?target=1")
        for f in d["families"]:
            if f["kinds"]:
                self.assertEqual(d["kpis"][f["key"]], get(f"/changes?after_first=1&target=1&kind={'|'.join(f['kinds'])}")["total"], f["key"])

    def test_fast_on_many_rows(self):
        c = db.get_conn()
        c.execute("INSERT INTO targets(id,label,kind,value,enabled) VALUES (1,'Big','cidr','10.1.0.0/16',1)")
        c.execute("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (1,1,'ok',?,?)", (_ago(1), _ago(1)))
        for i in range(2000):
            ip = f"10.1.{i // 250}.{i % 250 + 1}"
            c.execute("INSERT INTO hosts(ip,ip_num,target_id,up,first_seen,last_seen) VALUES (?,?,1,1,?,?)", (ip, 167837952 + i, _ago(5), _ago(0)))
            for port in (443, 22, 3389):
                c.execute("INSERT INTO ports(ip,port,proto,service,state,tls,source,first_seen,last_seen) VALUES (?,?,'tcp','x','open',?,'nmap',?,?)",
                          (ip, port, _tls(i % 90 - 10) if port == 443 else None, _ago(5), _ago(0)))
            c.execute("INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,first_seen,last_seen,source) VALUES (?,443,'CVE-9','n','high','open',?,?,?,'nuclei')",
                      (ip, i % 2, _ago(5), _ago(0)))
        c.commit()
        cl = self.login()
        t = time.time()
        r = cl.get("/api/easm/overview/insights")
        took = time.time() - t
        self.assertEqual(r.status_code, 200)
        self.assertLess(took, 1.5)   # ~0.1 s here; generous for slow CI
        self.assertEqual(r.json()["trend"]["now"]["ports"], 6000)

    # ------------------------------------------------------------------ evidence roll-up (Source strip)
    def test_evidence_rollup_counts_unrecorded_rows(self):
        _seed()
        ev = self.server._evidence_rollup()
        # 5 open ports: 4 measured, 1 with no engine recorded; the claimed port is passive
        self.assertEqual(ev["ports"], {"active": 4, "passive": 1, "unverified": 1})
        self.assertEqual(ev["ports"]["active"] + ev["ports"]["unverified"], 5)
        # hosts: .1 proved live; .2 has a measured https port too; .3 only claimed; none left unconfirmed
        self.assertEqual(ev["hosts"], {"active": 2, "passive": 1, "unverified": 0})
        db.get_conn().execute("UPDATE ports SET source=NULL WHERE ip='10.0.0.2'")
        db.get_conn().commit()
        self.assertEqual(self.server._evidence_rollup()["hosts"], {"active": 1, "passive": 1, "unverified": 1})

    def test_evidence_rollup_matches_sql_clause(self):
        """The Python roll-up agrees with evidence.clause(), which the Network Services evidence filter uses."""
        from easm import evidence
        _seed()
        db.get_conn().execute("INSERT INTO ports(ip,port,proto,state,source) VALUES ('10.0.0.1',8080,'tcp','open','masscan')")
        db.get_conn().execute("INSERT INTO ports(ip,port,proto,state,source) VALUES ('10.0.0.1',8081,'tcp','open','masscan+shodan')")
        db.get_conn().commit()
        ev = self.server._evidence_rollup()["ports"]
        for kind in ("active", "passive", "unverified"):
            sql, prm = evidence.clause("source", kind)
            n = db.one(f"SELECT COUNT(*) n FROM ports WHERE state IN ('open','claimed') AND {sql}", prm)["n"]
            self.assertEqual(ev[kind], n, kind)

    def test_overview_endpoint_carries_rollup(self):
        _seed()
        d = self.get("/overview")
        self.assertEqual(d["evidence"]["ports"]["unverified"], 1)
        self.assertIn("unverified", d["evidence"]["hosts"])

    # ------------------------------------------------------------------ /changes deep-link filters
    def test_changes_filters(self):
        _seed()
        c = self.login()
        tot = lambda q: c.get("/api/easm/changes?" + q).json()["total"]   # noqa: E731
        self.assertEqual(tot("scan=2|3"), 6)
        self.assertEqual(tot("scan=2|3&kind=new_port|port_open"), 2)
        self.assertEqual(tot("scan=4"), 1)
        self.assertEqual(tot("scan=abc"), 8)                     # junk ignored, not an error
        self.assertEqual(tot("days=7"), 8)
        db.get_conn().execute("UPDATE changes SET at=? WHERE scan_id=1", (_ago(30),))
        db.get_conn().commit()
        self.assertEqual(tot("days=7"), 7)
        # the search box used to fail with "ambiguous column name: ip" (changes joined to hosts)
        r = c.get("/api/easm/changes?q=10.0.0.1")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["total"], 8)


if __name__ == "__main__":
    unittest.main()
