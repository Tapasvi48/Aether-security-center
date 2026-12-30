"""Tenable integration (app/tenable.py) with mocked HTTP for Security Center, Vulnerability Management (cloud) and Nessus:
connection test headers, scan-result listing, new-result detection, import into the VA pipeline (jobs, diff, fixed),
io export chunk polling and 429 retries, the .nessus export, asset matching and the Asset 360 contract.
Runs on a throw-away database; requests.Session.request is mocked, nothing leaves the machine. Run:
    .venv/bin/python -m unittest discover -s tests -t .
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlparse

import requests

ROOT = Path(__file__).resolve().parent.parent
_TMP = tempfile.mkdtemp(prefix="edr-tenable-test-")
os.environ.setdefault("DB_PATH", str(Path(_TMP) / "unused.db"))
sys.path.insert(0, str(ROOT))

from app import config, db, tenable as tn  # noqa: E402
from tests import sample_data  # noqa: E402

_N = [0]
NOW = int(time.time())


def resp(status=200, body=None, headers=None, raw=None):
    r = requests.Response()
    r.status_code = status
    r._content = raw if raw is not None else json.dumps(body if body is not None else {}).encode()
    r.headers.update(headers or {})
    r.url = "https://tenable.test/"
    return r


class Fake:
    """A tiny router: handlers keyed by (METHOD, path); records every call."""
    def __init__(self):
        self.calls = []
        self.routes = {}

    def on(self, method, path, fn):
        self.routes[(method, path)] = fn

    def __call__(self, method, url, **kw):
        path = urlparse(url).path
        self.calls.append((method, path, kw))
        fn = self.routes.get((method, path))
        if fn is None:
            return resp(404, {"error": f"no route {method} {path}"})
        out = fn(kw)
        return out if isinstance(out, requests.Response) else resp(200, out)


class TenableCase(unittest.TestCase):
    """Each test gets its own fresh database (config.DB_PATH pointed at it for the test only)."""
    def setUp(self):
        _N[0] += 1
        self._saved = config.DB_PATH
        config.DB_PATH = Path(_TMP) / f"tenable{_N[0]}.db"
        db.init_db()
        tn.STATUS["running"] = False
        with db.get_conn() as c:
            tn.ensure(c)
            c.execute("INSERT INTO lobs(id, name, created_at) VALUES (1, 'Retail', ?), (2, 'Payments', ?)", (db.now_iso(), db.now_iso()))
            inv = [(1, "10.0.0.1", "web-01", "Live"), (1, "10.0.0.2", "app-02", "Live"), (2, "10.0.1.5", "pay-05", "Live"),
                   (2, "10.0.1.9", "pay-09", "Live"), (1, "", "db-host-07", "Live")]
            c.executemany("""INSERT INTO inventory_current(lob_id, item_key, ip, ip_num, node_name, live, applicable, edr_state)
                             VALUES (?,?,?,?,?,?,1,'Not Installed')""" if self._has_ipnum(c) else
                          """INSERT INTO inventory_current(lob_id, item_key, ip, node_name, live, applicable, edr_state)
                             VALUES (?,?,?,?,?,1,'Not Installed')""",
                          [((l, f"k{i}", ip, db.ip_to_num(ip) if ip else None, n, lv) if self._has_ipnum(c) else (l, f"k{i}", ip, n, lv))
                           for i, (l, ip, n, lv) in enumerate(inv)])

    @staticmethod
    def _has_ipnum(c):
        return "ip_num" in {r[1] for r in c.execute("PRAGMA table_info(inventory_current)")}

    def tearDown(self):
        config.DB_PATH = self._saved

    def configure(self, platform, **extra):
        tn.save_config({"platform": platform, "url": "https://tenable.test", "access_key": "AK", "secret_key": "SK", "verify_ssl": True,
                        "lob_mode": "auto", "lob_id": 0, **extra})
        return tn.cfg()

    def http(self, k, fake):
        h = tn.Http(k, sleep=lambda s: self.sleeps.append(s))
        return h

    def run_pull(self, k, fake):
        self.sleeps = []
        with mock.patch.object(requests.Session, "request", side_effect=fake):
            self.assertTrue(tn.run_sync("test", k=k, http=self.http(k, fake), wait=True))
        return tn.STATUS


# ------------------------------------------------------------------ Security Center
def sc_server(results, findings, assets):
    f = Fake()
    f.on("GET", "/rest/currentUser", lambda kw: {"response": {"username": "svc-api"}})
    f.on("GET", "/rest/system", lambda kw: {"response": {"version": "6.4.0"}})
    f.on("GET", "/rest/scanResult", lambda kw: {"response": {"usable": results[:1], "manageable": results}})
    f.on("GET", "/rest/scan", lambda kw: {"response": {"usable": [{"id": "7", "name": "Weekly", "policy": {"name": "Basic Network Scan"},
                                                                   "ipList": "10.0.0.0/16", "zone": {"name": "Zone-MUM"}}]}})

    def analysis(kw):
        body = kw["json"]
        q = body["query"]
        rows = findings.get(str(body.get("scanID"))) if q["tool"] == "vulndetails" else assets
        s, e = body["startOffset"], body["endOffset"]
        return {"response": {"totalRecords": str(len(rows)), "returnedRecords": len(rows[s:e]), "results": rows[s:e]}}
    f.on("POST", "/rest/analysis", analysis)
    return f


def sc_vuln(ip, pid, name, sevid, port="443", dns=""):
    sevname = {"4": "Critical", "3": "High", "2": "Medium", "1": "Low", "0": "Info"}[sevid]
    return {"ip": ip, "dnsName": dns, "pluginID": pid, "pluginName": name, "severity": {"id": sevid, "name": sevname}, "port": port,
            "protocol": "TCP", "cve": "CVE-2024-0001" if sevid == "4" else "", "exploitAvailable": "Yes" if sevid == "4" else "No",
            "firstSeen": str(NOW - 86400 * 40), "lastSeen": str(NOW - 3600), "vprScore": "9.1" if sevid == "4" else "", "synopsis": "s"}


def sc_result(rid, finish_ago, status="Completed"):
    return {"id": str(rid), "name": "Weekly", "status": status, "importStatus": "Finished", "startTime": str(NOW - finish_ago - 3600),
            "finishTime": str(NOW - finish_ago), "scannedIPs": "4", "scan": {"id": "7", "name": "Weekly"}, "repository": {"name": "Repo"},
            "owner": {"username": "va"}}


class SecurityCenter(TenableCase):
    def setUp(self):
        super().setUp()
        self.k = self.configure("sc", page_size=50)
        self.results = [sc_result(100, 86400 * 3)]
        self.findings = {"100": [sc_vuln("10.0.0.1", "1001", "Log4Shell", "4", dns="web-01.corp.local"),
                                 sc_vuln("10.0.0.1", "1002", "TLS 1.0", "2"),
                                 sc_vuln("10.0.1.5", "1001", "Log4Shell", "4"),
                                 sc_vuln("10.9.9.9", "1003", "SMB signing", "2", port="445")]
                         + [sc_vuln("10.0.0.2", str(2000 + i), f"Info {i}", "0", port="0") for i in range(60)]}  # > one page
        self.assets = [{"ip": "10.0.0.1", "dnsName": "web-01.corp.local", "lastAuthRun": str(NOW - 86400 * 3), "lastUnauthRun": "",
                        "severityCritical": "1", "severityHigh": "0", "severityMedium": "1", "severityLow": "0", "uuid": "a1"},
                       {"ip": "10.9.9.9", "dnsName": "", "lastUnauthRun": str(NOW - 86400 * 60), "uuid": "a2"},
                       {"ip": "10.7.7.7", "dnsName": "db-host-07.corp.local", "lastUnauthRun": str(NOW - 86400 * 2), "uuid": "a3"},
                       {"ip": "10.6.6.6", "dnsName": "", "lastUnauthRun": str(NOW - 86400 * 60), "uuid": "a4"}]
        self.fake = sc_server(self.results, self.findings, self.assets)

    def test_connection_header_and_version(self):
        with mock.patch.object(requests.Session, "request", side_effect=self.fake):
            r = tn.test_connection(self.k, http=tn.Http(self.k, sleep=lambda s: None))
        self.assertTrue(r["ok"], r)
        self.assertIn("6.4.0", r["detail"])
        sent = self.fake.calls[0]
        self.assertEqual(sent[1], "/rest/currentUser")
        self.assertTrue(tn.status_brief()["connected"])

    def test_auth_failure_is_reported(self):
        self.fake.on("GET", "/rest/currentUser", lambda kw: resp(403, {"error_msg": "Invalid API key"}))
        with mock.patch.object(requests.Session, "request", side_effect=self.fake):
            r = tn.test_connection(self.k, http=tn.Http(self.k, sleep=lambda s: None))
        self.assertFalse(r["ok"])
        self.assertIn("403", r["detail"])
        self.assertFalse(tn.status_brief()["connected"])

    def test_headers(self):
        h = tn.Http(self.k)
        self.assertEqual(h.s.headers["x-apikey"], "accesskey=AK; secretkey=SK")
        self.assertNotIn("X-ApiKeys", h.s.headers)

    def test_pull_imports_new_result_into_va_and_detects_next_one(self):
        st = self.run_pull(self.k, self.fake)
        self.assertIsNone(st["error"], st)
        with db.get_conn() as c:
            scans = db.rows(c, "SELECT * FROM vuln_scans ORDER BY id")
            self.assertEqual({s["lob_id"] for s in scans}, {1, 2})           # split per LOB by inventory IP
            self.assertTrue(all(s["filename"] == "Tenable API · Weekly" and s["uploaded_by"] == "Tenable API" for s in scans))
            f = db.rows(c, "SELECT lob_id, ip, plugin_id, severity, status, extra FROM vuln_findings ORDER BY ip, plugin_id")
            self.assertIn((1, "10.0.0.1", "1001", "Critical"), {(x["lob_id"], x["ip"], x["plugin_id"], x["severity"]) for x in f})
            self.assertNotIn("10.9.9.9", {x["ip"] for x in f})               # in no inventory, no default LOB: not imported
            self.assertEqual(json.loads(f[0]["extra"])["Source"], "Tenable API")
            sr = db.one(c, "SELECT * FROM tenable_scans WHERE result_key='sc:100'")
            self.assertEqual(sr["imported"], 1)
            self.assertEqual(sr["policy"], "Basic Network Scan")
            self.assertEqual(sr["crit"], 2)
            self.assertIn("not imported into Vulnerabilities", sr["import_note"])
            self.assertEqual(c.execute("SELECT COUNT(*) FROM tenable_scan_hosts WHERE result_key='sc:100'").fetchone()[0], 4)
        # the analysis was paged (64 findings, page size 50)
        offs = [kw["json"]["startOffset"] for m, p, kw in self.fake.calls if p == "/rest/analysis" and kw["json"]["query"]["tool"] == "vulndetails"]
        self.assertEqual(offs, [0, 50])
        # second pull: nothing new
        n_scans = len(scans)
        self.run_pull(self.k, self.fake)
        with db.get_conn() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM vuln_scans").fetchone()[0], n_scans)
        # a new result appears: only it is imported; the fixed finding is marked fixed in VA
        self.results.append(sc_result(101, 3600))
        self.findings["101"] = [sc_vuln("10.0.0.1", "1001", "Log4Shell", "4"), sc_vuln("10.0.1.5", "1001", "Log4Shell", "4")]
        self.run_pull(self.k, self.fake)
        with db.get_conn() as c:
            new_jobs = db.rows(c, "SELECT * FROM vuln_scans WHERE id>? ORDER BY id", (scans[-1]["id"],))
            self.assertEqual(len(new_jobs), 2)
            tls = db.one(c, "SELECT status FROM vuln_findings WHERE ip='10.0.0.1' AND plugin_id='1002'")
            self.assertEqual(tls["status"], "fixed")
            self.assertEqual(db.one(c, "SELECT imported FROM tenable_scans WHERE result_key='sc:101'")["imported"], 1)
            last = db.one(c, "SELECT * FROM tenable_ip_last WHERE ip='10.0.0.1'")
            self.assertEqual(last["result_key"], "sc:101")

    def test_default_lob_takes_unknown_ips(self):
        k = self.configure("sc", lob_id=2)
        self.run_pull(k, self.fake)
        with db.get_conn() as c:
            self.assertEqual(db.one(c, "SELECT lob_id FROM vuln_findings WHERE ip='10.9.9.9'")["lob_id"], 2)

    def test_asset_matching_and_coverage(self):
        self.run_pull(self.k, self.fake)
        with db.get_conn() as c:
            a = {r["ip"]: r for r in db.rows(c, "SELECT * FROM tenable_assets")}
            self.assertEqual((a["10.0.0.1"]["in_inventory"], a["10.0.0.1"]["matched_by"], a["10.0.0.1"]["inv_lob"]), (1, "ip", "Retail"))
            self.assertEqual(a["10.9.9.9"]["in_inventory"], 0)                         # Tenable asset not in inventory
            self.assertEqual((a["10.7.7.7"]["in_inventory"], a["10.7.7.7"]["matched_by"]), (1, "hostname"))
            cov = {r["node_name"]: r for r in db.rows(c, "SELECT * FROM tenable_inv_cov")}
            self.assertIsNone(cov["pay-09"]["last_scan_at"])                           # inventory asset never scanned
            self.assertEqual(cov["db-host-07"]["matched_by"], "hostname")
            self.assertTrue(cov["web-01"]["last_scan_at"])
            self.assertLess(a["10.6.6.6"]["last_scan_at"], tn._since(30))       # not scanned in 30 days
            self.assertGreater(a["10.9.9.9"]["last_scan_at"], tn._since(30))    # the pulled result is newer than the asset's date

    def test_asset_contract(self):
        self.run_pull(self.k, self.fake)
        with db.get_conn() as c:
            v = tn.asset_view(c, ["10.0.0.1"], [])
            by_host = tn.asset_view(c, [], ["web-01.corp.local"])
            none = tn.asset_view(c, ["192.0.2.55"], [])
        for key in ("configured", "last_scan", "counts", "findings", "tenable_asset"):
            self.assertIn(key, v)
        self.assertEqual(v["last_scan"]["name"], "Weekly")
        self.assertEqual(v["last_scan"]["scanner"], "Zone-MUM")
        self.assertEqual(v["counts"], {"critical": 1, "high": 0, "medium": 1, "low": 0})
        self.assertEqual(v["findings"][0]["severity"], "Critical")
        self.assertEqual(by_host["tenable_asset"]["ip"], "10.0.0.1")
        self.assertIsNone(none["last_scan"])
        self.assertEqual(none["findings"], [])

    def test_running_results_are_not_imported_until_complete(self):
        self.results[0]["status"] = "Running"
        self.run_pull(self.k, self.fake)
        with db.get_conn() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM vuln_scans").fetchone()[0], 0)
            self.assertEqual(db.one(c, "SELECT imported FROM tenable_scans")["imported"], 0)
        self.results[0]["status"] = "Completed"
        self.run_pull(self.k, self.fake)
        with db.get_conn() as c:
            self.assertGreater(c.execute("SELECT COUNT(*) FROM vuln_scans").fetchone()[0], 0)


class FirstPull(TenableCase):
    def test_first_pull_imports_latest_of_each_scan_only(self):
        rs = [tn.result_rec("sc", scan_id="7", result_id=str(i), status="Completed", finished_at=f"2026-12-0{i}T00:00:00Z") for i in (1, 2, 3)]
        rs.append(tn.result_rec("sc", scan_id="8", result_id="9", status="Completed", finished_at="2026-12-02T00:00:00Z"))
        with db.get_conn() as c:
            new, hist = tn.pick_new(c, rs, "latest")
            self.assertEqual({r["key"] for r in new}, {"sc:3", "sc:9"})
            self.assertEqual({r["key"] for r in hist}, {"sc:1", "sc:2"})
            self.assertEqual(tn.pick_new(c, rs, "all")[0].__len__(), 4)
            self.assertEqual(tn.pick_new(c, rs, "none")[0], [])


class Settings(TenableCase):
    def test_secrets_never_returned_and_validation(self):
        self.configure("io")
        out = tn.tenable_config_get()
        self.assertTrue(out["access_key_set"] and out["secret_key_set"])
        self.assertNotIn("AK", json.dumps(out))
        self.assertEqual(out["platform"], "io")
        with self.assertRaises(Exception):
            tn.save_config({"platform": "qualys"})
        with self.assertRaises(Exception):
            tn.save_config({"url": "ftp://x"})
        tn.save_config({"secret_key": ""})               # empty secret keeps the saved one
        self.assertEqual(tn.cfg()["secret_key"], "SK")

    def test_ts_parsing(self):
        self.assertEqual(tn.ts("1700000000"), "2023-11-14T22:13:20Z")
        self.assertEqual(tn.ts(1700000000000), "2023-11-14T22:13:20Z")
        self.assertEqual(tn.ts("2023-11-14T22:13:20.123Z"), "2023-11-14T22:13:20Z")
        self.assertEqual(tn.ts("-1"), "")


# ------------------------------------------------------------------ Vulnerability Management (cloud)
class Cloud(TenableCase):
    def setUp(self):
        super().setUp()
        self.k = self.configure("io", history_per_scan=3)
        f = Fake()
        self.status_calls = {"vulns": 0, "assets": 0}
        self.limited = [True]

        def scans(kw):
            if self.limited[0]:          # first answer: rate limited
                self.limited[0] = False
                return resp(429, {"error": "slow down"}, {"Retry-After": "2"})
            return {"scans": [{"id": 11, "name": "Cloud weekly", "last_modification_date": NOW - 3600, "owner": "va@corp"}]}
        f.on("GET", "/session", lambda kw: {"username": "api@corp"})
        f.on("GET", "/scans", scans)
        f.on("GET", "/scans/11/history", lambda kw: {"history": [{"id": 501, "scan_uuid": "uuid-501", "status": "completed",
                                                                  "time_start": NOW - 7200, "time_end": NOW - 3600}]})
        f.on("GET", "/scans/11", lambda kw: {"info": {"policy": "Basic", "scanner_name": "Cloud Scanner", "targets": "10.0.0.0/24",
                                                      "hostcount": 2}, "hosts": [{"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 3}]})
        f.on("POST", "/vulns/export", lambda kw: self.export_started.append(kw["json"]) or {"export_uuid": "ve1"})
        f.on("POST", "/assets/export", lambda kw: {"export_uuid": "ae1"})

        def vstatus(kw):
            self.status_calls["vulns"] += 1
            return {"status": "PROCESSING", "chunks_available": [1]} if self.status_calls["vulns"] == 1 else \
                {"status": "FINISHED", "chunks_available": [1, 2]}
        f.on("GET", "/vulns/export/ve1/status", vstatus)
        vul = lambda ip, pid, sev, port: {"asset": {"ipv4": ip, "hostname": "", "uuid": "x"}, "plugin": {"id": pid, "name": f"P{pid}",  # noqa: E731
                                           "cve": ["CVE-1"], "exploit_available": True, "vpr": {"score": 8.8}},
                                          "port": {"port": port, "protocol": "TCP"}, "severity": sev, "first_found": "2026-11-01T00:00:00.000Z",
                                          "last_found": "2026-12-28T00:00:00.000Z", "state": "OPEN"}
        f.on("GET", "/vulns/export/ve1/chunks/1", lambda kw: [vul("10.0.0.1", 5001, "critical", 443)])
        f.on("GET", "/vulns/export/ve1/chunks/2", lambda kw: [vul("10.0.0.2", 5002, "medium", 22), vul("10.0.0.2", 5003, "info", 0)])
        f.on("GET", "/assets/export/ae1/status", lambda kw: {"status": "FINISHED", "chunks_available": [1]})
        f.on("GET", "/assets/export/ae1/chunks/1", lambda kw: [{"id": "as-1", "ipv4s": ["10.0.0.1"], "hostnames": ["web-01"],
                                                               "operating_systems": ["Linux"], "last_seen": "2026-12-28T00:00:00Z",
                                                               "last_authenticated_scan_date": "2026-12-28T00:00:00Z",
                                                               "last_scan_time": "2026-12-28T00:00:00Z", "exposure_score": 720, "acr_score": 8},
                                                              {"id": "as-2", "ipv4s": ["172.16.4.4"], "hostnames": [], "last_seen": "2026-10-01T00:00:00Z"}])
        self.export_started = []
        self.fake = f

    def test_headers(self):
        self.assertEqual(tn.Http(self.k).s.headers["X-ApiKeys"], "accessKey=AK;secretKey=SK")

    def test_pull_with_429_retry_and_chunk_polling(self):
        st = self.run_pull(self.k, self.fake)
        self.assertIsNone(st["error"], st)
        self.assertIn(2.0, self.sleeps)                       # Retry-After honoured
        self.assertEqual(self.export_started[0]["filters"], {"scan_uuid": "uuid-501"})
        chunk_gets = [p for m, p, kw in self.fake.calls if p.startswith("/vulns/export/ve1/chunks/")]
        self.assertEqual(chunk_gets, ["/vulns/export/ve1/chunks/1", "/vulns/export/ve1/chunks/2"])   # each chunk once
        with db.get_conn() as c:
            r = db.one(c, "SELECT * FROM tenable_scans WHERE result_key='io:11:501'")
            self.assertEqual((r["policy"], r["scanner"], r["imported"]), ("Basic", "Cloud Scanner", 1))
            f = {(x["ip"], x["plugin_id"], x["severity"], x["port"], x["protocol"]) for x in db.rows(c, "SELECT * FROM vuln_findings")}
            self.assertIn(("10.0.0.1", "5001", "Critical", "443", "tcp"), f)
            self.assertEqual(db.one(c, "SELECT exploit_ease FROM vuln_findings WHERE plugin_id='5001'")["exploit_ease"], "Exploits are available")
            a = {x["ip"]: x for x in db.rows(c, "SELECT * FROM tenable_assets")}
            self.assertEqual(a["10.0.0.1"]["exposure_score"], 720)
            self.assertEqual(a["172.16.4.4"]["in_inventory"], 0)
            self.assertEqual(a["10.0.0.1"]["crit"], 1)            # counts from the findings pulled

    def test_export_error_is_reported(self):
        self.fake.on("GET", "/vulns/export/ve1/status", lambda kw: {"status": "ERROR", "chunks_available": []})
        st = self.run_pull(self.k, self.fake)
        self.assertTrue(st["error"])
        with db.get_conn() as c:
            self.assertIn("Import failed", db.one(c, "SELECT import_note FROM tenable_scans")["import_note"])
            self.assertEqual(db.one(c, "SELECT imported FROM tenable_scans")["imported"], 0)   # retried on the next pull


# ------------------------------------------------------------------ Nessus
NESSUS_XML = b"""<?xml version="1.0" ?>
<NessusClientData_v2><Report name="r">
<ReportHost name="10.0.0.2"><HostProperties><tag name="host-ip">10.0.0.2</tag><tag name="host-fqdn">app-02.corp.local</tag>
<tag name="operating-system">Microsoft Windows Server 2019</tag><tag name="HOST_END_TIMESTAMP">1766900000</tag></HostProperties>
<ReportItem port="445" svc_name="cifs" protocol="tcp" severity="4" pluginID="97833" pluginName="MS17-010">
<synopsis>SMB RCE</synopsis><solution>Patch</solution><cve>CVE-2017-0143</cve><cve>CVE-2017-0144</cve>
<exploit_available>true</exploit_available><plugin_output>vulnerable</plugin_output></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="11936" pluginName="OS Identification">
<plugin_output>Remote operating system : Microsoft Windows Server 2019</plugin_output></ReportItem>
</ReportHost></Report></NessusClientData_v2>"""


class Nessus(TenableCase):
    def setUp(self):
        super().setUp()
        self.k = self.configure("nessus")
        f = Fake()
        self.polls = [0]
        f.on("GET", "/scans", lambda kw: {"scans": [{"id": 3, "name": "Nessus DC", "last_modification_date": NOW - 600}]})

        def scan(kw):
            base = {"info": {"name": "Nessus DC", "policy": "Advanced", "scanner_name": "Local Scanner", "targets": "10.0.0.2", "hostcount": 1},
                    "hosts": [{"host_id": 1, "hostname": "10.0.0.2", "critical": 1, "high": 0, "medium": 0, "low": 0, "info": 1}],
                    "history": [{"history_id": 77, "uuid": "h77", "status": "completed", "creation_date": NOW - 1800,
                                 "last_modification_date": NOW - 600}]}
            return base
        f.on("GET", "/scans/3", scan)
        f.on("POST", "/scans/3/export", lambda kw: {"file": 9, "token": "t"})

        def st(kw):
            self.polls[0] += 1
            return {"status": "loading" if self.polls[0] < 2 else "ready"}
        f.on("GET", "/scans/3/export/9/status", st)
        f.on("GET", "/scans/3/export/9/download", lambda kw: resp(200, raw=NESSUS_XML))
        f.on("GET", "/session", lambda kw: {"username": "admin"})
        f.on("GET", "/server/properties", lambda kw: {"server_version": "10.7.1"})
        self.fake = f

    def test_parse_nessus(self):
        out = list(tn.parse_nessus(NESSUS_XML))
        self.assertEqual(len(out), 2)
        self.assertEqual((out[0]["ip"], out[0]["severity"], out[0]["cve"], out[0]["hostname"]),
                         ("10.0.0.2", "Critical", "CVE-2017-0143, CVE-2017-0144", "app-02.corp.local"))

    def test_test_and_pull(self):
        with mock.patch.object(requests.Session, "request", side_effect=self.fake):
            r = tn.test_connection(self.k, http=tn.Http(self.k, sleep=lambda s: None))
        self.assertTrue(r["ok"], r)
        self.assertIn("10.7.1", r["detail"])
        st = self.run_pull(self.k, self.fake)
        self.assertIsNone(st["error"], st)
        self.assertEqual(self.polls[0], 2)
        with db.get_conn() as c:
            self.assertEqual(db.one(c, "SELECT lob_id FROM vuln_scans")["lob_id"], 1)
            self.assertEqual(db.one(c, "SELECT status FROM vuln_findings WHERE plugin_id='97833'")["status"], "open")
            a = db.one(c, "SELECT * FROM tenable_assets")                 # assets from the scan hosts (no asset API)
            self.assertEqual((a["ip"], a["in_inventory"]), ("10.0.0.2", 1))
            self.assertEqual(db.one(c, "SELECT scanner FROM tenable_scans")["scanner"], "Local Scanner")

    def test_export_failure_falls_back_to_host_summary(self):
        self.fake.on("POST", "/scans/3/export", lambda kw: resp(403, {"error": "API disabled"}))
        self.fake.on("GET", "/scans/3/hosts/1", lambda kw: {"info": {"host-ip": "10.0.0.2"}, "vulnerabilities": [
            {"plugin_id": 97833, "plugin_name": "MS17-010", "severity": 4}]})
        self.run_pull(self.k, self.fake)
        with db.get_conn() as c:
            self.assertEqual(db.one(c, "SELECT severity FROM vuln_findings WHERE plugin_id='97833'")["severity"], "Critical")


class SampleSecurityCenter(TenableCase):
    """A simulated Security Center client (tests/sample_data.py): a pull made three hours ago, two results finished since."""
    def test_sample_data_has_two_new_results(self):
        with db.get_conn() as c:
            for i in range(30):
                c.execute("INSERT INTO inventory_current(lob_id, item_key, ip, node_name, live) VALUES (1, ?, ?, ?, 'Live')",
                          (f"d{i}", f"10.20.0.{i + 1}", f"node-{i}"))
            t0 = sample_data.seed_tenable(c)
            self.assertTrue(t0)
            k = tn.cfg(db.get_settings(c))
            cl = sample_data.SampleTenableClient(c, t0)
            new, _ = tn.pick_new(c, cl.results(), k["first_pull"])
        self.assertEqual(len(new), 2)


if __name__ == "__main__":
    unittest.main()
