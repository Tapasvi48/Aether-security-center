"""New ports and findings: nothing found by a host's first scan is "new" (easm/firstscan.py)."""
import ipaddress
import json
import os
import shutil
import tempfile
import unittest
from datetime import timedelta

from easm import db

_TMP = _ORIG = None


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-firstscan-test-")
    _ORIG = db.DB_PATH
    _close()
    db.DB_PATH = os.path.join(_TMP, "easm.db")
    db.init_db()


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def ago(hours):
    return db.iso(db.now() - timedelta(hours=hours))


class FirstScan(unittest.TestCase):
    IP = "198.18.0.9"

    def setUp(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from easm import server, ui_explorer
        self.c = db.get_conn()
        for t in ("scans", "hosts", "ports", "vulns", "changes"):
            self.c.execute(f"DELETE FROM {t}")
        self.c.commit()
        app = FastAPI()
        app.include_router(ui_explorer.router)
        for path, fn in (("hosts", server.hosts), ("ports", server.ports), ("vulns", server.vulns),
                         ("changes", server.changes), ("host/{ip}", server.host_detail)):
            app.add_api_route("/api/easm/" + path, fn)
        self.client = TestClient(app)

    def scan(self, start, end, status="ok", target=1, targets=None, kind="full", ips=None):
        self.c.execute("INSERT INTO scans(target_id, target_ids, kind, status, started_at, finished_at, asset_ips) VALUES(?,?,?,?,?,?,?)",
                       (target, targets, kind, status, ago(start), None if end is None else ago(end), json.dumps(ips or [])))
        self.c.commit()

    def host(self, seen):
        self.c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, first_seen, last_seen) VALUES(?,?,1,1,?,?)",
                       (self.IP, int(ipaddress.ip_address(self.IP)), ago(seen), ago(0)))
        self.c.commit()

    def port(self, port, seen, baselined=0):
        self.c.execute("INSERT INTO ports(ip, port, proto, state, risk, baselined, first_seen, last_seen, source) VALUES(?,?,'tcp','open',10,?,?,?,'nmap')",
                       (self.IP, port, baselined, ago(seen), ago(0)))
        self.c.execute("INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, baselined, first_seen, last_seen) "
                       "VALUES(?,?,?,'x','high','nuclei','open',?,?,?)", (self.IP, port, f"CVE-2024-{port:05d}", baselined, ago(seen), ago(0)))
        self.c.execute("INSERT INTO changes(at, ip, port, kind) VALUES(?,?,?,'new_port')", (ago(seen), self.IP, port))
        self.c.commit()

    def check(self, new):
        """Every place that marks or filters new ports agrees on which ports are new."""
        def get(path, **p):
            r = self.client.get("/api/easm/" + path, params=p)
            self.assertEqual(r.status_code, 200, r.text)
            return r.json()
        for path in ("hosts", "explore/hosts"):
            self.assertEqual(get(path)["rows"][0]["new_ports_7d"], len(new), path)
            self.assertEqual(get(path, new_ports="1")["total"], 1 if new else 0, path)
        for path in ("ports", "explore/services"):
            self.assertEqual({r["port"] for r in get(path)["rows"] if r["is_new"]}, new, path)
            self.assertEqual({r["port"] for r in get(path, new="1")["rows"]}, new, path)
        for path in ("vulns", "explore/findings"):
            self.assertEqual({r["port"] for r in get(path, new="1")["rows"]}, new, path)
        d = get("host/" + self.IP)
        self.assertEqual({p["port"] for p in d["ports"] if p["is_new"]}, new)
        self.assertEqual({x["port"] for x in d["changes"] if not x["first_scan"]}, new)
        self.assertEqual({x["port"] for x in get("changes")["rows"] if not x["first_scan"]}, new)

    def test_nothing_is_new_after_the_first_scan(self):
        self.scan(6, 1)          # five hours long: ports turn up hours after the host did
        self.host(6)
        self.port(80, 6), self.port(443, 1.5), self.port(22, 1)
        self.check(set())

    def test_nothing_is_new_while_the_first_scan_runs(self):
        self.scan(6, None, "running")
        self.host(6)
        self.port(80, 6), self.port(443, 1)
        self.check(set())

    def test_a_port_from_a_later_scan_is_new(self):
        self.scan(50, 48)
        self.scan(3, 1)
        self.host(50)
        self.port(80, 49), self.port(3389, 2)
        self.check({3389})

    def test_a_host_found_later_starts_with_its_own_first_scan(self):
        self.scan(50, 48)        # the seed's first scan did not see this host
        self.scan(5, 3)
        self.host(5)
        self.port(80, 5), self.port(443, 4)
        self.check(set())

    def test_a_cancelled_or_unrelated_scan_does_not_end_the_first_one(self):
        self.scan(10, 8, "cancelled")
        self.scan(9, 7, target=2)                    # another seed
        self.scan(9, 7, ips=["198.18.0.99"])         # one other address of this seed
        self.scan(9, 7, kind="engine-retry", ips=[self.IP])
<<<<<<< HEAD
        self.scan(9, 7, kind="passive")
=======
>>>>>>> sw/overview
        self.scan(6, 1)
        self.host(10)
        self.port(80, 10), self.port(443, 3)
        self.check(set())

    def test_batch_and_all_seed_scans_count(self):
        for targets in ("[1, 2]", None):
            with self.subTest(targets=targets):
                self.setUp()
                self.scan(50, 48, target=None, targets=targets)
                self.host(50)
                self.port(80, 49), self.port(8443, 2)
                self.check({8443})

    def test_an_accepted_port_is_not_marked(self):
        self.scan(50, 48)
        self.host(50)
        self.port(8443, 2, baselined=1)
        r = self.client.get("/api/easm/explore/services").json()["rows"][0]
        self.assertEqual(r["is_new"], 0)

    def test_epss_filter(self):
        self.scan(50, 48)
        self.host(50)
        self.port(80, 49), self.port(443, 49)
        self.c.execute("UPDATE vulns SET epss=0.6 WHERE port=443")
        self.c.commit()
        self.assertEqual([r["port"] for r in self.client.get("/api/easm/explore/findings", params={"epss_min": "0.5"}).json()["rows"]], [443])


if __name__ == "__main__":
    unittest.main()
