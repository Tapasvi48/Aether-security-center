"""The addresses one name points at are listed together on the asset pages (easm/samename.py). Throw-away SQLite only."""
import os
import shutil
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

from fastapi.testclient import TestClient

from easm import db, samename, server

V4, V6, OLD, EDGE = "198.18.0.10", "2001:db8::10", "198.18.0.99", "198.18.0.50"
TOKEN = "same-name-test-token"


class SameNameTests(unittest.TestCase):
    def setUp(self):
        self.close()
        self.tmp, self.orig = tempfile.mkdtemp(prefix="easm-same-name-"), db.DB_PATH
        db.DB_PATH = os.path.join(self.tmp, "t.db")
        db.init_db()
        self.c, now = db.get_conn(), db.iso()
        self.c.execute("INSERT INTO targets(id, label, kind, value) VALUES (1,'','host','example.com')")
        for ip, name, up, scanned in ((V4, "shop.example.com", 0, now), (V6, "example.com", 1, now), (EDGE, "cdn.example.net", 1, now)):
            self.c.execute("INSERT INTO hosts(ip, hostname, up, port_scanned_at, target_id, first_seen, last_seen) VALUES (?,?,?,?,1,?,?)",
                           (ip, name, up, scanned, now, now))
        for host, kind, ip, days in (("example.com", "A", V4, 0), ("example.com", "AAAA", V6, 0), ("example.com", "A", OLD, 9),
                                     ("a.example.net", "A", EDGE, 0), ("a.example.net", "A", V4, 0)):
            self.c.execute("INSERT INTO dns_records(target_id, host, type, value, first_seen, last_seen) VALUES (1,?,?,?,?,?)",
                           (host, kind, ip, now, db.iso(db.now() - timedelta(days=days))))
        for ip, port, state, src in ((V6, 443, "open", "nmap"), (V4, 443, "closed", "internetdb"), (V4, 8080, "closed", "internetdb"),
                                     (V4, 22, "closed", "nmap")):
            self.c.execute("INSERT INTO ports(ip, port, proto, state, source, first_seen, last_seen) VALUES (?,?,'tcp',?,?,?,?)",
                           (ip, port, state, src, now, now))
        self.c.commit()

    def close(self):
        c = getattr(db._local, "conn", None)
        if c is not None:
            c.close()
            db._local.conn = None

    def tearDown(self):
        self.close()
        db.DB_PATH = self.orig
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_both_addresses_of_a_seed_know_each_other_and_an_old_one_is_left_out(self):
        got = samename.groups([V4, V6, EDGE])
        self.assertEqual(got[V4], {"name": "example.com", "addresses": [V4, V6]})
        self.assertEqual(got[V6], got[V4])
        self.assertNotIn(EDGE, got)          # only a name nobody asked about points there
        self.assertEqual(samename.groups([]), {})

    def test_open_and_only_listed_ports_stay_apart(self):
        v4, v6 = samename.details([V6])[V6]["addresses"]
        self.assertEqual((v4["ip"], v4["up"], v4["scanned"], v4["ports"]), (V4, False, True, []))
        self.assertEqual([(p["port"], p["source"]) for p in v4["listed"]], [(443, "internetdb"), (8080, "internetdb")])   # not nmap's own 22
        self.assertEqual(([p["port"] for p in v6["ports"]], v6["listed"]), ([443], []))

    def test_the_asset_page_and_the_table_carry_it(self):
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN": TOKEN}):
            api = TestClient(server.app, headers={"Authorization": f"Bearer {TOKEN}"})
            self.assertEqual(api.get(f"/api/easm/host/{V4}/detail").json()["same_name"]["name"], "example.com")
            self.assertIsNone(api.get(f"/api/easm/host/{EDGE}/detail").json()["same_name"])
            rows = {r["ip"]: r["same_name"] for r in api.get("/api/easm/explore/hosts?live=all").json()["rows"]}
        self.assertEqual([a["ip"] for a in rows[V6]["addresses"]], [V4, V6])
        self.assertIsNone(rows[EDGE])


if __name__ == "__main__":
    unittest.main()
