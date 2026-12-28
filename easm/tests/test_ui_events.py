"""The Events page (easm/ui_events.py + static/events.js): every number equals the list it opens, nothing is left out,
and what a host's first scan found is not called new. Throw-away SQLite only."""
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from fastapi.testclient import TestClient

from easm import db, server, ui_events

NOW = datetime(2026, 3, 10, 12, 0, tzinfo=timezone.utc)
URL = "/api/easm/events"


def ev(i, **kw):
    r = {"id": f"C{i}", "src": "change", "at": "2026-03-10T10:00:00Z", "kind": "new_vuln", "title": f"CVE-2024-{1000 + i}: x", "detail": "", "severity": "high",
         "ip": "192.0.2.1", "asn": "AS64500", "port": 443, "status": "open", "event_type": "Network Vulnerability", "evidence": "active", "engines": ["nmap-vulners"]}
    r.update(kw)
    return r


def sample():
    ty = ["Network Vulnerability", "New Exposure", "New Asset"]
    return [ev(i, severity=ui_events.SEVERITIES[i % 5], evidence=ui_events.EVIDENCE[i % 3], event_type=ty[i % 2 + (i % 7 == 0)], ip=f"192.0.2.{i % 4}", port=[443, 0, 22][i % 3],
               status="closed" if i % 11 == 0 else "open", engines=[["nmap"], ["shodan", "nmap-nse"], []][i % 3], asn=[None, "AS64500"][i % 2],
               at=(NOW - timedelta(hours=9 * i)).strftime("%Y-%m-%dT%H:%M:%SZ")) for i in range(60)]


class QueryTests(unittest.TestCase):
    def test_every_choice_opens_a_list_of_exactly_that_length(self):
        rows = sample()
        for base in ({}, {"evidence": "active"}, {"severity": "critical|high", "status": "open"}, {"type": "New Exposure", "q": "2024"}, {"days": "7", "source": "nmap"}):
            d = ui_events.query(rows, base, NOW)
            for field in [*ui_events.FIELDS, "days"]:
                for o in d["facets"][field]:
                    got = ui_events.query(rows, {**base, field: o["value"]}, NOW)["total"]
                    self.assertEqual(got, o["n"], (base, field, o))

    def test_the_three_kinds_cover_every_event(self):
        d = ui_events.query(sample(), {}, NOW)
        self.assertEqual(sum(d["evidence"].values()), 60)
        self.assertEqual(sum(d["counts"].values()), 60)
        self.assertEqual(sum(d["status"].values()), 60)

    def test_a_day_bar_opens_that_day_on_the_readers_clock(self):
        rows = [ev(1, at="2026-03-09T20:00:00Z"), ev(2, at="2026-03-09T10:00:00Z")]
        for tz, day, n in (("0", "2026-03-09", 2), ("330", "2026-03-10", 1), ("330", "2026-03-09", 1)):
            d = ui_events.query(rows, {"tz": tz, "day": day}, NOW)
            self.assertEqual(d["total"], n)
            self.assertEqual(sum(s[d["daily"]["days"].index(day)] for s in d["daily"]["series"].values()), n)

    def test_order_pages_and_bad_input(self):
        rows = sample()
        d = ui_events.query(rows, {"sort": "port", "dir": "asc", "size": "7", "page": "99"}, NOW)
        self.assertEqual((d["page"], len(d["rows"])), (9, 4))
        first = ui_events.query(rows, {}, NOW)["rows"]
        self.assertEqual([r["severity"] for r in first[:12]], ["critical"] * 12)
        self.assertEqual([r["at"] for r in first[:12]], sorted((r["at"] for r in first[:12]), reverse=True))
        self.assertEqual(ui_events.query(rows, {"page": "x", "size": "x", "days": "x", "tz": "x", "day": "x", "sort": "x"}, NOW)["total"], 60)


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp, self.old = tempfile.mkdtemp(), db.DB_PATH
        self.close()
        db.DB_PATH = os.path.join(self.tmp, "e.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.c = db.get_conn()
        env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "events-test"})
        env.start()
        self.addCleanup(env.stop)
        self.client = TestClient(server.app, headers={"Authorization": "Bearer events-test"})

    def close(self):
        if getattr(db._local, "conn", None) is not None:
            db._local.conn.close()
            db._local.conn = None

    def tearDown(self):
        self.close()
        db.DB_PATH = self.old
        shutil.rmtree(self.tmp, ignore_errors=True)

    def change(self, ip, at, kind="new_port", port=443, **kw):
        self.c.execute("INSERT INTO changes(at, ip, port, kind, severity, detail, acknowledged) VALUES(?,?,?,?,?,?,?)",
                       (at, ip, port, kind, kw.get("severity", "low"), kw.get("detail", f"Port {port}/tcp opened"), kw.get("ack", 0)))
        return self.c.execute("SELECT last_insert_rowid()").fetchone()[0]

    def test_first_scan_and_unchecked_names(self):
        self.c.execute("INSERT INTO targets(id, label, kind, value, created_at) VALUES(1,'x','host','192.0.2.1',?)", ("2026-01-01T00:00:00Z",))
        self.c.execute("INSERT INTO hosts(ip, target_id, up, hostname, first_seen, last_seen) VALUES('192.0.2.1',1,1,'a.example','2026-01-01T00:01:00Z','2026-01-02T00:00:00Z')")
        self.c.execute("INSERT INTO scans(id, kind, target_id, status, started_at, finished_at) VALUES(1,'full',1,'ok','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z')")
        self.change("192.0.2.1", "2026-01-01T00:30:00Z", port=80)
        self.change("192.0.2.1", "2026-01-02T00:30:00Z", port=22)
        self.change("b.example", "2026-01-02T00:30:00Z", kind="new-subdomain", port=0, severity="info", detail="New sub-domain discovered: b.example")
        self.c.commit()
        d = self.client.get(URL).json()
        self.assertEqual({r["port"]: r["first_scan"] for r in d["rows"]}, {80: 1, 22: 0, 0: 0})
        self.assertEqual(d["rows"][0]["hostname"], "a.example")
        self.assertEqual(d["evidence"]["unverified"], 3)
        self.assertEqual(self.client.get(URL + "?evidence=unverified&type=New Asset").json()["total"], 1)

    def test_a_closed_alert_does_not_come_back_as_its_change(self):
        cid = self.change("192.0.2.9", "2026-01-02T00:00:00Z")
        self.c.execute("INSERT INTO alerts(at, kind, severity, ip, port, title, detail, status, change_id) VALUES(?,?,?,?,?,?,?,?,?)",
                       ("2026-01-02T00:00:00Z", "new_port", "low", "192.0.2.9", 443, "Port 443 opened", "", "closed", cid))
        self.c.commit()
        self.assertEqual(self.client.get(URL + "?status=open").json()["total"], 0)
        self.assertEqual(self.client.get(URL + "?status=closed").json()["total"], 1)

    def test_quick_with_many_events(self):
        for i in range(6000):
            self.change(f"198.51.100.{i % 250}", "2026-01-02T00:00:00Z", port=i % 900 + 1)
        self.c.commit()
        t = time.perf_counter()
        self.assertEqual(self.client.get(URL).json()["total"], 6000)
        self.assertLess(time.perf_counter() - t, 3)


class PageTests(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(os.path.dirname(server.__file__), "static", name), encoding="utf-8") as fh:
            return fh.read()

    def test_every_column_has_a_filter_and_filters_work_read_only(self):
        js = self.read("events.js")
        for k in ("severity", "event", "type", "asset", "port", "source", "asn", "days"):
            self.assertIn(f"    {k}: {{ label:", js)
        self.assertIn('.tu-btn, .tu-f, .tu-pop', self.read("auth.js"))


if __name__ == "__main__":
    unittest.main()
