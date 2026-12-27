"""Automatic attribution runs: queued by a finished scan, one at a time per seed, honouring EASM_OFFLINE and the
identity step, filling the review queue only. No lookup leaves the process: RDAP and PTR are mocked.
    python -m unittest easm.tests.test_attribution_auto
"""
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from easm import attribution, db


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


class AutoRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="easm-attr-auto-")
        self.orig = db.DB_PATH
        _close()
        db.DB_PATH = os.path.join(self.tmp, "easm.db")
        db._FERNET["checked"] = False
        db.init_db()
        attribution.ensure()
        c = db.get_conn()
        for tid, val, enabled, at, scan in ((1, "example.com", 1, db.iso(), 11), (2, "203.0.113.0/28", 1, None, None),
                                            (3, "example.org", 0, db.iso(), 12)):
            c.execute("INSERT INTO targets(id, label, kind, value, authorized, enabled, created_at, last_scan_at, last_scan_id) "
                      "VALUES (?,?,?,?,1,?,?,?,?)", (tid, val, "host", val, enabled, db.iso(), at, scan))
        c.execute("INSERT INTO hosts(ip, target_id, hostname, up) VALUES ('198.51.100.10', 1, 'www.example.com', 1)")
        c.execute("INSERT INTO ports(ip, port, proto, state, tls) VALUES ('198.51.100.10', 443, 'tcp', 'open', ?)",
                  (json.dumps({"subject": "example.com", "sans": ["example.com", "example-shop.net"]}),))
        self.rdap = mock.patch.object(attribution, "_rdap_registrant", return_value={}).start()
        self.ptr = mock.patch.object(attribution, "_ptr", return_value="").start()
        mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"}).start()

    def tearDown(self):
        self.idle()
        mock.patch.stopall()
        _close()
        db.DB_PATH = self.orig
        shutil.rmtree(self.tmp, ignore_errors=True)

    def idle(self):
        end = time.time() + 10
        while time.time() < end:
            with attribution._auto_lock:
                if not attribution._auto["thread"]:
                    return
            time.sleep(0.01)
        self.fail("the background run did not end")

    def looked_up(self):
        return any(True in c.args[1:] or c.kwargs.get("lookup") for c in self.rdap.call_args_list)

    def test_a_scan_fills_the_queue_and_accepts_nothing(self):
        before = db.one("SELECT COUNT(*) n FROM targets")["n"]
        self.assertEqual(attribution.schedule({1: "x"}, 11, lookup=True), 1)
        self.idle()
        q = attribution.queue()
        self.assertEqual([(r["value"], r["status"]) for r in q["rows"]], [("example-shop.net", "pending")])
        self.assertTrue(q["auto"]["last_checked"])
        self.assertFalse(q["auto"]["running"])
        self.assertEqual((q["auto"]["seeds"], q["auto"]["scanned"], q["auto"]["checked"]), (2, 1, 1))
        self.assertEqual(db.one("SELECT COUNT(*) n FROM targets")["n"], before)
        self.assertTrue(self.looked_up())
        self.ptr.assert_not_called()
        attribution.review(q["rows"][0]["id"], "third-party")
        attribution.schedule([1], 13)
        self.idle()
        self.assertEqual(db.one("SELECT status FROM attribution_candidates")["status"], "third-party")

    def test_offline_and_the_identity_switch_stop_the_lookups(self):
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "1"}):
            attribution.schedule([1], 11, lookup=True, ptr=True)
            self.idle()
        attribution.schedule([1], 11, lookup=False)
        self.idle()
        self.assertFalse(self.looked_up())
        self.ptr.assert_not_called()

    def test_one_run_per_seed_at_a_time(self):
        gate, entered, active, most = threading.Event(), threading.Event(), [0], [0]

        def slow(*a, **k):
            active[0] += 1
            most[0] = max(most[0], active[0])
            entered.set()
            gate.wait(5)
            active[0] -= 1
            return []
        with mock.patch.object(attribution, "propose", side_effect=slow) as p:
            attribution.schedule([1], 11)
            self.assertTrue(entered.wait(5))
            attribution.schedule([1], 12)
            attribution.schedule([1], 13)       # already waiting: not queued twice
            self.assertTrue(attribution.auto_status(1)["running"])
            self.assertTrue(attribution.run(1)["skipped"])
            gate.set()
            self.idle()
            self.assertEqual((p.call_count, most[0]), (2, 1))

    def test_a_failure_stays_inside(self):
        with mock.patch.object(attribution, "propose", side_effect=RuntimeError("boom")), self.assertLogs("easm.attribution", "WARNING"):
            attribution.schedule([1, 999], 11)
            self.idle()
        self.assertIsNone(attribution.auto_status()["last_checked"])
        with mock.patch.object(attribution.threading, "Thread", side_effect=RuntimeError("no thread")), \
                self.assertLogs("easm.attribution", "WARNING"):
            self.assertEqual(attribution.schedule([1], 11), 0)
        attribution._auto["queue"].clear()

    def test_catch_up_takes_scanned_seeds_never_checked(self):
        self.assertEqual(attribution.catch_up(), 1)     # seed 2 was never scanned, seed 3 is disabled
        self.idle()
        self.assertFalse(self.looked_up())
        self.assertEqual(attribution.catch_up(), 0)
        db.get_conn().execute("UPDATE targets SET last_scan_id=20 WHERE id=1")   # a restart lost the run of scan 20
        self.assertEqual(attribution.catch_up(), 1)

    def test_check_again_answers_at_once(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        app = FastAPI()
        app.include_router(attribution.router)
        cl = TestClient(app)
        r = cl.post("/api/easm/attribution/run", json={"seed_id": 1, "lookup": True, "background": True})
        self.assertEqual(r.json(), {"ok": True, "queued": 1})
        self.assertEqual(cl.post("/api/easm/attribution/run", json={"seed_id": 999, "background": True}).status_code, 404)
        self.idle()
        self.assertTrue(cl.get("/api/easm/attribution/candidates?limit=1").json()["auto"]["last_checked"])


if __name__ == "__main__":
    unittest.main()
