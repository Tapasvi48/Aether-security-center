"""Add seeds with a scan profile, a repeat interval and a first-scan choice (POST /api/easm/targets scan_profile,
schedule_minutes, first_scan now | schedule | manual): the first scan runs the seed's own profile (profile_source
"seed"), "wait for the schedule" is not due until its interval has passed, "don't scan yet" keeps no repeat, the
ASN path stores the same choices, and the answer says whether the scan started, was queued or was not started.
Throw-away SQLite only. Run:
    python -m unittest easm.tests.test_seed_add_options
"""
import os
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import db, policy, scanner

_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-seed-add-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _close_conn()
    db.DB_PATH = _ORIG_DB
    shutil.rmtree(_TMP, ignore_errors=True)


def _close_conn():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


class SeedAddTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls.server = server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "seed-add-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer seed-add-token"})
        # one database for the class: the test client serves requests on its own threads, whose SQLite connection
        # (db._local) would stay on an earlier test's file if each test switched DB_PATH
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        _p, errs = policy.create_profile({"name": "Mine", "from": "fast"}, who="tester")
        assert not errs, errs

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def setUp(self):
        c = db.get_conn()
        for table in ("scans", "targets"):
            c.execute(f"DELETE FROM {table}")
        c.commit()
        db.set_settings({"auto_scan_minutes": "0", "weekly_scan_enabled": "0", "scan_batch_ips": "4096"})
        scanner.JOBS.clear()

    def tearDown(self):
        scanner.JOBS.clear()

    def add(self, run_scan_return=5, **body):
        with mock.patch.object(scanner, "run_scan", return_value=run_scan_return) as rs:
            r = self.client.post("/api/easm/targets", json=body)
        return r, rs

    def seed(self, tid):
        return db.one("SELECT * FROM targets WHERE id=?", (tid,))

    # ---------------------------------------------------------------- first scan now
    def test_first_scan_runs_the_seeds_own_profile(self):
        r, rs = self.add(value="45.33.32.1", scan_profile="Mine", schedule_minutes=1440)
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual((d["scan"], d["scan_started"], d["first_scan"], d["scan_profile"], d["schedule_minutes"]),
                         ("started", True, "now", "mine", 1440))
        kw = rs.call_args.kwargs
        self.assertEqual((kw["scan_profile"], kw["profile_source"], kw["policy"], kw["trigger"]),
                         ("mine", "seed", "ondemand", "seed-added"))
        t = self.seed(d["id"])
        self.assertEqual((t["scan_profile"], t["schedule_minutes"]), ("mine", 1440))

    def test_default_profile_and_weekly_repeat(self):
        r, rs = self.add(value="45.33.32.2")
        d = r.json()
        self.assertEqual((d["scan"], d["scan_profile"], d["schedule_minutes"]), ("started", "", 10080))
        self.assertIsNone(rs.call_args.kwargs["scan_profile"])   # the On-demand policy

    def test_built_in_profile_key_is_accepted(self):
        r, rs = self.add(value="45.33.32.3", scan_profile="fast")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(rs.call_args.kwargs["scan_profile"], "fast")

    def test_unknown_profile_is_refused_and_nothing_is_added(self):
        r, rs = self.add(value="45.33.32.4", scan_profile="turbo")
        self.assertEqual(r.status_code, 400)
        self.assertIn("scan_profile", r.json()["detail"])
        self.assertFalse(rs.called)
        self.assertIsNone(db.one("SELECT 1 FROM targets WHERE value='45.33.32.4'"))

    def test_outcome_busy_and_queued(self):
        # every slot busy: the first scan waits in the scan queue (v25) instead of not starting at all
        r, _ = self.add(run_scan_return=None, value="45.33.32.5")
        self.assertEqual((r.json()["scan"], r.json()["scan_started"]), ("queued", True))
        self.assertGreaterEqual(r.json()["queue_position"], 1)
        r, _ = self.add(run_scan_return=-12, value="45.33.32.6")   # a job queued on a remote scanner
        self.assertEqual((r.json()["scan"], r.json()["scan_started"]), ("queued", True))


    def test_the_real_first_scan_records_profile_source_seed(self):
        with mock.patch.object(scanner.threading, "Thread"):
            r = self.client.post("/api/easm/targets", json={"value": "45.33.32.8", "scan_profile": "mine"})
        self.assertEqual(r.json()["scan"], "started")
        job = scanner.JOBS[r.json()["job_id"]]
        self.assertEqual((job["scan_profile"], job["profile_source"], job["policy"]), ("mine", "seed", "ondemand"))

    # ---------------------------------------------------------------- wait for the schedule / don't scan yet
    def test_wait_for_the_schedule_is_not_due_until_the_interval(self):
        r, rs = self.add(value="45.33.32.10", first_scan="schedule", schedule_minutes=720, scan_profile="mine")
        d = r.json()
        self.assertEqual((d["scan"], d["scan_started"]), ("schedule", False))
        self.assertFalse(rs.called)
        tid = d["id"]
        self.assertEqual([t["id"] for t in scanner.due_targets()], [])
        later = [t["id"] for t in scanner.due_targets(db.now() + timedelta(minutes=721))]
        self.assertEqual(later, [tid])
        db.set_settings({"auto_scan_minutes": "60"})
        nxt = self.client.get(f"/api/easm/targets/{tid}").json()
        nxt = nxt.get("seed", nxt).get("next_scan_at") if isinstance(nxt, dict) else None
        self.assertTrue(nxt and nxt > db.iso(db.now() + timedelta(minutes=700)))
        q = {x["id"]: x for x in self.server._scan_queue()["targets"]}[tid]
        self.assertEqual((q["status"], q["scheduled_profile"]), ("scheduled", "mine"))

    def test_dont_scan_yet_keeps_no_repeat(self):
        r, rs = self.add(value="45.33.32.11", first_scan="manual", schedule_minutes=0)
        d = r.json()
        self.assertEqual((d["scan"], d["schedule_minutes"]), ("manual", 0))
        self.assertFalse(rs.called)
        self.assertEqual(self.seed(d["id"])["schedule_minutes"], 0)
        db.set_settings({"weekly_scan_enabled": "1"})   # the console-wide weekly scan waits a week too
        self.assertEqual(scanner.due_targets(), [])
        q = {x["id"]: x for x in self.server._scan_queue()["targets"]}[d["id"]]
        self.assertEqual((q["status"], q["phase"]), ("idle", "not scanned yet"))
        # a repeat with "don't scan yet" is a contradiction: refused, not silently dropped
        r, _ = self.add(value="45.33.32.12", first_scan="manual", schedule_minutes=1440)
        self.assertEqual(r.status_code, 400)

    def test_first_scan_validation(self):
        r, _ = self.add(value="45.33.32.13", first_scan="tomorrow")
        self.assertEqual(r.status_code, 400)
        r, _ = self.add(value="45.33.32.13", first_scan="now", autoscan=False)
        self.assertEqual(r.status_code, 400)
        r, rs = self.add(value="45.33.32.14", first_scan="schedule", autoscan=False)   # agreeing: fine
        self.assertEqual(r.status_code, 200, r.text)

    def test_autoscan_string_false_does_not_scan(self):
        r, rs = self.add(value="45.33.32.15", autoscan="false")
        self.assertEqual((r.status_code, r.json()["scan"]), (200, "next_pass"))
        self.assertFalse(rs.called)
        self.assertEqual([t["id"] for t in scanner.due_targets()], [r.json()["id"]])   # as before: next pass

    def test_bad_schedule_is_refused(self):
        r, _ = self.add(value="45.33.32.16", schedule_minutes="abc")
        self.assertEqual(r.status_code, 400)

    # ---------------------------------------------------------------- ASN
    def asn(self, body, announced=("192.0.2.0/24", "198.18.0.0/24", "198.19.0.0/24"), run_scan=None):
        from easm import enrich
        calls = []

        def fake(tid=None, *a, **kw):
            calls.append((sorted(kw.get("target_ids") or [tid]), kw.get("scan_profile"), kw.get("profile_source")))
            return 9 if run_scan is None else run_scan
        with mock.patch.object(enrich, "asn_cidrs", return_value=list(announced)), \
             mock.patch.object(scanner, "run_scan", side_effect=fake):
            r = self.client.post("/api/easm/targets", json={"value": "AS64496", **body})
        return r, calls

    def test_asn_stores_profile_and_schedule_and_batches_the_ticked_subnets(self):
        # one scan slot: the ticked subnets are one batch (with more free slots they are spread, test_scan_queue)
        db.set_settings({"scan_batch_ips": "4096", "max_concurrent_scans": "1"})
        r, calls = self.asn({"cidrs": ["192.0.2.0/24", "198.18.0.0/24", "198.19.0.0/24"],
                             "scan": ["192.0.2.0/24", "198.18.0.0/24"], "scan_profile": "mine", "schedule_minutes": 2880})
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual((d["cidrs"], d["scans_started"], d["seeds_scanning"], d["seeds_not_started"], d["scan_started"]),
                         (3, 1, 2, 0, True))
        rows = {t["value"]: t for t in db.rows("SELECT * FROM targets")}
        self.assertEqual({(t["scan_profile"], t["schedule_minutes"]) for t in rows.values()}, {("mine", 2880)})
        ticked = sorted(rows[c]["id"] for c in ("192.0.2.0/24", "198.18.0.0/24"))
        self.assertEqual(calls, [(ticked, "mine", "seed")])   # one batch scan, the seeds' own profile
        # the subnet that was not ticked waits for its repeat interval instead of being due on the next pass
        self.assertTrue(rows["198.19.0.0/24"]["last_attempt_at"])
        self.assertFalse(rows["192.0.2.0/24"]["last_attempt_at"])
        self.assertNotIn(rows["198.19.0.0/24"]["id"], [t["id"] for t in scanner.due_targets()])

    def test_asn_wait_for_schedule_scans_nothing(self):
        r, calls = self.asn({"cidrs": ["192.0.2.0/24"], "scan": ["192.0.2.0/24"], "first_scan": "schedule"})
        self.assertEqual((r.json()["scans_started"], calls), (0, []))
        self.assertEqual(scanner.due_targets(), [])

    def test_asn_busy_slots_are_reported(self):
        db.set_settings({"scan_batch_ips": "0"})   # batching off: one scan per subnet
        r, calls = self.asn({"cidrs": ["192.0.2.0/24", "198.18.0.0/24"], "scan": ["192.0.2.0/24", "198.18.0.0/24"]},
                            run_scan=None)
        self.assertEqual(r.json()["scans_started"], 2)
        r, calls = self.asn({"cidrs": ["198.19.0.0/24"], "scan": ["198.19.0.0/24"]}, run_scan=False)
        d = r.json()
        # every slot busy: queued (v25), so it is covered and starts when a slot frees
        self.assertEqual((d["scans_started"], d["seeds_not_started"], d["scan_started"]), (1, 0, True))
        from easm import scanqueue
        self.assertIn(db.one("SELECT id FROM targets WHERE value='198.19.0.0/24'")["id"], scanqueue.queued_target_ids())

    def test_asn_unknown_profile_is_refused_before_choosing(self):
        r, calls = self.asn({"scan_profile": "turbo"})
        self.assertEqual(r.status_code, 400)


if __name__ == "__main__":
    unittest.main()
