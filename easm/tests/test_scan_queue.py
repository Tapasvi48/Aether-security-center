"""The scan queue and the scan pool (easm/scanqueue.py): a scan beyond the free slots waits and starts when a slot
frees, instead of being refused; the pool is sized from the machine; the scheduler fills free slots instead of packing
every due seed into one batch. Standard library + FastAPI's TestClient; a throw-away SQLite file per test."""
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from easm import db, ratebudget, scanner, scanqueue

_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-queue-test-")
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


class QueueTestCase(unittest.TestCase):
    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.c = db.get_conn()
        db.set_settings({"max_concurrent_scans": "2"})
        self.release = {}
        self._w = mock.patch.object(scanner, "_worker", side_effect=self._blocking_worker)
        self._w.start()
        # the dispatcher thread is not started in tests: drain() is called directly
        self._disp = mock.patch.object(scanqueue, "start_dispatcher")
        self._disp.start()
        with scanner._JOBS_LOCK:
            scanner.JOBS.clear()

    def tearDown(self):
        for ev in self.release.values():
            ev.set()
        for _ in range(200):
            if not scanner.any_running():
                break
            time.sleep(0.01)
        self._w.stop()
        self._disp.stop()

    def _blocking_worker(self, job, *a):
        ev = self.release.setdefault(job["job_id"], threading.Event())
        ev.wait(5)
        job.update(running=False)

    def finish(self, jid):
        self.release.setdefault(jid, threading.Event()).set()
        for _ in range(200):
            if not scanner.JOBS[jid].get("running"):
                return
            time.sleep(0.01)

    def add_target(self, value, **kw):
        cur = self.c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at)"
                             " VALUES (?,?,?,?,?,?,?,?)",
                             (value, db.parse_scope(value)[0], value, 1, kw.get("enabled", 1),
                              kw.get("schedule_minutes", 60), 1024, db.iso()))
        return cur.lastrowid


class QueueTests(QueueTestCase):
    def test_scan_beyond_the_pool_waits_and_starts_when_a_slot_frees(self):
        ids = [self.add_target(f"45.33.32.{i}") for i in (1, 2, 3, 4)]
        got = [scanqueue.submit(t, trigger="seed-added", policy="ondemand") for t in ids]
        self.assertEqual([g[0] for g in got], ["started", "started", "queued", "queued"])
        self.assertEqual(scanqueue.queued_target_ids(), {ids[2], ids[3]})
        self.assertEqual(scanqueue.drain(), [])           # no slot free yet: nothing starts
        self.finish(got[0][1])
        started = scanqueue.drain()
        self.assertEqual(len(started), 1)                 # oldest first
        self.assertEqual(scanner.JOBS[started[0]]["scope_target_id"], ids[2])
        self.assertEqual(scanqueue.queued_target_ids(), {ids[3]})
        row = db.one("SELECT * FROM scan_queue WHERE target_id=?", (ids[2],))
        self.assertEqual((row["status"], row["job_id"], row["trigger"], row["policy"]),
                         ("started", started[0], "seed-added", "ondemand"))

    def test_same_seed_is_not_queued_twice(self):
        ids = [self.add_target(f"45.33.32.{i}") for i in (1, 2, 3)]
        scanqueue.submit(ids[0]), scanqueue.submit(ids[1])
        a = scanqueue.submit(ids[2])
        b = scanqueue.submit(ids[2])
        self.assertEqual(a, b)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM scan_queue")["n"], 1)

    def test_seed_being_scanned_waits_and_does_not_block_the_next_row(self):
        a = self.add_target("45.33.32.1")
        b = self.add_target("45.33.32.2")
        db.set_settings({"max_concurrent_scans": "3"})
        first = scanqueue.submit(a)
        self.assertEqual(scanqueue.submit(a)[0], "queued")   # second scan of a seed being scanned waits
        c = self.add_target("45.33.32.3")
        scanqueue.enqueue(b)
        self.assertEqual(len(scanqueue.drain()), 1)          # b starts; a's row keeps its place
        self.assertEqual(scanqueue.queued_target_ids(), {a})
        self.finish(first[1])
        self.assertEqual(len(scanqueue.drain()), 1)
        self.assertEqual(scanqueue.queued_target_ids(), set())
        self.assertIsNotNone(c)

    def test_disabled_or_deleted_seed_leaves_the_queue(self):
        ids = [self.add_target(f"45.33.32.{i}") for i in (1, 2, 3, 4)]
        jobs = [scanqueue.submit(t) for t in ids]
        self.c.execute("UPDATE targets SET enabled=0 WHERE id=?", (ids[2],))
        self.finish(jobs[0][1])
        started = scanqueue.drain()
        self.assertEqual([scanner.JOBS[j]["scope_target_id"] for j in started], [ids[3]])
        self.assertEqual(db.one("SELECT status FROM scan_queue WHERE target_id=?", (ids[2],))["status"], "cancelled")
        self.assertEqual(scanqueue.submit(ids[2])[0], "refused")   # a disabled seed is not queued at all

    def test_cancel_and_position(self):
        ids = [self.add_target(f"45.33.32.{i}") for i in (1, 2, 3, 4)]
        res = [scanqueue.submit(t) for t in ids]
        self.assertEqual(scanqueue.position(res[3][1]), 2)
        self.assertTrue(scanqueue.cancel(res[2][1]))
        self.assertFalse(scanqueue.cancel(res[2][1]))
        self.assertEqual(scanqueue.position(res[3][1]), 1)

    def test_batch_row_drops_removed_seeds(self):
        ids = [self.add_target(f"45.33.32.{i}") for i in (1, 2, 3, 4, 5)]
        scanqueue.submit(ids[0]), scanqueue.submit(ids[1])
        how, qid = scanqueue.submit(None, target_ids=ids[2:], trigger="scheduled")
        self.assertEqual(how, "queued")
        self.c.execute("DELETE FROM targets WHERE id=?", (ids[3],))
        self.finish(min(scanner.JOBS))
        started = scanqueue.drain()
        self.assertEqual(len(started), 1)
        self.assertEqual(sorted(scanner.JOBS[started[0]]["scope_target_ids"]), [ids[2], ids[4]])

    def test_queue_survives_a_restart(self):
        ids = [self.add_target(f"45.33.32.{i}") for i in (1, 2, 3)]
        res = [scanqueue.submit(t) for t in ids]
        for jid in (res[0][1], res[1][1]):
            self.finish(jid)
        _close_conn()
        db.init_db()   # a restart: the waiting row is still there and starts
        self.assertEqual(len(scanqueue.drain()), 1)


class PoolSizeTests(QueueTestCase):
    def test_auto_pool_from_cpus_and_memory(self):
        self.assertEqual(scanqueue.auto_scans(cpus=4, mem_gb=15), 8)
        self.assertEqual(scanqueue.auto_scans(cpus=8, mem_gb=4), 6)      # memory bound
        self.assertEqual(scanqueue.auto_scans(cpus=1, mem_gb=1), 2)      # floor
        self.assertEqual(scanqueue.auto_scans(cpus=64, mem_gb=256), 24)  # ceiling

    def test_auto_tool_cap_is_never_one_wide(self):
        # read as a bare int, the auto value 0 made each scan's nmap verify pool one wide
        self.assertGreaterEqual(scanner.tool_cap({"max_tool_procs": "0"}), 12)
        self.assertEqual(scanner.tool_cap({"max_tool_procs": "20"}), 20)

    def test_setting_wins_and_zero_is_auto(self):
        self.assertEqual(scanqueue.max_scans({"max_concurrent_scans": "5"}), 5)
        with mock.patch.object(scanqueue, "auto_scans", return_value=7):
            self.assertEqual(scanqueue.max_scans({"max_concurrent_scans": "0"}), 7)
            self.assertEqual(scanqueue.max_scans({"max_concurrent_scans": "auto"}), 7)

    def test_old_fixed_defaults_move_to_auto_once(self):
        self.c.execute("DELETE FROM settings WHERE key=?", (db._SCAN_POOL_MARK,))
        db.set_settings({"max_concurrent_scans": "3", "max_tool_procs": "12", "discovery_parallel": "1"})
        db.init_db()
        s = db.get_settings()
        self.assertEqual((s["max_concurrent_scans"], s["max_tool_procs"], s["discovery_parallel"]), ("0", "0", "4"))
        db.set_settings({"max_concurrent_scans": "3"})   # chosen by hand afterwards: stays
        db.init_db()
        self.assertEqual(db.get_settings()["max_concurrent_scans"], "3")

    def test_hand_chosen_values_are_kept(self):
        self.c.execute("DELETE FROM settings WHERE key=?", (db._SCAN_POOL_MARK,))
        db.set_settings({"max_concurrent_scans": "6", "max_tool_procs": "20"})
        db.init_db()
        s = db.get_settings()
        self.assertEqual((s["max_concurrent_scans"], s["max_tool_procs"]), ("6", "20"))


class SchedulerFillTests(QueueTestCase):
    def test_spread_batches_fills_free_slots(self):
        items = [[{"id": i} for i in range(10)]]
        out = scanner.spread_batches(items, 4)
        self.assertEqual(len(out), 4)
        self.assertEqual(sorted(t["id"] for it in out for t in it), list(range(10)))
        self.assertEqual(len(scanner.spread_batches([[{"id": 1}]], 5)), 1)   # nothing to split

    def test_scheduler_spreads_small_seeds_over_free_slots_and_queues_the_rest(self):
        db.set_settings({"max_concurrent_scans": "3", "auto_scan_minutes": "1"})
        ids = [self.add_target(f"45.33.32.{i}") for i in range(1, 13)]
        started = scanner.scheduler_tick()
        self.assertEqual(len(started), 3)   # one batch per free slot instead of one batch of 12
        covered = set()
        for j in started:
            covered |= set(scanner.JOBS[j].get("scope_target_ids") or [scanner.JOBS[j]["scope_target_id"]])
        self.assertEqual(covered, set(ids))

    def test_scheduler_queues_what_does_not_fit(self):
        db.set_settings({"max_concurrent_scans": "2", "auto_scan_minutes": "1", "scan_batch_ips": "0"})
        ids = [self.add_target(f"45.33.32.{i}") for i in range(1, 6)]
        started = scanner.scheduler_tick()
        self.assertEqual(len(started), 2)
        self.assertEqual(scanqueue.queued_target_ids(), set(ids[2:]))
        self.assertEqual(scanner.scheduler_tick(), [])   # queued seeds are not started or queued again
        self.assertEqual(db.one("SELECT COUNT(*) n FROM scan_queue")["n"], 3)


class DiscoveryShareTests(unittest.TestCase):
    def test_a_lone_sweep_gets_the_whole_rate_and_parallel_ones_share_it(self):
        seen = []

        def fake_run(value, profile, s, *a, **k):
            seen.append(int(s["fast_rate"]) if "fast_rate" in s else None)
            return {}, "masscan"
        s = {"discovery_parallel": "4", "fast_rate": "1000", "scan_rate_pps": "1000"}
        with mock.patch.object(scanner, "_fast_discover_run", side_effect=fake_run), \
             mock.patch.object(scanner, "dial_capped", return_value=False):
            scanner._DISC_ACTIVE["n"] = 0
            scanner._fast_discover("203.0.113.1", "standard", s, "fast")
            self.assertEqual(seen[-1], 1000)
            scanner._DISC_ACTIVE["n"] = 1   # another sweep running: this one shares
            scanner._fast_discover("203.0.113.2", "standard", s, "fast")
            self.assertEqual(seen[-1], 500)
            scanner._DISC_ACTIVE["n"] = 0


class RateCeilingTests(unittest.TestCase):
    def test_raised_ceiling_is_safe_from_many_threads(self):
        s = {"scan_rate_pps": "1000"}

        def churn(k):
            for _ in range(200):
                ratebudget.raise_ceiling(k, {"scan_rate_pps": "2000"})
                ratebudget.ceiling(s)
                ratebudget.drop_ceiling(k)
        ths = [threading.Thread(target=churn, args=(i,)) for i in range(8)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        self.assertEqual(ratebudget.ceiling(s), 1000)


class NucleiSkipTests(unittest.TestCase):
    def test_only_skips_of_the_given_targets_make_a_run_partial(self):
        err = ("[INF] Skipped 172.18.0.2:4040 from target list as found unresponsive permanently: cause=\"port closed\"\n")
        st = {}
        proc = mock.Mock(returncode=0, stdout="", stderr=err)
        with mock.patch.object(scanner, "_run_cancellable", return_value=proc):
            scanner._nuclei_pass_inner(["http://172.18.0.2/", "http://172.18.0.2:8080/"], "web", None, st, {})
        self.assertEqual(st["status"], "ok")   # :4040 was never given: a template's own port, closed on this host
        st = {}
        proc.stderr = err.replace(":4040", ":8080")
        with mock.patch.object(scanner, "_run_cancellable", return_value=proc):
            scanner._nuclei_pass_inner(["http://172.18.0.2/", "http://172.18.0.2:8080/"], "web", None, st, {})
        self.assertEqual((st["status"], st["skipped"]), ("partial", ["172.18.0.2:8080"]))
        self.assertEqual(scanner._given_ports(["https://h/x", "10.0.0.1:22", "http://[2001:db8::1]:81/"]), {443, 22, 81})


class QueueApiTests(QueueTestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "queue-test-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer queue-test-token"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def test_seeds_beyond_the_pool_are_queued_listed_and_removable(self):
        got = []
        for i in (1, 2, 3):
            r = self.client.post("/api/easm/targets", json={"value": f"45.33.32.{i}"})
            self.assertEqual(r.status_code, 200, r.text)
            got.append(r.json())
        self.assertEqual([g["scan"] for g in got], ["started", "started", "queued"])
        self.assertTrue(got[2]["scan_started"])
        self.assertEqual(got[2]["queue_position"], 1)
        q = self.client.get("/api/easm/scan/queue").json()
        self.assertEqual([r["target_id"] for r in q["rows"]], [got[2]["id"]])
        self.assertEqual(q["max_concurrent"], 2)
        st = self.client.get("/api/easm/scan/status").json()
        self.assertEqual(len(st["queued"]), 1)
        r = self.client.delete(f"/api/easm/scan/queue/{got[2]['queue_id']}")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.delete(f"/api/easm/scan/queue/{got[2]['queue_id']}").status_code, 409)

    def test_scan_now_beyond_the_pool_is_queued(self):
        ids = [self.add_target(f"45.33.32.{i}") for i in (1, 2, 3)]
        for t in ids[:2]:
            self.assertTrue(self.client.post("/api/easm/scan", json={"target_id": t}).json()["ok"])
        r = self.client.post("/api/easm/scan", json={"target_id": ids[2]}).json()
        self.assertTrue(r["ok"])
        self.assertTrue(r["queued"])
        self.assertIn("Queued", r["message"])

    def test_settings_accept_auto(self):
        r = self.client.put("/api/easm/settings", json={"max_concurrent_scans": "0", "max_tool_procs": "0"})
        self.assertEqual(r.status_code, 200, r.text)


if __name__ == "__main__":
    unittest.main()
