"""Several scans at once on remote scanners: worker slots, atomic claims, the shared queue, re-queue, ingest retries."""
import os
import shutil
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import db, remote, scanner

_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-slots-")
    _ORIG = db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _ago(seconds):
    return db.iso(db.now() - timedelta(seconds=seconds))


class SlotsTestCase(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"slots-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        db.set_settings({"default_scanner_id": ""})
        self._notify = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self._notify.start()
        self.addCleanup(self._notify.stop)
        self.tids = [self.seed(f"203.0.113.{i * 4}/30") for i in range(3)]
        self.a, _ = remote.create_node("probe-a", "tester")
        self.b, _ = remote.create_node("probe-b", "tester")

    def seed(self, value, scanner_id=None):
        cur = db.get_conn().execute(
            "INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at, scanner_id)"
            " VALUES (?,'cidr',?,1,1,0,16,?,?)", (value, value, db.iso(), scanner_id))
        return cur.lastrowid

    def target(self, tid):
        return db.one("SELECT * FROM targets WHERE id=?", (tid,))

    def job(self, rid):
        return db.one("SELECT * FROM remote_jobs WHERE id=?", (rid,))

    def payload(self):
        return {"scan": {"status": "ok", "message": "measured"}, "hosts": [{"ip": "203.0.113.1"}],
                "ports": [{"ip": "203.0.113.1", "port": 443, "proto": "tcp", "service": "https", "source": "nmap"}],
                "vulns": [], "web": [], "ran_engines": ["nmap"], "close_vulns": True, "close_ports": True}


class Claims(SlotsTestCase):
    def test_two_slots_claim_two_different_jobs(self):
        r1, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        r2, _ = remote.dispatch(self.a["id"], self.target(self.tids[1]))
        j1 = remote.next_job(self.a, {"worker": "w-0", "slots": 2})
        j2 = remote.next_job(self.a, {"worker": "w-1", "slots": 2})
        self.assertEqual({j1["id"], j2["id"]}, {r1, r2})
        self.assertEqual(self.job(j1["id"])["claimed_by"], "w-0")
        self.assertEqual(self.job(j2["id"])["claimed_by"], "w-1")
        self.assertEqual([n["slots"] for n in remote.list_nodes() if n["id"] == self.a["id"]], [2])

    def test_a_running_job_is_only_handed_back_to_its_own_slot(self):
        rid, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        self.assertEqual(remote.next_job(self.a, {"worker": "w-0"})["id"], rid)
        self.assertIsNone(remote.next_job(self.a, {"worker": "w-1"}))        # a second slot / process gets nothing
        self.assertEqual(remote.next_job(self.a, {"worker": "w-0"})["id"], rid)   # the restarted slot gets it back

    def test_an_old_agent_without_a_worker_id_still_works(self):
        rid, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        self.assertEqual(remote.next_job(self.a, {})["id"], rid)
        self.assertEqual(remote.next_job(self.a, {})["id"], rid)
        self.assertIsNone(remote.next_job(self.a, {"worker": "w-1"}))
        self.assertEqual(remote.progress(self.a, rid, {"phase": "active"}), False)
        self.assertEqual(remote.finish(self.a, rid, {"ok": True, "payload": self.payload()})["status"], "ok")

    def test_claims_race_without_handing_one_job_out_twice(self):
        rids = [remote.dispatch(self.a["id"], self.target(t))[0] for t in self.tids]
        got, lock = [], threading.Lock()

        def worker(k):
            j = remote.next_job(self.a, {"worker": f"w-{k}"})
            with lock:
                got.append(j and j["id"])
            _close()

        threads = [threading.Thread(target=worker, args=(k,)) for k in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        claimed = [g for g in got if g]
        self.assertEqual(sorted(claimed), sorted(rids))     # each job once, no job twice


class SharedQueue(SlotsTestCase):
    def test_an_idle_scanner_takes_a_pool_job_from_an_offline_one(self):
        rid, sid = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        self.assertEqual(self.job(rid)["pinned"], remote.PIN_POOL)
        job = remote.next_job(self.b, {"worker": "b-0"})
        self.assertEqual(job["id"], rid)
        row = self.job(rid)
        self.assertEqual((row["node_id"], row["status"], row["claimed_by"]), (self.b["id"], "running", "b-0"))
        self.assertEqual(db.one("SELECT tool FROM scans WHERE id=?", (sid,))["tool"], "remote:probe-b")
        # the result comes from the scanner that took it
        self.assertEqual(remote.finish(self.b, rid, {"ok": True, "worker": "b-0", "payload": self.payload()})["status"], "ok")

    def test_a_scanner_prefers_its_own_queue(self):
        ra, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        rb, _ = remote.dispatch(self.b["id"], self.target(self.tids[1]))
        self.assertEqual(remote.next_job(self.b, {"worker": "b-0"})["id"], rb)
        self.assertEqual(remote.next_job(self.b, {"worker": "b-1"})["id"], ra)   # then the pool

    def test_a_pinned_job_is_never_taken_by_another_scanner(self):
        tid = self.seed("198.51.100.0/30", scanner_id=self.a["id"])
        rid, _ = remote.dispatch(self.a["id"], self.target(tid))
        self.assertEqual(self.job(rid)["pinned"], remote.PIN_NODE)
        r2, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]), pinned=remote.PIN_NODE)   # chosen by hand
        self.assertIsNone(remote.next_job(self.b, {"worker": "b-0"}))
        self.assertEqual({self.job(rid)["status"], self.job(r2)["status"]}, {"queued"})

    def test_the_default_scanner_keeps_its_jobs_until_it_has_been_offline(self):
        db.set_settings({"default_scanner_id": str(self.a["id"])})
        self.assertEqual(remote.pick_node()["id"], self.a["id"])
        rid, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        self.assertEqual(self.job(rid)["pinned"], remote.PIN_PREFER)
        remote.touch(self.a, {})                                            # the default scanner is online
        self.assertIsNone(remote.next_job(self.b, {"worker": "b-0"}))
        db.get_conn().execute("UPDATE scanner_nodes SET last_seen_at=? WHERE id=?",
                              (_ago(remote.NODE_ONLINE_SECONDS + 30), self.a["id"]))
        self.assertEqual(remote.next_job(self.b, {"worker": "b-0"})["id"], rid)

    def test_pick_node_spreads_by_slots(self):
        remote.touch(self.a, {"slots": 4})
        remote.touch(self.b, {"slots": 1})
        remote.dispatch(self.a["id"], self.target(self.tids[0]))
        remote.dispatch(self.b["id"], self.target(self.tids[1]))
        self.assertEqual(remote.pick_node()["id"], self.a["id"])          # 1/4 busy beats 1/1

    def test_a_pool_job_waits_past_the_ttl_while_a_scanner_is_online(self):
        pool, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        pinned, _ = remote.dispatch(self.a["id"], self.target(self.tids[1]), pinned=remote.PIN_NODE)
        old = _ago(remote.QUEUE_TTL_SECONDS + 60)
        db.get_conn().execute("UPDATE remote_jobs SET created_at=?", (old,))
        remote.touch(self.b, {})
        remote.sweep_stale()
        self.assertEqual(self.job(pool)["status"], "queued")
        self.assertEqual(self.job(pinned)["status"], "error")
        db.get_conn().execute("UPDATE scanner_nodes SET last_seen_at=?", (_ago(3600),))
        remote.sweep_stale()                                                # nobody left to take it
        self.assertEqual(self.job(pool)["status"], "error")


class Recovery(SlotsTestCase):
    def stale(self, rid):
        db.get_conn().execute("UPDATE remote_jobs SET heartbeat_at=? WHERE id=?", (_ago(remote.JOB_STALE_SECONDS + 60), rid))

    def test_a_dead_workers_job_is_requeued_once_then_failed(self):
        rid, sid = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        remote.next_job(self.a, {"worker": "w-0"})
        self.stale(rid)
        remote.sweep_stale()
        row = self.job(rid)
        self.assertEqual((row["status"], row["attempts"], row["claimed_by"]), ("queued", 1, None))
        self.assertEqual(db.one("SELECT status FROM scans WHERE id=?", (sid,))["status"], "running")
        self.assertEqual(remote.next_job(self.a, {"worker": "w-1"})["id"], rid)   # another slot runs it again
        self.stale(rid)
        remote.sweep_stale()
        row = self.job(rid)
        self.assertEqual(row["status"], "error")
        self.assertTrue(row["message"].startswith(remote.STALE_MESSAGE))

    def test_a_late_result_of_a_requeued_job_is_still_taken(self):
        rid, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        remote.next_job(self.a, {"worker": "w-0"})
        self.stale(rid)
        remote.sweep_stale()
        self.assertEqual(self.job(rid)["status"], "queued")
        res = remote.finish(self.a, rid, {"ok": True, "worker": "w-0", "payload": self.payload()})
        self.assertEqual(res["status"], "ok")
        self.assertEqual(self.job(rid)["status"], "done")

    def test_the_slot_that_lost_a_job_cannot_fail_or_heartbeat_it(self):
        rid, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        remote.next_job(self.a, {"worker": "w-0"})
        self.stale(rid)
        remote.sweep_stale()
        remote.next_job(self.a, {"worker": "w-1"})
        self.assertIsNone(remote.progress(self.a, rid, {"worker": "w-0", "phase": "x"}))
        self.assertFalse(remote.progress(self.a, rid, {"worker": "w-1", "phase": "x"}))
        res = remote.finish(self.a, rid, {"ok": False, "worker": "w-0", "error": "boom"})
        self.assertTrue(res.get("ignored"))
        self.assertEqual(self.job(rid)["status"], "running")


class Ingest(SlotsTestCase):
    def test_a_retry_while_ingesting_gets_202_not_409(self):
        from easm import server
        rid, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        remote.next_job(self.a, {"worker": "w-0"})
        db.get_conn().execute("UPDATE remote_jobs SET status='ingesting' WHERE id=?", (rid,))
        body = {"ok": True, "worker": "w-0", "payload": self.payload()}
        self.assertTrue(remote.finish(self.a, rid, body)["ingesting"])
        with mock.patch.object(server, "_require_node", return_value=self.a):
            resp = server.node_result(mock.MagicMock(), self.a["id"], rid, body)
        self.assertEqual(resp.status_code, 202)
        # a failure report while the result is being stored does not fail the job either
        self.assertTrue(remote.finish(self.a, rid, {"ok": False, "worker": "w-0"})["ingesting"])
        self.assertEqual(self.job(rid)["status"], "ingesting")

    def test_finish_does_not_overwrite_an_outcome_set_during_ingest(self):
        rid, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        remote.next_job(self.a, {"worker": "w-0"})

        def slow_ingest(job, payload, cancelled=False):
            remote._fail_job(job, "closed meanwhile", cancelled=True)
            return {"status": "ok", "hosts": 1}

        with mock.patch.object(remote, "ingest", side_effect=slow_ingest):
            remote.finish(self.a, rid, {"ok": True, "worker": "w-0", "payload": self.payload()})
        self.assertEqual(self.job(rid)["status"], "cancelled")

    def test_ingesting_jobs_stay_in_the_live_view(self):
        rid, _ = remote.dispatch(self.a["id"], self.target(self.tids[0]))
        remote.next_job(self.a, {"worker": "w-0"})
        db.get_conn().execute("UPDATE remote_jobs SET status='ingesting' WHERE id=?", (rid,))
        views = remote.remote_views()
        self.assertEqual([v["remote_job_id"] for v in views], [rid])
        self.assertEqual(views[0]["phase"], "storing results")


class Dedupe(SlotsTestCase):
    def test_the_same_seed_is_never_queued_twice(self):
        t = self.target(self.tids[0])
        results, lock = [], threading.Lock()

        def go():
            try:
                remote.dispatch(self.a["id"], t)
                ok = True
            except ValueError:
                ok = False
            with lock:
                results.append(ok)
            _close()

        threads = [threading.Thread(target=go) for _ in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(results.count(True), 1)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM remote_jobs WHERE target_id=?", (t["id"],))["n"], 1)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM scans WHERE target_id=?", (t["id"],))["n"], 1)


class AgentSlots(unittest.TestCase):
    def test_slot_count(self):
        from easm import agent
        self.assertEqual(agent.slot_count("auto", cpus=8), 4)
        self.assertEqual(agent.slot_count("auto", cpus=16), 4)
        self.assertEqual(agent.slot_count("auto", cpus=2), 1)
        self.assertEqual(agent.slot_count("auto", cpus=1), 1)
        self.assertEqual(agent.slot_count("", cpus=6), 3)
        self.assertEqual(agent.slot_count("1"), 1)
        self.assertEqual(agent.slot_count("0"), 1)
        self.assertEqual(agent.slot_count("40"), 16)
        self.assertEqual(agent.slot_count("junk", cpus=4), 2)

    def test_each_slot_gets_its_share_of_the_rate_and_tool_caps(self):
        from easm import agent, ratebudget
        s = {"scan_rate_pps": "1000", "fast_rate": "800", "max_tool_procs": "12", "other": "x"}
        self.assertEqual(agent.slot_share(s, 1), s)                          # one slot: unchanged
        got = agent.slot_share(s, 4)
        self.assertEqual((got["scan_rate_pps"], got["fast_rate"], got["max_tool_procs"], got["other"]), ("250", "200", "3", "x"))
        low = agent.slot_share({"scan_rate_pps": "50", "fast_rate": "50", "max_tool_procs": "4"}, 16)
        self.assertEqual((low["scan_rate_pps"], low["fast_rate"], low["max_tool_procs"]),
                         (str(ratebudget.MIN_PPS), str(ratebudget.MIN_PPS), "1"))
        # the slots together stay within the machine's ceiling
        self.assertLessEqual(int(agent.slot_share(s, 3)["scan_rate_pps"]) * 3, 1000)

    def test_worker_id_is_kept_across_restarts(self):
        from easm import agent
        folder = tempfile.mkdtemp(prefix="easm-agent-id-")
        self.addCleanup(shutil.rmtree, folder, True)
        with mock.patch.dict(os.environ, {agent.BASE_ENV: folder, agent.SLOT_ENV: "2"}):
            agent._WORKER.clear()
            first = agent.worker_id()
            agent._WORKER.clear()
            self.assertEqual(agent.worker_id(), first)
            self.assertTrue(first.endswith("-2"))
        agent._WORKER.clear()

    def test_upload_waits_while_the_console_is_still_storing(self):
        from easm import agent
        answers = [{"ok": True, "ingesting": True}, {"ok": True, "ingesting": True}, {"ok": True, "status": "ok"}]
        delays = []
        with mock.patch.object(agent, "_post", side_effect=answers):
            self.assertEqual(agent.upload("http://c", 1, "t", 9, {"ok": True}, sleep=delays.append), "uploaded")
        self.assertEqual(delays, [agent.INGEST_POLL, agent.INGEST_POLL])

    def test_supervisor_starts_one_worker_per_slot_and_restarts_a_dead_one(self):
        from easm import agent
        spawned = []

        class Proc:
            def __init__(self, k):
                self.k, self.returncode, self.stopped = k, None, False

            def poll(self):
                return self.returncode

            def terminate(self):
                self.stopped = True

            def wait(self, timeout=None):
                return 0

        def spawn(k, slots, base_db):
            p = Proc(k)
            spawned.append(p)
            return p

        ticks = {"n": 0}

        def sleep(_s):
            ticks["n"] += 1
            if ticks["n"] == 1:
                spawned[0].returncode = 1                                   # slot 0 dies
                agent_time[0] += 120                                        # long after it started

        agent_time = [1000.0]
        with mock.patch.object(agent.time, "time", side_effect=lambda: agent_time[0]):
            agent.supervise(3, base_db=os.path.join(_TMP, "sup", "agent.db"), spawn=spawn, sleep=sleep, rounds=2)
        self.assertEqual([p.k for p in spawned], [0, 1, 2, 0])
        self.assertTrue(all(p.stopped for p in spawned[1:]))


if __name__ == "__main__":
    unittest.main()
