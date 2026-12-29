"""Speed and bug fixes of the EDR console API: query-parameter validation (HTTP 400, not 500), ensure() once per schema
(it emptied the response cache on every request), new indexes, detection date ranges and counts, Spotlight paging,
Splunk lists, batched agent posture, field-filter paging kept between pages, uploads off the event loop.
Runs on a throw-away copy of the sample database — the real database is never opened. Run:
    .venv/bin/python -m unittest discover -s tests -t .
"""
import asyncio
import io
import os
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
_TMP = tempfile.mkdtemp(prefix="edr-speedbugs-test-")
os.environ.setdefault("DEMO", "1")
os.environ.setdefault("DB_PATH", str(Path(_TMP) / "unused.db"))
os.environ.setdefault("DEMO_DB_PATH", str(Path(_TMP) / "demo.db"))
sys.path.insert(0, str(ROOT))

from fastapi import HTTPException  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import config, cs_posture, db, detections, main, params, spotlight, splunk_sync  # noqa: E402

_DB = Path(_TMP) / "speed.db"
_READY = []


class Case(unittest.TestCase):
    """Each test runs on this module's own copy of the sample database (data/demo.db)."""
    def setUp(self):
        self._saved = config.DB_PATH
        config.DB_PATH = _DB
        if not _READY:
            src = ROOT / "data" / "demo.db"
            if src.exists():
                shutil.copy(src, _DB)
            db.init_db()
            _READY.append(True)
        main._CACHE.clear()
        main._FF_KEEP.clear()
        splunk_sync._ANSWERS.clear()
        spotlight._GROUPED.clear()
        spotlight._SCAN_IDS.clear()
        self.cl = TestClient(main.app, raise_server_exceptions=False)

    def tearDown(self):
        config.DB_PATH = self._saved


# ------------------------------------------------------------------ 9. parameters
class Params(unittest.TestCase):
    def test_int_param(self):
        self.assertEqual(params.int_param({"a": "5"}, "a"), 5)
        self.assertEqual(params.int_param({}, "a", 7), 7)
        self.assertEqual(params.int_param({"a": ""}, "a", 7), 7)
        self.assertEqual(params.int_param({"a": "999"}, "a", lo=1, hi=100), 100)
        self.assertEqual(params.int_param({"a": "-3"}, "a", lo=1), 1)
        for bad in ("abc", "1.5", "1e3", "nan"):
            with self.assertRaises(HTTPException) as e:
                params.int_param({"a": bad}, "a")
            self.assertEqual(e.exception.status_code, 400)
        with self.assertRaises(HTTPException):
            params.int_param({"a": str(10 ** 30)}, "a")  # beyond SQLite's 64-bit integers

    def test_flag_list_date(self):
        self.assertEqual(params.flag_param({"x": "1"}, "x"), 1)
        self.assertIsNone(params.flag_param({}, "x"))
        with self.assertRaises(HTTPException):
            params.flag_param({"x": "2"}, "x")
        self.assertEqual(params.int_list({"lob": "1|2"}, "lob"), [1, 2])
        with self.assertRaises(HTTPException):
            params.int_list({"lob": "1|x"}, "lob")
        self.assertEqual(params.date_param({"d": "2026-12-01"}, "d"), "2026-12-01")
        with self.assertRaises(HTTPException):
            params.date_param({"d": "abc"}, "d")
        with self.assertRaises(HTTPException):
            params.float_param({"f": "inf"}, "f")


class BadQueryParams(Case):
    def test_bad_numbers_are_400_not_500(self):
        for url in ["/api/splunk/notables?days=abc", "/api/passive/results?port=http", "/api/passive/results?job=x",
                    "/api/registry?page=abc", "/api/registry?size=1e3", "/api/registry?lob=x", "/api/detections?from=yesterday",
                    "/api/detections?to=2026-13-45", "/api/spotlight?lob=a", "/api/vulns/findings?min_sev=high"]:
            r = self.cl.get(url)
            self.assertEqual(r.status_code, 400, f"{url}: {r.status_code} {r.text[:200]}")

    def test_huge_numbers_are_clamped(self):
        for url in ["/api/splunk/notables?days=999999999", "/api/registry?page=99999999999999999999",
                    "/api/vulns/assets?stale_scan=999999999999"]:
            r = self.cl.get(url)
            self.assertEqual(r.status_code, 200, f"{url}: {r.status_code} {r.text[:200]}")

    def test_unknown_coverage_log_filter_is_not_a_sql_error(self):
        r = self.cl.get("/api/splunk/coverage?log=bogus")
        self.assertEqual(r.status_code, 200, r.text[:200])


# ------------------------------------------------------------------ 4. ensure() once
class EnsureOnce(Case):
    def test_second_ensure_does_not_bump_the_generation(self):
        with db.get_conn() as c:
            splunk_sync.ensure(c)
        g = db.GEN[0]
        with db.get_conn() as c:
            splunk_sync.ensure(c)
            splunk_sync.ensure(c)
        self.assertEqual(db.GEN[0], g, "ensure() on every request emptied the API response cache")

    def test_runs_again_for_a_new_database(self):
        other = Path(_TMP) / "fresh.db"
        config.DB_PATH = other
        try:
            with db.get_conn() as c:
                splunk_sync.ensure(c)
                self.assertTrue(c.execute("SELECT 1 FROM sqlite_master WHERE name='splunk_hosts'").fetchone())
        finally:
            config.DB_PATH = _DB

    def test_splunk_page_keeps_the_response_cache(self):
        self.cl.get("/api/splunk/summary")
        g = db.GEN[0]
        for _ in range(3):
            self.cl.get("/api/splunk/hosts?page=1&size=10")
            self.cl.get("/api/splunk/summary")
        self.assertEqual(db.GEN[0], g)


# ------------------------------------------------------------------ 2. indexes
class Indexes(Case):
    def plan(self, c, sql, prm=()):
        return " ".join(str(r[3]) for r in c.execute("EXPLAIN QUERY PLAN " + sql, prm))

    def test_indexes_exist_and_are_used(self):
        with db.get_conn() as c:
            splunk_sync.ensure(c)
            names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
            for ix in ("ix_det_created", "ix_spot_cve", "ix_spot_ucve", "ix_spot_usev", "ix_spot_order", "ix_ndr_created",
                       "ix_spn_host", "ix_sph_asset_ls", "ix_comm_inbound"):
                self.assertIn(ix, names)
            self.assertIn("ix_det_created", self.plan(c, "SELECT id FROM detections d WHERE d.created_at >= ? ORDER BY d.created_at DESC LIMIT 5",
                                                     ("2026-01-01",)))
            self.assertIn("ix_spot_ucve", self.plan(c, "SELECT id FROM spotlight_vulns s WHERE UPPER(s.cve)=?", ("CVE-2017-0144",)))
            self.assertIn("ix_spot_order", self.plan(c, f"SELECT s.id FROM spotlight_vulns s ORDER BY {spotlight.ORDER} LIMIT 50"))
            self.assertIn("ix_spn_host", self.plan(c, "SELECT * FROM splunk_notables WHERE host=?", ("x",)))
            self.assertIn("ix_ndr_created", self.plan(c, "SELECT id FROM ndr_alerts ORDER BY created_at DESC LIMIT 5"))


# ------------------------------------------------------------------ 3 + 10. detections
class Detections(Case):
    AID = "speedtest-aid-1"

    def setUp(self):
        super().setUp()
        now = datetime.now(timezone.utc)
        with db.get_conn() as c:
            c.execute("DELETE FROM detections WHERE aid=?", (self.AID,))
            rows = [(f"speedtest-{i}", self.AID, "speedtest-host", ["Critical", "High", "Medium", "Low"][i % 4], "t", "new",
                     (now - timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ")) for i in range(1203)]
            c.executemany("INSERT INTO detections(id, aid, hostname, severity, name, status, created_at) VALUES (?,?,?,?,?,?,?)", rows)

    def tearDown(self):
        with db.get_conn() as c:
            c.execute("DELETE FROM detections WHERE aid=?", (self.AID,))
        super().tearDown()

    def test_counts_cover_every_row_not_the_first_1000(self):
        r = self.cl.get(f"/api/asset/detections?aids={self.AID}&from=2000-01-01").json()
        self.assertEqual(len(r["rows"]), 1000)
        self.assertEqual(sum(r["counts"].values()), 1203)
        self.assertEqual(r["counts"]["Critical"], 301)
        self.assertTrue(r["truncated"])

    def test_date_range_matches_the_old_day_comparison(self):
        """created_at >= from AND created_at < to+1 day  ==  substr(created_at,1,10) BETWEEN from AND to."""
        p = {"from": "2026-12-01", "to": "2026-12-10"}
        where, prm = detections._where(p)
        with db.get_conn() as c:
            new = {r[0] for r in c.execute(f"SELECT d.id FROM {detections.FROM} {where}", prm)}
            info = "" if detections.include_info() else \
                f" AND COALESCE(severity,'') NOT IN ({','.join(repr(x) for x in detections.INFO_SEV)})"
            old = {r[0] for r in c.execute(f"SELECT id FROM detections WHERE substr(created_at,1,10) BETWEEN ? AND ?{info}",
                                           (p["from"], p["to"]))}
        self.assertEqual(new, old)

    def test_list_total(self):
        r = self.cl.get("/api/detections?from=2000-01-01&aid=" + self.AID).json()
        self.assertEqual(r["total"], 1203)


# ------------------------------------------------------------------ 6. Spotlight
class Spotlight(Case):
    def all_pages(self, url, size):
        out, page = [], 1
        while True:
            r = self.cl.get(f"{url}{'&' if '?' in url else '?'}page={page}&size={size}").json()
            out += r["rows"]
            if page * size >= r["total"]:
                return r["total"], out
            page += 1

    def test_by_cve_and_by_host_are_paged_with_a_true_total(self):
        with db.get_conn() as c:
            n_cve = c.execute("SELECT COUNT(DISTINCT cve) + MAX(cve IS NULL) FROM spotlight_vulns").fetchone()[0]
            n_aid = c.execute("SELECT COUNT(DISTINCT aid) FROM spotlight_vulns").fetchone()[0]
        if not n_cve:
            self.skipTest("no Spotlight sample data")
        total, rows = self.all_pages("/api/spotlight/by-cve", 7)
        self.assertEqual(total, n_cve)
        self.assertEqual(len(rows), n_cve)
        self.assertEqual(len({r["cve"] for r in rows}), n_cve, "pages overlap")
        self.assertLessEqual(len(self.cl.get("/api/spotlight/by-cve?page=1&size=5").json()["rows"]), 5)
        total, rows = self.all_pages("/api/spotlight/by-host", 5)
        self.assertEqual(total, n_aid)
        self.assertEqual(len({r["aid"] for r in rows}), n_aid)
        self.assertTrue(all("lob" in r and "online_state" in r for r in rows))

    def test_sorting(self):
        rows = self.cl.get("/api/spotlight/by-host?sort=findings&dir=asc&page=1&size=1000").json()["rows"]
        self.assertEqual([r["findings"] for r in rows], sorted(r["findings"] for r in rows))
        rows = self.cl.get("/api/spotlight/by-cve?sort=hosts&dir=desc&page=1&size=1000").json()["rows"]
        self.assertEqual([r["hosts"] for r in rows], sorted((r["hosts"] for r in rows), reverse=True))
        rows = self.cl.get("/api/spotlight/by-cve?sort=severity&dir=desc&page=1&size=1000").json()["rows"]
        rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        self.assertEqual([rank.get(r["severity"], 4) for r in rows], sorted(rank.get(r["severity"], 4) for r in rows))

    def test_cve_severity_is_the_worst_one(self):
        with db.get_conn() as c:
            c.execute("""INSERT INTO spotlight_vulns(id, aid, hostname, cve, severity, score) VALUES
                         ('speed-w1', 'speed-a1', 'h1', 'CVE-9999-0001', 'CRITICAL', 9.8),
                         ('speed-w2', 'speed-a2', 'h2', 'CVE-9999-0001', 'MEDIUM', 5.0)""")
        try:
            r = self.cl.get("/api/spotlight/by-cve?cve=CVE-9999-0001").json()
            self.assertEqual(r["total"], 1)
            self.assertEqual(r["rows"][0]["severity"], "CRITICAL")  # MAX() of the text gave MEDIUM
            self.assertEqual(r["rows"][0]["hosts"], 2)
        finally:
            with db.get_conn() as c:
                c.execute("DELETE FROM spotlight_vulns WHERE id LIKE 'speed-w%'")

    def test_in_scanner_filter_pages_like_the_full_list(self):
        full = self.cl.get("/api/spotlight?__all=1").json()["rows"]
        for flag in ("0", "1"):
            want = [r["id"] for r in full if r["in_scanner"] == (flag == "1")]
            total, rows = self.all_pages(f"/api/spotlight?in_scanner={flag}", 9)
            self.assertEqual(total, len(want))
            self.assertEqual([r["id"] for r in rows], want)
            self.assertTrue(all(r["in_scanner"] == (flag == "1") for r in rows))

    def test_list_lob_matches_the_detail(self):
        rows = self.cl.get("/api/spotlight?page=1&size=20").json()["rows"]
        for r in rows[:5]:
            item = self.cl.get("/api/spotlight/item", params={"id": r["id"]}).json()["row"]
            self.assertEqual(set((r["lob"] or "").split(",")), set((item["lob"] or "").split(",")))


# ------------------------------------------------------------------ 7. Splunk lists
class SplunkLists(Case):
    def setUp(self):
        super().setUp()
        with db.get_conn() as c:
            splunk_sync.ensure(c)
            c.execute("DELETE FROM splunk_forwarders WHERE hostname LIKE 'speedfwd%'")
            c.executemany("INSERT INTO splunk_forwarders(hostname, ip, version, last_seen) VALUES (?,?,?,?)",
                          [(f"speedfwd{i}", f"10.250.0.{i}", "9.1", f"2026-12-0{1 + i % 9}T00:00:00Z") for i in range(25)])

    def tearDown(self):
        with db.get_conn() as c:
            c.execute("DELETE FROM splunk_forwarders WHERE hostname LIKE 'speedfwd%'")
        super().tearDown()

    def test_forwarders_shape_and_optional_paging(self):
        full = self.cl.get("/api/splunk/forwarders").json()
        self.assertIn("versions", full)
        self.assertEqual(full["total"], len(full["rows"]))
        self.assertGreaterEqual(full["total"], 25)
        paged = self.cl.get("/api/splunk/forwarders?page=2&size=10").json()
        self.assertEqual(paged["total"], full["total"])
        self.assertEqual([r["hostname"] for r in paged["rows"]], [r["hostname"] for r in full["rows"][10:20]])
        self.assertEqual(len(self.cl.get("/api/splunk/forwarders?limit=3").json()["rows"]), 3)

    def test_sources_and_indexes_keep_their_shape(self):
        for url in ("/api/splunk/sources", "/api/splunk/indexes"):
            r = self.cl.get(url).json()
            self.assertEqual(r["total"], len(r["rows"]))
            self.assertLessEqual(len(self.cl.get(url + "?page=1&size=1").json()["rows"]), 1)

    def test_coverage_paged_and_kept(self):
        a = self.cl.get("/api/splunk/coverage?page=1&size=5").json()
        b = self.cl.get("/api/splunk/coverage?page=1&size=5").json()
        self.assertEqual(a, b)
        self.assertLessEqual(len(a["rows"]), 5)
        with db.get_conn() as c:
            n = c.execute("SELECT COUNT(*) FROM asset_registry WHERE in_inventory=1 OR in_edr=1").fetchone()[0]
        self.assertEqual(a["total"], n)


# ------------------------------------------------------------------ 8. posture batched
class Posture(Case):
    def test_batched_posture_matches_the_per_agent_reading(self):
        with db.get_conn() as c:
            agents = db.rows(c, "SELECT aid, hostname FROM hosts LIMIT 40")
            names = {r["id"]: r for r in db.rows(c, "SELECT * FROM prevention_policies")}
            want = []
            for a in agents:  # the old per-agent code
                raw = db.one(c, "SELECT containment_status, rfm FROM hosts WHERE aid=?", (a["aid"],)) or {}
                pol = ((db.get_raw(c, a["aid"]).get("device_policies") or {}).get("prevention")) or {}
                p = names.get(pol.get("policy_id")) or {}
                want.append({"aid": a["aid"], "hostname": a["hostname"], "policy_id": pol.get("policy_id"),
                             "policy": p.get("name") or pol.get("policy_id") or "", "policy_enabled": p.get("enabled"),
                             "applied": pol.get("applied"), "applied_date": pol.get("applied_date"),
                             "containment": raw.get("containment_status") or "", "rfm": raw.get("rfm") or ""})
            self.assertEqual(cs_posture.agent_posture(c, agents), want)


# ------------------------------------------------------------------ 5. field filter kept between pages
class FieldFilter(Case):
    def test_next_page_is_a_slice_of_the_kept_result(self):
        calls = []
        orig = main._ff_direct

        async def counted(*a):
            calls.append(1)
            return await orig(*a)
        with mock.patch.object(main, "_ff_direct", counted):
            r1 = self.cl.get("/api/registry?ff_lobs=has:a&page=1&size=5")
            r2 = self.cl.get("/api/registry?ff_lobs=has:a&page=2&size=5")
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(len(calls), 1, "the second page re-read the whole list")
        self.assertEqual(r2.headers.get("x-cache"), "hit")
        self.assertEqual(r1.json()["total"], r2.json()["total"])
        full = [r for r in self.cl.get("/api/registry?__all=1").json()["rows"] if "a" in str(r.get("lobs") or "").lower()]
        self.assertEqual(r1.json()["total"], len(full))
        self.assertEqual([r["asset_key"] for r in r2.json()["rows"]], [r["asset_key"] for r in full[5:10]])

    def test_a_write_drops_the_kept_result(self):
        self.cl.get("/api/registry?ff_lobs=has:a&page=1&size=5")
        db.bump_gen()
        r = self.cl.get("/api/registry?ff_lobs=has:a&page=2&size=5")
        self.assertNotEqual(r.headers.get("x-cache"), "hit")

    def test_endpoint_with_path_parameters_still_filters(self):
        r = self.cl.get("/api/lobs/1/inventory?ff_ip=has:.&page=1&size=5")
        self.assertEqual(r.status_code, 200, r.text[:200])
        self.assertTrue(r.json().get("filtered_by_field"))


# ------------------------------------------------------------------ 1. uploads off the event loop
class UploadsDoNotBlock(Case):
    def test_event_loop_keeps_running_during_an_upload(self):
        from starlette.datastructures import UploadFile

        def slow_read(*_a, **_k):
            time.sleep(1.0)  # a large workbook
            return {}

        async def scenario():
            ticks = []

            async def ticker():
                t0 = time.perf_counter()
                while time.perf_counter() - t0 < 0.9:
                    await asyncio.sleep(0.05)
                    ticks.append(time.perf_counter())
            up = UploadFile(file=io.BytesIO(b"x"), filename="edit.xlsx")
            task = asyncio.ensure_future(main.inventory_column_upload(1, up))
            await ticker()
            with self.assertRaises(HTTPException):  # an empty book: "The file is empty"
                await task
            return ticks
        with mock.patch("app.inventory.read_xlsx", slow_read):
            ticks = asyncio.run(scenario())
        self.assertGreater(len(ticks), 8, "the event loop was blocked while the workbook was parsed")


if __name__ == "__main__":
    unittest.main()
