"""Analyst attendance (app/attendance.py + the status parts of app/splunk_ops.py): status changes and their log,
auto-return after "until", planned leave, allocation that only picks Active analysts, who may set what (open console,
portal viewer / admin, read-only mirror), and the daily-summary maths. Throw-away databases only. Run:
    .venv/bin/python -m unittest discover -s tests -t .
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
_TMP = tempfile.mkdtemp(prefix="edr-attendance-test-")
os.environ.setdefault("DB_PATH", str(Path(_TMP) / "unused.db"))
sys.path.insert(0, str(ROOT))

from fastapi import HTTPException  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

# app.* is imported when the tests run, not at collection: other test modules (test_feasibility) must be the first to
# import app.config so it picks up their temporary database paths.
att = config = db = main = portalsso = ops = None


def setUpModule():
    global att, config, db, main, portalsso, ops
    from app import attendance as att, config, db, main, portalsso, splunk_ops as ops  # noqa: F811

UTC = timezone.utc
SECRET = "a" * 40


def _fresh_db(name):
    folder = Path(tempfile.mkdtemp(prefix=f"edr-att-{name}-", dir=_TMP))
    config.DB_PATH = folder / "edr_assets.db"
    db.init_db()
    return config.DB_PATH


class Case(unittest.TestCase):
    def setUp(self):
        self._saved = (config.DB_PATH, config.APP_USERNAME, config.APP_PASSWORD)
        config.APP_USERNAME = config.APP_PASSWORD = ""
        _fresh_db(self.id().rsplit(".", 1)[-1])
        self._env = mock.patch.dict(os.environ, {"PORTAL_SECRET": "", "PORTAL_URL": "", "EDR_ROLE": "",
                                                 "ATTENDANCE_TZ_OFFSET_MIN": "330"})
        self._env.start()
        main._CACHE.clear()
        with db.get_conn() as c:
            att.ensure(c)
            self.ids = {}
            for name, ml, st in (("Ana", 3, "available"), ("Ben", 3, "available"), ("Cy", 3, "available")):
                cur = c.execute("""INSERT INTO splunk_analysts(name, email, shift, status, status_note, max_load, active, splunk_owner,
                                   created_at, status_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                                (name, f"{name.lower()}@example.com", "Day", st, "", ml, 1, name, att.iso(att.now()), att.iso(att.now())))
                self.ids[name] = cur.lastrowid

    def tearDown(self):
        self._env.stop()
        config.DB_PATH, config.APP_USERNAME, config.APP_PASSWORD = self._saved

    def analyst(self, name):
        with db.get_conn() as c:
            return db.one(c, "SELECT * FROM splunk_analysts WHERE id=?", (self.ids[name],))

    def log(self, name):
        with db.get_conn() as c:
            return db.rows(c, "SELECT * FROM attendance_log WHERE analyst_id=? ORDER BY id", (self.ids[name],))


class StatusChanges(Case):
    def test_change_is_logged_and_previous_entry_closed(self):
        t0 = datetime(2026, 12, 29, 4, 0, tzinfo=UTC)
        with db.get_conn() as c:
            att.set_status(c, self.ids["Ana"], "active", "start", at=t0)
            att.set_status(c, self.ids["Ana"], "in meeting", "standup", t0 + timedelta(hours=2), "ana", at=t0 + timedelta(hours=1))
        rows = self.log("Ana")
        self.assertEqual([r["status"] for r in rows], ["available", "meeting"])      # aliases normalised
        self.assertEqual(rows[0]["ended_at"], "2026-12-29T05:00:00Z")
        self.assertIsNone(rows[1]["ended_at"])
        a = self.analyst("Ana")
        self.assertEqual((a["status"], a["status_note"], a["status_until"], a["status_by"]),
                         ("meeting", "standup", "2026-12-29T06:00:00Z", "ana"))

    def test_unknown_status_rejected_and_old_values_still_work(self):
        with db.get_conn() as c:
            with self.assertRaises(HTTPException):
                att.set_status(c, self.ids["Ana"], "sleeping")
            for old in ("available", "busy", "break", "offline"):          # the original roster values
                self.assertEqual(att.set_status(c, self.ids["Ana"], old), old)
        self.assertEqual(ops.STATUSES[:4], ("available", "busy", "break", "offline"))

    def test_roster_endpoint_logs_status(self):
        client = TestClient(main.app)
        r = client.put(f"/api/splunk/analysts/{self.ids['Ben']}/status", json={"status": "break", "minutes": 15, "status_note": "tea"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.log("Ben")[-1]["status"], "break")
        self.assertTrue(self.analyst("Ben")["status_until"])

    def test_parse_until(self):
        at = datetime(2026, 12, 29, 10, 0, tzinfo=UTC)          # 15:30 IST
        self.assertEqual(att.parse_until({"minutes": 15}, 330, at), at + timedelta(minutes=15))
        self.assertEqual(att.parse_until({"until": "16:00"}, 330, at), datetime(2026, 12, 29, 10, 30, tzinfo=UTC))
        self.assertEqual(att.parse_until({"until": "09:00"}, 330, at), datetime(2026, 12, 30, 3, 30, tzinfo=UTC))   # next day
        self.assertEqual(att.parse_until({"until_date": "2026-12-31"}, 330, at), datetime(2026, 12, 31, 18, 30, tzinfo=UTC))
        self.assertIsNone(att.parse_until({}, 330, at))
        with self.assertRaises(HTTPException):
            att.parse_until({"until": "2026-12-29T09:00:00Z"}, 330, at)           # in the past


class AutoReturn(Case):
    def test_returns_to_active_back_dated_to_until(self):
        now = att.now()
        until = now - timedelta(minutes=5)
        with db.get_conn() as c:
            att.set_status(c, self.ids["Ana"], "break", "tea", until, at=now - timedelta(minutes=20))
            self.assertEqual(att.tick(c), 1)
            self.assertEqual(att.tick(c), 0)                                   # idempotent
        a, rows = self.analyst("Ana"), self.log("Ana")
        self.assertEqual((a["status"], a["status_until"]), ("available", None))
        self.assertEqual(rows[-2]["ended_at"], att.iso(until))
        self.assertEqual((rows[-1]["started_at"], rows[-1]["source"], rows[-1]["set_by"]), (att.iso(until), "auto-return", "system"))

    def test_overdue_mode_keeps_status(self):
        with db.get_conn() as c:
            c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('attendance_on_expiry', 'overdue')")
            att.set_status(c, self.ids["Ana"], "meeting", "", att.now() - timedelta(minutes=1), at=att.now() - timedelta(minutes=30))
            self.assertEqual(att.tick(c), 0)
        client = TestClient(main.app)
        card = next(a for a in client.get("/api/attendance/board").json()["analysts"] if a["name"] == "Ana")
        self.assertEqual((card["status"], card["overdue"], card["allocatable"]), ("meeting", True, False))
        self.assertIn("overdue", card["reason"])

    def test_no_writes_on_the_mirror(self):
        with db.get_conn() as c:
            att.set_status(c, self.ids["Ana"], "break", "", att.now() - timedelta(minutes=1), at=att.now() - timedelta(minutes=9))
        with mock.patch.dict(os.environ, {"EDR_ROLE": "mirror"}):
            with db.get_conn() as c:
                self.assertEqual(att.tick(c), 0)
        self.assertEqual(self.analyst("Ana")["status"], "break")


class PlannedLeave(Case):
    def test_leave_applies_on_its_days_and_ends_off_shift(self):
        off = 330
        today = att.local_day(att.now(), off)
        tomorrow = att.local_day(att.now() + timedelta(days=1), off)
        with db.get_conn() as c:
            att._add_leave(c, self.ids["Ben"], {"from": tomorrow, "to": tomorrow, "note": "trip"}, "admin")
            lid = att._add_leave(c, self.ids["Cy"], {"from": today, "to": today, "note": "sick"}, "admin")
        self.assertEqual(self.analyst("Ben")["status"], "available")                       # not yet
        cy = self.analyst("Cy")
        self.assertEqual((cy["status"], cy["status_note"]), ("leave", "sick"))
        self.assertEqual(cy["status_until"], att.iso(att.day_start(today, off) + timedelta(days=1)))
        # on Ben's day it shows On leave, after it Off shift
        with db.get_conn() as c:
            att.tick(c, at=att.day_start(tomorrow, off) + timedelta(hours=9))
        ben = self.analyst("Ben")
        self.assertEqual(ben["status"], "leave")
        self.assertEqual(ben["status_at"], att.iso(att.day_start(tomorrow, off)))          # from local midnight
        with db.get_conn() as c:
            att.tick(c, at=att.day_start(tomorrow, off) + timedelta(days=1, minutes=1))
        self.assertEqual(self.analyst("Ben")["status"], "offline")
        # cancelling Cy's applied leave puts them off shift
        with db.get_conn() as c:
            att._cancel_leave(c, lid)
        self.assertEqual(self.analyst("Cy")["status"], "offline")

    def test_overlap_and_bad_dates_refused(self):
        today = att.local_day(att.now(), 330)
        later = att.local_day(att.now() + timedelta(days=3), 330)
        with db.get_conn() as c:
            att._add_leave(c, self.ids["Ana"], {"from": today, "to": later}, "x")
            with self.assertRaises(HTTPException):
                att._add_leave(c, self.ids["Ana"], {"from": later, "to": later}, "x")
            with self.assertRaises(HTTPException):
                att._add_leave(c, self.ids["Ben"], {"from": later, "to": today}, "x")


class Allocation(Case):
    def test_only_active_analysts_with_capacity_are_picked(self):
        with db.get_conn() as c:
            att.set_status(c, self.ids["Ana"], "meeting", "", att.now() + timedelta(minutes=30))
            att.set_status(c, self.ids["Ben"], "leave")
        out = ops._allocate({"incident": "INC-1", "urgency": "high"}, "test")
        self.assertTrue(out["allocated"])
        self.assertEqual(out["analyst"]["name"], "Cy")
        reasons = {s["name"]: s["reason"] for s in out["skipped"]}
        self.assertTrue(reasons["Ana"].startswith("In meeting until"))
        self.assertEqual(reasons["Ben"], "On leave")
        for _ in range(2):
            self.assertTrue(ops._allocate({"incident": "x"}, "test")["allocated"])
        full = ops._allocate({"incident": "INC-4"}, "test")                   # Cy now 3/3
        self.assertFalse(full["allocated"])
        self.assertIn("At capacity (3/3)", {s["name"]: s["reason"] for s in full["skipped"]}["Cy"])

    def test_manual_allocation_refuses_a_non_active_analyst(self):
        with db.get_conn() as c:
            att.set_status(c, self.ids["Ana"], "break")
        client = TestClient(main.app)
        r = client.post("/api/splunk/allocate", json={"incident": "INC-9", "analyst_id": self.ids["Ana"]})
        self.assertEqual(r.status_code, 409)
        self.assertIn("On break", r.json()["detail"])
        r = client.post("/api/splunk/allocate", json={"incident": "INC-9", "analyst_id": self.ids["Ben"]})
        self.assertEqual((r.status_code, r.json()["analyst"]["name"]), (200, "Ben"))

    def test_soar_roster_capacity_only_for_active(self):
        with db.get_conn() as c:
            att.set_status(c, self.ids["Ana"], "training")
        r = TestClient(main.app).get("/api/soar/analysts", headers={"X-SOAR-Key": ops.soar_key()})
        rows = {a["name"]: a for a in r.json()["analysts"]}
        self.assertEqual(rows["Ana"]["available_capacity"], 0)
        self.assertEqual(rows["Ana"]["status_label"], "Training")
        self.assertEqual(rows["Ben"]["available_capacity"], 3)


class Permissions(Case):
    def portal(self, role, username, email=None):
        """A TestClient signed in through the portal as this user."""
        self._p = mock.patch.dict(os.environ, {"PORTAL_SECRET": SECRET})
        self._p.start()
        self.addCleanup(self._p.stop)
        client = TestClient(main.app, follow_redirects=False)
        tok = portalsso.mint(SECRET, typ="login", sub=f"id-{username}", username=username, role=role, aud="edr", email=email)
        self.assertEqual(client.get("/api/auth/portal", params={"ticket": tok}).status_code, 302)
        return client

    def test_viewer_not_linked_cannot_write(self):
        client = self.portal("viewer", "zed", "zed@example.com")
        self.assertEqual(client.post("/api/attendance/me", json={"status": "break"}).status_code, 403)
        self.assertEqual(client.put(f"/api/attendance/analysts/{self.ids['Ana']}/status", json={"status": "break"}).status_code, 403)
        self.assertEqual(client.post("/api/attendance/leave", json={"analyst_id": self.ids["Ana"], "from": "2099-01-01"}).status_code, 403)
        self.assertEqual(client.get("/api/attendance/board").json()["me"]["can_self"], False)

    def test_linked_viewer_sets_only_their_own_status(self):
        client = self.portal("viewer", "ben.k", "ben@example.com")          # matched by roster email
        b = client.get("/api/attendance/board").json()
        self.assertEqual((b["me"]["analyst_id"], b["me"]["can_self"], b["me"]["can_admin"]), (self.ids["Ben"], True, False))
        r = client.post("/api/attendance/me", json={"status": "meeting", "minutes": 30, "note": "sync"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.analyst("Ben")["status"], "meeting")
        self.assertEqual(self.log("Ben")[-1]["set_by"], "ben.k")
        # someone else's status: refused by the role guard; the analyst is untouched
        self.assertEqual(client.put(f"/api/attendance/analysts/{self.ids['Ana']}/status", json={"status": "leave"}).status_code, 403)
        self.assertEqual(self.analyst("Ana")["status"], "available")
        # own leave yes, cancelling someone else's leave no
        day = att.local_day(att.now() + timedelta(days=4), 330)
        self.assertEqual(client.post("/api/attendance/me", json={"leave": {"from": day, "to": day}}).status_code, 200)
        with db.get_conn() as c:
            other = att._add_leave(c, self.ids["Ana"], {"from": day, "to": day}, "admin")
        self.assertEqual(client.post("/api/attendance/me", json={"cancel_leave": other}).status_code, 404)

    def test_admin_sets_anyone_and_links_logins(self):
        client = self.portal("admin", "boss")
        r = client.put(f"/api/attendance/analysts/{self.ids['Cy']}/status", json={"status": "busy", "note": "INC-7"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.log("Cy")[-1]["set_by"], "boss")
        self.assertEqual(client.put(f"/api/attendance/analysts/{self.ids['Ana']}/login", json={"login": "boss"}).status_code, 200)
        self.assertEqual(client.get("/api/attendance/board").json()["me"]["analyst_id"], self.ids["Ana"])
        self.assertEqual(client.put(f"/api/attendance/analysts/{self.ids['Ben']}/login", json={"login": "BOSS"}).status_code, 409)

    def test_open_console_picks_the_analyst(self):
        client = TestClient(main.app)
        self.assertEqual(client.post("/api/attendance/me", json={"status": "break"}).status_code, 400)
        b = client.get("/api/attendance/board").json()
        self.assertTrue(b["me"]["choose"] and b["me"]["can_admin"])
        self.assertEqual(client.put(f"/api/attendance/analysts/{self.ids['Ana']}/status", json={"status": "break"}).status_code, 200)

    def test_mirror_refuses_writes(self):
        with mock.patch.dict(os.environ, {"EDR_ROLE": "mirror"}):
            r = TestClient(main.app).put(f"/api/attendance/analysts/{self.ids['Ana']}/status", json={"status": "break"})
        self.assertEqual(r.status_code, 403)


class SummaryMaths(unittest.TestCase):
    def test_split_at_local_midnight_and_totals(self):
        off = 330                                    # IST: local midnight 29 Dec = 28 Dec 18:30Z
        seg = lambda st, a, b: {"analyst_id": 1, "analyst_name": "Ana", "status": st, "from": a, "to": b}  # noqa: E731
        segs = [seg("available", "2026-12-28T17:30:00Z", "2026-12-28T19:30:00Z"),   # 23:00-01:00 IST: 1 h each side
                seg("break", "2026-12-28T19:30:00Z", "2026-12-28T19:45:00Z"),
                seg("busy", "2026-12-28T19:45:00Z", "2026-12-28T20:45:00Z"),
                seg("meeting", "2026-12-28T20:45:00Z", "2026-12-28T21:15:00Z"),
                seg("available", "2026-12-28T21:15:00Z", "2026-12-28T22:00:00Z"),
                seg("offline", "2026-12-28T22:00:00Z", "2026-12-29T03:00:00Z")]
        rows = {r["day"]: r for r in att.summarize(segs, off, {"2026-12-28", "2026-12-29"})}
        d28, d29 = rows["2026-12-28"], rows["2026-12-29"]
        self.assertEqual((d28["available_s"], d28["working_s"]), (3600, 3600))
        self.assertEqual((d28["first_active"], d28["last_active"]), ("2026-12-28T17:30:00Z", "2026-12-28T18:30:00Z"))
        self.assertEqual(d29["available_s"], 3600 + 45 * 60)
        self.assertEqual((d29["busy_s"], d29["break_s"], d29["meeting_s"]), (3600, 900, 1800))
        self.assertEqual(d29["working_s"], 3600 + 45 * 60 + 3600)
        self.assertEqual((d29["first_active"], d29["last_active"]), ("2026-12-28T18:30:00Z", "2026-12-28T22:00:00Z"))
        self.assertEqual(d29["offline_s"], 5 * 3600)
        self.assertFalse(d29["on_leave"])
        only = att.summarize(segs, off, {"2026-12-29"})                     # days outside the range are dropped
        self.assertEqual([r["day"] for r in only], ["2026-12-29"])


class SummaryEndpoint(Case):
    def test_summary_endpoint_from_the_log(self):
        day = att.local_day(att.now() - timedelta(days=1), 330)
        start = att.day_start(day, 330)
        aid = self.ids["Ana"]
        with db.get_conn() as c:
            att.set_status(c, aid, "available", at=start + timedelta(hours=9))
            att.set_status(c, aid, "break", at=start + timedelta(hours=11))
            att.set_status(c, aid, "available", at=start + timedelta(hours=11, minutes=20))
            att.set_status(c, aid, "offline", at=start + timedelta(hours=18))
        r = TestClient(main.app).get("/api/attendance/summary", params={"from": day, "to": day, "analyst_id": aid}).json()
        row = r["rows"][0]
        self.assertEqual((row["available_s"], row["break_s"]), (int((8 * 60 + 40) * 60), 20 * 60))
        self.assertEqual(row["first_active"], att.iso(start + timedelta(hours=9)))
        self.assertEqual(row["last_active"], att.iso(start + timedelta(hours=18)))
        x = TestClient(main.app).get("/api/attendance/export", params={"from": day, "to": day})
        self.assertEqual(x.status_code, 200)
        self.assertIn("spreadsheet", x.headers["content-type"])


if __name__ == "__main__":
    unittest.main()
