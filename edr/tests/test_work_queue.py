"""Coverage gap work queue (app/gapqueue.py), saved views (app/savedviews.py), global search (app/globalsearch.py) and the
weekly summary report (app/weekly.py): what each computes, who may change what (open console, portal viewer / admin,
the read-only VM mirror) and the exports. Throw-away databases only."""
import io
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
_TMP = tempfile.mkdtemp(prefix="edr-workq-test-")
os.environ.setdefault("DB_PATH", str(Path(_TMP) / "unused.db"))
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

# app.* is imported when the tests run (other modules must be the first to import app.config with their own paths)
config = db = main = portalsso = gq = gs = sv = wk = None

SECRET = "b" * 40


def setUpModule():
    global config, db, main, portalsso, gq, gs, sv, wk
    from app import config, db, main, portalsso, gapqueue as gq, globalsearch as gs, savedviews as sv, weekly as wk  # noqa: F811


def iso(days_ago=0):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def day(days_ago=0):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%d")


A_NOSENSOR, A_STALE, A_RFM, A_OK, A_NA = "10.9.0.1", "10.9.0.2", "10.9.0.3", "10.9.0.4", "10.9.0.5"
AID_STALE, AID_RFM, AID_OK = "1" * 32, "2" * 32, "3" * 32


class Case(unittest.TestCase):
    def setUp(self):
        self._saved = (config.DB_PATH, config.APP_USERNAME, config.APP_PASSWORD)
        config.APP_USERNAME = config.APP_PASSWORD = ""
        folder = Path(tempfile.mkdtemp(prefix="db-", dir=_TMP))
        config.DB_PATH = folder / "edr_assets.db"
        db.init_db()
        self._env = mock.patch.dict(os.environ, {"PORTAL_SECRET": "", "PORTAL_URL": "", "EDR_ROLE": ""})
        self._env.start()
        main._CACHE.clear()
        with db.get_conn() as c:
            c.execute("INSERT INTO lobs(id, name, owner) VALUES (1, 'Retail', 'retail-owner'), (2, 'Core <Net>', 'core-owner')")
            hosts = ((AID_STALE, A_STALE, "POS-STALE", "active", "offline", iso(30), "", "SN-STALE-1", "CORP\\asha"),
                     (AID_RFM, A_RFM, "POS-RFM", "active", "online", iso(0), "Yes", "SN-RFM-2", "CORP\\ravi"),
                     (AID_OK, A_OK, "CORE-OK", "active", "online", iso(0), "No", "SN-OK-3", "CORP\\meena"))
            for aid, ip, hn, cs, on, seen, rfm, sn, user in hosts:
                c.execute("""INSERT INTO hosts(aid, hostname, hostname_norm, connection_ip, local_ip, console_state, online_state, last_seen, rfm,
                             serial_number, last_login_user, mac_address, is_primary, first_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1,?)""",
                          (aid, hn, hn.lower(), ip, ip, cs, on, seen, rfm, sn, user, "00:11:22:33:44:" + aid[:2], iso(3)))
            inv = ((1, A_NOSENSOR, "POS-NEW", "TCS", 1, "Not Installed", "Not Found", None, '{"Serial No": "XYZ-77801"}'),
                   (1, A_STALE, "POS-STALE", "TCS", 1, "Offline", "Inactive", AID_STALE, None),
                   (1, A_RFM, "POS-RFM", "Wipro", 1, "Online", "Online", AID_RFM, None),
                   (2, A_OK, "CORE-OK", "", 1, "Online", "Online", AID_OK, None),
                   (2, A_NA, "CORE-LEGACY", "", 0, "Not Installed", "Not Found", None, None))
            for lob, ip, node, msp, app_, st, actual, aid, extra in inv:
                c.execute("""INSERT INTO inventory_current(lob_id, item_key, ip, node_name, msp, applicable, edr_state, edr_actual, matched_aid,
                             coverage_status, extra) VALUES (?,?,?,?,?,?,?,?,?,?,?)""", (lob, ip, ip, node, msp, app_, st, actual, aid, st, extra))
            c.execute("INSERT INTO asset_registry(asset_key, ip, name, lobs, edr_status, exposed, crit, high) VALUES (?,?,?,?,?,?,?,?)",
                      (A_NOSENSOR, A_NOSENSOR, "POS-NEW", "Retail", "Not Installed", 1, 2, 1))

    def tearDown(self):
        self._env.stop()
        config.DB_PATH, config.APP_USERNAME, config.APP_PASSWORD = self._saved

    def portal(self, role, username):
        p = mock.patch.dict(os.environ, {"PORTAL_SECRET": SECRET})
        p.start()
        self.addCleanup(p.stop)
        client = TestClient(main.app, follow_redirects=False)
        tok = portalsso.mint(SECRET, typ="login", sub=f"id-{username}", username=username, role=role, aud="edr")
        self.assertEqual(client.get("/api/auth/portal", params={"ticket": tok}).status_code, 302)
        return client

    def gaps(self, client=None, **params):
        r = (client or TestClient(main.app)).get("/api/gaps", params={"size": 500, **params})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()


# ====================================================================== gap queue
class GapQueue(Case):
    def test_kinds_and_scope(self):
        d = self.gaps()
        kinds = {r["ip"]: r["kind"] for r in d["rows"]}
        self.assertEqual(kinds, {A_NOSENSOR: "no_sensor", A_STALE: "stale", A_RFM: "rfm"})   # healthy + not applicable left out
        top = d["rows"][0]
        self.assertEqual(top["ip"], A_NOSENSOR)                       # exposed with critical vulns: highest priority
        self.assertEqual((top["owner"], top["owner_set"], top["status"]), ("TCS", False, "open"))
        self.assertEqual(d["summary"]["by_kind"], {"no_sensor": 1, "stale": 1, "rfm": 1})
        self.assertEqual(d["summary"]["exposed"], 1)
        self.assertEqual({r["ip"] for r in self.gaps(kind="stale|rfm")["rows"]}, {A_STALE, A_RFM})
        self.assertEqual([r["ip"] for r in self.gaps(q="pos-rfm")["rows"]], [A_RFM])
        self.assertEqual(self.gaps(lob="2")["total"], 0)

    def test_status_owner_and_log(self):
        client = TestClient(main.app)
        k = gq.gap_key(1, A_STALE)
        r = client.put("/api/gaps/status", json={"keys": [k], "status": "acknowledged", "owner": "Desk team", "note": "ticket CHG-1"})
        self.assertEqual((r.status_code, r.json()["changed"]), (200, 1))
        row = next(x for x in self.gaps()["rows"] if x["gap_key"] == k)
        self.assertEqual((row["status"], row["owner"], row["owner_set"], row["note"]), ("acknowledged", "Desk team", True, "ticket CHG-1"))
        log = client.get("/api/gaps/log", params={"key": k}).json()["rows"]
        self.assertEqual({x["action"] for x in log}, {"status", "owner"})
        self.assertEqual(self.gaps(status="acknowledged")["total"], 1)
        self.assertEqual(self.gaps(owner="desk")["total"], 1)

    def test_exception_rules_and_expiry(self):
        client = TestClient(main.app)
        k = gq.gap_key(1, A_RFM)
        self.assertEqual(client.put("/api/gaps/status", json={"keys": [k], "status": "exception", "note": "x"}).status_code, 400)  # no date
        self.assertEqual(client.put("/api/gaps/status", json={"keys": [k], "status": "exception", "exception_until": day(-30)}).status_code, 400)
        self.assertEqual(client.put("/api/gaps/status", json={"keys": [k], "status": "exception", "exception_until": day(3),
                                                               "note": "x"}).status_code, 400)               # in the past
        self.assertEqual(client.put("/api/gaps/status", json={"keys": [k], "status": "exception", "exception_until": day(-30),
                                                               "note": "vendor sensor conflict"}).status_code, 200)
        self.assertEqual(self.gaps(status="exception")["total"], 1)
        self.assertEqual(self.gaps()["summary"]["expiring_7d"], 0)
        with db.get_conn() as c:     # the date passes
            c.execute("UPDATE gap_status SET exception_until=? WHERE gap_key=?", (day(1), k))
        main._CACHE.clear()
        row = next(x for x in self.gaps()["rows"] if x["gap_key"] == k)
        self.assertEqual((row["status"], row["exception_expired"]), ("open", True))
        self.assertEqual([x["gap_key"] for x in self.gaps(status="expired")["rows"]], [k])

    def test_fixed_awaits_sync_then_reopens_or_verifies(self):
        client = TestClient(main.app)
        k_stale, k_rfm = gq.gap_key(1, A_STALE), gq.gap_key(1, A_RFM)
        self.assertEqual(client.put("/api/gaps/status", json={"keys": [k_stale, k_rfm], "status": "fixed"}).status_code, 200)
        d = self.gaps(status="fixed")
        self.assertEqual({(r["gap_key"], r["verified_fixed"]) for r in d["rows"]}, {(k_stale, False), (k_rfm, False)})
        self.assertEqual(self.gaps()["total"], 1)                    # only the no-sensor gap is still active
        # a sync after the mark: the stale sensor is back online (gap gone), the RFM one still shows the gap
        with db.get_conn() as c:
            c.execute("UPDATE inventory_current SET edr_state='Online', edr_actual='Online' WHERE ip=?", (A_STALE,))
            c.execute("INSERT INTO sync_runs(started_at, finished_at, status) VALUES (?,?, 'ok')", (iso(0), "2999-01-01T00:00:00Z"))
        main._CACHE.clear()
        active = {r["gap_key"]: r for r in self.gaps()["rows"]}
        self.assertTrue(active[k_rfm]["reopened"])
        self.assertEqual(active[k_rfm]["status"], "open")
        fixed = self.gaps(status="fixed")["rows"]
        self.assertEqual([(r["gap_key"], r["verified_fixed"], r["fixed_reason"]) for r in fixed], [(k_stale, True, "EDR Online")])

    def test_bulk_by_filter_summary_and_export(self):
        client = TestClient(main.app)
        r = client.put("/api/gaps/status", json={"filter": {"lob": "1", "kind": "no_sensor|stale"}, "owner": "Retail infra"})
        self.assertEqual(r.json()["changed"], 2)
        s = client.get("/api/gaps/summary").json()
        self.assertEqual((s["active"], s["unassigned"]), (3, 1))
        retail = next(x for x in s["by_lob"] if x["lob_id"] == 1)
        self.assertEqual((retail["active"], retail["no_sensor"], retail["stale"], retail["rfm"], retail["exposed"]), (3, 1, 1, 1, 1))
        x = client.get("/api/gaps/export")
        self.assertEqual(x.status_code, 200)
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(x.content))
        self.assertEqual(wb.sheetnames, ["Gap queue", "By LOB"])
        ws = wb["Gap queue"]
        hdr = [c.value for c in ws[1]]
        self.assertIn("Owner", hdr)
        self.assertEqual(ws.max_row, 4)

    def test_validation(self):
        client = TestClient(main.app)
        self.assertEqual(client.put("/api/gaps/status", json={"keys": [], "status": "open"}).status_code, 400)
        self.assertEqual(client.put("/api/gaps/status", json={"keys": ["1|nope"], "status": "open"}).status_code, 404)
        self.assertEqual(client.put("/api/gaps/status", json={"keys": [gq.gap_key(1, A_RFM)], "status": "done"}).status_code, 400)
        self.assertEqual(client.put("/api/gaps/status", json={"keys": [gq.gap_key(1, A_RFM)]}).status_code, 400)
        self.assertEqual(client.get("/api/gaps", params={"status": "weird"}).status_code, 400)
        self.assertEqual(client.get("/api/gaps", params={"lob": "x"}).status_code, 400)

    def test_viewer_and_mirror_cannot_write(self):
        viewer = self.portal("viewer", "vic")
        self.assertEqual(viewer.get("/api/gaps").status_code, 200)
        r = viewer.put("/api/gaps/status", json={"keys": [gq.gap_key(1, A_RFM)], "status": "acknowledged"})
        self.assertEqual((r.status_code, r.json()["detail"]), (403, "read_only_role"))
        admin = self.portal("admin", "ada")
        self.assertEqual(admin.put("/api/gaps/status", json={"keys": [gq.gap_key(1, A_RFM)], "status": "acknowledged"}).status_code, 200)
        with db.get_conn() as c:
            self.assertEqual(c.execute("SELECT updated_by FROM gap_status").fetchone()[0], "ada")
        with mock.patch.dict(os.environ, {"EDR_ROLE": "mirror", "PORTAL_SECRET": ""}):
            client = TestClient(main.app)
            r = client.put("/api/gaps/status", json={"keys": [gq.gap_key(1, A_RFM)], "status": "open"})
            self.assertEqual((r.status_code, r.json()["detail"]), (403, "mirror_read_only"))
            self.assertEqual(client.get("/api/gaps").status_code, 200)

    def test_tables_travel_in_the_mirror_snapshot(self):
        from app import mirror
        TestClient(main.app).put("/api/gaps/status", json={"keys": [gq.gap_key(1, A_RFM)], "status": "acknowledged"})
        snap = Path(tempfile.mkdtemp(dir=_TMP)) / "snap.db"
        mirror._backup(config.DB_PATH, snap)
        mirror.clean_snapshot(snap)
        import sqlite3
        c = sqlite3.connect(snap)
        self.assertEqual(c.execute("SELECT status FROM gap_status").fetchone()[0], "acknowledged")
        c.close()


# ====================================================================== saved views
class SavedViews(Case):
    def test_open_console_save_update_delete(self):
        client = TestClient(main.app)
        r = client.post("/api/views/save", json={"page": "/gap-queue", "name": "RFM in Retail", "query": "?lob=1&kind=rfm&page=3",
                                                 "columns": {"cols:gap-queue": ["os"], "cols:bad key!": ["x"], "colorder:gap-queue": "[\"ip\"]"}})
        self.assertEqual(r.status_code, 200, r.text)
        v = r.json()
        self.assertEqual((v["page"], v["query"], v["href"], v["owner"], v["mine"]), ("/gap-queue/", "lob=1&kind=rfm", "/gap-queue/?lob=1&kind=rfm", "local", True))
        self.assertEqual(v["columns"], {"cols:gap-queue": '["os"]', "colorder:gap-queue": '["ip"]'})
        r2 = client.post("/api/views/save", json={"page": "/gap-queue/", "name": "rfm in retail", "query": "kind=rfm", "is_default": True})
        self.assertEqual(r2.json()["id"], v["id"])                    # same name, same page: updated, not duplicated
        rows = client.get("/api/views", params={"page": "/gap-queue/"}).json()["rows"]
        self.assertEqual([(x["name"], x["query"], x["is_default"]) for x in rows], [("rfm in retail", "kind=rfm", True)])
        self.assertEqual(client.post("/api/views/delete", json={"id": v["id"]}).status_code, 200)
        self.assertEqual(client.get("/api/views").json()["rows"], [])

    def test_validation(self):
        client = TestClient(main.app)
        self.assertEqual(client.post("/api/views/save", json={"page": "/x/", "name": ""}).status_code, 400)
        self.assertEqual(client.post("/api/views/save", json={"page": "https://evil/", "name": "a"}).status_code, 400)
        self.assertEqual(client.post("/api/views/save", json={"name": "a"}).status_code, 400)
        self.assertEqual(client.post("/api/views/delete", json={"id": 999}).status_code, 404)

    def test_per_user_sharing_and_roles(self):
        vic, val, ada = self.portal("viewer", "vic"), None, None
        r = vic.post("/api/views/save", json={"page": "/assets/", "name": "Offline Linux", "query": "state=offline&os=linux", "shared": True})
        self.assertEqual(r.status_code, 200, r.text)                  # a viewer may save their own view
        shared_id = r.json()["id"]
        priv = vic.post("/api/views/save", json={"page": "/assets/", "name": "Private", "query": "q=x"}).json()["id"]
        val = self.portal("viewer", "val")
        rows = val.get("/api/views").json()["rows"]                    # not served from the shared cache: val's own answer
        self.assertEqual([(x["name"], x["mine"], x["owner"]) for x in rows], [("Offline Linux", False, "vic")])
        self.assertEqual(val.post("/api/views/delete", json={"id": shared_id}).status_code, 403)
        self.assertEqual(val.post("/api/views/save", json={"id": shared_id, "page": "/assets/", "name": "Hijack"}).status_code, 403)
        self.assertEqual(len(vic.get("/api/views").json()["rows"]), 2)
        ada = self.portal("admin", "ada")
        self.assertEqual(ada.post("/api/views/delete", json={"id": shared_id}).status_code, 200)   # an admin may tidy up
        self.assertEqual([x["id"] for x in vic.get("/api/views").json()["rows"]], [priv])
        # a viewer still cannot write anything else
        self.assertEqual(vic.put("/api/gaps/status", json={"keys": ["1|x"], "status": "open"}).status_code, 403)

    def test_mirror_refuses(self):
        with mock.patch.dict(os.environ, {"EDR_ROLE": "mirror"}):
            client = TestClient(main.app)
            r = client.post("/api/views/save", json={"page": "/assets/", "name": "x"})
            self.assertEqual((r.status_code, r.json()["detail"]), (403, "mirror_read_only"))
            self.assertEqual(client.get("/api/views").status_code, 200)


# ====================================================================== global search
class GlobalSearch(Case):
    def search(self, q, **kw):
        r = TestClient(main.app).get("/api/search", params={"q": q, **kw})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_hostname_groups_sources(self):
        d = self.search("pos-stale")
        self.assertEqual(d["total"], 1)
        hit = d["rows"][0]
        self.assertEqual((hit["ip"], hit["href"]), (A_STALE, f"/ip-search/?q={A_STALE}"))
        self.assertEqual(set(hit["sources"]), {"CrowdStrike", "Inventory"})
        self.assertEqual(hit["serial"], "SN-STALE-1")
        self.assertEqual(len(self.search("pos")["rows"]), 3)          # POS-NEW, POS-STALE, POS-RFM

    def test_ip_exact_prefix_and_history(self):
        d = self.search(A_NOSENSOR)
        self.assertEqual([r["ip"] for r in d["rows"]], [A_NOSENSOR])
        self.assertIn("Registry", d["rows"][0]["sources"])
        self.assertEqual(d["rows"][0]["lob"], "Retail")
        with db.get_conn() as c:
            c.execute("INSERT INTO ip_history(aid, ip, kind, source, first_seen, last_seen) VALUES (?, '10.50.0.9', 'connection', 'sync', ?, ?)",
                      (AID_OK, iso(90), iso(60)))
        main._CACHE.clear()
        old = self.search("10.50.0.9")["rows"]
        self.assertEqual((old[0]["title"], old[0]["matches"][0]["field"]), ("CORE-OK", "Earlier connection IP"))
        self.assertEqual(len(self.search("10.9.0.")["rows"]), 5)

    def test_serial_user_aid_mac(self):
        self.assertEqual(self.search("sn-rfm")["rows"][0]["ip"], A_RFM)
        inv = self.search("xyz-778")["rows"][0]
        self.assertEqual((inv["ip"], inv["matches"][0]["field"], inv["serial"]), (A_NOSENSOR, "Serial No", "XYZ-77801"))
        self.assertEqual(self.search("ravi")["rows"][0]["ip"], A_RFM)
        self.assertEqual(self.search(AID_OK)["rows"][0]["title"], "CORE-OK")
        self.assertEqual(self.search("00-11-22-33-44-11")["rows"][0]["ip"], A_STALE)

    def test_short_and_wildcards(self):
        self.assertEqual(self.search("p")["rows"], [])
        self.assertEqual(self.search("%%")["rows"], [])                # LIKE wildcards are literal
        self.assertEqual(TestClient(main.app).get("/api/search", params={"q": "x" * 300}).status_code, 400)


# ====================================================================== weekly report
class Weekly(Case):
    def setUp(self):
        super().setUp()
        with db.get_conn() as c:
            for i in range(20, -1, -1):
                c.execute("""INSERT INTO daily_stats(day, total, online, offline, unknown, stale_online, new_hosts, removed, hidden, captured_at)
                             VALUES (?,?,?,?,0,0,1,0,0,?)""", (day(i), 100, 80 + (20 - i) // 2, 20 - (20 - i) // 2, iso(i)))
                c.execute("""INSERT INTO msp_daily(day, lob_id, msp_id, applicable, installed, pending, crit, high, crit_high_no_edr)
                             VALUES (?,1,0,?,?,?,?,?,?)""", (day(i), 10, 5 + (20 - i) // 5, 5 - (20 - i) // 5, 9 - i // 5, 20, 1))
            c.execute("""INSERT INTO vuln_findings(lob_id, finding_key, ip, severity, status, first_discovered) VALUES
                         (1, 'f1', ?, 'Critical', 'open', ?), (1, 'f2', ?, 'High', 'open', ?)""", (A_NOSENSOR, iso(2), A_NOSENSOR, iso(40)))
            c.execute("""INSERT INTO vuln_findings(lob_id, finding_key, ip, severity, status, first_discovered, fixed_at) VALUES
                         (1, 'f3', ?, 'High', 'fixed', ?, ?)""", (A_RFM, iso(50), iso(1)))

    def test_json(self):
        d = TestClient(main.app).get("/api/reports/weekly").json()
        p = d["period"]
        self.assertEqual((p["end"], p["start"]), (day(0), day(6)))
        f = d["fleet"]
        self.assertEqual((f["total"], f["online"], f["rfm"]), (3, 2, 1))          # live counts for the current week
        self.assertEqual(f["new_installs"], 3)
        cov = d["coverage"]
        retail = next(x for x in cov["by_lob"] if x["lob"] == "Retail")
        self.assertEqual((retail["applicable"], retail["installed"], retail["coverage"]), (3, 2, 66.7))
        self.assertEqual(retail["coverage_prev"], 70.0)                              # msp_daily 7 days ago: 7 of 10
        self.assertEqual(retail["coverage_delta"], -3.3)
        self.assertGreaterEqual(len(cov["weekly"]), 3)
        v = d["vulns"]
        self.assertEqual((v["open_crit"], v["open_high"], v["new_crit"], v["new_high"], v["fixed_high"]), (1, 1, 1, 0, 1))
        self.assertEqual(d["gaps"]["active"], 3)
        self.assertEqual(d["gaps"]["by_lob"][0]["top"][0]["ip"], A_NOSENSOR)
        self.assertTrue(any("EDR coverage" in h for h in d["highlights"]))

    def test_past_week_uses_its_snapshot(self):
        d = TestClient(main.app).get("/api/reports/weekly", params={"end": day(7)}).json()
        self.assertEqual(d["fleet"]["total"], 100)                                   # daily_stats of that day, not today's live count
        self.assertEqual(TestClient(main.app).get("/api/reports/weekly", params={"end": "nope"}).status_code, 400)

    def test_export_and_html(self):
        client = TestClient(main.app)
        x = client.get("/api/reports/weekly/export")
        self.assertEqual(x.status_code, 200)
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(x.content))
        self.assertEqual(wb.sheetnames, ["Summary", "Fleet daily", "Coverage by LOB", "Coverage trend", "Gaps by LOB", "Top gaps",
                                         "Vulnerability trend"])
        h = client.get("/api/reports/weekly/html")
        self.assertEqual(h.status_code, 200)
        self.assertIn("text/html", h.headers["content-type"])
        self.assertIn("Weekly security summary", h.text)
        self.assertIn("Core &lt;Net&gt;", h.text)                                    # escaped
        self.assertNotIn("Core <Net>", h.text)
        self.assertIn("<svg", h.text)
        self.assertNotIn("http://", h.text.replace("http://www.w3.org", ""))        # self-contained


if __name__ == "__main__":
    unittest.main()
