"""Asset 360 extras: timeline (range, kinds, inventory version changes, analyst activity, export), open-vs-accepted counts,
compare two assets, last seen. Runs on a throw-away database."""
import io
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_TMP = tempfile.mkdtemp(prefix="edr-a360x-test-")
os.environ.setdefault("DEMO", "1")
os.environ.setdefault("DB_PATH", str(Path(_TMP) / "unused.db"))
os.environ.setdefault("DEMO_DB_PATH", str(Path(_TMP) / "demo.db"))
sys.path.insert(0, str(ROOT))

a3 = am = config = db = fabric = None


def setUpModule():
    # imported here, not at module load: discovery loads every test module first, and some of them assert that they are the
    # first to import app.config (with their own temporary paths). This module always sets config.DB_PATH itself.
    global a3, am, config, db, fabric
    from app import asset360 as a3, asset_meta as am, config, db, fabric  # noqa: F811


_DB = Path(_TMP) / "a360x.db"
_READY = []
IP, IP2, AID, AID2 = "10.77.0.10", "10.77.0.20", "a" * 32, "b" * 32


def iso(days_ago=0):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Case(unittest.TestCase):
    def setUp(self):
        self._saved = config.DB_PATH
        config.DB_PATH = _DB
        if not _READY:
            db.init_db()
            _READY.append(True)
        with db.get_conn() as c:
            am.ensure(c)
            for t in ("asset_notes", "asset_tags", "asset_watch", "asset_meta_log", "detections", "hosts", "inventory_changes", "inventory_rows",
                      "inventory_versions", "inventory_current", "vuln_findings", "lobs", "ndr_alerts"):
                c.execute(f"DELETE FROM {t}")
            c.execute("INSERT INTO lobs(id, name) VALUES (1, 'Retail')")
            for aid, ip, hn in ((AID, IP, "PAY-DB-01"), (AID2, IP2, "PAY-DB-02")):
                c.execute("""INSERT INTO hosts(aid, hostname, hostname_norm, connection_ip, local_ip, console_state, online_state, last_seen, agent_version,
                             platform_name) VALUES (?,?,?,?,?, 'active', 'online', ?, '7.18', 'Linux')""", (aid, hn, hn.lower(), ip, ip, iso(0)))
            # two inventory versions: v1 adds the asset, v2 changes its MSP; another asset is removed in v2
            c.execute("INSERT INTO inventory_versions(id, lob_id, version_no, filename, uploaded_by, uploaded_at) VALUES (1, 1, 1, 'inv1.xlsx', 'pat', ?)", (iso(40),))
            c.execute("INSERT INTO inventory_versions(id, lob_id, version_no, filename, uploaded_by, uploaded_at) VALUES (2, 1, 2, 'inv2.xlsx', 'pat', ?)", (iso(5),))
            for vid in (1, 2):
                c.execute("INSERT INTO inventory_rows(version_id, item_key, ip, node_name) VALUES (?, ?, ?, 'PAY-DB-01')", (vid, IP, IP))
            c.execute("INSERT INTO inventory_rows(version_id, item_key, ip, node_name) VALUES (1, ?, ?, 'PAY-DB-02')", (IP2, IP2))
            c.execute("INSERT INTO inventory_changes(lob_id, version_id, item_key, change_type) VALUES (1, 1, ?, 'added')", (IP,))
            c.execute("INSERT INTO inventory_changes(lob_id, version_id, item_key, change_type) VALUES (1, 1, ?, 'added')", (IP2,))
            c.execute("""INSERT INTO inventory_changes(lob_id, version_id, item_key, change_type, field, old_value, new_value)
                         VALUES (1, 2, ?, 'modified', 'msp', 'TCS', 'Wipro')""", (IP,))
            c.execute("INSERT INTO inventory_changes(lob_id, version_id, item_key, change_type) VALUES (1, 2, ?, 'removed')", (IP2,))
            c.execute("INSERT INTO inventory_current(lob_id, item_key, ip, node_name, msp) VALUES (1, ?, ?, 'PAY-DB-01', 'Wipro')", (IP, IP))
            c.execute("INSERT INTO detections(id, aid, hostname, severity, name, created_at, status) VALUES ('d-new', ?, 'PAY-DB-01', 'High', 'Recent', ?, 'new')",
                      (AID, iso(2)))
            c.execute("INSERT INTO detections(id, aid, hostname, severity, name, created_at, status) VALUES ('d-old', ?, 'PAY-DB-01', 'Critical', 'Old', ?, 'new')",
                      (AID, iso(200)))

    def tearDown(self):
        config.DB_PATH = self._saved

    # ---------------------------------------------------------------- timeline
    def test_timeline_respects_days(self):
        with db.get_conn() as c:
            short = fabric.timeline_for(c, [IP], [AID], ["PAY-DB-01"], [], 30)
            long = fabric.timeline_for(c, [IP], [AID], ["PAY-DB-01"], [], 365)
        self.assertIn("High · Recent", [e["what"] for e in short])
        self.assertNotIn("Critical · Old", [e["what"] for e in short])  # 200 days ago: outside 30 days (the old code ignored days)
        self.assertIn("Critical · Old", [e["what"] for e in long])

    def test_timeline_inventory_events(self):
        with db.get_conn() as c:
            ev = a3.inventory_events(c, [IP])
            ev2 = a3.inventory_events(c, [IP2])  # removed from the current inventory: still found through the version rows
        whats = {e["what"] for e in ev}
        self.assertIn("Added to Retail main inventory v1", whats)
        changed = next(e for e in ev if e["what"].startswith("Changed"))
        self.assertIn("msp: TCS → Wipro", changed["detail"])
        self.assertIn("Removed from Retail main inventory v2", {e["what"] for e in ev2})
        with db.get_conn() as c:
            in_30 = fabric.timeline_for(c, [IP], [], [], [], 30, ["inventory"])
        self.assertEqual([e["kind"] for e in in_30], ["inventory"])  # only v2 (5 days ago) in 30 days, and only that kind
        self.assertTrue(in_30[0]["what"].startswith("Changed"))

    def test_timeline_analyst_activity(self):
        am.add_note({"key": IP, "body": "owner confirmed", "author": "Pat"})
        am.add_tag({"key": IP, "tag": "pci"})
        req = __import__("fastapi").Request({"type": "http", "query_string": f"key={IP}&tag=pci".encode(), "headers": []})
        am.delete_tag(req)
        am.set_watch({"key": IP, "on": True})
        am.set_watch({"key": IP, "on": False})
        with db.get_conn() as c:
            ev = fabric.timeline_for(c, [IP], [], [], [], 30, ["analyst"])
        whats = [e["what"] for e in ev]
        for w in ("Note added", "Tagged “pci”", "Tag removed “pci”", "Added to the watchlist", "Removed from the watchlist"):
            self.assertIn(w, whats)
        self.assertEqual(next(e for e in ev if e["what"] == "Note added")["source"], "Analyst · Pat")

    def test_timeline_endpoint_with_ids_and_kind(self):
        r = fabric.fabric_timeline(q="", days=30, ips=IP, aids=AID, names="PAY-DB-01", kind="detection")
        self.assertEqual({e["kind"] for e in r["rows"]}, {"detection"})

    def test_timeline_export_csv_and_xlsx(self):
        csv = a3.timeline_export(q="", ips=IP, aids=AID, names="PAY-DB-01", days=365, kind="", fmt="csv")
        body = csv.body.decode("utf-8-sig")
        self.assertTrue(body.startswith("Time (UTC),Type,Event,Detail,Source"))
        self.assertIn("Critical · Old", body)
        x = a3.timeline_export(q="", ips=IP, aids=AID, names="PAY-DB-01", days=30, kind="detection", fmt="xlsx")
        raw = x.body if hasattr(x, "body") else b"".join(x.body_iterator)  # noqa
        import openpyxl
        ws = openpyxl.load_workbook(io.BytesIO(raw))["Timeline"]
        vals = [r[2] for r in ws.iter_rows(min_row=2, values_only=True)]
        self.assertEqual(vals, ["High · Recent"])

    # ---------------------------------------------------------------- counts, compare, last seen
    def test_accepted_not_counted_as_open(self):
        with db.get_conn() as c:
            rows = [(1, f"k{i}", IP, "Critical", 4, "open") for i in range(1100)] + [(1, "acc", IP, "Critical", 4, "accepted"), (1, "fx", IP, "High", 3, "fixed")]
            c.executemany("INSERT INTO vuln_findings(lob_id, finding_key, ip, severity, sev_rank, status) VALUES (?,?,?,?,?,?)", rows)
            s = a3.profile(c, IP)["summary"]
        self.assertEqual(s["vulns"]["Critical"], 1100)  # counted in SQL: not capped by the 1000-row list
        self.assertEqual(s["vulns"]["accepted"], 1)
        self.assertEqual(s["vulns"]["fixed"], 1)

    def test_compare(self):
        r = a3.asset_compare(a=IP, b="PAY-DB-02")
        self.assertTrue(r["a"]["found"] and r["b"]["found"])
        self.assertEqual(r["a"]["edr"]["EDR status"], "Online")
        self.assertEqual(r["a"]["ownership"]["LOB"], "Retail")
        self.assertEqual(r["a"]["detections"]["CrowdStrike (90 d)"], 1)  # the 200-day-old one is outside 90 days
        self.assertEqual(r["b"]["detections"]["CrowdStrike (90 d)"], 0)
        self.assertFalse(a3.asset_compare(a=IP, b="10.255.255.254")["b"]["found"])

    def test_last_seen(self):
        rows = {x["label"]: x["at"] for x in a3.asset_last_seen(ips=IP, names="PAY-DB-01", aids=AID)["rows"]}
        self.assertTrue(rows["CrowdStrike check-in"])
        self.assertTrue(rows["Last CrowdStrike detection"])

    def test_meta_author_from_signed_in_user(self):
        import fastapi
        req = fastapi.Request({"type": "http", "query_string": b"", "headers": []})
        req.state.user = {"name": "Signed In", "role": "admin"}
        m = am.add_note({"key": IP, "body": "x", "author": "Someone Else"}, req)
        self.assertEqual(m["notes"][0]["author"], "Signed In")


if __name__ == "__main__":
    unittest.main()
