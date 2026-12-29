"""ServiceNow CMDB inventory source (app/servicenow.py), truthful connector status (app/connectorhub.py), the laptop side of
the VM copy (app/mirror.py: status, check, admin-only push) and the EDR lookup possible-match review (app/edrlookup.py).
Throw-away databases; HTTP is mocked (no network)."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
_TMP = tempfile.mkdtemp(prefix="edr-misc-test-")
os.environ.setdefault("DB_PATH", str(Path(_TMP) / "unused.db"))

from app import config, connectorhub, db, edrlookup as el, inventory, mirror, servicenow as sn  # noqa: E402

SECRET = "s" * 40
PORTAL = "https://portal.example.test:8700"


def _fresh_db(name):
    folder = Path(tempfile.mkdtemp(prefix=f"edr-{name}-", dir=_TMP))
    config.DB_PATH = folder / "edr_assets.db"
    db.init_db()
    sn.ensure.reset()
    return config.DB_PATH


class Resp:
    def __init__(self, status=200, body=None, headers=None, text=""):
        self.status_code, self._body, self.headers, self.text = status, body, headers or {}, text or json.dumps(body or {})

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class FakeSession:
    def __init__(self, responses):
        self.responses, self.calls, self.headers, self.auth, self.verify = list(responses), [], {}, None, True

    def get(self, url, params=None, timeout=None):
        self.calls.append((url, dict(params or {})))
        return self.responses.pop(0)


def cfg(**kw):
    base = {"url": "https://acme.service-now.com", "table": "cmdb_ci_server", "user": "svc", "token": "pw", "auth": "basic",
            "query": "operational_status=1", "fields": "", "page_size": 2, "max_records": 0, "mapping": dict(sn.DEFAULT_MAP),
            "lob_field": "support_group", "lob_rules": [], "default_lob": 0, "minutes": 60, "verify": True, "ca_path": "", "last": {}}
    base.update(kw)
    return base


def ci(sid, name, ip, group="Core", **kw):
    return {"sys_id": sid, "name": name, "ip_address": ip, "sys_class_name": "cmdb_ci_linux_server", "os": "RHEL 9",
            "operational_status": "Operational", "support_group": group, **kw}


class _Db(unittest.TestCase):
    def setUp(self):
        self._saved = (config.DB_PATH, config.DEMO)
        config.DEMO = False
        _fresh_db(self.id().rsplit(".", 1)[-1])
        with db.get_conn() as c:
            self.core = c.execute("INSERT INTO lobs(name, created_at) VALUES ('Core', ?)", (db.now_iso(),)).lastrowid
            self.ent = c.execute("INSERT INTO lobs(name, created_at) VALUES ('Enterprise', ?)", (db.now_iso(),)).lastrowid

    def tearDown(self):
        config.DB_PATH, config.DEMO = self._saved


# ------------------------------------------------------------------ ServiceNow: HTTP client
class ServiceNowClientTest(unittest.TestCase):
    def test_pages_by_limit_and_offset_until_a_short_page(self):
        s = FakeSession([Resp(body={"result": [ci("1", "a", "10.0.0.1"), ci("2", "b", "10.0.0.2")]}),
                         Resp(body={"result": [ci("3", "c", "10.0.0.3")]})])
        recs = list(sn.Client(cfg(), session=s).pages())
        self.assertEqual([r["sys_id"] for r in recs], ["1", "2", "3"])
        self.assertEqual([p["sysparm_offset"] for _, p in s.calls], [0, 2])
        url, p = s.calls[0]
        self.assertEqual(url, "https://acme.service-now.com/api/now/table/cmdb_ci_server")
        self.assertEqual((p["sysparm_limit"], p["sysparm_query"], p["sysparm_display_value"]), (2, "operational_status=1", "true"))
        self.assertIn("ip_address", p["sysparm_fields"])
        self.assertEqual(s.auth, ("svc", "pw"))

    def test_total_count_header_stops_paging(self):
        s = FakeSession([Resp(body={"result": [ci("1", "a", "10.0.0.1"), ci("2", "b", "10.0.0.2")]}, headers={"X-Total-Count": "2"})])
        self.assertEqual(len(list(sn.Client(cfg(), session=s).pages())), 2)
        self.assertEqual(len(s.calls), 1)

    def test_bearer_token(self):
        s = FakeSession([])
        sn.Client(cfg(auth="bearer", user=""), session=s)
        self.assertEqual(s.headers["Authorization"], "Bearer pw")
        self.assertIsNone(s.auth)

    def test_retries_on_429_then_succeeds(self):
        slept = []
        s = FakeSession([Resp(429, headers={"Retry-After": "3"}), Resp(503), Resp(body={"result": []})])
        res, _ = sn.Client(cfg(), session=s, sleep=slept.append).get({})
        self.assertEqual(res, [])
        self.assertEqual(slept[0], 3.0)
        self.assertEqual(len(s.calls), 3)

    def test_401_is_a_clear_error(self):
        s = FakeSession([Resp(401)])
        with self.assertRaisesRegex(ValueError, "authentication failed"):
            sn.Client(cfg(), session=s).get({})

    def test_not_configured(self):
        with self.assertRaisesRegex(ValueError, "not configured"):
            sn.Client(cfg(token=""))

    def test_ca_path_used_for_verify(self):
        s = FakeSession([])
        sn.Client(cfg(ca_path="/certs/ca.pem"), session=s)
        self.assertEqual(s.verify, "/certs/ca.pem")


# ------------------------------------------------------------------ ServiceNow: mapping
class ServiceNowMappingTest(unittest.TestCase):
    LOBS = [{"id": 1, "name": "Core"}, {"id": 2, "name": "Enterprise"}, {"id": 3, "name": "IT"}]

    def test_lob_rules_name_and_default(self):
        c = cfg(lob_rules=[{"value": "ent-*", "lob_id": 2}, {"field": "company", "value": "Acme IT", "lob_id": 3}], default_lob=1)
        recs = [ci("1", "a", "10.0.0.1", group="ent-noc"), ci("2", "b", "10.0.0.2", group="x", company="Acme IT"),
                ci("3", "c", "10.0.0.3", group="core"), ci("4", "d", "10.0.0.4", group="unknown")]
        by, unmapped, _ = sn.build_records(recs, c, self.LOBS)
        self.assertEqual({lid: [it["node_name"] for it in items.values()] for lid, items in by.items()},
                         {2: ["a"], 3: ["b"], 1: ["c", "d"]})
        self.assertEqual(unmapped, 0)

    def test_unmapped_without_default(self):
        by, unmapped, _ = sn.build_records([ci("1", "a", "10.0.0.1", group="nobody")], cfg(), self.LOBS)
        self.assertEqual((by, unmapped), ({}, 1))

    def test_dedup_by_sys_id_and_field_map(self):
        recs = [ci("1", "a", "10.0.0.1", group="Core"), ci("1", "a2", "10.0.0.1", group="Core", operational_status="Retired")]
        by, _, dup = sn.build_records(recs, cfg(), self.LOBS)
        items = list(by[1].values())
        self.assertEqual(dup, 1)
        self.assertEqual(len(items), 1)
        self.assertEqual((items[0]["node_name"], items[0]["live"], items[0]["os"]), ("a2", "Non Live", "RHEL 9"))
        self.assertEqual(items[0]["extra"]["Source"], "ServiceNow CMDB")
        self.assertEqual(items[0]["extra"]["sys_id"], "1")

    def test_reference_dicts_and_aliases(self):
        m = dict(sn.DEFAULT_MAP, ip="u_mgmt_ip_missing")
        rec = {"sys_id": "9", "name": {"display_value": "srv9", "value": "x"}, "ip_address": "10.9.9.9", "support_group": {"display_value": "Core"}}
        by, _, _ = sn.build_records([rec], cfg(mapping=m), self.LOBS)
        it = next(iter(by[1].values()))
        self.assertEqual((it["node_name"], it["ip"]), ("srv9", "10.9.9.9"))   # ip falls back to the ip_address alias


# ------------------------------------------------------------------ ServiceNow: into the inventories
class ServiceNowApplyTest(_Db):
    def test_versions_only_on_change_and_source_recorded(self):
        recs = [ci("1", "core-a", "10.0.0.1"), ci("2", "core-b", "10.0.0.2"), ci("3", "ent-a", "10.1.0.1", group="Enterprise")]
        with db.get_conn() as c:
            tot = sn.apply(c, recs, cfg(), refresh=False)
        self.assertEqual((tot["versions"], tot["added"], tot["lobs"]), (2, 3, 2))
        with db.get_conn() as c:
            t = db.one(c, "SELECT * FROM lob_types WHERE lob_id=? AND name=?", (self.core, sn.TYPE_NAME))
            rows = db.rows(c, "SELECT * FROM inventory_current WHERE type_id=? ORDER BY ip", (t["id"],))
            v = db.one(c, "SELECT * FROM inventory_versions WHERE id=?", (t["current_version_id"],))
        self.assertEqual([r["ip"] for r in rows], ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(json.loads(rows[0]["extra"])["Source"], "ServiceNow CMDB")
        self.assertTrue(rows[0]["item_key"].startswith(f"t{t['id']}|sn:"))
        self.assertEqual((v["uploaded_by"], v["version_no"]), (sn.UPLOADED_BY, 1))
        with db.get_conn() as c:   # same data again: no new version
            self.assertEqual(sn.apply(c, recs, cfg(), refresh=False)["versions"], 0)
        recs[0] = ci("1", "core-a", "10.0.0.1", os="RHEL 8")
        with db.get_conn() as c:
            tot = sn.apply(c, recs, cfg(), refresh=False)
        self.assertEqual((tot["versions"], tot["modified"]), (1, 1))
        with db.get_conn() as c:   # every Enterprise CI gone from the CMDB: its stream goes empty
            tot = sn.apply(c, recs[:2], cfg(), refresh=False)
            n = c.execute("SELECT COUNT(*) FROM inventory_current ic JOIN lob_types t ON t.id=ic.type_id WHERE t.lob_id=?",
                          (self.ent,)).fetchone()[0]
        self.assertEqual((tot["removed"], n), (1, 0))

    def test_manual_main_inventory_untouched(self):
        items, _ = inventory.build_items({"headers": ["IP"], "rows": [["10.5.5.5"]], "header_row": 1}, {"ip": "IP"}, "ip")
        with db.get_conn() as c:
            inventory.commit_version(c, self.core, items, filename="m.xlsx", note="", uploaded_by="t", template_id=None,
                                     key_field="ip", mapping={"ip": "IP"}, defer_refresh=True)
            sn.apply(c, [ci("1", "core-a", "10.0.0.1")], cfg(), refresh=False)
            ips = sorted(r[0] for r in c.execute("SELECT ip FROM inventory_current WHERE lob_id=?", (self.core,)))
        self.assertEqual(ips, ["10.0.0.1", "10.5.5.5"])

    def test_ci_already_in_the_manual_inventory_is_not_added_twice(self):
        items, _ = inventory.build_items({"headers": ["IP"], "rows": [["10.0.0.1"]], "header_row": 1}, {"ip": "IP"}, "ip")
        with db.get_conn() as c:
            inventory.commit_version(c, self.core, items, filename="m.xlsx", note="", uploaded_by="t", template_id=None,
                                     key_field="ip", mapping={"ip": "IP"}, defer_refresh=True)
            tot = sn.apply(c, [ci("1", "core-a", "10.0.0.1"), ci("2", "core-b", "10.0.0.2")], cfg(), refresh=False)
            self.assertEqual((tot["already_in_inventory"], tot["added"]), (1, 1))
            tot = sn.apply(c, [ci("1", "core-a", "10.0.0.1"), ci("2", "core-b", "10.0.0.2")], cfg(skip_known=False), refresh=False)
            self.assertEqual((tot["already_in_inventory"], tot["added"]), (0, 1))

    def test_sync_once_logs_and_state(self):
        good = mock.Mock()
        good.pages.return_value = iter([ci("1", "core-a", "10.0.0.1")])
        with mock.patch.object(sn.inventory, "refresh_async"):
            sn.sync_once("manual", client=good)
        st = sn.connector_state()
        self.assertFalse(st["configured"])           # nothing saved: not configured, whatever the last run said
        sn.save_config({"url": "https://acme.service-now.com", "user": "svc", "token": "pw"})
        st = sn.connector_state()
        self.assertTrue(st["connected"])
        self.assertIn("1 CIs read", st["detail"])
        bad = mock.Mock()
        bad.pages.side_effect = ValueError("ServiceNow: authentication failed (HTTP 401)")
        with self.assertRaises(ValueError):
            sn.sync_once("scheduled", client=bad)
        st = sn.connector_state()
        self.assertFalse(st["connected"])
        self.assertIn("401", st["detail"])
        runs = sn.api_runs(mock.Mock(query_params={}))["rows"]
        self.assertEqual([r["status"] for r in runs], ["error", "ok"])
        self.assertNotIn("token", json.dumps(sn.public_config()).replace("token_set", ""))

    def test_due_and_next_run(self):
        sn.save_config({"url": "https://acme.service-now.com", "user": "svc", "token": "pw", "sync_minutes": 60})
        self.assertTrue(sn.due())
        sn._remember({"sync_at": sn._iso(), "sync_ok": True})
        self.assertFalse(sn.due())
        self.assertIsNotNone(sn.next_run(sn.settings()))
        sn.save_config({"sync_minutes": 0})
        self.assertIsNone(sn.next_run(sn.settings()))

    def test_save_config_validates(self):
        from fastapi import HTTPException
        with self.assertRaises(HTTPException):
            sn.save_config({"url": "ftp://x"})
        with self.assertRaises(HTTPException):
            sn.save_config({"table": "cmdb;drop"})

    def test_demo_records_pull(self):
        config.DEMO = True
        with db.get_conn() as c:
            c.execute("INSERT INTO inventory_current(lob_id, item_key, ip, node_name) VALUES (?, '10.0.0.7', '10.0.0.7', 'n7')", (self.core,))
            tot = sn.apply(c, sn.demo_records(c), cfg(), refresh=False)
        self.assertGreaterEqual(tot["versions"], 1)
        self.assertEqual(tot["unmapped"], 3)
        self.assertEqual(tot["duplicate_sys_ids"], 1)


# ------------------------------------------------------------------ connector status truthfulness
class ConnectorTruthTest(_Db):
    def test_splunk_connected_only_after_a_good_sync_or_test(self):
        db.set_settings({"splunk_url": "https://splunk:8089", "splunk_token": "t"})
        ov = connectorhub._overview()["splunk"]
        self.assertEqual((ov["configured"], ov["connected"]), (True, False))
        db.set_settings({"splunk_last": json.dumps({"sync_at": "2026-12-29T10:00:00Z", "sync_ok": True})})
        self.assertTrue(connectorhub._overview()["splunk"]["connected"])
        connectorhub.record_check("splunk", False, "HTTP 401 from Splunk")   # newer and failed
        ov = connectorhub._overview()["splunk"]
        self.assertFalse(ov["connected"])
        self.assertIn("401", ov["detail"])

    def test_satellite_uses_last_sync(self):
        db.set_settings({"satellite_url": "https://sat", "satellite_user": "u", "satellite_token": "t"})
        self.assertFalse(connectorhub._overview()["satellite"]["connected"])
        with db.get_conn() as c:
            c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('satellite_last_sync', ?)",
                      (json.dumps({"message": "120 hosts", "error": None, "finished_at": "2026-12-29T09:00:00Z"}),))
        ov = connectorhub._overview()["satellite"]
        self.assertEqual((ov["connected"], ov["detail"], ov["last_kind"]), (True, "120 hosts", "sync"))
        with db.get_conn() as c:
            c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('satellite_last_sync', ?)",
                      (json.dumps({"message": "", "error": "HTTP 403", "finished_at": "2026-12-29T11:00:00Z"}),))
        self.assertFalse(connectorhub._overview()["satellite"]["connected"])

    def test_url_alone_is_not_configured(self):
        db.set_settings({"satellite_url": "https://sat"})
        ov = connectorhub._overview()["satellite"]
        self.assertEqual((ov["configured"], ov["connected"]), (False, False))


# ------------------------------------------------------------------ laptop side of the VM copy
class MirrorLaptopTest(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        from app import main
        self._saved = (config.DB_PATH, config.APP_USERNAME, config.APP_PASSWORD)
        config.APP_USERNAME = config.APP_PASSWORD = ""
        _fresh_db("mirror")
        self.env = mock.patch.dict(os.environ, {"PORTAL_SECRET": SECRET, "PORTAL_URL": PORTAL, "PORTAL_ONLY": "", "EDR_ROLE": "",
                                                "EDR_MIRROR_URL": "http://127.0.0.1:9", "EDR_MIRROR_TOKEN": "edm_x"})
        self.env.start()
        main._CACHE.clear()
        self.client = TestClient(main.app, follow_redirects=False)

    def tearDown(self):
        self.env.stop()
        config.DB_PATH, config.APP_USERNAME, config.APP_PASSWORD = self._saved

    def signin(self, role):
        from app import portalsso
        t = portalsso.mint(SECRET, typ="login", sub="5" if role == "admin" else "6", username=role, role=role, aud="edr")
        self.assertEqual(self.client.get("/api/auth/portal", params={"ticket": t}).status_code, 302)

    def test_viewer_cannot_push_or_check(self):
        self.signin("viewer")
        st = self.client.get("/api/mirror/status").json()
        self.assertEqual(st["role"], "console")
        self.assertIn("next_push_at", st["push"])
        self.assertTrue(st["push"]["configured"])
        self.assertNotIn("edm_x", json.dumps(st))
        for path in ("/api/mirror/push-now", "/api/mirror/check"):
            r = self.client.post(path, json={})
            self.assertEqual(r.status_code, 403, path)

    def test_admin_check_records_the_result(self):
        self.signin("admin")
        with mock.patch.object(mirror, "test_connection", return_value={"ok": False, "message": "the VM could not be reached"}):
            r = self.client.post("/api/mirror/check", json={})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["ok"])
        st = self.client.get("/api/mirror/status").json()["push"]
        self.assertEqual((st["last_check_ok"], st["last_check_message"]), (False, "the VM could not be reached"))

    def test_role_guard_in_route(self):
        from fastapi import HTTPException
        req = mock.Mock()
        req.state.user = {"role": "viewer"}
        with self.assertRaises(HTTPException) as cm:
            mirror._admin_only(req)
        self.assertEqual(cm.exception.status_code, 403)


# ------------------------------------------------------------------ EDR lookup possible-match review
def agent(aid, hn, conn, ips=None, last="2026-11-10T00:00:00Z"):
    return {"aid": aid, "hostname": hn.upper(), "hostname_norm": hn.split(".")[0], "hostname_full": hn, "connection_ip": conn,
            "local_ip": conn, "external_ip": None, "console_state": "active", "online_state": "online", "last_seen": last,
            "first_seen": "2026-01-01T00:00:00Z", "agent_version": "7.0", "os_version": "RHEL 9", "platform_name": "Linux",
            "removal_type": None, "nics": {conn: "connection IP", **(ips or {})}}


def build(agents):
    by_conn, by_any, by_hn, by_short = {}, {}, {}, {}
    ags = {a["aid"]: a for a in agents}
    for aid, a in ags.items():
        by_conn.setdefault(a["connection_ip"], set()).add(aid)
        by_hn.setdefault(a["hostname_full"], set()).add(aid)
        by_short.setdefault(a["hostname_full"].split(".")[0], set()).add(aid)
        for ip in a["nics"]:
            by_any.setdefault(ip, set()).add(aid)
    return {"agents": ags, "by_conn": by_conn, "by_any": by_any, "by_hn": by_hn, "by_hn_short": by_short,
            "nic_fetched": set(ags), "stale_cut": "2026-11-01T00:00:00Z"}


def rows(*pairs):
    return [{"row_no": i, "hn": el._full_hn(h), "ip": ip} for i, (h, ip) in enumerate(pairs)]


class LookupReviewTest(unittest.TestCase):
    def run_rows(self, idx, rs):
        res = el.match_inventory(rs, idx)
        return res, el.review_rows(rs, res, idx)

    def test_number_suffix_offered_when_unique(self):
        idx = build([agent("a", "abc1", "10.0.0.1")])
        res, rev = self.run_rows(idx, rows(("abc", "10.9.9.9")))
        self.assertEqual(res[0]["edr_status"], "Not found")
        self.assertEqual(rev[0]["candidates"][0]["aid"], "a")
        self.assertEqual(rev[0]["candidates"][0]["confidence"], "medium")
        self.assertIn("ABC1", res[0]["possible_match"])

    def test_number_suffix_not_offered_when_ambiguous(self):
        idx = build([agent("a", "mnra1", "10.0.0.1"), agent("b", "mnra2", "10.0.0.2")])
        _, rev = self.run_rows(idx, rows(("mnra", "10.9.9.9")))
        self.assertEqual(rev, [])

    def test_reverse_suffix_and_ip_on_nic_is_high(self):
        idx = build([agent("a", "abc", "10.0.0.1", ips={"10.0.0.50": "NIC IP"})])
        res, rev = self.run_rows(idx, rows(("abc1", "10.0.0.50")))
        self.assertTrue(res[0]["edr_match"].startswith("NIC IP only"))     # matched by IP, hostname differs
        self.assertEqual(rev[0]["candidates"][0]["confidence"], "high")

    def test_separators_case_and_leading_zeros(self):
        idx = build([agent("a", "abc1", "10.0.0.1")])
        _, rev = self.run_rows(idx, rows(("ABC-01", "")))
        self.assertIn("separators", rev[0]["candidates"][0]["reason"])

    def test_exact_name_match_needs_no_review_and_ambiguity_column(self):
        idx = build([agent("a", "abc", "10.0.0.1"), agent("b", "xyz", "10.0.0.2", ips={"10.0.0.1": "NIC IP"})])
        res, rev = self.run_rows(idx, rows(("abc", "10.0.0.1")))
        self.assertEqual(rev, [])
        self.assertEqual((res[0]["ip_agents"], res[0]["match_count"]), (2, 1))
        self.assertIn("2 agents carry this IP", res[0]["ambiguity"])

    def test_accept_and_reject(self):
        idx = build([agent("a", "abc1", "10.0.0.1"), agent("q", "qq7", "10.0.0.3")])
        rs = rows(("abc", ""), ("qq", ""))
        res, rev = self.run_rows(idx, rs)
        el.apply_decisions(res, rev, idx, {0: "a", 1: "zzz"}, {1})
        self.assertEqual((res[0]["matched_aid"], res[0]["review"], res[0]["edr_status"]), ("a", "Accepted", "Online"))
        self.assertTrue(res[0]["edr_match"].startswith("Possible match accepted on review"))
        self.assertEqual((res[1].get("matched_aid"), res[1]["review"]), (None, "Rejected"))   # an aid never offered is ignored
        self.assertEqual(el._decisions({"accept": "0:a,x:y,3:b", "reject": "1,z"}), ({0: "a", 3: "b"}, {1}))


if __name__ == "__main__":
    unittest.main()
