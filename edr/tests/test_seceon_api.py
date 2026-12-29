"""Seceon REST / NEDR pull (app/seceon_api.py): every auth type, paging styles, retries, incremental pulls, de-duplication with
the webhook, lenient field aliases and the joins with the asset registry (coverage gaps). HTTP is mocked (requests.request);
runs on a throw-away temp database. Run:
    .venv/bin/python -m unittest discover -s tests -t .
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
_TMP = tempfile.mkdtemp(prefix="edr-seceon-test-")
os.environ.setdefault("DEMO", "1")
os.environ.setdefault("DB_PATH", str(Path(_TMP) / "unused.db"))
os.environ.setdefault("DEMO_DB_PATH", str(Path(_TMP) / "demo.db"))
sys.path.insert(0, str(ROOT))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import config, db, seceon, seceon_api as sa  # noqa: E402

_DB = Path(_TMP) / "seceon.db"
_READY = []
ISO = "%Y-%m-%dT%H:%M:%SZ"
BASE = "https://seceon.example.test"


class Resp:
    def __init__(self, body=None, status=200, headers=None):
        self.status_code, self._body, self.headers = status, body, headers or {}
        self.text = json.dumps(body) if body is not None else ""

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class Fake:
    """requests.request stand-in: answers from a function of (method, url, params, kw) and records every call."""
    def __init__(self, fn):
        self.fn, self.calls = fn, []

    def __call__(self, method, url, **kw):
        self.calls.append({"method": method, "url": url, **kw})
        return self.fn(method, url, kw.get("params") or {}, kw)


class SeceonCase(unittest.TestCase):
    def setUp(self):
        self._saved = config.DB_PATH
        config.DB_PATH = _DB
        if not _READY:
            db.init_db()
            _READY.append(True)
        with db.get_conn() as c:
            sa.ensure(c)
            for t in ("seceon_incidents", "seceon_incident_assets", "seceon_assets", "seceon_indicators", "seceon_indicator_hits",
                      "seceon_flows", "seceon_collectors", "seceon_collector_history", "seceon_daily", "seceon_runs", "ndr_alerts",
                      "asset_registry"):
                c.execute(f"DELETE FROM {t}")
            c.execute("DELETE FROM settings WHERE key LIKE 'seceon_%'")
        self.configure()
        self.sleep = mock.patch.object(sa, "_sleep", lambda s: None)
        self.sleep.start()

    def tearDown(self):
        self.sleep.stop()
        config.DB_PATH = self._saved

    def configure(self, **kw):
        vals = {"seceon_url": BASE, "seceon_auth": "apikey", "seceon_api_key": "k-123", "seceon_page_size": "2", "seceon_max_pages": "10"}
        vals.update({f"seceon_{k}": v for k, v in kw.items()})
        sa._put(vals)

    def client(self):
        app = FastAPI()
        app.include_router(seceon.router)
        app.include_router(sa.router)
        return TestClient(app)


def body(items, **extra):
    return {"data": items, **extra}


class Auth(SeceonCase):
    def _one_call(self):
        fake = Fake(lambda m, u, p, kw: Resp(body([{"id": "a1", "name": "x", "src_ip": "10.0.0.1"}])))
        with mock.patch.object(sa.requests, "request", fake):
            sa.Client(sa.cfg()).fetch(sa.cfg()["datasets"]["alerts"], None, limit=1)
        return fake

    def test_api_key_in_custom_header_and_tenant(self):
        self.configure(api_key_header="X-Seceon-Key", tenant="acme", tenant_header="X-Org")
        call = self._one_call().calls[0]
        self.assertEqual(call["headers"]["X-Seceon-Key"], "k-123")
        self.assertEqual(call["headers"]["X-Org"], "acme")
        self.assertNotIn("Authorization", call["headers"])
        self.assertTrue(call["url"].startswith(BASE + "/api/v1/alerts"))

    def test_bearer(self):
        self.configure(auth="bearer", token="tok-9")
        call = self._one_call().calls[0]
        self.assertEqual(call["headers"]["Authorization"], "Bearer tok-9")

    def test_basic(self):
        self.configure(auth="basic", user="svc", password="pw")
        call = self._one_call().calls[0]
        self.assertEqual(call["auth"], ("svc", "pw"))

    def test_oauth_client_credentials_cached_and_refreshed_on_401(self):
        self.configure(auth="oauth", oauth_url="https://idp.example.test/oauth/token", client_id="cid", client_secret="cs", oauth_scope="read")
        state = {"tokens": 0, "first_get": True}

        def fn(m, u, p, kw):
            if u.endswith("/oauth/token"):
                state["tokens"] += 1
                self.assertEqual(kw["data"]["grant_type"], "client_credentials")
                self.assertEqual(kw["data"]["scope"], "read")
                self.assertNotIn("Authorization", kw["headers"])
                return Resp({"access_token": f"T{state['tokens']}", "expires_in": 3600})
            if state["first_get"]:
                state["first_get"] = False
                return Resp({"error": "expired"}, 401)
            return Resp(body([{"id": "a"}]))
        fake = Fake(fn)
        with mock.patch.object(sa.requests, "request", fake):
            cl = sa.Client(sa.cfg())
            cl.fetch(sa.cfg()["datasets"]["alerts"], None, limit=1)
            cl.fetch(sa.cfg()["datasets"]["incidents"], None, limit=1)
        gets = [c for c in fake.calls if c["method"] == "GET"]
        self.assertEqual(state["tokens"], 2)                      # first token, then one refresh after the 401
        self.assertEqual(gets[-1]["headers"]["Authorization"], "Bearer T2")
        self.assertEqual(len(gets), 3)                            # 401, retry, second dataset (token reused)

    def test_missing_credentials_is_an_error(self):
        self.configure(auth="bearer", token="")
        with self.assertRaises(sa.SeceonError):
            sa.Client(sa.cfg())

    def test_403_is_permission_error_and_404_names_the_path(self):
        for status, exc in ((403, PermissionError), (404, LookupError)):
            with mock.patch.object(sa.requests, "request", Fake(lambda m, u, p, kw, s=status: Resp({"e": 1}, s))):
                with self.assertRaises(exc):
                    sa.Client(sa.cfg()).fetch(sa.cfg()["datasets"]["alerts"], None)

    def test_retries_on_429_and_5xx(self):
        seq = [Resp({}, 429, {"Retry-After": "1"}), Resp({}, 503), Resp(body([{"id": "a"}]))]
        fake = Fake(lambda m, u, p, kw: seq.pop(0))
        with mock.patch.object(sa.requests, "request", fake):
            items, _, _ = sa.Client(sa.cfg()).fetch(sa.cfg()["datasets"]["alerts"], None, limit=1)
        self.assertEqual(len(items), 1)
        self.assertEqual(len(fake.calls), 3)

    def test_verify_and_ca_path(self):
        ca = Path(_TMP) / "ca.pem"
        ca.write_text("x")
        self.configure(ca_path=str(ca))
        self.assertEqual(self._one_call().calls[0]["verify"], str(ca))
        self.configure(verify_ssl="0")
        self.assertIs(self._one_call().calls[0]["verify"], False)


class Paging(SeceonCase):
    def test_page_numbers_until_a_short_page(self):
        pages = {1: [{"id": 1}, {"id": 2}], 2: [{"id": 3}, {"id": 4}], 3: [{"id": 5}]}
        fake = Fake(lambda m, u, p, kw: Resp(body(pages[p["page"]])))
        with mock.patch.object(sa.requests, "request", fake):
            items, n, trunc = sa.Client(sa.cfg()).fetch(sa.cfg()["datasets"]["alerts"], None)
        self.assertEqual([x["id"] for x in items], [1, 2, 3, 4, 5])
        self.assertEqual((n, trunc), (3, False))
        self.assertEqual(fake.calls[0]["params"]["limit"], 2)

    def test_offset_style_stops_at_total(self):
        self.configure(page_style="offset")
        data = [{"id": i} for i in range(4)]
        fake = Fake(lambda m, u, p, kw: Resp({"results": data[p["offset"]:p["offset"] + p["limit"]], "total": 4}))
        with mock.patch.object(sa.requests, "request", fake):
            items, n, _ = sa.Client(sa.cfg()).fetch(sa.cfg()["datasets"]["alerts"], None)
        self.assertEqual(len(items), 4)
        self.assertEqual(n, 2)                                    # total reached: no third request

    def test_cursor_style_and_foreign_next_link_not_followed(self):
        self.configure(page_style="cursor")

        def fn(m, u, p, kw):
            if u.startswith("https://evil.example"):
                raise AssertionError("must not follow a next link to another host")
            if "cursor" not in p and "page=2" not in u:
                return Resp({"items": [{"id": 1}, {"id": 2}], "meta": {"next_cursor": "c2"}})
            if p.get("cursor") == "c2":
                return Resp({"items": [{"id": 3}, {"id": 4}], "links": {"next": BASE + "/api/v1/alerts?page=2"}})
            return Resp({"items": [{"id": 5}, {"id": 6}], "next": "https://evil.example/x"})
        fake = Fake(fn)
        with mock.patch.object(sa.requests, "request", fake):
            items, n, _ = sa.Client(sa.cfg()).fetch(sa.cfg()["datasets"]["alerts"], None)
        self.assertEqual([x["id"] for x in items], [1, 2, 3, 4, 5, 6])
        self.assertEqual(n, 3)

    def test_page_limit_marks_truncated(self):
        self.configure(max_pages="2")
        fake = Fake(lambda m, u, p, kw: Resp(body([{"id": 1}, {"id": 2}])))
        with mock.patch.object(sa.requests, "request", fake):
            _, n, trunc = sa.Client(sa.cfg()).fetch(sa.cfg()["datasets"]["alerts"], None)
        self.assertEqual((n, trunc), (2, True))

    def test_list_path_and_auto_detection(self):
        self.assertEqual(sa.extract_list({"response": {"payload": [{"a": 1}]}}, "response.payload"), [{"a": 1}])
        self.assertEqual(sa.extract_list({"data": {"items": [{"a": 2}]}}), [{"a": 2}])
        self.assertEqual(sa.extract_list([{"a": 3}, "junk"]), [{"a": 3}])
        self.assertEqual(sa.extract_list({"Alerts": [{"a": 4}]}), [{"a": 4}])


class IncrementalAndDedupe(SeceonCase):
    def test_incremental_since_and_dedupe_with_webhook(self):
        sa._put({"seceon_webhook_token": "hook"})
        db.set_settings({"seceon_webhook_token": "hook"})
        r = self.client().post("/api/seceon/webhook", headers={"X-Webhook-Token": "hook"},
                               json={"alert_id": "A-1", "time": "2026-12-20 10:00:00", "severity": "high", "alert_name": "C2 beacon",
                                     "src_ip": "10.1.1.5", "dst_ip": "203.0.113.9", "status": "Open"})
        self.assertEqual(r.json()["received"], 1)
        self.assertTrue(sa.state().get("webhook_at"))
        self.configure(datasets=json.dumps({k: {"enabled": k == "alerts"} for k in sa.ORDER}), since_format="epoch_ms", page_size="50")
        seen = []

        def fn(m, u, p, kw):
            seen.append(dict(p))
            return Resp({"alerts": [{"alertUUID": "A-1", "detectedAt": 1797760800000, "severityName": "Critical", "ruleName": "C2 beacon",
                                     "sourceAddress": "10.1.1.5", "destinationAddress": "203.0.113.9", "alertStatus": "Closed"},
                                    {"alertUUID": "A-2", "detectedAt": "2026-12-21T08:00:00Z", "severityName": "low", "ruleName": "Port scan",
                                     "sourceAddress": "10.1.1.6"}]})
        with mock.patch.object(sa.requests, "request", Fake(fn)):
            self.assertTrue(sa.run_sync(trigger="test", wait=True))
            first = sa.state()["alerts_since"]
            self.assertTrue(sa.run_sync(trigger="test", wait=True))
        lookback = int(seen[0]["start_time"]) / 1000
        self.assertAlmostEqual(lookback, (datetime.now(timezone.utc) - timedelta(days=7)).timestamp(), delta=120)
        want = datetime.strptime(first, ISO).replace(tzinfo=timezone.utc) - timedelta(minutes=5)
        self.assertEqual(int(seen[1]["start_time"]), int(want.timestamp() * 1000))   # second pull: since the first one (5 min overlap)
        with db.get_conn() as c:
            rows = db.rows(c, "SELECT id, severity, status, source, created_at FROM ndr_alerts ORDER BY id")
        self.assertEqual([r["id"] for r in rows], ["seceon:A-1", "seceon:A-2"])   # webhook + API copy of A-1 = one row
        a1 = rows[0]
        self.assertEqual((a1["severity"], a1["status"], a1["source"]), ("Critical", "Closed", "webhook"))
        self.assertEqual(a1["created_at"], "2026-12-20T10:00:00Z")                  # epoch ms parsed
        self.assertTrue(sa.state()["sync_ok"])

    def test_one_dataset_failing_does_not_stop_the_others(self):
        def fn(m, u, p, kw):
            if "/incidents" in u:
                return Resp({"e": 1}, 404)
            return Resp(body([]))
        with mock.patch.object(sa.requests, "request", Fake(fn)):
            sa.run_sync(trigger="test", wait=True)
        st = {s["key"]: s["status"] for s in sa.STATUS["steps"]}
        self.assertEqual(st["incidents"], "error")
        self.assertEqual(st["collectors"], "done")
        self.assertFalse(sa.state()["sync_ok"])

    def test_unreachable_skips_the_rest(self):
        def fn(m, u, p, kw):
            raise sa.requests.ConnectionError("refused")
        fake = Fake(fn)
        with mock.patch.object(sa.requests, "request", fake):
            sa.run_sync(trigger="test", wait=True)
        st = {s["key"]: s["status"] for s in sa.STATUS["steps"]}
        self.assertEqual(st["alerts"], "error")
        self.assertEqual(st["flows"], "skipped")
        self.assertEqual(len(fake.calls), 4)                     # one request + 3 retries, nothing for the other datasets


class Aliases(SeceonCase):
    def test_incident_aliases_and_assets(self):
        with db.get_conn() as c:
            sa.store_incidents(c, [{"caseId": "C-7", "headline": "Exfil", "priority": 8, "stage": "Investigating", "assignee": {"name": "Wei"},
                                    "killChainPhase": "Exfiltration", "mitreId": "T1048", "openedAt": 1797760800,
                                    "relatedAlerts": [{"alertId": "A-1"}, "A-2"], "affectedHosts": [{"ip": "10.1.1.5"}, {"hostname": "db01"}]}])
            r = db.one(c, "SELECT * FROM seceon_incidents")
            assets = [x[0] for x in c.execute("SELECT ip FROM seceon_incident_assets")]
        self.assertEqual((r["id"], r["title"], r["severity"], r["status"], r["owner"]), ("C-7", "Exfil", "High", "Investigating", "Wei"))
        self.assertEqual((r["tactic"], r["technique"], r["created_at"]), ("Exfiltration", "T1048", "2026-12-20T10:00:00Z"))
        self.assertEqual(json.loads(r["alert_ids"]), ["A-1", "A-2"])
        self.assertEqual(r["alert_count"], 2)
        self.assertEqual(assets, ["10.1.1.5"])
        self.assertEqual(json.loads(r["hosts"]), ["db01"])

    def test_asset_indicator_flow_collector_aliases(self):
        with db.get_conn() as c:
            sa.store_assets(c, [{"entity": {"IPAddress": "010.001.001.005", "FQDN": "web01.corp.example"}, "MACAddress": "AA-BB-CC-00-11-22",
                                 "assetType": "Server", "riskRating": "82", "discoveredAt": "2026-11-01", "lastActivity": "2026-12-28 09:00"}])
            sa.store_indicators(c, [{"observable": "198.51.100.7", "kind": "IPv4", "malwareFamily": "Emotet", "hitCount": "12",
                                     "seenBy": ["10.1.1.5", "not-an-ip"]}, {"ioc": "d41d8cd98f00b204e9800998ecf8427e"}])
            sa.store_flows(c, [{"clientIp": "10.1.1.5", "remoteIp": "203.0.113.9", "txBytes": "1,000", "rxBytes": 500, "dstPort": 443,
                                "app": "HTTPS"}, {"src": "203.0.113.9", "dst": "10.1.1.6", "totalBytes": 10}], known={"10.1.1.6"})
            sa.store_collectors(c, [{"sensorName": "COLL-1", "health": "Disconnected", "eventsPerSecond": "0", "lastHeartbeat": 1797760800000}])
            a = db.one(c, "SELECT * FROM seceon_assets")
            iocs = {r["key"]: r for r in db.rows(c, "SELECT * FROM seceon_indicators")}
            hits = db.rows(c, "SELECT * FROM seceon_indicator_hits")
            flows = db.rows(c, "SELECT * FROM seceon_flows ORDER BY bytes DESC")
            col = db.one(c, "SELECT * FROM seceon_collectors")
        self.assertEqual((a["key"], a["hostname"], a["hostname_norm"], a["mac"]), ("10.1.1.5", "web01.corp.example", "web01", "aa:bb:cc:00:11:22"))
        self.assertEqual((a["device_type"], a["risk_score"], a["last_seen"], a["internal"]), ("Server", 82.0, "2026-12-28T09:00:00Z", 1))
        self.assertIn("ip:198.51.100.7", iocs)
        self.assertEqual(iocs["ip:198.51.100.7"]["threat_type"], "Emotet")
        self.assertEqual(iocs["ip:198.51.100.7"]["hits"], 12)
        self.assertIn("hash:d41d8cd98f00b204e9800998ecf8427e", iocs)
        self.assertEqual([h["ip"] for h in hits], ["10.1.1.5"])
        self.assertEqual((flows[0]["direction"], flows[0]["bytes"], flows[0]["ports"], flows[0]["protocol"]), ("outbound", 1500, "443", "HTTPS"))
        self.assertEqual(flows[1]["direction"], "inbound")
        self.assertEqual((col["name"], col["status"], col["last_data"]), ("COLL-1", "Disconnected", "2026-12-20T10:00:00Z"))
        self.assertEqual(sa.collector_health(col), "down")

    def test_assets_keep_earliest_first_seen_and_latest_last_seen(self):
        with db.get_conn() as c:
            sa.store_assets(c, [{"ip": "10.2.2.2", "firstSeen": "2026-12-01", "lastSeen": "2026-12-20"}])
            sa.store_assets(c, [{"ip": "10.2.2.2", "firstSeen": "2026-12-10", "lastSeen": "2026-12-15", "os": "RHEL 9"}])
            a = db.one(c, "SELECT first_seen, last_seen, os FROM seceon_assets")
        self.assertEqual((a["first_seen"][:10], a["last_seen"][:10], a["os"]), ("2026-12-01", "2026-12-20", "RHEL 9"))


class Gaps(SeceonCase):
    def setUp(self):
        super().setUp()
        recent, old = sa.iso(sa.now() - timedelta(hours=2)), sa.iso(sa.now() - timedelta(days=20))
        with db.get_conn() as c:
            c.executemany("""INSERT INTO asset_registry(asset_key, ip, ip_num, name, lobs, in_inventory, in_edr, edr_status, cs_hostname)
                             VALUES (?,?,?,?,?,?,?,?,?)""",
                          [("10.5.0.1", "10.5.0.1", 1, "APP-01", "Payments", 1, 1, "Online", "app-01"),
                           ("10.5.0.2", "10.5.0.2", 2, "DB-02", "Payments", 1, 0, "Not Installed", ""),
                           ("10.5.0.3", "10.5.0.3", 3, "WEB-03", "Retail", 1, 1, "Online", "web-03"),
                           ("10.5.0.4", "10.5.0.4", 4, "", "", 0, 1, "Online", "edr-only-04")])
            sa.store_assets(c, [{"ip": "10.5.0.1", "lastSeen": recent}, {"ip": "10.5.0.2", "lastSeen": recent},
                                {"ip": "10.5.0.3", "lastSeen": old}, {"ip": "10.9.9.9", "hostname": "rogue", "lastSeen": recent},
                                {"hostname": "EDR-ONLY-04.corp", "lastSeen": recent}, {"ip": "203.0.113.50", "lastSeen": recent}])
            seceon._store(c, [seceon._row({"alert_id": "x1", "created_at": recent, "severity": "high", "name": "C2", "src_ip": "10.5.0.1",
                                           "dst_ip": "203.0.113.50"}, db.now_iso(), "api"),
                              seceon._row({"alert_id": "x2", "created_at": recent, "severity": "low", "name": "Scan", "src_ip": "10.9.9.9",
                                           "dst_ip": "10.5.0.3"}, db.now_iso(), "api")])
            sa.rematch(c)

    def test_matching_and_gap_filters(self):
        cl = self.client()
        rows = {r["key"]: r for r in cl.get("/api/seceon/nedr/assets", params={"size": 50}).json()["rows"]}
        self.assertEqual(rows["10.5.0.1"]["matched_by"], "ip")
        self.assertEqual(rows["host:edr-only-04"]["matched_by"], "hostname")
        self.assertEqual(rows["host:edr-only-04"]["in_edr"], 1)
        nii = {r["key"] for r in cl.get("/api/seceon/nedr/assets", params={"gap": "not_in_inventory"}).json()["rows"]}
        self.assertEqual(nii, {"10.9.9.9", "host:edr-only-04"})       # the public peer is not an inventory gap
        noedr = {r["key"] for r in cl.get("/api/seceon/nedr/assets", params={"gap": "no_edr"}).json()["rows"]}
        self.assertEqual(noedr, {"10.5.0.2", "10.9.9.9"})
        unseen = cl.get("/api/seceon/nedr/assets", params={"gap": "inventory_not_seen", "unseen_days": 7}).json()
        self.assertEqual([r["ip"] for r in unseen["rows"]], ["10.5.0.3"])
        self.assertTrue(unseen["rows"][0]["nedr_last_seen"])
        g = sa.gap_counts(sqlite_conn := db.connect(), 7)
        sqlite_conn.close()
        self.assertEqual((g["not_in_inventory"], g["no_edr"], g["inventory_not_seen"]), (2, 2, 1))

    def test_alerts_per_lob_and_summary(self):
        with db.get_conn() as c:
            lobs = {r["lob"]: r["n"] for r in sa.alerts_by_lob(c, sa.iso(sa.now() - timedelta(days=1)))}
        self.assertEqual(lobs, {"Payments": 1, "Retail": 1})
        s = self.client().get("/api/seceon/summary").json()
        self.assertEqual(s["gaps"]["inventory_not_seen"], 1)
        self.assertEqual(s["alerts"]["by_severity"]["24h"], {"High": 1, "Low": 1})
        self.assertEqual({r["ip"] for r in s["top_assets"]}, {"10.5.0.1", "10.5.0.3"})

    def test_rematch_after_registry_rebuild(self):
        with db.get_conn() as c:
            c.execute("INSERT INTO asset_registry(asset_key, ip, ip_num, name, lobs, in_inventory, in_edr, edr_status) VALUES "
                      "('10.9.9.9','10.9.9.9',9,'ROGUE','Retail',1,0,'Not Installed')")
        rows = {r["key"]: r for r in self.client().get("/api/seceon/nedr/assets").json()["rows"]}
        self.assertEqual(rows["10.9.9.9"]["in_inventory"], 1)

    def test_asset_ndr_keeps_shape_and_adds_context(self):
        with db.get_conn() as c:
            sa.store_incidents(c, [{"id": "I1", "title": "t", "assets": ["10.5.0.1"]}])
            sa.store_indicators(c, [{"indicator": "203.0.113.50", "internalIps": ["10.5.0.1"]}])
        today = sa.now().strftime("%Y-%m-%d")
        r = self.client().get("/api/asset/ndr", params={"ips": "10.5.0.1", "from": today, "to": today}).json()
        for k in ("rows", "counts", "from", "to", "configured"):
            self.assertIn(k, r)
        self.assertEqual([x["id"] for x in r["rows"]], ["seceon:x1"])
        self.assertEqual(r["rows"][0]["direction"], "attacker")
        self.assertEqual([x["id"] for x in r["incidents"]], ["I1"])
        self.assertEqual([x["value"] for x in r["indicators"]], ["203.0.113.50"])
        self.assertEqual(r["nedr"][0]["ip"], "10.5.0.1")
        yday = (sa.now() - timedelta(days=1)).strftime("%Y-%m-%d")
        r2 = self.client().get("/api/asset/ndr", params={"ips": "10.5.0.1", "from": yday, "to": yday}).json()
        self.assertEqual(r2["rows"], [])                                  # the "to" day is inclusive, the next day is not


class ConfigApi(SeceonCase):
    def test_secrets_never_returned_and_validation(self):
        cl = self.client()
        r = cl.put("/api/seceon/config", json={"auth": "oauth", "client_secret": "S3", "oauth_url": "https://idp.example.test/t",
                                               "client_id": "cid", "datasets": {"flows": {"enabled": False, "path": "/x/top"}}}).json()
        self.assertTrue(r["client_secret_set"])
        self.assertNotIn("S3", json.dumps(r))
        flows = next(d for d in r["datasets"] if d["key"] == "flows")
        self.assertEqual((flows["enabled"], flows["path"]), (False, "/x/top"))
        self.assertEqual(cl.put("/api/seceon/config", json={"auth": "kerberos"}).status_code, 400)
        self.assertEqual(cl.put("/api/seceon/config", json={"url": "file:///etc"}).status_code, 400)
        self.assertEqual(cl.put("/api/seceon/config", json={"ca_path": "/nope/ca.pem"}).status_code, 400)
        self.assertEqual(cl.put("/api/seceon/config", json={"datasets": {"alerts": {"path": "https://other.example/x"}}}).status_code, 400)
        r = cl.put("/api/seceon/config", json={"clear": ["client_secret"]}).json()
        self.assertFalse(r["client_secret_set"])

    def test_test_endpoint_reports_each_dataset_and_hub_status(self):
        def fn(m, u, p, kw):
            return Resp({"e": 1}, 404) if "/collectors" in u else Resp(body([{"alertId": "a", "severity": "high"}]))
        with mock.patch.object(sa.requests, "request", Fake(fn)):
            r = self.client().post("/api/seceon/test", json={}).json()
        self.assertTrue(r["ok"])
        checks = {c["dataset"]: c for c in r["checks"]}
        self.assertFalse(checks["collectors"]["ok"])
        self.assertIn("alertid", checks["alerts"]["fields"])
        hub = sa.hub_status(demo=False)
        self.assertTrue(hub["connected"])
        self.assertTrue(hub["api_configured"])


if __name__ == "__main__":
    unittest.main()
