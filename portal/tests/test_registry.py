"""The module registry (portal/registry.py): SC_MODULES_FILE loading and validation, the built-in default, and a 4th
module ("hello", as in examples/hello-module) going through catalog, grant, go/redirect ticket and revoke push."""
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from portal import app as portal_app
from portal import registry
from portal import store as portal_store
from portal import ticket

PW = "correct-horse-battery"
SECRETS = {"PORTAL_EASM_SECRET": "e" * 64, "PORTAL_VULN_SECRET": "v" * 64, "PORTAL_EDR_SECRET": "d" * 64,
           "PORTAL_HELLO_SECRET": "h" * 64}
HELLO_JSON = Path(__file__).resolve().parents[2] / "examples" / "hello-module" / "module" / "module.json"

HELLO = {"id": "hello", "name": "Hello module", "short": "Hello", "blurb": "Example module.", "icon": "wave",
         "color": ["#8b5cf6", "#5b21b6"], "order": 90, "env_prefix": "HELLO", "base_path": "/hello",
         "roles": [{"id": "viewer", "label": "Viewer — sees the hello page"}, {"id": "admin", "label": "Admin — all"}],
         "org_roles": [], "sso": {"redeem": "/api/auth/portal", "revoke": "/api/auth/portal/revoke"},
         "url": "https://vm2:8443/hello", "internal_url": "http://vm2:8443/hello",
         "service": "aether-hello", "sync": {"supported": False}}          # unknown keys (service, sync) are ignored


def _quiet(_msg):
    pass


class _TmpDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sc-registry-test-")
        self.logs = []

    def tearDown(self):
        portal_store.load_modules(os.path.join(self.tmp, "missing.json"), logger=_quiet)   # back to the built-ins
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, entries, name="modules.json"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(entries if isinstance(entries, str) else json.dumps(entries))
        return path


class RegistryLoadTests(_TmpDir):
    def test_missing_file_gives_the_builtins_exactly_as_before(self):
        mods, source = registry.load(os.path.join(self.tmp, "nope.json"), logger=self.logs.append)
        self.assertEqual(source, "built-in")
        self.assertEqual([m["id"] for m in mods], ["easm", "vuln", "edr"])
        by = {m["id"]: m for m in mods}
        self.assertEqual((by["easm"]["redeem"], by["easm"]["revoke"], by["easm"]["path"], by["easm"]["port"], by["easm"]["env"]),
                         ("/api/easm/auth/portal", "/api/easm/auth/portal/revoke", "/easm", 8770, "EASM"))
        self.assertEqual((by["vuln"]["redeem"], by["vuln"]["port"], by["vuln"]["org_roles"]), ("/api/auth/portal", 8080, ("oem", "msp")))
        self.assertEqual(by["vuln"]["roles"], ("none", "viewer", "analyst", "admin", "oem", "msp"))
        self.assertEqual((by["edr"]["name"], by["edr"]["port"], by["edr"]["icon"], by["edr"]["color"]),
                         ("Aether Prism", 8765, "cpu", ("#22b8a0", "#0b6e66")))
        self.assertEqual(by["vuln"]["role_labels"]["analyst"], "Analyst — triage and work findings")
        self.assertEqual(by["vuln"]["role_short"]["oem"], "OEM")
        self.assertEqual((by["easm"]["url"], by["easm"]["internal_url"]), ("", ""))
        self.assertEqual(self.logs, [])

    def test_default_path_and_env(self):
        with mock.patch.dict(os.environ, {"SC_MODULES_FILE": ""}):
            self.assertEqual(registry.modules_file(), "/etc/aether/modules.json")
        path = self.write([HELLO])
        with mock.patch.dict(os.environ, {"SC_MODULES_FILE": path}):
            mods, source = registry.load(logger=self.logs.append)
        self.assertEqual((source, [m["id"] for m in mods]), (path, ["hello"]))

    def test_hello_example_module_json_is_valid(self):
        m = registry.validate(json.loads(HELLO_JSON.read_text()))
        self.assertEqual((m["id"], m["env"], m["path"], m["roles"], m["port"]), ("hello", "HELLO", "/hello", ("none", "viewer", "admin"), 8790))

    def test_file_is_the_whole_list_sorted_and_builtins_inherit(self):
        path = self.write([HELLO, {"id": "edr", "url": "https://vm2:8443/edr", "internal_url": "http://vm2:8443/edr"},
                           {"id": "easm", "order": 5}])
        mods, _ = registry.load(path, logger=self.logs.append)
        self.assertEqual([m["id"] for m in mods], ["easm", "edr", "hello"])     # vuln is not offered
        edr = [m for m in mods if m["id"] == "edr"][0]
        self.assertEqual((edr["name"], edr["redeem"], edr["url"], edr["internal_url"]),
                         ("Aether Prism", "/api/auth/portal", "https://vm2:8443/edr", "http://vm2:8443/edr"))

    def test_bad_entries_are_skipped_with_a_reason(self):
        def h(**kw):
            e = json.loads(json.dumps(HELLO))
            for k, v in kw.items():
                if v is None:
                    e.pop(k, None)
                else:
                    e[k] = v
            return e
        bad = {
            "id": h(id="Hello"), "id2": h(id="h"), "id3": h(id="a" * 17), "reserved": h(id="portal", env_prefix="PX"),
            "env": h(env_prefix="hello"), "env2": h(env_prefix=None), "name": h(name=""), "name2": h(name="<b>x</b>"),
            "name3": h(name="a\nb"), "blurb": h(blurb="x" * 301), "icon": h(icon="../x"), "color": h(color=["red", "#000000"]),
            "color2": h(color=["#000000"]), "order": h(order="1"), "order2": h(order=True),
            "roles": h(roles=[]), "roles2": h(roles=[{"id": "Admin", "label": "x"}]), "roles3": h(roles=[{"id": "none"}]),
            "roles4": h(roles=[{"id": "viewer", "label": "a"}, {"id": "viewer", "label": "b"}]),
            "label": h(roles=[{"id": "viewer", "label": "<script>"}]), "org": h(org_roles=["owner"]),
            "org2": h(org_roles=["viewer", "admin"]),
            "sso": h(sso={"redeem": "/api/../x", "revoke": "/r"}), "sso2": h(sso={"redeem": "api/x", "revoke": "/r"}),
            "sso3": h(sso={"redeem": "/a b", "revoke": "/r"}), "sso4": h(sso={"redeem": "//evil.com/x", "revoke": "/r"}),
            "sso5": h(sso={"redeem": "/x?y=1", "revoke": "/r"}), "sso6": h(sso=None), "sso7": h(sso={"redeem": "/x%2f", "revoke": "/r"}),
            "base": h(base_path="/api"), "base2": h(base_path="/fonts/x"), "base3": h(base_path="hello"),
            "url": h(url="ftp://vm/x"), "url2": h(url="javascript:alert(1)"), "url3": h(url="//evil.com"),
            "url4": h(url="https://u:p@vm/x"), "url5": h(url="https://vm/x?y"), "url6": h(url="https://vm/a/../b"),
            "internal": h(internal_url="/hello"), "internal2": h(internal_url="gopher://x"),
            "port": h(port=0), "port2": h(port="8790"), "notdict": "hello",
        }
        for why, entry in bad.items():
            with self.assertRaises(ValueError, msg=why):
                registry.validate(entry)
        mods, problems = registry.from_entries(list(bad.values()) + [HELLO], "test")
        self.assertEqual([m["id"] for m in mods], ["hello"])
        self.assertEqual(len(problems), len(bad))
        self.assertTrue(all("skipped" in p for p in problems))

    def test_duplicates_refused(self):
        twin = dict(HELLO, env_prefix="HELLO2", base_path="/hello2")
        same_env = dict(HELLO, id="hallo", base_path="/hallo")
        same_path = dict(HELLO, id="hallo", env_prefix="HALLO")
        mods, problems = registry.from_entries([HELLO, twin, same_env, same_path], "test")
        self.assertEqual([m["id"] for m in mods], ["hello"])
        self.assertEqual(len(problems), 3)
        self.assertIn("duplicate id", problems[0])
        self.assertIn("env_prefix", problems[1])
        self.assertIn("base_path", problems[2])

    def test_unusable_files_fall_back_to_builtins(self):
        for content in ("{not json", json.dumps({"id": "hello"}), json.dumps([{"id": "Bad"}]), json.dumps([])):
            logs = []
            mods, source = registry.load(self.write(content), logger=logs.append)
            self.assertEqual((source, [m["id"] for m in mods]), ("built-in", ["easm", "vuln", "edr"]), content)
            self.assertTrue(logs, content)


class FourthModuleTests(_TmpDir):
    """A registry file with the built-in three plus "hello": the portal offers, grants, opens and revokes it."""

    def setUp(self):
        super().setUp()
        path = self.write([{"id": "easm"}, {"id": "vuln"}, {"id": "edr"}, HELLO])
        env = {"PORTAL_ADMIN_USER": "root", "PORTAL_ADMIN_PASSWORD": PW, "PORTAL_TRUST_PROXY": "0",
               "PORTAL_COOKIE_SECURE": "auto", "PORTAL_GATEWAY": "", "SC_MODULES_FILE": path,
               **SECRETS, **{f"PORTAL_{m}_{k}": "" for m in ("EASM", "VULN", "EDR", "HELLO") for k in ("URL", "INTERNAL_URL")}}
        self._env = mock.patch.dict(os.environ, env)
        self._env.start()
        self.assertEqual(portal_store.load_modules(logger=self.logs.append), ["easm", "vuln", "edr", "hello"])
        self.app = portal_app.create_app(os.path.join(self.tmp, f"p-{time.time_ns()}.db"), out=io.StringIO())
        self.store = self.app.state.store
        from fastapi.testclient import TestClient
        self.TestClient = TestClient

    def tearDown(self):
        self.store.close()
        self._env.stop()
        super().tearDown()

    def login(self, username="root"):
        c = self.TestClient(self.app)
        r = c.post("/api/portal/login", json={"username": username, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        c.headers["X-CSRF-Token"] = c.cookies.get(portal_app.CSRF_COOKIE)
        return c

    def test_catalog_and_health_list_it(self):
        c = self.login()
        me = c.get("/api/portal/me").json()
        cat = me["catalog"]
        self.assertEqual(cat["modules"], ["easm", "vuln", "edr", "hello"])
        h = cat["projects"]["hello"]
        self.assertEqual((h["name"], h["short"], h["icon"], h["color"], h["order"], h["roles"], h["default_role"], h["configured"]),
                         ("Hello module", "Hello", "wave", ["#8b5cf6", "#5b21b6"], 90, ["none", "viewer", "admin"], "viewer", True))
        self.assertEqual(h["role_labels"]["viewer"], "Viewer — sees the hello page")
        self.assertEqual(h["role_short"]["admin"], "Admin")
        self.assertEqual(cat["projects"]["edr"]["color"], ["#22b8a0", "#0b6e66"])      # built-in look kept
        self.assertEqual([a["id"] for a in me["apps"]], ["easm", "vuln", "edr", "hello"])   # bootstrap admin: admin everywhere
        self.assertEqual(me["roles"]["hello"]["role"], "admin")
        j = c.get("/api/portal/health").json()
        self.assertEqual(j["configured"], ["easm", "vuln", "edr", "hello"])
        self.assertEqual(j["registry"], "file")
        self.assertNotIn("h" * 64, json.dumps(j))
        self.assertNotIn("vm2", json.dumps(j))
        self.assertIn("hello", c.get("/api/portal/users").json()["projects"])

    def test_existing_user_starts_with_none_and_admin_grants_it(self):
        uid = self.store.create_user("vic", PW, roles={"easm": "viewer"}, must_change=False)
        self.assertEqual(self.store.roles_of(uid)["hello"], {"role": "none", "org": None})
        v = self.login("vic")
        self.assertEqual([a["id"] for a in v.get("/api/portal/me").json()["apps"]], ["easm"])
        self.assertEqual(v.get("/api/portal/go/hello", follow_redirects=False).status_code, 403)
        c = self.login()
        for bad in ({"hello": "analyst"}, {"hello": {"role": "oem", "org": "x"}}, {"ghost": "viewer"}):
            self.assertEqual(c.put(f"/api/portal/users/{uid}", json={"roles": bad}).status_code, 400, bad)
        r = c.put(f"/api/portal/users/{uid}", json={"roles": {"hello": {"enabled": True}}})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.store.roles_of(uid)["hello"]["role"], "viewer")
        # go/redirect: the browser goes to <url><sso.redeem>?ticket=... with an aud "hello" ticket
        r = v.get("/api/portal/go/hello", follow_redirects=False)
        self.assertEqual(r.status_code, 302, r.text)
        loc = urlsplit(r.headers["location"])
        self.assertEqual((loc.scheme, loc.netloc, loc.path), ("https", "vm2:8443", "/hello/api/auth/portal"))
        p = ticket.verify(parse_qs(loc.query)["ticket"][0], SECRETS["PORTAL_HELLO_SECRET"], aud="hello", typ="login")
        self.assertEqual((p["role"], p["sub"], p["username"]), ("viewer", str(uid), "vic"))
        with self.assertRaises(ticket.TicketError):
            ticket.verify(parse_qs(loc.query)["ticket"][0], SECRETS["PORTAL_EDR_SECRET"], aud="hello")
        # signed out: back to the portal with ?app=hello
        r = self.TestClient(self.app).get("/api/portal/go/hello", follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/?app=hello"))

    def test_env_url_wins_over_the_file(self):
        uid = self.store.create_user("vic", PW, roles={"hello": "admin"}, must_change=False)
        v = self.login("vic")
        with mock.patch.dict(os.environ, {"PORTAL_HELLO_URL": "https://other:9000/hello/"}):
            loc = urlsplit(v.get("/api/portal/go/hello", follow_redirects=False).headers["location"])
            self.assertEqual((loc.netloc, loc.path), ("other:9000", "/hello/api/auth/portal"))
            self.assertEqual(v.get("/api/portal/me").json()["apps"][0]["url"], "https://other:9000/hello")
        with mock.patch.dict(os.environ, {"PORTAL_HELLO_URL": "javascript:alert(1)"}):   # refused env value: the file's
            loc = urlsplit(v.get("/api/portal/go/hello", follow_redirects=False).headers["location"])
            self.assertEqual(loc.netloc, "vm2:8443")
        with mock.patch.dict(os.environ, {"PORTAL_HELLO_INTERNAL_URL": "http://10.0.0.12:8080/hello"}):
            self.assertEqual(portal_app.internal_url("hello"), "http://10.0.0.12:8080/hello")
        self.assertEqual(portal_app.internal_url("hello"), "http://vm2:8443/hello")
        self.assertEqual(uid, self.store.user_by_name("vic")["id"])

    def test_no_url_anywhere_uses_gateway_path_or_port(self):
        entry = dict(HELLO)
        entry.pop("url")
        portal_store.load_modules(self.write([entry], "m2.json"), logger=_quiet)
        req = mock.Mock(headers={"host": "vm:8700"}, url=mock.Mock(scheme="http", hostname="vm"))
        self.assertEqual(portal_app.app_url(req, "hello"), "/hello")                 # no port known: base path
        portal_store.load_modules(self.write([dict(entry, port=8790)], "m3.json"), logger=_quiet)
        self.assertEqual(portal_app.app_url(req, "hello"), "http://vm:8790")
        with mock.patch.dict(os.environ, {"PORTAL_GATEWAY": "1"}):
            self.assertEqual(portal_app.app_url(req, "hello"), "/hello")

    def test_revoke_push_targets_its_internal_url(self):
        calls = []

        class _Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def _open(req, timeout=None):
            calls.append((req.full_url, json.loads(req.data)["ticket"], req.get_method()))
            return _Resp()

        opener = mock.Mock()
        opener.open.side_effect = _open
        uid = self.store.create_user("vic", PW, roles={"hello": "viewer", "edr": "viewer"}, must_change=False)
        c = self.login()
        with mock.patch.object(portal_app, "_OPENER", opener):
            r = c.put(f"/api/portal/users/{uid}", json={"roles": {"hello": "none"}})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(calls), 1)
        url, tok, method = calls[0]
        self.assertEqual((url, method), ("http://vm2:8443/hello/api/auth/portal/revoke", "POST"))
        p = ticket.verify(tok, SECRETS["PORTAL_HELLO_SECRET"], aud="hello", typ="revoke")
        self.assertEqual((p["sub"], p["role"]), (str(uid), None))
        self.assertEqual(r.json()["revoke"][0]["project"], "hello")

    def test_rows_of_an_unregistered_module_are_kept_but_ignored(self):
        uid = self.store.create_user("vic", PW, roles={"hello": "admin"}, must_change=False)
        conn = self.store.conn()
        conn.execute("INSERT INTO project_roles(user_id, project, role) VALUES (?, 'ghost', 'admin')", (uid,))
        conn.commit()
        self.assertNotIn("ghost", self.store.roles_of(uid))
        self.assertIsNone(self.store.project_role(uid, "ghost"))
        # hello removed from the registry: its row stays, reads as nothing; put back: access is back
        portal_store.load_modules(self.write([{"id": "edr"}], "m4.json"), logger=_quiet)
        self.assertEqual(list(self.store.roles_of(uid)), ["edr"])
        self.assertEqual(self.store.modules_of(uid), [])
        self.assertEqual(self.TestClient(self.app).get("/api/portal/health").json()["configured"], ["edr"])
        portal_store.load_modules(logger=_quiet)
        self.assertEqual(self.store.modules_of(uid), ["hello"])
        self.assertEqual(self.store.one("SELECT COUNT(*) n FROM project_roles WHERE user_id=?", (uid,))["n"], 2)

    def test_ticket_audiences_follow_the_registry(self):
        self.assertIn("hello", ticket.audiences())
        portal_store.load_modules(os.path.join(self.tmp, "missing.json"), logger=_quiet)
        self.assertEqual(ticket.audiences(), ("easm", "edr", "vuln"))
        with self.assertRaises(ValueError):
            ticket.mint("x" * 64, typ="login", aud="hello", sub=1, username="a", role="viewer")

    def test_page_has_no_hard_coded_module_list(self):
        html = (Path(portal_app.PAGE_FILE)).read_text()
        for word in ("ROLE_HELP", "MOD_ICON", "MOD_NAME", ".ico.easm", "(easm|vuln|edr)", "Aether Prism"):
            self.assertFalse(word in html, word)
        r = self.TestClient(self.app).get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("script-src 'sha256-", r.headers["content-security-policy"])


if __name__ == "__main__":
    unittest.main()
