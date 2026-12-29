"""The console under a path prefix for the one-port gateway (easm/basepath.py, EASM_BASE_PATH, default "/easm"):
pages, assets, API, redirects, cookies, proxy headers, portal links and the laptop mirror / scanner URLs with a path.
Run:  python -m unittest easm.tests.test_base_path"""
import gzip
import hashlib
import json
import os
import re
import unittest
from unittest import mock

from easm import auth, basepath, db, mirror, portalsso, remote
from . import test_auth
from .test_auth import ApiAuthBase, PW

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")


def setUpModule():
    test_auth.setUpModule()


def tearDownModule():
    test_auth.tearDownModule()


def _refs(html):
    """Every same-origin URL an HTML page loads (src= / href=), in order."""
    return [u for u in re.findall(r'(?:src|href)="([^"#]+)"', html) if u.startswith("/") and not u.startswith("//")]


class BasePathUnitTests(unittest.TestCase):
    def test_default_and_normalised_values(self):
        for raw, want in ((None, "/easm"), ("", ""), ("/", ""), ("easm", "/easm"), ("/easm/", "/easm"),
                          ("/a/b", "/a/b"), ("/../x", "/easm"), ("/a b", "/easm"), ("//evil", "/easm"),
                          ("/x?y", "/easm")):
            env = {k: v for k, v in os.environ.items() if k != "EASM_BASE_PATH"}
            if raw is not None:
                env["EASM_BASE_PATH"] = raw
            with mock.patch.dict(os.environ, env, clear=True):
                self.assertEqual(basepath.base_path(), want, raw)

    def test_url_strip_and_public_addresses(self):
        with mock.patch.dict(os.environ, {"EASM_BASE_PATH": "/easm"}):
            self.assertEqual(basepath.url("/"), "/easm/")
            self.assertEqual(basepath.url("/api/easm/x"), "/easm/api/easm/x")
            self.assertEqual(basepath.strip("/easm/api/easm/x"), ("/api/easm/x", True))
            self.assertEqual(basepath.strip("/easm"), ("/", True))
            self.assertEqual(basepath.strip("/easmx/y"), ("/easmx/y", False))
            self.assertEqual(basepath.strip("/api/easm/x"), ("/api/easm/x", False))
            self.assertEqual(basepath.under_prefix("http://vm:8080"), "http://vm:8080/easm")
            self.assertEqual(basepath.under_prefix("http://vm:8080/"), "http://vm:8080/easm")
            self.assertEqual(basepath.under_prefix("https://easm.corp/custom"), "https://easm.corp/custom")
            self.assertEqual(basepath.under_prefix("http://vm:8770", ""), "http://vm:8770")
            self.assertEqual(basepath.cookie_path(), "/easm")
        with mock.patch.dict(os.environ, {"EASM_BASE_PATH": ""}):
            self.assertEqual(basepath.url("/"), "/")
            self.assertEqual(basepath.cookie_path(), "/")

    def test_trusted_proxy_by_address_list(self):
        def req(peer):
            r = mock.MagicMock()
            r.client.host = peer
            r.headers = {"x-forwarded-host": "vm.example:8080, other", "x-forwarded-proto": "https",
                         "x-forwarded-for": "10.9.9.9"}
            return r
        cases = (("1", "203.0.113.5", True), ("0", "172.18.0.2", False), ("", "172.18.0.2", False),
                 ("172.16.0.0/12,10.0.0.0/8", "172.18.0.2", True), ("172.16.0.0/12", "203.0.113.5", False),
                 ("172.18.0.2", "172.18.0.2", True), ("garbage, 10.0.0.0/8", "10.1.2.3", True),
                 ("10.0.0.0/8", "testclient", False))
        for setting, peer, trusted in cases:
            with mock.patch.dict(os.environ, {"EASM_TRUST_PROXY": setting}):
                self.assertEqual(auth.trusted_proxy(req(peer)), trusted, (setting, peer))
                self.assertEqual(auth.forwarded(req(peer), "host"), "vm.example:8080" if trusted else "")
                self.assertEqual(auth.client_ip(req(peer)), "10.9.9.9" if trusted else peer)

    def test_portal_url_may_be_a_path_on_this_origin(self):
        for raw, url, link in (("/", "/", "/?app=easm"), ("/portal", "/portal", "/portal?app=easm"),
                               ("/?x=1", "/?x=1", "/?x=1&app=easm"), ("/?app=easm", "/?app=easm", "/?app=easm"),
                               ("http://vm:8700/", "http://vm:8700/", "http://vm:8700/"),
                               ("//evil.test/", "", ""), ("/\\evil", "", ""), ("javascript:x", "", ""), ("", "", "")):
            with mock.patch.dict(os.environ, {"PORTAL_URL": raw}):
                self.assertEqual(portalsso.portal_url(), url, raw)
                self.assertEqual(portalsso.portal_link(), link, raw)


class PrefixBase(ApiAuthBase):
    BASE = "/easm"

    def setUp(self):
        super().setUp()
        self._benv = mock.patch.dict(os.environ, {"EASM_BASE_PATH": self.BASE, "EASM_TRUST_PROXY": "0",
                                                  "EASM_PUBLIC_URL": "", "PORTAL_URL": ""})
        self._benv.start()
        self.addCleanup(self._benv.stop)

    def login_at(self, prefix, username="alice"):
        c = self.client()
        r = c.post(prefix + "/api/easm/auth/login", json={"username": username, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        c.headers["X-CSRF-Token"] = c.cookies.get(auth.CSRF_COOKIE)
        return c, r

    def cookie_paths(self, r):
        return {(h.split("=", 1)[0], (re.search(r"(?i)path=([^;]+)", h) or [None, None])[1], "max-age=0" in h.lower())
                for h in r.headers.get_list("set-cookie")}


class PageAndAssetTests(PrefixBase):
    def test_root_and_bare_prefix_redirect_under_the_prefix(self):
        c = self.client()
        for path, want in (("/", "/easm/"), ("/easm", "/easm/"), ("/?sso_error=x", "/easm/?sso_error=x")):
            r = c.get(path, follow_redirects=False)
            self.assertEqual(r.status_code, 302, path)
            self.assertEqual(r.headers["location"], want)
        self.assertEqual(c.head("/", follow_redirects=False).status_code, 302)

    def test_the_page_loads_every_asset_under_the_prefix(self):
        c = self.client()
        r = c.get("/easm/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/html", r.headers["content-type"])
        html = r.text
        self.assertIn('window.EASM_BASE = "/easm";', html)
        self.assertLess(html.index("window.EASM_BASE"), html.index("<script src="))   # set before any script runs
        refs = _refs(html)
        self.assertGreater(len(refs), 25)
        for u in refs:
            self.assertTrue(u.startswith("/easm/static/"), u)
            a = c.get(u)
            self.assertEqual(a.status_code, 200, u)
            self.assertNotIn("text/html", a.headers.get("content-type", ""), u)   # a real file, not the page shell
            self.assertEqual(a.content, c.get(u[len("/easm"):]).content, u)        # same file without the prefix
        # the fonts the stylesheet pulls in (relative url()s resolve under the prefix)
        css = c.get("/easm/static/vendor/fonts/fonts.css").text
        for f in set(re.findall(r"url\(([^)]+)\)", css)):
            self.assertEqual(c.get("/easm/static/vendor/fonts/" + f.strip("'\"")).status_code, 200, f)

    def test_spa_routes_and_missing_files(self):
        c = self.client()
        self.assertIn("window.EASM_BASE", c.get("/easm/some/deep/link").text)          # SPA fallback, prefixed
        self.assertEqual(c.get("/easm/static/nope.js").status_code, 404)
        self.assertEqual(c.get("/static/nope.js").status_code, 404)
        self.assertEqual(c.get("/easm/shots/nope.png").status_code, 401)                # screenshots need a session
        signed, _r = self.login_at("/easm")
        self.assertEqual(signed.get("/easm/shots/nope.png").status_code, 404)
        r = signed.get("/easm/api/easm/nope")
        self.assertEqual((r.status_code, r.json()["detail"]), (404, "Not found"))
        self.assertEqual(c.get("/easmfoo").status_code, 200)                             # not the prefix: page shell
        self.assertEqual(c.get("/easm/static/app.js").headers.get("cache-control"), "no-cache")

    def test_the_ui_builds_every_url_from_the_base(self):
        """No script asks for /api, /static or /shots without easmUrl(), and storage keys carry the easm: namespace."""
        for name in sorted(os.listdir(STATIC)):
            if not name.endswith(".js"):
                continue
            with open(os.path.join(STATIC, name), encoding="utf-8") as fh:
                src = fh.read()
            for m in re.finditer(r"[\"'`]/(?:api|static|shots)/", src):
                before = src[max(0, m.start() - 8):m.start()]
                self.assertTrue(before.endswith("easmUrl("), f"{name}: {src[m.start() - 40:m.end() + 30]!r}")
            for m in re.finditer(r"(?:local|session)Storage\.(?:get|set|remove)Item\(([^,)]+)", src):
                arg = m.group(1).strip()
                self.assertFalse(arg.startswith(("\"", "'", "`")) and not arg[1:].startswith("easm:"), f"{name}: {arg}")
        with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as fh:
            head = fh.read().split("</head>")[0]
        self.assertIn('EASM_LS = "easm:"', head)
        self.assertNotIn('localStorage.getItem("aether.theme")', head)

    def test_no_prefix_means_the_root(self):
        with mock.patch.dict(os.environ, {"EASM_BASE_PATH": ""}):
            c = self.client()
            r = c.get("/", follow_redirects=False)
            self.assertEqual(r.status_code, 200)
            self.assertIn('window.EASM_BASE = "";', r.text)
            self.assertTrue(all(u.startswith("/static/") for u in _refs(r.text)))
            self.assertIn("window.EASM_BASE", c.get("/easm/static/app.js").text)   # just an SPA route there

    def test_a_custom_prefix(self):
        with mock.patch.dict(os.environ, {"EASM_BASE_PATH": "/sec/easm"}):
            c = self.client()
            self.assertEqual(c.get("/", follow_redirects=False).headers["location"], "/sec/easm/")
            html = c.get("/sec/easm/").text
            self.assertIn('window.EASM_BASE = "/sec/easm";', html)
            self.assertEqual(c.get("/sec/easm/static/app.js").status_code, 200)
            self.assertEqual(c.get("/sec/easm/api/easm/health").json()["ok"], True)


class ApiUnderPrefixTests(PrefixBase):
    def test_api_with_and_without_the_prefix(self):
        c = self.client()
        self.assertEqual(c.get("/easm/api/easm/health").status_code, 200)
        self.assertEqual(c.get("/api/easm/health").status_code, 200)
        self.assertEqual(c.get("/easm/api/easm/auth/me").status_code, 401)
        c, _r = self.login_at("/easm")
        self.assertEqual(c.get("/easm/api/easm/auth/me").json()["username"], "alice")
        self.assertEqual(c.post("/easm/api/easm/tags", json={"name": "gw"}).status_code, 200)
        self.assertEqual(c.get("/easm/api/easm/overview").status_code, 200)
        # writes are audited under the route's own path, never the prefixed one
        row = db.one("SELECT action FROM audit_log WHERE action LIKE 'POST %tags%' ORDER BY id DESC LIMIT 1")
        self.assertEqual(row["action"], "POST /api/easm/tags")

    def test_session_cookies_follow_the_path_the_sign_in_came_on(self):
        _c, r = self.login_at("/easm")
        paths = self.cookie_paths(r)
        self.assertIn((auth.SESSION_COOKIE, "/easm", False), paths)
        self.assertIn((auth.CSRF_COOKIE, "/easm", False), paths)
        self.assertIn((auth.SESSION_COOKIE, "/", True), paths)     # an older "/" cookie is expired, never shadows it
        _c, r = self.login_at("")                                   # straight to the console's port: whole site
        self.assertEqual({p for n, p, gone in self.cookie_paths(r) if not gone}, {"/"})
        c, _r = self.login_at("/easm")
        out = c.post("/easm/api/easm/auth/logout")
        self.assertEqual(out.status_code, 200)
        self.assertEqual({(n, p) for n, p, gone in self.cookie_paths(out) if gone},
                         {(auth.SESSION_COOKIE, "/"), (auth.CSRF_COOKIE, "/"), (auth.SESSION_COOKIE, "/easm"),
                          (auth.CSRF_COOKIE, "/easm")})

    def test_origin_check_behind_the_gateway(self):
        c, _r = self.login_at("/easm")
        gw = {"Host": "aether-easm:8770", "X-Forwarded-Host": "vm.example:8080", "X-Forwarded-Proto": "http"}
        # the gateway's origin is believed only from a trusted proxy
        self.assertEqual(c.post("/easm/api/easm/tags", json={"name": "a"}, headers={**gw, "Origin": "http://vm.example:8080"}).status_code, 403)
        with mock.patch.dict(os.environ, {"EASM_TRUST_PROXY": "1"}):
            self.assertEqual(c.post("/easm/api/easm/tags", json={"name": "b"}, headers={**gw, "Origin": "http://vm.example:8080"}).status_code, 200)
            self.assertEqual(c.post("/easm/api/easm/tags", json={"name": "c"}, headers={**gw, "Origin": "http://evil.test"}).status_code, 403)
            self.assertEqual(c.post("/easm/api/easm/tags", json={"name": "d"}, headers={**gw, "Referer": "http://vm.example:8080/easm/"}).status_code, 200)
        # a direct visit still works against its own Host
        self.assertEqual(c.post("/easm/api/easm/tags", json={"name": "e"}, headers={"Origin": "http://testserver"}).status_code, 200)

    def test_https_gateway_marks_cookies_secure(self):
        with mock.patch.dict(os.environ, {"EASM_TRUST_PROXY": "1"}):
            c = self.client()
            r = c.post("/easm/api/easm/auth/login", json={"username": "alice", "password": PW},
                       headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "vm.example"})
            self.assertEqual(r.status_code, 200)
            live = [h for h in r.headers.get_list("set-cookie") if "max-age=0" not in h.lower()]
            self.assertTrue(live and all("secure" in h.lower() for h in live), live)

    def test_scanner_and_sso_addresses_carry_the_prefix_of_the_page(self):
        from easm import server, sso
        c, _r = self.login_at("/easm")
        self.assertEqual(c.get("/easm/api/easm/nodes").json()["public_url"], "http://testserver/easm")
        direct, _r = self.login_at("")
        self.assertEqual(direct.get("/api/easm/nodes").json()["public_url"], "http://testserver")
        with mock.patch.dict(os.environ, {"EASM_TRUST_PROXY": "1"}):
            r = c.get("/easm/api/easm/nodes", headers={"X-Forwarded-Host": "vm.example:8080", "X-Forwarded-Proto": "https"})
            self.assertEqual(r.json()["public_url"], "https://vm.example:8080/easm")
        with mock.patch.dict(os.environ, {"EASM_PUBLIC_URL": "https://vm.example:8080"}):
            self.assertEqual(c.get("/easm/api/easm/nodes").json()["public_url"], "https://vm.example:8080/easm")
            self.assertEqual(direct.get("/api/easm/nodes").json()["public_url"], "https://vm.example:8080")
        req = mock.MagicMock()
        req.scope = {"easm_base_path": "/easm"}
        req.base_url = "http://vm:8080/"
        req.headers = {}
        self.assertEqual(sso._redirect_uri(req), "http://vm:8080/easm/api/easm/auth/sso/callback")
        self.assertTrue(server.app)

    def test_sso_error_returns_to_the_page_under_the_prefix(self):
        from easm import sso
        r = self.client().get("/easm/api/easm/auth/sso/callback", params={"state": "nope", "code": "x"}, follow_redirects=False)
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["location"].startswith("/easm/?sso_error="), r.headers["location"])
        self.assertEqual(sso._safe_next("https://evil.test/"), "/easm/")
        self.assertEqual(sso._safe_next("/easm/#vulns"), "/easm/#vulns")


class MirrorSettingsUnderPrefixTests(PrefixBase):
    def test_a_vm_url_with_the_gateway_path_can_be_saved(self):
        with mock.patch.dict(os.environ, {"EASM_MIRROR_URL": "", "EASM_MIRROR_TOKEN": "", "EASM_ROLE": ""}):
            c, _r = self.login_at("/easm")
            r = c.put("/easm/api/easm/mirror/config", json={"url": "http://10.20.30.40:8080/easm/"})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(mirror.config()["url"], "http://10.20.30.40:8080/easm")


class RemoteScannerUnderPrefixTests(PrefixBase):
    def test_a_scanner_reaches_the_node_api_with_and_without_the_prefix(self):
        node, token = remote.create_node("probe-gw", "tester")
        c = self.client()
        hdr = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        body = json.dumps({"version": "t", "hostname": "h", "tools": []}).encode()
        for prefix in ("/easm", ""):
            r = c.post(f"{prefix}/api/easm/nodes/{node['id']}/ping", content=body, headers=hdr)
            self.assertEqual(r.status_code, 200, (prefix, r.text))
        r = c.post(f"/easm/api/easm/nodes/{node['id']}/ping", content=gzip.compress(body),
                   headers={**hdr, "Content-Encoding": "gzip"})                      # gzip uploads under the prefix too
        self.assertEqual(r.status_code, 200, r.text)
        r = c.post(f"/easm/api/easm/nodes/{node['id']}/ping", content=body, headers={**hdr, "Authorization": "Bearer wrong"})
        self.assertIn(r.status_code, (401, 403))

    def test_the_scanner_posts_under_a_console_url_with_a_path(self):
        from easm import agent
        seen = []

        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b"{}"

        def fake_urlopen(req, timeout=None, context=None):
            seen.append(req.full_url)
            return _Resp()
        with mock.patch.object(agent.urllib.request, "urlopen", fake_urlopen):
            agent._post("http://vm:8080/easm", 3, "tok", "/api/easm/nodes/3/ping", {"a": 1})
        self.assertEqual(seen, ["http://vm:8080/easm/api/easm/nodes/3/ping"])


class PortalUnderPrefixTests(PrefixBase):
    SECRET = "portal-easm-shared-secret-0123456789abcdef"

    def setUp(self):
        super().setUp()
        self._penv = mock.patch.dict(os.environ, {"PORTAL_SECRET": self.SECRET, "PORTAL_ONLY": ""})
        self._penv.start()
        self.addCleanup(self._penv.stop)

    def test_redeem_under_the_prefix_lands_on_the_console_with_prefixed_cookies(self):
        from .test_portalsso import mint
        c = self.client()
        r = c.get("/easm/api/easm/auth/portal", params={"ticket": mint(secret=self.SECRET)}, follow_redirects=False)
        self.assertEqual(r.status_code, 302, r.text)
        self.assertEqual(r.headers["location"], "/easm/")
        self.assertIn((auth.SESSION_COOKIE, "/easm", False), self.cookie_paths(r))
        self.assertEqual(c.get("/easm/api/easm/auth/me").json()["username"], "pam")
        # an old absolute PORTAL_EASM_URL without the prefix still works and also lands under it
        r = self.client().get("/api/easm/auth/portal", params={"ticket": mint(secret=self.SECRET)}, follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (302, "/easm/"))

    def test_relative_portal_url_sends_the_browser_to_the_gateway_root(self):
        with mock.patch.dict(os.environ, {"PORTAL_URL": "/"}):
            c = self.client()
            self.assertEqual(c.get("/easm/api/easm/auth/portal/config").json()["url"], "/?app=easm")
            r = c.get("/easm/api/easm/auth/portal", params={"ticket": "pt1.bad.bad"})
            self.assertEqual(r.status_code, 401)
            self.assertIn('href="/?app=easm"', r.text)
        with mock.patch.dict(os.environ, {"PORTAL_URL": "//evil.test/"}):
            self.assertEqual(self.client().get("/easm/api/easm/auth/portal/config").json()["url"], "")


class MirrorUnderPrefixTests(unittest.TestCase):
    """The laptop pushes to EASM_MIRROR_URL=http://vm:8080/easm; the VM takes the snapshot under its prefix."""

    def test_the_laptop_posts_under_a_url_with_a_path(self):
        seen = []

        class _Resp:
            def __init__(self, body):
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return self.body

        def fake_urlopen(req, timeout=None, context=None):
            seen.append((req.get_method(), req.full_url))
            return _Resp(json.dumps({"role": "mirror", "need": []}).encode())
        with mock.patch.dict(os.environ, {"EASM_MIRROR_URL": "http://vm:8080/easm/", "EASM_MIRROR_TOKEN": "t"}), \
                mock.patch.object(mirror.urllib.request, "urlopen", fake_urlopen):
            cfg = mirror.config()
            self.assertEqual(cfg["url"], "http://vm:8080/easm")
            mirror._request(cfg, "/api/easm/mirror/hello", {"x": 1})
            mirror._request(cfg, "/api/easm/mirror/plan", {"manifest": {}})
        self.assertEqual(seen, [("POST", "http://vm:8080/easm/api/easm/mirror/hello"),
                                ("POST", "http://vm:8080/easm/api/easm/mirror/plan")])

    def test_the_vm_takes_hello_and_a_snapshot_under_the_prefix(self):
        from . import test_mirror as tm
        tm.setUpModule()
        self.addCleanup(tm.tearDownModule)
        case = tm.RoundTripTests("test_media_paths_cannot_climb_out")
        tm.RoundTripTests.setUpClass()
        case.setUp()
        self.addCleanup(case.doCleanups)
        tm._laptop(case.lap)
        bundle = os.path.join(case.root, "b.tar.gz")
        tm._bundle(case.lap, bundle)
        case.make_vm({"EASM_BASE_PATH": "/easm"})
        try:
            c = case.client()
            hello = c.post("/easm/api/easm/mirror/hello", json={"source": "laptop"},
                           headers={"Authorization": "Bearer " + tm.TOKEN})
            self.assertEqual(hello.status_code, 200, hello.text)
            self.assertEqual(c.post("/easm/api/easm/mirror/hello", json={}, headers={"Authorization": "Bearer nope"}).status_code, 401)
            with open(bundle, "rb") as fh:
                body = fh.read()
            r = c.post("/easm/api/easm/mirror/snapshot", content=body,
                       headers={"Authorization": "Bearer " + tm.TOKEN, "Content-Type": "application/octet-stream",
                                "X-Mirror-SHA256": hashlib.sha256(body).hexdigest()})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(tm.db_count(db.DB_PATH)["hosts"], 3)
            # the mirror stays read-only under the prefix as well
            c2 = c
            r = c2.post("/easm/api/easm/auth/login", json={"username": "vmadmin", "password": tm.PW})
            self.assertEqual(r.status_code, 200)
            c2.headers["X-CSRF-Token"] = c2.cookies.get(auth.CSRF_COOKIE)
            self.assertEqual(c2.post("/easm/api/easm/targets", json={"value": "198.51.100.0/30"}).status_code, 403)
        finally:
            tm._close()


if __name__ == "__main__":
    unittest.main()
