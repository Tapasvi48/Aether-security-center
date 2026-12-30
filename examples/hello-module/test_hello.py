"""End-to-end test of the example module: a ticket minted by the portal's own portal/ticket.py signs a user in, the
page shows them, a revoke ticket ends the session.

Run from the repository root:  python -m pytest examples/hello-module/test_hello.py -q"""
import http.client
import json
import os
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))     # the repository root: portal/ticket.py

import hello                       # noqa: E402
from portal import ticket          # noqa: E402

SECRET = "h" * 64


class HelloModuleTests(unittest.TestCase):
    def setUp(self):
        self._aud = ticket.audiences()
        ticket.set_audiences(set(self._aud) | {"hello"})   # what the portal does when "hello" is registered
        self._env = mock.patch.dict(os.environ, {"PORTAL_SECRET": SECRET, "HELLO_BASE_PATH": "/hello",
                                                 "PORTAL_URL": "https://portal-vm:8080/", "HELLO_COOKIE_SECURE": "0"})
        self._env.start()
        self.srv = hello.make_server("127.0.0.1", 0)
        self.port = self.srv.server_address[1]
        self.th = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.th.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self._env.stop()
        ticket.set_audiences(self._aud)

    def req(self, method, path, body=None, cookie=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = dict(headers or {})
        if cookie:
            h["Cookie"] = cookie
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        out = (r.status, {k.lower(): v for k, v in r.getheaders()}, r.read().decode())
        c.close()
        return out

    def mint(self, typ="login", role="viewer", sub=42, aud="hello", secret=SECRET):
        return ticket.mint(secret, typ=typ, aud=aud, sub=sub, username="ana", name="Ana <Admin>", email="ana@x.io",
                           role=role if typ == "login" else None)

    def sign_in(self, **kw):
        st, h, _ = self.req("GET", "/hello/api/auth/portal?ticket=" + quote(self.mint(**kw), safe=""))
        self.assertEqual(st, 302)
        self.assertEqual(h["location"], "/hello/")
        set_cookie = h["set-cookie"]
        for attr in ("HttpOnly", "SameSite=Lax", "Path=/hello"):
            self.assertIn(attr, set_cookie)
        self.assertNotIn("Secure", set_cookie)
        return set_cookie.split(";")[0]

    def test_health_base_path_and_redirect(self):
        for path in ("/hello/api/health", "/api/health"):
            st, _, body = self.req("GET", path)
            self.assertEqual((st, json.loads(body)), (200, {"ok": True}), path)
        st, h, _ = self.req("GET", "/")
        self.assertEqual((st, h["location"]), (302, "/hello/"))
        st, _, body = self.req("GET", "/hello/")
        self.assertEqual(st, 200)
        self.assertIn("Hello module", body)
        self.assertIn('href="https://portal-vm:8080/?app=hello"', body)     # sign-in link back to the portal

    def test_sign_in_page_and_revoke(self):
        cookie = self.sign_in(role="admin")
        st, _, body = self.req("GET", "/hello/", cookie=cookie)
        self.assertEqual(st, 200)
        self.assertIn("Ana &lt;Admin&gt;", body)                            # escaped
        self.assertIn(">admin<", body)
        st, _, body = self.req("GET", "/hello/api/me", cookie=cookie)
        self.assertEqual((st, json.loads(body)["role"]), (200, "admin"))
        # the portal's revoke push: POST JSON {"ticket": ...}
        st, _, body = self.req("POST", "/hello/api/auth/portal/revoke", body={"ticket": self.mint(typ="revoke")})
        self.assertEqual(st, 200, body)
        self.assertEqual(json.loads(body)["sessions_ended"], 1)
        st, _, body = self.req("GET", "/hello/", cookie=cookie)
        self.assertNotIn("Ana", body)
        self.assertIn("not signed in", body)
        self.assertEqual(self.req("GET", "/hello/api/me", cookie=cookie)[0], 401)

    def test_ticket_rules(self):
        tok = self.mint()
        self.assertEqual(self.req("GET", "/hello/api/auth/portal?ticket=" + quote(tok, safe=""))[0], 302)
        self.assertEqual(self.req("GET", "/hello/api/auth/portal?ticket=" + quote(tok, safe=""))[0], 401)   # single use
        bad = [self.mint(aud="edr"), self.mint(secret="x" * 64), self.mint(role="analyst"), self.mint(typ="revoke"), "", "pt1.x.y"]
        for t in bad:
            st = self.req("GET", "/hello/api/auth/portal?ticket=" + quote(t, safe=""))[0]
            self.assertIn(st, (401, 403), t[:30])
        st, _, _ = self.req("POST", "/hello/api/auth/portal/revoke", body={"ticket": self.mint(typ="login")})
        self.assertEqual(st, 401)                                            # a login ticket is no revoke
        # POST form redeem works too (and without the base path)
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("POST", "/api/auth/portal", body="ticket=" + quote(self.mint(), safe=""),
                  headers={"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        r.read()
        c.close()
        self.assertEqual(r.status, 302)

    def test_sign_in_off_without_secret(self):
        self.srv.cfg.secret = "short"
        self.assertEqual(self.req("GET", "/hello/api/auth/portal?ticket=" + quote(self.mint(), safe=""))[0], 404)


if __name__ == "__main__":
    unittest.main()
