"""The console under its Security Center prefix (EDR_BASE_PATH, default /edr) behind the one-port gateway, and without
the prefix on its own port. Run: python -m pytest tests -q"""
import json
import os
import re
import time
import unittest
from pathlib import Path
from unittest import mock

from tests import test_security_center as sc  # sets DB_PATH / sys.path, shared helpers

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, basepath, main, mirror  # noqa: E402

GW = {"x-forwarded-host": "vm.example:8080", "x-forwarded-proto": "http", "x-forwarded-for": "10.1.2.3"}


class Normalize(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(basepath.normalize("/edr"), "/edr")
        self.assertEqual(basepath.normalize("edr/"), "/edr")
        self.assertEqual(basepath.normalize("/sc/edr/"), "/sc/edr")
        self.assertEqual(basepath.normalize(""), "")
        self.assertEqual(basepath.normalize("/"), "")
        self.assertEqual(basepath.normalize("//edr//"), "/edr")
        for bad in ("/e dr", "/edr?x", "/../x", "/a/./b", "/edr#", "/a//b"):
            with self.assertRaises(ValueError, msg=bad):
                basepath.normalize(bad)

    def test_strip(self):
        self.assertEqual(basepath.strip("/edr/api/meta", "/edr"), ("/api/meta", True))
        self.assertEqual(basepath.strip("/edr", "/edr"), ("/", True))
        self.assertEqual(basepath.strip("/edr-history/", "/edr"), ("/edr-history/", False))   # a page, not the prefix
        self.assertEqual(basepath.strip("/api/edr-lookup/export", "/edr"), ("/api/edr-lookup/export", False))
        self.assertEqual(basepath.strip("/api/meta", ""), ("/api/meta", False))

    def test_built_ui_prefix_and_resolve(self):
        d = Path(sc._TMP) / "ui-prefix"
        d.mkdir(exist_ok=True)
        (d / "index.html").write_text('<script src="/edr/_next/static/chunks/a.js"></script>')
        self.assertEqual(basepath.built_ui_prefix(d), "/edr")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("EDR_BASE_PATH", None)
            self.assertEqual(basepath.resolve(d), "/edr")           # unset: what the UI was built with
            self.assertEqual(basepath.resolve(None), "/edr")        # no UI: the default
        (d / "index.html").write_text('<link href="/_next/static/css/a.css">')
        self.assertEqual(basepath.built_ui_prefix(d), "")
        with mock.patch.dict(os.environ, {"EDR_BASE_PATH": "/edr"}):
            with self.assertLogs("basepath", "WARNING"):
                self.assertEqual(basepath.resolve(d), "/edr")       # set wins, mismatch is logged


class _Prefixed(sc._Env):
    """Each test runs with the gateway default prefix /edr."""

    def setUp(self):
        super().setUp()
        self._base = basepath.BASE
        basepath.BASE = "/edr"

    def tearDown(self):
        basepath.BASE = self._base
        super().tearDown()


class OpenConsole(_Prefixed):
    def test_root_redirects_to_prefix(self):
        for path, want in (("/", "/edr/"), ("/edr", "/edr/"), ("/?local=1", "/edr/?local=1")):
            r = self.client.get(path)
            self.assertEqual((r.status_code, r.headers["location"]), (307, want), path)

    def test_api_with_and_without_prefix(self):
        for p in ("/edr/api/auth/config", "/api/auth/config"):
            r = self.client.get(p)
            self.assertEqual(r.status_code, 200, p)
            self.assertEqual(r.json()["enabled"], False)
        a = self.client.get("/edr/api/meta")
        self.assertEqual(a.status_code, 200)
        b = self.client.get("/api/meta")                     # the same cache entry: the prefix is gone before the cache
        self.assertEqual(b.headers.get("x-cache"), "hit")
        self.assertEqual(a.json(), b.json())
        self.assertTrue(all(not k.startswith("/edr") for k in main._HOT))   # the warmer replays unprefixed paths

    def test_field_filter_under_prefix(self):
        r = self.client.get("/edr/api/hosts", params={"ff_hostname": "has:nothing-like-this"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json().get("filtered_by_field"))
        self.assertEqual(r.json()["total"], 0)

    def test_warmer_request_shape(self):
        # what _warm_loop sends: an unprefixed path from 127.0.0.1 with the internal secret
        main._HOT.clear()
        self.client.get("/edr/api/overview")
        self.assertIn("/api/overview?|00", main._HOT)

    @unittest.skipUnless((main.FRONTEND / "index.html").exists(), "web UI not built (cd frontend && npm run build)")
    def test_ui_files_under_prefix(self):
        html = self.client.get("/edr/").text
        self.assertIn("/edr/_next/static/", html, "the UI must be built with EDR_BASE_PATH=/edr")
        assets = sorted(set(re.findall(r'(?:src|href)="(/edr/[^"#?]+)"', html)))
        self.assertTrue(assets)
        for a in assets:
            r = self.client.get(a)
            self.assertEqual(r.status_code, 200, a)
            if "/_next/static/" in a:
                self.assertIn("immutable", r.headers.get("cache-control", ""))
        for page in ("/edr/inventory/", "/edr/settings/", "/edr/edr-history/", "/inventory/"):
            self.assertEqual(self.client.get(page).status_code, 200, page)
        # RSC segment files of the static export (dotted name -> folder layout)
        self.assertEqual(self.client.get("/edr/inventory/index.txt").status_code, 200)
        self.assertEqual(self.client.get("/edr/no-such-page/").status_code, 404)
        # a page without its trailing slash: redirected inside the prefix, as a relative path
        r = self.client.get("/edr/inventory", params={"lob": "3"})
        self.assertEqual((r.status_code, r.headers["location"]), (307, "/edr/inventory/?lob=3"))
        self.assertEqual(self.client.get("/inventory").headers["location"], "/inventory/")


class PortalBehindGateway(_Prefixed):
    env = {"PORTAL_SECRET": sc.SECRET, "PORTAL_URL": "/"}

    def test_redeem_redirects_into_the_prefix_with_a_prefix_cookie(self):
        r = self.client.get("/edr/api/auth/portal", params={"ticket": sc._ticket(role="admin")}, headers=GW)
        self.assertEqual((r.status_code, r.headers["location"]), (302, "/edr/"))
        cookies = r.headers.get_list("set-cookie")
        new = [c for c in cookies if "Max-Age=0" not in c and "edr_session=" in c]
        self.assertEqual(len(new), 1)
        self.assertIn("Path=/edr", new[0])
        self.assertTrue(any("Max-Age=0" in c and "Path=/;" in c + ";" for c in cookies), cookies)   # the old Path=/ one
        me = self.client.get("/edr/api/auth/me", headers=GW)
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["source"], "portal")
        self.assertEqual(me.json()["portal"]["entry"], "/?app=edr")
        self.assertEqual(self.client.get("/edr/inventory/", headers=GW).status_code != 302, True)

    def test_without_session_goes_to_the_portal_at_the_root(self):
        r = self.client.get("/edr/inventory/", headers=GW)
        self.assertEqual((r.status_code, r.headers["location"]), (302, "/?app=edr"))
        r = self.client.get("/edr/api/meta", headers=GW)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["portal"], "/?app=edr")

    def test_relative_portal_on_the_direct_port_does_not_loop(self):
        r = self.client.get("/edr/inventory/")                 # no gateway headers: "/" would be this console again
        self.assertEqual(r.status_code, 401)
        self.assertIn("Open Aether Security Center from the sign-in portal", r.text)
        self.assertEqual(self.client.get("/edr/api/meta").json()["portal"], "")

    def test_portal_url_unset_behind_gateway(self):
        with mock.patch.dict(os.environ, {"PORTAL_URL": ""}):
            self.assertEqual(self.client.get("/edr/inventory/", headers=GW).headers["location"], "/?app=edr")
            # on the console's own port, as before: this host, port 8700
            self.assertEqual(self.client.get("http://10.9.8.7:8765/edr/inventory/").headers["location"],
                             "http://10.9.8.7:8700/?app=edr")
        with mock.patch.dict(os.environ, {"PORTAL_URL": "https://portal.example.test"}):
            self.assertEqual(self.client.get("/edr/inventory/", headers=GW).headers["location"],
                             "https://portal.example.test/?app=edr")

    def test_origin_check_behind_gateway(self):
        self.client.get("/edr/api/auth/portal", params={"ticket": sc._ticket(role="admin", sub="21", username="ana")}, headers=GW)
        inner = {**GW, "host": "aether-edr:8765"}               # a proxy that rewrites Host keeps X-Forwarded-Host
        ok = self.client.post("/edr/api/lobs", json={"name": "GW LOB"}, headers={**inner, "origin": "http://vm.example:8080"})
        self.assertEqual(ok.status_code, 200, ok.text)
        bad = self.client.post("/edr/api/lobs", json={"name": "X"}, headers={**inner, "origin": "http://vm.example:8770"})
        self.assertEqual(bad.json()["detail"], "cross_origin")
        tls = {"x-forwarded-host": "vm.example", "x-forwarded-proto": "https", "host": "vm.example:443"}
        ok = self.client.post("/edr/api/lobs", json={"name": "TLS LOB"}, headers={**tls, "origin": "https://vm.example"})
        self.assertEqual(ok.status_code, 200, ok.text)

    def test_https_behind_gateway_sets_secure_cookie(self):
        r = self.client.get("/edr/api/auth/portal", params={"ticket": sc._ticket(role="viewer", sub="31")},
                            headers={**GW, "x-forwarded-proto": "https"})
        new = [c for c in r.headers.get_list("set-cookie") if "Max-Age=0" not in c]
        self.assertIn("Secure", new[0])

    def test_logout_ends_session_and_clears_both_paths(self):
        self.client.get("/edr/api/auth/portal", params={"ticket": sc._ticket(role="viewer", sub="41")}, headers=GW)
        r = self.client.post("/edr/api/auth/logout", headers=GW)
        self.assertEqual(r.json()["portal"], "/?app=edr")
        dels = [c for c in r.headers.get_list("set-cookie") if "edr_session=" in c]
        self.assertTrue(any("Path=/edr" in c for c in dels) and any("Path=/;" in c + ";" for c in dels), dels)
        self.assertEqual(self.client.get("/edr/api/meta", headers=GW).status_code, 401)

    def test_an_old_root_cookie_does_not_shadow_the_session(self):
        r = TestClient(main.app, follow_redirects=False).get("/edr/api/auth/portal",
                                                             params={"ticket": sc._ticket(role="viewer", sub="51")}, headers=GW)
        token = re.search(r"edr_session=([^;]+)", [c for c in r.headers.get_list("set-cookie") if "Max-Age=0" not in c][0]).group(1)
        fresh = TestClient(main.app, follow_redirects=False)
        for cookie in (f"edr_session=stale-old-root-cookie; edr_session={token}", f"edr_session={token}; edr_session=stale"):
            me = fresh.get("/edr/api/auth/me", headers={**GW, "cookie": cookie})
            self.assertEqual(me.status_code, 200, cookie)

    def test_ticket_paths_and_mirror_agent_paths_under_prefix(self):
        self.assertEqual(self.client.get("/edr/api/auth/config").json()["url"], "/")
        with mock.patch.dict(os.environ, {"EDR_ROLE": "mirror", "EDR_MIRROR_TOKEN": "edm_test_token"}):
            ok = self.client.post("/edr/api/mirror/hello", headers={"Authorization": "Bearer edm_test_token"})
            self.assertEqual(ok.status_code, 200, ok.text)
            self.assertEqual(ok.json()["role"], "mirror")


class MirrorClientUrl(unittest.TestCase):
    def test_path_in_the_mirror_url_is_kept(self):
        seen = []

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b'{"ok": true}'

        def fake(req, timeout=None, context=None):
            seen.append(req.full_url)
            return Resp()
        cfg = {"url": "http://vm.example:8080/edr", "token": "edm_x", "ca_file": "", "insecure": False}
        with mock.patch.object(mirror, "_ssl_context", lambda c: None), mock.patch("urllib.request.urlopen", fake):
            mirror._request(cfg, "/api/mirror/hello", {"source": "t"})
        self.assertEqual(seen, ["http://vm.example:8080/edr/api/mirror/hello"])
        with mock.patch.dict(os.environ, {"EDR_MIRROR_URL": "http://vm.example:8080/edr/"}):
            self.assertEqual(mirror.push_config()["url"], "http://vm.example:8080/edr")


class PrefixEndToEnd(unittest.TestCase):
    """Two real consoles (uvicorn): the VM copy under /edr, the laptop pushing to http://<vm>/edr."""
    setUp = sc.EndToEndTest.setUp
    tearDown = sc.EndToEndTest.tearDown
    _start = sc.EndToEndTest._start

    def test_push_through_the_prefix(self):
        laptop_db = sc._fresh_db("pfx-laptop")
        sc._seed_laptop(laptop_db)
        vm_db = sc._fresh_db("pfx-vm")
        lport, vport = sc._free_port(), sc._free_port()
        token = mirror.new_token()
        # (CLEAN_ENV drops EDR_*; EDR_BASE_PATH is set here explicitly)
        self._start({"DB_PATH": str(vm_db), "EDR_ROLE": "mirror", "EDR_MIRROR_TOKEN": token, "EDR_BASE_PATH": "/edr"}, vport)
        self._start({"DB_PATH": str(laptop_db), "EDR_MIRROR_URL": f"http://127.0.0.1:{vport}/edr", "EDR_MIRROR_TOKEN": token,
                     "EDR_MIRROR_SECONDS": "3600", "EDR_MIRROR_NAME": "Prefix laptop", "EDR_BASE_PATH": "/edr"}, lport)
        lap, vm = f"http://127.0.0.1:{lport}/edr", f"http://127.0.0.1:{vport}/edr"
        code, body = sc._call(lap + "/api/mirror/push-now", "POST", {})
        self.assertEqual(code, 200, body)
        st = {}
        for _ in range(120):
            st = sc._call(lap + "/api/mirror/status")[1]["push"]
            if st.get("last_result") in ("ok", "failed") and not st.get("running"):
                break
            time.sleep(0.5)
        self.assertEqual(st.get("last_result"), "ok", st)
        self.assertEqual(st.get("url"), f"http://127.0.0.1:{vport}/edr")
        code, hosts = sc._call(vm + "/api/hosts")
        self.assertEqual(code, 200)
        self.assertIn("LAPTOP-HOST-1", json.dumps(hosts))
        self.assertIn("Prefix laptop", sc._call(vm + "/api/mirror/status")[1]["banner"]["text"])


if __name__ == "__main__":
    unittest.main()
