"""Security Center: portal tickets, sessions and RBAC (app/portalsso.py, app/auth.py) and the laptop -> VM read-only copy
(app/mirror.py). Runs on throw-away databases; the end-to-end test starts two consoles (laptop + VM) with uvicorn."""
import base64
import gzip
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent          # edr/
REPO = ROOT.parent                                     # the Security Center repo (portal/ lives there)
sys.path.insert(0, str(ROOT))
_TMP = tempfile.mkdtemp(prefix="edr-sc-test-")
os.environ.setdefault("DB_PATH", str(Path(_TMP) / "unused.db"))

from fastapi.testclient import TestClient  # noqa: E402
from starlette.requests import Request  # noqa: E402

from app import auth, config, db, mirror, portalsso  # noqa: E402
from app import main  # noqa: E402

SECRET = "s" * 40
PORTAL = "https://portal.example.test:8700"
CLEAN_ENV = {k: v for k, v in os.environ.items()
             if not k.startswith(("PORTAL_", "EDR_", "APP_", "DEMO")) and k != "DB_PATH"}


def _fresh_db(name):
    folder = Path(tempfile.mkdtemp(prefix=f"edr-{name}-", dir=_TMP))
    config.DB_PATH = folder / "edr_assets.db"
    db.init_db()
    return config.DB_PATH


def _ticket(typ="login", role="viewer", sub="7", username="pat", aud="edr", key=SECRET, **kw):
    return portalsso.mint(key, typ=typ, sub=sub, username=username, role=role, aud=aud, **kw)


class _Env(unittest.TestCase):
    """Each test: its own database, no portal / mirror / Basic settings unless the test sets them."""
    env = {}

    def setUp(self):
        self._saved = (config.DB_PATH, config.APP_USERNAME, config.APP_PASSWORD)
        self.db_path = _fresh_db(self.id().rsplit(".", 1)[-1])
        config.APP_USERNAME = config.APP_PASSWORD = ""
        self._env = mock.patch.dict(os.environ, {"PORTAL_SECRET": "", "PORTAL_URL": "", "PORTAL_ONLY": "", "EDR_ROLE": "",
                                                 "EDR_MIRROR_TOKEN": "", "EDR_MIRROR_URL": "", **self.env})
        self._env.start()
        main._CACHE.clear()
        self.client = TestClient(main.app, follow_redirects=False)

    def tearDown(self):
        self._env.stop()
        config.DB_PATH, config.APP_USERNAME, config.APP_PASSWORD = self._saved
        mirror.remove_outbound_guard()

    def signin(self, role="viewer", sub="7", username="pat"):
        r = self.client.get("/api/auth/portal", params={"ticket": _ticket(role=role, sub=sub, username=username)})
        self.assertEqual(r.status_code, 302, r.text)
        self.assertEqual(r.headers["location"], "/")
        return r


# ------------------------------------------------------------------ tickets
class TicketTest(unittest.TestCase):
    def setUp(self):
        self._saved = config.DB_PATH
        _fresh_db("ticket")

    def tearDown(self):
        config.DB_PATH = self._saved

    def test_good_ticket(self):
        p = portalsso.verify(_ticket(), typ="login", key=SECRET, replay=auth.use_jti)
        self.assertEqual((p["aud"], p["role"], p["username"]), ("edr", "viewer", "pat"))

    def test_same_algorithm_as_the_portal(self):
        """A ticket signed by portal/ticket.py (the portal's own code) verifies here."""
        sys.path.insert(0, str(REPO))
        try:
            from portal import ticket as pt
        finally:
            sys.path.remove(str(REPO))
        now = int(time.time())
        payload = {"typ": "login", "iss": "aether-portal", "aud": "edr", "jti": "a" * 32, "iat": now, "exp": now + 60,
                   "sub": "3", "username": "sam", "email": None, "name": "Sam", "role": "admin", "org": None}
        tok = pt.sign(payload, SECRET)
        self.assertEqual(portalsso.verify(tok, typ="login", key=SECRET)["username"], "sam")
        self.assertEqual(tok, portalsso.sign(payload, SECRET))

    def test_bad_signature(self):
        tok = _ticket()
        head, body, sig = tok.split(".")
        forged = f"{head}.{body}.{('A' if sig[0] != 'A' else 'B') + sig[1:]}"
        with self.assertRaisesRegex(portalsso.TicketError, "signature"):
            portalsso.verify(forged, typ="login", key=SECRET)
        with self.assertRaisesRegex(portalsso.TicketError, "signature"):
            portalsso.verify(_ticket(key="o" * 40), typ="login", key=SECRET)

    def test_wrong_audience_and_type(self):
        with self.assertRaisesRegex(portalsso.TicketError, "another console"):
            portalsso.verify(_ticket(aud="easm"), typ="login", key=SECRET)
        with self.assertRaisesRegex(portalsso.TicketError, "type"):
            portalsso.verify(_ticket(typ="revoke"), typ="login", key=SECRET)

    def test_replay_refused(self):
        tok = _ticket()
        portalsso.verify(tok, typ="login", key=SECRET, replay=auth.use_jti)
        with self.assertRaisesRegex(portalsso.TicketError, "already used"):
            portalsso.verify(tok, typ="login", key=SECRET, replay=auth.use_jti)

    def test_expired_and_future(self):
        old = _ticket(now=time.time() - 200)
        with self.assertRaisesRegex(portalsso.TicketError, "expired"):
            portalsso.verify(old, typ="login", key=SECRET)
        future = _ticket(now=time.time() + 120)
        with self.assertRaisesRegex(portalsso.TicketError, "future"):
            portalsso.verify(future, typ="login", key=SECRET)
        with self.assertRaisesRegex(portalsso.TicketError, "malformed"):   # a lifetime above 60 s
            portalsso.verify(_ticket(ttl=3600), typ="login", key=SECRET)

    def test_short_secret_is_off(self):
        with self.assertRaisesRegex(portalsso.TicketError, "not switched on"):
            portalsso.verify(_ticket(), typ="login", key="short")
        with mock.patch.dict(os.environ, {"PORTAL_SECRET": "x" * 31}):
            self.assertFalse(portalsso.enabled())


# ------------------------------------------------------------------ without the portal: as before
class StandaloneTest(_Env):
    def test_open_console(self):
        r = self.client.get("/api/auth/me")
        self.assertEqual(r.status_code, 200)
        self.assertEqual((r.json()["source"], r.json()["role"]), ("open", "admin"))
        self.assertEqual(self.client.post("/api/lobs", json={"name": "Open LOB"}).status_code, 200)
        self.assertEqual(self.client.get("/api/auth/portal", params={"ticket": _ticket()}).status_code, 404)

    def test_basic_auth_as_before(self):
        config.APP_USERNAME, config.APP_PASSWORD = "ops", "pw-123"
        r = self.client.get("/api/meta")
        self.assertEqual(r.status_code, 401)
        self.assertIn("Basic", r.headers.get("www-authenticate", ""))
        self.assertEqual(self.client.get("/api/meta", auth=("ops", "pw-123")).status_code, 200)
        self.assertEqual(self.client.get("/api/meta", auth=("ops", "wrong")).status_code, 401)
        # SOAR keeps its own key: not asked for Basic credentials
        r = self.client.get("/api/soar/analysts")
        self.assertNotIn("www-authenticate", {k.lower() for k in r.headers})

    def test_cache_warmer_needs_loopback_and_the_process_secret(self):
        def req(host, value):
            scope = {"type": "http", "method": "GET", "path": "/api/meta", "headers": [(b"x-edr-internal", value.encode())],
                     "client": (host, 0), "query_string": b""}
            return Request(scope)
        self.assertTrue(auth.is_internal(req("127.0.0.1", auth.INTERNAL_SECRET)))
        self.assertFalse(auth.is_internal(req("10.1.1.1", auth.INTERNAL_SECRET)))
        self.assertFalse(auth.is_internal(req("127.0.0.1", "guess")))
        config.APP_USERNAME, config.APP_PASSWORD = "ops", "pw-123"
        r = self.client.get("/api/meta", headers={"x-edr-internal": auth.INTERNAL_SECRET})   # testclient is not loopback
        self.assertEqual(r.status_code, 401)


# ------------------------------------------------------------------ portal sign-in + RBAC
class PortalTest(_Env):
    env = {"PORTAL_SECRET": SECRET, "PORTAL_URL": PORTAL}

    def test_page_without_session_goes_to_the_portal(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["location"], PORTAL + "/?app=edr")
        r = self.client.get("/api/meta")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["detail"], "not_signed_in")
        self.assertEqual(r.json()["portal"], PORTAL + "/?app=edr")

    def test_portal_url_defaults_to_this_host_port_8700(self):
        with mock.patch.dict(os.environ, {"PORTAL_URL": ""}):
            r = self.client.get("http://10.9.8.7:8765/inventory/")
        self.assertEqual(r.headers["location"], "http://10.9.8.7:8700/?app=edr")

    def test_viewer_reads_but_cannot_write(self):
        r = self.signin("viewer")
        cookie = r.headers["set-cookie"]
        self.assertIn("edr_session=", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("samesite=lax", cookie.lower())
        me = self.client.get("/api/auth/me").json()
        self.assertEqual((me["user"], me["role"], me["source"]), ("pat", "viewer", "portal"))
        self.assertEqual(self.client.get("/api/meta").status_code, 200)
        r = self.client.post("/api/lobs", json={"name": "Viewer LOB"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["detail"], "read_only_role")
        self.assertEqual(self.client.post("/api/lookup", json={"text": "10.0.0.1"}).status_code, 200)   # reads only
        self.assertNotEqual(self.client.get("/").status_code, 302)       # pages are served with a session
        self.assertEqual(self.client.get("/api/splunk/soar/key").status_code, 403)
        db.set_settings({"soar_api_key": "soar_secret_value"})
        self.assertEqual(self.client.get("/api/settings").json()["soar_api_key"], "")

    def test_admin_writes(self):
        self.signin("admin", sub="9", username="ana")
        r = self.client.post("/api/lobs", json={"name": "Admin LOB"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.client.get("/api/splunk/soar/key").status_code, 200)
        # a write from another console's page (same host, other port) is refused
        r = self.client.post("/api/lobs", json={"name": "X"}, headers={"origin": "http://testserver:8770"})
        self.assertEqual(r.json()["detail"], "cross_origin")
        self.assertEqual(self.client.post("/api/lobs", json={"name": "Y"}, headers={"origin": "http://testserver"}).status_code, 200)

    def test_no_role_and_replay_are_refused(self):
        r = self.client.get("/api/auth/portal", params={"ticket": _ticket(role="none")})
        self.assertEqual(r.status_code, 403)
        self.assertIn("no access", r.text)
        tok = _ticket(role="admin")
        self.assertEqual(self.client.get("/api/auth/portal", params={"ticket": tok}).status_code, 302)
        r = TestClient(main.app, follow_redirects=False).get("/api/auth/portal", params={"ticket": tok})
        self.assertEqual(r.status_code, 401)
        self.assertIn("already used", r.text)
        self.assertIn(PORTAL, r.text)          # link back to the portal

    def test_basic_break_glass(self):
        config.APP_USERNAME, config.APP_PASSWORD = "breakglass", "pw-456"
        self.assertEqual(self.client.get("/api/meta", auth=("breakglass", "pw-456")).status_code, 200)
        self.assertEqual(self.client.post("/api/lobs", json={"name": "BG"}, auth=("breakglass", "pw-456")).status_code, 200)
        self.assertEqual(self.client.get("/api/meta", auth=("breakglass", "nope")).status_code, 401)
        r = self.client.get("/", params={"local": "1"})          # the browser asks for the break-glass credentials
        self.assertEqual(r.status_code, 401)
        self.assertIn("Basic", r.headers["www-authenticate"])
        self.assertEqual(self.client.get("/").status_code, 302)  # without ?local=1 still the portal

    def test_revoke_ends_sessions_until_next_login(self):
        self.signin("admin", sub="11", username="lee")
        other = TestClient(main.app, follow_redirects=False)
        r = other.get("/api/auth/portal", params={"ticket": _ticket(role="admin", sub="11", username="lee")})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.client.get("/api/auth/me").status_code, 200)
        bad = self.client.post("/api/auth/portal/revoke", json={"ticket": _ticket(typ="revoke", sub="11", key="k" * 40)})
        self.assertEqual(bad.status_code, 401)
        r = TestClient(main.app).post("/api/auth/portal/revoke", json={"ticket": _ticket(typ="revoke", sub="11", username="lee")})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["sessions_ended"], 2)
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)
        self.assertEqual(other.get("/api/auth/me").status_code, 401)
        self.signin("viewer", sub="11", username="lee")            # a new login ticket lets them in again
        self.assertEqual(self.client.get("/api/auth/me").json()["role"], "viewer")

    def test_logout_and_idle(self):
        self.signin("viewer")
        r = self.client.post("/api/auth/logout")
        self.assertEqual(r.json()["portal"], PORTAL + "/?app=edr")
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)
        self.signin("viewer")
        c = auth.connect()
        c.execute("UPDATE sessions SET last_seen = last_seen - 3601")
        c.commit()
        c.close()
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)

    def test_sessions_never_in_the_data_database(self):
        self.signin("admin")
        c = sqlite3.connect(self.db_path)
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        c.close()
        self.assertFalse(tables & set(mirror.AUTH_TABLES))
        self.assertTrue((self.db_path.parent / "edr_auth.db").exists())

    def test_soar_keeps_its_own_key(self):
        r = self.client.get("/api/soar/analysts")
        self.assertEqual(r.status_code, 401)                   # refused by its own X-SOAR-Key check, not by sign-in
        self.assertNotEqual(r.json().get("detail"), "not_signed_in")
        key = self.client.get("/api/splunk/soar/key", auth=None)
        self.assertEqual(key.status_code, 401)                  # the key itself needs a signed-in user


# ------------------------------------------------------------------ laptop -> VM copy
def _seed_laptop(path):
    c = sqlite3.connect(path)
    c.execute("INSERT INTO hosts(aid, hostname, hostname_norm) VALUES ('aid-1', 'LAPTOP-HOST-1', 'laptop-host-1')")
    for k, v in (("falcon_client_id", "cid-laptop"), ("falcon_client_secret", "sec-laptop"), ("splunk_token", "spl-laptop"),
                 ("soar_api_key", "soar_laptop"), ("tenable_secret_key", "ten-laptop"), ("stale_online_hours", "5")):
        c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (k, v))
    c.execute("CREATE TABLE sessions (token_hash TEXT)")          # an auth table that must never travel
    c.execute("INSERT INTO sessions VALUES ('laptop-session')")
    c.commit()
    c.close()


class MirrorTest(_Env):
    def test_snapshot_strips_secrets(self):
        _seed_laptop(self.db_path)
        folder = tempfile.mkdtemp(dir=_TMP)
        dbf, gz, fp = mirror.build_snapshot(folder)
        with gzip.open(gz) as fh:
            self.assertEqual(fh.read(16), b"SQLite format 3\x00")
        c = sqlite3.connect(dbf)
        s = dict(c.execute("SELECT key, value FROM settings"))
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        hosts = c.execute("SELECT hostname FROM hosts").fetchall()
        c.close()
        for k in ("falcon_client_id", "falcon_client_secret", "splunk_token", "soar_api_key", "tenable_secret_key"):
            self.assertEqual(s[k], "", k)
        self.assertEqual(s["stale_online_hours"], "5")
        self.assertNotIn("sessions", tables)
        self.assertEqual(hosts, [("LAPTOP-HOST-1",)])
        self.assertEqual(mirror.db_fingerprint(dbf), fp)

    def test_apply_keeps_the_vm_sessions_and_credentials(self):
        laptop = self.db_path
        _seed_laptop(laptop)
        dbf, gz, _fp = mirror.build_snapshot(tempfile.mkdtemp(dir=_TMP))
        vm = _fresh_db("vm")                                    # config.DB_PATH is the VM's from here on
        c = sqlite3.connect(vm)
        c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('falcon_client_secret', 'sec-vm')")
        c.execute("INSERT INTO hosts(aid, hostname) VALUES ('vm-only', 'VM-HOST')")
        c.commit()
        c.close()
        with mock.patch.dict(os.environ, {"EDR_ROLE": "mirror", "PORTAL_SECRET": SECRET, "PORTAL_URL": PORTAL}):
            self.signin("admin", sub="21", username="vmadmin")
            gen = db.GEN[0]
            for _ in range(4):                                  # three older copies kept
                res = mirror.apply_snapshot(gz, {"source": "SOC laptop", "created_at": "2026-12-29T10:00:00Z"}, 1)
            self.assertTrue(res["ok"])
            self.assertGreater(db.GEN[0], gen)
            self.assertEqual(self.client.get("/api/auth/me").json()["user"], "vmadmin")   # VM session survived
            st = self.client.get("/api/mirror/status").json()
            self.assertEqual(st["role"], "mirror")
            self.assertIn("Read-only copy of SOC laptop", st["banner"]["text"])
        c = sqlite3.connect(vm)
        hosts = [r[0] for r in c.execute("SELECT hostname FROM hosts")]
        s = dict(c.execute("SELECT key, value FROM settings"))
        c.close()
        self.assertEqual(hosts, ["LAPTOP-HOST-1"])               # the laptop's data replaced the VM's
        self.assertEqual(s["falcon_client_secret"], "sec-vm")   # the VM kept its own credential
        self.assertEqual(s["splunk_token"], "")                 # and never got the laptop's
        backups = sorted(p.name for p in (vm.parent / "mirror-backups").iterdir())
        self.assertEqual(backups, ["previous-1.db", "previous-2.db", "previous-3.db"])

    def test_bad_snapshot_changes_nothing(self):
        bad = Path(tempfile.mkdtemp(dir=_TMP)) / "bad.gz"
        with gzip.open(bad, "wb") as fh:
            fh.write(b"not a database" * 100)
        with self.assertRaises(mirror.BadSnapshot):
            mirror.apply_snapshot(str(bad), {}, 1)
        self.assertFalse((self.db_path.parent / "mirror-backups").exists())

    def test_mirror_refuses_writes(self):
        with mock.patch.dict(os.environ, {"EDR_ROLE": "mirror", "EDR_MIRROR_TOKEN": "edm_test_token"}):
            r = self.client.post("/api/lobs", json={"name": "On the VM"})
            self.assertEqual(r.status_code, 403)
            self.assertEqual(r.json()["detail"], "mirror_read_only")
            self.assertEqual(self.client.delete("/api/lobs/1").json()["detail"], "mirror_read_only")
            self.assertEqual(self.client.post("/api/sync").json()["detail"], "mirror_read_only")
            self.assertEqual(self.client.get("/api/meta").status_code, 200)
            self.assertEqual(self.client.post("/api/auth/logout").status_code, 200)
            self.assertEqual(self.client.post("/api/mirror/hello").status_code, 401)
            ok = self.client.post("/api/mirror/hello", headers={"Authorization": "Bearer edm_test_token"})
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(ok.json()["role"], "mirror")
            self.assertEqual(self.client.post("/api/mirror/push-now").json()["detail"], "mirror_read_only")
        # the laptop console has no snapshot endpoint to offer
        self.assertEqual(self.client.post("/api/mirror/hello", headers={"Authorization": "Bearer x"}).status_code, 409)

    def test_outbound_guard(self):
        mirror.install_outbound_guard()
        s = socket.socket()
        try:
            with self.assertRaises(ConnectionRefusedError):
                s.connect(("192.0.2.10", 443))
        finally:
            s.close()
        mirror.remove_outbound_guard()

    def test_token_store(self):
        with mock.patch.dict(os.environ, {"EDR_ROLE": "mirror", "EDR_MIRROR_TOKEN": ""}):
            self.assertFalse(mirror.check_token("anything"))
            tok = mirror.store_new_token()
            self.assertTrue(mirror.check_token(tok))
            self.assertFalse(mirror.check_token(tok + "x"))
            self.assertNotIn(tok, (self.db_path.parent / "mirror-vm.json").read_text())


# ------------------------------------------------------------------ end to end: two consoles
def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _call(url, method="GET", body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", **(headers or {})})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


class EndToEndTest(unittest.TestCase):
    def setUp(self):
        self._saved = config.DB_PATH
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        config.DB_PATH = self._saved

    def _start(self, env, port):
        e = {**CLEAN_ENV, **env, "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
        log = open(Path(env["DB_PATH"]).parent / "server.log", "w")
        p = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
                             cwd=str(ROOT), env=e, stdout=log, stderr=subprocess.STDOUT)
        self.procs.append(p)
        for _ in range(120):
            try:
                if _call(f"http://127.0.0.1:{port}/api/auth/config")[0] == 200:
                    return
            except (urllib.error.URLError, ConnectionError, OSError):
                pass
            if p.poll() is not None:
                break
            time.sleep(0.5)
        self.fail("console did not start: " + (Path(env["DB_PATH"]).parent / "server.log").read_text()[-2000:])

    def test_push_from_laptop_to_vm(self):
        laptop_db = _fresh_db("e2e-laptop")
        _seed_laptop(laptop_db)
        vm_db = _fresh_db("e2e-vm")
        lport, vport = _free_port(), _free_port()
        token = mirror.new_token()
        self._start({"DB_PATH": str(vm_db), "EDR_ROLE": "mirror", "EDR_MIRROR_TOKEN": token}, vport)
        self._start({"DB_PATH": str(laptop_db), "EDR_MIRROR_URL": f"http://127.0.0.1:{vport}", "EDR_MIRROR_TOKEN": token,
                     "EDR_MIRROR_SECONDS": "3600", "EDR_MIRROR_NAME": "Test laptop"}, lport)
        lap = f"http://127.0.0.1:{lport}"
        vm = f"http://127.0.0.1:{vport}"
        self.assertEqual(_call(vm + "/api/mirror/status")[1]["banner"]["last_snapshot_at"], None)
        code, body = _call(lap + "/api/mirror/push-now", "POST", {})
        self.assertEqual(code, 200, body)
        st = {}
        for _ in range(120):
            st = _call(lap + "/api/mirror/status")[1]["push"]
            if st.get("last_result") in ("ok", "failed") and not st.get("running"):
                break
            time.sleep(0.5)
        self.assertEqual(st.get("last_result"), "ok", st)
        banner = _call(vm + "/api/mirror/status")[1]["banner"]
        self.assertIn("Read-only copy of Test laptop", banner["text"])
        code, hosts = _call(vm + "/api/hosts")
        self.assertEqual(code, 200)
        self.assertIn("LAPTOP-HOST-1", json.dumps(hosts))
        code, body = _call(vm + "/api/lobs", "POST", {"name": "nope"})
        self.assertEqual((code, body.get("detail")), (403, "mirror_read_only"))
        c = sqlite3.connect(vm_db)
        secret = c.execute("SELECT value FROM settings WHERE key='falcon_client_secret'").fetchone()[0]
        c.close()
        self.assertEqual(secret, "")
        # a second push of unchanged data sends nothing
        _call(lap + "/api/mirror/push-now", "POST", {})
        for _ in range(60):
            time.sleep(0.5)
            st = _call(lap + "/api/mirror/status")[1]["push"]
            if not st.get("running") and st.get("last_result") == "unchanged":
                break
        self.assertEqual(st.get("last_result"), "unchanged", st)
        # a wrong token is refused
        bad = {"Authorization": "Bearer edm_wrong"}
        self.assertEqual(_call(vm + "/api/mirror/hello", "POST", {}, bad)[0], 401)
        meta = base64.urlsafe_b64encode(b"{}").decode()
        self.assertEqual(_call(vm + "/api/mirror/snapshot", "POST", {}, {**bad, "X-Mirror-SHA256": "0" * 64,
                                                                         "X-Mirror-Meta": meta})[0], 401)


if __name__ == "__main__":
    unittest.main()
