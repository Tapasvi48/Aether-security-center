"""Aether Portal tests (easm/portal/): sign-in, CSRF, rate limit, users and per-console roles, the pt1 ticket, the
hand-off redirect, last-admin protection and the revoke push. Every test uses its own throw-away SQLite file.
Run:  python -m unittest discover -s easm/tests -t ."""
import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import tempfile
import time
import unittest
from unittest import mock
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit

from easm.portal import __main__ as portal_cli
from easm.portal import app as portal_app
from easm.portal import store as portal_store
from easm.portal import ticket

PW = "correct-horse-battery"
EASM_SECRET = "e" * 64
VULN_SECRET = "v" * 64
_TMP = None


def setUpModule():
    global _TMP
    _TMP = tempfile.mkdtemp(prefix="easm-portal-test-")


def tearDownModule():
    shutil.rmtree(_TMP, ignore_errors=True)


def _db_path():
    return os.path.join(_TMP, f"portal-{time.time_ns()}.db")


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------------------------------------------------------------------------------------------------- ticket
class TicketTests(unittest.TestCase):
    def mint(self, **kw):
        args = dict(typ="login", aud="easm", sub=7, username="alice", name="Alice A", email="a@x.io", role="viewer")
        args.update(kw)
        return ticket.mint(EASM_SECRET, **args)

    def test_format_is_exactly_pt1(self):
        tok = self.mint(now=1_700_000_000)
        prefix, body, sig = tok.split(".")
        self.assertEqual(prefix, "pt1")
        self.assertNotIn("=", tok)
        # independent re-computation of the contract
        want = base64.urlsafe_b64encode(hmac.new(EASM_SECRET.encode("utf-8"), f"pt1.{body}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        self.assertEqual(sig, want)
        raw = _b64d(body).decode()
        self.assertNotIn('", "', raw)   # compact separators
        self.assertNotIn('": ', raw)
        p = json.loads(raw)
        self.assertEqual(set(p), {"typ", "iss", "aud", "jti", "iat", "exp", "sub", "username", "email", "name", "role", "org"})
        self.assertEqual((p["typ"], p["iss"], p["aud"], p["sub"], p["role"], p["org"]), ("login", "aether-portal", "easm", "7", "viewer", None))
        self.assertEqual(p["exp"], p["iat"] + 60)
        self.assertEqual(p["iat"], 1_700_000_000)
        self.assertRegex(p["jti"], r"^[0-9a-f]{32}$")
        self.assertEqual(raw, json.dumps(p, separators=(",", ":")))

    def test_round_trip_and_rejections(self):
        tok = self.mint(org=None)
        p = ticket.verify(tok, EASM_SECRET, aud="easm", typ="login")
        self.assertEqual(p["username"], "alice")
        with self.assertRaisesRegex(ticket.TicketError, "another console"):
            ticket.verify(tok, EASM_SECRET, aud="vuln")
        with self.assertRaisesRegex(ticket.TicketError, "signature"):
            ticket.verify(tok, VULN_SECRET, aud="easm")           # the other console's secret
        with self.assertRaisesRegex(ticket.TicketError, "type"):
            ticket.verify(tok, EASM_SECRET, aud="easm", typ="revoke")
        prefix, body, sig = tok.split(".")
        forged = json.loads(_b64d(body))
        forged["role"] = "admin"
        fb = base64.urlsafe_b64encode(json.dumps(forged, separators=(",", ":")).encode()).rstrip(b"=").decode()
        with self.assertRaises(ticket.TicketError):
            ticket.verify(f"pt1.{fb}.{sig}", EASM_SECRET, aud="easm")
        for bad in ("", "pt1", "pt1..", "pt2." + body + "." + sig, tok + ".x", None, 5, "pt1.!!.!!", "x" * 5000):
            with self.assertRaises(ticket.TicketError):
                ticket.verify(bad, EASM_SECRET, aud="easm")

    def test_short_secret_turns_the_feature_off(self):
        self.assertFalse(ticket.secret_ok("x" * 31))
        self.assertTrue(ticket.secret_ok("x" * 32))
        with self.assertRaises(ticket.TicketError):
            ticket.mint("short", typ="login", aud="easm", sub=1, username="a", role="viewer")
        tok = self.mint()
        with self.assertRaises(ticket.TicketError):
            ticket.verify(tok, "", aud="easm")

    def test_time_window(self):
        now = 1_700_000_000
        tok = self.mint(now=now)
        ticket.verify(tok, EASM_SECRET, aud="easm", now=now + 60 + 30)          # inside exp + leeway
        with self.assertRaisesRegex(ticket.TicketError, "expired"):
            ticket.verify(tok, EASM_SECRET, aud="easm", now=now + 60 + 31)
        ticket.verify(tok, EASM_SECRET, aud="easm", now=now - 30)               # clock skew tolerated
        with self.assertRaisesRegex(ticket.TicketError, "future"):
            ticket.verify(tok, EASM_SECRET, aud="easm", now=now - 31)
        long_lived = ticket.sign({"typ": "login", "iss": "aether-portal", "aud": "easm", "jti": "a" * 32, "iat": now,
                                  "exp": now + 3600, "sub": "1", "username": "a", "email": None, "name": "a",
                                  "role": "admin", "org": None}, EASM_SECRET)
        with self.assertRaises(ticket.TicketError):
            ticket.verify(long_lived, EASM_SECRET, aud="easm", now=now)

    def test_revoke_tickets_and_replay_guard(self):
        tok = ticket.mint(EASM_SECRET, typ="revoke", aud="easm", sub=3, username="bob", role="admin")
        p = ticket.verify(tok, EASM_SECRET, aud="easm", typ="revoke")
        self.assertIsNone(p["role"])
        g = ticket.ReplayGuard()
        login = self.mint()
        ticket.verify(login, EASM_SECRET, aud="easm", replay=g)
        with self.assertRaisesRegex(ticket.TicketError, "already used"):
            ticket.verify(login, EASM_SECRET, aud="easm", replay=g)
        with self.assertRaises(ValueError):
            ticket.mint(EASM_SECRET, typ="login", aud="easm", sub=1, username="a", role=None)
        with self.assertRaises(ValueError):
            ticket.mint(EASM_SECRET, typ="login", aud="other", sub=1, username="a", role="viewer")


# ---------------------------------------------------------------------------------------------------- API base
class PortalBase(unittest.TestCase):
    ENV = {}

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls.TestClient = TestClient

    def setUp(self):
        env = {"PORTAL_ADMIN_USER": "root", "PORTAL_ADMIN_PASSWORD": PW, "PORTAL_COOKIE_SECURE": "auto",
               "PORTAL_TRUST_PROXY": "0", "PORTAL_EASM_SECRET": EASM_SECRET, "PORTAL_VULN_SECRET": VULN_SECRET,
               "PORTAL_EASM_URL": "", "PORTAL_VULN_URL": "", "PORTAL_EASM_INTERNAL_URL": "", "PORTAL_VULN_INTERNAL_URL": "",
               "PORTAL_LOGIN_MAX_FAILS": "5", "PORTAL_LOGIN_MAX_FAILS_PER_IP": "20"}
        env.update(self.ENV)
        self._env = mock.patch.dict(os.environ, env)
        self._env.start()
        self.out = io.StringIO()
        self.app = portal_app.create_app(_db_path(), out=self.out)
        self.store = self.app.state.store

    def tearDown(self):
        self.store.close()
        self._env.stop()

    def client(self):
        return self.TestClient(self.app)

    def login(self, username="root", password=PW):
        c = self.client()
        r = c.post("/api/portal/login", json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        c.headers["X-CSRF-Token"] = c.cookies.get(portal_app.CSRF_COOKIE)
        return c

    def make_user(self, username, *, portal_role="user", roles=None, must_change=False, email=None):
        uid = self.store.create_user(username, PW, portal_role=portal_role, roles=roles or {}, must_change=must_change,
                                     email=email, created_by="test")
        return uid

    def audit_actions(self):
        return [r["action"] for r in self.store.rows("SELECT action FROM audit_log ORDER BY id")]


# ---------------------------------------------------------------------------------------------------- sign-in
class LoginTests(PortalBase):
    def test_page_and_health_are_public_api_is_not(self):
        c = self.client()
        r = c.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Aether", r.text)
        csp = r.headers["content-security-policy"]
        self.assertIn("script-src 'sha256-", csp)
        self.assertNotIn("unsafe-inline' ;", csp)
        self.assertNotRegex(r.text, r"\son(click|load|submit|error)=")        # no inline handlers (CSP would block them)
        self.assertNotRegex(r.text, r"(src|href)=\"https?://")                 # nothing from the internet
        self.assertEqual(c.get("/api/portal/health").json()["ok"], True)
        self.assertEqual(c.get("/api/portal/me").status_code, 401)
        self.assertEqual(c.get("/api/portal/users").status_code, 401)

    def test_login_sets_hardened_cookies_with_portal_names(self):
        c = self.client()
        r = c.post("/api/portal/login", json={"username": "ROOT", "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        cookies = r.headers.get_list("set-cookie")
        sess = [h for h in cookies if h.startswith("portal_session=")][0].lower()
        self.assertIn("httponly", sess)
        self.assertIn("samesite=strict", sess)
        csrf = [h for h in cookies if h.startswith("portal_csrf=")][0].lower()
        self.assertNotIn("httponly", csrf)
        self.assertFalse(any(h.startswith("easm_") for h in cookies))
        tok = c.cookies.get("portal_session")
        self.assertIsNone(self.store.one("SELECT 1 FROM sessions WHERE id=?", (tok,)))   # only the hash is stored
        me = c.get("/api/portal/me").json()
        self.assertEqual((me["username"], me["portal_role"]), ("root", "admin"))
        self.assertEqual({a["id"]: a["role"] for a in me["apps"]}, {"easm": "admin", "vuln": "admin"})   # bootstrap admin
        self.assertIn("login", self.audit_actions())

    def test_bad_credentials_and_disabled_user(self):
        c = self.client()
        self.assertEqual(c.post("/api/portal/login", json={"username": "root", "password": "wrong-wrong-wrong"}).status_code, 401)
        self.assertEqual(c.post("/api/portal/login", json={"username": "nobody", "password": PW}).status_code, 401)
        uid = self.make_user("dana")
        self.store.update_user(uid, {"disabled": 1})
        self.assertEqual(c.post("/api/portal/login", json={"username": "dana", "password": PW}).status_code, 401)
        self.assertIsNone(c.cookies.get("portal_session"))

    def test_cross_site_login_refused(self):
        r = self.client().post("/api/portal/login", json={"username": "root", "password": PW},
                               headers={"Origin": "http://testserver:8770"})   # a console page on another port
        self.assertEqual(r.status_code, 403)

    def test_rate_limit(self):
        c = self.client()
        for _ in range(5):
            self.assertEqual(c.post("/api/portal/login", json={"username": "root", "password": "nope-nope-nope"}).status_code, 401)
        r = c.post("/api/portal/login", json={"username": "root", "password": PW})
        self.assertEqual(r.status_code, 429)
        self.assertIn("Retry-After", r.headers)
        self.assertEqual(self.store.one("SELECT status FROM audit_log ORDER BY id DESC LIMIT 1")["status"], 429)
        self.app.state.limiter.reset()
        self.assertEqual(c.post("/api/portal/login", json={"username": "root", "password": PW}).status_code, 200)

    def test_csrf_on_writes(self):
        c = self.login()
        body = {"username": "eve2", "roles": {}}
        good = c.headers.pop("X-CSRF-Token")
        self.assertEqual(c.post("/api/portal/users", json=body).status_code, 403)
        self.assertEqual(c.post("/api/portal/users", json=body, headers={"X-CSRF-Token": "forged"}).status_code, 403)
        self.assertEqual(c.post("/api/portal/users", json=body, headers={"X-CSRF-Token": good,
                                                                          "Origin": "http://testserver:8770"}).status_code, 403)
        self.assertIsNone(self.store.user_by_name("eve2"))
        self.assertEqual(c.post("/api/portal/users", json=body, headers={"X-CSRF-Token": good}).status_code, 200)
        denied = self.store.rows("SELECT * FROM audit_log WHERE status=403 AND detail LIKE '%csrf%'")
        self.assertEqual(len(denied), 3)

    def test_logout_ends_the_session(self):
        c = self.login()
        self.assertEqual(c.post("/api/portal/logout").status_code, 200)
        self.assertEqual(c.get("/api/portal/me").status_code, 401)

    def test_change_password_signs_out_other_sessions(self):
        a, b = self.login(), self.login()
        self.assertEqual(a.post("/api/portal/password", json={"current": "nope-nope-nope", "new": "another-long-pass"}).status_code, 400)
        self.assertEqual(a.post("/api/portal/password", json={"current": PW, "new": "short"}).status_code, 400)
        self.assertEqual(a.post("/api/portal/password", json={"current": PW, "new": "another-long-pass"}).status_code, 200)
        self.assertEqual(a.get("/api/portal/me").status_code, 200)
        self.assertEqual(b.get("/api/portal/me").status_code, 401)
        self.login(password="another-long-pass")


class BootstrapTests(unittest.TestCase):
    def test_generated_password_printed_once_and_must_change(self):
        from fastapi.testclient import TestClient
        with mock.patch.dict(os.environ, {"PORTAL_ADMIN_USER": "", "PORTAL_ADMIN_PASSWORD": "", "PORTAL_EASM_SECRET": EASM_SECRET}):
            out = io.StringIO()
            app = portal_app.create_app(_db_path(), out=out)
            m = re.search(r"One-time password: (\S+)", out.getvalue())
            self.assertIsNotNone(m)
            pw = m.group(1)
            row = app.state.store.user_by_name("admin")
            self.assertEqual((row["portal_role"], row["must_change"]), ("admin", 1))
            self.assertNotIn(pw, row["password_hash"])
            out2 = io.StringIO()
            self.assertIsNone(app.state.store.bootstrap(out=out2))   # only on the first run
            self.assertEqual(out2.getvalue(), "")
            c = TestClient(app)
            r = c.post("/api/portal/login", json={"username": "admin", "password": pw})
            self.assertTrue(r.json()["user"]["must_change"])
            c.headers["X-CSRF-Token"] = c.cookies.get("portal_csrf")
            self.assertEqual(c.get("/api/portal/me").status_code, 200)
            r = c.get("/api/portal/users")
            self.assertEqual((r.status_code, r.json()["code"]), (403, "password_change_required"))
            r = c.get("/api/portal/go/easm", follow_redirects=False)
            self.assertEqual((r.status_code, r.headers["location"]), (303, "/"))
            self.assertEqual(c.post("/api/portal/password", json={"current": pw, "new": "brand-new-password"}).status_code, 200)
            self.assertEqual(c.get("/api/portal/users").status_code, 200)
            app.state.store.close()


# ---------------------------------------------------------------------------------------------------- users + roles
class UserAdminTests(PortalBase):
    def test_create_list_edit_reset_delete(self):
        c = self.login()
        r = c.post("/api/portal/users", json={"username": "bob", "display_name": "Bob B", "email": "Bob@Example.com",
                                              "portal_role": "user", "roles": {"easm": "viewer", "vuln": {"role": "analyst"}}})
        self.assertEqual(r.status_code, 200, r.text)
        j = r.json()
        pw = j["password"]                                     # generated, shown once
        self.assertEqual(j["user"]["email"], "bob@example.com")
        self.assertEqual(j["user"]["roles"], {"easm": {"role": "viewer", "org": None}, "vuln": {"role": "analyst", "org": None}})
        self.assertTrue(j["user"]["must_change"])
        uid = j["user"]["id"]
        self.assertNotIn(pw, json.dumps(self.store.rows("SELECT * FROM users")))
        self.assertNotIn(pw, json.dumps(self.store.rows("SELECT * FROM audit_log")))
        self.assertEqual(c.post("/api/portal/users", json={"username": "BOB"}).status_code, 400)            # taken
        self.assertEqual(c.post("/api/portal/users", json={"username": "bob2", "email": "bob@example.com"}).status_code, 400)
        self.assertEqual(c.post("/api/portal/users", json={"username": "x"}).status_code, 400)
        self.assertEqual(c.post("/api/portal/users", json={"username": "carl", "password": "short"}).status_code, 400)
        self.assertEqual(c.post("/api/portal/users", json={"username": "carl", "email": "not-an-email"}).status_code, 400)
        self.assertEqual(c.post("/api/portal/users", json={"username": "carl", "portal_role": "owner"}).status_code, 400)
        rows = c.get("/api/portal/users").json()["rows"]
        self.assertEqual([u["username"] for u in rows], ["bob", "root"])
        r = c.put(f"/api/portal/users/{uid}", json={"display_name": "Robert", "email": "", "must_change": False})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["user"]["display_name"], r.json()["user"]["email"]), ("Robert", None))
        b = self.client()
        self.assertEqual(b.post("/api/portal/login", json={"username": "bob", "password": pw}).status_code, 200)
        r = c.post(f"/api/portal/users/{uid}/reset-password")
        self.assertEqual(r.status_code, 200)
        new_pw = r.json()["password"]
        self.assertEqual(b.get("/api/portal/me").status_code, 401)                 # sessions ended
        self.assertEqual(self.client().post("/api/portal/login", json={"username": "bob", "password": pw}).status_code, 401)
        self.assertTrue(self.client().post("/api/portal/login", json={"username": "bob", "password": new_pw}).json()["user"]["must_change"])
        self.assertEqual(c.post(f"/api/portal/users/{self.store.user_by_name('root')['id']}/reset-password").status_code, 400)
        self.assertEqual(c.delete(f"/api/portal/users/{uid}").status_code, 200)
        self.assertIsNone(self.store.user(uid))
        self.assertEqual(self.store.rows("SELECT * FROM project_roles WHERE user_id=?", (uid,)), [])
        self.assertEqual(c.delete("/api/portal/users/9999").status_code, 404)
        acts = self.audit_actions()
        for a in ("POST /api/portal/users", "PUT /api/portal/users/{uid}", "POST /api/portal/users/{uid}/reset-password",
                  "DELETE /api/portal/users/{uid}"):
            self.assertIn(a, acts)
        audit = c.get("/api/portal/audit?q=bob").json()
        self.assertGreater(audit["total"], 0)

    def test_non_admin_cannot_manage(self):
        self.make_user("vic", roles={"easm": "viewer"})
        c = self.login("vic")
        self.assertEqual(c.get("/api/portal/users").status_code, 403)
        self.assertEqual(c.get("/api/portal/audit").status_code, 403)
        self.assertEqual(c.post("/api/portal/users", json={"username": "x2"}).status_code, 403)
        self.assertEqual(c.put("/api/portal/users/1", json={"portal_role": "user"}).status_code, 403)
        me = c.get("/api/portal/me").json()
        self.assertEqual({a["id"]: a["role"] for a in me["apps"]}, {"easm": "viewer", "vuln": "none"})
        self.assertTrue(self.store.rows("SELECT * FROM audit_log WHERE actor='vic' AND status=403"))

    def test_per_project_role_rules(self):
        c = self.login()
        bad = [{"easm": "analyst"}, {"easm": "oem"}, {"vuln": "owner"}, {"vuln": {"role": "oem"}}, {"vuln": {"role": "msp", "org": "  "}},
               {"other": "viewer"}, ["easm"], {"vuln": {"role": "oem", "org": "x" * 121}}]
        for roles in bad:
            r = c.post("/api/portal/users", json={"username": "rita", "roles": roles})
            self.assertEqual(r.status_code, 400, roles)
        r = c.post("/api/portal/users", json={"username": "rita", "roles": {"easm": "admin", "vuln": {"role": "oem", "org": "Acme Corp"}}})
        self.assertEqual(r.status_code, 200, r.text)
        uid = r.json()["user"]["id"]
        self.assertEqual(self.store.roles_of(uid)["vuln"], {"role": "oem", "org": "Acme Corp"})
        r = c.put(f"/api/portal/users/{uid}", json={"roles": {"vuln": {"role": "msp", "org": "MSP One"}}})
        self.assertEqual(self.store.roles_of(uid)["vuln"], {"role": "msp", "org": "MSP One"})
        self.assertEqual(self.store.roles_of(uid)["easm"]["role"], "admin")      # untouched project stays
        r = c.put(f"/api/portal/users/{uid}", json={"roles": {"vuln": {"role": "viewer", "org": "ignored"}}})
        self.assertEqual(self.store.roles_of(uid)["vuln"], {"role": "viewer", "org": None})   # org only for oem / msp
        c.put(f"/api/portal/users/{uid}", json={"roles": {"easm": "none"}})
        self.assertEqual(self.store.roles_of(uid)["easm"]["role"], "none")
        self.assertIsNone(self.store.project_role(uid, "easm"))
        for proj, roles in (("easm", ("none", "viewer", "admin")), ("vuln", ("none", "viewer", "analyst", "admin", "oem", "msp"))):
            self.assertEqual(portal_store.PROJECTS[proj]["roles"], roles)


class LastAdminTests(PortalBase):
    def test_last_active_admin_is_protected(self):
        c = self.login()
        root = self.store.user_by_name("root")["id"]
        self.assertEqual(c.put(f"/api/portal/users/{root}", json={"portal_role": "user"}).status_code, 400)
        self.assertEqual(c.put(f"/api/portal/users/{root}", json={"disabled": True}).status_code, 400)
        self.assertEqual(c.delete(f"/api/portal/users/{root}").status_code, 400)
        ann = self.make_user("ann", portal_role="admin")
        self.store.update_user(ann, {"disabled": 1})                  # a disabled admin does not count
        self.assertEqual(c.put(f"/api/portal/users/{root}", json={"portal_role": "user"}).status_code, 400)
        self.assertEqual(c.put(f"/api/portal/users/{ann}", json={"disabled": False}).status_code, 200)
        self.assertEqual(c.put(f"/api/portal/users/{root}", json={"disabled": True}).status_code, 400)   # never yourself
        self.assertEqual(c.delete(f"/api/portal/users/{root}").status_code, 400)
        a = self.login("ann")
        self.assertEqual(a.put(f"/api/portal/users/{root}", json={"portal_role": "user"}).status_code, 200)
        self.assertEqual(c.get("/api/portal/users").status_code, 403)    # root's own session now sees the new role
        self.assertEqual(a.put(f"/api/portal/users/{ann}", json={"portal_role": "user"}).status_code, 400)
        self.assertEqual(a.delete(f"/api/portal/users/{root}").status_code, 200)
        self.assertEqual(self.store.active_admins(), 1)

    def test_break_glass_cli(self):
        path = _db_path()
        with mock.patch.dict(os.environ, {"PORTAL_DB_PATH": path}):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(portal_cli.main(["--reset-admin", "rescue"]), 0)
            pw = re.search(r"One-time password: (\S+)", buf.getvalue()).group(1)
            st = portal_store.Store(path).init()
            u = st.user_by_name("rescue")
            self.assertEqual((u["portal_role"], u["must_change"], u["disabled"]), ("admin", 1, 0))
            from easm.portal import security
            self.assertTrue(security.verify_password(pw, u["password_hash"]))
            st.update_user(u["id"], {"disabled": 1, "portal_role": "user"})
            with contextlib.redirect_stdout(io.StringIO()):
                portal_cli.main(["--reset-admin", "rescue"])
            u = st.user_by_name("rescue")
            self.assertEqual((u["portal_role"], u["disabled"]), ("admin", 0))
            st.close()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(portal_cli.main(["--new-secret"]), 0)
        self.assertRegex(buf.getvalue().strip(), r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------------------------------- hand-off
class GoTests(PortalBase):
    def _ticket_from(self, r, aud, secret):
        self.assertEqual(r.status_code, 302, r.text)
        loc = urlsplit(r.headers["location"])
        tok = parse_qs(loc.query)["ticket"][0]
        return loc, ticket.verify(tok, secret, aud=aud, typ="login")

    def test_redirect_carries_valid_ticket_with_role(self):
        uid = self.make_user("vic", roles={"easm": "viewer", "vuln": {"role": "oem", "org": "Acme"}}, email="vic@x.io")
        c = self.login("vic")
        r = c.get("/api/portal/go/easm", follow_redirects=False, headers={"Host": "10.0.0.5:8700"})
        loc, p = self._ticket_from(r, "easm", EASM_SECRET)
        self.assertEqual((loc.scheme, loc.netloc, loc.path), ("http", "10.0.0.5:8770", "/api/easm/auth/portal"))
        self.assertEqual((p["aud"], p["role"], p["sub"], p["username"], p["email"], p["org"]), ("easm", "viewer", str(uid), "vic", "vic@x.io", None))
        self.assertEqual(r.headers.get("cache-control"), "no-store")
        r = c.get("/api/portal/go/vuln", follow_redirects=False, headers={"Host": "vm.local:8700"})
        loc, p = self._ticket_from(r, "vuln", VULN_SECRET)
        self.assertEqual((loc.netloc, loc.path), ("vm.local:8080", "/api/auth/portal"))
        self.assertEqual((p["role"], p["org"]), ("oem", "Acme"))
        with self.assertRaises(ticket.TicketError):                    # the EASM secret cannot open VulnManagement
            ticket.verify(parse_qs(loc.query)["ticket"][0], EASM_SECRET, aud="vuln")
        opens = self.store.rows("SELECT * FROM audit_log WHERE action LIKE 'open %' AND status=302")
        self.assertEqual(len(opens), 2)
        self.assertNotIn("pt1.", json.dumps(opens))                    # the ticket itself is never logged

    def test_configured_url_ipv6_and_bad_host(self):
        self.make_user("vic", roles={"easm": "viewer"})
        c = self.login("vic")
        loc, _ = self._ticket_from(c.get("/api/portal/go/easm", follow_redirects=False, headers={"Host": "[::1]:8700"}), "easm", EASM_SECRET)
        self.assertEqual(loc.netloc, "[::1]:8770")
        loc, _ = self._ticket_from(c.get("/api/portal/go/easm", follow_redirects=False, headers={"Host": "evil<x>"}), "easm", EASM_SECRET)
        self.assertNotIn("evil", loc.netloc)
        with mock.patch.dict(os.environ, {"PORTAL_EASM_URL": "https://easm.example.org/"}):
            loc, _ = self._ticket_from(c.get("/api/portal/go/easm", follow_redirects=False), "easm", EASM_SECRET)
            self.assertEqual((loc.scheme, loc.netloc), ("https", "easm.example.org"))

    def test_no_role_unconfigured_unknown_and_signed_out(self):
        self.make_user("vic", roles={"easm": "viewer"})
        c = self.login("vic")
        r = c.get("/api/portal/go/vuln", follow_redirects=False)
        self.assertEqual(r.status_code, 403)
        self.assertIn("No access", r.text)
        self.assertNotIn("location", r.headers)
        with mock.patch.dict(os.environ, {"PORTAL_EASM_SECRET": "too-short"}):
            r = c.get("/api/portal/go/easm", follow_redirects=False)
            self.assertEqual(r.status_code, 503)
            self.assertFalse([a for a in c.get("/api/portal/me").json()["apps"] if a["id"] == "easm"][0]["configured"])
        self.assertEqual(c.get("/api/portal/go/other", follow_redirects=False).status_code, 404)
        r = self.client().get("/api/portal/go/easm", follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/?app=easm"))
        self.assertTrue(self.store.rows("SELECT * FROM audit_log WHERE action='open vuln' AND status=403"))


# ---------------------------------------------------------------------------------------------------- revoke push
class _Resp:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def getcode(self):
        return self.status


class RevokePushTests(PortalBase):
    ENV = {"PORTAL_EASM_INTERNAL_URL": "http://aether-easm:8770", "PORTAL_VULN_INTERNAL_URL": "http://vuln:8000/"}

    def setUp(self):
        super().setUp()
        self.calls = []
        self.opener = mock.Mock()
        self.opener.open.side_effect = self._open
        self._p = mock.patch.object(portal_app, "_OPENER", self.opener)
        self._p.start()

    def tearDown(self):
        self._p.stop()
        super().tearDown()

    def _open(self, req, timeout=None):
        self.calls.append((req.full_url, json.loads(req.data)["ticket"], timeout, req.get_method()))
        return _Resp()

    def test_role_removal_pushes_revoke(self):
        uid = self.make_user("vic", roles={"easm": "viewer", "vuln": "analyst"})
        c = self.login()
        r = c.put(f"/api/portal/users/{uid}", json={"roles": {"easm": "admin"}})   # a change, not a removal
        self.assertEqual((r.status_code, self.calls), (200, []))
        r = c.put(f"/api/portal/users/{uid}", json={"roles": {"easm": "none"}})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(self.calls), 1)
        url, tok, timeout, method = self.calls[0]
        self.assertEqual((url, method), ("http://aether-easm:8770/api/easm/auth/portal/revoke", "POST"))
        self.assertLessEqual(timeout, 3.0)
        p = ticket.verify(tok, EASM_SECRET, aud="easm", typ="revoke")
        self.assertEqual((p["sub"], p["username"], p["role"]), (str(uid), "vic", None))
        self.assertEqual(r.json()["revoke"][0]["ok"], True)
        row = self.store.one("SELECT * FROM audit_log WHERE action='revoke push easm'")
        self.assertEqual(row["status"], 200)
        self.assertNotIn("pt1.", row["detail"])

    def test_disable_and_delete_push_every_console_with_a_role(self):
        uid = self.make_user("vic", roles={"easm": "viewer", "vuln": "analyst"})
        v = self.login("vic")
        c = self.login()
        c.put(f"/api/portal/users/{uid}", json={"disabled": True})
        self.assertEqual(sorted(u for u, *_ in self.calls), ["http://aether-easm:8770/api/easm/auth/portal/revoke",
                                                             "http://vuln:8000/api/auth/portal/revoke"])
        ticket.verify([t for u, t, *_ in self.calls if "vuln" in u][0], VULN_SECRET, aud="vuln", typ="revoke")
        self.assertEqual(v.get("/api/portal/me").status_code, 401)          # portal session gone too
        self.calls.clear()
        c.put(f"/api/portal/users/{uid}", json={"disabled": False})
        self.assertEqual(self.calls, [])
        c.delete(f"/api/portal/users/{uid}")
        self.assertEqual(len(self.calls), 2)

    def test_failures_and_unconfigured_are_audited_not_fatal(self):
        uid = self.make_user("vic", roles={"easm": "viewer", "vuln": "analyst"})
        c = self.login()
        self.opener.open.side_effect = URLError("connection refused")
        with mock.patch.dict(os.environ, {"PORTAL_VULN_INTERNAL_URL": ""}):
            r = c.put(f"/api/portal/users/{uid}", json={"disabled": True})
        self.assertEqual(r.status_code, 200)
        res = {x["project"]: x for x in r.json()["revoke"]}
        self.assertFalse(res["easm"]["ok"])
        self.assertIn("URLError", res["easm"]["error"])
        self.assertIn("no internal URL", res["vuln"]["skipped"])
        rows = {x["action"]: x for x in self.store.rows("SELECT * FROM audit_log WHERE action LIKE 'revoke push %'")}
        self.assertEqual(rows["revoke push easm"]["status"], 0)
        self.assertIn("skipped", rows["revoke push vuln"]["detail"])

    def test_slow_console_does_not_hold_the_request(self):
        uid = self.make_user("vic", roles={"easm": "viewer"})
        c = self.login()

        def slow(req, timeout=None):
            time.sleep(1.5)
            return _Resp()
        self.opener.open.side_effect = slow
        with mock.patch.object(portal_app, "PUSH_DEADLINE", 0.3):
            t0 = time.monotonic()
            r = c.delete(f"/api/portal/users/{uid}")
            took = time.monotonic() - t0
        self.assertEqual(r.status_code, 200)
        self.assertLess(took, 1.2)
        self.assertTrue(r.json()["revoke"][0]["pending"])
        time.sleep(1.6)    # the push finishes in the background and is still audited
        self.assertEqual(self.store.one("SELECT status FROM audit_log WHERE action='revoke push easm'")["status"], 200)


if __name__ == "__main__":
    unittest.main()
