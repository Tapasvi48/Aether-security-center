"""Aether Portal sign-in tests (easm/portalsso.py + the portal routes in easm/auth.py).

Tickets are minted here by a small helper that follows the shared contract (pt1 + base64url JSON + HMAC-SHA256), so a
change to the format on either side shows up as a failing test. No network.

Run:  python -m unittest discover -s easm/tests -t ."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

from easm import auth, basepath, db, mirror, portalsso
from . import test_auth
from .test_auth import ApiAuthBase, PW

SECRET = "portal-easm-shared-secret-0123456789abcdef"   # >= 32 characters
REDEEM = "/api/easm/auth/portal"
REVOKE = "/api/easm/auth/portal/revoke"


def setUpModule():
    test_auth.setUpModule()


def tearDownModule():
    test_auth.tearDownModule()


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def mint(sub="7", username="pam", role="viewer", typ="login", aud="easm", iss="aether-portal", secret=SECRET,
         iat=None, exp=None, jti=None, email=None, name="Pam Portal", **extra):
    """A ticket exactly as the contract describes it."""
    iat = int(time.time()) if iat is None else iat
    payload = {"typ": typ, "iss": iss, "aud": aud, "jti": jti or secrets.token_hex(16), "iat": iat,
               "exp": iat + 60 if exp is None else exp, "sub": sub, "username": username, "email": email,
               "name": name, "role": role if typ == "login" else None, "org": None, **extra}
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64(hmac.new(secret.encode("utf-8"), ("pt1." + body).encode(), hashlib.sha256).digest())
    return "pt1." + body + "." + sig


class PortalBase(ApiAuthBase):
    def setUp(self):
        super().setUp()
        self._penv = mock.patch.dict(os.environ, {"PORTAL_SECRET": SECRET, "PORTAL_URL": "", "PORTAL_ONLY": ""})
        self._penv.start()
        self.addCleanup(self._penv.stop)

    def redeem(self, ticket, client=None):
        c = client or self.client()
        r = c.get(REDEEM, params={"ticket": ticket}, follow_redirects=False)
        return c, r

    def signed_in(self, ticket):
        c, r = self.redeem(ticket)
        self.assertEqual(r.status_code, 302, r.text)
        self.assertEqual(r.headers["location"], basepath.url("/"))
        c.headers["X-CSRF-Token"] = c.cookies.get(auth.CSRF_COOKIE)
        return c

    def last_audit(self, action):
        return db.one("SELECT * FROM audit_log WHERE action=? ORDER BY id DESC LIMIT 1", (action,))


class VerifyTests(unittest.TestCase):
    """portalsso.verify on its own (the database only holds the used ticket ids)."""

    def setUp(self):
        test_auth._fresh_db()
        self._env = mock.patch.dict(os.environ, {"PORTAL_SECRET": SECRET})
        self._env.start()
        self.addCleanup(self._env.stop)

    def refused(self, token, typ="login", why=""):
        with self.assertRaises(portalsso.TicketError) as cm:
            portalsso.verify(token, typ=typ)
        if why:
            self.assertIn(why, str(cm.exception))

    def test_good_ticket(self):
        p = portalsso.verify(mint(), typ="login")
        self.assertEqual((p["sub"], p["username"], p["role"], p["aud"]), ("7", "pam", "viewer", "easm"))

    def test_signature_audience_issuer_type(self):
        self.refused(mint(secret=SECRET + "x"), why="bad signature")
        t = mint().split(".")
        self.refused(".".join([t[0], t[1], t[2][:-2] + ("AA" if not t[2].endswith("AA") else "BB")]), why="bad signature")
        self.refused(mint(aud="vuln"), why="another console")
        self.refused(mint(iss="someone-else"), why="issuer")
        self.refused(mint(typ="revoke"), typ="login", why="type")
        self.refused(mint(typ="login"), typ="revoke", why="type")
        for junk in ("", "pt1", "pt1.a.b.c", "pt2." + mint().split(".", 1)[1], "pt1.!!.??", "x" * 9000):
            self.refused(junk)

    def test_times(self):
        now = int(time.time())
        self.refused(mint(iat=now - 200, exp=now - 140), why="expired")
        self.refused(mint(iat=now + 120), why="future")
        self.refused(mint(iat=now, exp=now + 3600), why="times")             # far longer than a portal ticket lives
        self.refused(mint(iat=now, exp=now - 1), why="times")
        self.refused(mint(iat=str(now), exp=now + 60), why="times")
        portalsso.verify(mint(iat=now - 80, exp=now - 20), typ="login")    # inside the 30 s skew

    def test_replayed_jti_is_refused(self):
        tok = mint()
        portalsso.verify(tok, typ="login")
        self.refused(tok, why="already used")
        self.refused(mint(jti="NOT-HEX"), why="ticket id")
        row = db.one("SELECT keep_until FROM portal_jti")
        self.assertGreater(row["keep_until"], time.time() + 300)          # kept until exp + 300 s

    def test_forged_tickets_do_not_spend_ticket_ids(self):
        jti = secrets.token_hex(16)
        self.refused(mint(jti=jti, secret="w" * 40))
        portalsso.verify(mint(jti=jti), typ="login")                       # the real one still works

    def test_short_or_missing_secret_turns_it_off(self):
        for s in ("", "short-secret", "x" * 31):
            with mock.patch.dict(os.environ, {"PORTAL_SECRET": s}):
                self.assertFalse(portalsso.enabled())
                with self.assertRaises(portalsso.TicketError):
                    portalsso.verify(mint(secret=s or "x"), typ="login")
        self.assertTrue(portalsso.enabled())


class RedeemTests(PortalBase):
    def test_good_ticket_gives_a_session_with_the_portal_role(self):
        c = self.signed_in(mint(sub="41", username="pam", role="viewer", email="pam@corp.example", name="Pam P"))
        me = c.get("/api/easm/auth/me").json()
        self.assertEqual((me["username"], me["role"], me["source"], me["login_via"]), ("pam", "viewer", "portal", "portal"))
        self.assertFalse(me["has_password"])
        self.assertTrue(me["portal_linked"])
        u = auth.get_user("pam")
        self.assertEqual((u["portal_sub"], u["email"], u["display_name"], u["created_by"]), ("41", "pam@corp.example", "Pam P", "portal"))
        self.assertEqual(c.get("/api/easm/overview").status_code, 200)
        self.assertEqual(c.post("/api/easm/targets", json={"value": "198.18.0.0/30"}).status_code, 403)   # viewer
        a = self.last_audit("portal sign-in")
        self.assertEqual((a["via"], a["status"], a["actor"]), ("portal", 302, "pam"))
        sess = db.one("SELECT login_via FROM sessions WHERE user_id=?", (u["id"],))
        self.assertEqual(sess["login_via"], "portal")

    def test_cookies_are_the_hardened_easm_ones(self):
        _c, r = self.redeem(mint())
        cookies = r.headers.get_list("set-cookie")
        sess = [h for h in cookies if h.startswith(auth.SESSION_COOKIE + "=")][0].lower()
        self.assertIn("httponly", sess)
        self.assertIn("samesite=strict", sess)
        self.assertEqual(r.headers.get("cache-control"), "no-store")

    def test_refusals_show_an_error_page_with_a_way_back_and_are_audited(self):
        now = int(time.time())
        used = mint()
        self.redeem(used)
        for tok, status, why in ((mint(aud="vuln"), 401, "another console"), (mint(secret="z" * 40), 401, "bad signature"),
                                 (mint(iat=now - 300, exp=now - 240), 401, "expired"), (used, 401, "already used"),
                                 ("", 401, "no ticket"), (mint(role="none"), 403, "no role"),
                                 (mint(role="superuser"), 403, "no role")):
            c, r = self.redeem(tok)
            self.assertEqual(r.status_code, status, (why, r.text))
            self.assertIn("Sign-in through the portal failed", r.text)
            self.assertIn(why, r.text)
            self.assertIn('href="http://testserver:8700/"', r.text)          # same host, port 8700
            self.assertIsNone(c.cookies.get(auth.SESSION_COOKIE))
            a = self.last_audit("portal sign-in")
            self.assertEqual((a["via"], a["status"]), ("portal", status))
            self.assertIn(why, a["detail"])

    def test_error_page_uses_portal_url_and_escapes(self):
        with mock.patch.dict(os.environ, {"PORTAL_URL": "https://portal.corp.example:8443/"}):
            _c, r = self.redeem(mint(secret="q" * 40))
        self.assertIn('href="https://portal.corp.example:8443/"', r.text)
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])
        with mock.patch.dict(os.environ, {"PORTAL_URL": "javascript:alert(1)"}):
            self.assertEqual(portalsso.portal_url(), "")

    def test_short_secret_refuses_everything(self):
        with mock.patch.dict(os.environ, {"PORTAL_SECRET": "too-short"}):
            _c, r = self.redeem(mint(secret="too-short"))
            self.assertEqual(r.status_code, 404)
            self.assertIn("not switched on", r.text)
            r = self.client().post(REVOKE, json={"ticket": mint(typ="revoke", secret="too-short")})
            self.assertEqual(r.status_code, 404)
        self.assertIsNone(auth.get_user("pam"))

    def test_links_an_existing_local_account_by_user_name(self):
        c = self.signed_in(mint(sub="9", username="VICTOR", role="admin"))
        u = auth.get_user("victor")
        self.assertEqual((u["portal_sub"], u["role"], u["source"]), ("9", "admin", "local"))
        self.assertTrue(auth.has_password(u))                              # the local password stays as break-glass
        self.assertEqual(c.get("/api/easm/auth/me").json()["username"], "victor")
        self.assertEqual(self.login("victor").get("/api/easm/auth/me").status_code, 200)
        self.assertIn('"linked": "victor"', self.last_audit("portal sign-in")["detail"])
        self.assertEqual(db.one("SELECT COUNT(*) n FROM users")["n"], 3)

    def test_an_account_linked_to_another_portal_user_is_not_taken_over(self):
        self.signed_in(mint(sub="9", username="victor"))
        _c, r = self.redeem(mint(sub="10", username="victor"))
        self.assertEqual(r.status_code, 409)
        self.assertEqual(auth.get_user("victor")["portal_sub"], "9")

    def test_found_by_portal_id_even_after_a_rename_in_the_portal(self):
        self.signed_in(mint(sub="12", username="pam"))
        c = self.signed_in(mint(sub="12", username="pamela", role="admin"))
        self.assertEqual(c.get("/api/easm/auth/me").json()["username"], "pam")
        self.assertIsNone(auth.get_user("pamela"))

    def test_each_sign_in_reapplies_the_role(self):
        self.signed_in(mint(sub="5", username="pam", role="viewer"))
        self.assertEqual(auth.get_user("pam")["role"], "viewer")
        c = self.signed_in(mint(sub="5", username="pam", role="admin"))
        self.assertEqual(auth.get_user("pam")["role"], "admin")
        self.assertEqual(c.get("/api/easm/auth/users").status_code, 200)
        self.signed_in(mint(sub="5", username="pam", role="viewer"))
        self.assertEqual(auth.get_user("pam")["role"], "viewer")
        self.assertIn("admin -> viewer", self.last_audit("portal sign-in")["detail"])

    def test_last_active_admin_is_never_demoted(self):
        c = db.get_conn()
        c.execute("UPDATE users SET disabled=1 WHERE username='anna'")
        c.commit()
        self.signed_in(mint(sub="1", username="alice", role="viewer"))
        self.assertEqual(auth.get_user("alice")["role"], "admin")
        self.assertIn("last active admin", self.last_audit("portal sign-in")["detail"])

    def test_temporary_local_password_does_not_block_a_portal_session(self):
        auth.create_user("newbie", PW, "viewer", must_change=True)
        c = self.signed_in(mint(sub="77", username="newbie"))
        me = c.get("/api/easm/auth/me").json()
        self.assertFalse(me["must_change"])
        self.assertEqual(c.get("/api/easm/overview").status_code, 200)
        self.assertEqual(auth.get_user("newbie")["must_change"], 1)        # still forced for a password sign-in

    def test_a_disable_made_in_the_console_holds(self):
        self.signed_in(mint(sub="5", username="pam"))
        a = self.login("alice")
        uid = auth.get_user("pam")["id"]
        self.assertEqual(a.put(f"/api/easm/auth/users/{uid}", json={"disabled": True}).status_code, 200)
        _c, r = self.redeem(mint(sub="5", username="pam"))
        self.assertEqual(r.status_code, 403)
        self.assertIn("disabled in the EASM console", r.text)

    def test_a_disabled_local_account_is_not_linked(self):
        c = db.get_conn()
        c.execute("UPDATE users SET disabled=1 WHERE username='victor'")
        c.commit()
        _c, r = self.redeem(mint(sub="9", username="victor"))
        self.assertEqual(r.status_code, 403)
        self.assertIsNone(auth.get_user("victor")["portal_sub"])

    def test_new_session_replaces_the_browsers_previous_one(self):
        c = self.login("victor")
        old = c.cookies.get(auth.SESSION_COOKIE)
        _c, r = self.redeem(mint(sub="5", username="pam"), client=c)
        self.assertEqual(r.status_code, 302)
        self.assertIsNone(auth.load_session(old))
        self.assertEqual(c.get("/api/easm/auth/me").json()["username"], "pam")

    def test_bad_user_name_is_refused(self):
        _c, r = self.redeem(mint(sub="5", username="no spaces allowed"))
        self.assertEqual(r.status_code, 400)


class RevokeTests(PortalBase):
    def test_revoke_disables_the_account_and_ends_its_sessions(self):
        c = self.signed_in(mint(sub="5", username="pam", role="admin"))
        r = self.client().post(REVOKE, json={"ticket": mint(sub="5", username="pam", typ="revoke")})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["disabled"], r.json()["sessions_ended"]), (True, 1))
        self.assertEqual(c.get("/api/easm/auth/me").status_code, 401)
        u = auth.get_user("pam")
        self.assertEqual((u["disabled"], u["portal_revoked"]), (1, 1))
        a = self.last_audit("portal revoke")
        self.assertEqual((a["via"], a["status"], a["actor"]), ("portal", 200, "pam"))
        # the portal gives access back: the next portal sign-in enables the account again
        c = self.signed_in(mint(sub="5", username="pam", role="viewer"))
        u = auth.get_user("pam")
        self.assertEqual((u["disabled"], u["portal_revoked"], u["role"]), (0, 0, "viewer"))

    def test_revoke_needs_a_valid_revoke_ticket(self):
        self.signed_in(mint(sub="5", username="pam"))
        for body in ({"ticket": mint(sub="5", typ="login")}, {"ticket": mint(sub="5", typ="revoke", aud="vuln")},
                     {"ticket": mint(sub="5", typ="revoke", secret="k" * 40)}, {}, {"ticket": 5}):
            r = self.client().post(REVOKE, json=body)
            self.assertEqual(r.status_code, 401, (body, r.text))
        self.assertEqual(auth.get_user("pam")["disabled"], 0)
        self.assertEqual(self.last_audit("portal revoke")["status"], 401)
        tok = mint(sub="5", typ="revoke")
        self.assertEqual(self.client().post(REVOKE, json={"ticket": tok}).status_code, 200)
        self.assertEqual(self.client().post(REVOKE, json={"ticket": tok}).status_code, 401)   # replay

    def test_revoke_of_an_unknown_portal_user(self):
        r = self.client().post(REVOKE, json={"ticket": mint(sub="999", typ="revoke")})
        self.assertEqual(r.json(), {"ok": True, "found": False})

    def test_last_active_admin_is_never_disabled(self):
        c = db.get_conn()
        c.execute("UPDATE users SET disabled=1 WHERE username='anna'")
        c.commit()
        self.signed_in(mint(sub="1", username="alice", role="admin"))
        r = self.client().post(REVOKE, json={"ticket": mint(sub="1", username="alice", typ="revoke")})
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["code"], "last_admin")
        self.assertEqual(auth.get_user("alice")["disabled"], 0)
        a = self.last_audit("portal revoke")
        self.assertEqual((a["status"], a["via"]), (409, "portal"))
        # with another active admin the same revoke goes through
        c.execute("UPDATE users SET disabled=0 WHERE username='anna'")
        c.commit()
        r = self.client().post(REVOKE, json={"ticket": mint(sub="1", username="alice", typ="revoke")})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(auth.get_user("alice")["disabled"], 1)

    def test_revoke_keeps_a_console_admins_disable(self):
        self.signed_in(mint(sub="5", username="pam"))
        c = db.get_conn()
        c.execute("UPDATE users SET disabled=1 WHERE username='pam'")
        c.commit()
        self.client().post(REVOKE, json={"ticket": mint(sub="5", typ="revoke")})
        self.assertEqual(auth.get_user("pam")["portal_revoked"], 0)       # not the portal's disable to undo


class ConfigTests(PortalBase):
    def test_config_is_public_and_says_what_the_login_page_needs(self):
        c = self.client()
        self.assertEqual(c.get("/api/easm/auth/portal/config").json(), {"enabled": True, "url": "", "only": False})
        with mock.patch.dict(os.environ, {"PORTAL_URL": "https://portal.example", "PORTAL_ONLY": "1"}):
            self.assertEqual(c.get("/api/easm/auth/portal/config").json(),
                             {"enabled": True, "url": "https://portal.example", "only": True})
        with mock.patch.dict(os.environ, {"PORTAL_SECRET": "", "PORTAL_ONLY": "1"}):
            # no secret: no portal, and never "portal only" (the password form must stay)
            self.assertEqual(c.get("/api/easm/auth/portal/config").json(), {"enabled": False, "url": "", "only": False})

    def test_routes_are_public(self):
        r = auth.required_role
        self.assertIsNone(r("GET", REDEEM))
        self.assertIsNone(r("GET", "/api/easm/auth/portal/config"))
        self.assertIsNone(r("POST", REVOKE))
        self.assertEqual(r("POST", "/api/easm/auth/portal/other"), "admin")

    def test_me_and_users_show_portal_accounts(self):
        self.signed_in(mint(sub="5", username="pam"))
        a = self.login("alice")
        me = a.get("/api/easm/auth/me").json()
        self.assertEqual(me["portal"], {"enabled": True, "url": "", "only": False})
        self.assertFalse(me["portal_linked"])
        rows = {u["username"]: u for u in a.get("/api/easm/auth/users").json()["rows"]}
        self.assertEqual((rows["pam"]["portal_sub"], rows["pam"]["source"]), ("5", "portal"))
        self.assertIsNone(rows["alice"]["portal_sub"])


class MirrorPortalTests(PortalBase):
    """EASM_ROLE=mirror (the VM showing the laptop's state): portal sign-in and revoke still work there."""

    def setUp(self):
        super().setUp()
        self._menv = mock.patch.dict(os.environ, {"EASM_ROLE": "mirror", "EASM_MIRROR_TOKEN": "", "EASM_MIRROR_USERS": ""})
        self._menv.start()
        self.addCleanup(self._menv.stop)

    def test_sign_in_and_revoke_on_the_mirror(self):
        self.assertTrue(mirror.is_mirror())
        self.assertFalse(mirror.refuses("POST", REVOKE))
        c = self.signed_in(mint(sub="5", username="pam", role="viewer"))
        self.assertEqual(c.get("/api/easm/auth/me").json()["console_role"], "mirror")
        self.assertEqual(c.post("/api/easm/targets", json={"value": "198.18.0.0/30"}).json()["code"], "mirror_read_only")
        r = self.client().post(REVOKE, json={"ticket": mint(sub="5", typ="revoke")})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(c.get("/api/easm/auth/me").status_code, 401)

    def test_portal_links_and_used_tickets_survive_a_laptop_push(self):
        self.signed_in(mint(sub="5", username="pam", role="viewer"))
        used = mint(sub="5", username="pam")
        self.signed_in(used)
        # a laptop snapshot that knows nothing about the portal (no portal columns, no portal_jti table)
        tmp = tempfile.mkdtemp(prefix="easm-portal-mirror-")
        self.addCleanup(shutil.rmtree, tmp, True)
        staged = os.path.join(tmp, "staged.db")
        s = sqlite3.connect(staged)
        for t in mirror.REQUIRED_TABLES:
            s.execute(f"CREATE TABLE {t} (id INTEGER PRIMARY KEY{', key TEXT, value TEXT' if t == 'settings' else ''})")
        s.execute("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT)")
        s.execute("INSERT INTO users(username, password_hash, role) VALUES ('laptopuser', 'x', 'admin')")
        s.commit()
        s.close()
        mirror._prepare(staged, {})
        s = sqlite3.connect(staged)
        try:
            users = {r[0]: r[1:] for r in s.execute("SELECT username, portal_sub, source FROM users")}
            jti = s.execute("SELECT COUNT(*) FROM portal_jti").fetchone()[0]
        finally:
            s.close()
        self.assertEqual(users["pam"], ("5", "portal"))
        self.assertNotIn("laptopuser", users)
        self.assertEqual(jti, 2)

    def test_the_laptops_snapshot_carries_no_used_tickets(self):
        self.signed_in(mint(sub="5", username="pam"))
        tmp = tempfile.mkdtemp(prefix="easm-portal-snap-")
        self.addCleanup(shutil.rmtree, tmp, True)
        dest = os.path.join(tmp, "snap.db")
        self.assertEqual(mirror.build_db_snapshot(dest), "ok")
        s = sqlite3.connect(dest)
        try:
            self.assertEqual(s.execute("SELECT COUNT(*) FROM portal_jti").fetchone()[0], 0)
            self.assertEqual(s.execute("SELECT COUNT(*) FROM users").fetchone()[0], 0)
        finally:
            s.close()


if __name__ == "__main__":
    unittest.main()
