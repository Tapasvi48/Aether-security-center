"""Laptop -> VM mirror (easm/mirror.py): the read-only mirror role, the snapshot push and its round trip.
    python -m unittest easm.tests.test_mirror
"""
import hashlib
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

from easm import auth, db, mirror

_TMP = None
_ORIG = None
PW = "correct-horse-battery"
TOKEN = "aem_test-token-0123456789abcdef"


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-mirror-")
    _ORIG = db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _use(path):
    """Point this process's database at `path` (one console at a time) and create its schema."""
    _close()
    db.DB_PATH = path
    db._FERNET.update({"f": None, "checked": False})
    os.makedirs(os.path.dirname(path), exist_ok=True)
    db.init_db()


def _laptop(root, hosts=3):
    """A laptop console's data folder with seeds, hosts, ports, findings, a user, secrets and media files."""
    _use(os.path.join(root, "easm.db"))
    c = db.get_conn()
    c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, created_at) VALUES ('s','cidr','198.18.0.0/29',1,1,?)",
              (db.iso(),))
    for i in range(hosts):
        ip = f"198.18.0.{i + 1}"
        c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, first_seen, last_seen) VALUES (?,?,1,1,?,?)",
                  (ip, db.ip_to_num(ip), db.iso(), db.iso()))
        c.execute("INSERT INTO ports(ip, port, proto, service, state, source, first_seen, last_seen) VALUES (?,443,'tcp','https','open','nmap',?,?)",
                  (ip, db.iso(), db.iso()))
        c.execute("INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, first_seen, last_seen) VALUES (?,443,'CVE-2023-44487','x','high','nuclei','open',?,?)",
                  (ip, db.iso(), db.iso()))
    c.execute("INSERT INTO scans(target_id, kind, status, started_at, finished_at) VALUES (1,'full','ok',?,?)", (db.iso(), db.iso()))
    for kind, name, body in (("screenshots", "a.png", b"png-bytes"), ("snapshots", "s1.html.gz", b"gz-bytes"),
                             ("mirror", "sub/p1.html.gz", b"page")):
        full = os.path.join(root, kind, *name.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(body)
    c.execute("INSERT INTO web(ip, port, scheme, url, screenshot, snapshot_path) VALUES ('198.18.0.1',443,'https','https://x','a.png',?)",
              (os.path.join(root, "snapshots", "s1.html.gz"),))
    db.set_settings({"vt_key": "laptop-secret-key", "sso_enabled": "1", "sso_issuer": "https://laptop-idp",
                     "vm_mirror_url": "https://vm", "vm_mirror_token": "laptop-copy-of-token", "webhook_url": "https://hooks/x"})
    auth.create_user("laptopuser", PW, "admin", must_change=False)
    c.commit()


def _bundle(root, out, include_users=False, need=None):
    """What the laptop sends: built from the database currently in use."""
    manifest = mirror.media_manifest(root)
    tmp = tempfile.mkdtemp(dir=_TMP)
    dbf = os.path.join(tmp, "snapshot.db")
    assert mirror.build_db_snapshot(dbf, include_users) == "ok"
    meta = {"format": 1, "source": {"name": "test-laptop", "version": mirror.version()}, "data_dir": root,
            "created_at": db.iso(), "include_users": include_users,
            "media": {rel: info["sha256"] for rel, info in manifest.items()}}
    mirror.build_bundle(out, meta, dbf, None, sorted(manifest) if need is None else need, base=root)
    return manifest, db_count(dbf)


def db_count(path):
    c = sqlite3.connect(path)
    try:
        return {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("hosts", "ports", "vulns", "scans")}
    finally:
        c.close()


def _sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class MirrorBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls.TestClient = TestClient
        cls.app = server.app

    def setUp(self):
        self.root = tempfile.mkdtemp(dir=_TMP)
        self.lap = os.path.join(self.root, "laptop")
        self.vm = os.path.join(self.root, "vm")
        auth.reset_rate_limits()

    def make_vm(self, extra_env=None):
        _use(os.path.join(self.vm, "easm.db"))
        auth.create_user("vmadmin", PW, "admin", must_change=False)
        auth.create_user("vmviewer", PW, "viewer", must_change=False)
        db.set_settings({"sso_issuer": "https://vm-idp"})
        env = {"EASM_ROLE": "mirror", "EASM_MIRROR_TOKEN": TOKEN, "EASM_API_TOKEN": "", "EASM_MIRROR_USERS": "",
               **(extra_env or {})}
        self._env = mock.patch.dict(os.environ, env)
        self._env.start()
        self.addCleanup(self._env.stop)

    def client(self):
        return self.TestClient(self.app)

    def login(self, username="vmadmin"):
        c = self.client()
        r = c.post("/api/easm/auth/login", json={"username": username, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        c.headers["X-CSRF-Token"] = c.cookies.get(auth.CSRF_COOKIE)
        return c

    def push(self, bundle, token=TOKEN, sha=None):
        with open(bundle, "rb") as fh:
            body = fh.read()
        hdr = {"X-Mirror-SHA256": sha or hashlib.sha256(body).hexdigest(), "Content-Type": "application/octet-stream"}
        if token:
            hdr["Authorization"] = "Bearer " + token
        return self.client().post("/api/easm/mirror/snapshot", content=body, headers=hdr)


class RoundTripTests(MirrorBase):
    def test_laptop_state_arrives_whole_and_the_vm_keeps_its_own_accounts(self):
        _laptop(self.lap)
        bundle = os.path.join(self.root, "b.tar.gz")
        manifest, want = _bundle(self.lap, bundle)
        self.assertEqual(set(manifest), {"screenshots/a.png", "snapshots/s1.html.gz", "mirror/sub/p1.html.gz"})
        self.make_vm()
        conn_before = db.get_conn()          # a request thread's connection, opened before the swap
        c = self.client()
        hello = c.post("/api/easm/mirror/hello", json={}, headers={"Authorization": "Bearer " + TOKEN}).json()
        self.assertEqual(hello["role"], "mirror")
        self.assertFalse(hello["take_users"])
        plan = c.post("/api/easm/mirror/plan", json={"manifest": manifest}, headers={"Authorization": "Bearer " + TOKEN}).json()
        self.assertEqual(sorted(plan["need"]), sorted(manifest))
        r = self.push(bundle)
        self.assertEqual(r.status_code, 200, r.text)
        res = r.json()
        self.assertEqual(res["counts"]["hosts"], want["hosts"])
        self.assertEqual(res["counts"]["open_findings"], want["vulns"])
        self.assertEqual(res["media"]["received"], 3)
        self.assertEqual(db_count(db.DB_PATH), want)
        self.assertEqual(conn_before.execute("SELECT COUNT(*) FROM hosts").fetchone()[0], want["hosts"])
        # the VM's own users, not the laptop's; the laptop's secrets and single sign-on never arrive
        names = {u["username"] for u in db.rows("SELECT username FROM users")}
        self.assertEqual(names, {"vmadmin", "vmviewer"})
        s = db.get_settings()
        self.assertEqual(s.get("vt_key"), "")
        self.assertEqual(s.get("webhook_url"), "")
        self.assertEqual(s.get("sso_issuer"), "https://vm-idp")
        self.assertNotIn("vm_mirror_url", s)
        # media in place, stored paths now point at the VM's folder
        self.assertTrue(os.path.isfile(os.path.join(self.vm, "screenshots", "a.png")))
        self.assertTrue(os.path.isfile(os.path.join(self.vm, "mirror", "sub", "p1.html.gz")))
        self.assertEqual(db.one("SELECT snapshot_path p FROM web")["p"], os.path.join(self.vm, "snapshots", "s1.html.gz"))
        # the previous database is kept, the health probe says when the state arrived
        self.assertTrue(os.path.isfile(os.path.join(self.vm, "mirror-backups", "previous.db")))
        h = self.client().get("/api/easm/health").json()
        self.assertEqual(h["role"], "mirror")
        self.assertTrue(h["last_snapshot_at"])
        # a signed-in user reads the same numbers through the API, and sees the banner data
        a = self.login()
        self.assertEqual(a.get("/api/easm/auth/me").json()["mirror"]["source"], "test-laptop")
        self.assertEqual(len(a.get("/api/easm/hosts").json().get("hosts") or a.get("/api/easm/hosts").json().get("rows") or []), 3)
        # a second push of the same state needs no media, and a file gone from the laptop goes from the VM too
        plan2 = mirror.plan({k: v for k, v in manifest.items() if k != "mirror/sub/p1.html.gz"})
        self.assertEqual(plan2, {"need": [], "delete": 1})
        self.assertEqual(mirror.hello_info()["db_fingerprint"], mirror.vm_state()["db_fingerprint"])

    def test_vm_can_take_the_laptops_users_when_asked(self):
        _laptop(self.lap)
        bundle = os.path.join(self.root, "b.tar.gz")
        _bundle(self.lap, bundle, include_users=True)
        self.make_vm({"EASM_MIRROR_USERS": "laptop"})
        self.login()                                     # a VM session that must not survive
        r = self.push(bundle)
        self.assertEqual(r.json()["users"], "laptop")
        self.assertEqual({u["username"] for u in db.rows("SELECT username FROM users")}, {"laptopuser"})
        self.assertEqual(db.one("SELECT COUNT(*) n FROM sessions")["n"], 0)

    def test_users_left_out_by_the_laptop_never_empty_the_vm(self):
        _laptop(self.lap)
        bundle = os.path.join(self.root, "b.tar.gz")
        _bundle(self.lap, bundle, include_users=False)
        self.make_vm({"EASM_MIRROR_USERS": "laptop"})
        self.assertEqual(self.push(bundle).json()["users"], "vm")
        self.assertIn("vmadmin", {u["username"] for u in db.rows("SELECT username FROM users")})

    def test_token_required_and_bad_checksum_or_damaged_snapshot_change_nothing(self):
        _laptop(self.lap)
        bundle = os.path.join(self.root, "b.tar.gz")
        _bundle(self.lap, bundle)
        self.make_vm()
        self.assertEqual(self.push(bundle, token=None).status_code, 401)
        self.assertEqual(self.push(bundle, token="wrong").status_code, 401)
        self.assertEqual(self.client().post("/api/easm/mirror/hello", json={}).status_code, 401)
        r = self.push(bundle, sha="0" * 64)
        self.assertEqual(r.status_code, 400)
        self.assertIn("Checksum mismatch", r.text)
        self.assertEqual(db_count(db.DB_PATH)["hosts"], 0)
        # a body that is not a snapshot (right checksum, wrong content)
        junk = os.path.join(self.root, "junk.tar.gz")
        with open(junk, "wb") as fh:
            fh.write(b"not a tarball at all")
        r = self.push(junk)
        self.assertEqual(r.status_code, 400)
        self.assertIn("nothing was changed", r.text)
        self.assertEqual(db_count(db.DB_PATH)["hosts"], 0)
        self.assertIn("vmadmin", {u["username"] for u in db.rows("SELECT username FROM users")})

    def test_a_snapshot_that_fails_its_checks_is_refused(self):
        _laptop(self.lap)
        tmp = tempfile.mkdtemp(dir=_TMP)
        dbf = os.path.join(tmp, "snapshot.db")
        sqlite3.connect(dbf).execute("CREATE TABLE unrelated (x)").connection.close()
        bundle = os.path.join(self.root, "b.tar.gz")
        mirror.build_bundle(bundle, {"media": {}, "data_dir": self.lap}, dbf, None, [], base=self.lap)
        self.make_vm()
        r = self.push(bundle)
        self.assertEqual(r.status_code, 400)
        self.assertIn("not an Aether console database", r.text)

    def test_a_console_that_is_not_a_mirror_refuses_snapshots(self):
        _laptop(self.lap)
        bundle = os.path.join(self.root, "b.tar.gz")
        _bundle(self.lap, bundle)
        with mock.patch.dict(os.environ, {"EASM_ROLE": "", "EASM_MIRROR_TOKEN": TOKEN}):
            self.assertEqual(self.push(bundle).status_code, 409)
        self.assertEqual(db_count(db.DB_PATH)["hosts"], 3)

    def test_media_paths_cannot_climb_out(self):
        for bad in ("../etc/passwd", "screenshots/../../x", "/abs/x", "other/x", "screenshots", "screenshots\\..\\x", "screenshots//x"):
            self.assertFalse(mirror.safe_rel(bad), bad)
        self.assertTrue(mirror.safe_rel("mirror/a/b.html.gz"))


class ReadOnlyMirrorTests(MirrorBase):
    def test_scan_and_seed_writes_are_refused_sign_in_and_users_still_work(self):
        self.make_vm()
        a = self.login()
        for method, path, body in (("POST", "/api/easm/targets", {"value": "198.18.0.0/30"}),
                                   ("POST", "/api/easm/scan", {}),
                                   ("PUT", "/api/easm/settings", {"vt_key": "x"}),
                                   ("DELETE", "/api/easm/targets/1", None),
                                   ("POST", "/api/easm/nodes/1/push", {}),
                                   ("PUT", "/api/easm/mirror/config", {"url": "https://x"}),
                                   ("POST", "/api/easm/sync/run", {})):
            r = a.request(method, path, json=body)
            self.assertEqual(r.status_code, 403, (method, path, r.text))
            self.assertEqual(r.json()["code"], "mirror_read_only")
        # reads work
        self.assertEqual(a.get("/api/easm/overview").status_code, 200)
        # VM-owned things work
        r = a.post("/api/easm/auth/users", json={"username": "newviewer", "role": "viewer"})
        self.assertIn(r.status_code, (200, 201), r.text)
        r = a.post("/api/easm/mirror/token", json={})
        self.assertEqual(r.status_code, 409)               # EASM_MIRROR_TOKEN is set: changed there
        self.assertEqual(a.post("/api/easm/auth/logout", json={}).status_code, 200)

    def test_token_made_on_the_vm(self):
        self.make_vm({"EASM_MIRROR_TOKEN": ""})
        a = self.login()
        self.assertEqual(a.get("/api/easm/mirror/status").json()["receiver"]["token_source"], "")
        tok = a.post("/api/easm/mirror/token", json={}).json()["token"]
        self.assertTrue(mirror.check_token(tok))
        self.assertFalse(mirror.check_token(tok + "x"))
        self.assertNotIn("token_sha256", a.get("/api/easm/mirror/status").json()["receiver"])
        self.assertEqual(self.login("vmviewer").post("/api/easm/mirror/token", json={}).status_code, 403)

    def test_no_outside_lookups_on_the_mirror(self):
        from easm import outside
        with mock.patch.dict(os.environ, {"EASM_ROLE": "mirror"}):
            with self.assertRaises(outside.Blocked):
                outside.check("https://rdap.org/ip/1.1.1.1")

    def test_a_laptop_console_is_not_read_only(self):
        with mock.patch.dict(os.environ, {"EASM_ROLE": ""}):
            self.assertFalse(mirror.refuses("POST", "/api/easm/scan"))
        with mock.patch.dict(os.environ, {"EASM_ROLE": "mirror"}):
            self.assertTrue(mirror.refuses("POST", "/api/easm/scan"))
            self.assertFalse(mirror.refuses("GET", "/api/easm/hosts"))
            self.assertFalse(mirror.refuses("POST", "/api/easm/auth/login"))


class PushTests(MirrorBase):
    def setUp(self):
        super().setUp()
        _laptop(self.lap)
        self._env = mock.patch.dict(os.environ, {"EASM_ROLE": "", "EASM_MIRROR_URL": "https://vm.test", "EASM_MIRROR_TOKEN": TOKEN})
        self._env.start()
        self.addCleanup(self._env.stop)

    def fake_vm(self, calls, fingerprint="", need=None, fail=None):
        def _request(cfg, path, body=None, data_file=None, headers=None, timeout=60):
            calls.append((path, body, data_file and os.path.getsize(data_file), headers))
            if fail and path.endswith(fail):
                raise mirror.MirrorError("HTTP 500: boom")
            if path.endswith("/hello"):
                return {"role": "mirror", "take_users": False, "db_fingerprint": fingerprint, "cache_fingerprint": ""}
            if path.endswith("/plan"):
                return {"need": sorted(body["manifest"]) if need is None else need, "delete": 0}
            self.assertEqual(headers["X-Mirror-SHA256"], _sha(data_file))
            return {"ok": True, "counts": {"hosts": 3}}
        return _request

    def test_push_now_sends_and_records_the_status(self):
        calls = []
        with mock.patch.object(mirror, "_request", self.fake_vm(calls)):
            st = mirror.push_once(log=lambda m: None)
        self.assertEqual(st["last_result"], "ok", st)
        self.assertEqual([c[0] for c in calls], ["/api/easm/mirror/hello", "/api/easm/mirror/plan", "/api/easm/mirror/snapshot"])
        self.assertGreater(st["last_size"], 0)
        self.assertEqual(st["last_media_sent"], 3)
        status = mirror.push_status()
        self.assertTrue(status["configured"])
        self.assertEqual(status["source"], "environment")
        self.assertFalse(mirror.due())                      # just pushed, no newer scan

    def test_an_unchanged_state_is_not_sent_again(self):
        tmp = tempfile.mkdtemp(dir=_TMP)
        dbf = os.path.join(tmp, "s.db")
        mirror.build_db_snapshot(dbf)
        fp = mirror.db_fingerprint(dbf)
        db.get_conn().execute("INSERT INTO sessions(id, user_id, csrf, created_at, last_seen, expires_at) VALUES ('x', 1, 'c', 1, ?, ?)",
                              (time.time(), time.time() + 60))     # a sign-in heartbeat is not a change
        calls = []
        with mock.patch.object(mirror, "_request", self.fake_vm(calls, fingerprint=fp, need=[])):
            st = mirror.push_once(log=lambda m: None)
        self.assertEqual(st["last_result"], "unchanged")
        self.assertNotIn("/api/easm/mirror/snapshot", [c[0] for c in calls])
        with mock.patch.object(mirror, "_request", self.fake_vm(calls, fingerprint=fp, need=[])):
            self.assertEqual(mirror.push_once(force=True, log=lambda m: None)["last_result"], "ok")

    def test_a_failed_push_is_recorded_and_retried_later(self):
        with mock.patch.object(mirror, "_request", self.fake_vm([], fail="/snapshot")):
            st = mirror.push_once(log=lambda m: None)
        self.assertEqual(st["last_result"], "failed")
        self.assertIn("boom", st["last_error"])
        self.assertFalse(os.path.exists(os.path.join(self.lap, "mirror-out")))
        self.assertEqual([d for d in os.listdir(self.lap) if d.startswith("mirror-out-")], [])

    def test_a_finished_scan_makes_a_push_due(self):
        mirror._save_push_state({"last_attempt_at": "2000-01-01T00:00:00Z"})
        self.assertTrue(mirror.due())
        mirror._save_push_state({"last_attempt_at": "2999-01-01T00:00:00Z"})
        self.assertFalse(mirror.due())
        self.assertTrue(mirror.due(manual=True))

    def test_the_snapshot_leaves_secrets_and_sign_ins_on_the_laptop(self):
        tmp = tempfile.mkdtemp(dir=_TMP)
        dbf = os.path.join(tmp, "s.db")
        self.assertEqual(mirror.build_db_snapshot(dbf), "ok")
        c = sqlite3.connect(dbf)
        try:
            vals = dict(c.execute("SELECT key, value FROM settings").fetchall())
            self.assertEqual(vals.get("vt_key"), "")
            self.assertNotIn("sso_issuer", vals)
            self.assertNotIn("vm_mirror_token", vals)
            self.assertEqual(c.execute("SELECT COUNT(*) FROM users").fetchone()[0], 0)
            self.assertEqual(c.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0], 0)
            self.assertEqual(c.execute("SELECT COUNT(*) FROM hosts").fetchone()[0], 3)
        finally:
            c.close()
        self.assertFalse(any(os.path.basename(p) == "secret.key" for p in mirror.media_manifest(self.lap)))

    def test_push_api_needs_admin_and_reports_status(self):
        a = self.client()
        r = a.post("/api/easm/auth/login", json={"username": "laptopuser", "password": PW})
        self.assertEqual(r.status_code, 200)
        a.headers["X-CSRF-Token"] = a.cookies.get(auth.CSRF_COOKIE)
        st = a.get("/api/easm/mirror/status").json()
        self.assertEqual(st["role"], "console")
        self.assertTrue(st["push"]["configured"])
        self.assertEqual(a.put("/api/easm/mirror/config", json={"url": "https://x"}).status_code, 409)   # env wins
        cfg = a.get("/api/easm/mirror/config").json()
        self.assertTrue(cfg["token_set"])
        self.assertNotIn(TOKEN, str(cfg))
        with mock.patch.object(mirror, "push_once", return_value={}) as p:
            self.assertEqual(a.post("/api/easm/mirror/push", json={}).status_code, 200)
            for _ in range(50):
                if p.called:
                    break
                time.sleep(0.05)
            self.assertTrue(p.called)


if __name__ == "__main__":
    unittest.main()
