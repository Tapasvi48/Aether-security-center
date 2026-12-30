"""The Security Center portal's own SQLite database: users, module access (one row per user and module, with the role
in that module), sessions and the audit log.

Path: PORTAL_DB_PATH (default /data/portal/portal.db). Nothing here reads a console's settings or database.

Module access model: a user can open a module when they have a `project_roles` row for it whose role is not "none".
No row (or role "none") = the module is off for that user. A database made before a module existed therefore needs
no data change: every existing user simply has that module off (the EDR Asset Console was added this way in schema
version 2; see `MIGRATIONS`). The same holds for a module added later through the registry (portal/registry.py):
every existing user has it off until an admin switches it on. Rows of a module that is no longer registered are
kept but ignored (they open nothing), so putting the module back restores its access."""
import hashlib
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

from . import registry, security, ticket

DEFAULT_DB_PATH = "/data/portal/portal.db"

PORTAL_ROLES = ("admin", "user")
# Each module (console) behind the portal, from the module registry (portal/registry.py): SC_MODULES_FILE when it
# exists, else the built-in three (easm, vuln, edr). Per module: name, short, blurb, icon, color, order; env (the
# PORTAL_<env>_SECRET / _URL / _INTERNAL_URL variables); port (where the console listens when no URL is known and the
# gateway is off; may be None); path (its base path behind the gateway, the default browser URL when PORTAL_GATEWAY=1);
# redeem / revoke (ticket endpoints, relative to the module URL, which includes the base path); url / internal_url
# (from the file; env wins); roles ("none" first = module off, then the roles an admin can pick); role_labels;
# org_roles (need an organization).
# PROJECTS and MODULES are filled IN PLACE by load_modules(), so `from .store import PROJECTS, MODULES` stays valid.
PROJECTS = {}
MODULES = []                       # module ids in page order
MODULES_SOURCE = ["built-in"]      # [path of the modules file, or "built-in"]


def load_modules(path=None, logger=None):
    """(Re)load the module registry into PROJECTS / MODULES and tell portal/ticket.py which audiences exist.
    Done once at import; tests call it again (with a path, or with SC_MODULES_FILE set)."""
    mods, source = registry.load(path, **({"logger": logger} if logger else {}))
    PROJECTS.clear()
    PROJECTS.update((m["id"], m) for m in mods)
    MODULES[:] = [m["id"] for m in mods]
    MODULES_SOURCE[:] = [source]
    ticket.set_audiences(MODULES)
    return list(MODULES)


load_modules()

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)+$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL DEFAULT '',
  email TEXT COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  portal_role TEXT NOT NULL DEFAULT 'user',
  must_change INTEGER NOT NULL DEFAULT 1,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT, created_by TEXT, updated_at TEXT, last_login_at TEXT, password_changed_at TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email) WHERE email IS NOT NULL;
CREATE TABLE IF NOT EXISTS project_roles (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project TEXT NOT NULL, role TEXT NOT NULL, org TEXT, updated_at TEXT, updated_by TEXT,
  PRIMARY KEY (user_id, project));
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, csrf TEXT NOT NULL,
  created_at REAL NOT NULL, last_seen REAL NOT NULL, expires_at REAL NOT NULL, ip TEXT, user_agent TEXT);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT, role TEXT, ip TEXT,
  method TEXT, action TEXT, target TEXT, status INTEGER, detail TEXT);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor);
"""

# PRAGMA user_version steps. A database from the first portal (EASM + VulnManagement only) has version 0.
SCHEMA_VERSION = 2
MIGRATIONS = {
    # 1: the first portal (users, project_roles, sessions, audit_log). Nothing to change: SCHEMA creates it.
    1: [],
    # 2: the EDR Asset Console module. Module access is a project_roles row, so existing users have edr off ("none")
    #    without any data change; the index makes "who can open module X" lookups cheap.
    2: ["CREATE INDEX IF NOT EXISTS idx_project_roles_project ON project_roles(project)"],
}


def iso(d=None):
    return (d or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def session_seconds():
    return security.env_float("PORTAL_SESSION_HOURS", 8) * 3600


def idle_seconds():
    return security.env_float("PORTAL_IDLE_MINUTES", 60) * 60


def _sid(token):
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def _dict_row(cur, row):
    return {d[0]: row[i] for i, d in enumerate(cur.description)}


# ------------------------------------------------------------------ input validation (shared by the API and the CLI)
def clean_username(v):
    v = str(v or "").strip()
    if not USERNAME_RE.match(v):
        raise ValueError("User name: 2-64 characters, letters, digits and . _ @ - only")
    return v


def clean_display_name(v, username=""):
    v = _CTRL_RE.sub("", str(v or "")).strip()
    if len(v) > 120:
        raise ValueError("Display name: 120 characters at most")
    return v or username


def clean_email(v):
    v = str(v or "").strip().lower()
    if not v:
        return None
    if len(v) > 254 or not EMAIL_RE.match(v):
        raise ValueError("That e-mail address does not look right")
    return v


def clean_portal_role(v):
    v = str(v or "user").strip().lower()
    if v not in PORTAL_ROLES:
        raise ValueError("Portal role must be admin or user")
    return v


def default_role(project):
    """The role a module gets when an admin switches it on without picking one: the first role after "none"."""
    return PROJECTS[project]["roles"][1]


def top_role(project):
    """The role the bootstrap admin gets in a module: "admin" when the module has it, else its last role that needs
    no organization."""
    p = PROJECTS[project]
    if "admin" in p["roles"]:
        return "admin"
    return [r for r in p["roles"][1:] if r not in p["org_roles"]][-1]


def clean_roles(data):
    """{"easm": "viewer" | {"role": "viewer"}, "vuln": {"role": "oem", "org": "Acme"}, "edr": {"enabled": false}}
    -> {project: (role, org)}. Only the projects given are returned; role "none" means no access (module off).

    "enabled" (optional bool) is the module-access switch: false turns the module off whatever the role says; true with
    no role (or role "none") turns it on with the module's default role (viewer)."""
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError("roles must be an object keyed by project")
    out = {}
    for project, spec in data.items():
        if project not in PROJECTS:
            raise ValueError(f"Unknown project {str(project)[:40]!r}")
        p = PROJECTS[project]
        enabled = None
        if isinstance(spec, dict):
            role, org, enabled = spec.get("role"), spec.get("org"), spec.get("enabled")
            if enabled is not None and not isinstance(enabled, bool):
                raise ValueError(f"{p['name']}: enabled must be true or false")
        else:
            role, org = spec, None
        if role is not None and not isinstance(role, str):
            raise ValueError(f"{p['name']} role must be one of: {', '.join(p['roles'])}")
        role = str(role or "none").strip().lower()
        if enabled is False:
            role = "none"
        elif enabled is True and role == "none":
            role = default_role(project)
        if role not in p["roles"]:
            raise ValueError(f"{p['name']} role must be one of: {', '.join(p['roles'])}")
        org = _CTRL_RE.sub("", str(org or "")).strip()
        if len(org) > 120:
            raise ValueError("Organization: 120 characters at most")
        if role in p["org_roles"]:
            if not org:
                raise ValueError(f"{p['name']}: the {role} role needs an organization")
        else:
            org = ""
        out[project] = (role, org or None)
    return out


class Store:
    def __init__(self, path=None):
        self.path = path or os.environ.get("PORTAL_DB_PATH") or DEFAULT_DB_PATH
        self._local = threading.local()
        self._conns, self._conns_lock = [], threading.Lock()

    # -------------------------------------------------------------- connection
    def conn(self):
        c = getattr(self._local, "conn", None)
        if c is None:
            d = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(d, exist_ok=True)
            c = sqlite3.connect(self.path, timeout=15, check_same_thread=False)
            c.row_factory = _dict_row
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA busy_timeout=15000")
            self._local.conn = c
            with self._conns_lock:
                self._conns.append(c)
        return c

    def close(self):
        with self._conns_lock:
            for c in self._conns:
                try:
                    c.close()
                except sqlite3.Error:
                    pass
            self._conns = []
        self._local = threading.local()

    def one(self, sql, params=()):
        return self.conn().execute(sql, params).fetchone()

    def rows(self, sql, params=()):
        return self.conn().execute(sql, params).fetchall()

    def init(self):
        c = self.conn()
        try:
            c.execute("PRAGMA journal_mode=WAL")
        except sqlite3.Error:
            pass
        c.executescript(SCHEMA)
        c.commit()
        self._migrate(c)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        return self

    def _migrate(self, c):
        """Bring an older portal database up to SCHEMA_VERSION (idempotent; each step is audited)."""
        have = c.execute("PRAGMA user_version").fetchone()["user_version"]
        if have >= SCHEMA_VERSION:
            return
        for version in range(have + 1, SCHEMA_VERSION + 1):
            for sql in MIGRATIONS.get(version, []):
                c.execute(sql)
            c.execute(f"PRAGMA user_version={int(version)}")
            c.commit()
        if self.count_users():   # an existing database (a brand-new one has no users yet): record the upgrade
            self.audit("system", "schema migrated", target=os.path.basename(self.path), status=200,
                       detail={"from": have, "to": SCHEMA_VERSION, "note": "new modules are off for existing users"})

    def schema_version(self):
        return self.one("PRAGMA user_version")["user_version"]

    # -------------------------------------------------------------- audit
    def audit(self, actor, action, *, role="", ip="", method="", target="", status=None, detail=None):
        try:
            c = self.conn()
            c.execute("INSERT INTO audit_log(at, actor, role, ip, method, action, target, status, detail) VALUES (?,?,?,?,?,?,?,?,?)",
                      (iso(), str(actor or "")[:120], role or "", ip or "", method or "", str(action or "")[:200],
                       str(target or "")[:300], status,
                       json.dumps(detail, default=str)[:2000] if isinstance(detail, (dict, list))
                       else (str(detail)[:2000] if detail else None)))
            c.commit()
        except sqlite3.Error as e:   # never take a request down, but report the gap
            print(f"[portal] audit write failed: {e}", file=sys.stderr, flush=True)

    def prune_audit(self, days=None):
        days = int(security.env_float("PORTAL_AUDIT_KEEP_DAYS", 365) if days is None else days)
        if days <= 0:
            return
        c = self.conn()
        c.execute("DELETE FROM audit_log WHERE at < ?", (iso(datetime.now(timezone.utc) - timedelta(days=days)),))
        c.commit()

    def audit_page(self, page=1, size=50, q="", actor="", status=""):
        where, prm = [], []
        if q:
            like = f"%{q.strip()[:200]}%"
            where.append("(actor LIKE ? OR action LIKE ? OR target LIKE ? OR ip LIKE ? OR detail LIKE ?)")
            prm += [like] * 5
        if actor:
            where.append("actor=?")
            prm.append(actor)
        if status == "denied":
            where.append("status >= 400")
        elif status == "ok":
            where.append("status < 400")
        sql_where = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.one(f"SELECT COUNT(*) n FROM audit_log{sql_where}", prm)["n"]
        rows = self.rows(f"SELECT * FROM audit_log{sql_where} ORDER BY id DESC LIMIT ? OFFSET ?", prm + [size, (page - 1) * size])
        return {"rows": rows, "total": total, "page": page, "size": size}

    # -------------------------------------------------------------- users
    def user(self, uid):
        return self.one("SELECT * FROM users WHERE id=?", (uid,))

    def user_by_name(self, username):
        return self.one("SELECT * FROM users WHERE username=?", (str(username or ""),))

    def count_users(self):
        return self.one("SELECT COUNT(*) n FROM users")["n"]

    def active_admins(self, exclude_id=None):
        return self.one("SELECT COUNT(*) n FROM users WHERE portal_role='admin' AND disabled=0 AND id<>?",
                        (exclude_id or -1,))["n"]

    def roles_of(self, uid):
        """{project: {"role": r, "org": o}} for every project, "none" where there is no access. Rows for a module this
        build does not know (or with a role it no longer offers) read as "none", so they never open anything."""
        got = {r["project"]: r for r in self.rows("SELECT * FROM project_roles WHERE user_id=?", (uid,))}
        out = {}
        for p, spec in PROJECTS.items():
            r = got.get(p)
            ok = r is not None and r["role"] in spec["roles"]
            out[p] = {"role": r["role"] if ok else "none", "org": r["org"] if ok else None}
        return out

    def modules_of(self, uid):
        """The module ids this user can open, in page order."""
        roles = self.roles_of(uid)
        return [p for p in MODULES if roles[p]["role"] != "none"]

    def project_role(self, uid, project):
        if project not in PROJECTS:
            return None
        r = self.one("SELECT role, org FROM project_roles WHERE user_id=? AND project=?", (uid, project))
        if not r or r["role"] == "none" or r["role"] not in PROJECTS[project]["roles"]:
            return None
        return r

    def create_user(self, username, password, *, display_name="", email=None, portal_role="user", must_change=True,
                    created_by="system", roles=None):
        username = clean_username(username)
        display_name = clean_display_name(display_name, username)
        email = clean_email(email)
        portal_role = clean_portal_role(portal_role)
        roles = clean_roles(roles)
        problem = security.password_problem(password, username)
        if problem:
            raise ValueError(problem)
        c, now = self.conn(), iso()
        try:
            cur = c.execute("""INSERT INTO users(username, display_name, email, password_hash, portal_role, must_change, disabled,
                                                 created_at, created_by, updated_at, password_changed_at)
                               VALUES (?,?,?,?,?,?,0,?,?,?,?)""",
                            (username, display_name, email, security.hash_password(password), portal_role,
                             1 if must_change else 0, now, created_by, now, now))
            uid = cur.lastrowid
            self._set_roles(c, uid, roles, created_by)
            c.commit()
        except sqlite3.IntegrityError as e:
            c.rollback()
            raise ValueError("That e-mail address is already used by another user" if "email" in str(e)
                             else "That user name is taken")
        return uid

    def _set_roles(self, c, uid, roles, by):
        now = iso()
        for project, (role, org) in roles.items():
            if role == "none":
                c.execute("DELETE FROM project_roles WHERE user_id=? AND project=?", (uid, project))
            else:
                c.execute("""INSERT INTO project_roles(user_id, project, role, org, updated_at, updated_by) VALUES (?,?,?,?,?,?)
                             ON CONFLICT(user_id, project) DO UPDATE SET role=excluded.role, org=excluded.org,
                             updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
                          (uid, project, role, org, now, by))

    def update_user(self, uid, fields, roles=None, by="system"):
        """fields: column -> value (already validated). roles: clean_roles() output."""
        c = self.conn()
        try:
            if fields:
                fields = dict(fields, updated_at=iso())
                c.execute(f"UPDATE users SET {', '.join(f'{k}=?' for k in fields)} WHERE id=?", list(fields.values()) + [uid])
            if roles:
                self._set_roles(c, uid, roles, by)
            c.commit()
        except sqlite3.IntegrityError as e:
            c.rollback()
            raise ValueError("That e-mail address is already used by another user" if "email" in str(e) else str(e))

    def set_password(self, uid, password, *, must_change):
        c = self.conn()
        c.execute("UPDATE users SET password_hash=?, must_change=?, password_changed_at=?, updated_at=? WHERE id=?",
                  (security.hash_password(password), 1 if must_change else 0, iso(), iso(), uid))
        c.commit()

    def delete_user(self, uid):
        c = self.conn()
        c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        c.execute("DELETE FROM project_roles WHERE user_id=?", (uid,))
        c.execute("DELETE FROM users WHERE id=?", (uid,))
        c.commit()

    def touch_login(self, uid):
        c = self.conn()
        c.execute("UPDATE users SET last_login_at=? WHERE id=?", (iso(), uid))
        c.commit()

    def live_sessions(self):
        return {r["user_id"]: r["n"] for r in
                self.rows("SELECT user_id, COUNT(*) n FROM sessions WHERE expires_at > ? GROUP BY user_id", (time.time(),))}

    # -------------------------------------------------------------- sessions
    def create_session(self, uid, ip="", user_agent=""):
        """(token, csrf). The cookie carries the token; only its SHA-256 is stored."""
        token, csrf, now = secrets.token_urlsafe(32), secrets.token_urlsafe(32), time.time()
        c = self.conn()
        c.execute("DELETE FROM sessions WHERE expires_at < ? OR last_seen < ?", (now, now - idle_seconds()))
        c.execute("INSERT INTO sessions(id, user_id, csrf, created_at, last_seen, expires_at, ip, user_agent) VALUES (?,?,?,?,?,?,?,?)",
                  (_sid(token), uid, csrf, now, now, now + session_seconds(), ip, str(user_agent or "")[:300]))
        c.commit()
        return token, csrf

    def load_session(self, token):
        if not token or len(token) > 200:
            return None
        sid = _sid(token)
        r = self.one("""SELECT s.id AS sid, s.user_id, s.csrf, s.expires_at, s.last_seen, u.username, u.portal_role,
                               u.must_change, u.disabled, u.display_name, u.email
                        FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id=?""", (sid,))
        if not r:
            return None
        now, c = time.time(), self.conn()
        if r["expires_at"] < now or r["last_seen"] < now - idle_seconds() or r["disabled"]:
            c.execute("DELETE FROM sessions WHERE id=?", (sid,))
            c.commit()
            return None
        if now - r["last_seen"] > 30:   # sliding idle window, written at most twice a minute per session
            c.execute("UPDATE sessions SET last_seen=? WHERE id=?", (now, sid))
            c.commit()
        return r

    def end_session(self, token):
        if token:
            c = self.conn()
            c.execute("DELETE FROM sessions WHERE id=?", (_sid(token),))
            c.commit()

    def end_user_sessions(self, uid, keep_token=None):
        c = self.conn()
        if keep_token:
            c.execute("DELETE FROM sessions WHERE user_id=? AND id<>?", (uid, _sid(keep_token)))
        else:
            c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        c.commit()

    # -------------------------------------------------------------- first run and break-glass
    def bootstrap(self, out=None):
        """No users yet: create the admin from PORTAL_ADMIN_USER / PORTAL_ADMIN_PASSWORD (admin in every module too).
        A generated password is printed once and must be changed at first sign-in. Returns the user name or None."""
        out = out or sys.stdout
        if self.count_users():
            return None
        username = (os.environ.get("PORTAL_ADMIN_USER") or "admin").strip()
        if not USERNAME_RE.match(username):
            print(f"[portal] PORTAL_ADMIN_USER {username!r} is not a valid user name; using 'admin'", file=out, flush=True)
            username = "admin"
        password = os.environ.get("PORTAL_ADMIN_PASSWORD") or ""
        generated = not password
        weak = bool(password) and bool(security.password_problem(password, username))
        if generated:
            password = security.generate_password()
        c, now = self.conn(), iso()
        try:
            cur = c.execute("""INSERT INTO users(username, display_name, email, password_hash, portal_role, must_change, disabled,
                                                 created_at, created_by, updated_at, password_changed_at)
                               VALUES (?,?,NULL,?,'admin',?,0,?,'bootstrap',?,?)""",
                            (username, username, security.hash_password(password), 1 if (generated or weak) else 0, now, now, now))
            self._set_roles(c, cur.lastrowid, {p: (top_role(p), None) for p in MODULES}, "bootstrap")
            c.commit()
        except sqlite3.IntegrityError:   # another worker won the race
            c.rollback()
            return None
        self.audit("system", "bootstrap admin", target=username, status=201,
                   detail={"password": "generated" if generated else "from PORTAL_ADMIN_PASSWORD", "must_change": generated or weak})
        if generated:
            bar = "=" * 72
            print(f"\n{bar}\n  Aether Security Center first run: created admin user '{username}'\n  One-time password: {password}\n"
                  f"  Sign in and choose a new password. This is shown only once.\n{bar}\n", file=out, flush=True)
        elif weak:
            print(f"[portal] created admin '{username}' from PORTAL_ADMIN_PASSWORD, which is weaker than policy — "
                  f"a password change is required at first sign-in", file=out, flush=True)
        else:
            print(f"[portal] created admin '{username}' from PORTAL_ADMIN_PASSWORD", file=out, flush=True)
        return username

    def break_glass(self, username):
        """CLI recovery: give `username` a new generated password (must change at sign-in), enable it and make it a
        portal admin; creates the account if it does not exist. Ends its sessions. Returns (password, created)."""
        username = clean_username(username)
        password = security.generate_password()
        u = self.user_by_name(username)
        if u is None:
            self.create_user(username, password, portal_role="admin", must_change=True, created_by="cli")
            created = True
        else:
            self.update_user(u["id"], {"portal_role": "admin", "disabled": 0})
            self.set_password(u["id"], password, must_change=True)
            self.end_user_sessions(u["id"])
            created = False
        self.audit("cli", "break-glass admin reset", role="admin", target=username, status=200,
                   detail={"created": created, "password": "generated", "must_change": True})
        return password, created
