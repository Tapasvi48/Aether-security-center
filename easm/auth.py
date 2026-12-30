"""Sign-in, roles, sessions, CSRF and the audit log for Aether EASM.

Roles (lowest to highest):
  viewer   read-only: every GET, plus signing out and changing their own password
  admin    everything: triage, scanning, settings, connectors, alert-delivery tests, users, seed deletion, the audit log
(An older "analyst" role is migrated to viewer by init_schema: least privilege, an admin promotes who needs more.)

How a request is authenticated (checked by `middleware`, which server.py installs):
  * `Authorization: Bearer <EASM_API_TOKEN>` when that env var is set, for automation. The token acts with the role in
    EASM_API_TOKEN_ROLE (default admin) and needs no CSRF token because it is not sent automatically by a browser.
  * Otherwise a server-side session: an opaque random token in the HttpOnly, SameSite=Strict `easm_session` cookie.
    Only its SHA-256 is stored. Sessions end at an absolute lifetime (EASM_SESSION_HOURS, default 8) or after
    EASM_SESSION_IDLE_MINUTES (default 60) without a request, and on sign-out.
  * State-changing requests on a session must carry `X-CSRF-Token` equal to the `easm_csrf` cookie (double submit),
    and that value must also be the one bound to the session server-side.

First run: when the users table is empty, `bootstrap()` creates an admin named EASM_ADMIN_USER (default "admin") with
EASM_ADMIN_PASSWORD. Without that variable a random password is generated, printed once to the container log and must
be changed at first sign-in. No credential is hard-coded and the plaintext is never stored.

Aether Portal (one sign-in page for this console and VulnManagement) hands the browser a signed one-time ticket that
GET /api/easm/auth/portal trades for a normal session here; the portal's revoke ticket disables the linked account
(`easm/portalsso.py` checks tickets, the routes at the end of this file decide accounts and roles; docs/portal.md).

Alongside this password path, `easm/sso.py` offers OpenID Connect sign-in (Entra ID / Azure AD, Okta, Keycloak) for the
accounts the corporate directory owns. It uses the sessions, roles, cookies and audit log defined here; nothing about
the password path changes, and an account the directory provisioned simply has no usable password.

Every write (POST/PUT/PATCH/DELETE) by an authenticated caller is recorded in audit_log with who, what, the target,
when, the outcome and the source IP — including the ones the role check refused."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import basepath, db, mirror, portalsso

ROLES = ("viewer", "admin")
RANK = {r: i for i, r in enumerate(ROLES)}
SESSION_COOKIE = "easm_session"
CSRF_COOKIE = "easm_csrf"
CSRF_HEADER = "x-csrf-token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$")
MIN_PASSWORD = 10

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer', must_change INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT, created_by TEXT, last_login_at TEXT, password_changed_at TEXT);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, csrf TEXT NOT NULL,
  created_at REAL NOT NULL, last_seen REAL NOT NULL, expires_at REAL NOT NULL, ip TEXT, user_agent TEXT);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT, role TEXT, via TEXT, ip TEXT,
  method TEXT, action TEXT, target TEXT, status INTEGER, detail TEXT);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor);
CREATE TABLE IF NOT EXISTS sso_state (
  state TEXT PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL, created_at REAL NOT NULL, ip TEXT, next TEXT,
  user_id INTEGER);
CREATE INDEX IF NOT EXISTS idx_sso_state_at ON sso_state(created_at);
"""


def init_schema(conn):
    """Create the auth tables. Called from db.init_db() so every database (tests included) has them."""
    conn.executescript(SCHEMA)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    # single sign-on identity: (sso_issuer, sso_subject) is the durable claim, username is only a handle we derived
    # from it, so a renamed account in the directory never silently inherits an old console account.
    for col, decl in (("sso_issuer", "TEXT"), ("sso_subject", "TEXT"), ("email", "TEXT"),
                      ("display_name", "TEXT"), ("source", "TEXT NOT NULL DEFAULT 'local'")):
        if col not in cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} {decl}")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_sso ON users(sso_issuer, sso_subject) WHERE sso_subject IS NOT NULL")
    # Aether Portal: portal_sub is the portal's user id (the durable link), portal_revoked marks an account the portal
    # (not an admin here) disabled, so the portal's next sign-in for that person may enable it again
    cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    for col, decl in (("portal_sub", "TEXT"), ("portal_revoked", "INTEGER NOT NULL DEFAULT 0")):
        if col not in cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} {decl}")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_portal ON users(portal_sub) WHERE portal_sub IS NOT NULL")
    # how a session was opened: a portal session is not held to the forced change of a temporary local password
    if "login_via" not in {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}:
        conn.execute("ALTER TABLE sessions ADD COLUMN login_via TEXT")
    portalsso.init_schema(conn)   # used portal ticket ids (replay protection)
    # two roles only: a retired role (the old "analyst") becomes viewer, never silently admin
    conn.execute("UPDATE users SET role='viewer' WHERE role NOT IN (%s)" % ",".join("'%s'" % r for r in ROLES))
    # a sign-in started from a session we already issued must end as that same person, so remember who started it
    if "user_id" not in {r[1] for r in conn.execute("PRAGMA table_info(sso_state)")}:
        conn.execute("ALTER TABLE sso_state ADD COLUMN user_id INTEGER")


def _env_float(name, default):
    try:
        return float(os.environ.get(name) or default)
    except ValueError:
        return float(default)


def session_seconds():
    return _env_float("EASM_SESSION_HOURS", 8) * 3600


def idle_seconds():
    return _env_float("EASM_SESSION_IDLE_MINUTES", 60) * 60


# ------------------------------------------------------------------ password hashing (scrypt, per-user salt)
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P, _DKLEN = 2 ** 14, 8, 1, 32


def _b64(b):
    return base64.b64encode(b).decode("ascii")


def hash_password(password):
    """`scrypt$n$r$p$salt$hash` — 16 random salt bytes per password, parameters stored so they can be raised later."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(str(password).encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_DKLEN)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(dk)}"


# An account provisioned by the directory has no local password: `easm/sso.py` stores this in place of a hash, and
# verify_password() only accepts scrypt$, so the string can never be matched by a sign-in attempt.
NO_PASSWORD_PREFIX = "sso-no-password$"


def has_password(row):
    """Whether this account can sign in with a local password at all."""
    return not str((row or {}).get("password_hash") or "").startswith(NO_PASSWORD_PREFIX)


def verify_password(password, stored):
    try:
        algo, n, r, p, salt, expected = str(stored or "").split("$")
        if algo != "scrypt":
            return False
        n, r, p = int(n), int(r), int(p)
        if n > 2 ** 20 or r > 32 or p > 16:   # refuse parameters that would let a tampered row exhaust memory
            return False
        expected = base64.b64decode(expected)
        dk = hashlib.scrypt(str(password).encode("utf-8"), salt=base64.b64decode(salt), n=n, r=r, p=p,
                            dklen=len(expected), maxmem=256 * 1024 * 1024)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


_DUMMY = {}


def _dummy_hash():
    """A real hash to verify against when the user does not exist, so a miss costs the same time as a hit."""
    if "h" not in _DUMMY:
        _DUMMY["h"] = hash_password(secrets.token_urlsafe(16))
    return _DUMMY["h"]


def password_problem(password, username=""):
    """Why a new password is not acceptable, or None."""
    pw = str(password or "")
    if len(pw) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters"
    if len(pw) > 256:
        return "Password is too long (256 characters at most)"
    if username and pw.lower() == str(username).lower():
        return "Password must not be the user name"
    return None


def generate_password():
    return secrets.token_urlsafe(15)   # ~120 bits, 20 characters


# ------------------------------------------------------------------ login rate limiting (in-process)
_FAILS = {}
_FAIL_LOCK = threading.Lock()


def _limits():
    return (int(_env_float("EASM_LOGIN_MAX_FAILS", 5)), int(_env_float("EASM_LOGIN_MAX_FAILS_PER_IP", 20)),
            _env_float("EASM_LOGIN_WINDOW_SECONDS", 900))


def _rl_keys(ip, username):
    per_user, per_ip, _ = _limits()
    return [(f"u:{str(username or '').lower()}", per_user), (f"ip:{ip}", per_ip)]


def login_retry_after(ip, username, since=0.0):
    """Seconds until this user/IP may try again, or 0. A user name is locked after EASM_LOGIN_MAX_FAILS failures and
    an address after EASM_LOGIN_MAX_FAILS_PER_IP failures inside the window. Failures before `since` (the user's last
    password change, e.g. a reset with `python -m easm.resetlogin`) no longer count."""
    _, _, window = _limits()
    now = time.time()
    wait = 0
    with _FAIL_LOCK:
        for key, limit in _rl_keys(ip, username):
            hits = [t for t in _FAILS.get(key, []) if now - t < window and t >= since]
            _FAILS[key] = hits
            if len(hits) >= limit:
                wait = max(wait, int(hits[-limit] + window - now) + 1)
    return wait


def note_login_failure(ip, username):
    now = time.time()
    with _FAIL_LOCK:
        for key, _ in _rl_keys(ip, username):
            _FAILS.setdefault(key, []).append(now)
        if len(_FAILS) > 10000:   # bound memory under a spray of random names
            _, _, window = _limits()
            for k in [k for k, v in _FAILS.items() if not v or now - v[-1] > window]:
                _FAILS.pop(k, None)


def clear_login_failures(ip, username):
    with _FAIL_LOCK:
        _FAILS.pop(f"u:{str(username or '').lower()}", None)


def reset_rate_limits():
    with _FAIL_LOCK:
        _FAILS.clear()


# ------------------------------------------------------------------ request helpers
def trusted_proxy(request):
    """Whether this request's X-Forwarded-* headers may be believed. EASM_TRUST_PROXY=1 trusts any peer (a proxy on the
    same host, the old setting); a comma-separated list of addresses or CIDR ranges (the one-port gateway on the private
    Docker network, e.g. 172.16.0.0/12,10.0.0.0/8) trusts only those peers; anything else (the default 0) trusts none."""
    raw = os.environ.get("EASM_TRUST_PROXY", "").strip()
    if raw.lower() in ("1", "true", "yes", "on"):
        return True
    if not raw or raw.lower() in ("0", "false", "no", "off"):
        return False
    import ipaddress
    try:
        peer = ipaddress.ip_address((request.client.host if request.client else "").split("%")[0])
    except ValueError:
        return False
    for part in raw.split(","):
        try:
            if part.strip() and peer in ipaddress.ip_network(part.strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def forwarded(request, name):
    """The first value of an X-Forwarded-<name> header from a trusted proxy, else ""."""
    if not trusted_proxy(request):
        return ""
    return request.headers.get("x-forwarded-" + name, "").split(",")[0].strip()


def client_ip(request):
    fwd = forwarded(request, "for")
    if fwd:
        return fwd[:64]
    return (request.client.host if request.client else "")[:64]


def request_scheme(request):
    proto = forwarded(request, "proto").lower()
    return "https" if (proto or request.url.scheme) == "https" else "http"


def public_base(request):
    """This console's address as the browser sees it: EASM_PUBLIC_URL, else scheme and host of this request (from a
    trusted proxy's X-Forwarded-*). A request that came in under EASM_BASE_PATH (the gateway, the UI) gets the prefix
    (http://vm:8080/easm), one straight to the console's port without it does not (http://vm:8770), so a redirect or
    callback returns the browser to where its cookies are."""
    scope = getattr(request, "scope", None)
    prefix = basepath.base_path() if isinstance(scope, dict) and scope.get("easm_base_path") else ""
    pub = os.environ.get("EASM_PUBLIC_URL", "").strip()
    if pub:
        return basepath.under_prefix(pub, prefix)
    host = forwarded(request, "host")
    if host and re.match(r"^[A-Za-z0-9.:\[\]-]+$", host):
        return f"{request_scheme(request)}://{host}{prefix}"
    base = str(request.base_url).rstrip("/")
    proto = forwarded(request, "proto").lower()
    if proto in ("http", "https"):
        base = re.sub(r"^https?(?=://)", proto, base)
    return base + prefix


def _cookie_secure(request):
    mode = os.environ.get("EASM_COOKIE_SECURE", "auto").lower()
    if mode in ("1", "true", "yes"):
        return True
    if mode in ("0", "false", "no"):
        return False
    return request_scheme(request) == "https"


def _origin_ok(request):
    """A browser-sent Origin (or Referer) must name this host (the gateway's host when the request came through a
    trusted proxy). Absent headers are allowed (curl, the TestClient)."""
    src = request.headers.get("origin") or request.headers.get("referer")
    if not src or src == "null":
        return src != "null"
    netloc = urlsplit(src).netloc.lower()
    hosts = {request.headers.get("host", "").lower()}
    if trusted_proxy(request):
        hosts.add(forwarded(request, "host").lower())
    hosts.discard("")
    return netloc in hosts


def api_token():
    return os.environ.get("EASM_API_TOKEN", "").strip()


def principal(request):
    """The authenticated caller attached by the middleware, or None."""
    return getattr(request.state, "principal", None)


def current_principal(request):
    """The caller of a route the middleware leaves public (the single sign-on round trip): the browser still sends its
    session cookie, so such a route can record and re-check who it started with. None when there is no valid session."""
    return authenticate(request)[0]


def actor_name(request, default="aether.admin"):
    p = principal(request) if request is not None else None
    return (p or {}).get("username") or default


def set_audit(request, target=None, detail=None):
    """Let a handler name the object it changed (the middleware otherwise uses the path parameters)."""
    if target is not None:
        request.state.audit_target = str(target)[:300]
    if detail is not None:
        request.state.audit_detail = detail


# ------------------------------------------------------------------ audit log
def audit(actor, action, *, role="", via="", ip="", method="", target="", status=None, detail=None):
    try:
        c = db.get_conn()
        c.execute("INSERT INTO audit_log(at, actor, role, via, ip, method, action, target, status, detail) VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (db.iso(), str(actor or "")[:120], role or "", via or "", ip or "", method or "", str(action or "")[:200],
                   str(target or "")[:300], status,
                   json.dumps(detail, default=str)[:2000] if isinstance(detail, (dict, list)) else (str(detail)[:2000] if detail else None)))
        c.commit()
    except sqlite3.Error as e:   # the audit log must never take a request down with it, but a gap is reported
        print(f"[easm.auth] audit write failed: {e}", file=sys.stderr, flush=True)


def prune_audit(days=None):
    days = int(_env_float("EASM_AUDIT_KEEP_DAYS", 365) if days is None else days)
    if days <= 0:
        return
    cutoff = db.iso(db.now() - timedelta(days=days))
    c = db.get_conn()
    c.execute("DELETE FROM audit_log WHERE at < ?", (cutoff,))
    c.commit()


# ------------------------------------------------------------------ users + sessions
def _user_view(r):
    return {k: r[k] for k in ("id", "username", "role", "must_change", "disabled", "created_at", "created_by",
                              "last_login_at", "password_changed_at", "sso_issuer", "sso_subject", "email",
                              "display_name", "source", "portal_sub")}


def get_user(username):
    return db.one("SELECT * FROM users WHERE username=?", (str(username or ""),))


def create_user(username, password, role, *, must_change=True, created_by="system"):
    username = str(username or "").strip()
    if not USERNAME_RE.match(username):
        raise ValueError("User name: 2-64 characters, letters, digits and . _ @ - only")
    if role not in RANK:
        raise ValueError("Role must be viewer or admin")
    problem = password_problem(password, username)
    if problem:
        raise ValueError(problem)
    c = db.get_conn()
    try:
        cur = c.execute("""INSERT INTO users(username, password_hash, role, must_change, disabled, created_at, created_by, password_changed_at)
                           VALUES (?,?,?,?,0,?,?,?)""",
                        (username, hash_password(password), role, 1 if must_change else 0, db.iso(), created_by, db.iso()))
        c.commit()
    except sqlite3.IntegrityError:
        raise ValueError("That user name is taken")
    return cur.lastrowid


def _sid(token):
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def create_session(user_id, ip="", user_agent="", via=None):
    """Returns (token, csrf). The cookie carries the token; the database keeps only its hash. `via` records how the
    session was opened ("portal" for Aether Portal)."""
    token, csrf, now = secrets.token_urlsafe(32), secrets.token_urlsafe(32), time.time()
    c = db.get_conn()
    c.execute("DELETE FROM sessions WHERE expires_at < ? OR last_seen < ?", (now, now - idle_seconds()))
    c.execute("INSERT INTO sessions(id, user_id, csrf, created_at, last_seen, expires_at, ip, user_agent, login_via) VALUES (?,?,?,?,?,?,?,?,?)",
              (_sid(token), user_id, csrf, now, now, now + session_seconds(), ip, str(user_agent or "")[:300], via))
    c.commit()
    return token, csrf


def load_session(token):
    if not token or len(token) > 200:
        return None
    sid = _sid(token)
    r = db.one("""SELECT s.id AS sid, s.user_id, s.csrf, s.expires_at, s.last_seen, s.login_via, u.username, u.role, u.must_change, u.disabled
                  FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id=?""", (sid,))
    if not r:
        return None
    now = time.time()
    c = db.get_conn()
    if r["expires_at"] < now or r["last_seen"] < now - idle_seconds() or r["disabled"]:
        c.execute("DELETE FROM sessions WHERE id=?", (sid,))
        c.commit()
        return None
    if now - r["last_seen"] > 30:   # sliding idle window; written at most twice a minute per session
        c.execute("UPDATE sessions SET last_seen=? WHERE id=?", (now, sid))
        c.commit()
    return r


def end_session(token):
    if token:
        c = db.get_conn()
        c.execute("DELETE FROM sessions WHERE id=?", (_sid(token),))
        c.commit()


def end_user_sessions(user_id, keep_token=None):
    c = db.get_conn()
    if keep_token:
        c.execute("DELETE FROM sessions WHERE user_id=? AND id<>?", (user_id, _sid(keep_token)))
    else:
        c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    c.commit()


def bootstrap(out=None):
    """First run: no users yet → create the admin from EASM_ADMIN_USER / EASM_ADMIN_PASSWORD. A generated password is
    printed once (to the container log) and must be changed at first sign-in. Returns the created user name or None."""
    out = out or sys.stdout
    c = db.get_conn()
    if c.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        return None
    username = (os.environ.get("EASM_ADMIN_USER") or "admin").strip()
    if not USERNAME_RE.match(username):
        print(f"[easm.auth] EASM_ADMIN_USER {username!r} is not a valid user name; using 'admin'", file=out, flush=True)
        username = "admin"
    password = os.environ.get("EASM_ADMIN_PASSWORD") or ""
    generated = not password
    weak = bool(password) and bool(password_problem(password, username))
    if generated:
        password = generate_password()
    try:
        c.execute("""INSERT INTO users(username, password_hash, role, must_change, disabled, created_at, created_by, password_changed_at)
                     VALUES (?,?,?,?,0,?,?,?)""",
                  (username, hash_password(password), "admin", 1 if (generated or weak) else 0, db.iso(), "bootstrap", db.iso()))
        c.commit()
    except sqlite3.IntegrityError:   # another worker won the race
        return None
    audit("system", "bootstrap admin", target=username, status=201,
          detail={"password": "generated" if generated else "from EASM_ADMIN_PASSWORD", "must_change": generated or weak})
    if generated:
        bar = "=" * 72
        print(f"\n{bar}\n  Aether EASM first run: created admin user '{username}'\n  One-time password: {password}\n"
              f"  Sign in and choose a new password. This is shown only once.\n{bar}\n", file=out, flush=True)
    elif weak:
        print(f"[easm.auth] created admin '{username}' from EASM_ADMIN_PASSWORD, which is weaker than policy — "
              f"a password change is required at first sign-in", file=out, flush=True)
    else:
        print(f"[easm.auth] created admin '{username}' from EASM_ADMIN_PASSWORD", file=out, flush=True)
    return username


def authenticate(request):
    """(principal, error). Bearer token first (automation), then the session cookie."""
    authz = request.headers.get("authorization", "")
    tok = api_token()
    if authz.lower().startswith("bearer "):
        if tok and hmac.compare_digest(authz[7:].strip().encode(), tok.encode()):
            role = os.environ.get("EASM_API_TOKEN_ROLE", "admin").strip().lower()
            return {"username": "api-token", "role": role if role in RANK else "viewer", "via": "token", "must_change": 0}, None
        return None, "Invalid bearer token"
    r = load_session(request.cookies.get(SESSION_COOKIE, ""))
    if not r:
        return None, "Sign in required"
    # a temporary local password must be replaced before it is used again, but someone the portal vouched for did
    # not sign in with it: the forced change only applies to password sessions
    must_change = 0 if r["login_via"] == "portal" else r["must_change"]
    return {"username": r["username"], "role": r["role"], "user_id": r["user_id"], "via": "session",
            "csrf": r["csrf"], "must_change": must_change, "login_via": r["login_via"] or ""}, None


# ------------------------------------------------------------------ role policy
# admin-only reads and writes; everything else: GET → viewer, write → admin (kept separate: they also mark what
# stays admin-only if a write role is ever added back)
_ADMIN_READ = [re.compile(p) for p in (r"^/api/easm/auth/users(/|$)", r"^/api/easm/audit(/|$)",
                                        r"^/api/easm/mirror/config/?$")]
_ADMIN_WRITE = [(None, re.compile(p)) for p in (
    r"^/api/easm/settings/?$", r"^/api/easm/connectors(/|$)", r"^/api/easm/notify(/|$)", r"^/api/easm/nessus/test/?$",
    r"^/api/easm/auth/users(/|$)", r"^/api/easm/auth/sso/(test|link)", r"^/api/easm/policies/?$", r"^/api/easm/nodes(/|$)")] + [("DELETE", re.compile(r"^/api/easm/targets/[^/]+/?$")), ("DELETE", re.compile(r"^/api/easm/scan/artifacts(/|$)"))]
_SELF_SERVICE = {"/api/easm/auth/logout", "/api/easm/auth/password"}
# the single sign-on round trip runs in the browser before anyone is signed in: /start sends the user to the IdP and
# /callback comes back with it. /status only says whether the door exists. The state/nonce check in easm/sso.py is what
# makes the callback safe, not a session.
_PUBLIC = {("POST", "/api/easm/auth/login"), ("GET", "/api/easm/health"), ("HEAD", "/api/easm/health"),
           ("GET", "/api/easm/auth/sso/status"), ("GET", "/api/easm/auth/sso/start"),
           ("GET", "/api/easm/auth/sso/callback"),
           # Aether Portal: the signed one-time ticket is the authentication (easm/portalsso.py), not a session
           ("GET", "/api/easm/auth/portal"), ("GET", "/api/easm/auth/portal/config"),
           ("POST", "/api/easm/auth/portal/revoke")}
_MUST_CHANGE_OK = {"/api/easm/auth/me", "/api/easm/auth/password", "/api/easm/auth/logout"}
# scanner workers authenticate with their own bearer token, not a browser session
_NODE_AGENT_RX = re.compile(r"^/api/easm/nodes/\d+/(?:next|ping|push|jobs/\d+/(?:progress|result))$")
_PROTECTED_NON_API = ("/shots/", "/docs", "/redoc", "/openapi.json")


def required_role(method, path):
    """The lowest role allowed to make this request, or None when it is public (the SPA shell, static assets, login)."""
    method = method.upper()
    if method == "POST" and _NODE_AGENT_RX.match(path):
        return None
    if mirror.is_agent_path(method, path):
        return None   # the laptop's snapshot push: easm/mirror.py checks the mirror token itself
    if (method, path) in _PUBLIC:
        return None
    if not path.startswith("/api/") and not path.startswith(_PROTECTED_NON_API):
        return None   # "/", /static/* and the SPA fallback: the shell holds no data, its API calls are checked
    if any(rx.match(path) for rx in _ADMIN_READ):
        return "admin"
    if method in SAFE_METHODS:
        return "viewer"
    if any((m is None or m == method) and rx.match(path) for m, rx in _ADMIN_WRITE):
        return "admin"
    if path in _SELF_SERVICE:
        return "viewer"
    return "admin"


def _deny(status, detail, code):
    return JSONResponse({"detail": detail, "code": code}, status_code=status)


def _target_of(request):
    t = getattr(request.state, "audit_target", None)
    if t:
        return t
    pp = request.scope.get("path_params") or {}
    return ", ".join(f"{k}={v}" for k, v in pp.items())


def _action_of(request):
    route = request.scope.get("route")
    path = getattr(route, "path", None) or request.scope.get("path", "")
    return f"{request.method} {path}"


async def middleware(request, call_next):
    """Authenticate, enforce the role and CSRF, and audit every write. server.py installs this as HTTP middleware."""
    path, method = request.scope.get("path", ""), request.method.upper()
    if mirror.refuses(method, path):
        # the VM mirror (EASM_ROLE=mirror) shows the laptop's state; only sign-in, users and its token change here
        return _deny(403, mirror.REFUSAL, "mirror_read_only")
    if path.startswith("/api/easm/pentest") and "vector" in hidden_modules():
        return _deny(404, "Vector Command is not part of this edition", "module_off")   # its campaigns send traffic
    need = required_role(method, path)
    if need is None:
        return await call_next(request)
    who, err = await run_in_threadpool(authenticate, request)
    if not who:
        return _deny(401, err, "unauthenticated")
    request.state.principal = who
    ip = client_ip(request)
    unsafe = method not in SAFE_METHODS

    async def record(status, detail=None):
        if unsafe:
            await run_in_threadpool(audit, who["username"], _action_of(request), role=who["role"], via=who["via"], ip=ip,
                                    method=method, target=_target_of(request), status=status,
                                    detail=detail if detail is not None else getattr(request.state, "audit_detail", None))

    if who.get("must_change") and path not in _MUST_CHANGE_OK:
        await record(403, {"denied": "must change password first"})
        return _deny(403, "Change your password before continuing", "password_change_required")
    if RANK.get(who["role"], -1) < RANK[need]:
        await record(403, {"denied": f"needs {need}"})
        return _deny(403, f"Your role ({who['role']}) cannot do this — it needs {need}", "forbidden")
    if unsafe and who["via"] == "session":
        hdr, cookie = request.headers.get(CSRF_HEADER, ""), request.cookies.get(CSRF_COOKIE, "")
        if not (hdr and cookie and hmac.compare_digest(hdr, cookie) and hmac.compare_digest(hdr, who["csrf"])) \
                or not _origin_ok(request):
            await record(403, {"denied": "csrf"})
            return _deny(403, "Missing or invalid CSRF token — reload the page and try again", "csrf")
    resp = await call_next(request)
    await record(resp.status_code)
    return resp


# ------------------------------------------------------------------ routes
router = APIRouter()


def cookie_path(request):
    """The session cookies' Path: the prefix when the request came in under it (the gateway: other apps on the same
    origin never see them), "/" when it came straight to the console's port without it."""
    return basepath.cookie_path() if request.scope.get("easm_base_path") else "/"


def set_session_cookies(resp, request, token, csrf):
    age = int(session_seconds())
    secure = _cookie_secure(request)
    path = cookie_path(request)
    if path != "/":   # a cookie left at "/" by an earlier sign-in on the console's own port would shadow the new one
        _clear_cookies(resp, paths=("/",))
    resp.set_cookie(SESSION_COOKIE, token, max_age=age, httponly=True, samesite="strict", secure=secure, path=path)
    resp.set_cookie(CSRF_COOKIE, csrf, max_age=age, httponly=False, samesite="strict", secure=secure, path=path)


def _clear_cookies(resp, paths=None):
    for path in (paths or dict.fromkeys(("/", basepath.cookie_path()))):
        resp.delete_cookie(SESSION_COOKIE, path=path, samesite="strict", httponly=True)
        resp.delete_cookie(CSRF_COOKIE, path=path, samesite="strict")


@router.get("/api/easm/health")
def health():
    """Unauthenticated liveness probe for the container HEALTHCHECK. Says nothing about the data."""
    db.get_conn().execute("SELECT 1").fetchone()
    out = {"ok": True, "role": mirror.role()}
    if mirror.is_mirror():   # when the laptop last pushed its state here (no data, just the time)
        out["last_snapshot_at"] = mirror.vm_state().get("last_snapshot_at")
    return out


def _changed_at(u):
    """The user's last password change as epoch seconds (0 when unknown)."""
    try:
        return datetime.strptime(str(u["password_changed_at"]), db.ISO).replace(tzinfo=timezone.utc).timestamp() if u else 0.0
    except (TypeError, ValueError, KeyError, IndexError):
        return 0.0


@router.post("/api/easm/auth/login")
def login(request: Request, data: dict = Body(...)):
    username = str(data.get("username") or "").strip()[:64]
    password = str(data.get("password") or "")[:256]
    ip = client_ip(request)
    if not _origin_ok(request):
        raise HTTPException(403, "Cross-site sign-in refused")
    u = get_user(username) if username else None
    wait = login_retry_after(ip, username, since=_changed_at(u))
    if wait:
        audit(username or "(blank)", "login", via="password", ip=ip, method="POST", target=username, status=429,
              detail={"result": "rate limited"})
        return JSONResponse({"detail": f"Too many failed sign-ins. Try again in {max(1, wait // 60)} min.", "code": "rate_limited"},
                            status_code=429, headers={"Retry-After": str(wait)})
    ok = verify_password(password, u["password_hash"] if u else _dummy_hash()) and u is not None and not u["disabled"]
    if not ok:
        note_login_failure(ip, username)
        audit(username or "(blank)", "login", via="password", ip=ip, method="POST", target=username, status=401,
              detail={"result": "disabled user" if (u and u["disabled"]) else "bad credentials"})
        raise HTTPException(401, "Invalid user name or password")
    clear_login_failures(ip, username)
    token, csrf = create_session(u["id"], ip, request.headers.get("user-agent", ""))
    c = db.get_conn()
    c.execute("UPDATE users SET last_login_at=? WHERE id=?", (db.iso(), u["id"]))
    c.commit()
    audit(u["username"], "login", role=u["role"], via="password", ip=ip, method="POST", target=u["username"], status=200)
    resp = JSONResponse({"ok": True, "user": {"username": u["username"], "role": u["role"], "must_change": bool(u["must_change"])},
                         "csrf": csrf})
    set_session_cookies(resp, request, token, csrf)
    return resp


@router.post("/api/easm/auth/logout")
def logout(request: Request):
    end_session(request.cookies.get(SESSION_COOKIE, ""))
    resp = JSONResponse({"ok": True})
    _clear_cookies(resp)
    return resp


# The production edition leaves these console modules out of the UI and refuses their APIs; the code stays.
PRODUCTION_HIDDEN = ("workspace", "assetgraph", "savedqueries", "referencelists", "workflows",   # Queries & Automation
                     "vector", "pentest", "anomaly")                                              # Labs


def hidden_modules():
    """Console modules this deployment turns off: EASM_EDITION=production hides the preset above, and
    EASM_HIDE_MODULES (comma-separated route ids) adds or, on its own, replaces it."""
    out = list(PRODUCTION_HIDDEN) if os.environ.get("EASM_EDITION", "").strip().lower() == "production" else []
    out += [m.strip().lower() for m in os.environ.get("EASM_HIDE_MODULES", "").split(",") if m.strip()]
    return sorted(set(out))


@router.get("/api/easm/auth/me")
def me(request: Request):
    p = principal(request) or {}
    out = {"username": p.get("username"), "role": p.get("role"), "via": p.get("via"), "must_change": bool(p.get("must_change")),
           "roles": list(ROLES), "hidden_modules": hidden_modules(),
           "scan_mode": "remote" if os.environ.get("EASM_SCAN_MODE", "").strip().lower() == "remote" else "local",
           "console_role": mirror.role(), "portal": portalsso.config(), "login_via": p.get("login_via") or ""}
    if mirror.is_mirror():
        out["mirror"] = mirror.banner_info()
    if p.get("via") == "session":
        out["csrf"] = p.get("csrf")
        u = db.one("SELECT last_login_at, source, email, display_name, password_hash, portal_sub FROM users WHERE id=?", (p.get("user_id"),))
        if u:
            out["last_login_at"] = u["last_login_at"]
            out["source"] = u["source"] or "local"
            out["email"] = u["email"]
            out["display_name"] = u["display_name"]
            out["has_password"] = has_password(u)
            out["portal_linked"] = bool(u["portal_sub"])
    return out


@router.post("/api/easm/auth/password")
def change_password(request: Request, data: dict = Body(...)):
    p = principal(request) or {}
    if p.get("via") != "session":
        raise HTTPException(400, "Only a signed-in user can change a password")
    u = db.one("SELECT * FROM users WHERE id=?", (p["user_id"],))
    set_audit(request, target=p["username"])
    if not u:
        raise HTTPException(404, "No such user")
    if not has_password(u):
        raise HTTPException(400, "This account signs in through the directory and has no password of its own — ask an administrator to give it one")
    if not verify_password(str(data.get("current") or ""), u["password_hash"]):
        raise HTTPException(400, "Current password is wrong")
    new = str(data.get("new") or "")
    problem = password_problem(new, u["username"])
    if problem:
        raise HTTPException(400, problem)
    if verify_password(new, u["password_hash"]):
        raise HTTPException(400, "Choose a password different from the current one")
    c = db.get_conn()
    c.execute("UPDATE users SET password_hash=?, must_change=0, password_changed_at=? WHERE id=?",
              (hash_password(new), db.iso(), u["id"]))
    c.commit()
    end_user_sessions(u["id"], keep_token=request.cookies.get(SESSION_COOKIE, ""))   # sign out everywhere else
    return {"ok": True}


def _active_admins(exclude_id=None):
    return db.one("SELECT COUNT(*) n FROM users WHERE role='admin' AND disabled=0 AND id<>?", (exclude_id or -1,))["n"]


@router.get("/api/easm/auth/users")
def list_users():
    rows = db.rows("SELECT * FROM users ORDER BY username COLLATE NOCASE")
    live = {r["user_id"]: r["n"] for r in db.rows("SELECT user_id, COUNT(*) n FROM sessions WHERE expires_at > ? GROUP BY user_id", (time.time(),))}
    return {"rows": [{**_user_view(r), "sessions": live.get(r["id"], 0), "has_password": has_password(r)} for r in rows],
            "roles": list(ROLES)}


@router.post("/api/easm/auth/users")
def add_user(request: Request, data: dict = Body(...)):
    username = str(data.get("username") or "").strip()
    role = str(data.get("role") or "viewer").strip().lower()
    password = str(data.get("password") or "")
    generated = not password
    if generated:
        password = generate_password()
    set_audit(request, target=username, detail={"role": role, "password": "generated" if generated else "set by admin"})
    try:
        uid = create_user(username, password, role, must_change=True, created_by=actor_name(request))
    except ValueError as e:
        raise HTTPException(400, str(e))
    out = {"ok": True, "id": uid, "username": username, "role": role, "must_change": True}
    if generated:
        out["password"] = password   # shown to the admin once; never stored in plaintext
    return out


@router.put("/api/easm/auth/users/{uid}")
def edit_user(uid: int, request: Request, data: dict = Body(...)):
    u = db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not u:
        raise HTTPException(404, "No such user")
    me_id = (principal(request) or {}).get("user_id")
    changes, out, c = {}, {"ok": True}, db.get_conn()
    if "role" in data:
        role = str(data["role"]).strip().lower()
        if role not in RANK:
            raise HTTPException(400, "Role must be viewer or admin")
        if u["role"] == "admin" and role != "admin" and not _active_admins(exclude_id=uid):
            raise HTTPException(400, "This is the last active admin — promote another user first")
        changes["role"] = role
    if "disabled" in data:
        if not isinstance(data["disabled"], bool):
            raise HTTPException(400, "disabled must be true or false")
        if data["disabled"] and uid == me_id:
            raise HTTPException(400, "You cannot disable your own account")
        if data["disabled"] and u["role"] == "admin" and not _active_admins(exclude_id=uid):
            raise HTTPException(400, "This is the last active admin — it cannot be disabled")
        changes["disabled"] = 1 if data["disabled"] else 0
    if data.get("reset_password"):
        pw = generate_password()
        changes.update(password_hash=hash_password(pw), must_change=1, password_changed_at=db.iso())
        out["password"] = pw
    if not changes:
        return out
    set_audit(request, target=u["username"], detail={k: v for k, v in changes.items() if k != "password_hash"}
              | ({"password": "reset"} if "password_hash" in changes else {}))
    c.execute(f"UPDATE users SET {', '.join(f'{k}=?' for k in changes)} WHERE id=?", list(changes.values()) + [uid])
    c.commit()
    if changes.get("disabled") or "password_hash" in changes:
        end_user_sessions(uid)
    return out


@router.delete("/api/easm/auth/users/{uid}")
def delete_user(uid: int, request: Request):
    u = db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not u:
        raise HTTPException(404, "No such user")
    set_audit(request, target=u["username"])
    if uid == (principal(request) or {}).get("user_id"):
        raise HTTPException(400, "You cannot delete your own account")
    if u["role"] == "admin" and not _active_admins(exclude_id=uid):
        raise HTTPException(400, "This is the last active admin — it cannot be deleted")
    c = db.get_conn()
    c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    c.execute("DELETE FROM users WHERE id=?", (uid,))
    c.commit()
    return {"ok": True}


def _int(v, default, lo, hi):
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


@router.get("/api/easm/audit")
def audit_list(page: str = "1", size: str = "50", q: str = "", actor: str = "", status: str = ""):
    page, size = _int(page, 1, 1, 100000), _int(size, 50, 1, 500)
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
    total = db.one(f"SELECT COUNT(*) n FROM audit_log{sql_where}", prm)["n"]
    rows = db.rows(f"SELECT * FROM audit_log{sql_where} ORDER BY id DESC LIMIT ? OFFSET ?", prm + [size, (page - 1) * size])
    return {"rows": rows, "total": total, "page": page, "size": size}


# ------------------------------------------------------------------ Aether Portal sign-in (easm/portalsso.py)
# The portal is the source of truth for the accounts it manages: each sign-in through it re-applies the role it
# grants here, and its revoke ticket disables the linked account. Two things it can never do: disable or demote this
# console's last active admin (that is audited instead), and undo a disable made by an admin of this console.
class _PortalRefused(Exception):
    def __init__(self, msg, status=403, detail=None):
        super().__init__(msg)
        self.status, self.detail = status, detail or {}


def _portal_home(request):
    """Where the error page sends people back to: PORTAL_URL (a relative one, "/" on the one-port gateway, as
    "/?app=easm"), else this host on the portal's port with this scheme."""
    u = portalsso.portal_link()
    if u:
        return u
    scheme = request_scheme(request)
    host = request.url.hostname or ""
    if not re.match(r"^[A-Za-z0-9.:-]+$", host):
        return "/"
    return f"{scheme}://{'[' + host + ']' if ':' in host else host}:8700/"


def _portal_error_page(request, reason, status):
    from html import escape
    home = _portal_home(request)
    body = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Aether EASM - portal sign-in failed</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:#f4f6fa;color:#1d2530;margin:0;display:grid;place-items:center;min-height:100vh}}
main{{background:#fff;border:1px solid #dfe4ec;border-radius:14px;padding:28px 32px;max-width:440px;margin:16px}}
h1{{font-size:17px;margin:0 0 8px}}p{{margin:0 0 14px;color:#3f4b5a}}a{{color:#1e50c9}}</style></head>
<body><main><h1>Sign-in through the portal failed</h1><p>{escape(str(reason))}</p>
<p><a href="{escape(home, quote=True)}">Back to Aether Portal</a></p></main></body></html>"""
    return HTMLResponse(body, status_code=status, headers={
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


def _portal_account(p):
    """Find (by portal user id, then by user name), link or create the console account for a verified login ticket and
    apply the portal's role. Returns (user row, audit detail)."""
    sub, username = p["sub"].strip(), p["username"].strip()
    role = str(p.get("role") or "").strip().lower()
    email = (p.get("email") or "").strip()[:254] or None
    name = (p.get("name") or "").strip()[:200] or None
    detail = {"portal_sub": sub[:128], "portal_role": role[:20]}
    if role not in RANK:
        raise _PortalRefused(f"the portal gave this account no role in the EASM console ({role or 'none'})", 403, detail)
    c = db.get_conn()
    u = db.one("SELECT * FROM users WHERE portal_sub=?", (sub,))
    if not u:
        u = get_user(username)
        if u:
            if u["portal_sub"]:
                raise _PortalRefused(f"the console account {u['username']!r} is already linked to another portal user — "
                                     "ask an administrator", 409, {**detail, "collision": u["username"]})
            if u["disabled"]:   # refuse before linking: nothing changes for an account an admin here switched off
                raise _PortalRefused("this account has been disabled in the EASM console — ask an EASM administrator", 403,
                                     {**detail, "disabled": "by a console admin"})
            try:
                c.execute("UPDATE users SET portal_sub=? WHERE id=? AND portal_sub IS NULL", (sub, u["id"]))
                c.commit()
            except sqlite3.IntegrityError:
                raise _PortalRefused("this portal user is already linked to another console account", 409, detail)
            detail["linked"] = u["username"]
        else:
            if not USERNAME_RE.match(username):
                raise _PortalRefused("the portal user name cannot be used here (2-64 characters, letters, digits and "
                                     ". _ @ - only)", 400, detail)
            try:
                c.execute("""INSERT INTO users(username, password_hash, role, must_change, disabled, created_at, created_by,
                                               email, display_name, source, portal_sub)
                             VALUES (?,?,?,0,0,?,'portal',?,?,'portal',?)""",
                          (username, NO_PASSWORD_PREFIX + secrets.token_urlsafe(32), role, db.iso(), email, name, sub))
                c.commit()
            except sqlite3.IntegrityError:   # a parallel sign-in created it first
                raise _PortalRefused("the account was being created by another sign-in — try again", 409, detail)
            detail["provisioned"] = True
        u = db.one("SELECT * FROM users WHERE portal_sub=?", (sub,))
    if u["disabled"] and not u["portal_revoked"]:
        raise _PortalRefused("this account has been disabled in the EASM console — ask an EASM administrator", 403,
                             {**detail, "disabled": "by a console admin"})
    if u["disabled"]:
        detail["enabled_again"] = True   # the portal took access away earlier and has now given it back
    if u["role"] == "admin" and role != "admin" and not u["disabled"] and not _active_admins(exclude_id=u["id"]):
        role = "admin"
        detail["kept_admin"] = "last active admin of this console: not demoted"
    changes = {"role": role, "disabled": 0, "portal_revoked": 0, "last_login_at": db.iso()}
    if email:
        changes["email"] = email
    if name:
        changes["display_name"] = name
    c.execute(f"UPDATE users SET {', '.join(k + '=?' for k in changes)} WHERE id=?", list(changes.values()) + [u["id"]])
    c.commit()
    if u["role"] != role:
        detail["role"] = f"{u['role']} -> {role}"
    return db.one("SELECT * FROM users WHERE id=?", (u["id"],)), detail


@router.get("/api/easm/auth/portal/config")
def portal_config():
    """Public: whether the sign-in page offers Aether Portal, where it is, and whether it is the only door."""
    return portalsso.config()


@router.get("/api/easm/auth/portal")
def portal_signin(request: Request, ticket: str = ""):
    ip = client_ip(request)

    def fail(reason, status, who="(portal)", detail=None):
        audit(who, "portal sign-in", via="portal", ip=ip, method="GET", target=who if who != "(portal)" else "",
              status=status, detail={"reason": reason, **(detail or {})})
        return _portal_error_page(request, reason, status)

    if not portalsso.enabled():
        return fail("portal sign-in is not switched on for this console.", 404)
    try:
        p = portalsso.verify(ticket, typ="login")
    except portalsso.TicketError as e:
        return fail(str(e), 401)
    who = p["username"].strip()[:120]
    try:
        u, detail = _portal_account(p)
    except _PortalRefused as e:
        return fail(str(e), e.status, who, e.detail)
    end_session(request.cookies.get(SESSION_COOKIE, ""))   # whoever this browser was signed in as before
    token, csrf = create_session(u["id"], ip, request.headers.get("user-agent", ""), via="portal")
    audit(u["username"], "portal sign-in", role=u["role"], via="portal", ip=ip, method="GET", target=u["username"],
          status=302, detail=detail)
    resp = RedirectResponse(basepath.url("/"), status_code=302, headers={"Cache-Control": "no-store"})
    set_session_cookies(resp, request, token, csrf)
    return resp


@router.post("/api/easm/auth/portal/revoke")
def portal_revoke(request: Request, data: dict = Body(default={})):
    """Server-to-server from the portal: the signed revoke ticket is the authentication."""
    ip = client_ip(request)

    def answer(status, body, who="(portal)", detail=None):
        audit(who, "portal revoke", via="portal", ip=ip, method="POST", target=who if who != "(portal)" else "",
              status=status, detail=detail or body)
        return JSONResponse(body, status_code=status)

    if not portalsso.enabled():
        return answer(404, {"detail": "Portal sign-in is not switched on for this console", "code": "portal_off"})
    try:
        p = portalsso.verify((data or {}).get("ticket") if isinstance(data, dict) else "", typ="revoke")
    except portalsso.TicketError as e:
        return answer(401, {"detail": f"Revoke refused: {e}", "code": "bad_ticket"})
    sub = p["sub"].strip()
    u = db.one("SELECT * FROM users WHERE portal_sub=?", (sub,))
    if not u:
        return answer(200, {"ok": True, "found": False}, p["username"].strip()[:120], {"portal_sub": sub[:128], "found": False})
    detail = {"portal_sub": sub[:128], "account": u["username"]}
    if u["role"] == "admin" and not u["disabled"] and not _active_admins(exclude_id=u["id"]):
        return answer(409, {"detail": f"{u['username']} is the last active admin of this console and stays enabled",
                            "code": "last_admin"}, u["username"], {**detail, "kept": "last active admin"})
    c = db.get_conn()
    if not u["disabled"]:
        # portal_revoked: a later portal sign-in may enable it again; a disable made here keeps it off
        c.execute("UPDATE users SET disabled=1, portal_revoked=1 WHERE id=?", (u["id"],))
        c.commit()
    n = db.one("SELECT COUNT(*) n FROM sessions WHERE user_id=?", (u["id"],))["n"]
    end_user_sessions(u["id"])
    return answer(200, {"ok": True, "found": True, "disabled": True, "sessions_ended": n}, u["username"],
                  {**detail, "sessions_ended": n, "was_disabled": bool(u["disabled"])})
