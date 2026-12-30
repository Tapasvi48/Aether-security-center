"""Who may use the console, and what they may do.

Three modes, chosen by the environment:

  open          nothing set: everyone may do everything (as before).
  Basic         APP_USERNAME + APP_PASSWORD: HTTP Basic auth on every request (as before). /api/soar/* keeps its own
                X-SOAR-Key.
  portal        PORTAL_SECRET (>= 32 characters, the portal's PORTAL_EDR_SECRET): people sign in on the Aether Security
                Center portal, which sends them here with a one-time ticket (GET /api/auth/portal?ticket=...). The
                console opens its own session (cookie `edr_session`, HttpOnly, SameSite=Lax, Secure over https, 8 h,
                60 min idle) with the role the portal gave: viewer (read only) or admin (everything). A page opened
                without a session is sent to the portal (PORTAL_URL + "/?app=edr"); an API call gets 401.
                Behind the Security Center one-port gateway PORTAL_URL is "/" (the portal at the root of the same
                origin): the browser goes to "/?app=edr". The session cookie's Path is the console's prefix
                (EDR_BASE_PATH, default /edr; app/basepath.py), so the other apps on that origin never receive it.
                APP_USERNAME / APP_PASSWORD, when set, stay as the break-glass admin (Basic auth; open /?local=1 in a
                browser to be asked for them).

Roles (portal mode): viewer = GET only (plus logout and the bulk look-up, which only reads); admin = everything.
Machine endpoints keep their own keys: /api/soar/* (X-SOAR-Key) and, in portal mode, /api/seceon/webhook (its token).
The in-process cache warmer (main.py) is let through from 127.0.0.1 with a header carrying a random per-process secret.

Sessions, portal users, used ticket ids and the sign-in log live in their own SQLite file next to the database
(<data>/edr_auth.db), never in the data database: a session write must not clear the page cache, and a laptop -> VM
snapshot (app/mirror.py) can never carry them.
"""
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, Body, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from . import basepath, config, mirror, portalsso

SESSION_COOKIE = "edr_session"
SESSION_HOURS = float(os.environ.get("EDR_SESSION_HOURS") or 8)
IDLE_MINUTES = float(os.environ.get("EDR_IDLE_MINUTES") or 60)
ROLES = ("viewer", "admin")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
INTERNAL_HEADER = "x-edr-internal"
INTERNAL_SECRET = secrets.token_urlsafe(32)          # per process: only the in-process cache warmer knows it
# reached without a session: the signed ticket is the authentication
TICKET_PATHS = {("GET", "/api/auth/portal"), ("POST", "/api/auth/portal/revoke"), ("GET", "/api/auth/config")}
# a viewer may POST to these (they only read)
VIEWER_POST_OK = {"/api/auth/logout", "/api/lookup", "/api/lookup/export",
                  "/api/attendance/me",   # an analyst's own status / leave only (app/attendance.py checks the roster link)
                  "/api/views/save", "/api/views/delete"}   # the user's own saved table views (app/savedviews.py checks the owner)
# a viewer may not read these (a key that would let them write through a machine endpoint)
ADMIN_ONLY_GET = {"/api/splunk/soar/key"}
DEFAULT_PORTAL_PORT = 8700
LOG_KEEP = 5000

SCHEMA = """
CREATE TABLE IF NOT EXISTS portal_users (
    sub TEXT PRIMARY KEY,           -- the portal's user id
    username TEXT NOT NULL,
    name TEXT,
    email TEXT,
    role TEXT NOT NULL,             -- viewer | admin (as the portal last said)
    disabled INTEGER NOT NULL DEFAULT 0,   -- 1 after a portal revoke, until the next login ticket
    last_login_at REAL,
    revoked_at REAL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,    -- SHA-256 of the cookie value; the value itself is never stored
    sub TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    expires_at REAL NOT NULL,
    ip TEXT,
    user_agent TEXT
);
CREATE INDEX IF NOT EXISTS ix_sessions_sub ON sessions(sub);
CREATE TABLE IF NOT EXISTS portal_jti (jti TEXT PRIMARY KEY, keep_until REAL NOT NULL);
CREATE TABLE IF NOT EXISTS auth_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT, who TEXT, action TEXT, ip TEXT, status INTEGER, detail TEXT
);
"""
_READY = set()
_READY_LOCK = threading.Lock()


# ------------------------------------------------------------------ the auth database
def db_path():
    return Path(config.DB_PATH).parent / "edr_auth.db"


def connect():
    path = db_path()
    fresh = not path.exists()
    c = sqlite3.connect(path, timeout=30)
    c.row_factory = sqlite3.Row
    if fresh:
        try:
            path.chmod(0o600)
        except OSError:
            pass
    key = str(path)
    if key not in _READY:
        with _READY_LOCK:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)
            c.commit()
            _READY.add(key)
    return c


def _now():
    return time.time()


def _iso(ts=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_now() if ts is None else ts))


def log(who, action, request=None, status=200, **detail):
    try:
        c = connect()
        try:
            c.execute("INSERT INTO auth_log(ts, who, action, ip, status, detail) VALUES (?,?,?,?,?,?)",
                      (_iso(), str(who or "")[:120], action, client_ip(request) if request else "", int(status),
                       json.dumps(detail, default=str)[:2000]))
            c.execute("DELETE FROM auth_log WHERE id <= (SELECT MAX(id) FROM auth_log) - ?", (LOG_KEEP,))
            c.commit()
        finally:
            c.close()
    except sqlite3.Error:
        pass


def use_jti(jti, exp):
    """Replay store for portal tickets: False when this jti was used before. Kept until exp + 300 s."""
    c = connect()
    try:
        c.execute("DELETE FROM portal_jti WHERE keep_until < ?", (_now(),))
        try:
            c.execute("INSERT INTO portal_jti(jti, keep_until) VALUES (?, ?)", (jti, float(exp + portalsso.REPLAY_KEEP)))
            c.commit()
        except sqlite3.IntegrityError:
            return False
        return True
    finally:
        c.close()


def _hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(sub, request):
    token = secrets.token_urlsafe(32)
    now = _now()
    c = connect()
    try:
        c.execute("DELETE FROM sessions WHERE expires_at < ? OR last_seen < ?", (now, now - IDLE_MINUTES * 60))
        c.execute("INSERT INTO sessions(token_hash, sub, created_at, last_seen, expires_at, ip, user_agent) VALUES (?,?,?,?,?,?,?)",
                  (_hash(token), sub, now, now, now + SESSION_HOURS * 3600, client_ip(request),
                   (request.headers.get("user-agent") or "")[:300]))
        c.commit()
    finally:
        c.close()
    return token


def end_session(token):
    if not token:
        return
    c = connect()
    try:
        c.execute("DELETE FROM sessions WHERE token_hash=?", (_hash(token),))
        c.commit()
    finally:
        c.close()


def session_user(token):
    """The signed-in user for a session cookie value, or None (unknown, expired, idle too long, or revoked)."""
    if not token or len(token) > 200:
        return None
    now = _now()
    c = connect()
    try:
        r = c.execute("""SELECT s.token_hash, s.last_seen, s.expires_at, u.sub, u.username, u.name, u.email, u.role, u.disabled
                         FROM sessions s JOIN portal_users u ON u.sub = s.sub WHERE s.token_hash=?""", (_hash(token),)).fetchone()
        if not r:
            return None
        if r["expires_at"] < now or r["last_seen"] < now - IDLE_MINUTES * 60 or r["disabled"] or r["role"] not in ROLES:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (r["token_hash"],))
            c.commit()
            return None
        if now - r["last_seen"] > 60:      # idle clock: one write a minute at most
            c.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, r["token_hash"]))
            c.commit()
        return {"username": r["username"], "name": r["name"] or r["username"], "email": r["email"], "role": r["role"],
                "sub": r["sub"], "source": "portal"}
    finally:
        c.close()


# ------------------------------------------------------------------ request helpers
def client_ip(request):
    try:
        return (request.client.host if request.client else "") or ""
    except AttributeError:
        return ""


def _forwarded(request, name):
    return (request.headers.get(name) or "").split(",")[0].strip().lower()


def _is_https(request):
    # behind the gateway (or any TLS-terminating proxy) the browser's scheme is in X-Forwarded-Proto; trusting it only
    # decides the cookie's Secure flag
    return request.url.scheme == "https" or _forwarded(request, "x-forwarded-proto") == "https"


def via_gateway(request):
    """The request came through the Security Center gateway: it carries the console's prefix (or the console is at the
    root) and the proxy's X-Forwarded-Host."""
    return bool(_forwarded(request, "x-forwarded-host")) and (bool(request.scope.get(basepath.SCOPE_KEY)) or not basepath.BASE)


def portal_home(request):
    """The portal's address for this browser: PORTAL_URL, else this host on port 8700 with this scheme.
    A relative PORTAL_URL ("/": the portal at the gateway's root) is used only for requests that came through the
    gateway; on the console's own port that path would lead back to the console itself (a redirect loop), so ""."""
    u = portalsso.portal_url()
    if u.startswith("/"):
        return u if via_gateway(request) else ""
    if u:
        return u
    if via_gateway(request):
        return "/"                                      # one VM, one port: the portal is at the gateway's root
    host = request.url.hostname or ""
    if not host or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-" for ch in host):
        return ""
    scheme = "https" if _is_https(request) else "http"
    return f"{scheme}://{'[' + host + ']' if ':' in host else host}:{DEFAULT_PORTAL_PORT}"


def portal_entry(request):
    """Where a browser without a session is sent: the portal's page, opened on this console's tile."""
    home = portal_home(request)
    return f"{home.rstrip('/')}/?app=edr" if home else ""


def _basic_configured():
    return bool(config.APP_USERNAME and config.APP_PASSWORD)


def _basic_state(request):
    """None (no Basic header), True (valid break-glass credentials) or False (a wrong attempt)."""
    hdr = request.headers.get("authorization", "")
    if not hdr.lower().startswith("basic "):
        return None
    if not _basic_configured():
        return False
    try:
        user, _, pw = base64.b64decode(hdr[6:]).decode().partition(":")
    except ValueError:
        return False
    return secrets.compare_digest(user, config.APP_USERNAME) and secrets.compare_digest(pw, config.APP_PASSWORD)


def _basic_challenge():
    return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="Aether Security Center"'})


def is_internal(request):
    """The in-process cache warmer: GET from 127.0.0.1 carrying this process's random secret."""
    got = request.headers.get(INTERNAL_HEADER, "")
    return (bool(got) and request.method == "GET" and client_ip(request) in ("127.0.0.1", "::1")
            and secrets.compare_digest(got, INTERNAL_SECRET))


def _same_origin(request):
    """A cookie-authenticated write must come from this console's own pages. SameSite=Lax cookies are also sent by the
    other consoles on the same host (another port is the same site), so the Origin header decides."""
    origin = request.headers.get("origin")
    if not origin:
        return True               # same-origin fetches from older browsers, curl, server-to-server
    try:
        o = urlsplit(origin)
    except ValueError:
        return False
    # behind a reverse proxy that rewrites Host, X-Forwarded-Host carries the browser's host (a cross-site page cannot set
    # it: a non-simple header needs a CORS preflight, which this console never grants)
    # (the Security Center gateway sets X-Forwarded-Host too, and passes the browser's Host through)
    def norm(netloc):
        n = netloc.lower()
        default = {"http": ":80", "https": ":443"}.get((o.scheme or "").lower())
        return n[: -len(default)] if default and n.endswith(default) else n
    hosts = {norm((request.headers.get(h) or "").split(",")[0].strip()) for h in ("host", "x-forwarded-host")}
    return bool(o.netloc) and norm(o.netloc) in hosts - {""}


def session_tokens(request):
    """Every edr_session value the browser sent. Cookies ignore the port, so a browser may hold an older cookie with
    Path=/ (set before the /edr prefix) beside the current one; request.cookies would keep only one of them."""
    out = []
    for part in (request.headers.get("cookie") or "").split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name.strip() == SESSION_COOKIE:
            value = value.strip().strip('"')
            if value and value not in out:
                out.append(value)
    return out[:4]


def _json(status, detail, **extra):
    return JSONResponse({"detail": detail, **extra}, status_code=status, headers={"Cache-Control": "no-store"})


def identify(request):
    """(user dict, None) or (None, the response to send). Does not look at the path (the caller exempts paths)."""
    if not portalsso.enabled():
        if _basic_configured():                         # as before: optional Basic auth
            if _basic_state(request) is not True:
                return None, _basic_challenge()
            return {"username": config.APP_USERNAME, "name": config.APP_USERNAME, "role": "admin", "source": "basic"}, None
        return {"username": None, "name": None, "role": "admin", "source": "open"}, None
    user = None
    for token in session_tokens(request):
        user = session_user(token)
        if user:
            return user, None
    basic = _basic_state(request)
    if basic is True:
        return {"username": config.APP_USERNAME, "name": config.APP_USERNAME, "role": "admin", "source": "basic"}, None
    path = request.url.path
    if basic is False:                                  # a wrong break-glass attempt: ask again
        return None, _basic_challenge()
    if path.startswith("/api/"):
        return None, _json(401, "not_signed_in", message="Sign in through the sign-in portal.",
                           portal=portal_entry(request))
    if request.query_params.get("local") == "1" and _basic_configured():
        return None, _basic_challenge()                 # break-glass: the browser asks for APP_USERNAME / APP_PASSWORD
    target = portal_entry(request)
    if not target:
        return None, error_page(request, "Open Aether Security Center from the sign-in portal.", 401)
    return None, RedirectResponse(target, status_code=302, headers={"Cache-Control": "no-store"})


async def guard(request, call_next):
    """The access middleware (main.py): authentication, the mirror's read-only rule, then the role."""
    path, method = request.url.path, request.method.upper()
    if (method, path) in TICKET_PATHS or mirror.is_agent_path(method, path):
        return await call_next(request)                 # signed ticket / mirror bearer token checked by the route
    if is_internal(request):
        return await call_next(request)
    machine = path.startswith("/api/soar/") or (portalsso.enabled() and path == "/api/seceon/webhook")
    user = None
    if not machine:
        user, refusal = identify(request)
        if refusal is not None:
            return refusal
        request.state.user = user
    if mirror.refuses(method, path):
        return _json(403, "mirror_read_only", message=mirror.REFUSAL)
    if user is not None and user["role"] != "admin" and path in ADMIN_ONLY_GET:
        return _json(403, "read_only_role", message="Only an Aether Security Center admin can see this key.")
    if user is not None and method not in SAFE_METHODS and path.startswith("/api/"):
        if user["role"] != "admin" and path not in VIEWER_POST_OK:
            return _json(403, "read_only_role", message="Your role in Aether Security Center is viewer (read only). "
                                                        "Ask a portal admin for the admin role.")
        if user["source"] == "portal" and not _same_origin(request):
            return _json(403, "cross_origin", message="This request did not come from Aether Security Center's own pages.")
    return await call_next(request)


def current_role(request):
    """The role of the request's user ("admin" when the console is open, behind Basic auth, or the cache warmer)."""
    user = getattr(request.state, "user", None)
    return (user or {}).get("role") or "admin"


# ------------------------------------------------------------------ pages
def error_page(request, reason, status):
    home = portal_entry(request)
    link = f'<p><a href="{escape(home, quote=True)}">Back to the sign-in portal</a></p>' if home else ""
    body = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Aether Security Center - portal sign-in failed</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:#f4f6fa;color:#1d2530;margin:0;display:grid;place-items:center;min-height:100vh}}
main{{background:#fff;border:1px solid #dfe4ec;border-radius:14px;padding:28px 32px;max-width:440px;margin:16px}}
h1{{font-size:17px;margin:0 0 8px}}p{{margin:0 0 14px;color:#3f4b5a}}a{{color:#1e50c9}}</style></head>
<body><main><h1>Sign-in through the portal failed</h1><p>{escape(str(reason))}</p>{link}</main></body></html>"""
    return HTMLResponse(body, status_code=status, headers={
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


def _set_cookie(resp, request, token):
    # Path = the console's prefix (/edr): behind the gateway the portal, EASM and VulnManagement share this origin
    resp.set_cookie(SESSION_COOKIE, token, max_age=int(SESSION_HOURS * 3600), path=basepath.cookie_path(), httponly=True,
                    samesite="lax", secure=_is_https(request))


# ------------------------------------------------------------------ routes
router = APIRouter()


@router.get("/api/auth/config")
def auth_config():
    """Public: whether this console uses the portal and where it is. No secret, no user data."""
    return {"enabled": portalsso.enabled(), "url": portalsso.portal_url(), "only": portalsso.portal_only()}


@router.get("/api/auth/portal")
def portal_signin(request: Request, ticket: str = ""):
    if not portalsso.enabled():
        log("(portal)", "portal sign-in", request, 404, reason="portal sign-in off")
        return error_page(request, "Portal sign-in is not switched on for this console.", 404)
    try:
        p = portalsso.verify(ticket, typ="login", replay=use_jti)
    except portalsso.TicketError as exc:
        log("(portal)", "portal sign-in", request, 401, reason=str(exc))
        return error_page(request, str(exc), 401)
    sub, username = p["sub"].strip(), p["username"].strip()[:120]
    role = str(p.get("role") or "").strip().lower()
    if role not in ROLES:
        log(username, "portal sign-in", request, 403, reason=f"no EDR role ({role or 'none'})", sub=sub)
        return error_page(request, "The portal gave this account no access to Aether Security Center. Ask a portal admin.", 403)
    now = _now()
    c = connect()
    try:
        old = c.execute("SELECT role, disabled FROM portal_users WHERE sub=?", (sub,)).fetchone()
        c.execute("""INSERT INTO portal_users(sub, username, name, email, role, disabled, last_login_at) VALUES (?,?,?,?,?,0,?)
                     ON CONFLICT(sub) DO UPDATE SET username=excluded.username, name=excluded.name, email=excluded.email,
                         role=excluded.role, disabled=0, last_login_at=excluded.last_login_at""",
                  (sub, username, (p.get("name") or username)[:200], (p.get("email") or None), role, now))
        c.commit()
    finally:
        c.close()
    for old_token in session_tokens(request):              # whoever this browser was signed in as before
        end_session(old_token)
    token = create_session(sub, request)
    detail = {"sub": sub, "role": role}
    if old and old["role"] != role:
        detail["role_change"] = f"{old['role']} -> {role}"
    if old and old["disabled"]:
        detail["enabled_again"] = True
    log(username, "portal sign-in", request, 302, **detail)
    resp = RedirectResponse(basepath.url("/"), status_code=302, headers={"Cache-Control": "no-store"})
    if basepath.cookie_path() != "/":    # drop a cookie from before the prefix (Path=/), or it would shadow the new one
        resp.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="lax", secure=_is_https(request))
    _set_cookie(resp, request, token)
    return resp


@router.post("/api/auth/portal/revoke")
def portal_revoke(request: Request, data: dict = Body(default={})):
    """Server-to-server from the portal: the signed revoke ticket is the authentication. Ends that person's sessions here
    and keeps them out until the portal sends a new login ticket."""
    if not portalsso.enabled():
        return _json(404, "Portal sign-in is not switched on for this console", code="portal_off")
    try:
        p = portalsso.verify((data or {}).get("ticket") if isinstance(data, dict) else "", typ="revoke", replay=use_jti)
    except portalsso.TicketError as exc:
        log("(portal)", "portal revoke", request, 401, reason=str(exc))
        return _json(401, f"Revoke refused: {exc}", code="bad_ticket")
    sub, username = p["sub"].strip(), p["username"].strip()[:120]
    c = connect()
    try:
        n = c.execute("SELECT COUNT(*) FROM sessions WHERE sub=?", (sub,)).fetchone()[0]
        c.execute("DELETE FROM sessions WHERE sub=?", (sub,))
        found = c.execute("SELECT 1 FROM portal_users WHERE sub=?", (sub,)).fetchone() is not None
        c.execute("""INSERT INTO portal_users(sub, username, name, email, role, disabled, revoked_at) VALUES (?,?,?,?, 'viewer', 1, ?)
                     ON CONFLICT(sub) DO UPDATE SET disabled=1, revoked_at=excluded.revoked_at""",
                  (sub, username, (p.get("name") or username)[:200], p.get("email") or None, _now()))
        c.commit()
    finally:
        c.close()
    log(username, "portal revoke", request, 200, sub=sub, sessions_ended=n, found=found)
    return {"ok": True, "found": found, "disabled": True, "sessions_ended": n}


@router.get("/api/auth/me")
def me(request: Request):
    user = getattr(request.state, "user", None) or {"username": None, "name": None, "role": "admin", "source": "open"}
    return JSONResponse({"user": user.get("username"), "name": user.get("name"), "email": user.get("email"),
                         "role": user.get("role"), "source": user.get("source"),
                         "portal": {**auth_config(), "entry": portal_entry(request) if portalsso.enabled() else ""},
                         "console_role": mirror.role()}, headers={"Cache-Control": "no-store"})


@router.post("/api/auth/logout")
def logout(request: Request):
    user = getattr(request.state, "user", None) or {}
    for token in session_tokens(request):
        end_session(token)
    if user.get("source") == "portal":
        log(user.get("username"), "logout", request, 200, sub=user.get("sub"))
    resp = JSONResponse({"ok": True, "portal": portal_entry(request) if portalsso.enabled() else ""},
                        headers={"Cache-Control": "no-store"})
    for path in dict.fromkeys((basepath.cookie_path(), "/")):   # "/" too: a cookie set before the prefix existed
        resp.delete_cookie(SESSION_COOKIE, path=path, httponly=True, samesite="lax", secure=_is_https(request))
    return resp
