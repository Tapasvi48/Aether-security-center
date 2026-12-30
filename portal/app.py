"""Aether Security Center (the sign-in portal): one sign-in page for every module (built in: Aether EASM, VulnManagement and
Aether Prism), with users, per-user module access, a role in each module and an audit log. The portal never
proxies a console: after sign-in it sends the browser to the module's console with a short-lived signed ticket
(portal/ticket.py, the "pt1" contract) that the console redeems for its own session.

Modules come from the module registry (portal/registry.py): the JSON list in SC_MODULES_FILE (default
/etc/aether/modules.json, written by sc.py), or, when that file is missing, the built-in three:
    easm  Aether EASM          none | viewer | admin
    vuln  VulnManagement       none | viewer | analyst | admin | oem | msp   (oem / msp need an organization)
    edr   Aether Prism (EDR)   none | viewer | admin
A module added to the registry later (e.g. examples/hello-module) is just another entry: its name, icon, colours, roles
and SSO paths come from the file, the page draws it from /api/portal/me (catalog), and every existing user has it off
until an admin switches it on. "none" (no row) means the module is off for that user: no tile on the home page and 403
on /api/portal/go/<module>. Browser hand-off: <module URL><sso.redeem>?ticket=<pt1>; revoke push: POST
<internal URL><sso.revoke> {"ticket": ...}; both URLs are the module's root with its base path (see registry.py).

Environment (per module, <MOD> = its env_prefix: EASM | VULN | EDR | ...; these win over the modules file):
    PORTAL_<MOD>_SECRET        shared with that console's PORTAL_SECRET; at least 32 characters, one per module
                               (`python -m portal --new-secret`). Empty or short = the module shows as "not set up".
    PORTAL_<MOD>_URL           the console's address as the *browser* reaches it: an absolute http(s) URL such as
                               https://easm-vm:8770, or a path on the portal's own origin such as /easm (one-port
                               gateway). Anything else (//host, a scheme without "//", a backslash, "..") is ignored.
                               Empty = with PORTAL_GATEWAY=1 the module's gateway path (/easm, /vuln, /edr); otherwise
                               the host name the browser used for the portal, with the module's default port (easm
                               8770, vuln 8080, edr 8765) and the same scheme, which only fits when all consoles run on
                               the portal's own machine.
    PORTAL_<MOD>_INTERNAL_URL  the console's address as the *portal server* reaches it, used only for the best-effort
                               revoke push when a role is removed or a user is disabled / deleted. It may carry the
                               console's path prefix (http://aether-edr:8765/edr): the revoke path is appended to it.
                               Empty = no push (the change still applies at the user's next sign-in via the portal).

One port, one VM (PORTAL_GATEWAY=1): the gateway (Caddy) serves the portal at "/" and the consoles under /easm, /vuln
and /edr on the same origin. The tiles and /api/portal/go/<module> then use those paths, a console that sends a
signed-out browser to "/?app=<module>" gets it straight into that module after sign-in, and with PORTAL_TRUST_PROXY=1
the Origin check and the cookie Secure flag follow the gateway's X-Forwarded-Host / X-Forwarded-Proto.

Several VMs (any split, written by `sc.py setup --vm A=portal,easm --vm B=vuln,edr`): every VM has its own gateway
on its own port with its modules under their base paths, and one VM also runs this portal. sc.py writes each module's
url and internal_url into modules.json: a path such as /easm for modules on the portal's VM, and the other VM's gateway
URL plus base path (http://10.0.0.12:8080/vuln) for modules elsewhere. Each console sets PORTAL_URL to the portal's
browser address and PORTAL_SECRET to its own module's secret. GET /api/portal/health lists which modules are configured
(booleans only, never secrets or URLs).

Portal itself: PORTAL_PORT (8700), PORTAL_HOST (0.0.0.0), PORTAL_DB_PATH (/data/portal/portal.db), PORTAL_ADMIN_USER,
PORTAL_ADMIN_PASSWORD, PORTAL_SESSION_HOURS (8), PORTAL_IDLE_MINUTES (60), PORTAL_COOKIE_SECURE (auto|1|0),
PORTAL_TRUST_PROXY (0), PORTAL_LOGIN_MAX_FAILS (5), PORTAL_LOGIN_MAX_FAILS_PER_IP (20), PORTAL_LOGIN_WINDOW_SECONDS
(900), PORTAL_AUDIT_KEEP_DAYS (365), PORTAL_FONT_DIR (optional; the page's fonts ship in portal/static/fonts).

Authentication works like easm/auth.py: an opaque session token in the HttpOnly, SameSite=Strict `portal_session`
cookie (only its SHA-256 is stored), absolute and idle lifetimes, CSRF double submit (`X-CSRF-Token` = `portal_csrf`
cookie = the value bound to the session) plus an Origin check on every write, a sign-in rate limit, and an audit row
for every write. Cookies are shared by every port on a host, so the names never reuse the consoles' (easm_*, edr_session, ...)."""
import hashlib
import hmac
import base64
import json
import os
import re
import sys
import threading
import time
from html import escape
from pathlib import Path
from urllib import request as urlrequest
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from . import registry, security, ticket
from .store import (MODULES, MODULES_SOURCE, PORTAL_ROLES, PROJECTS, Store, clean_display_name, clean_email, clean_portal_role, clean_roles,
                    session_seconds)

SESSION_COOKIE = "portal_session"
CSRF_COOKIE = "portal_csrf"
CSRF_HEADER = "x-csrf-token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
PUSH_DEADLINE = 3.0          # a revoke push never holds a request longer than this
_HERE = Path(__file__).resolve().parent
PAGE_FILE = _HERE / "static" / "portal.html"
FONT_DIR = Path(os.environ.get("PORTAL_FONT_DIR") or (_HERE / "static" / "fonts"))   # offline fonts, shipped with the portal
_FONT_RE = re.compile(r"^[A-Za-z0-9-]+\.woff2$")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

PUBLIC = {("GET", "/"), ("HEAD", "/"), ("GET", "/api/portal/health"), ("HEAD", "/api/portal/health"),
          ("POST", "/api/portal/login"), ("GET", "/favicon.ico")}
MUST_CHANGE_OK = {"/api/portal/me", "/api/portal/password", "/api/portal/logout"}
ADMIN_RX = re.compile(r"^/api/portal/(users|audit)(/|$)")


# ------------------------------------------------------------------ env helpers
def _env(name, default=""):
    return (os.environ.get(name) or default).strip()


def trust_proxy():
    return _env("PORTAL_TRUST_PROXY") == "1"


def app_secret(project):
    return os.environ.get(f"PORTAL_{PROJECTS[project]['env']}_SECRET", "")


def gateway():
    return _env("PORTAL_GATEWAY") == "1"


# URL checks live in portal/registry.py (the modules file uses the same rules); kept here under their old names
_http_url, _rel_path, module_url = registry.http_url, registry.rel_path, registry.module_url


def configured_url(project):
    """The module's browser URL from PORTAL_<P>_URL (wins), else the modules file's url; "" when neither is set."""
    return module_url(os.environ.get(f"PORTAL_{PROJECTS[project]['env']}_URL", "")) or PROJECTS[project].get("url") or ""


def client_ip(request):
    if trust_proxy():
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "")[:64]


def _scheme(request):
    if trust_proxy():
        proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if proto in ("http", "https"):
            return proto
    return request.url.scheme


def _host_header(request):
    host = request.headers.get("host", "")
    if trust_proxy():
        host = request.headers.get("x-forwarded-host", host).split(",")[0].strip()
    return host


def _cookie_secure(request):
    mode = _env("PORTAL_COOKIE_SECURE", "auto").lower()
    if mode in ("1", "true", "yes"):
        return True
    if mode in ("0", "false", "no"):
        return False
    return _scheme(request) == "https"


_DEFAULT_PORT = {"http": "80", "https": "443"}


def _norm_netloc(netloc, scheme):
    """host[:port] in lower case, with the scheme's default port dropped (https://vm:443 is the origin https://vm)."""
    netloc = (netloc or "").strip().lower()
    port = _DEFAULT_PORT.get(scheme)
    if port and netloc.endswith(":" + port) and not netloc.endswith("]"):
        netloc = netloc[: -len(port) - 1]
    return netloc


def _origin_ok(request):
    """A browser-sent Origin (or Referer) must name this host *and port* (a page of a console on another port of the same
    host is another origin). Behind the one-port gateway (PORTAL_TRUST_PROXY=1) "this host" is the gateway's
    X-Forwarded-Host, and the scheme must match X-Forwarded-Proto when the gateway sends it. Absent headers are
    allowed (curl, the TestClient)."""
    src = request.headers.get("origin") or request.headers.get("referer")
    if not src or src == "null":
        return src != "null"
    try:
        sp = urlsplit(src)
    except ValueError:
        return False
    scheme = (sp.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False
    if trust_proxy() and request.headers.get("x-forwarded-proto") and scheme != _scheme(request):
        return False
    return bool(sp.netloc) and _norm_netloc(sp.netloc, scheme) == _norm_netloc(_host_header(request), scheme)


def app_url(request, project):
    """The console's browser URL (its root, base path included): PORTAL_<APP>_URL (absolute, or a path such as /edr),
    else the modules file's url, else the gateway path when PORTAL_GATEWAY=1, else this request's host name with the
    console's port, same scheme (a module with no known port: its base path on this origin)."""
    p = PROJECTS[project]
    configured = configured_url(project)
    if configured:
        return configured
    if gateway() or not p.get("port"):
        return p["path"]
    try:
        hostname = urlsplit("//" + _host_header(request)).hostname or ""
    except ValueError:
        hostname = ""
    if ":" in hostname:            # IPv6 literal
        if not re.match(r"^[0-9a-fA-F:.]+$", hostname):
            hostname = ""
        else:
            hostname = f"[{hostname}]"
    elif not _HOST_RE.match(hostname):
        hostname = ""
    hostname = hostname or (request.url.hostname or "localhost")
    return f"{_scheme(request)}://{hostname}:{p['port']}"


def internal_url(project):
    """The module's root as the portal server reaches it: PORTAL_<P>_INTERNAL_URL (wins), else the modules file's
    internal_url; "" = no revoke push."""
    return _http_url(os.environ.get(f"PORTAL_{PROJECTS[project]['env']}_INTERNAL_URL", "")) or PROJECTS[project].get("internal_url") or ""


# ------------------------------------------------------------------ revoke push (server to server, best effort)
class _NoRedirect(urlrequest.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


# no proxies (internal container addresses) and no redirects (the ticket goes only where it was addressed)
_OPENER = urlrequest.build_opener(urlrequest.ProxyHandler({}), _NoRedirect())


def _push_one(store, project, user, actor, ip, result):
    p = PROJECTS[project]
    url = internal_url(project) + p["revoke"]
    status, ok, err = None, False, None
    try:
        tok = ticket.mint(app_secret(project), typ="revoke", aud=project, sub=user["id"], username=user["username"],
                          name=user.get("display_name") or user["username"], email=user.get("email"))
        req = urlrequest.Request(url, data=json.dumps({"ticket": tok}).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "aether-portal"})
        with _OPENER.open(req, timeout=PUSH_DEADLINE) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            ok = 200 <= int(status) < 300
    except HTTPError as e:
        status, err = e.code, f"HTTP {e.code}"
    except Exception as e:   # unreachable, timeout, bad URL: recorded, never raised
        err = f"{type(e).__name__}: {str(e)[:200]}"
    result.update(ok=ok, status=status, error=err)
    store.audit(actor, f"revoke push {project}", role="admin", ip=ip, method="POST", target=user["username"],
                status=status if status is not None else 0, detail={"url": url, "ok": ok, "error": err})


def push_revokes(store, user, projects, actor="system", ip=""):
    """Tell each console to disable the user's linked account and end its sessions. Runs in parallel threads and waits
    at most PUSH_DEADLINE seconds in total; a push still running then finishes (and is audited) in the background."""
    out, threads = [], []
    for project in projects:
        res = {"project": project, "ok": None, "status": None, "error": None}
        out.append(res)
        if not internal_url(project):
            res["skipped"] = "no internal URL configured"
        elif not ticket.secret_ok(app_secret(project)):
            res["skipped"] = "no secret configured"
        if res.get("skipped"):
            store.audit(actor, f"revoke push {project}", role="admin", ip=ip, method="POST", target=user["username"],
                        status=None, detail={"skipped": res["skipped"]})
            continue
        th = threading.Thread(target=_push_one, args=(store, project, dict(user), actor, ip, res), daemon=True)
        th.start()
        threads.append((th, res))
    deadline = time.monotonic() + PUSH_DEADLINE
    for th, res in threads:
        th.join(max(0.0, deadline - time.monotonic()))
        if th.is_alive():
            res["pending"] = True
    return out


# ------------------------------------------------------------------ page
def _load_page():
    html = PAGE_FILE.read_text(encoding="utf-8")
    hashes = [base64.b64encode(hashlib.sha256(m.group(1).encode("utf-8")).digest()).decode("ascii")
              for m in re.finditer(r"<script>(.*?)</script>", html, re.S)]
    csp = ("default-src 'self'; script-src " + " ".join(f"'sha256-{h}'" for h in hashes) +
           "; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self';"
           " frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
    return html, csp


def _message_page(title, message, status):
    body = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} — Aether Security Center</title><style>
body{{font-family:Inter,ui-sans-serif,system-ui,sans-serif;background:#f4f6fa;color:#16202c;display:grid;place-items:center;min-height:100vh;margin:0}}
@media (prefers-color-scheme:dark){{body{{background:#0e131a;color:#e6ebf1}} .c{{background:#151b24!important;border-color:#2a3441!important}}}}
.c{{background:#fff;border:1px solid #e2e7ef;border-radius:14px;padding:28px 32px;max-width:460px;box-shadow:0 1px 2px rgba(16,24,40,.05)}}
h1{{font-size:18px;margin:0 0 8px}} p{{color:#646f7d;line-height:1.5;margin:0 0 18px}} a{{color:#2f6bed;font-weight:600;text-decoration:none}}
</style></head><body><div class="c"><h1>{escape(title)}</h1><p>{escape(message)}</p><a href="/">Back to the Security Center</a></div></body></html>"""
    return HTMLResponse(body, status_code=status, headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------ the app
def create_app(db_path=None, *, bootstrap=True, out=None):
    store = Store(db_path).init()
    if bootstrap:
        store.bootstrap(out=out)
    store.prune_audit()
    limiter = security.RateLimiter()
    page_html, page_csp = _load_page()

    app = FastAPI(title="Aether Security Center", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store, app.state.limiter = store, limiter

    # -------------------------------------------------------------- auth plumbing
    def authenticate(request):
        r = store.load_session(request.cookies.get(SESSION_COOKIE, ""))
        if not r:
            return None
        return {"user_id": r["user_id"], "username": r["username"], "portal_role": r["portal_role"],
                "must_change": bool(r["must_change"]), "csrf": r["csrf"]}

    def principal(request):
        return getattr(request.state, "principal", None) or {}

    def set_audit(request, target=None, detail=None):
        if target is not None:
            request.state.audit_target = str(target)[:300]
        if detail is not None:
            request.state.audit_detail = detail

    def required(method, path):
        if (method, path) in PUBLIC or path.startswith("/fonts/"):
            return None
        if not path.startswith("/api/"):
            return None    # unknown non-API paths fall through to a 404
        if ADMIN_RX.match(path):
            return "admin"
        return "user"

    def _deny(status, detail, code):
        return JSONResponse({"detail": detail, "code": code}, status_code=status)

    def _harden(resp, path):
        h = resp.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        return resp

    @app.middleware("http")
    async def guard(request, call_next):
        path, method = request.scope.get("path", ""), request.method.upper()
        need = required(method, path)
        if need is None:
            return _harden(await call_next(request), path)
        who = await run_in_threadpool(authenticate, request)
        is_go = path.startswith("/api/portal/go/")
        if not who:
            if is_go:   # a browser navigation: back to the sign-in page, which comes back here after sign-in
                proj = path.rsplit("/", 1)[-1]
                return _harden(RedirectResponse("/" + (f"?app={proj}" if proj in PROJECTS else ""), 303), path)
            return _harden(_deny(401, "Sign in required", "unauthenticated"), path)
        request.state.principal = who
        ip = client_ip(request)
        unsafe = method not in SAFE_METHODS

        async def record(status, detail=None):
            if unsafe:
                route = request.scope.get("route")
                action = f"{method} {getattr(route, 'path', None) or path}"
                pp = request.scope.get("path_params") or {}
                target = getattr(request.state, "audit_target", None) or ", ".join(f"{k}={v}" for k, v in pp.items())
                await run_in_threadpool(store.audit, who["username"], action, role=who["portal_role"], ip=ip, method=method,
                                        target=target, status=status,
                                        detail=detail if detail is not None else getattr(request.state, "audit_detail", None))

        if who["must_change"] and path not in MUST_CHANGE_OK:
            if is_go:
                return _harden(RedirectResponse("/", 303), path)
            await record(403, {"denied": "must change password first"})
            return _harden(_deny(403, "Change your password before continuing", "password_change_required"), path)
        if need == "admin" and who["portal_role"] != "admin":
            await record(403, {"denied": "needs portal admin"})
            return _harden(_deny(403, "Only a portal admin can do this", "forbidden"), path)
        if unsafe:
            hdr, cookie = request.headers.get(CSRF_HEADER, ""), request.cookies.get(CSRF_COOKIE, "")
            if not (hdr and cookie and hmac.compare_digest(hdr.encode(), cookie.encode())
                    and hmac.compare_digest(hdr.encode(), who["csrf"].encode())) or not _origin_ok(request):
                await record(403, {"denied": "csrf"})
                return _harden(_deny(403, "Missing or invalid CSRF token — reload the page and try again", "csrf"), path)
        resp = await call_next(request)
        await record(resp.status_code)
        return _harden(resp, path)

    def set_session_cookies(resp, request, token, csrf):
        age, secure = int(session_seconds()), _cookie_secure(request)
        resp.set_cookie(SESSION_COOKIE, token, max_age=age, httponly=True, samesite="strict", secure=secure, path="/")
        resp.set_cookie(CSRF_COOKIE, csrf, max_age=age, httponly=False, samesite="strict", secure=secure, path="/")

    def clear_cookies(resp):
        resp.delete_cookie(SESSION_COOKIE, path="/", samesite="strict", httponly=True)
        resp.delete_cookie(CSRF_COOKIE, path="/", samesite="strict")

    def look(pid):
        """How a module is drawn on the page (all plain text / validated values from the registry)."""
        p = PROJECTS[pid]
        return {"name": p["name"], "short": p["short"], "blurb": p["blurb"], "icon": p["icon"], "color": list(p["color"]),
                "order": p["order"]}

    def apps_for(request, uid):
        """The home page's tiles: only the modules this user can open, with their role. A module whose secret is not
        set (or too short) comes back with configured false and is shown as "not set up"."""
        roles = store.roles_of(uid)
        return [{"id": pid, **look(pid), "role": roles[pid]["role"],
                 "role_label": PROJECTS[pid]["role_short"].get(roles[pid]["role"], roles[pid]["role"]),
                 "org": roles[pid]["org"],
                 "configured": ticket.secret_ok(app_secret(pid)), "url": app_url(request, pid)}
                for pid in MODULES if roles[pid]["role"] != "none"]

    def user_out(u, roles=None, sessions=None):
        out = {k: u[k] for k in ("id", "username", "display_name", "email", "portal_role", "created_at", "created_by",
                                 "updated_at", "last_login_at", "password_changed_at")}
        roles = roles if roles is not None else store.roles_of(u["id"])
        out.update(must_change=bool(u["must_change"]), disabled=bool(u["disabled"]), roles=roles,
                   modules=[p for p in MODULES if roles[p]["role"] != "none"])
        if sessions is not None:
            out["sessions"] = sessions
        return out

    def catalog():
        return {"portal_roles": list(PORTAL_ROLES), "modules": list(MODULES),
                "projects": {pid: {**look(pid), "roles": list(p["roles"]),
                                   "role_labels": dict(p["role_labels"]), "role_short": dict(p["role_short"]),
                                   "default_role": p["roles"][1], "org_roles": list(p["org_roles"]),
                                   "configured": ticket.secret_ok(app_secret(pid))}
                             for pid, p in PROJECTS.items()}}

    # -------------------------------------------------------------- page + health
    @app.get("/", response_class=HTMLResponse)
    def index():
        return HTMLResponse(page_html, headers={"Content-Security-Policy": page_csp, "Cache-Control": "no-cache"})

    @app.get("/fonts/{name}")
    def font(name: str):
        f = FONT_DIR / name
        if not _FONT_RE.match(name) or not f.is_file():
            raise HTTPException(404, "Not found")
        return FileResponse(f, media_type="font/woff2", headers={"Cache-Control": "public, max-age=604800"})

    @app.get("/api/portal/health")
    def health():
        """Public. Which modules are configured, as booleans only (no secrets, no addresses)."""
        store.one("SELECT 1")
        modules = {pid: {"name": p["name"],
                         "configured": ticket.secret_ok(app_secret(pid)),
                         "url_set": bool(configured_url(pid)),
                         "revoke_push": bool(internal_url(pid))}
                   for pid, p in PROJECTS.items()}
        return {"ok": True, "service": "aether-portal", "product": "Aether Security Center",
                "schema": store.schema_version(), "gateway": gateway(), "modules": modules,
                "registry": "built-in" if MODULES_SOURCE[0] == "built-in" else "file",
                "configured": [pid for pid in MODULES if modules[pid]["configured"]]}

    # -------------------------------------------------------------- sign-in
    @app.post("/api/portal/login")
    def login(request: Request, data: dict = Body(...)):
        username = str(data.get("username") or "").strip()[:64]
        password = str(data.get("password") or "")[:256]
        ip = client_ip(request)
        if not _origin_ok(request):
            store.audit(username or "(blank)", "login", ip=ip, method="POST", target=username, status=403,
                        detail={"result": "cross-site"})
            raise HTTPException(403, "Cross-site sign-in refused")
        wait = limiter.retry_after(ip, username)
        if wait:
            store.audit(username or "(blank)", "login", ip=ip, method="POST", target=username, status=429,
                        detail={"result": "rate limited"})
            return JSONResponse({"detail": f"Too many failed sign-ins. Try again in {max(1, wait // 60)} min.",
                                 "code": "rate_limited"}, status_code=429, headers={"Retry-After": str(wait)})
        u = store.user_by_name(username) if username else None
        ok = security.verify_password(password, u["password_hash"] if u else security.dummy_hash()) \
            and u is not None and not u["disabled"]
        if not ok:
            limiter.failure(ip, username)
            store.audit(username or "(blank)", "login", ip=ip, method="POST", target=username, status=401,
                        detail={"result": "disabled user" if (u and u["disabled"]) else "bad credentials"})
            raise HTTPException(401, "Invalid user name or password")
        limiter.success(ip, username)
        token, csrf = store.create_session(u["id"], ip, request.headers.get("user-agent", ""))
        store.touch_login(u["id"])
        store.audit(u["username"], "login", role=u["portal_role"], ip=ip, method="POST", target=u["username"], status=200)
        resp = JSONResponse({"ok": True, "csrf": csrf, "user": {"username": u["username"], "portal_role": u["portal_role"],
                                                                 "must_change": bool(u["must_change"])}})
        set_session_cookies(resp, request, token, csrf)
        return resp

    @app.post("/api/portal/logout")
    def logout(request: Request):
        store.end_session(request.cookies.get(SESSION_COOKIE, ""))
        resp = JSONResponse({"ok": True})
        clear_cookies(resp)
        return resp

    @app.get("/api/portal/me")
    def me(request: Request):
        p = principal(request)
        u = store.user(p["user_id"])
        out = user_out(u)
        out.update(csrf=p["csrf"], apps=apps_for(request, u["id"]), catalog=catalog())
        return out

    @app.post("/api/portal/password")
    def change_password(request: Request, data: dict = Body(...)):
        p = principal(request)
        u = store.user(p["user_id"])
        set_audit(request, target=u["username"])
        if not security.verify_password(str(data.get("current") or ""), u["password_hash"]):
            raise HTTPException(400, "Current password is wrong")
        new = str(data.get("new") or "")
        problem = security.password_problem(new, u["username"])
        if problem:
            raise HTTPException(400, problem)
        if security.verify_password(new, u["password_hash"]):
            raise HTTPException(400, "Choose a password different from the current one")
        store.set_password(u["id"], new, must_change=False)
        store.end_user_sessions(u["id"], keep_token=request.cookies.get(SESSION_COOKIE, ""))   # sign out elsewhere
        return {"ok": True}

    # -------------------------------------------------------------- the hand-off to a console
    @app.get("/api/portal/go/{project}")
    def go(project: str, request: Request):
        p = principal(request)
        ip = client_ip(request)
        if project not in PROJECTS:
            return _message_page("Unknown module", "There is no module by that name.", 404)
        name = PROJECTS[project]["name"]
        u = store.user(p["user_id"])
        r = store.project_role(u["id"], project)
        if not r:
            store.audit(u["username"], f"open {project}", role=u["portal_role"], ip=ip, method="GET", target=project,
                        status=403, detail={"denied": "no role"})
            return _message_page(f"No access to {name}",
                                 f"{name} is not switched on for your account. Ask a Security Center admin for access.", 403)
        secret = app_secret(project)
        if not ticket.secret_ok(secret):
            store.audit(u["username"], f"open {project}", role=u["portal_role"], ip=ip, method="GET", target=project,
                        status=503, detail={"denied": "secret not configured"})
            return _message_page(f"{name} is not set up",
                                 f"Sign-in to {name} through the Security Center is not set up yet "
                                 f"(PORTAL_{PROJECTS[project]['env']}_SECRET). Ask an administrator.", 503)
        tok = ticket.mint(secret, typ="login", aud=project, sub=u["id"], username=u["username"],
                          name=u["display_name"] or u["username"], email=u["email"], role=r["role"], org=r["org"])
        jti = json.loads(ticket.b64url_decode(tok.split(".")[1]))["jti"]
        dest = app_url(request, project)
        store.audit(u["username"], f"open {project}", role=u["portal_role"], ip=ip, method="GET", target=project,
                    status=302, detail={"role": r["role"], "org": r["org"], "jti": jti, "url": dest})
        return RedirectResponse(f"{dest}{PROJECTS[project]['redeem']}?ticket={quote(tok, safe='')}", 302,
                                headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})

    # -------------------------------------------------------------- users (portal admin)
    @app.get("/api/portal/users")
    def list_users():
        live = store.live_sessions()
        rows = store.rows("SELECT * FROM users ORDER BY username COLLATE NOCASE")
        return {"rows": [user_out(r, sessions=live.get(r["id"], 0)) for r in rows], **catalog()}

    def _bool(data, key):
        v = data.get(key)
        if not isinstance(v, bool):
            raise HTTPException(400, f"{key} must be true or false")
        return v

    @app.post("/api/portal/users")
    def add_user(request: Request, data: dict = Body(...)):
        username = str(data.get("username") or "").strip()
        password = str(data.get("password") or "")
        generated = not password
        if generated:
            password = security.generate_password()
        set_audit(request, target=username, detail={"portal_role": data.get("portal_role") or "user",
                                                    "roles": data.get("roles"), "email": data.get("email"),
                                                    "password": "generated" if generated else "set by admin"})
        try:
            uid = store.create_user(username, password, display_name=data.get("display_name"), email=data.get("email"),
                                    portal_role=data.get("portal_role") or "user", must_change=True,
                                    created_by=principal(request)["username"], roles=data.get("roles") or {})
        except ValueError as e:
            raise HTTPException(400, str(e))
        out = {"ok": True, "user": user_out(store.user(uid))}
        if generated:
            out["password"] = password   # shown to the admin once, never stored in plaintext
        return out

    @app.put("/api/portal/users/{uid}")
    def edit_user(uid: int, request: Request, data: dict = Body(...)):
        u = store.user(uid)
        if not u:
            raise HTTPException(404, "No such user")
        me_ = principal(request)
        set_audit(request, target=u["username"])
        fields = {}
        try:
            if "display_name" in data:
                fields["display_name"] = clean_display_name(data["display_name"], u["username"])
            if "email" in data:
                fields["email"] = clean_email(data["email"])
            if "portal_role" in data:
                fields["portal_role"] = clean_portal_role(data["portal_role"])
            roles = clean_roles(data.get("roles")) if "roles" in data else {}
        except ValueError as e:
            raise HTTPException(400, str(e))
        last_admin = u["portal_role"] == "admin" and not u["disabled"] and not store.active_admins(exclude_id=uid)
        if fields.get("portal_role") == "user" and last_admin:
            raise HTTPException(400, "This is the last active portal admin — make another user admin first")
        if "disabled" in data:
            dis = _bool(data, "disabled")
            if dis and uid == me_["user_id"]:
                raise HTTPException(400, "You cannot disable your own account")
            if dis and last_admin:
                raise HTTPException(400, "This is the last active portal admin — it cannot be disabled")
            fields["disabled"] = 1 if dis else 0
        if "must_change" in data:
            fields["must_change"] = 1 if _bool(data, "must_change") else 0
        fields = {k: v for k, v in fields.items() if v != u[k]}
        before = store.roles_of(uid)
        roles = {p: v for p, v in roles.items() if (before[p]["role"], before[p]["org"]) != v}
        if not fields and not roles:
            return {"ok": True, "user": user_out(u), "revoke": []}
        set_audit(request, detail={"fields": fields, "roles": {p: {"role": r, "org": o} for p, (r, o) in roles.items()},
                                   "before": {p: before[p] for p in roles}})
        try:
            store.update_user(uid, fields, roles, by=me_["username"])
        except ValueError as e:
            raise HTTPException(400, str(e))
        if fields.get("disabled"):
            store.end_user_sessions(uid)
        # every console where the user had a role that is now gone (or the whole account is now off)
        if fields.get("disabled"):
            revoke = [p for p in PROJECTS if before[p]["role"] != "none"]
        else:
            revoke = [p for p, (r, _) in roles.items() if r == "none" and before[p]["role"] != "none"]
        pushes = push_revokes(store, store.user(uid), revoke, me_["username"], client_ip(request)) if revoke else []
        return {"ok": True, "user": user_out(store.user(uid)), "revoke": pushes}

    @app.post("/api/portal/users/{uid}/reset-password")
    def reset_password(uid: int, request: Request):
        u = store.user(uid)
        if not u:
            raise HTTPException(404, "No such user")
        set_audit(request, target=u["username"], detail={"password": "reset (generated)", "must_change": True})
        if uid == principal(request)["user_id"]:
            raise HTTPException(400, "Use Change password for your own account")
        pw = security.generate_password()
        store.set_password(uid, pw, must_change=True)
        store.end_user_sessions(uid)
        return {"ok": True, "username": u["username"], "password": pw}   # shown once

    @app.delete("/api/portal/users/{uid}")
    def delete_user(uid: int, request: Request):
        u = store.user(uid)
        if not u:
            raise HTTPException(404, "No such user")
        set_audit(request, target=u["username"])
        if uid == principal(request)["user_id"]:
            raise HTTPException(400, "You cannot delete your own account")
        if u["portal_role"] == "admin" and not u["disabled"] and not store.active_admins(exclude_id=uid):
            raise HTTPException(400, "This is the last active portal admin — it cannot be deleted")
        before = store.roles_of(uid)
        store.delete_user(uid)
        revoke = [p for p in PROJECTS if before[p]["role"] != "none"]
        pushes = push_revokes(store, u, revoke, principal(request)["username"], client_ip(request)) if revoke else []
        return {"ok": True, "revoke": pushes}

    def _int(v, default, lo, hi):
        try:
            return max(lo, min(hi, int(v)))
        except (TypeError, ValueError):
            return default

    @app.get("/api/portal/audit")
    def audit_list(page: str = "1", size: str = "50", q: str = "", actor: str = "", status: str = ""):
        return store.audit_page(_int(page, 1, 1, 100000), _int(size, 50, 1, 500), q, actor, status)

    @app.get("/favicon.ico")
    def favicon():
        return Response(status_code=204)

    return app


def serve():
    import uvicorn
    app = create_app(out=sys.stdout)
    host = _env("PORTAL_HOST", "0.0.0.0")
    port = int(_env("PORTAL_PORT", "8700") or 8700)
    print(f"[portal] Aether Security Center on http://{host}:{port} (db {app.state.store.path})"
          + (" behind the one-port gateway" if gateway() else ""), flush=True)
    print(f"[portal] modules: {', '.join(MODULES)} ({'built-in list' if MODULES_SOURCE[0] == 'built-in' else MODULES_SOURCE[0]})",
          flush=True)
    for pid in MODULES:
        p = PROJECTS[pid]
        state = "set up" if ticket.secret_ok(app_secret(pid)) else f"not set up (PORTAL_{p['env']}_SECRET missing or short)"
        raw = _env(f"PORTAL_{p['env']}_URL")
        if raw and not configured_url(pid):
            print(f"[portal]   WARNING PORTAL_{p['env']}_URL is not an http(s) URL or a /path; ignored", flush=True)
        where = configured_url(pid) or (f"{p['path']} (gateway default)" if gateway() or not p.get("port")
                                        else f"<portal host>:{p['port']} (PORTAL_{p['env']}_URL empty)")
        print(f"[portal]   {pid:<5} {p['name']}: {state}; browser URL {where}", flush=True)
    uvicorn.run(app, host=host, port=port, proxy_headers=False, server_header=False, log_level="info")
