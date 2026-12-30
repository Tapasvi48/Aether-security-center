"""Hello module: the smallest Aether Security Center module, to show (and test) the plug-in contract.

Python 3 standard library only. Run:  python3 hello.py           (serves on HELLO_PORT, default 8790)
                                      python3 hello.py --check   (health check for Docker: exit 0 when healthy)

What it does (paths are served under HELLO_BASE_PATH, default /hello, and also without it):
    GET  /                          -> redirect to the base path
    GET  <base>/                    "Hello module" page: the signed-in user's name and role, or a sign-in link to the
                                    portal (PORTAL_URL + "/?app=hello", so the portal sends the browser back here)
    GET  <base>/api/health          {"ok": true}
    GET  <base>/api/auth/portal?ticket=<pt1>   (POST with a form or JSON {"ticket"} works too)
                                    checks a "login" ticket for aud "hello" (signature with PORTAL_SECRET, expiry,
                                    single use), starts a session (HttpOnly, SameSite=Lax cookie) and redirects to
                                    the base path
    POST <base>/api/auth/portal/revoke   JSON {"ticket": "<pt1 revoke ticket>"} from the portal server: ends every
                                    session of that portal user here
    GET  <base>/api/me              the session's user as JSON (401 when signed out)
    POST <base>/api/auth/logout     ends this browser's session

Environment: HELLO_PORT (8790), HELLO_HOST (0.0.0.0), HELLO_BASE_PATH (/hello; "" or "/" = no base path),
PORTAL_SECRET (= the portal's PORTAL_HELLO_SECRET, at least 32 characters; shorter or empty = sign-in off),
PORTAL_URL (the portal's browser address: "/" behind the same gateway, or https://portal-vm:8080),
HELLO_TRUST_PROXY (1 = believe X-Forwarded-Proto from the gateway for the cookie's Secure flag),
HELLO_COOKIE_SECURE (auto | 1 | 0), HELLO_SESSION_HOURS (8).

Sessions live in this process only (a dict), so a restart signs everyone out: fine for an example.
"""
import hashlib
import json
import os
import re
import secrets
import sys
import threading
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import hello_ticket as ticket

AUD = "hello"                       # this module's id in the registry: the tickets' audience
ROLES = ("viewer", "admin")         # the roles module.json offers
COOKIE = "hello_session"
MAX_BODY = 64 * 1024
_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._~-]+)+$")


def _env(name, default=""):
    return (os.environ.get(name) or default).strip()


def _clean_path(v):
    return bool(_PATH_RE.match(v)) and not any(s in (".", "..") for s in v.split("/")[1:])


def _portal_url(v):
    """PORTAL_URL without its trailing "/": "" (= "/" on this origin), a /path, or an absolute http(s) URL with no
    user info, query or fragment. Anything else is refused (logged) and "/" is used."""
    v = (v or "/").strip().rstrip("/")
    if not v or (v.startswith("/") and _clean_path(v)):
        return v
    try:
        sp = urlsplit(v)
        ok = sp.scheme in ("http", "https") and sp.hostname and "@" not in sp.netloc and not sp.query \
            and not sp.fragment and (not sp.path or _clean_path(sp.path)) and not re.search(r"[\\\s]", v)
        sp.port
    except ValueError:
        ok = False
    if ok:
        return v
    print(f"[hello] PORTAL_URL {v[:80]!r} refused; using /", file=sys.stderr, flush=True)
    return ""


class Config:
    def __init__(self):
        base = os.environ.get("HELLO_BASE_PATH")
        base = "/hello" if base is None else base.strip().rstrip("/")
        if base and not _clean_path(base):
            print(f"[hello] HELLO_BASE_PATH {base!r} refused; using /hello", file=sys.stderr, flush=True)
            base = "/hello"
        self.base = base
        self.portal = _portal_url(_env("PORTAL_URL", "/"))
        self.secret = os.environ.get("PORTAL_SECRET", "")
        self.trust_proxy = _env("HELLO_TRUST_PROXY") == "1"
        self.cookie_secure = _env("HELLO_COOKIE_SECURE", "auto").lower()
        try:
            self.session_seconds = max(60, int(float(_env("HELLO_SESSION_HOURS", "8")) * 3600))
        except ValueError:
            self.session_seconds = 8 * 3600

    def sign_in_url(self):
        return f"{self.portal}/?app={AUD}"

    def home(self):
        return (self.base or "") + "/"


class State:
    """Server-side sessions (token hash -> user) and the used-ticket memory."""

    def __init__(self):
        self.sessions, self.lock, self.replay = {}, threading.Lock(), ticket.ReplayGuard()

    @staticmethod
    def _key(token):
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def create(self, user, ttl):
        token = secrets.token_urlsafe(32)
        with self.lock:
            now = time.time()
            for k in [k for k, s in self.sessions.items() if s["expires"] < now]:
                del self.sessions[k]
            self.sessions[self._key(token)] = dict(user, expires=now + ttl)
        return token

    def get(self, token):
        if not token or len(token) > 200:
            return None
        with self.lock:
            s = self.sessions.get(self._key(token))
            if s and s["expires"] < time.time():
                del self.sessions[self._key(token)]
                return None
            return dict(s) if s else None

    def end(self, token):
        with self.lock:
            self.sessions.pop(self._key(token or ""), None)

    def end_sub(self, sub):
        with self.lock:
            gone = [k for k, s in self.sessions.items() if s["sub"] == sub]
            for k in gone:
                del self.sessions[k]
        return len(gone)


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hello module</title><style>
body{{font-family:system-ui,sans-serif;background:#f4f6fa;color:#16202c;display:grid;place-items:center;min-height:100vh;margin:0}}
.c{{background:#fff;border:1px solid #e2e7ef;border-radius:14px;padding:28px 32px;max-width:480px}}
h1{{font-size:20px;margin:0 0 10px}} p{{color:#3f4b5a;line-height:1.5}} a,button{{color:#5b21b6;font-weight:600}}
.pill{{display:inline-block;padding:2px 9px;border-radius:999px;background:#ede9fe;color:#5b21b6;font-size:13px}}
</style></head><body><div class="c"><h1>Hello module</h1>{body}</div></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "aether-hello"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------------ plumbing
    @property
    def cfg(self):
        return self.server.cfg

    @property
    def state(self):
        return self.server.state

    def log_message(self, fmt, *args):     # never log the query string: it carries the ticket
        print(f"[hello] {self.address_string()} {self.command} {urlsplit(self.path).path} {args[1] if len(args) > 1 else ''}",
              file=sys.stderr, flush=True)

    def log_request(self, code="-", size="-"):
        self.log_message("%s %s %s", "", code, size)

    def _send(self, status, body=b"", ctype="text/plain; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                                                    "base-uri 'none'; frame-ancestors 'none'")
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, obj, headers=None):
        self._send(status, json.dumps(obj), "application/json", headers)

    def _redirect(self, where, headers=None):
        self._send(302, b"", headers=[("Location", where)] + list(headers or []))

    def _rel(self):
        """The request path without the base path (requests work with and without it); None = "/" outside the base."""
        path = urlsplit(self.path).path
        base = self.cfg.base
        if base and (path == base or path.startswith(base + "/")):
            return path[len(base):] or "/"
        if base and path == "/":
            return None
        return path

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY:
            raise ValueError("body too large")
        raw = self.rfile.read(n) if n else b""
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/json":
            data = json.loads(raw.decode("utf-8") or "{}")
            return data if isinstance(data, dict) else {}
        if ctype == "application/x-www-form-urlencoded":
            return {k: v[0] for k, v in parse_qs(raw.decode("utf-8")).items()}
        return {}

    def _https(self):
        mode = self.cfg.cookie_secure
        if mode in ("1", "true", "yes"):
            return True
        if mode in ("0", "false", "no"):
            return False
        return self.cfg.trust_proxy and self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https"

    def _token(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return ""

    def _cookie(self, value, max_age):
        attrs = [f"{COOKIE}={value}", f"Path={self.cfg.base or '/'}", f"Max-Age={int(max_age)}", "HttpOnly", "SameSite=Lax"]
        if self._https():
            attrs.append("Secure")
        return ("Set-Cookie", "; ".join(attrs))

    # ------------------------------------------------------------------ routes
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        rel = self._rel()
        if rel is None:
            return self._redirect(self.cfg.home())
        if rel == "/api/health":
            return self._json(200, {"ok": True})
        if rel == "/api/auth/portal":
            q = parse_qs(urlsplit(self.path).query)
            return self._redeem((q.get("ticket") or [""])[0])
        if rel == "/api/me":
            s = self.state.get(self._token())
            if not s:
                return self._json(401, {"detail": "Sign in through the Security Center", "sign_in": self.cfg.sign_in_url()})
            return self._json(200, {k: s[k] for k in ("sub", "username", "name", "email", "role", "org")})
        if rel == "/":
            return self._page()
        return self._json(404, {"detail": "Not found"})

    def do_POST(self):
        rel = self._rel()
        try:
            data = self._body()
        except (ValueError, UnicodeDecodeError):
            return self._json(400, {"detail": "Bad request body"})
        if rel == "/api/auth/portal":
            q = parse_qs(urlsplit(self.path).query)
            return self._redeem(str(data.get("ticket") or (q.get("ticket") or [""])[0]))
        if rel == "/api/auth/portal/revoke":
            return self._revoke(data.get("ticket"))
        if rel == "/api/auth/logout":
            self.state.end(self._token())
            return self._json(200, {"ok": True}, headers=[self._cookie("", 0)])
        return self._json(404, {"detail": "Not found"})

    def _page(self):
        s = self.state.get(self._token())
        if s:
            org = f" · {escape(s['org'])}" if s.get("org") else ""
            body = (f"<p>Signed in as <b>{escape(s['name'] or s['username'])}</b> ({escape(s['username'])}).</p>"
                    f"<p>Your role here: <span class=\"pill\">{escape(s['role'])}</span>{org}</p>"
                    f"<p><a href=\"{escape(self.cfg.portal + '/', quote=True)}\">Back to the Security Center</a></p>")
        else:
            body = ("<p>You are not signed in.</p>"
                    f"<p><a href=\"{escape(self.cfg.sign_in_url(), quote=True)}\">Sign in through the Security Center</a></p>")
        self._send(200, PAGE.format(body=body), "text/html; charset=utf-8")

    def _redeem(self, tok):
        if not ticket.secret_ok(self.cfg.secret):
            return self._send(404, "Portal sign-in is not switched on for this module (PORTAL_SECRET).")
        try:
            p = ticket.verify(tok, self.cfg.secret, aud=AUD, typ="login", replay=self.state.replay)
        except ticket.TicketError as e:
            return self._send(401, f"Sign-in refused: {e}")
        role = (p.get("role") or "").strip().lower()
        if role not in ROLES:
            return self._send(403, "The portal gave this account no access to the Hello module.")
        user = {"sub": p["sub"], "username": p["username"][:120], "name": (p.get("name") or p["username"])[:200],
                "email": p.get("email"), "role": role, "org": p.get("org")}
        old = self._token()
        if old:
            self.state.end(old)
        token = self.state.create(user, self.cfg.session_seconds)
        print(f"[hello] portal sign-in {user['username']} ({role})", file=sys.stderr, flush=True)
        return self._redirect(self.cfg.home(), headers=[self._cookie(token, self.cfg.session_seconds)])

    def _revoke(self, tok):
        if not ticket.secret_ok(self.cfg.secret):
            return self._json(404, {"detail": "Portal sign-in is not switched on for this module"})
        try:
            p = ticket.verify(tok if isinstance(tok, str) else "", self.cfg.secret, aud=AUD, typ="revoke",
                              replay=self.state.replay)
        except ticket.TicketError as e:
            return self._json(401, {"detail": f"Revoke refused: {e}"})
        n = self.state.end_sub(p["sub"])
        print(f"[hello] portal revoke {p['username'][:120]}: {n} session(s) ended", file=sys.stderr, flush=True)
        return self._json(200, {"ok": True, "sessions_ended": n})


def make_server(host=None, port=None):
    host = host if host is not None else _env("HELLO_HOST", "0.0.0.0")
    port = int(port if port is not None else (_env("HELLO_PORT", "8790") or 8790))
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    srv.cfg, srv.state = Config(), State()
    return srv


def check():
    """Docker HEALTHCHECK: GET /api/health on this container (no proxies)."""
    import urllib.request
    port = _env("HELLO_PORT", "8790") or "8790"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{int(port)}/api/health", timeout=4) as r:
            return 0 if json.loads(r.read()).get("ok") is True else 1
    except Exception:
        return 1


def main(argv):
    if "--check" in argv:
        return check()
    srv = make_server()
    cfg = srv.cfg
    print(f"[hello] Hello module on http://{srv.server_address[0]}:{srv.server_address[1]}{cfg.home()} "
          f"(portal sign-in {'on' if ticket.secret_ok(cfg.secret) else 'OFF: PORTAL_SECRET missing or short'})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
