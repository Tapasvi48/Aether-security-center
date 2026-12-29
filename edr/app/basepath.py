"""The console's URL prefix (Aether Security Center one-port gateway).

Behind the gateway every app lives under its own path on one port: the EDR console under EDR_BASE_PATH (default
"/edr"). The gateway passes paths through unchanged, so the console serves every page, asset and API under the prefix
itself. Requests WITHOUT the prefix keep working (direct access on port 8765, old bookmarks, health checks, a laptop
pushing to an old EDR_MIRROR_URL): this outermost middleware strips a leading prefix, so every route, the access
middleware and the caches inside still see /api/... and /<page>/. A bare "/" (no prefix) redirects to "<prefix>/".

EDR_BASE_PATH "" or "/" = no prefix (the console at the root, as before). The web UI is built with the same prefix
(next.config.ts reads EDR_BASE_PATH at build time); when EDR_BASE_PATH is not set here, the prefix the built UI was made
with (read from frontend/out/index.html) is used, else "/edr".
"""
import logging
import os
import re

DEFAULT = "/edr"
_PLAIN = re.compile(r"^(/[A-Za-z0-9._~-]+)+$")
SCOPE_KEY = "edr.base_path"          # set on requests that arrived with the prefix
log = logging.getLogger("basepath")


def normalize(value):
    """'/edr', 'edr', '/edr/' -> '/edr'; '' or '/' -> ''. ValueError for anything that is not a plain path."""
    v = (value or "").strip()
    if v in ("", "/"):
        return ""
    v = "/" + v.strip("/")
    if not _PLAIN.match(v) or any(seg in (".", "..") for seg in v.split("/")[1:]):
        raise ValueError(f"EDR_BASE_PATH is not a plain path: {value!r}")
    return v


def built_ui_prefix(frontend_dir):
    """The prefix the static UI in frontend_dir was built with ('' for the root), or None when it cannot be told."""
    try:
        html = (frontend_dir / "index.html").read_text("utf-8", errors="replace")
    except OSError:
        return None
    m = re.search(r"""(?:src|href)="((?:/[A-Za-z0-9._~-]+)*)/_next/static/""", html)
    return m.group(1) if m else None


def resolve(frontend_dir=None):
    env = os.environ.get("EDR_BASE_PATH")
    built = built_ui_prefix(frontend_dir) if frontend_dir is not None else None
    if env is None:
        return built if built is not None else DEFAULT
    base = normalize(env)
    if built is not None and built != base:
        log.warning("EDR_BASE_PATH=%r but the web UI in %s was built for %r: rebuild the UI with the same EDR_BASE_PATH "
                    "(cd frontend && EDR_BASE_PATH=%s npm run build)", base, frontend_dir, built, base or "/")
    return base


BASE = DEFAULT                        # set by main.py (configure) at import


def configure(frontend_dir=None):
    global BASE
    BASE = resolve(frontend_dir)
    return BASE


def url(path="/"):
    """An absolute path on this console for the browser: '/' -> '/edr/', '/api/x' -> '/edr/api/x'."""
    path = path if path.startswith("/") else "/" + path
    return BASE + path


def cookie_path():
    return BASE or "/"


def strip(path, base=None):
    """(path without the prefix, True) when path starts with the prefix, else (path, False)."""
    base = BASE if base is None else base
    if base and (path == base or path.startswith(base + "/")):
        return path[len(base):] or "/", True
    return path, False


class BasePathMiddleware:
    """Pure ASGI, outermost: strips the prefix from scope path / raw_path; '/' and '<prefix>' redirect to '<prefix>/'."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        base = BASE
        if scope.get("type") not in ("http", "websocket") or not base:
            return await self.app(scope, receive, send)
        path = scope.get("path") or "/"
        if scope["type"] == "http" and scope.get("method", "GET") in ("GET", "HEAD") and path in ("/", base):
            qs = scope.get("query_string") or b""
            target = (base + "/" + ("?" + qs.decode("latin-1") if qs else "")).encode("latin-1")
            await send({"type": "http.response.start", "status": 307,
                        "headers": [(b"location", target), (b"cache-control", b"no-store"), (b"content-length", b"0")]})
            await send({"type": "http.response.body", "body": b""})
            return
        new, had = strip(path, base)
        if had:
            scope = dict(scope)
            scope["path"] = new
            raw = scope.get("raw_path")
            if isinstance(raw, (bytes, bytearray)):
                b = base.encode("latin-1")
                if raw == b or raw.startswith(b + b"/") or raw.startswith(b + b"?"):
                    scope["raw_path"] = bytes(raw[len(b):]) or b"/"
            scope[SCOPE_KEY] = base
        return await self.app(scope, receive, send)
