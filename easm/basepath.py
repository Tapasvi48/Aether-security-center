"""The console under a path prefix, for the one-port gateway (Aether Security Center: /easm/* -> this console).

EASM_BASE_PATH (default "/easm"; "" or "/" turns the prefix off) is the path the console lives under. The gateway passes
paths through unchanged, so the console itself answers both ways:

  * /easm/...  -> the prefix is stripped before routing, so every route stays at /api/easm/..., /static/..., /shots/...
  * /...       -> unchanged (direct access on port 8770, old bookmarks, health checks, scanners and laptops that still
                  post to the old URL)
  * "/" and "/easm" (no slash) on a GET/HEAD -> 302 to "/easm/", so the UI is always opened under the prefix and every
    URL it builds (UI.base in the page, see server.py) carries it.

One image works both ways: the prefix is read at runtime, nothing is baked into the static files. The page gets it as
window.EASM_BASE (server.py injects it into index.html) and every asset, API call, download link and screenshot URL in
easm/static is built from it. Server-made redirects and links (portal sign-in, single sign-on, the scanner commands the
console prints) use url() below. Session cookies are scoped to the prefix (cookie_path())."""
import os
import re

DEFAULT = "/easm"
_SEG = r"[A-Za-z0-9._~-]+"
_OK = re.compile(r"^/?" + _SEG + r"(?:/" + _SEG + r")*/?$")
_WARNED = set()


def base_path():
    """The normalised prefix ("/easm", "/a/b") or "" when the console runs at the root."""
    raw = os.environ.get("EASM_BASE_PATH")
    raw = DEFAULT if raw is None else raw.strip()
    if raw in ("", "/"):
        return ""
    if not _OK.match(raw) or any(s in (".", "..") for s in raw.strip("/").split("/")):
        if raw not in _WARNED:
            _WARNED.add(raw)
            print(f"[easm] EASM_BASE_PATH {raw!r} is not a plain path like /easm; using {DEFAULT}", flush=True)
        return DEFAULT
    return "/" + raw.strip("/")


def url(path="/"):
    """A path on this console as the browser must request it: url("/") -> "/easm/", url("/api/easm/x") -> "/easm/api/easm/x"."""
    path = str(path or "/")
    if not path.startswith("/"):
        path = "/" + path
    return base_path() + path


def cookie_path():
    return base_path() or "/"


def strip(path):
    """(path without the prefix, whether it had the prefix)."""
    base = base_path()
    if base and (path == base or path.startswith(base + "/")):
        return path[len(base):] or "/", True
    return path, False


def under_prefix(public_url, prefix=None):
    """A public address with the prefix (default EASM_BASE_PATH) added when it names only the host
    (https://vm:8080 -> https://vm:8080/easm). An address that already has a path is the operator's choice and is kept."""
    u = str(public_url or "").strip().rstrip("/")
    m = re.match(r"^([a-z][a-z0-9+.-]*://[^/?#]+)(/[^?#]*)?$", u, re.I)
    if not m or (m.group(2) or "").strip("/"):
        return u
    return m.group(1) + (base_path() if prefix is None else prefix)


def rewrite_index(html):
    """index.html as served: its /static/ references under the prefix, and window.EASM_BASE set before any script."""
    base = base_path()
    if base:
        html = html.replace('"/static/', '"' + base + '/static/')
    import json
    tag = "<script>window.EASM_BASE = " + json.dumps(base) + ";</script>"
    i = html.find("<head>")
    if i < 0:
        return tag + html
    i += len("<head>")
    return html[:i] + "\n  " + tag + html[i:]


class PrefixMiddleware:
    """Pure ASGI: strip the prefix before anything else sees the path (auth, gzip, routing), and send "/" and the bare
    prefix to "<prefix>/". server.py adds it last, so it runs first."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        base = base_path()
        path = scope.get("path") or "/"
        if base:
            if path in ("/", base) and scope.get("type") == "http" and scope.get("method") in ("GET", "HEAD"):
                qs = scope.get("query_string") or b""
                loc = base + "/" + ("?" + qs.decode("latin-1") if qs else "")
                await send({"type": "http.response.start", "status": 302,
                            "headers": [(b"location", loc.encode("latin-1")), (b"content-length", b"0"),
                                        (b"cache-control", b"no-store")]})
                await send({"type": "http.response.body", "body": b""})
                return
            new, had = strip(path)
            if had:
                scope = dict(scope)
                scope["path"] = new
                raw = scope.get("raw_path")
                pb = base.encode("latin-1")
                if isinstance(raw, (bytes, bytearray)) and raw.startswith(pb):
                    scope["raw_path"] = bytes(raw[len(pb):]) or b"/"
                scope["easm_base_path"] = base
        return await self.app(scope, receive, send)
