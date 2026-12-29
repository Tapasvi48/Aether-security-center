"""The path prefix this console is served under (the Security Center one-port gateway): VULN_BASE_PATH, default "/vuln".

Behind the Security Center gateway every module shares one port and is told apart by its prefix: the gateway passes
/vuln/... to this container UNCHANGED. The console therefore serves every page, asset and API under the prefix
itself, and keeps answering without it (direct access on port 8080, old bookmarks, health checks, a laptop pushing to
an old VULN_MIRROR_URL):

  /vuln/<rest>   the prefix is taken off before anything else sees the request, so every route, middleware and
                 check keeps working on /api/..., /assets/..., /; the prefix is kept as the request's base URL
                 (scope "app_root_path"), so request.base_url and url_for include it
  /vuln          302 to /vuln/
  /              302 to /vuln/ (GET / HEAD; the UI lives under the prefix)
  anything else  served as before (/api/..., /assets/... without the prefix)

VULN_BASE_PATH="" (or "/") serves the console at the root, as before the gateway. The UI's own prefix is fixed when it
is built (vuln/Dockerfile build arg VULN_BASE_PATH, the same default): change both together.
"""

from __future__ import annotations

import os

DEFAULT = "/vuln"


def base_path() -> str:
    """The normalized prefix: "" (root) or "/segment[/segment...]" with no trailing slash."""
    raw = os.environ.get("VULN_BASE_PATH")
    raw = DEFAULT if raw is None else raw.strip()
    raw = raw.strip("/")
    if not raw or any(c in raw for c in "?#\\ \t\r\n") or ".." in raw.split("/"):
        return ""
    return "/" + "/".join(p for p in raw.split("/") if p)


def _redirect(location: str):
    from starlette.responses import Response

    return Response(status_code=302, headers={"Location": location, "Cache-Control": "no-store"})


class BasePathMiddleware:
    """Pure ASGI: strips a leading VULN_BASE_PATH, redirects "/" and the bare prefix to "<prefix>/". Outermost."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        prefix = base_path()
        if not prefix:
            return await self.app(scope, receive, send)
        path = scope.get("path") or "/"
        if path.startswith(prefix + "/"):
            inner = dict(scope)
            inner["path"] = path[len(prefix):]
            raw = scope.get("raw_path")
            if isinstance(raw, (bytes, bytearray)) and raw.startswith(prefix.encode() + b"/"):
                inner["raw_path"] = bytes(raw[len(prefix):])
            # request.base_url / url_for include the prefix; routing still matches on the stripped path.
            inner["app_root_path"] = scope.get("app_root_path", scope.get("root_path", "")) + prefix
            return await self.app(inner, receive, send)
        if scope["type"] == "http" and scope.get("method") in ("GET", "HEAD") and path in ("/", prefix):
            query = scope.get("query_string") or b""
            location = prefix + "/" + ("?" + query.decode("latin-1") if query else "")
            return await _redirect(location)(scope, receive, send)
        return await self.app(scope, receive, send)


def with_prefix(path: str) -> str:
    """A path on this console as the browser should see it: "/x" -> "/vuln/x"."""
    return base_path() + (path if path.startswith("/") else "/" + path)
