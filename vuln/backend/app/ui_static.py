"""The built UI, served by the API process itself (vuln/Dockerfile: one container, UI + API on port 8080).

UI_DIR names the folder `vite build` wrote (index.html + assets/). Unset, or no index.html there, and nothing is
served here: the laptop's dev setup keeps the UI on Vite (5173) and the API on 8000, as before.

What the nginx front end (frontend/nginx.conf) did, done here:
  /api/...            untouched: the API routes; an unknown /api path stays a JSON 404, never the UI
  /assets/<file>      the hashed bundles: Cache-Control "public, max-age=31536000, immutable"; a missing one is a 404
  any other file      served as is (favicon, fonts), Cache-Control "no-cache"
  anything else       index.html (the UI's own routes: /vulnerabilities, /easm/..., ...), "no-cache"
  gzip                GZipMiddleware in app/main.py compresses these too
  upload size         no proxy limit any more: the API's own MAX_UPLOAD_MB (_UploadLimit) applies
  timeouts            none in uvicorn for a running request (nginx allowed 900 s): long exports keep working

Under the one-port gateway the UI is built for VULN_BASE_PATH (default /vuln: index.html loads /vuln/assets/...) and
app/base_path.py takes the prefix off before this route sees the request, so /vuln/assets/x.js is served as
assets/x.js and /vuln/ as index.html. The same files still answer without the prefix (direct access on port 8080).
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response

logger = logging.getLogger(__name__)

IMMUTABLE = "public, max-age=31536000, immutable"
NO_CACHE = "no-cache"


def ui_dir() -> Path | None:
    raw = os.environ.get("UI_DIR", "").strip()
    if not raw:
        return None
    root = Path(raw).resolve()
    return root if (root / "index.html").is_file() else None


def _check_base(index: Path) -> None:
    """Warn when the UI was built for another prefix than VULN_BASE_PATH (its assets would not load)."""
    from app.base_path import base_path

    try:
        html = index.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    want = base_path() + "/assets/"
    if "/assets/" in html and want not in html:
        logger.warning("The UI in %s was built for another path prefix than VULN_BASE_PATH=%r: rebuild the image with "
                       "--build-arg VULN_BASE_PATH=%s (its pages would not find their scripts)",
                       index.parent, base_path() or "/", base_path() or "/")


def mount(app: FastAPI) -> bool:
    """Add the catch-all UI route (call it after every API router is included). False when there is no UI here."""
    root = ui_dir()
    if root is None:
        if os.environ.get("UI_DIR", "").strip():
            logger.warning("UI_DIR=%s has no index.html: the UI is not served by this process",
                           os.environ.get("UI_DIR"))
        return False
    index = root / "index.html"
    _check_base(index)

    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def ui(path: str, request: Request) -> Response:
        if path == "api" or path.startswith("api/"):
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        if path:
            target = (root / path).resolve()
            inside = target == root or root in target.parents
            if inside and target.is_file():
                cache = IMMUTABLE if path.startswith("assets/") else NO_CACHE
                return FileResponse(target, headers={"Cache-Control": cache})
            if path.startswith("assets/"):
                return Response(status_code=404, headers={"Cache-Control": NO_CACHE})
        return FileResponse(index, headers={"Cache-Control": NO_CACHE})

    logger.info("Serving the UI from %s", root)
    return True
