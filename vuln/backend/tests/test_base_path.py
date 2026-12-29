"""The console under VULN_BASE_PATH (default /vuln) for the one-port gateway: app/base_path.py, ui_static, the portal
redirects and the mirror client's URL."""

import io
import json

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app import base_path
from app.base_path import BasePathMiddleware


@pytest.mark.parametrize("raw,want", [
    (None, "/vuln"), ("/vuln", "/vuln"), ("vuln/", "/vuln"), ("/a/b/", "/a/b"), ("", ""), ("/", ""),
    ("/x y", ""), ("/../x", ""), ("/x?y", ""),
])
def test_base_path_is_normalized(monkeypatch, raw, want):
    if raw is None:
        monkeypatch.delenv("VULN_BASE_PATH", raising=False)
    else:
        monkeypatch.setenv("VULN_BASE_PATH", raw)
    assert base_path.base_path() == want


def test_console_api_answers_with_and_without_the_prefix(client, monkeypatch):
    monkeypatch.delenv("VULN_BASE_PATH", raising=False)
    assert client.get("/api/health").status_code == 200
    assert client.get("/vuln/api/health").json()["status"] == "ok"
    assert client.get("/vuln/api/auth/status").status_code == 200
    r = client.get("/vuln/api/no-such-route")
    assert r.status_code == 404 and r.headers["content-type"].startswith("application/json")


def test_root_and_bare_prefix_redirect_into_the_prefix(client, monkeypatch):
    monkeypatch.delenv("VULN_BASE_PATH", raising=False)
    for path, want in (("/", "/vuln/"), ("/vuln", "/vuln/"), ("/?local=1", "/vuln/?local=1")):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 302 and r.headers["location"] == want, path
    assert client.post("/", follow_redirects=False).status_code != 302


def test_no_prefix_serves_at_the_root(client, monkeypatch):
    monkeypatch.setenv("VULN_BASE_PATH", "")
    assert client.get("/", follow_redirects=False).status_code != 302
    assert client.get("/api/health").status_code == 200


def _ui_app(tmp_path, monkeypatch):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text('<script src="/vuln/assets/app.js"></script>')
    (tmp_path / "assets" / "app.js").write_text("console.log(1)")
    monkeypatch.setenv("UI_DIR", str(tmp_path))
    monkeypatch.delenv("VULN_BASE_PATH", raising=False)
    from app import ui_static

    app = FastAPI()

    @app.get("/api/where")
    def where(request: Request):
        return {"path": request.url.path, "base": str(request.base_url)}

    assert ui_static.mount(app)
    app.add_middleware(BasePathMiddleware)
    return TestClient(app)


def test_ui_and_assets_under_the_prefix(tmp_path, monkeypatch):
    c = _ui_app(tmp_path, monkeypatch)
    r = c.get("/vuln/")
    assert r.status_code == 200 and "/vuln/assets/app.js" in r.text
    assert c.get("/vuln/assets/app.js").text == "console.log(1)"
    assert "immutable" in c.get("/vuln/assets/app.js").headers["cache-control"]
    assert c.get("/assets/app.js").text == "console.log(1)"              # direct access, no prefix
    assert c.get("/vuln/assets/missing.js").status_code == 404
    assert "/vuln/assets/app.js" in c.get("/vuln/some/ui/route").text    # the UI's own routes: index.html
    assert c.get("/vuln/api/nope").status_code == 404
    # routes see /api/..., the base URL keeps the prefix (links the server builds)
    assert c.get("/vuln/api/where").json() == {"path": "/api/where", "base": "http://testserver/vuln/"}
    assert c.get("/api/where").json() == {"path": "/api/where", "base": "http://testserver/"}


def test_portal_redeem_and_failure_links_carry_the_prefix(client, monkeypatch):
    monkeypatch.delenv("VULN_BASE_PATH", raising=False)
    monkeypatch.delenv("PORTAL_APP_URL", raising=False)
    monkeypatch.setenv("PORTAL_SECRET", "s" * 40)
    monkeypatch.setenv("PORTAL_URL", "/")   # one VM: the portal at the gateway's root
    r = client.get("/vuln/api/auth/portal", params={"ticket": "bad"}, follow_redirects=False)
    assert r.status_code == 400 and 'href="/?app=vuln"' in r.text
    from app.api.routes import auth_routes

    assert auth_routes._portal_app_base() == "/vuln"


class _Resp(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.mark.parametrize("url,want", [
    ("http://vm:8080/vuln", "http://vm:8080/vuln/api/mirror/hello"),
    ("http://vm:8080/vuln/", "http://vm:8080/vuln/api/mirror/hello"),
    ("https://vm:8443/vuln/?x=1#f", "https://vm:8443/vuln/api/mirror/hello"),
    ("http://vm:8080", "http://vm:8080/api/mirror/hello"),
    ("http://vm:8080/", "http://vm:8080/api/mirror/hello"),
])
def test_mirror_client_keeps_the_path_of_the_vm_url(monkeypatch, url, want):
    from app import mirror

    monkeypatch.setenv("VULN_MIRROR_URL", url)
    monkeypatch.setenv("VULN_MIRROR_TOKEN", "avm_test")
    seen = {}

    def fake_urlopen(req, timeout=None, context=None):
        seen["url"] = req.full_url
        return _Resp(json.dumps({"ok": True}).encode())

    monkeypatch.setattr(mirror.urllib.request, "urlopen", fake_urlopen)
    mirror._request(mirror.config(), "/api/mirror/hello", {"test": True})
    assert seen["url"] == want
