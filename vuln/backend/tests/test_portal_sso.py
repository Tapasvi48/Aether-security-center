"""Sign-in through the Aether Portal: pt1 tickets (GET /api/auth/portal), revoke tickets
(POST /api/auth/portal/revoke) and the portal settings the login page reads."""

import secrets
import time
from urllib.parse import unquote

import pytest

from app import portal_ticket
from app.models.user import User

PW = "Str0ngPassw0rd"
SECRET = "s" * 20 + "ecret-for-tests-0123456789"  # 46 chars


@pytest.fixture()
def portal(monkeypatch):
    monkeypatch.setenv("AUTH_DISABLED", "")
    monkeypatch.setenv("PORTAL_SECRET", SECRET)
    monkeypatch.delenv("PORTAL_URL", raising=False)
    monkeypatch.delenv("PORTAL_ONLY", raising=False)


def _ticket(typ="login", secret=SECRET, **over):
    now = int(time.time())
    payload = {"typ": typ, "iss": "aether-portal", "aud": "vuln", "jti": secrets.token_hex(16), "iat": now,
               "exp": now + 60, "sub": "7", "username": "alice", "email": "alice@corp.example", "name": "Alice",
               "role": "analyst" if typ == "login" else None, "org": None}
    payload.update(over)
    return portal_ticket.sign(payload, secret)


def _redeem(client, ticket):
    return client.get("/api/auth/portal", params={"ticket": ticket}, follow_redirects=False)


def _token_from(r):
    assert r.status_code == 302, r.text
    loc = r.headers["location"]
    assert loc.startswith("/vuln/#portal_token=")  # the UI under VULN_BASE_PATH (default /vuln)
    return unquote(loc.split("=", 1)[1])


def _me(client, token):
    return client.get("/api/auth/status", headers={"Authorization": f"Bearer {token}"}).json()["user"]


def _setup_admin(client):
    r = client.post("/api/auth/setup", json={"name": "Admin", "email": "a@x.io", "password": PW})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_good_ticket_signs_in_with_the_portal_role(client, db, portal):
    _setup_admin(client)
    token = _token_from(_redeem(client, _ticket(role="viewer")))
    me = _me(client, token)
    assert me["email"] == "alice@corp.example" and me["role"] == "viewer" and me["name"] == "Alice"
    assert me["auth_source"] == "portal" and me["portal_linked"] is True and me["must_change_password"] is False
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/vulnerabilities", headers=headers).status_code == 200
    assert client.post("/api/vulnerabilities/bulk", headers=headers, json={"ids": []}).status_code == 403  # viewer
    user = db.query(User).filter(User.email == "alice@corp.example").one()
    assert user.portal_sub == "7" and user.password_hash is None and user.last_login_at is not None
    # No local password: the password form never opens a portal account.
    assert client.post("/api/auth/login", json={"email": "alice@corp.example", "password": ""}).status_code == 401
    assert client.post("/api/auth/change-password", headers=headers, json={"new_password": PW}).status_code == 400


def test_first_user_through_the_portal_turns_sign_in_on(client, db, portal):
    token = _token_from(_redeem(client, _ticket(role="admin")))
    status = client.get("/api/auth/status").json()
    assert status["setup_required"] is False and status["auth_enabled"] is True
    assert _me(client, token)["role"] == "admin"


def test_username_only_gets_a_portal_local_email(client, db, portal):
    _setup_admin(client)
    token = _token_from(_redeem(client, _ticket(email=None, username="Bob", sub="9")))
    assert _me(client, token)["email"] == "bob@portal.local"


@pytest.mark.parametrize("make", [
    lambda: _ticket(secret="x" * 40),                                        # wrong secret
    lambda: (lambda t: t[:-1] + ("A" if t[-1] != "A" else "B"))(_ticket()),  # tampered signature
    lambda: _ticket(aud="easm"),
    lambda: _ticket(iss="someone-else"),
    lambda: _ticket(typ="revoke"),
    lambda: _ticket(iat=int(time.time()) - 200, exp=int(time.time()) - 140),  # expired
    lambda: _ticket(iat=int(time.time()) + 120, exp=int(time.time()) + 180),  # from the future
    lambda: _ticket(exp=int(time.time()) + 3600),                            # too long-lived
    lambda: _ticket(jti="not-hex"),
    lambda: _ticket(role="superuser"),
    lambda: _ticket(role="oem", org=None),
    lambda: "pt1.garbage",
    lambda: "",
])
def test_bad_tickets_are_refused(client, db, portal, make):
    _setup_admin(client)
    r = _redeem(client, make())
    assert r.status_code == 400
    assert "Sign-in through the portal failed" in r.text and "http://testserver:8700/" in r.text
    assert db.query(User).filter(User.email == "alice@corp.example").first() is None


def test_tampered_payload_is_refused(client, db, portal):
    _setup_admin(client)
    good = _ticket(role="viewer")
    forged = portal_ticket.sign({**_payload(good), "role": "admin"}, "y" * 40)
    head, _body, sig = good.split(".")
    r = _redeem(client, f"{head}.{forged.split('.')[1]}.{sig}")
    assert r.status_code == 400 and "signature" in r.text


def _payload(token):
    import json

    return json.loads(portal_ticket._unb64(token.split(".")[1]))


def test_replay_is_refused(client, db, portal):
    _setup_admin(client)
    t = _ticket()
    _token_from(_redeem(client, t))
    r = _redeem(client, t)
    assert r.status_code == 400 and "already used" in r.text


@pytest.mark.parametrize("value", ["", "short-secret", "x" * 31])
def test_short_or_missing_secret_turns_it_off(client, db, portal, monkeypatch, value):
    _setup_admin(client)
    monkeypatch.setenv("PORTAL_SECRET", value)
    r = _redeem(client, portal_ticket.sign(_payload(_ticket()), value or "x"))
    assert r.status_code == 400 and "not set up" in r.text
    assert client.get("/api/auth/status").json()["portal"] == {"enabled": False, "url": "", "only": False}
    assert client.post("/api/auth/portal/revoke", json={"ticket": _ticket(typ="revoke")}).status_code == 401


def test_links_an_existing_local_account_by_email(client, db, portal):
    admin = _setup_admin(client)
    r = client.post("/api/users", headers=admin, json={"email": "alice@corp.example", "name": "A. Local", "role": "viewer", "password": PW})
    assert r.status_code == 201
    token = _token_from(_redeem(client, _ticket(role="analyst")))
    me = _me(client, token)
    assert me["id"] == r.json()["id"] and me["role"] == "analyst" and me["portal_linked"] is True
    assert me["auth_source"] == "local"
    # The local password still works (break-glass).
    assert client.post("/api/auth/login", json={"email": "alice@corp.example", "password": PW}).status_code == 200
    # Next time it is found by the portal id, even with another email in the ticket.
    token = _token_from(_redeem(client, _ticket(role="analyst", email="alice@new.example")))
    assert _me(client, token)["id"] == r.json()["id"]


def test_email_linked_to_another_portal_user_is_refused(client, db, portal):
    _setup_admin(client)
    _token_from(_redeem(client, _ticket(sub="7")))
    r = _redeem(client, _ticket(sub="8"))
    assert r.status_code == 400 and "another portal user" in r.text


def test_oem_gets_the_portal_organization(client, db, portal):
    _setup_admin(client)
    token = _token_from(_redeem(client, _ticket(role="oem", org="Ericsson", email="erik@ericsson.com", sub="12")))
    me = _me(client, token)
    assert me["role"] == "oem" and me["organization"] == "Ericsson" and me["external"] is True
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/vulnerabilities", headers=headers).status_code == 403
    assert client.get("/api/portal/tickets", headers=headers).status_code == 200


def test_role_change_applies_on_the_next_sign_in(client, db, portal):
    _setup_admin(client)
    token = _token_from(_redeem(client, _ticket(role="analyst")))
    assert _me(client, token)["role"] == "analyst"
    token = _token_from(_redeem(client, _ticket(role="msp", org="Acme MSP")))
    me = _me(client, token)
    assert me["role"] == "msp" and me["organization"] == "Acme MSP"
    token = _token_from(_redeem(client, _ticket(role="viewer")))
    me = _me(client, token)
    assert me["role"] == "viewer" and me["organization"] is None


def test_revoke_disables_the_linked_account_and_ends_its_session(client, db, portal):
    _setup_admin(client)
    token = _token_from(_redeem(client, _ticket()))
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/vulnerabilities", headers=headers).status_code == 200
    revoke = _ticket(typ="revoke")
    r = client.post("/api/auth/portal/revoke", json={"ticket": revoke})
    assert r.status_code == 200 and r.json()["result"] == "disabled"
    assert client.get("/api/vulnerabilities", headers=headers).status_code == 401
    assert client.post("/api/auth/portal/revoke", json={"ticket": revoke}).status_code == 401  # replay
    # A login ticket is not a revoke ticket, nor the other way round.
    assert client.post("/api/auth/portal/revoke", json={"ticket": _ticket()}).status_code == 401
    # Unknown portal users are fine (nothing to do).
    assert client.post("/api/auth/portal/revoke", json={"ticket": _ticket(typ="revoke", sub="999")}).json()["result"] == "not_linked"
    # Given the console again in the portal, the next sign-in turns it back on.
    token = _token_from(_redeem(client, _ticket()))
    assert client.get("/api/vulnerabilities", headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_last_active_admin_is_never_disabled_or_demoted(client, db, portal):
    token = _token_from(_redeem(client, _ticket(role="admin")))
    headers = {"Authorization": f"Bearer {token}"}
    r = client.post("/api/auth/portal/revoke", json={"ticket": _ticket(typ="revoke")})
    assert r.json()["result"] == "kept_last_admin"
    assert client.get("/api/users", headers=headers).status_code == 200
    token = _token_from(_redeem(client, _ticket(role="viewer")))
    assert _me(client, token)["role"] == "admin"
    # With a second active admin the portal's word applies.
    client.post("/api/users", headers=headers, json={"email": "b@x.io", "name": "B", "role": "admin", "password": PW})
    token = _token_from(_redeem(client, _ticket(role="viewer")))
    assert _me(client, token)["role"] == "viewer"
    assert client.post("/api/auth/portal/revoke", json={"ticket": _ticket(typ="revoke")}).json()["result"] == "disabled"


def test_status_exposes_the_portal_settings(client, db, portal, monkeypatch):
    assert client.get("/api/auth/status").json()["portal"] == {"enabled": True, "url": "", "only": False}
    monkeypatch.setenv("PORTAL_URL", "https://vm.example:8700")
    monkeypatch.setenv("PORTAL_ONLY", "1")
    assert client.get("/api/auth/status").json()["portal"] == {"enabled": True, "url": "https://vm.example:8700", "only": True}
    _setup_admin(client)
    r = _redeem(client, _ticket(aud="easm"))
    assert 'href="https://vm.example:8700?app=vuln"' in r.text


def test_failure_page_escapes_the_reason(client, db, portal):
    _setup_admin(client)
    r = _redeem(client, _ticket(role="<script>x</script>"))
    assert r.status_code == 400 and "<script>x" not in r.text and "&lt;script&gt;" in r.text


def test_expired_jtis_are_dropped(client, db, portal):
    from datetime import datetime, timedelta, timezone

    from app.models.user import PortalTicketUse

    db.add(PortalTicketUse(jti="0" * 32, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
    db.commit()
    _setup_admin(client)
    _token_from(_redeem(client, _ticket()))
    assert db.get(PortalTicketUse, "0" * 32) is None
    assert db.query(PortalTicketUse).count() == 1


def test_portal_app_url_sends_the_browser_to_the_ui(monkeypatch):
    from app.api.routes import auth_routes
    monkeypatch.delenv("VULN_BASE_PATH", raising=False)
    monkeypatch.setenv("PORTAL_APP_URL", "http://localhost:5173/")
    assert auth_routes._portal_app_base() == "http://localhost:5173/vuln"   # Vite serves the UI under the prefix
    monkeypatch.setenv("PORTAL_APP_URL", "http://localhost:5173/console/")
    assert auth_routes._portal_app_base() == "http://localhost:5173/console"   # a path is used as given
    for bad in ("javascript:alert(1)", "localhost:5173", "http://x/#y", ""):
        monkeypatch.setenv("PORTAL_APP_URL", bad)
        assert auth_routes._portal_app_base() == "/vuln"
    monkeypatch.setenv("VULN_BASE_PATH", "")
    assert auth_routes._portal_app_base() == ""
    monkeypatch.setenv("PORTAL_APP_URL", "http://localhost:5173/")
    assert auth_routes._portal_app_base() == "http://localhost:5173"


def test_with_portal_on_sign_in_is_required_before_any_account_exists(db, portal):
    """No account yet, portal sign-in on: the API is not open, and the first local admin can't be claimed from outside."""
    from fastapi.testclient import TestClient
    from app.api.deps import get_db
    from app.main import app

    app.dependency_overrides[get_db] = lambda: db
    try:
        with TestClient(app, client=("10.9.8.7", 40000)) as outside:
            assert outside.get("/api/lobs").status_code == 401
            r = outside.post("/api/auth/setup", json={"name": "Eve", "email": "eve@x.io", "password": PW})
            assert r.status_code == 403
            assert outside.get("/api/auth/status").json()["setup_required"] is True
    finally:
        app.dependency_overrides.clear()
