"""Offline mode (OFFLINE_MODE / the admin setting): the air-gapped VM install.

* every outbound path - raw sockets, DNS, httpx, requests, urllib, smtplib, UDP - is refused,
  before a single packet leaves (the real functions underneath are never called);
* loopback, the database host and OFFLINE_ALLOW_HOSTS stay reachable;
* nothing changes while offline mode is off;
* the API answers the outside-world actions (tests, syncs, sends, External ASM scans) with 409
  "offline_mode", and reports the state for the UI;
* the schedulers skip every outside step but keep the local ones (deadlines, scoring);
* prioritization runs offline on the intel already stored, without asking any feed.
"""

import smtplib
import socket
import threading
import urllib.error
import urllib.request

import httpx
import pytest
import requests

from app import net_guard
from app.models.threat_intel import EpssCache
from app.prioritization import pipeline
from tests.test_intel_feeds import estate, feeds  # noqa: F401 - fixtures

def _requests_get(url):
    """requests' transport adapter directly (another test module replaces Session.request)."""
    return requests.adapters.HTTPAdapter().send(requests.Request("GET", url).prepare(), timeout=2)


def _urlopen(url):
    """urllib's opener directly (another test module replaces urllib.request.urlopen)."""
    return urllib.request.build_opener().open(url, timeout=2)


OUTSIDE_IP = "203.0.113.7"   # TEST-NET-3: never routed
OUTSIDE_NAME = "feeds.example.com"


@pytest.fixture()
def offline_env(monkeypatch):
    net_guard.install()
    monkeypatch.setenv("OFFLINE_MODE", "1")
    monkeypatch.delenv("OFFLINE_ALLOW_HOSTS", raising=False)
    yield
    net_guard.set_offline_setting(False)


@pytest.fixture()
def no_real_network(monkeypatch):
    """The functions below the guard: any call reaching them is a leak."""
    leaked = []

    def leak(name):
        def f(*args, **kwargs):
            leaked.append((name, args[1:] if name in ("connect", "connect_ex", "sendto") else args))
            raise AssertionError(f"{name} reached the network: {args}")
        return f

    real_connect, real_gai = net_guard._orig_connect, net_guard._orig_getaddrinfo

    def connect(sock, address):
        if isinstance(address, tuple) and net_guard._is_loopback(str(address[0])):
            return real_connect(sock, address)
        return leak("connect")(sock, address)

    def gai(host, *a, **k):
        if host is None or net_guard._is_loopback(str(host)) or net_guard._numeric(host):
            return real_gai(host, *a, **k)
        if str(host).lower() in net_guard._configured_allow():
            raise socket.gaierror(socket.EAI_NONAME, "allowed name, not resolvable in this test")
        return leak("getaddrinfo")(host, *a, **k)

    monkeypatch.setattr(net_guard, "_orig_connect", connect)
    monkeypatch.setattr(net_guard, "_orig_connect_ex", leak("connect_ex"))
    monkeypatch.setattr(net_guard, "_orig_sendto", leak("sendto"))
    monkeypatch.setattr(net_guard, "_orig_getaddrinfo", gai)
    monkeypatch.setattr(net_guard, "_orig_gethostbyaddr", leak("gethostbyaddr"))
    monkeypatch.setattr(net_guard, "_original", leak("httpx"))
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
    yield leaked
    assert leaked == []


# --- the network choke point ------------------------------------------------------------------


def test_every_client_is_refused_in_offline_mode(offline_env, no_real_network):
    with pytest.raises(net_guard.OfflineModeError):
        socket.create_connection((OUTSIDE_IP, 443), timeout=1)
    with pytest.raises(socket.gaierror):
        socket.getaddrinfo(OUTSIDE_NAME, 443)
    with pytest.raises(socket.gaierror):
        socket.gethostbyname(OUTSIDE_NAME)
    with pytest.raises(socket.herror):
        socket.gethostbyaddr(OUTSIDE_IP)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with pytest.raises(net_guard.OfflineModeError):
            udp.sendto(b"\x00", (OUTSIDE_IP, 53))       # a hand-made DNS query
    finally:
        udp.close()
    raw = socket.socket()
    try:
        with pytest.raises(net_guard.OfflineModeError):
            raw.connect_ex((OUTSIDE_IP, 80))
    finally:
        raw.close()

    with pytest.raises(httpx.ConnectError, match="offline mode"):
        httpx.Client().get(f"https://{OUTSIDE_NAME}/data")
    with pytest.raises(httpx.ConnectError, match="offline mode"):
        httpx.Client().get("https://api.crowdstrike.com/oauth2/token")    # a credentialed integration too
    with pytest.raises(requests.exceptions.ConnectionError, match="offline mode"):
        _requests_get(f"https://{OUTSIDE_NAME}/x")
    with pytest.raises(urllib.error.URLError, match="offline mode"):
        _urlopen(f"https://{OUTSIDE_NAME}/x")
    with pytest.raises(OSError):
        smtplib.SMTP(OUTSIDE_NAME, 25, timeout=2)


def test_requests_through_a_proxy_are_refused_too(offline_env, no_real_network, monkeypatch):
    """A proxy on loopback would pass the socket check: the URL itself is checked as well."""
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    with pytest.raises(requests.exceptions.ConnectionError, match="offline mode"):
        _requests_get(f"https://{OUTSIDE_NAME}/x")
    with pytest.raises(urllib.error.URLError, match="offline mode"):
        _urlopen(f"https://{OUTSIDE_NAME}/x")


def test_async_httpx_is_refused(offline_env, no_real_network):
    import asyncio

    async def go():
        async with httpx.AsyncClient() as client:
            await client.get(f"https://{OUTSIDE_NAME}/x")

    with pytest.raises(httpx.ConnectError, match="offline mode"):
        asyncio.run(go())


def test_loopback_and_allowed_hosts_still_work(offline_env, no_real_network, monkeypatch):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    accepted = []
    t = threading.Thread(target=lambda: accepted.append(server.accept()[0].close()), daemon=True)
    t.start()
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        t.join(2)
    finally:
        server.close()
    assert accepted
    assert net_guard.allowed_host("localhost") and net_guard.allowed_host("::1")

    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://vuln:vuln@db:5432/vuln_platform")
    monkeypatch.setenv("OFFLINE_ALLOW_HOSTS", "ollama.vm.local, 10.20.30.40")
    assert net_guard.allowed_host("db")                    # the database host
    assert net_guard.allowed_host("ollama.vm.local")       # listed by the admin
    assert net_guard.allowed_host("10.20.30.40")
    assert not net_guard.allowed_host("10.20.30.41")
    assert not net_guard.allowed_host(OUTSIDE_NAME)


def test_nothing_changes_while_offline_mode_is_off(monkeypatch):
    net_guard.install()
    monkeypatch.delenv("OFFLINE_MODE", raising=False)
    net_guard.set_offline_setting(False)
    calls = []
    monkeypatch.setattr(net_guard, "_orig_connect", lambda sock, address: calls.append(address))
    monkeypatch.setattr(net_guard, "_orig_getaddrinfo", lambda host, *a, **k: calls.append(host) or [])
    s = socket.socket()
    try:
        s.connect((OUTSIDE_IP, 443))
    finally:
        s.close()
    socket.getaddrinfo(OUTSIDE_NAME, 443)
    assert calls == [(OUTSIDE_IP, 443), OUTSIDE_NAME]
    assert not net_guard.offline_mode()


def test_the_admin_setting_switches_it_on_without_the_env(monkeypatch, no_real_network):
    net_guard.install()
    monkeypatch.delenv("OFFLINE_MODE", raising=False)
    try:
        net_guard.set_offline_setting(True)
        assert net_guard.offline_mode() and net_guard.offline() and net_guard.offline_source() == "setting"
        with pytest.raises(net_guard.OfflineModeError):
            socket.create_connection((OUTSIDE_IP, 443), timeout=1)
    finally:
        net_guard.set_offline_setting(False)
    assert not net_guard.offline_mode()


# --- API --------------------------------------------------------------------------------------


@pytest.mark.parametrize("method,path", [
    ("POST", "/api/jira/test"),
    ("POST", "/api/tenable-sc/sync"),
    ("POST", "/api/crowdstrike/sync"),
    ("POST", "/api/servicenow/test"),
    ("POST", "/api/teams/test"),
    ("POST", "/api/scanner-imports/qualys/sync"),
    ("POST", "/api/scans/targeted"),
    ("POST", "/api/exploit-intel/test/epss"),
    ("POST", "/api/intel/refresh"),
    ("POST", "/api/advisories/sync/osv"),
    ("POST", "/api/remediation/send"),
    ("POST", "/api/auth/ldap/test"),
    ("POST", "/api/easm/scan"),
    ("POST", "/api/easm/connectors/test/virustotal"),
])
def test_outside_world_actions_answer_409(offline_env, no_real_network, client, method, path):
    r = client.request(method, path, json={})
    assert r.status_code == 409, (path, r.status_code, r.text[:200])
    assert r.json()["code"] == "offline_mode"


def test_local_actions_are_not_blocked(offline_env):
    from app import offline

    for method, path in [("GET", "/api/vulnerabilities"), ("POST", "/api/prioritization/run"),
                         ("POST", "/api/imports/uploads"), ("POST", "/api/scanner-imports/qualys/upload"),
                         ("POST", "/api/scanner-imports/generic/preview"), ("POST", "/api/cases"),
                         ("GET", "/api/easm/hosts"), ("PUT", "/api/easm/vm/push")]:
        assert offline.blocked_action(method, path) is None, path


def test_status_health_and_the_admin_switch(client, monkeypatch, no_real_network):
    net_guard.install()
    monkeypatch.delenv("OFFLINE_MODE", raising=False)
    try:
        assert client.get("/api/system/offline").json()["offline_mode"] is False
        assert client.get("/api/health").json()["offline_mode"] is False

        r = client.put("/api/system/offline", json={"offline_mode": True})
        assert r.status_code == 200 and r.json()["offline_mode"] is True and r.json()["source"] == "setting"
        assert "Jira" in r.json()["disabled_features"]
        assert client.get("/api/health").json()["offline_mode"] is True
        assert client.post("/api/jira/test", json={}).json()["code"] == "offline_mode"

        r = client.put("/api/system/offline", json={"offline_mode": False})
        assert r.json()["offline_mode"] is False
    finally:
        net_guard.set_offline_setting(False)

    monkeypatch.setenv("OFFLINE_MODE", "1")
    st = client.get("/api/system/offline").json()
    assert st["offline_mode"] and st["source"] == "env" and st["public_intel_offline"]
    # The environment wins over the setting.
    assert client.put("/api/system/offline", json={"offline_mode": False}).json()["offline_mode"] is True


def test_intel_sync_only_rescores_offline(offline_env, no_real_network, client, monkeypatch):
    from app.prioritization import crowdstrike_client as cs

    monkeypatch.setattr(cs, "sync", lambda *a, **k: pytest.fail("CrowdStrike must not be called offline"))
    ran = threading.Event()
    monkeypatch.setattr(pipeline, "score_unscored", lambda *a, **k: ran.set())
    r = client.post("/api/system/intel-sync")
    assert r.status_code == 202 and r.json()["offline"] is True
    assert ran.wait(5)


def test_connectivity_test_contacts_nothing(offline_env, no_real_network, client):
    from app import connectivity

    out = connectivity.probe("https://api.crowdstrike.com/", public=False)
    assert out["failed_step"] == "offline" and "OFFLINE_MODE" in out["reason"] and out["steps"] == []
    assert client.get("/api/system/connectivity").json()["offline_mode"] is True


# --- schedulers -------------------------------------------------------------------------------


def test_schedulers_skip_every_outside_step(offline_env, db, monkeypatch):
    from app.ingestion import tenable_sc
    from app.prioritization import crowdstrike_client
    from app.remediation import exceptions, jira_sync, scheduler

    ran = []
    monkeypatch.setattr(scheduler, "sweep_deadlines", lambda _db: ran.append("deadlines"))
    monkeypatch.setattr(pipeline, "score_unscored", lambda *_a, **_k: ran.append("score"))
    for mod, name in ((tenable_sc, "sync_if_due"), (crowdstrike_client, "sync_if_due"),
                      (exceptions, "snow_sync_if_due"), (jira_sync, "jira_sync_if_due")):
        monkeypatch.setattr(mod, name, lambda *_a, _n=name, **_k: pytest.fail(f"{_n} ran offline"))
    scheduler._periodic(db)
    scheduler._integrations(db)
    scheduler._intel_refresh(db)
    scheduler._when_email_channel(lambda _db: pytest.fail("email loop ran offline"))(db)
    assert ran == ["deadlines", "score"]

    from app.easm import scanner as easm_scanner

    assert easm_scanner.offline_mode() is True


# --- prioritization on stored intel ------------------------------------------------------------


def test_prioritization_runs_offline_on_the_stored_intel(offline_env, feeds, db, estate):
    a, b, c = estate
    db.get(EpssCache, "CVE-2026-1002").score = 0.9
    db.commit()
    stats = pipeline.rescore_affected(db, cves={"CVE-2026-1002"}, enrich=True)
    assert stats["completed"] is True and stats["keys_failed"] == 0
    db.expire_all()
    assert b.epss_score == 0.9 and b.risk_score is not None
    assert feeds.requests == []      # no feed was asked
