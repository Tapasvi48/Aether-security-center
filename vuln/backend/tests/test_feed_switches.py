"""Feeds & external connections (app/prioritization/intel_feeds.py): one switch and one Test per
outside source of prioritization. A switched-off feed makes no outbound call (checked with the HTTP
layer mocked), syncs record their status, the Test endpoint is admin-only and refused in offline
mode and on the VM's read-only copy."""

from datetime import datetime, timezone

import httpx
import pytest

from app import net_guard
from app.models.threat_intel import CirclCache, EpssCache, IntelFeedStatus, KevEntry
from app.prioritization import feed_status, intel_feeds, intel_refresh


@pytest.fixture(autouse=True)
def _clean_guard():
    """The switches' URL blocks live in net_guard (process-wide): start and end every test clean."""
    net_guard.set_feed_blocks(())
    intel_feeds._guard_loaded_at = 0.0
    intel_feeds.reset_tests()
    yield
    net_guard.set_feed_blocks(())
    intel_feeds._guard_loaded_at = 0.0
    intel_feeds.reset_tests()


@pytest.fixture()
def http_calls(monkeypatch):
    """Every httpx client call is recorded and answered 500 - nothing leaves the test."""
    calls: list[str] = []

    def send(self, request, *args, **kwargs):
        calls.append(str(request.url))
        return httpx.Response(500, request=request)

    monkeypatch.setattr(httpx.Client, "send", send)
    return calls


def _off(db, *feeds):
    for feed in feeds:
        intel_feeds.set_enabled(db, feed, False)


# ------------------------------------------------------------------ the list and the switches


def test_list_has_every_feed_with_its_default(client):
    out = client.get("/api/intel/feeds").json()
    rows = {r["id"]: r for r in out["feeds"]}
    assert set(rows) == set(intel_feeds.BY_ID)
    assert rows["cisa_kev"]["enabled"] is True and rows["cisa_kev"]["state"] == "on"
    assert rows["cisa_kev"]["hosts"] == ["www.cisa.gov"]
    assert rows["epss"]["hosts"] == ["api.first.org", "epss.cyentia.com"]
    assert rows["advisory_osv"]["enabled"] is False          # off by default, as before
    assert rows["greynoise"]["state"] == "not_configured"     # needs an API key
    assert rows["cisa_kev"]["last_status"] == "never"
    for row in out["feeds"]:
        assert {"last_sync_at", "last_status", "last_error", "item_count", "purpose"} <= set(row)


def test_switching_off_is_stored_and_blocks_the_feed_url(client, db):
    r = client.put("/api/intel/feeds/cisa_kev", json={"enabled": False})
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["state"] == "off"
    assert intel_feeds.is_on(db, "cisa_kev") is False
    assert net_guard.blocked_feed("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    assert net_guard.blocked_feed("https://api.first.org/data/v1/epss?cve=CVE-2021-44228") is None
    client.put("/api/intel/feeds/cisa_kev", json={"enabled": True})
    assert intel_feeds.is_on(db, "cisa_kev") is True
    assert not net_guard.blocked_feed("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    assert client.put("/api/intel/feeds/nope", json={"enabled": False}).status_code == 404


def test_advisory_and_ai_rows_reuse_their_existing_switches(client, db, monkeypatch):
    from app.advisories import config as adv_config
    from app.settings_store import get_prioritization_tiers

    assert client.put("/api/intel/feeds/advisory_ghsa", json={"enabled": False}).status_code == 200
    assert adv_config.get_config(db)["ghsa"]["enabled"] is False
    assert net_guard.blocked_feed("https://api.github.com/advisories?per_page=100")
    calls = []
    monkeypatch.setattr("app.prioritization.pipeline.rescore_after_settings_change",
                        lambda db, label=None, **k: calls.append(label))
    assert client.put("/api/intel/feeds/ai_model", json={"enabled": False}).status_code == 200
    assert get_prioritization_tiers(db)["ai_reasoning"] is False and calls  # same switch as the tier: rescored


def test_a_blocked_url_is_refused_before_any_connection(db, monkeypatch):
    """The second line: even a code path that does not check the switch makes no call."""
    reached = []
    monkeypatch.setattr(net_guard, "_original", lambda self, request: reached.append(request) or httpx.Response(200))
    _off(db, "nvd")
    with pytest.raises(httpx.ConnectError) as exc:
        with httpx.Client() as c:
            c.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": "CVE-2021-44228"})
    assert "switched off" in str(exc.value) and reached == []
    with net_guard.feed_test_bypass():  # the feed's own Test is the one exception
        with httpx.Client() as c:
            assert c.get("https://services.nvd.nist.gov/rest/json/cves/2.0").status_code == 200
    assert len(reached) == 1


# ------------------------------------------------------------------ off means no outbound call


def test_switched_off_feeds_make_no_call_and_keep_stored_data(db, http_calls):
    from app.prioritization import circl_client, epss_client, exploit_intel, kev_client, nvd_client

    old = datetime(2020, 1, 1, tzinfo=timezone.utc)
    db.add(KevEntry(cve_id="CVE-2021-44228"))
    db.add(EpssCache(cve_id="CVE-2021-44228", score=0.97, percentile=0.99, fetched_at=old))
    db.add(CirclCache(cve_id="CVE-2021-44228", references=["https://example.org/a"], fetched_at=old))
    db.commit()
    _off(db, "cisa_kev", "epss", "nvd", "circl", "exploitdb", "metasploit", "nuclei", "github_poc",
         "trickest", "sploitus", "vulncheck_kev")

    assert kev_client.get_kev_cve_set(db) == {"CVE-2021-44228"}          # catalog "due", but off
    assert epss_client.get_epss_scores(db, ["CVE-2021-44228", "CVE-2024-0001"]) == {"CVE-2021-44228": (0.97, 0.99)}
    assert nvd_client.refresh_missing_cvss(db, ["CVE-2024-0001"]).attempted == 0
    assert nvd_client.get_cve_enrichment(db, ["CVE-2024-0001"], fetch_missing=True) == {}
    assert circl_client.get_circl_references(db, ["CVE-2021-44228"]) == {"CVE-2021-44228": ["https://example.org/a"]}
    refresh = exploit_intel.refresh_exploit_refs(db, force=True)
    assert {v["status"] for v in refresh.per_source.values()} == {"disabled"} and not refresh.all_failed
    exploit_intel.get_exploit_intel(db, ["CVE-2024-0001"], force_live=True)
    out = intel_refresh.run_intel_refresh(db, trigger="manual")
    assert out["status"] == "complete" and "cisa_kev" in out["switched_off"]
    assert intel_refresh.enrich_new_cves(db, ["CVE-2024-0001"])["status"] == "complete"
    assert http_calls == []


def test_sync_all_says_which_sources_are_switched_off(db, http_calls):
    _off(db, "cisa_kev", "epss", "nvd", "exploitdb", "metasploit", "nuclei", "vulncheck_kev")
    state = {"status": "running", "started_at": None, "sources": intel_refresh._source_rows(""), "phase": None}
    state = intel_refresh.run_sync_all(db, None, state)
    rows = {r["key"]: r for r in state["sources"]}
    for key in ("cisa_kev", "epss", "nvd", "exploit_refs", "vulncheck_kev", "new_cves"):
        assert rows[key]["status"] == "skipped" and "switched off" in rows[key]["message"].lower(), key
    assert http_calls == []


def test_a_switched_off_advisory_source_is_not_synced(client, db, monkeypatch):
    from app.advisories import sync as adv_sync

    called = []
    monkeypatch.setattr(adv_sync.ADAPTERS["msrc"], "sync", lambda ctx: called.append(1))
    _off(db, "advisory_msrc")
    assert adv_sync.run_source(db, "msrc")["reason"] == "switched_off" and called == []
    r = client.post("/api/advisories/sync/msrc")
    assert r.status_code == 409 and "switched off" in r.json()["detail"]


def test_crowdstrike_intel_switch_skips_the_lookup(db, monkeypatch):
    from app.prioritization import crowdstrike_client as cs

    monkeypatch.setattr(cs, "_open_client", lambda db: pytest.fail("CrowdStrike was called"))
    _off(db, "crowdstrike")
    assert cs.sync(db)["status"] == "skipped"
    assert cs.sync_if_due(db) is None


# ------------------------------------------------------------------ status after a sync


def test_status_is_recorded_after_a_sync(client, db, monkeypatch):
    from app.prioritization import kev_client

    entries = kev_client.parse_kev_entries({"vulnerabilities": [{"cveID": "CVE-2021-44228", "vulnerabilityName": "Log4Shell"}]})
    monkeypatch.setattr(kev_client, "_fetch_kev_catalog", lambda *a, **k: (entries, "etag-1", None))
    intel_refresh._refresh_kev(db, {"CVE-2021-44228"})
    row = next(r for r in client.get("/api/intel/feeds").json()["feeds"] if r["id"] == "cisa_kev")
    assert row["last_status"] == "ok" and row["last_sync_at"] and row["item_count"] == 1 and row["last_error"] is None

    def fail(*a, **k):
        raise httpx.ConnectError("boom", request=httpx.Request("GET", "https://www.cisa.gov/x"))

    monkeypatch.setattr(kev_client, "_fetch_kev_catalog", fail)
    intel_refresh._refresh_kev(db, {"CVE-2021-44228"})
    row = next(r for r in client.get("/api/intel/feeds").json()["feeds"] if r["id"] == "cisa_kev")
    assert row["last_status"] == "failed" and "www.cisa.gov" in row["last_error"]
    assert row["last_sync_at"]  # the last good sync is kept


def test_per_cve_lookups_record_their_status(db, monkeypatch):
    from app.prioritization import circl_client

    monkeypatch.setattr(circl_client, "_throttle", lambda: None)
    monkeypatch.setattr(circl_client, "_fetch_one", lambda client, base, cve: ["https://example.org/ref"])
    circl_client.get_circl_references(db, ["CVE-2021-44228"])
    row = db.get(IntelFeedStatus, "circl")
    assert row is not None and row.last_success_at is not None and row.item_count == 1

    def fail(client, base, cve):
        raise httpx.ConnectError("down", request=httpx.Request("GET", "https://cve.circl.lu/api/cve/x"))

    monkeypatch.setattr(circl_client, "_fetch_one", fail)
    circl_client.get_circl_references(db, ["CVE-2024-0002"])
    db.expire_all()
    row = db.get(IntelFeedStatus, "circl")
    assert row.last_error and "lookup(s) failed" in row.last_error


def test_lookup_status_helper(db):
    started = datetime.now(timezone.utc)
    feed_status.record_lookups(db, "github_poc", started=started, attempted=0, fetched=0, errors=[])
    assert db.get(IntelFeedStatus, "github_poc") is None  # nothing asked, nothing recorded
    feed_status.record_lookups(db, "github_poc", started=started, attempted=3, fetched=2, errors=["x: HTTP 500"])
    row = db.get(IntelFeedStatus, "github_poc")
    assert row.last_success_at is not None and "1 of 3" in row.last_error


# ------------------------------------------------------------------ Test button


@pytest.fixture()
def fake_feed(monkeypatch):
    """httpx clients made by the Test get a MockTransport; returns the requests it saw."""
    class Seen(list):
        answers = {"status": 200}

    seen = Seen()
    answers = seen.answers
    real = httpx.Client

    def handler(request):
        seen.append(request)
        return httpx.Response(answers["status"], content=b'{"vulnerabilities": []}')

    def factory(**kwargs):
        return real(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(intel_feeds, "_client_factory", factory)
    return seen


def test_test_endpoint_reports_reachable_status_and_time(client, db, fake_feed):
    before = db.query(IntelFeedStatus).count()
    r = client.post("/api/intel/feeds/cisa_kev/test")
    assert r.status_code == 200
    out = r.json()
    assert out["ok"] and out["reachable"] and out["http_status"] == 200 and out["duration_ms"] is not None
    assert out["host"] == "www.cisa.gov" and out["auth"] is None
    assert len(fake_feed) == 1 and fake_feed[0].method == "GET"
    assert db.query(IntelFeedStatus).count() == before   # nothing written
    row = next(f for f in client.get("/api/intel/feeds").json()["feeds"] if f["id"] == "cisa_kev")
    assert row["last_test"]["http_status"] == 200


def test_test_works_while_switched_off_and_reports_a_refused_key(client, db, fake_feed):
    from app.settings_store import set_secret

    _off(db, "greynoise")
    set_secret(db, "greynoise_api_key", "gn-secret-key-123")
    fake_feed.answers["status"] = 401
    out = client.post("/api/intel/feeds/greynoise/test").json()
    assert out["reachable"] and not out["ok"] and out["auth"] == "failed" and out["http_status"] == 401
    assert "gn-secret-key-123" not in str(out)
    assert out["enabled"] is False and intel_feeds.is_on(db, "greynoise") is False  # still off afterwards


def test_test_without_a_key_does_not_call(client, fake_feed):
    out = client.post("/api/intel/feeds/vulncheck_kev/test").json()
    assert out["ok"] is False and out["auth"] == "no_key" and fake_feed == []


def test_switch_and_test_are_admin_only(db):
    from fastapi import HTTPException

    from app import auth
    from app.api.routes.intel import FeedSwitchIn, list_feeds, set_feed, test_feed
    from app.models.user import User

    token = auth.current_user.set(User(name="Ops", email="ops@example.com", role="user"))
    try:
        assert list_feeds(db)["feeds"]  # anyone signed in may read
        for call in (lambda: set_feed("nvd", FeedSwitchIn(enabled=False), db), lambda: test_feed("nvd", db)):
            with pytest.raises(HTTPException) as exc:
                call()
            assert exc.value.status_code == 403
    finally:
        auth.current_user.reset(token)
    assert intel_feeds.is_on(db, "nvd") is True


def test_test_is_refused_in_offline_mode(client, monkeypatch, fake_feed):
    monkeypatch.setattr(net_guard, "offline_mode", lambda: True)
    r = client.post("/api/intel/feeds/nvd/test")
    assert r.status_code == 403 and "offline" in r.json()["detail"].lower() and fake_feed == []
    out = client.get("/api/intel/feeds").json()
    assert out["offline_mode"] is True and {f["state"] for f in out["feeds"]} == {"offline"}


def test_test_and_switch_are_refused_on_the_mirror(client, monkeypatch, tmp_path, fake_feed):
    monkeypatch.setenv("VULN_MIRROR_DIR", str(tmp_path))
    monkeypatch.setenv("VULN_ROLE", "mirror")
    r = client.post("/api/intel/feeds/nvd/test")
    assert r.status_code == 403 and "mirror_read_only" in str(r.json()["detail"]) and fake_feed == []
    assert client.put("/api/intel/feeds/nvd", json={"enabled": False}).status_code == 403
    out = client.get("/api/intel/feeds")
    assert out.status_code == 200 and out.json()["read_only"] is True
