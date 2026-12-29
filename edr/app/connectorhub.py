"""Connector hub: one aggregated status feed for every connector, plus config + live tests for the API-only
sources that don't have their own module yet (ServiceNow CMDB, Tenable). The MCP and other connectors keep
their existing endpoints; this module just gives the single Connectors page one place to read overall state."""
from fastapi import APIRouter, Body

from . import config, db, falconmcp, splunkmcp
from . import servicenow  # ServiceNow CMDB pull (app/servicenow.py)

# ---- ServiceNow / Splunk / Satellite: "connected" = the last test or sync succeeded (not just "a URL is saved")
import json as _json
from datetime import datetime as _dt, timezone as _tz

CHECKS_KEY = "connector_checks"   # {splunk|satellite: {test_at, test_ok, test_detail}}


def _checks():
    return db.jloads(db.get_settings().get(CHECKS_KEY), {}) or {}


def record_check(key, ok, detail):
    cur = _checks()
    cur[key] = {"test_at": _dt.now(_tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "test_ok": bool(ok), "test_detail": str(detail or "")[:300]}
    with db.get_conn() as c:
        c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (CHECKS_KEY, _json.dumps(cur)))


def _truth(configured, events, demo, not_cfg="Not connected"):
    """events = [(at, ok, detail, kind)]; the newest decides. -> {configured, connected, detail, last_at, last_ok, last_kind}"""
    events = [e for e in events if e[0]]
    newest = max(events) if events else None
    if demo:
        return {"configured": True, "connected": True, "detail": "Sample data", "last_at": newest[0] if newest else None,
                "last_ok": True, "last_kind": newest[3] if newest else None}
    if not configured:
        return {"configured": False, "connected": False, "detail": not_cfg, "last_at": None, "last_ok": None, "last_kind": None}
    if not newest:
        return {"configured": True, "connected": False, "detail": "Saved — not tested yet", "last_at": None, "last_ok": None, "last_kind": None}
    return {"configured": True, "connected": bool(newest[1]), "detail": newest[2] or ("OK" if newest[1] else "Failed"),
            "last_at": newest[0], "last_ok": bool(newest[1]), "last_kind": newest[3]}


def _splunk_state(s, demo):
    last = db.jloads(s.get("splunk_last"), {}) or {}
    chk = _checks().get("splunk") or {}
    ev = [(chk.get("test_at") or "", chk.get("test_ok"), chk.get("test_detail"), "test")]
    if last.get("sync_at"):
        ok = bool(last.get("sync_ok"))
        ev.append((last["sync_at"], ok, "Last sync OK" if ok else "Last sync failed (see Splunk → Sync)", "sync"))
    return _truth(bool(s.get("splunk_url") and s.get("splunk_token")), ev, demo)


def _satellite_state(s, demo):
    last = db.jloads(s.get("satellite_last_sync"), {}) or {}
    chk = _checks().get("satellite") or {}
    ev = [(chk.get("test_at") or "", chk.get("test_ok"), chk.get("test_detail"), "test")]
    if last.get("finished_at"):
        err = last.get("error")
        ev.append((str(last["finished_at"]), not err, f"Last sync failed: {err}" if err else (last.get("message") or "Last sync OK"), "sync"))
    return _truth(bool(s.get("satellite_url") and s.get("satellite_user") and s.get("satellite_token")), ev, demo)

router = APIRouter()


def _seceon(s, demo):
    """Seceon: connected when the API test passed / a pull succeeded recently, or a webhook alert arrived in the last day."""
    try:
        from .seceon_api import hub_status
        return hub_status(s, demo)
    except Exception:  # noqa: BLE001
        return {"configured": bool(s.get("seceon_webhook_token")), "connected": False,
                "detail": "Webhook ready" if s.get("seceon_webhook_token") else "Not configured"}


def _overview():
    s = db.get_settings()
    demo = config.DEMO
    # CrowdStrike Falcon API (sync)
    cs_ok = bool(s.get("falcon_client_id") and s.get("falcon_client_secret")) or demo
    # Falcon MCP + Splunk MCP live state (cheap: reads cached STATE, no network)
    try:
        fm = falconmcp.status()
    except Exception:  # noqa: BLE001
        fm = {"running": False, "mode": s.get("mcp_mode") or "managed"}
    try:
        sm = splunkmcp.status()
    except Exception:  # noqa: BLE001
        sm = {"connected": False, "mode": s.get("splunk_mcp_mode") or "off"}
    return {
        "crowdstrike": {"configured": cs_ok, "connected": cs_ok, "detail": "Sample data" if demo else "API client saved" if cs_ok else "Not configured"},
        "falcon_mcp": {"configured": fm.get("mode") != "off", "connected": bool(fm.get("running")), "mode": fm.get("mode"),
                       "detail": "Connected" if fm.get("running") else ("Off" if fm.get("mode") == "off" else "Not connected")},
        "splunk": _splunk_state(s, demo),
        "splunk_mcp": {"configured": sm.get("mode") != "off", "connected": bool(sm.get("connected")), "mode": sm.get("mode"),
                       "detail": "Connected" if sm.get("connected") else ("Off" if sm.get("mode") == "off" else "Not connected")},
        "servicenow": {**servicenow.connector_state(), "url": s.get("servicenow_url") or "",
                       "table": s.get("servicenow_table") or "cmdb_ci_server", "user": s.get("servicenow_user") or "",
                       "token_set": bool(s.get("servicenow_token")), "auth": s.get("servicenow_auth") or "basic"},
        "tenable": _tenable_status(),  # connected from the last successful pull / test (app/tenable.py)
        "satellite": _satellite_state(s, demo),
        "virustotal": {"configured": bool(s.get("virustotal_api_key")) or demo, "connected": bool(s.get("virustotal_api_key")) or demo,
                       "detail": "Sample data" if demo else "Key saved" if s.get("virustotal_api_key") else "No key"},
        "seceon": _seceon(s, demo),  # API test / last pull / last webhook alert (app/seceon_api.py)
        "demo": demo,
    }


@router.get("/api/connectors/overview")
def connectors_overview():
    return _overview()


@router.put("/api/connectors/servicenow")
def servicenow_config(data: dict = Body(...)):
    """{url, table, user, token, auth, ...}. Stored like other secrets; the token is never sent back. Full settings
    (field map, LOB rules, schedule) live on Inventory sources -> ServiceNow CMDB (app/servicenow.py)."""
    servicenow.save_config(data or {})
    return _overview()["servicenow"]


@router.post("/api/connectors/servicenow/test")
def servicenow_test():
    return servicenow.test_connection()


@router.post("/api/connectors/splunk/test")
def splunk_test_recorded():
    """The Splunk test (app/splunk.py), with its result kept so the Connectors page shows the real state."""
    from . import splunk
    res = splunk.splunk_test()
    record_check("splunk", res.get("ok"), res.get("detail"))
    return res


@router.post("/api/connectors/satellite/test")
def satellite_test_recorded():
    """The Satellite test (app/satellite.py), with its result kept for the Connectors page."""
    from . import satellite
    res = satellite.satellite_test()
    record_check("satellite", res.get("ok"), res.get("detail"))
    return res


def _tenable_status():
    from . import tenable
    try:
        return tenable.status_brief()
    except Exception:  # noqa: BLE001
        return {"configured": False, "connected": False, "detail": "Not configured"}


@router.put("/api/connectors/tenable")
def tenable_config(data: dict = Body(...)):
    """{platform, url, access_key, secret_key, verify_ssl, ...}: kept for older clients; the Tenable page uses /api/tenable/config."""
    from . import tenable
    tenable.save_config(data)
    return _tenable_status()


@router.post("/api/connectors/tenable/test")
def tenable_test():
    from . import tenable
    return tenable.test_connection()
