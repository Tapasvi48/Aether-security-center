"""Threat-intel feed status and the on-demand refresh.

GET  /api/intel/status          per-feed status (CISA KEV, EPSS, NVD CVSS), the last/current
                                refresh job and when the scheduler runs it next.
POST /api/intel/refresh         admin only: start a refresh in the background (409 while one
                                runs or while public intel is offline); returns the job.
GET  /api/intel/refresh/status  poll the job, like /api/vulnerability-groups/reprioritize/status.
GET  /api/intel/new-cves/status open CVEs still without intel (pending), the last pass (time,
                                result) and whether one runs now.
POST /api/intel/new-cves        admin only: look up EPSS / NVD now for open CVEs still without
                                intel (also runs after every import and on the integrations tick).
GET  /api/intel/epss/{cve}/history  stored EPSS points of one CVE (trend).
GET  /api/intel/new             "new this week": CVEs newly published (NVD), added to KEV or named
                                by a new advisory that affect the estate (by CVE, or by vendor /
                                product of the scanned software), plus vulnerabilities a scan found
                                for the first time - app/prioritization/new_vulns.py. Filters: days
                                (7), source, lob, confirmed, kev, severity, has_case, search;
                                keyset paging (after = next_cursor). First page cached.

GET  /api/intel/feeds           Feeds & external connections: every outside source prioritization uses,
                                with its on/off switch, hosts, last sync / result / error and items held.
PUT  /api/intel/feeds/{id}      admin: {"enabled": bool}. An off feed makes no outbound call.
POST /api/intel/feeds/{id}/test admin: one small request to the feed (nothing stored); 403 in offline
                                mode and on the VM's read-only copy. See app/prioritization/intel_feeds.py.

See app/prioritization/intel_refresh.py for what a refresh does.
"""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app import net_guard
from app.api.deps import get_db
from app.db.session import SessionLocal
from app.prioritization import intel_refresh

router = APIRouter(prefix="/api/intel", tags=["intel"])


class IntelFeedStatusOut(BaseModel):
    feed: str
    label: str
    description: str
    last_attempt_at: str | None = None
    last_success_at: str | None = None
    # Hours since the last successful pull; None when it never worked.
    age_hours: float | None = None
    last_error: str | None = None
    # True when the latest attempt succeeded (it may still carry a partial-failure note).
    ok: bool = False
    # Items the feed returned on its last successful pull.
    item_count: int = 0
    # Rows currently held in the local cache behind this feed.
    cached_count: int = 0
    cves_changed: int = 0
    vulns_rescored: int = 0
    duration_seconds: float | None = None
    # Incremental state: NVD lastModEndDate / EPSS model date / ... of the last good pull.
    watermark: str | None = None
    # Per-feed counters of the last attempt (added / removed / pages / not_modified ...).
    details: dict | None = None
    # Where it reaches (the configured URL and host), the connectivity-test source id, and -
    # when the host is skipped as unreachable - until when, in plain words.
    url: str | None = None
    host: str | None = None
    source_id: str | None = None
    retry_at: str | None = None
    guard_note: str | None = None


class IntelRefreshJob(BaseModel):
    # idle (never ran) | running | complete | failed
    status: str = "idle"
    trigger: str | None = None  # manual | scheduled
    phase: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    updated_at: str | None = None
    error: str | None = None
    open_cves: int | None = None
    summary: dict | None = None


class IntelStatusOut(BaseModel):
    offline: bool
    interval_hours: float
    next_run_at: str | None = None
    job: IntelRefreshJob
    feeds: list[IntelFeedStatusOut]


def _job(progress: dict | None) -> IntelRefreshJob:
    if not progress:
        return IntelRefreshJob()
    return IntelRefreshJob(**{k: v for k, v in progress.items() if k in IntelRefreshJob.model_fields})


@router.get("/status", response_model=IntelStatusOut)
def get_status(db: Session = Depends(get_db)) -> IntelStatusOut:
    data = intel_refresh.status(db)
    data["job"] = _job(data.get("job"))
    return IntelStatusOut(**data)


@router.get("/refresh/status", response_model=IntelRefreshJob)
def refresh_status(db: Session = Depends(get_db)) -> IntelRefreshJob:
    return _job(intel_refresh.get_progress(db))


@router.post("/refresh", response_model=IntelRefreshJob, status_code=202)
def start_refresh(background_tasks: BackgroundTasks, db: Session = Depends(get_db)) -> IntelRefreshJob:
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only an admin can refresh the threat-intel feeds")
    if net_guard.offline():
        raise HTTPException(
            status_code=409,
            detail="Public threat intel is offline on this installation (PUBLIC_INTEL_OFFLINE) - nothing to refresh.",
        )
    if intel_refresh.is_running(db):
        raise HTTPException(status_code=409, detail="A threat-intel refresh is already running")
    progress = intel_refresh.start_job(db, "manual")
    background_tasks.add_task(intel_refresh.run_job, SessionLocal, "manual")
    return _job(progress)


@router.post("/new-cves")
def enrich_new_cves(background_tasks: BackgroundTasks, db: Session = Depends(get_db)) -> dict:
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only an admin can start a threat-intel lookup")
    if net_guard.offline():
        raise HTTPException(status_code=409, detail="Public threat intel is offline on this installation.")
    pending = len(intel_refresh.cves_without_intel(db))
    started = intel_refresh.start_new_cve_enrichment(SessionLocal) if pending else False
    return {"pending_cves": pending, "started": started}


@router.post("/sync-all", status_code=202)
def sync_all(db: Session = Depends(get_db)) -> dict:
    """Every prioritization source in one run: CrowdStrike hosts and ExPRT, KEV, EPSS, NVD,
    exploit sources, the new-CVE lookup and the rescore. Poll /sync-all/status for the
    result of each."""
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only an admin can sync the threat-intel sources")
    state = intel_refresh.start_sync_all(SessionLocal)
    if state is None:
        raise HTTPException(status_code=409, detail="Sync all is already running")
    return state


@router.get("/sync-all/status")
def sync_all_status(db: Session = Depends(get_db)) -> dict:
    return intel_refresh.sync_all_state(db) or {"status": "never", "sources": [
        {"key": k, "label": l, "description": d, "status": "pending", "message": None, "items": None,
         "finished_at": None} for k, l, d in intel_refresh.SYNC_ALL_SOURCES]}


@router.get("/new-cves/status")
def new_cves_status(db: Session = Depends(get_db)) -> dict:
    return intel_refresh.new_cve_status(db)


@router.get("/epss/{cve_id}/history")
def epss_history(cve_id: str, days: int | None = None, db: Session = Depends(get_db)) -> dict:
    from app.models.threat_intel import EpssCache
    from app.prioritization import epss_client

    cve = cve_id.strip().upper()
    if not cve.startswith("CVE-") or len(cve) > 32:
        raise HTTPException(status_code=422, detail="Expected a CVE id such as CVE-2021-44228")
    current = db.get(EpssCache, cve)
    return {
        "cve_id": cve,
        "current": None if current is None else {
            "score": current.score, "percentile": current.percentile,
            "date": current.score_date.isoformat() if current.score_date else None,
        },
        "history": epss_client.history(db, cve, days=days if days and days > 0 else None),
    }


@router.get("/new")
def new_vulnerabilities(days: int = Query(default=7, ge=1, le=90), source: str = "", lob: str = "",
                        confirmed: str = "", kev: str = "", severity: str = "", has_case: str = "",
                        search: str = "", after: str | None = None, limit: int = Query(default=100, ge=1, le=500),
                        db: Session = Depends(get_db)) -> dict:
    from app.advisories.config import get_config as advisory_config
    from app.prioritization import new_vulns

    items = new_vulns.collect(db, days)
    out = new_vulns.page(items, source=source, lob=lob, confirmed=confirmed, kev=kev, severity=severity,
                         has_case=has_case, search=search, after=after, limit=limit)
    status = intel_refresh.status(db)
    sources = advisory_config(db)
    out["days"] = days
    out["sync"] = {
        "offline": status.get("offline"), "intel_interval_hours": status.get("interval_hours"),
        "intel_next_run_at": status.get("next_run_at"),
        "intel_last_success_at": max((f.get("last_success_at") or "" for f in status.get("feeds") or []), default="") or None,
        "advisory_intervals": {k: v.get("interval_hours") for k, v in sources.items() if v.get("enabled")},
    }
    return out


# ---------------------------------------------------------------------------
# Feeds & external connections: one switch and one test per outside source
# (app/prioritization/intel_feeds.py).
# GET  /api/intel/feeds              every feed: switch, state, hosts, last sync / result / error, items
# PUT  /api/intel/feeds/{id}         admin: {"enabled": bool}
# POST /api/intel/feeds/{id}/test    admin: one small request to the feed, nothing stored; 403 in
#                                    offline mode and on the VM's read-only copy (VULN_ROLE=mirror)
# ---------------------------------------------------------------------------


class FeedSwitchIn(BaseModel):
    enabled: bool


def _feed_or_404(feed_id: str):
    from app.prioritization import intel_feeds

    feed = intel_feeds.BY_ID.get(feed_id)
    if feed is None:
        raise HTTPException(status_code=404, detail=f"Unknown feed: {feed_id}")
    return feed


def _require_admin(action: str) -> None:
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(status_code=403, detail=f"Only an admin can {action}")


@router.get("/feeds")
def list_feeds(db: Session = Depends(get_db)) -> dict:
    from app.prioritization import intel_feeds

    return intel_feeds.list_feeds(db)


@router.put("/feeds/{feed_id}")
def set_feed(feed_id: str, payload: FeedSwitchIn, db: Session = Depends(get_db)) -> dict:
    from app import mirror
    from app.prioritization import intel_feeds

    feed = _feed_or_404(feed_id)
    _require_admin("switch a feed on or off")
    if mirror.is_mirror():
        raise HTTPException(status_code=403, detail="mirror_read_only")
    intel_feeds.set_enabled(db, feed.id, payload.enabled)
    row = next(r for r in intel_feeds.list_feeds(db)["feeds"] if r["id"] == feed.id)
    return row


@router.post("/feeds/{feed_id}/test")
def test_feed(feed_id: str, db: Session = Depends(get_db)) -> dict:
    from app import mirror
    from app.prioritization import intel_feeds

    feed = _feed_or_404(feed_id)
    _require_admin("test a feed")
    if mirror.is_mirror():
        raise HTTPException(status_code=403, detail=(
            "mirror_read_only: this console is the VM's read-only copy and makes no outbound calls. "
            "Test the feed on the laptop console."))
    public = feed.group not in ("crowdstrike", "ai")
    if net_guard.offline_mode() or (public and net_guard.offline()):
        raise HTTPException(status_code=403, detail=(
            "offline_mode: offline mode is on (OFFLINE_MODE) - this installation makes no outbound calls, so a "
            "feed cannot be tested here." if net_guard.offline_mode() else
            "offline_mode: public threat intel is offline (PUBLIC_INTEL_OFFLINE) - public feeds are never contacted."))
    return intel_feeds.test_feed(db, feed.id)
