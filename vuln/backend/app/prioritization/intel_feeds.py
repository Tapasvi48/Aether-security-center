"""Feeds & external connections: one on/off switch and one health check per outside source that
prioritization and enrichment use.

Every feed here is something the backend calls on the internet (or, for the AI model, on the
network): the public threat-intel feeds, the public exploit indexes, the keyed intel services,
CrowdStrike's intelligence lookup, the vendor advisory sources and the AI model. For each one:

* a switch. Stored in app_setting "intel_feed_switches" ({feed id: bool}); a feed missing there
  keeps its default, which is how it behaved before the switch existed (on). Two kinds reuse the
  switch that already existed: the vendor advisory sources (app/advisories/config.py, "enabled"
  of each source, under the advisories master switch) and the AI model (the "ai_reasoning"
  prioritization tier). OFFLINE_MODE / PUBLIC_INTEL_OFFLINE stay above every switch.
  A feed that is off makes no outbound call: the scheduler, Sync all, manual syncs and the
  per-CVE lookups of the scoring path check is_on() and keep to the data already stored, and
  net_guard refuses any request under a switched-off feed's URL prefix as a second line.
* its last sync: time, result and error, from the intel_feed_status rows the syncs write
  (or, for the per-CVE lookups, the newest row of their cache), plus how many items it holds.
* a Test: one small request to the feed's endpoint (nothing is written), reporting whether it
  answered, the HTTP status, whether the key was accepted and how long it took. Allowed while the
  feed is switched off, so a feed can be checked before it is turned on; refused in offline mode
  and on the VM's read-only copy.

API: app/api/routes/intel.py - GET /api/intel/feeds, PUT /api/intel/feeds/{id}, POST /api/intel/feeds/{id}/test.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session

from app import net_guard
from app.cache import memo

logger = logging.getLogger(__name__)

SWITCHES_KEY = "intel_feed_switches"
PROBE_CVE = "CVE-2021-44228"
TEST_TIMEOUT = 15.0
# A test reads at most this much of the answer.
PEEK_BYTES = 64 * 1024

OFF_NOTE = "Switched off: no outbound call; prioritization uses the data already stored."


@dataclass(frozen=True)
class Feed:
    id: str
    name: str
    group: str          # public_intel | exploit | keyed | crowdstrike | advisory | ai
    purpose: str        # what prioritization / enrichment uses it for
    status_rows: tuple[str, ...] = ()   # intel_feed_status ids written by its syncs
    key: str | None = None              # secret it needs before it calls anything
    default_on: bool = True
    store: str = "switch"               # switch | advisory | ai_tier
    advisory_source: str | None = None


FEEDS: tuple[Feed, ...] = (
    Feed("cisa_kev", "CISA KEV catalog", "public_intel",
         "Known exploited vulnerabilities: a CVE in KEV is rated Critical and never scores below High.",
         ("cisa_kev",)),
    Feed("epss", "FIRST EPSS", "public_intel",
         "Exploit prediction score per CVE (API, and the daily bulk file for large estates).",
         ("epss", "epss_bulk")),
    Feed("nvd", "NVD CVE API", "public_intel",
         "CVSS v3, CWE and exploit-tagged references when the scanner gives none.", ("nvd",)),
    Feed("circl", "CIRCL CVE search", "public_intel",
         "Reference links per CVE (advisories, PoC repositories); a weak PoC hint.", ("circl",)),
    Feed("exploitdb", "ExploitDB", "exploit",
         "Weaponized public exploit list (bulk CSV).", ("exploit_exploitdb",)),
    Feed("metasploit", "Metasploit modules", "exploit",
         "Metasploit module metadata: weaponized public exploit.", ("exploit_metasploit",)),
    Feed("nuclei", "Nuclei templates index", "exploit",
         "CVE templates index: a working detection / PoC template exists.", ("exploit_nuclei",)),
    Feed("github_poc", "PoC-in-GitHub", "exploit",
         "Public proof-of-concept repositories per CVE (looked up for CVEs the bulk lists miss).",
         ("github_poc",)),
    Feed("trickest", "trickest/cve", "exploit",
         "Second PoC index per CVE, catches repositories PoC-in-GitHub misses.", ("poc_trickest",)),
    Feed("sploitus", "Sploitus", "exploit",
         "Exploit / PoC search per CVE (best effort).", ("poc_sploitus",)),
    Feed("attackerkb", "AttackerKB", "keyed",
         "Rapid7 AttackerKB topic per CVE: assessed exploitability (needs an API key).",
         ("poc_attackerkb",), key="attackerkb_api_key"),
    Feed("vulncheck_kev", "VulnCheck KEV", "keyed",
         "Known exploited list, a superset of CISA KEV (needs an API key).", ("vulncheck_kev",),
         key="vulncheck_api_key"),
    Feed("greynoise", "GreyNoise", "keyed",
         "Exploitation seen in the wild per CVE (needs an API key).", ("greynoise",), key="greynoise_api_key"),
    Feed("crowdstrike", "CrowdStrike Falcon intelligence", "crowdstrike",
         "ExPRT rating, exploit status and actors for scan CVEs (Spotlight and Falcon Intelligence "
         "lookups). Spotlight ingestion and sensor coverage are separate, on the CrowdStrike page.",
         key="crowdstrike_client_id"),
    Feed("advisory_csaf", "Vendor CSAF advisories", "advisory",
         "Cisco, Siemens, Red Hat and other CSAF providers: affected products, fixed versions, "
         "exploited flag.", ("adv_csaf",), store="advisory", advisory_source="csaf"),
    Feed("advisory_msrc", "Microsoft MSRC", "advisory",
         "Microsoft security updates (CVRF): affected products, KBs, exploited flag.", ("adv_msrc",),
         store="advisory", advisory_source="msrc"),
    Feed("advisory_ghsa", "GitHub security advisories", "advisory",
         "Reviewed GitHub advisories: package fixes and CVEs.", ("adv_ghsa",), store="advisory",
         advisory_source="ghsa"),
    Feed("advisory_osv", "OSV.dev", "advisory",
         "Open-source package advisories (fixed versions per ecosystem).", ("adv_osv",), store="advisory",
         advisory_source="osv", default_on=False),
    Feed("advisory_rss", "PSIRT RSS / Atom feeds", "advisory",
         "Vendor PSIRT pages that publish RSS or Atom (only the feeds an admin added).", ("adv_rss",),
         store="advisory", advisory_source="rss"),
    Feed("ai_model", "AI model (Ollama)", "ai",
         "AI reasoning tier of prioritization. Same switch as the AI reasoning tier in Risk "
         "configuration; changing it rescores.", store="ai_tier"),
)
BY_ID = {f.id: f for f in FEEDS}
GROUP_LABELS = {
    "public_intel": "Public threat intel", "exploit": "Public exploit sources", "keyed": "Keyed intel services",
    "crowdstrike": "CrowdStrike", "advisory": "Vendor advisories", "ai": "AI model",
}


# ---------------------------------------------------------------------------- switches


@memo(namespaces=("settings",))
def _stored(db: Session) -> dict:
    from app.settings_store import get_setting_json

    value = get_setting_json(db, SWITCHES_KEY)
    return {str(k): bool(v) for k, v in value.items()} if isinstance(value, dict) else {}


def _advisory(db: Session) -> tuple[bool, dict]:
    from app.advisories import config as adv_config

    return adv_config.master_enabled(db), adv_config.get_config(db)


def switch_value(db: Session, feed_id: str) -> bool:
    """The feed's own switch (what the admin set), ignoring offline mode and missing keys."""
    feed = BY_ID[feed_id]
    if feed.store == "advisory":
        _master, cfg = _advisory(db)
        return bool(cfg[feed.advisory_source].get("enabled"))
    if feed.store == "ai_tier":
        from app.settings_store import get_prioritization_tiers

        return bool(get_prioritization_tiers(db).get("ai_reasoning", True))
    return _stored(db).get(feed_id, feed.default_on)


def is_on(db: Session, feed_id: str) -> bool:
    """May this feed be called now? False when its switch is off (an advisory source also when
    every advisory source is switched off). Offline mode is checked separately by the callers,
    as before. Unknown ids are on. Also brings net_guard's URL blocks up to date (cheap)."""
    feed = BY_ID.get(feed_id)
    if feed is None:
        return True
    _refresh_guard_if_stale(db)
    try:
        on = switch_value(db, feed_id)
        if on and feed.store == "advisory":
            on = _advisory(db)[0]
        return on
    except Exception:  # noqa: BLE001 - a broken setting never stops scoring; fall back to the default
        logger.exception("Could not read the switch of feed %s", feed_id)
        return feed.default_on


def set_enabled(db: Session, feed_id: str, enabled: bool) -> None:
    """Stores the switch (commits) and updates net_guard's blocks at once."""
    feed = BY_ID[feed_id]
    if feed.store == "advisory":
        from app.advisories import config as adv_config

        adv_config.set_config(db, {feed.advisory_source: {"enabled": bool(enabled)}})
    elif feed.store == "ai_tier":
        from app.settings_store import get_prioritization_tiers, set_prioritization_tiers

        tiers = dict(get_prioritization_tiers(db))
        if bool(tiers.get("ai_reasoning", True)) != bool(enabled):
            tiers["ai_reasoning"] = bool(enabled)
            set_prioritization_tiers(db, tiers)
            from app.prioritization.pipeline import rescore_after_settings_change

            rescore_after_settings_change(db, label="Rescoring after the AI model was switched "
                                          + ("on" if enabled else "off"))
    else:
        from app.settings_store import get_setting_json, set_setting

        current = get_setting_json(db, SWITCHES_KEY)
        current = dict(current) if isinstance(current, dict) else {}
        current[feed_id] = bool(enabled)
        set_setting(db, SWITCHES_KEY, current)
    refresh_guard(db)


# ---------------------------------------------------------------------------- where each feed goes


def _template_prefix(url: str) -> str:
    """The fixed part of a URL template ({year}/{cve} placeholders cut off)."""
    return url.split("{", 1)[0]


def feed_urls(db: Session, feed_id: str) -> list[str]:
    """The URLs (or URL prefixes) this feed calls, as configured now."""
    from app.settings_store import get_crowdstrike_settings, get_exploit_intel_config, get_setting

    feed = BY_ID[feed_id]
    if feed.store == "advisory":
        _master, cfg = _advisory(db)
        sc = cfg[feed.advisory_source]
        if feed.advisory_source == "csaf":
            out: list[str] = []
            for p in sc.get("providers") or []:
                if p.get("enabled") and p.get("metadata_url"):
                    out.append(p["metadata_url"])
                    out.extend(p.get("base_urls") or [])
            return list(dict.fromkeys(out))
        if feed.advisory_source == "rss":
            return [f["url"] for f in sc.get("feeds") or [] if f.get("url")]
        if feed.advisory_source == "osv":
            return [u for u in (sc.get("api_base"), sc.get("export_base")) if u]
        if feed.advisory_source == "ghsa":
            base = str(sc.get("api_base") or "").rstrip("/")
            return [f"{base}/advisories"] if base else []
        return [str(sc.get("api_base") or "")] if sc.get("api_base") else []
    if feed.store == "ai_tier":
        base = str(get_setting(db, "ollama_base_url") or "").rstrip("/")
        return [base] if base else []
    if feed_id == "crowdstrike":
        base = get_crowdstrike_settings(db).get("api_base") or ""
        return [base] if base else []
    cfg = get_exploit_intel_config(db)
    keys = {
        "cisa_kev": ("kev_feed_url",), "epss": ("epss_api_base", "epss_bulk_url"), "nvd": ("nvd_api_base",),
        "circl": ("circl_api_base",), "exploitdb": ("exploitdb_csv_url",),
        "metasploit": ("metasploit_modules_url",), "nuclei": ("nuclei_templates_url",),
        "github_poc": ("github_poc_url",), "trickest": ("trickest_cve_url",), "sploitus": ("sploitus_search_url",),
        "attackerkb": ("attackerkb_api_base",), "vulncheck_kev": ("vulncheck_kev_url", "vulncheck_index_url"),
        "greynoise": ("greynoise_api_base",),
    }[feed_id]
    return [_template_prefix(str(cfg.get(k) or "")) for k in keys if cfg.get(k)]


def feed_hosts(db: Session, feed_id: str) -> list[str]:
    hosts = []
    for url in feed_urls(db, feed_id):
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            continue
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def configured(db: Session, feed: Feed) -> tuple[bool, str | None]:
    """(ready to call, why not). A keyed feed without its key, CSAF / RSS with nothing to read."""
    from app.settings_store import get_secret

    if feed.key and not get_secret(db, feed.key):
        return False, "No API key / credentials saved: nothing is called until one is."
    if feed.id == "crowdstrike" and not get_secret(db, "crowdstrike_client_secret"):
        return False, "CrowdStrike API credentials are not saved."
    if feed.store == "advisory" and not feed_urls(db, feed.id):
        return False, "No URL configured for this source (Advisory sources page)."
    return True, None


# ---------------------------------------------------------------------------- net_guard blocks

_guard_lock = threading.Lock()
_guard_loaded_at = 0.0
GUARD_TTL_SECONDS = 30.0


def blocks(db: Session) -> list[tuple[str, str]]:
    """[(url prefix, feed name)] for every feed that is switched off (CrowdStrike excepted: its
    host also serves Spotlight ingestion, so its switch is enforced where the lookup runs)."""
    out: list[tuple[str, str]] = []
    master = None
    for feed in FEEDS:
        if feed.id == "crowdstrike":
            continue
        try:
            on = switch_value(db, feed.id)
            if on and feed.store == "advisory":
                master = _advisory(db)[0] if master is None else master
                on = master
            if on:
                continue
            for url in feed_urls(db, feed.id):
                parts = urlsplit(url)
                if parts.scheme in ("http", "https") and parts.hostname:
                    out.append((url, feed.name))
        except Exception:  # noqa: BLE001 - one broken setting must not lift the other blocks
            logger.exception("Could not work out the URLs of feed %s", feed.id)
    return out


def refresh_guard(db: Session) -> None:
    """Pushes the current switches to net_guard. Called at start, after a switch changes and,
    at most every GUARD_TTL_SECONDS, from is_on() (settings changed on another page)."""
    global _guard_loaded_at
    net_guard.set_feed_blocks(blocks(db))
    _guard_loaded_at = time.monotonic()


def _refresh_guard_if_stale(db: Session) -> None:
    if time.monotonic() - _guard_loaded_at < GUARD_TTL_SECONDS:
        return
    if not _guard_lock.acquire(blocking=False):
        return
    try:
        refresh_guard(db)
    except Exception:  # noqa: BLE001
        logger.exception("Could not refresh the feed switches")
    finally:
        _guard_lock.release()


def load(db: Session) -> None:
    """At start (app/offline.py load_setting): apply the stored switches."""
    try:
        refresh_guard(db)
    except Exception:  # noqa: BLE001 - never block startup
        logger.exception("Could not load the feed switches")
        db.rollback()


# ---------------------------------------------------------------------------- status


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _cache_newest(db: Session, feed_id: str) -> tuple[datetime | None, int]:
    """(newest fetch, rows held) for the feeds whose data lives in their own cache table."""
    from app.models.advisory import Advisory
    from app.models.threat_intel import (
        CirclCache,
        CrowdStrikeCve,
        CveEnrichment,
        EpssCache,
        ExploitRef,
        GreyNoiseCache,
        KevEntry,
        PocGithubCache,
        PocRefCache,
    )

    feed = BY_ID[feed_id]
    if feed.store == "advisory":
        n = db.query(func.count()).select_from(Advisory).filter(Advisory.source == feed.advisory_source).scalar()
        return None, int(n or 0)
    if feed_id == "cisa_kev":
        return None, db.query(func.count(KevEntry.cve_id)).scalar() or 0
    if feed_id == "epss":
        newest, n = db.query(func.max(EpssCache.fetched_at), func.count(EpssCache.cve_id)).one()
        return newest, int(n or 0)
    if feed_id == "nvd":
        return None, db.query(func.count(CveEnrichment.cve_id)).filter(CveEnrichment.cvss_v3_score.isnot(None)).scalar() or 0
    if feed_id == "circl":
        newest, n = db.query(func.max(CirclCache.fetched_at), func.count(CirclCache.cve_id)).one()
        return newest, int(n or 0)
    if feed_id in ("exploitdb", "metasploit", "nuclei"):
        return None, db.query(func.count(ExploitRef.cve_id)).filter(ExploitRef.exploit_sources.contains([feed_id])).scalar() or 0
    if feed_id == "vulncheck_kev":
        return None, db.query(func.count(ExploitRef.cve_id)).filter(ExploitRef.in_vulncheck_kev.is_(True)).scalar() or 0
    if feed_id == "github_poc":
        newest = db.query(func.max(PocGithubCache.fetched_at)).scalar()
        n = db.query(func.count(PocGithubCache.cve_id)).filter(PocGithubCache.found.is_(True)).scalar()
        return newest, int(n or 0)
    if feed_id in ("trickest", "sploitus", "attackerkb"):
        newest = db.query(func.max(PocRefCache.fetched_at)).filter(PocRefCache.source == feed_id).scalar()
        n = db.query(func.count(PocRefCache.cve_id)).filter(PocRefCache.source == feed_id,
                                                           PocRefCache.found.is_(True)).scalar()
        return newest, int(n or 0)
    if feed_id == "greynoise":
        newest, n = db.query(func.max(GreyNoiseCache.fetched_at), func.count(GreyNoiseCache.cve_id)).one()
        return newest, int(n or 0)
    if feed_id == "crowdstrike":
        newest, n = db.query(func.max(CrowdStrikeCve.synced_at), func.count(CrowdStrikeCve.cve_id)).one()
        return newest, int(n or 0)
    return None, 0


def _sync_info(db: Session, feed: Feed) -> dict:
    """last_sync_at / last_status / last_error / item_count of the feed's latest attempt."""
    from app.models.threat_intel import IntelFeedStatus

    rows = [r for r in (db.get(IntelFeedStatus, rid) for rid in feed.status_rows) if r is not None]
    newest_cache, held = _cache_newest(db, feed.id)
    info = {"last_attempt_at": None, "last_sync_at": None, "last_status": "never", "last_error": None,
            "item_count": held, "last_items": None}
    if feed.id == "crowdstrike":
        from app.settings_store import get_crowdstrike_sync_state

        st = get_crowdstrike_sync_state(db) or {}
        if st:
            info.update(last_attempt_at=st.get("started_at"), last_sync_at=st.get("finished_at"),
                        last_status={"complete": "ok", "failed": "failed", "running": "running"}.get(
                            str(st.get("status")), str(st.get("status") or "never")),
                        last_error=st.get("error"), last_items=st.get("cves_written"))
        elif newest_cache:
            info.update(last_sync_at=_iso(newest_cache), last_status="ok")
        return info
    if feed.store == "ai_tier":
        from app.settings_store import get_ollama_last_error

        err = get_ollama_last_error(db) or {}
        if err:
            info.update(last_attempt_at=err.get("at") or err.get("timestamp"), last_status="failed",
                        last_error=err.get("error") or err.get("message") or err.get("detail"))
        return info
    if rows:
        latest = max(rows, key=lambda r: r.last_attempt_at or datetime.min.replace(tzinfo=timezone.utc))
        success = max((r.last_success_at for r in rows if r.last_success_at), default=None)
        failed = latest.last_attempt_at is not None and (
            latest.last_success_at is None or latest.last_success_at < latest.last_attempt_at)
        info.update(last_attempt_at=_iso(latest.last_attempt_at), last_sync_at=_iso(success),
                    last_status="failed" if failed else ("warning" if latest.last_error else "ok"),
                    last_error=latest.last_error, last_items=latest.item_count)
    elif newest_cache:
        info.update(last_sync_at=_iso(newest_cache), last_status="ok")
    return info


def _row(db: Session, feed: Feed, offline: bool, offline_mode: bool) -> dict:
    enabled = switch_value(db, feed.id)
    ready, why = configured(db, feed)
    master_off = feed.store == "advisory" and not _advisory(db)[0]
    public = feed.group not in ("crowdstrike", "ai")
    if offline_mode or (offline and public):
        state, note = "offline", ("Offline mode is on: nothing is called." if offline_mode
                                  else "Public threat intel is offline (PUBLIC_INTEL_OFFLINE).")
    elif not enabled:
        state, note = "off", OFF_NOTE
    elif master_off:
        state, note = "off", "Every vendor advisory source is switched off on Advisory sources."
    elif not ready:
        state, note = "not_configured", why
    else:
        state, note = "on", None
    urls = feed_urls(db, feed.id)
    return {
        "id": feed.id, "name": feed.name, "group": feed.group, "group_label": GROUP_LABELS[feed.group],
        "purpose": feed.purpose, "enabled": enabled, "default_enabled": feed.default_on,
        "effective": state == "on", "state": state, "note": note, "configured": ready,
        "needs_key": bool(feed.key), "switch_source": {"switch": "feed", "advisory": "advisory_sources",
                                                        "ai_tier": "prioritization_tier"}[feed.store],
        "hosts": feed_hosts(db, feed.id), "urls": [_display(u) for u in urls][:6],
        **_sync_info(db, feed),
        "last_test": _last_tests.get(feed.id),
    }


def _display(url: str) -> str:
    """A URL as shown in the UI: no query string or user info (a token could sit there)."""
    try:
        p = urlsplit(url)
    except ValueError:
        return ""
    host = p.hostname or ""
    port = f":{p.port}" if p.port else ""
    return f"{p.scheme}://{host}{port}{p.path}"


def list_feeds(db: Session) -> dict:
    offline_mode = net_guard.offline_mode()
    offline = net_guard.offline()
    rows = []
    for feed in FEEDS:
        try:
            rows.append(_row(db, feed, offline, offline_mode))
        except Exception as exc:  # noqa: BLE001 - one broken setting must not hide the page
            logger.exception("Feed row %s failed", feed.id)
            db.rollback()
            rows.append({"id": feed.id, "name": feed.name, "group": feed.group,
                         "group_label": GROUP_LABELS[feed.group], "purpose": feed.purpose,
                         "enabled": feed.default_on, "default_enabled": feed.default_on, "effective": False,
                         "state": "error", "note": f"Could not read its settings: {type(exc).__name__}",
                         "configured": False, "needs_key": bool(feed.key), "switch_source": feed.store,
                         "hosts": [], "urls": [], "last_attempt_at": None, "last_sync_at": None,
                         "last_status": "never", "last_error": None, "item_count": 0, "last_items": None,
                         "last_test": _last_tests.get(feed.id)})
    from app import mirror

    return {"offline": offline, "offline_mode": offline_mode, "read_only": mirror.is_mirror(),
            "groups": GROUP_LABELS, "feeds": rows}


# ---------------------------------------------------------------------------- test

_last_tests: dict[str, dict] = {}


@dataclass
class _Probe:
    method: str
    url: str
    headers: dict = field(default_factory=dict)
    params: dict = field(default_factory=dict)
    json: object = None
    keyed: bool = False
    # Statuses that still mean "reachable and the key works" (404 = the probe CVE is unknown).
    fine: tuple[int, ...] = (404,)


def _probe_for(db: Session, feed: Feed) -> _Probe | None:
    from app.advisories import config as adv_config
    from app.settings_store import get_exploit_intel_config, get_secret, get_setting

    cfg = get_exploit_intel_config(db)
    year = PROBE_CVE.split("-")[1]
    fid = feed.id
    if fid == "cisa_kev":
        return _Probe("GET", cfg["kev_feed_url"])
    if fid == "epss":
        return _Probe("GET", cfg["epss_api_base"], params={"cve": PROBE_CVE})
    if fid == "nvd":
        key = get_secret(db, "nvd_api_key")
        return _Probe("GET", cfg["nvd_api_base"], params={"cveId": PROBE_CVE},
                      headers={"apiKey": key} if key else {}, keyed=bool(key))
    if fid == "circl":
        return _Probe("GET", f"{cfg['circl_api_base'].rstrip('/')}/{PROBE_CVE}")
    if fid in ("exploitdb", "metasploit", "nuclei"):
        return _Probe("GET", cfg[{"exploitdb": "exploitdb_csv_url", "metasploit": "metasploit_modules_url",
                                  "nuclei": "nuclei_templates_url"}[fid]])
    if fid == "github_poc":
        return _Probe("GET", cfg["github_poc_url"].format(year=year, cve=PROBE_CVE))
    if fid == "trickest":
        return _Probe("GET", cfg["trickest_cve_url"].format(year=year, cve=PROBE_CVE))
    if fid == "sploitus":
        return _Probe("POST", cfg["sploitus_search_url"],
                      headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0 (compatible; vuln-platform)"},
                      json={"type": "exploits", "sort": "default", "query": PROBE_CVE, "title": False, "offset": 0})
    if fid == "attackerkb":
        return _Probe("GET", cfg["attackerkb_api_base"], params={"q": PROBE_CVE},
                      headers={"Authorization": f"Bearer {get_secret(db, 'attackerkb_api_key')}"}, keyed=True)
    if fid == "vulncheck_kev":
        return _Probe("GET", cfg["vulncheck_index_url"], params={"cve": PROBE_CVE, "limit": 1},
                      headers={"Authorization": f"Bearer {get_secret(db, 'vulncheck_api_key')}"}, keyed=True)
    if fid == "greynoise":
        return _Probe("GET", f"{cfg['greynoise_api_base'].rstrip('/')}/{PROBE_CVE}",
                      headers={"key": get_secret(db, "greynoise_api_key"), "Accept": "application/json"}, keyed=True)
    if fid == "ai_model":
        base = str(get_setting(db, "ollama_base_url") or "").rstrip("/")
        return _Probe("GET", f"{base}/api/tags") if base else None
    if feed.store == "advisory":
        sc = adv_config.get_config(db)[feed.advisory_source]
        if feed.advisory_source == "csaf":
            url = next((p["metadata_url"] for p in sc.get("providers") or []
                        if p.get("enabled") and p.get("metadata_url")), "")
            return _Probe("GET", url) if url else None
        if feed.advisory_source == "msrc":
            return _Probe("GET", f"{str(sc.get('api_base') or '').rstrip('/')}/updates",
                          headers={"Accept": "application/json"})
        if feed.advisory_source == "osv":
            return _Probe("GET", f"{str(sc.get('api_base') or '').rstrip('/')}/v1/vulns/GHSA-jfh8-c2jp-5v3q")
        if feed.advisory_source == "ghsa":
            token = adv_config.github_token(db)
            return _Probe("GET", f"{str(sc.get('api_base') or '').rstrip('/')}/advisories",
                          params={"per_page": 1}, headers={"Accept": "application/vnd.github+json",
                                                           **({"Authorization": f"Bearer {token}"} if token else {})},
                          keyed=bool(token))
        if feed.advisory_source == "rss":
            url = next((f["url"] for f in sc.get("feeds") or [] if f.get("url")), "")
            return _Probe("GET", url) if url else None
    return None


def _scrub(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret and len(secret) >= 4:
            text = text.replace(secret, "[redacted]")
    return text


def _secrets(db: Session) -> list[str]:
    from app.advisories import config as adv_config
    from app.settings_store import get_secret

    names = ("nvd_api_key", "vulncheck_api_key", "greynoise_api_key", "attackerkb_api_key",
             "crowdstrike_client_id", "crowdstrike_client_secret")
    return [get_secret(db, n) for n in names] + [adv_config.github_token(db)]


# The client the Test uses (tests swap in a MockTransport).
_client_factory: Callable[..., httpx.Client] = httpx.Client


def _send(probe: _Probe, client_factory: Callable[..., httpx.Client] | None = None) -> tuple[int, int]:
    """(HTTP status, bytes read). Reads at most PEEK_BYTES of the answer, then closes."""
    with (client_factory or _client_factory)(timeout=TEST_TIMEOUT, follow_redirects=True) as client:
        kwargs: dict = {"headers": probe.headers, "params": probe.params or None}
        if probe.json is not None:
            kwargs["json"] = probe.json
        with client.stream(probe.method, probe.url, **kwargs) as resp:
            size = 0
            for chunk in resp.iter_bytes():
                size += len(chunk)
                if size >= PEEK_BYTES:
                    break
            return resp.status_code, size


def _verdict(code: int, probe: _Probe) -> tuple[bool, bool, str | None, str]:
    """(ok, reachable, auth, detail) for an HTTP status."""
    auth = None
    if probe.keyed:
        auth = "failed" if code in (401, 403) else "ok"
    if 200 <= code < 300 or code == 304:
        return True, True, auth, f"Reachable (HTTP {code})."
    if code in probe.fine:
        return True, True, auth, f"Reachable (HTTP {code}: the test CVE is not listed there)."
    if code in (401, 403):
        if probe.keyed:
            return False, True, auth, f"Reachable, but the API key was refused (HTTP {code})."
        return False, True, auth, (f"HTTP {code}: the site or a proxy refused the request (a block page, a rate "
                                   "limit, or an API key is needed).")
    if code == 407:
        return False, False, auth, "Blocked by proxy (407): the proxy wants a login."
    if code == 429:
        return True, True, auth, "Reachable, but rate limited right now (HTTP 429)."
    if code >= 500:
        return False, True, auth, f"Reachable, but the server failed (HTTP {code}); try again later."
    return False, True, auth, f"Unexpected answer (HTTP {code})."


def test_feed(db: Session, feed_id: str, *, client_factory: Callable[..., httpx.Client] | None = None) -> dict:
    """One small request to the feed (nothing stored but this result, kept in memory).
    Works while the feed is switched off. The caller checks offline mode and admin rights."""
    feed = BY_ID[feed_id]
    started = time.perf_counter()
    result: dict = {"id": feed.id, "name": feed.name, "ok": False, "reachable": False, "http_status": None,
                    "auth": None, "duration_ms": None, "detail": "", "url": None, "host": None,
                    "tested_at": datetime.now(timezone.utc).isoformat(), "enabled": switch_value(db, feed.id)}
    ready, why = configured(db, feed)
    if not ready and feed.id != "crowdstrike":
        result.update(detail=why or "Not configured", auth="no_key" if feed.key else None)
        _last_tests[feed.id] = result
        return result
    if feed.id == "crowdstrike":
        if not ready:
            result.update(detail=why or "Not configured", auth="no_key")
            _last_tests[feed.id] = result
            return result
        from app.prioritization.crowdstrike_client import check_connection

        urls = feed_urls(db, feed.id)
        result.update(url=_display(urls[0]) if urls else None, host=(feed_hosts(db, feed.id) or [None])[0])
        ok, detail = check_connection(db)
        result.update(ok=ok, reachable=ok or "HTTP" in detail, auth="ok" if ok else ("failed" if "401" in detail or "403" in detail else None),
                      detail=_scrub(detail, _secrets(db)), duration_ms=int((time.perf_counter() - started) * 1000))
        _last_tests[feed.id] = result
        return result
    probe = _probe_for(db, feed)
    if probe is None or not probe.url:
        result.update(detail="No URL configured for this feed.")
        _last_tests[feed.id] = result
        return result
    result.update(url=_display(probe.url), host=(urlsplit(probe.url).hostname or "").lower())
    host = result["host"]
    if host and net_guard._public(host):
        net_guard.reset(host)  # a test always really tries, even a host marked down
    try:
        with net_guard.feed_test_bypass():
            code, size = _send(probe, client_factory)
        ok, reachable, auth, detail = _verdict(code, probe)
        result.update(ok=ok, reachable=reachable, http_status=code, auth=auth, detail=detail, bytes_read=size)
    except httpx.TimeoutException:
        result.update(detail=f"Timed out after {TEST_TIMEOUT:.0f} s: a firewall drops the traffic, or the network "
                             "needs a proxy (HTTPS_PROXY).")
    except httpx.TransportError as exc:
        from app.prioritization.feed_status import describe_error

        text = describe_error(exc)
        if net_guard.is_cert_error(exc):
            text = "Certificate not trusted - a TLS-inspecting proxy re-signs HTTPS; add its root certificate (Connectivity)."
        result.update(detail=_scrub(text, _secrets(db)))
    except Exception as exc:  # noqa: BLE001 - every failure is a result for the UI
        result.update(detail=_scrub(f"{type(exc).__name__}: {str(exc)[:200]}", _secrets(db)))
    result["duration_ms"] = int((time.perf_counter() - started) * 1000)
    _last_tests[feed.id] = result
    return result


def reset_tests() -> None:
    _last_tests.clear()
