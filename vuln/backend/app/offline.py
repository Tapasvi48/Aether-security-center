"""Offline mode for an air-gapped install (docs/offline-vm.md).

The network itself is cut in app/net_guard.py (every socket, DNS lookup, httpx / requests / urllib
call is refused unless it goes to loopback, the database or OFFLINE_ALLOW_HOSTS). This module is the
application side of the same switch:

- which API actions need the outside world and are answered 409 "offline_mode" instead of being
  tried and failing after a timeout (tests of a connection, syncs, sends, scans);
- the admin setting (app_setting "offline_mode"), loaded at start and switchable at runtime;
- the status the UI reads to show those features as switched off.

Everything that works on data already in the database keeps working: imports of files, grouping,
prioritization (with the intel stored in the database), cases, tickets inside the console, reports,
exports, External ASM's stored results.
"""

from __future__ import annotations

import logging
import re

from sqlalchemy.orm import Session

from app import net_guard

logger = logging.getLogger(__name__)

# (HTTP methods, path pattern, what it is). Only actions whose whole point is an outside call.
_BLOCKED: list[tuple[frozenset[str], re.Pattern, str]] = [
    (frozenset({"POST"}), re.compile(r"^/api/tenable-sc/(test|sync)/?$"), "Tenable.sc"),
    (frozenset({"POST"}), re.compile(r"^/api/crowdstrike/(test|ingest/run|coverage/refresh|sync)/?$"), "CrowdStrike"),
    (frozenset({"POST"}), re.compile(r"^/api/servicenow/(test|sync|tickets/[^/]+)/?$"), "ServiceNow"),
    (frozenset({"POST"}), re.compile(r"^/api/exceptions/servicenow/(test|sync)/?$"), "ServiceNow"),
    (frozenset({"POST"}), re.compile(r"^/api/jira/(test|sync)/?$"), "Jira"),
    (frozenset({"POST"}), re.compile(r"^/api/teams/(test|watch/run)/?$"), "Microsoft Teams"),
    (frozenset({"POST"}), re.compile(r"^/api/scanner-imports/(?!generic/)[^/]+/(test|sync)/?$"), "Scanner API import"),
    (frozenset({"POST"}), re.compile(r"^/api/scans/targeted/?$"), "Targeted Tenable scan"),
    (frozenset({"POST"}), re.compile(r"^/api/exploit-intel/test/[^/]+/?$"), "Threat intel source test"),
    (frozenset({"POST"}), re.compile(r"^/api/intel/(refresh|new-cves|sync-all)/?$"), "Threat intel refresh"),
    (frozenset({"POST"}), re.compile(r"^/api/advisories/sync(/[^/]+)?/?$"), "Vendor advisory sync"),
    (frozenset({"POST"}), re.compile(r"^/api/ai/test/?$"), "AI model test"),
    (frozenset({"POST"}), re.compile(r"^/api/remediation/(send|ingest/run)/?$"), "Email"),
    (frozenset({"POST"}), re.compile(r"^/api/email-templates/[^/]+/send/?$"), "Email"),
    (frozenset({"POST"}), re.compile(r"^/api/tickets/[^/]+/external(/sync)?/?$"), "External ticketing"),
    (frozenset({"POST"}), re.compile(r"^/api/auth/ldap/test/?$"), "Active Directory / LDAP"),
    # External ASM: scans run tools that reach the internet; lookups and connector tests are outside calls.
    (frozenset({"POST"}), re.compile(r"^/api/easm/scan/?$"), "External ASM scan"),
    (frozenset({"POST"}), re.compile(r"^/api/easm/scan/engine-failures/[^/]+/retry/?$"), "External ASM scan"),
    (frozenset({"POST"}), re.compile(r"^/api/easm/host/[^/]+/intel/?$"), "External ASM intel lookup"),
    (frozenset({"POST"}), re.compile(r"^/api/easm/asn/resolve/?$"), "External ASM ASN lookup"),
    (frozenset({"POST"}), re.compile(r"^/api/easm/(notify|nessus)/test/?$"), "External ASM connection test"),
    (frozenset({"POST"}), re.compile(r"^/api/easm/nessus/import-results/?$"), "External ASM Nessus pull"),
    (frozenset({"POST"}), re.compile(r"^/api/easm/connectors/test/[^/]+/?$"), "External ASM connector test"),
]


def blocked_action(method: str, path: str) -> str | None:
    """The feature name when this request needs the outside world and offline mode is on."""
    if not net_guard.offline_mode():
        return None
    method = method.upper()
    for methods, rx, label in _BLOCKED:
        if method in methods and rx.match(path):
            return label
    return None


def refusal(label: str) -> dict:
    return {"detail": f"{label} is switched off: offline mode is on (OFFLINE_MODE). This installation makes no "
                      "outbound calls; refresh the data on a connected machine and import it (docs/offline-vm.md).",
            "code": "offline_mode", "feature": label}


def load_setting(db: Session) -> None:
    """At start: apply the stored admin switch."""
    try:
        from app.models.app_setting import AppSetting

        row = db.get(AppSetting, net_guard.OFFLINE_MODE_KEY)
        net_guard.set_offline_setting(bool(row.value) if row is not None and row.value is not None else False)
    except Exception:  # noqa: BLE001 - never block startup; env OFFLINE_MODE still applies
        logger.exception("Could not load the offline mode setting")
        db.rollback()
    # The per-feed switches (Feeds & external connections) go to the same guard.
    from app.prioritization import intel_feeds

    intel_feeds.load(db)


def status() -> dict:
    """GET /api/system/offline: whether offline mode is on, where from, what is allowed and what is off."""
    out = net_guard.offline_status()
    out["disabled_features"] = sorted({label for _m, _rx, label in _BLOCKED}) if out["offline_mode"] else []
    out["schedulers_paused"] = out["offline_mode"]
    return out
