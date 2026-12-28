"""The Events page's numbers (GET /api/easm/events): filters, counts beside every choice, events per day, one page.

Every number is what the list shows when that choice is picked: a field's counts honour all other filters, not its own.
`evidence` is active (measured by our scan) | passive (reported by a database) | unverified (nothing has checked it yet,
for example a sub-domain that was only found)."""
import re
from datetime import datetime, timedelta

SEVERITIES = ("critical", "high", "medium", "low", "info")
EVIDENCE = ("active", "passive", "unverified")
_RANK = {s: 5 - i for i, s in enumerate(SEVERITIES)}
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
DAYS = 14
_WHEN = ((1, "Last 24 hours"), (7, "Last 7 days"), (30, "Last 30 days"), (90, "Last 90 days"))
_LIMIT = 200          # choices listed per field; the search box of a pick-list finds the rest


def severity(r):
    return r["severity"] if r["severity"] in _RANK else "info"


def subject(r):
    """What the event is about, in a few words: the CVE, else its title."""
    m = _CVE.search(f"{r.get('title') or ''} {r.get('detail') or ''}")
    return m.group(0).upper() if m else " ".join(str(r.get("title") or r.get("kind") or "Event").split())[:120]


def engines(r):
    return sorted({str(t).split("-", 1)[0].lower() for t in (r.get("engines") or []) if t})


FIELDS = {
    "evidence": lambda r: [r["evidence"]],
    "severity": lambda r: [severity(r)],
    "status": lambda r: ["closed" if r["status"] == "closed" else "open"],
    "type": lambda r: [r["event_type"]],
    "source": lambda r: engines(r) or ["none"],
    "asset": lambda r: [r["ip"]] if r.get("ip") else [],
    "port": lambda r: [str(r["port"])] if r.get("port") else ["none"],
    "asn": lambda r: [r["asn"]] if r.get("asn") else ["none"],
    "event": lambda r: [subject(r)],
}


def _wanted(p, key):
    raw = p.get(key) or (p.get("ip") if key == "asset" else "") or ""
    vals = {x.strip() for x in str(raw).split("|") if x.strip()}
    if key in ("severity", "source", "status", "evidence"):
        vals = {x.lower() for x in vals}
    if key == "evidence":
        vals &= set(EVIDENCE)
    if key == "status":
        vals = {"open" if x == "ack" else x for x in vals} & {"open", "closed"}
    return vals


def _int(v, default, lo, hi):
    try:
        return min(hi, max(lo, int(v)))
    except (TypeError, ValueError):
        return default


def query(rows, p, now):
    """rows: server._event_rows(); p: the query parameters; now: aware UTC time. Returns the page's data."""
    want = {k: w for k in FIELDS if (w := _wanted(p, k))}
    q = str(p.get("q") or "").strip().lower()
    if q:
        rows = [r for r in rows if q in " ".join(str(r.get(k) or "") for k in ("title", "detail", "ip", "port", "kind", "asn")).lower()]
    tz = timedelta(minutes=_int(p.get("tz"), 0, -840, 840))     # the reader's clock: a day starts at their midnight
    today = (now + tz).date()
    since = _int(p.get("days"), 0, 0, 3650)
    since = (now - timedelta(days=since)).strftime("%Y-%m-%dT%H:%M:%SZ") if since else ""
    day = str(p.get("day") or "")
    day = day if re.fullmatch(r"\d{4}-\d\d-\d\d", day) else ""

    def local_day(at):
        try:
            return (datetime.strptime(str(at)[:19], "%Y-%m-%dT%H:%M:%S") + tz).date().isoformat()
        except ValueError:
            return ""

    counts = {k: {} for k in FIELDS}
    first = today - timedelta(days=DAYS - 1)
    dates = [(first + timedelta(days=i)).isoformat() for i in range(DAYS)]
    per_day = {d: dict.fromkeys(SEVERITIES, 0) for d in dates}
    edges = [(n, (now - timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%SZ")) for n, _l in _WHEN]
    when = dict.fromkeys((n for n, _l in _WHEN), 0)
    out = []
    for r in rows:
        vals = {k: f(r) for k, f in FIELDS.items()}
        missed = [k for k, w in want.items() if w.isdisjoint(vals[k])]
        d = local_day(r["at"])
        in_time = (not since or (r["at"] or "") >= since) and (not day or d == day)
        if not missed:
            if d in per_day:
                per_day[d][severity(r)] += 1
            for n, edge in edges:
                when[n] += (r["at"] or "") >= edge
        if not in_time or len(missed) > 1:
            continue
        for k in (missed or FIELDS):
            for v in vals[k]:
                counts[k][v] = counts[k].get(v, 0) + 1
        if not missed:
            out.append(r)

    keys = {"severity": lambda r: _RANK[severity(r)], "at": lambda r: r["at"] or "", "asset": lambda r: str(r.get("ip") or ""),
            "port": lambda r: r.get("port") or 0, "type": lambda r: r["event_type"], "event": subject,
            "source": lambda r: ",".join(engines(r)), "status": lambda r: r["status"] or ""}
    sort = p.get("sort") if p.get("sort") in keys else "severity"
    out.sort(key=lambda r: r["at"] or "", reverse=True)          # newest first among equals
    out.sort(key=keys[sort], reverse=p.get("dir") != "asc")
    size = _int(p.get("size"), 50, 1, 200)
    page = min(_int(p.get("page"), 1, 1, 10 ** 6), max(1, -(-len(out) // size)))

    def options(k):
        c = counts[k]
        top = sorted(c, key=lambda v: (v == "none", -c[v], v))[:_LIMIT]
        return [{"value": v, "n": c[v]} for v in top]

    facets = {k: options(k) for k in FIELDS}
    facets["severity"] = [{"value": s, "n": counts["severity"].get(s, 0)} for s in SEVERITIES]
    facets["days"] = [{"value": str(n), "label": label, "n": when[n]} for n, label in _WHEN]
    return {"total": len(out), "page": page, "size": size, "rows": out[(page - 1) * size: page * size], "facets": facets,
            "counts": {s: counts["severity"].get(s, 0) for s in SEVERITIES},
            "evidence": {k: counts["evidence"].get(k, 0) for k in EVIDENCE},
            "status": {k: counts["status"].get(k, 0) for k in ("open", "closed")},
            "daily": {"days": dates, "series": {s: [per_day[d][s] for d in dates] for s in SEVERITIES}}}
