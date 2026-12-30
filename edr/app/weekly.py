"""Weekly summary report: fleet health, EDR coverage trend, the top coverage gaps per LOB and the vulnerability trend for
one week (the 7 days ending on `end`, default today, UTC), compared with the week before.

  GET /api/reports/weekly          JSON for the page (/weekly-report/)
  GET /api/reports/weekly/export   the same as an Excel workbook (Summary, Fleet daily, Coverage by LOB, Coverage trend,
                                   Top gaps, Vulnerability trend)
  GET /api/reports/weekly/html     a self-contained printable HTML page (inline CSS and SVG, no external resource), for
                                   "Print / Save as PDF" in the browser or attaching to a mail

Sources: daily_stats (one fleet snapshot per day, written by every CrowdStrike sync), msp_daily (one coverage /
vulnerability snapshot per LOB and MSP per day, written by the posture refresh), the live inventory match
(inventory_current), the coverage gap queue (app/gapqueue.py), VA findings (first discovered / fixed dates) and
Spotlight. Read only."""
from datetime import datetime, timedelta, timezone
from html import escape

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import db, gapqueue
from .exporter import xlsx_response

router = APIRouter()


def _day(s):
    return datetime.strptime(s, "%Y-%m-%d")


def _fmt(d):
    return d.strftime("%Y-%m-%d")


def period(end=None):
    if end:
        try:
            e = _day(end.strip()[:10])
        except ValueError:
            raise HTTPException(400, "end must be a date (YYYY-MM-DD)")
    else:
        e = _day(datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    s = e - timedelta(days=6)
    return {"start": _fmt(s), "end": _fmt(e), "prev_start": _fmt(s - timedelta(days=7)), "prev_end": _fmt(s - timedelta(days=1)),
            "trend_start": _fmt(e - timedelta(days=55))}


def _pct(a, b):
    return round(100.0 * a / b, 1) if b else None


def _delta(a, b):
    if a is None or b is None:
        return None
    return round(a - b, 1)


def _on_or_before(rows, day, key="day"):
    """The newest row whose day is on or before `day` (daily snapshots can skip days)."""
    best = None
    for r in rows:
        if r[key] <= day and (best is None or r[key] > best[key]):
            best = r
    return best


def fleet(c, p):
    days = db.rows(c, "SELECT day, total, online, offline, stale_online, new_hosts, removed, hidden FROM daily_stats WHERE day BETWEEN ? AND ? ORDER BY day",
                   (p["trend_start"], p["end"]))
    live = db.one(c, """SELECT COALESCE(SUM(console_state='active' AND is_primary=1),0) total,
        COALESCE(SUM(console_state='active' AND is_primary=1 AND online_state='online'),0) online,
        COALESCE(SUM(console_state='active' AND is_primary=1 AND online_state='offline'),0) offline,
        COALESCE(SUM(console_state='active' AND is_primary=1 AND LOWER(COALESCE(rfm,''))='yes'),0) rfm,
        COALESCE(SUM(console_state='active' AND is_primary=1 AND containment_status='contained'),0) contained FROM hosts""")
    nxt = _fmt(_day(p["end"]) + timedelta(days=1))
    new_w = c.execute("SELECT COUNT(*) FROM hosts WHERE first_seen >= ? AND first_seen < ?", (p["start"], nxt)).fetchone()[0]
    new_p = c.execute("SELECT COUNT(*) FROM hosts WHERE first_seen >= ? AND first_seen < ?", (p["prev_start"], p["start"])).fetchone()[0]
    rem_w = c.execute("SELECT COUNT(*) FROM hosts WHERE removed_at >= ? AND removed_at < ?", (p["start"], nxt)).fetchone()[0]
    rem_p = c.execute("SELECT COUNT(*) FROM hosts WHERE removed_at >= ? AND removed_at < ?", (p["prev_start"], p["start"])).fetchone()[0]
    # offline now, last seen during the week (= went offline this week and has not come back)
    off_w = c.execute("""SELECT COUNT(*) FROM hosts WHERE console_state='active' AND is_primary=1 AND online_state='offline'
                         AND last_seen >= ? AND last_seen < ?""", (p["start"], nxt)).fetchone()[0]
    end_row, prev_row = _on_or_before(days, p["end"]), _on_or_before(days, p["prev_end"])
    cur = {"total": live["total"], "online": live["online"], "offline": live["offline"]}
    if end_row and p["end"] < datetime.now(timezone.utc).strftime("%Y-%m-%d"):   # a past week: its own snapshot, not today's
        cur = {k: end_row[k] for k in ("total", "online", "offline")}
    prev = {k: prev_row[k] for k in ("total", "online", "offline")} if prev_row else None
    online_pct = _pct(cur["online"], cur["total"])
    return {"total": cur["total"], "online": cur["online"], "offline": cur["offline"], "online_pct": online_pct,
            "rfm": live["rfm"], "contained": live["contained"],
            "total_delta": _delta(cur["total"], prev and prev["total"]),
            "online_pct_delta": _delta(online_pct, prev and _pct(prev["online"], prev["total"])),
            "new_installs": new_w, "new_installs_prev": new_p, "removed": rem_w, "removed_prev": rem_p, "went_offline": off_w,
            "daily": days}


def coverage(c, p):
    """Coverage per day (all LOBs, from msp_daily), per LOB now vs a week ago, and the weekly points of the trend."""
    daily = db.rows(c, """SELECT day, SUM(applicable) applicable, SUM(installed) installed, SUM(online) online, SUM(pending) pending,
                          SUM(crit) crit, SUM(high) high, SUM(crit_high_no_edr) crit_high_no_edr FROM msp_daily
                          WHERE day BETWEEN ? AND ? GROUP BY day ORDER BY day""", (p["trend_start"], p["end"]))
    for d in daily:
        d["coverage"] = _pct(d["installed"] or 0, d["applicable"] or 0)
    weeks = []
    e = _day(p["end"])
    for i in range(7, -1, -1):
        we = _fmt(e - timedelta(days=7 * i))
        r = _on_or_before(daily, we)
        if r and (not weeks or weeks[-1]["day"] != r["day"]):
            weeks.append({"week_ending": we, **r})
    lobs = db.rows(c, """SELECT l.id lob_id, l.name lob, COUNT(ic.item_key) nodes, COALESCE(SUM(ic.applicable=1),0) applicable,
                         COALESCE(SUM(ic.applicable=1 AND ic.edr_state IN ('Online','Offline')),0) installed,
                         COALESCE(SUM(ic.applicable=1 AND ic.edr_state='Online'),0) online,
                         COALESCE(SUM(ic.applicable=1 AND ic.edr_state='Not Installed'),0) not_installed
                         FROM lobs l LEFT JOIN inventory_current ic ON ic.lob_id=l.id GROUP BY l.id ORDER BY l.name""")
    before = {r["lob_id"]: r for r in db.rows(c, """SELECT lob_id, SUM(applicable) applicable, SUM(installed) installed FROM msp_daily
                                                     WHERE day=(SELECT MAX(day) FROM msp_daily WHERE day <= ?) GROUP BY lob_id""", (p["prev_end"],))}
    tot_a = tot_i = 0
    for r in lobs:
        r["coverage"] = _pct(r["installed"], r["applicable"])
        b = before.get(r["lob_id"])
        r["coverage_prev"] = _pct(b["installed"] or 0, b["applicable"] or 0) if b else None
        r["coverage_delta"] = _delta(r["coverage"], r["coverage_prev"])
        tot_a += r["applicable"]
        tot_i += r["installed"]
    prev = _on_or_before(daily, p["prev_end"])
    now = _pct(tot_i, tot_a)
    return {"coverage": now, "applicable": tot_a, "installed": tot_i, "pending": tot_a - tot_i,
            "coverage_prev": prev and prev["coverage"], "coverage_delta": _delta(now, prev and prev["coverage"]),
            "by_lob": lobs, "daily": daily, "weekly": weeks}


def vulns(c, p, cov_daily):
    nxt = _fmt(_day(p["end"]) + timedelta(days=1))
    sev = "UPPER(severity) IN ('CRITICAL','HIGH')"
    open_now = db.one(c, f"""SELECT COALESCE(SUM(UPPER(severity)='CRITICAL'),0) crit, COALESCE(SUM(UPPER(severity)='HIGH'),0) high,
                             COUNT(DISTINCT CASE WHEN {sev} THEN ip END) hosts FROM vuln_findings WHERE status='open' AND exception_ref IS NULL""")
    new_w = db.one(c, f"""SELECT COALESCE(SUM(UPPER(severity)='CRITICAL'),0) crit, COALESCE(SUM(UPPER(severity)='HIGH'),0) high FROM vuln_findings
                          WHERE {sev} AND first_discovered >= ? AND first_discovered < ?""", (p["start"], nxt))
    fixed_w = db.one(c, f"""SELECT COALESCE(SUM(UPPER(severity)='CRITICAL'),0) crit, COALESCE(SUM(UPPER(severity)='HIGH'),0) high FROM vuln_findings
                            WHERE {sev} AND status='fixed' AND fixed_at >= ? AND fixed_at < ?""", (p["start"], nxt))
    spot = db.one(c, """SELECT COUNT(*) n, COALESCE(SUM(UPPER(severity)='CRITICAL'),0) crit, COALESCE(SUM(UPPER(severity)='HIGH'),0) high,
                        COALESCE(SUM(COALESCE(kev,0)),0) kev FROM spotlight_vulns WHERE LOWER(COALESCE(status,'open')) NOT IN ('closed','resolved','fixed')""")
    prev = _on_or_before(cov_daily, p["prev_end"])
    end = _on_or_before(cov_daily, p["end"])
    return {"open_crit": open_now["crit"], "open_high": open_now["high"], "hosts_crit_high": open_now["hosts"],
            "new_crit": new_w["crit"], "new_high": new_w["high"], "fixed_crit": fixed_w["crit"], "fixed_high": fixed_w["high"],
            "crit_delta": _delta(end and end["crit"], prev and prev["crit"]), "high_delta": _delta(end and end["high"], prev and prev["high"]),
            "crit_high_no_edr": end and end["crit_high_no_edr"],
            "spotlight_open": spot["n"], "spotlight_crit": spot["crit"], "spotlight_high": spot["high"], "spotlight_kev": spot["kev"],
            "daily": [{"day": d["day"], "crit": d["crit"], "high": d["high"]} for d in cov_daily]}


def gaps(c, top=5):
    rows = gapqueue.all_rows(c, include_fixed=True)
    s = gapqueue.counts(rows)
    tops = gapqueue.top_per_lob(rows, top)
    lobs = gapqueue.by_lob(rows)
    for x in lobs:
        x["top"] = [{k: r.get(k) for k in ("ip", "node_name", "msp", "kind_label", "status_label", "owner", "exposed", "crit", "high", "cs_last_seen")}
                    for r in tops.get(x["lob"] or "", [])]
    return {**s, "by_lob": lobs}


def build(end=None):
    p = period(end)
    with db.get_conn() as c:
        f = fleet(c, p)
        cov = coverage(c, p)
        v = vulns(c, p, cov["daily"])
        g = gaps(c)
    return {"period": p, "generated_at": db.now_iso(), "fleet": f, "coverage": cov, "vulns": v, "gaps": g,
            "highlights": highlights(f, cov, v, g)}


def highlights(f, cov, v, g):
    out = []
    if cov["coverage"] is not None:
        d = cov["coverage_delta"]
        out.append(f"EDR coverage {cov['coverage']}%" + (f" ({'+' if d > 0 else ''}{d} pp on the week before)" if d is not None else "")
                   + f"; {cov['pending']:,} applicable assets still without a sensor.")
    if f["total"]:
        out.append(f"{f['total']:,} agents in the console, {f['online_pct']}% online; {f['new_installs']:,} new installs and "
                   f"{f['removed']:,} removed this week.")
    out.append(f"{g['active']:,} open coverage gaps ({g['by_kind']['no_sensor']:,} no sensor, {g['by_kind']['stale']:,} stale, "
               f"{g['by_kind']['rfm']:,} reduced functionality); {g['exposed']:,} of them internet exposed.")
    if g["expired_exceptions"]:
        out.append(f"{g['expired_exceptions']:,} gap exceptions have expired and are open again.")
    out.append(f"{v['open_crit']:,} critical and {v['open_high']:,} high VA findings open; this week {v['new_crit'] + v['new_high']:,} new, "
               f"{v['fixed_crit'] + v['fixed_high']:,} fixed.")
    worst = [x for x in cov["by_lob"] if x["coverage"] is not None and x["applicable"]]
    if worst:
        w = min(worst, key=lambda x: x["coverage"])
        out.append(f"Lowest coverage: {w['lob']} at {w['coverage']}% ({w['applicable'] - w['installed']:,} pending).")
    return out


@router.get("/api/reports/weekly")
def weekly(end: str = ""):
    return build(end or None)


@router.get("/api/reports/weekly/export")
def weekly_export(end: str = ""):
    r = build(end or None)
    p, f, cov, v, g = r["period"], r["fleet"], r["coverage"], r["vulns"], r["gaps"]
    summary = [{"k": k, "v": val} for k, val in [
        ("Week", f"{p['start']} to {p['end']}"), ("Generated (UTC)", r["generated_at"]),
        ("Agents in console", f["total"]), ("Online %", f["online_pct"]), ("Online % change (pp)", f["online_pct_delta"]),
        ("Offline", f["offline"]), ("Reduced functionality", f["rfm"]), ("New installs (week)", f["new_installs"]),
        ("New installs (week before)", f["new_installs_prev"]), ("Removed from console (week)", f["removed"]),
        ("EDR coverage %", cov["coverage"]), ("Coverage change (pp)", cov["coverage_delta"]), ("Applicable assets", cov["applicable"]),
        ("Pending install", cov["pending"]), ("Open coverage gaps", g["active"]), ("  no sensor", g["by_kind"]["no_sensor"]),
        ("  stale sensor", g["by_kind"]["stale"]), ("  reduced functionality", g["by_kind"]["rfm"]), ("  internet exposed", g["exposed"]),
        ("Gap exceptions expired", g["expired_exceptions"]), ("Open critical (VA)", v["open_crit"]), ("Open high (VA)", v["open_high"]),
        ("New critical / high this week", v["new_crit"] + v["new_high"]), ("Fixed critical / high this week", v["fixed_crit"] + v["fixed_high"]),
        ("Spotlight open", v["spotlight_open"]), ("Spotlight CISA KEV", v["spotlight_kev"])]] + \
        [{"k": "Highlight", "v": h} for h in r["highlights"]]
    top = [{"lob": x["lob"], **t} for x in g["by_lob"] for t in x["top"]]
    for t in top:
        t["exposed"] = "Yes" if t.get("exposed") else "No"
    return xlsx_response([
        ("Summary", [("k", "Measure"), ("v", "Value")], summary),
        ("Fleet daily", [("day", "Day"), ("total", "Agents"), ("online", "Online"), ("offline", "Offline"), ("stale_online", "Stale Online"),
                         ("new_hosts", "New"), ("removed", "Removed")], f["daily"]),
        ("Coverage by LOB", [("lob", "LOB"), ("nodes", "Nodes"), ("applicable", "Applicable"), ("installed", "Installed"), ("online", "Online"),
                             ("not_installed", "Not Installed"), ("coverage", "Coverage %"), ("coverage_prev", "Week Before %"),
                             ("coverage_delta", "Change (pp)")], cov["by_lob"]),
        ("Coverage trend", [("week_ending", "Week Ending"), ("day", "Snapshot Day"), ("applicable", "Applicable"), ("installed", "Installed"),
                            ("coverage", "Coverage %"), ("pending", "Pending")], cov["weekly"]),
        ("Gaps by LOB", [("lob", "LOB"), ("active", "Active"), ("no_sensor", "No Sensor"), ("stale", "Stale"), ("rfm", "Reduced Functionality"),
                         ("exposed", "Internet Exposed"), ("open", "Open"), ("acknowledged", "Acknowledged"), ("exception", "Exception"),
                         ("fixed", "Fixed")], g["by_lob"]),
        ("Top gaps", [("lob", "LOB"), ("ip", "IP"), ("node_name", "Node"), ("msp", "MSP"), ("kind_label", "Gap"), ("status_label", "Status"),
                      ("owner", "Owner"), ("exposed", "Internet Exposed"), ("crit", "Critical"), ("high", "High"), ("cs_last_seen", "Sensor Last Seen")], top),
        ("Vulnerability trend", [("day", "Day"), ("crit", "Open Critical"), ("high", "Open High")], v["daily"]),
    ], f"weekly_report_{p['end']}")


# ------------------------------------------------------------------ printable HTML
def _n(v, suffix=""):
    if v is None:
        return "–"
    return (f"{v:,}" if isinstance(v, int) else f"{v}") + suffix


def _d(v, unit="", good_up=True):
    if v is None or v == 0:
        return '<span class="flat">±0' + unit + "</span>" if v == 0 else ""
    good = (v > 0) == good_up
    return f'<span class="{"up" if good else "down"}">{"+" if v > 0 else ""}{v}{unit}</span>'


def _spark(points, key, w=520, h=110, color="#2563eb", label=""):
    vals = [(pt.get(key) if pt.get(key) is not None else None) for pt in points]
    vals = [x for x in vals if x is not None]
    if len(vals) < 2:
        return '<div class="muted">Not enough history yet (one point is recorded per day).</div>'
    lo, hi = min(vals), max(vals)
    rng = (hi - lo) or 1
    step = w / (len(vals) - 1)
    pts = " ".join(f"{i * step:.1f},{h - 8 - (x - lo) / rng * (h - 16):.1f}" for i, x in enumerate(vals))
    return (f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" aria-label="{escape(label)}">'
            f'<polyline fill="none" stroke="{color}" stroke-width="2" points="{pts}"/>'
            f'<text x="0" y="12" class="axis">{_n(hi)}</text><text x="0" y="{h - 1}" class="axis">{_n(lo)}</text></svg>')


def _table(cols, rows, empty="None"):
    if not rows:
        return f'<p class="muted">{escape(empty)}</p>'
    head = "".join(f"<th>{escape(lbl)}</th>" for _, lbl in cols)
    body = "".join("<tr>" + "".join(f"<td>{escape(_n(r.get(k)) if not isinstance(r.get(k), str) else r.get(k))}</td>" for k, _ in cols) + "</tr>"
                   for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


CSS = """
*{box-sizing:border-box}body{font:13px/1.45 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;color:#1d2530;margin:0;background:#f4f6fa}
main{max-width:980px;margin:24px auto;background:#fff;border:1px solid #dfe4ec;border-radius:12px;padding:28px 34px}
h1{font-size:22px;margin:0}h2{font-size:15px;margin:26px 0 8px;padding-bottom:4px;border-bottom:1px solid #e6eaf0}
.sub{color:#5b6777;margin:4px 0 0}.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:16px}
.kpi{border:1px solid #e1e6ee;border-radius:10px;padding:10px 12px}.kpi b{display:block;font-size:20px;margin-top:2px}
.kpi span.l{color:#5b6777;font-size:11.5px;text-transform:uppercase;letter-spacing:.03em}
.up{color:#15803d;font-weight:600;margin-left:6px;font-size:12px}.down{color:#b91c1c;font-weight:600;margin-left:6px;font-size:12px}
.flat{color:#5b6777;margin-left:6px;font-size:12px}
ul.hl{margin:10px 0 0;padding-left:18px}ul.hl li{margin:3px 0}
table{width:100%;border-collapse:collapse;font-size:12px;margin-top:4px}th{text-align:left;background:#f1f4f8;color:#3c4756;font-weight:600}
th,td{padding:5px 8px;border-bottom:1px solid #edf0f4;vertical-align:top}.muted{color:#6b7684}.axis{font-size:10px;fill:#8a94a3}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px}.lob{margin-top:12px}.lob h3{font-size:13px;margin:0 0 4px}
.foot{margin-top:28px;color:#8a94a3;font-size:11px}
@media print{body{background:#fff}main{border:0;margin:0;max-width:none;padding:0}.noprint{display:none}h2{break-after:avoid}table,.lob{break-inside:avoid}}
"""


def render_html(r):
    p, f, cov, v, g = r["period"], r["fleet"], r["coverage"], r["vulns"], r["gaps"]
    kpi = lambda label, val, delta="": f'<div class="kpi"><span class="l">{escape(label)}</span><b>{val}{delta}</b></div>'  # noqa: E731
    kpis = "".join([
        kpi("EDR coverage", _n(cov["coverage"], "%"), _d(cov["coverage_delta"], " pp")),
        kpi("Agents online", _n(f["online_pct"], "%"), _d(f["online_pct_delta"], " pp")),
        kpi("Open coverage gaps", _n(g["active"])),
        kpi("Open critical (VA)", _n(v["open_crit"]), _d(v["crit_delta"], "", good_up=False)),
        kpi("Agents in console", _n(f["total"]), _d(f["total_delta"])),
        kpi("New installs", _n(f["new_installs"]), f' <span class="flat">prev {_n(f["new_installs_prev"])}</span>'),
        kpi("Internet-exposed gaps", _n(g["exposed"])),
        kpi("Spotlight CISA KEV", _n(v["spotlight_kev"])),
    ])
    lob_cov = _table([("lob", "LOB"), ("applicable", "Applicable"), ("installed", "Installed"), ("not_installed", "No sensor"),
                      ("coverage", "Coverage %"), ("coverage_delta", "Change pp")], cov["by_lob"], "No LOB inventory yet")
    gap_lobs = _table([("lob", "LOB"), ("active", "Active"), ("no_sensor", "No sensor"), ("stale", "Stale"), ("rfm", "RFM"),
                       ("exposed", "Exposed"), ("acknowledged", "Ack."), ("exception", "Exception")], g["by_lob"], "No coverage gaps")
    tops = ""
    for x in g["by_lob"]:
        if not x["top"]:
            continue
        rows = [{**t, "exposed": "Yes" if t.get("exposed") else "No"} for t in x["top"]]
        tops += (f'<div class="lob"><h3>{escape(x["lob"] or "")} — {x["active"]:,} active</h3>'
                 + _table([("ip", "IP"), ("node_name", "Node"), ("kind_label", "Gap"), ("owner", "Owner"), ("status_label", "Status"),
                           ("exposed", "Exposed"), ("crit", "Crit"), ("high", "High")], rows) + "</div>")
    hl = "".join(f"<li>{escape(h)}</li>" for h in r["highlights"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Weekly security summary {escape(p['start'])} to {escape(p['end'])}</title><style>{CSS}</style></head><body><main>
<div class="noprint" style="float:right"><button onclick="window.print()">Print / Save as PDF</button></div>
<h1>Weekly security summary</h1>
<p class="sub">Aether Security Center · week {escape(p['start'])} to {escape(p['end'])} (UTC) · compared with {escape(p['prev_start'])} to {escape(p['prev_end'])}</p>
<div class="kpis">{kpis}</div>
<h2>Highlights</h2><ul class="hl">{hl}</ul>
<h2>Fleet health</h2>
<p>{_n(f['total'])} agents in the console: {_n(f['online'])} online, {_n(f['offline'])} offline, {_n(f['rfm'])} in reduced functionality mode,
{_n(f['contained'])} contained. This week {_n(f['new_installs'])} new installs, {_n(f['removed'])} removed from the console,
{_n(f['went_offline'])} went offline.</p>
<div class="grid2"><div><b>Agents online (daily, 8 weeks)</b>{_spark(f['daily'], 'online', label='Agents online')}</div>
<div><b>Agents offline (daily, 8 weeks)</b>{_spark(f['daily'], 'offline', color='#b45309', label='Agents offline')}</div></div>
<h2>EDR coverage</h2>
<div class="grid2"><div><b>Coverage % (daily, 8 weeks)</b>{_spark(cov['daily'], 'coverage', color='#15803d', label='Coverage percent')}</div>
<div><b>Pending install (daily, 8 weeks)</b>{_spark(cov['daily'], 'pending', color='#b45309', label='Pending install')}</div></div>
{lob_cov}
<h2>Coverage gaps by LOB</h2>
<p>{_n(g['active'])} active gaps: {_n(g['by_kind']['no_sensor'])} with no sensor, {_n(g['by_kind']['stale'])} with a stale sensor,
{_n(g['by_kind']['rfm'])} in reduced functionality. {_n(g['by_status']['acknowledged'])} acknowledged, {_n(g['by_status']['exception'])} under an
exception ({_n(g['expired_exceptions'])} expired, {_n(g['expiring_7d'])} expiring within 7 days).</p>
{gap_lobs}
<h2>Top gaps per LOB</h2>{tops or '<p class="muted">No coverage gaps.</p>'}
<h2>Vulnerabilities</h2>
<p>Open VA findings: {_n(v['open_crit'])} critical and {_n(v['open_high'])} high on {_n(v['hosts_crit_high'])} hosts
({_n(v['crit_high_no_edr'])} critical / high hosts without EDR). This week {_n(v['new_crit'])} critical and {_n(v['new_high'])} high were
found and {_n(v['fixed_crit'])} critical and {_n(v['fixed_high'])} high fixed. Spotlight: {_n(v['spotlight_open'])} open
({_n(v['spotlight_crit'])} critical, {_n(v['spotlight_kev'])} on CISA KEV).</p>
<div class="grid2"><div><b>Open critical (daily, 8 weeks)</b>{_spark(v['daily'], 'crit', color='#b91c1c', label='Open critical')}</div>
<div><b>Open high (daily, 8 weeks)</b>{_spark(v['daily'], 'high', color='#c2410c', label='Open high')}</div></div>
<p class="foot">Generated {escape(r['generated_at'])} from the console's own data (CrowdStrike syncs, LOB inventories, VA scans, Spotlight).</p>
</main></body></html>"""


@router.get("/api/reports/weekly/html")
def weekly_html(request: Request, end: str = ""):
    return HTMLResponse(render_html(build(end or None)), headers={"Cache-Control": "no-store"})
