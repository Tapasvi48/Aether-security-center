"""Analyst attendance: each SOC analyst marks their own status (Active, Busy, On break, In meeting, Training, On leave,
Off shift), every change is logged, leave can be planned ahead, and an optional "until" returns them to Active on its
own. The status lives on the Splunk SOC roster (table splunk_analysts, app/splunk_ops.py), so SOC operations, the
Analyst workload page and the SOAR auto-allocation all read the same value; only Active analysts get work.

Who may set what:
  * open console (no sign-in): anyone may set anyone (the page asks which analyst you are).
  * Basic auth / portal admin: may set anyone, plan leave for anyone, link roster entries to sign-in names.
  * portal viewer: read only, except their own status and leave (POST /api/attendance/me), and only when an admin has
    linked their roster entry to their portal user name or email. auth.VIEWER_POST_OK lets that one path through.
  * the read-only VM mirror refuses every write (auth.guard) and never auto-returns anyone (no writes on reads there).

Times are stored in UTC (ISO, ...Z). Days (today's board, the timeline, leave dates, the daily summary) are the SOC's
local days: setting attendance_tz_offset_min (minutes east of UTC; 330 = IST by default, env ATTENDANCE_TZ_OFFSET_MIN).
Auto-return is lazy: it is applied, back-dated to the exact "until", the next time anything reads or writes attendance
or allocates work — no scheduler thread needed."""
import os
import random
import re
import threading
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, HTTPException, Request

from . import db, mirror
from . import splunk_sync as ss
from .exporter import xlsx_response

router = APIRouter()
ISO = "%Y-%m-%dT%H:%M:%SZ"
UTC = timezone.utc
_TICK_LOCK = threading.Lock()

# key -> (label, tone, colour token for the timeline bar). The first four are the original roster values (unchanged
# meaning, so stored rows and the SOAR API keep working); available is shown as "Active".
STATUS_META = {
    "available": ("Active", "good", "bg-good"),
    "busy": ("Busy (incident)", "serious", "bg-serious"),
    "break": ("On break", "warn", "bg-warn"),
    "offline": ("Off shift", "neutral", "bg-border-strong"),
    "meeting": ("In meeting", "info", "bg-accent"),
    "training": ("Training", "violet", "bg-violet"),
    "leave": ("On leave", "neutral", "bg-muted"),
}
STATUSES = tuple(STATUS_META)
ALLOCATABLE = ("available",)
ON_DUTY = ("available", "busy")            # counts as working time / first-last active in the daily summary
ALIASES = {"active": "available", "on_break": "break", "in_meeting": "meeting", "on_leave": "leave", "off_shift": "offline",
           "off": "offline", "incident": "busy", "on_incident": "busy", "lunch": "break"}
DEFAULT_TZ = 330
MAX_UNTIL_DAYS = 120


def norm_status(v):
    s = str(v or "").strip().lower().replace(" ", "_").replace("-", "_")
    s = ALIASES.get(s, s)
    return s if s in STATUS_META else None


def label(s):
    return STATUS_META.get(s, (s or "–",))[0]


def now():
    return datetime.now(UTC)


def iso(d):
    return d.astimezone(UTC).strftime(ISO)


def parse(s):
    """ISO text -> aware UTC datetime (None when empty / invalid). Accepts ...Z, an offset, or naive (taken as UTC)."""
    if not s:
        return None
    if isinstance(s, datetime):
        return s if s.tzinfo else s.replace(tzinfo=UTC)
    t = str(s).strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    try:
        d = datetime.fromisoformat(t)
    except ValueError:
        return None
    return d.astimezone(UTC) if d.tzinfo else d.replace(tzinfo=UTC)


# ------------------------------------------------------------------ schema
@db.schema_once
def ensure(c):
    ss.ensure(c)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS attendance_log (id INTEGER PRIMARY KEY AUTOINCREMENT, analyst_id INTEGER NOT NULL,
        analyst_name TEXT, status TEXT NOT NULL, note TEXT, started_at TEXT NOT NULL, ended_at TEXT, until TEXT,
        set_by TEXT, source TEXT);
    CREATE INDEX IF NOT EXISTS ix_att_an ON attendance_log(analyst_id, started_at);
    CREATE INDEX IF NOT EXISTS ix_att_start ON attendance_log(started_at);
    CREATE INDEX IF NOT EXISTS ix_att_open ON attendance_log(ended_at);
    CREATE TABLE IF NOT EXISTS attendance_leave (id INTEGER PRIMARY KEY AUTOINCREMENT, analyst_id INTEGER NOT NULL,
        from_date TEXT NOT NULL, to_date TEXT NOT NULL, note TEXT, set_by TEXT, created_at TEXT, applied INTEGER DEFAULT 0,
        cancelled INTEGER DEFAULT 0);
    CREATE INDEX IF NOT EXISTS ix_attl_dates ON attendance_leave(from_date, to_date);
    """)
    have = {r[1] for r in c.execute("PRAGMA table_info(splunk_analysts)")}
    for col in ("status_until", "status_by", "login"):
        if col not in have:
            c.execute(f"ALTER TABLE splunk_analysts ADD COLUMN {col} TEXT")


# ------------------------------------------------------------------ settings + local days
def settings(c=None):
    s = db.get_settings(c)
    try:
        off = int(s.get("attendance_tz_offset_min") or os.environ.get("ATTENDANCE_TZ_OFFSET_MIN") or DEFAULT_TZ)
    except ValueError:
        off = DEFAULT_TZ
    off = max(-720, min(840, off))
    exp = s.get("attendance_on_expiry") or "active"
    return {"tz_offset_min": off, "on_expiry": exp if exp in ("active", "overdue") else "active"}


def local_day(d, off):
    return (d + timedelta(minutes=off)).strftime("%Y-%m-%d")


def day_start(day, off):
    """UTC instant of local midnight starting `day` (YYYY-MM-DD)."""
    return datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=UTC) - timedelta(minutes=off)


def _day_ok(v):
    try:
        datetime.strptime(str(v), "%Y-%m-%d")
        return str(v)
    except (TypeError, ValueError):
        return None


def parse_until(data, off, at=None):
    """The optional end of a status from a request: `until` (ISO instant, or HH:MM in the SOC's local time — the next
    such time), `minutes` (from now) or `until_date` (YYYY-MM-DD: through the end of that local day). None = open-ended."""
    at = at or now()
    if data.get("minutes") not in (None, ""):
        try:
            m = int(data["minutes"])
        except (TypeError, ValueError):
            raise HTTPException(400, "minutes must be a whole number")
        if m <= 0:
            raise HTTPException(400, "minutes must be above 0")
        out = at + timedelta(minutes=m)
    elif data.get("until_date"):
        dd = _day_ok(data["until_date"])
        if not dd:
            raise HTTPException(400, "until_date must be YYYY-MM-DD")
        out = day_start(dd, off) + timedelta(days=1)
    elif data.get("until"):
        u = str(data["until"]).strip()
        m = re.fullmatch(r"(\d{1,2}):(\d{2})", u)
        if m:
            hh, mm = int(m.group(1)), int(m.group(2))
            if hh > 23 or mm > 59:
                raise HTTPException(400, "until must be HH:MM")
            base = day_start(local_day(at, off), off) + timedelta(hours=hh, minutes=mm)
            out = base if base > at else base + timedelta(days=1)
        else:
            out = parse(u)
            if not out:
                raise HTTPException(400, "until must be an ISO time, HH:MM, or use minutes / until_date")
    else:
        return None
    if out <= at:
        raise HTTPException(400, "until must be in the future")
    if out - at > timedelta(days=MAX_UNTIL_DAYS):
        raise HTTPException(400, f"until is more than {MAX_UNTIL_DAYS} days away; plan leave instead")
    return out


# ------------------------------------------------------------------ status changes
def set_status(c, aid, status, note="", until=None, set_by="", source="manual", at=None):
    """Record one status change: close the analyst's open log entry at `at`, open a new one, and update the roster."""
    ensure(c)
    st = norm_status(status)
    if not st:
        raise HTTPException(400, f"status must be one of {', '.join(STATUSES)}")
    a = db.one(c, "SELECT id, name FROM splunk_analysts WHERE id=?", (aid,))
    if not a:
        raise HTTPException(404, "No such analyst")
    at = at or now()
    t, u = iso(at), (iso(until) if until else None)
    note = str(note or "").strip()[:300]
    c.execute("UPDATE attendance_log SET ended_at=? WHERE analyst_id=? AND ended_at IS NULL", (t, aid))
    c.execute("""INSERT INTO attendance_log(analyst_id, analyst_name, status, note, started_at, until, set_by, source)
                 VALUES (?,?,?,?,?,?,?,?)""", (aid, a["name"], st, note, t, u, str(set_by or "")[:120], source))
    c.execute("UPDATE splunk_analysts SET status=?, status_note=?, status_at=?, status_until=?, status_by=? WHERE id=?",
              (st, note, t, u, str(set_by or "")[:120], aid))
    return st


def tick(c, at=None):
    """Apply what time has made true: statuses whose "until" passed go back to Active (leave -> Off shift), or stay and
    show as overdue when attendance_on_expiry=overdue; planned leave starts on its first day. Back-dated, so the log
    shows the exact moment. A no-op on the read-only mirror. Returns the number of changes."""
    ensure(c)
    if mirror.is_mirror():
        return 0
    at = at or now()
    cfg = settings(c)
    off, t, n = cfg["tz_offset_min"], iso(at), 0
    with _TICK_LOCK:
        for a in db.rows(c, "SELECT id, status, status_until, status_at FROM splunk_analysts WHERE status_until IS NOT NULL "
                            "AND status_until <> '' AND status_until <= ?", (t,)):
            if a["status"] != "leave" and cfg["on_expiry"] != "active":
                continue
            # claim it first (a conditional write sees the latest commit), so two requests can't both apply it
            if c.execute("UPDATE splunk_analysts SET status_until=NULL WHERE id=? AND status=? AND status_until=?",
                         (a["id"], a["status"], a["status_until"])).rowcount != 1:
                continue
            if a["status"] == "leave":
                set_status(c, a["id"], "offline", "Leave ended", None, "system", "auto-return", parse(a["status_until"]))
            else:
                set_status(c, a["id"], "available", f"Back from {label(a['status']).lower()} (time was up)", None, "system",
                           "auto-return", parse(a["status_until"]))
            n += 1
        today = local_day(at, off)
        for lv in db.rows(c, """SELECT l.*, a.status_at FROM attendance_leave l JOIN splunk_analysts a ON a.id=l.analyst_id
                                WHERE l.cancelled=0 AND l.applied=0 AND l.from_date<=? AND l.to_date>=? ORDER BY l.from_date""",
                          (today, today)):
            if c.execute("UPDATE attendance_leave SET applied=1 WHERE id=? AND applied=0", (lv["id"],)).rowcount != 1:
                continue
            # effective from local midnight of its first day, or from when it was entered (leave added mid-day), never
            # before the analyst's current status began
            start = max(day_start(lv["from_date"], off), parse(lv["created_at"]) or at, parse(lv["status_at"]) or at)
            set_status(c, lv["analyst_id"], "leave", lv["note"] or "Planned leave", day_start(lv["to_date"], off) + timedelta(days=1),
                       lv["set_by"] or "system", "planned-leave", min(start, at))
            n += 1
        # leave planned for days that already ended without being applied (nobody opened the console): mark it done
        # (checked first: a prepared UPDATE counts as a write and would empty the API cache on every read)
        if c.execute("SELECT 1 FROM attendance_leave WHERE applied=0 AND to_date < ? LIMIT 1", (today,)).fetchone():
            c.execute("UPDATE attendance_leave SET applied=1 WHERE applied=0 AND to_date < ?", (today,))
    return n


# ------------------------------------------------------------------ who is asking
def user_of(request):
    return getattr(request.state, "user", None) or {"username": None, "name": None, "role": "admin", "source": "open"}


def is_admin(request):
    return user_of(request).get("role") == "admin"


def actor(request):
    u = user_of(request)
    return u.get("username") or u.get("email") or ("open console" if u.get("source") == "open" else u.get("source") or "")


def linked_analyst(c, user):
    """The roster entry of the signed-in user: login = their portal user name or email, else roster email = their email."""
    keys = {str(v).strip().lower() for v in (user.get("username"), user.get("email")) if v}
    if not keys or user.get("source") == "open":
        return None
    for a in db.rows(c, "SELECT * FROM splunk_analysts ORDER BY active DESC, id"):
        if (a.get("login") or "").strip().lower() in keys:
            return a
    email = str(user.get("email") or "").strip().lower()
    if email:
        for a in db.rows(c, "SELECT * FROM splunk_analysts ORDER BY active DESC, id"):
            if (a.get("email") or "").strip().lower() == email:
                return a
    return None


def _require_admin(request):
    if not is_admin(request):
        raise HTTPException(403, "Only an Aether Security Center admin can do this. Use My status to set your own.")


# ------------------------------------------------------------------ allocation rules (used by splunk_ops)
def owner_load(c):
    from .splunk_ops import _owner_load      # lazy: splunk_ops imports this module
    return _owner_load(c)


def _hm(d, off):
    return (d + timedelta(minutes=off)).strftime("%H:%M") if d else ""


def eligibility(a, load, off=DEFAULT_TZ, at=None):
    """(can be given work now, reason when not). Only Active analysts with spare capacity are allocatable."""
    at = at or now()
    if not a.get("active"):
        return False, "Not active on the roster"
    st = a.get("status") or "offline"
    if st not in ALLOCATABLE:
        until = parse(a.get("status_until"))
        r = label(st)
        if until and st == "leave":
            r += f" through {local_day(until - timedelta(seconds=1), off)}"
        elif until:
            r += f" until {_hm(until, off)}" + (" (overdue)" if until <= at else "")
        return False, r
    mx = a.get("max_load") or 0
    if load >= mx:
        return False, f"At capacity ({load}/{mx})"
    return True, ""


def candidates(c, analyst_id=None):
    """(allocatable analysts least-loaded first, skipped [{id, name, reason}], load map). Applies tick() first."""
    tick(c)
    off = settings(c)["tz_offset_min"]
    load = owner_load(c)
    rows = db.rows(c, "SELECT * FROM splunk_analysts" + (" WHERE id=?" if analyst_id is not None else "") + " ORDER BY name",
                   (analyst_id,) if analyst_id is not None else ())
    ok, skipped = [], []
    for a in rows:
        n = load.get(a["splunk_owner"] or a["name"], 0)
        good, why = eligibility(a, n, off)
        if good:
            ok.append(a)
        else:
            skipped.append({"id": a["id"], "name": a["name"], "status": a["status"], "reason": why})
    ok.sort(key=lambda a: (load.get(a["splunk_owner"] or a["name"], 0), -(a["max_load"] or 0), a["name"]))
    return ok, skipped, load


# ------------------------------------------------------------------ reads
def segments(c, start, end, at=None, analyst_id=None):
    """Log entries overlapping [start, end), clipped to it; an open entry runs to min(now, end)."""
    at = at or now()
    hi = min(end, at)
    if hi <= start:
        return []
    w, prm = ["started_at < ?", "(ended_at IS NULL OR ended_at > ?)"], [iso(hi), iso(start)]
    if analyst_id is not None:
        w.append("analyst_id=?")
        prm.append(analyst_id)
    out = []
    for r in db.rows(c, f"SELECT * FROM attendance_log WHERE {' AND '.join(w)} ORDER BY analyst_id, started_at, id", prm):
        s, e = max(parse(r["started_at"]), start), min(parse(r["ended_at"]) or hi, hi)
        if e > s:
            out.append({**r, "from": iso(s), "to": iso(e), "secs": int((e - s).total_seconds()), "open": r["ended_at"] is None})
    return out


def summarize(segs, off, days):
    """Per analyst per local day: first/last on duty (Active or Busy), seconds per status, working = Active + Busy.
    `segs` are clipped segments (dicts with analyst_id, analyst_name, status, from, to); split at local midnights."""
    acc = {}
    for s in segs:
        a, b = parse(s["from"]), parse(s["to"])
        while a < b:
            day = local_day(a, off)
            if day not in days:
                a = day_start(day, off) + timedelta(days=1)
                continue
            cut = min(b, day_start(day, off) + timedelta(days=1))
            k = (s["analyst_id"], day)
            r = acc.setdefault(k, {"analyst_id": s["analyst_id"], "analyst": s.get("analyst_name"), "day": day,
                                   "first_active": None, "last_active": None, **{f"{st}_s": 0 for st in STATUSES}})
            r[f"{s['status']}_s"] = r.get(f"{s['status']}_s", 0) + int((cut - a).total_seconds())
            if s["status"] in ON_DUTY:
                r["first_active"] = min(filter(None, [r["first_active"], iso(a)]))
                r["last_active"] = max(filter(None, [r["last_active"], iso(cut)]))
            a = cut
    out = []
    for r in acc.values():
        r["working_s"] = sum(r[f"{st}_s"] for st in ON_DUTY)
        r["active_s"] = r["available_s"]
        r["on_leave"] = r["leave_s"] > 0
        out.append(r)
    out.sort(key=lambda r: (r["day"], r["analyst"] or ""), reverse=False)
    return out


def _day_list(d_from, d_to, cap=92):
    a, b = datetime.strptime(d_from, "%Y-%m-%d"), datetime.strptime(d_to, "%Y-%m-%d")
    if b < a:
        a, b = b, a
    out = []
    while a <= b and len(out) < cap:
        out.append(a.strftime("%Y-%m-%d"))
        a += timedelta(days=1)
    return out


def _range(p, off, default_days=7):
    today = local_day(now(), off)
    d_to = _day_ok(p.get("to")) or today
    d_from = _day_ok(p.get("from")) or (datetime.strptime(d_to, "%Y-%m-%d") - timedelta(days=default_days - 1)).strftime("%Y-%m-%d")
    if d_from > d_to:
        d_from, d_to = d_to, d_from
    return d_from, d_to


def _ids(p, key="analyst_id"):
    out = []
    for v in db.multi(p, key):
        try:
            out.append(int(v))
        except (TypeError, ValueError):
            raise HTTPException(400, f"{key} must be a number")
    return out


def _status_meta():
    return [{"key": k, "label": v[0], "tone": v[1], "bar": v[2], "allocatable": k in ALLOCATABLE} for k, v in STATUS_META.items()]


@router.get("/api/attendance/board")
def board(request: Request):
    """Everything the attendance page's top half needs: who I am, counts, and a card per analyst with today's bars."""
    user = user_of(request)
    with db.get_conn() as c:
        ensure(c)
        tick(c)
        cfg = settings(c)
        off, at = cfg["tz_offset_min"], now()
        today = local_day(at, off)
        start = day_start(today, off)
        load = owner_load(c)
        rows = db.rows(c, "SELECT * FROM splunk_analysts ORDER BY active DESC, name")
        segs = segments(c, start, start + timedelta(days=1), at)
        leave = db.rows(c, """SELECT * FROM attendance_leave WHERE cancelled=0 AND to_date >= ? ORDER BY from_date""", (today,))
        me = linked_analyst(c, user)
    by_a, lv_by = {}, {}
    for s in segs:
        by_a.setdefault(s["analyst_id"], []).append({"status": s["status"], "from": s["from"], "to": s["to"], "note": s["note"],
                                                    "open": s["open"]})
    for lv in leave:
        lv_by.setdefault(lv["analyst_id"], []).append(lv)
    counts = {k: 0 for k in STATUSES}
    cards, overdue, allocatable = [], 0, 0
    for a in rows:
        n = load.get(a["splunk_owner"] or a["name"], 0)
        good, why = eligibility(a, n, off, at)
        until = parse(a.get("status_until"))
        is_over = bool(until and until <= at)
        if a["active"]:
            counts[a["status"] if a["status"] in counts else "offline"] += 1
            overdue += is_over
            allocatable += good
        cards.append({"id": a["id"], "name": a["name"], "email": a["email"], "shift": a["shift"], "login": a.get("login") or "",
                      "active": bool(a["active"]), "status": a["status"], "label": label(a["status"]),
                      "tone": STATUS_META.get(a["status"], ("", "neutral"))[1], "note": a["status_note"] or "",
                      "since": a["status_at"], "until": a.get("status_until"), "overdue": is_over, "set_by": a.get("status_by") or "",
                      "open_load": n, "max_load": a["max_load"], "allocatable": good, "reason": why,
                      "today": by_a.get(a["id"], []), "leave": lv_by.get(a["id"], [])[:3], "me": bool(me and me["id"] == a["id"])})
    active_n = sum(1 for a in rows if a["active"])
    return {"day": today, "day_start": iso(start), "day_end": iso(start + timedelta(days=1)), "now": iso(at), "settings": cfg,
            "statuses": _status_meta(), "counts": {**counts, "total": active_n, "overdue": overdue, "allocatable": allocatable},
            "analysts": cards, "read_only": mirror.is_mirror(),
            "me": {"username": user.get("username"), "name": user.get("name"), "email": user.get("email"), "role": user.get("role"),
                   "source": user.get("source"), "analyst_id": me["id"] if me else None, "analyst_name": me["name"] if me else None,
                   "can_admin": user.get("role") == "admin" and not mirror.is_mirror(),
                   "can_self": bool(me) and not mirror.is_mirror(),
                   "choose": user.get("source") == "open"}}


@router.get("/api/attendance/timeline")
def timeline(request: Request):
    """One local day's status bars per analyst (default today)."""
    p = dict(request.query_params)
    with db.get_conn() as c:
        ensure(c)
        tick(c)
        off = settings(c)["tz_offset_min"]
        day = _day_ok(p.get("day")) or local_day(now(), off)
        start = day_start(day, off)
        segs = segments(c, start, start + timedelta(days=1))
        names = {a["id"]: a["name"] for a in db.rows(c, "SELECT id, name FROM splunk_analysts")}
    out = {}
    for s in segs:
        out.setdefault(s["analyst_id"], {"analyst_id": s["analyst_id"], "name": names.get(s["analyst_id"], s["analyst_name"]),
                                         "segments": []})["segments"].append(
            {"status": s["status"], "from": s["from"], "to": s["to"], "note": s["note"], "open": s["open"]})
    return {"day": day, "day_start": iso(start), "day_end": iso(start + timedelta(days=1)),
            "rows": sorted(out.values(), key=lambda r: r["name"] or "")}


def _history_where(p, off):
    d_from, d_to = _range(p, off)
    w = ["started_at < ?", "(ended_at IS NULL OR ended_at > ?)"]
    prm = [iso(day_start(d_to, off) + timedelta(days=1)), iso(day_start(d_from, off))]
    ids = _ids(p)
    if ids:
        s, v = db.in_clause("analyst_id", ids)
        w.append(s)
        prm += v
    sts = [norm_status(x) for x in db.multi(p, "status")]
    if any(x is None for x in sts):
        raise HTTPException(400, f"status must be one of {', '.join(STATUSES)}")
    if sts:
        s, v = db.in_clause("status", sts)
        w.append(s)
        prm += v
    return " AND ".join(w), prm, d_from, d_to


def _hist_row(r, at):
    s, e = parse(r["started_at"]), parse(r["ended_at"]) or at
    return {**r, "label": label(r["status"]), "duration_s": max(0, int((e - s).total_seconds())), "open": r["ended_at"] is None}


@router.get("/api/attendance/history")
def history(request: Request):
    p = dict(request.query_params)
    with db.get_conn() as c:
        ensure(c)
        tick(c)
        off = settings(c)["tz_offset_min"]
        where, prm, d_from, d_to = _history_where(p, off)
        page, size = db.page_args(p)
        total = c.execute(f"SELECT COUNT(*) FROM attendance_log WHERE {where}", prm).fetchone()[0]
        rows = db.rows(c, f"SELECT * FROM attendance_log WHERE {where} ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?",
                       prm + [size, (page - 1) * size])
    at = now()
    return {"total": total, "rows": [_hist_row(r, at) for r in rows], "from": d_from, "to": d_to}


def _summary(c, p):
    off = settings(c)["tz_offset_min"]
    d_from, d_to = _range(p, off)
    days = _day_list(d_from, d_to)
    start, end = day_start(days[0], off), day_start(days[-1], off) + timedelta(days=1)
    ids = set(_ids(p))
    segs = [s for s in segments(c, start, end) if not ids or s["analyst_id"] in ids]
    names = {a["id"]: a["name"] for a in db.rows(c, "SELECT id, name FROM splunk_analysts")}
    for s in segs:
        s["analyst_name"] = names.get(s["analyst_id"], s["analyst_name"])
    return summarize(segs, off, set(days)), days[0], days[-1]


@router.get("/api/attendance/summary")
def summary(request: Request):
    p = dict(request.query_params)
    with db.get_conn() as c:
        ensure(c)
        tick(c)
        rows, d_from, d_to = _summary(c, p)
    return {"rows": sorted(rows, key=lambda r: (r["day"], r["analyst"] or ""), reverse=True), "from": d_from, "to": d_to}


@router.get("/api/attendance/leave")
def leave_list(request: Request):
    p = dict(request.query_params)
    with db.get_conn() as c:
        ensure(c)
        tick(c)
        off = settings(c)["tz_offset_min"]
        today = local_day(now(), off)
        w = "l.cancelled=0" + ("" if p.get("all") == "1" else " AND l.to_date >= ?")
        rows = db.rows(c, f"""SELECT l.*, a.name analyst FROM attendance_leave l LEFT JOIN splunk_analysts a ON a.id=l.analyst_id
                              WHERE {w} ORDER BY l.from_date, a.name LIMIT 500""", () if p.get("all") == "1" else (today,))
    for r in rows:
        r["current"] = r["from_date"] <= today <= r["to_date"]
    return {"rows": rows, "today": today}


HIST_EXPORT = [("analyst_name", "Analyst"), ("label", "Status"), ("note", "Note"), ("started_at", "From (UTC)"),
               ("ended_at", "To (UTC)"), ("until", "Planned until (UTC)"), ("duration_min", "Minutes"), ("set_by", "Set by"),
               ("source", "How")]
SUM_EXPORT = [("day", "Day"), ("analyst", "Analyst"), ("first_active", "First active (UTC)"), ("last_active", "Last active (UTC)"),
              ("working_h", "Working hours (Active + Busy)"), ("active_h", "Active hours"), ("busy_h", "Busy hours"),
              ("break_h", "Break hours"), ("meeting_h", "Meeting hours"), ("training_h", "Training hours"), ("on_leave", "On leave")]


@router.get("/api/attendance/export")
def export(request: Request):
    p = dict(request.query_params)
    with db.get_conn() as c:
        ensure(c)
        tick(c)
        off = settings(c)["tz_offset_min"]
        where, prm, d_from, d_to = _history_where(p, off)
        hist = db.rows(c, f"SELECT * FROM attendance_log WHERE {where} ORDER BY started_at DESC, id DESC LIMIT 200000", prm)
        summ, _, _ = _summary(c, p)
    at = now()
    hrows = []
    for r in hist:
        h = _hist_row(r, at)
        h["duration_min"] = round(h["duration_s"] / 60, 1)
        hrows.append(h)
    h1 = lambda s: round(s / 3600, 2)  # noqa: E731
    srows = [{**r, "working_h": h1(r["working_s"]), "active_h": h1(r["available_s"]), "busy_h": h1(r["busy_s"]),
              "break_h": h1(r["break_s"]), "meeting_h": h1(r["meeting_s"]), "training_h": h1(r["training_s"]),
              "on_leave": "yes" if r["on_leave"] else ""} for r in summ]
    return xlsx_response([(f"History {d_from} to {d_to}", HIST_EXPORT, hrows), ("Daily summary", SUM_EXPORT, srows)],
                         "analyst_attendance")


# ------------------------------------------------------------------ writes
def _apply_status(c, aid, data, who, source):
    off = settings(c)["tz_offset_min"]
    st = norm_status(data.get("status"))
    if not st:
        raise HTTPException(400, f"status must be one of {', '.join(STATUSES)}")
    until = parse_until(data, off)
    return set_status(c, aid, st, data.get("note") or data.get("status_note") or "", until, who, source)


def _add_leave(c, aid, data, who):
    f, t = _day_ok(data.get("from") or data.get("from_date")), _day_ok(data.get("to") or data.get("to_date") or data.get("from"))
    if not f or not t:
        raise HTTPException(400, "Leave needs from and to dates (YYYY-MM-DD)")
    if t < f:
        raise HTTPException(400, "Leave ends before it starts")
    if (datetime.strptime(t, "%Y-%m-%d") - datetime.strptime(f, "%Y-%m-%d")).days > 365:
        raise HTTPException(400, "Leave longer than a year")
    off = settings(c)["tz_offset_min"]
    if t < local_day(now(), off):
        raise HTTPException(400, "That leave is already over")
    if not c.execute("SELECT 1 FROM splunk_analysts WHERE id=?", (aid,)).fetchone():
        raise HTTPException(404, "No such analyst")
    if c.execute("SELECT 1 FROM attendance_leave WHERE analyst_id=? AND cancelled=0 AND from_date<=? AND to_date>=?",
                 (aid, t, f)).fetchone():
        raise HTTPException(409, "This leave overlaps leave already planned")
    cur = c.execute("""INSERT INTO attendance_leave(analyst_id, from_date, to_date, note, set_by, created_at) VALUES (?,?,?,?,?,?)""",
                    (aid, f, t, str(data.get("note") or "").strip()[:300], who, iso(now())))
    tick(c)                                     # leave starting today applies now
    return cur.lastrowid


def _cancel_leave(c, lid, aid=None):
    lv = db.one(c, "SELECT * FROM attendance_leave WHERE id=? AND cancelled=0", (lid,))
    if not lv or (aid is not None and lv["analyst_id"] != aid):
        raise HTTPException(404, "No such planned leave")
    c.execute("UPDATE attendance_leave SET cancelled=1 WHERE id=?", (lid,))
    off = settings(c)["tz_offset_min"]
    a = db.one(c, "SELECT status, status_until FROM splunk_analysts WHERE id=?", (lv["analyst_id"],))
    if lv["applied"] and a and a["status"] == "leave" and a["status_until"] == iso(day_start(lv["to_date"], off) + timedelta(days=1)):
        set_status(c, lv["analyst_id"], "offline", "Leave cancelled", None, "system", "leave-cancelled")


@router.post("/api/attendance/me")
def my_status(request: Request, data: dict = Body(...)):
    """The signed-in analyst's own status or leave. Body: {status, note, until | minutes | until_date} or
    {leave: {from, to, note}} or {cancel_leave: id}. Allowed for viewers too (only for their own linked roster entry)."""
    user = user_of(request)
    with db.get_conn() as c:
        ensure(c)
        tick(c)
        me = linked_analyst(c, user)
        if not me:
            if user.get("source") == "open":
                raise HTTPException(400, "No sign-in on this console: pick the analyst on the board and set their status there.")
            raise HTTPException(403, "Your sign-in is not linked to anyone on the analyst roster. Ask an admin to link your "
                                     "portal user name or email to your roster entry.")
        who = actor(request)
        if data.get("leave"):
            _add_leave(c, me["id"], data["leave"] if isinstance(data["leave"], dict) else {}, who)
        elif data.get("cancel_leave"):
            try:
                _cancel_leave(c, int(data["cancel_leave"]), me["id"])
            except (TypeError, ValueError):
                raise HTTPException(400, "cancel_leave must be a leave id")
        else:
            _apply_status(c, me["id"], data, who, "self")
    return board(request)


@router.put("/api/attendance/analysts/{aid}/status")
def analyst_status(aid: int, request: Request, data: dict = Body(...)):
    """Set any analyst's status (admin; in an open console anyone). Body: {status, note, until | minutes | until_date}."""
    _require_admin(request)
    with db.get_conn() as c:
        ensure(c)
        tick(c)
        a = db.one(c, "SELECT id FROM splunk_analysts WHERE id=?", (aid,))
        if not a:
            raise HTTPException(404, "No such analyst")
        me = linked_analyst(c, user_of(request))
        _apply_status(c, aid, data, actor(request), "self" if me and me["id"] == aid else "admin")
    return board(request)


@router.post("/api/attendance/leave")
def leave_add(request: Request, data: dict = Body(...)):
    _require_admin(request)
    try:
        aid = int(data.get("analyst_id"))
    except (TypeError, ValueError):
        raise HTTPException(400, "analyst_id is required")
    with db.get_conn() as c:
        ensure(c)
        tick(c)
        lid = _add_leave(c, aid, data, actor(request))
    return {"ok": True, "id": lid}


@router.delete("/api/attendance/leave/{lid}")
def leave_cancel(lid: int, request: Request):
    _require_admin(request)
    with db.get_conn() as c:
        ensure(c)
        _cancel_leave(c, lid)
    return {"ok": True}


@router.put("/api/attendance/analysts/{aid}/login")
def analyst_login(aid: int, request: Request, data: dict = Body(...)):
    """Link a roster entry to a sign-in: the portal user name or email the analyst signs in with (empty = unlink)."""
    _require_admin(request)
    login = str(data.get("login") or "").strip()[:200]
    with db.get_conn() as c:
        ensure(c)
        if not c.execute("SELECT 1 FROM splunk_analysts WHERE id=?", (aid,)).fetchone():
            raise HTTPException(404, "No such analyst")
        if login and c.execute("SELECT 1 FROM splunk_analysts WHERE LOWER(login)=LOWER(?) AND id<>?", (login, aid)).fetchone():
            raise HTTPException(409, "Another roster entry is already linked to this sign-in")
        c.execute("UPDATE splunk_analysts SET login=? WHERE id=?", (login, aid))
    return {"ok": True, "login": login}


@router.get("/api/attendance/settings")
def get_settings():
    with db.get_conn() as c:
        ensure(c)
        return settings(c)


@router.put("/api/attendance/settings")
def put_settings(request: Request, data: dict = Body(...)):
    _require_admin(request)
    vals = {}
    if "tz_offset_min" in data:
        try:
            vals["attendance_tz_offset_min"] = str(max(-720, min(840, int(data["tz_offset_min"]))))
        except (TypeError, ValueError):
            raise HTTPException(400, "tz_offset_min must be minutes east of UTC (IST = 330)")
    if "on_expiry" in data:
        if data["on_expiry"] not in ("active", "overdue"):
            raise HTTPException(400, "on_expiry must be active or overdue")
        vals["attendance_on_expiry"] = data["on_expiry"]
    with db.get_conn() as c:
        for k, v in vals.items():
            c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (k, v))
        return settings(c)


# ------------------------------------------------------------------ sample data
DEMO_EXTRA = [("Rahul Verma", "rahul.verma@example.com", "Day (IST)", 5), ("Aisha Khan", "aisha.khan@example.com", "Day (IST)", 4),
              ("Kenji Watanabe", "kenji.watanabe@example.com", "APAC", 5)]
# name -> (hours since today's shift began, final status, minutes in it so far, minutes until it ends or None, note)
DEMO_NOW = {"Priya Sharma": (5.5, "available", 25, None, ""),
            "Arjun Mehta": (4.0, "busy", 40, None, "INC-24117 ransomware triage on PAY-APP-07"),
            "Wei Chen": (6.0, "meeting", 20, 35, "Weekly detection review"),
            "Sofia Alvarez": (3.0, "break", 5, 10, "Tea break"),
            "Daniel Okoro": (10.5, "offline", 90, None, "Shift ended"),
            "Rahul Verma": (2.5, "available", 50, None, ""),
            "Aisha Khan": (3.5, "training", 30, 120, "Splunk ES threat-hunting course"),
            "Kenji Watanabe": (None, "leave", None, None, "Family function")}
_PIECES = [("available", (50, 110), ""), ("break", (10, 15), "Tea break"), ("available", (40, 90), ""),
           ("meeting", (30, 45), "Shift handover / stand-up"), ("busy", (25, 70), "Incident triage"), ("available", (30, 80), ""),
           ("break", (30, 40), "Lunch"), ("available", (40, 100), ""), ("busy", (20, 50), "Phishing escalation"),
           ("available", (60, 120), "")]


def seed_demo(c):
    """~8 analysts with a day and a half of realistic status history, a few live statuses with an "until", and planned
    leave. Deterministic shape (fixed seed); times are relative to now so the board always looks alive."""
    ensure(c)
    if c.execute("SELECT 1 FROM attendance_log LIMIT 1").fetchone():
        return
    t0 = now().replace(second=0, microsecond=0)
    c.executemany("""INSERT OR IGNORE INTO splunk_analysts(name, email, shift, status, status_note, max_load, active, splunk_owner, created_at, status_at)
                     VALUES (?,?,?,?,?,?,?,?,?,?)""", [(n, e, sh, "offline", "", ml, 1, n, iso(t0), iso(t0)) for n, e, sh, ml in DEMO_EXTRA])
    c.execute("UPDATE splunk_analysts SET login=email WHERE COALESCE(login,'')=''")
    off = settings(c)["tz_offset_min"]
    rng = random.Random(11)
    log = []          # (aid, name, status, note, start, end, until, set_by, source)

    def run(aid, name, start, end, who):
        """Fill [start, end) with a working shift's pattern."""
        t, i = start, 0
        while t < end:
            st, (lo, hi), note = _PIECES[i % len(_PIECES)]
            mins = rng.randint(lo, hi)
            e = min(end, t + timedelta(minutes=mins))
            if st == "busy":
                note = f"{note} INC-{rng.randint(23800, 24100)}"
            until = e if st in ("break", "meeting") and e < end else None
            log.append((aid, name, st, note, t, e, until, who, "self"))
            t, i = e, i + 1

    for a in db.rows(c, "SELECT * FROM splunk_analysts ORDER BY id"):
        cfg = DEMO_NOW.get(a["name"])
        if not cfg:
            continue
        ago, st, cur, left, note = cfg
        who = a["email"] or a["name"]
        if st == "leave":
            y0 = t0 - timedelta(hours=30)
            y1 = y0 + timedelta(hours=9)
            run(a["id"], a["name"], y0, y1, who)
            mid = max(day_start(local_day(t0, off), off), y1)
            log.append((a["id"], a["name"], "offline", "Shift ended", y1, mid, None, who, "self"))
            to_day = local_day(t0 + timedelta(days=1), off)
            c.execute("INSERT INTO attendance_leave(analyst_id, from_date, to_date, note, set_by, created_at, applied) VALUES (?,?,?,?,?,?,1)",
                      (a["id"], local_day(t0, off), to_day, note, who, iso(t0 - timedelta(days=6))))
            log.append((a["id"], a["name"], "leave", note, mid, None, day_start(to_day, off) + timedelta(days=1), who, "planned-leave"))
            continue
        s_today = t0 - timedelta(hours=ago)
        y0, y1 = s_today - timedelta(hours=24), s_today - timedelta(hours=15)
        run(a["id"], a["name"], y0, y1, who)
        log.append((a["id"], a["name"], "offline", "Shift ended", y1, s_today, None, who, "self"))
        cur_start = t0 - timedelta(minutes=cur)
        run(a["id"], a["name"], s_today, cur_start, who)
        log.append((a["id"], a["name"], st, note, cur_start, None, t0 + timedelta(minutes=left) if left else None, who, "self"))
    # entries that follow a timed break / meeting were the automatic return to Active
    prev = {}
    rows = []
    for aid, name, st, note, s, e, u, who, src in log:
        p = prev.get(aid)
        if p and p[6] and st == "available" and p[5] == s and p[6] <= s:
            who, src, note = "system", "auto-return", f"Back from {label(p[2]).lower()} (time was up)"
        prev[aid] = (aid, name, st, note, s, e, u)
        rows.append((aid, name, st, note, iso(s), iso(e) if e else None, iso(u) if u else None, who, src))
    c.executemany("""INSERT INTO attendance_log(analyst_id, analyst_name, status, note, started_at, ended_at, until, set_by, source)
                     VALUES (?,?,?,?,?,?,?,?,?)""", rows)
    for aid, name, st, note, s, e, u, who, src in rows:
        if e is None:
            c.execute("UPDATE splunk_analysts SET status=?, status_note=?, status_at=?, status_until=?, status_by=? WHERE id=?",
                      (st, note, s, u, who, aid))
    # leave planned ahead
    ids = {a["name"]: a["id"] for a in db.rows(c, "SELECT id, name FROM splunk_analysts")}
    plan = [("Aisha Khan", 5, 6, "Annual leave"), ("Priya Sharma", 9, 9, "Personal day"), ("Wei Chen", 14, 18, "Lunar New Year trip")]
    for name, a_, b_, note in plan:
        if name in ids:
            c.execute("INSERT INTO attendance_leave(analyst_id, from_date, to_date, note, set_by, created_at) VALUES (?,?,?,?,?,?)",
                      (ids[name], local_day(t0 + timedelta(days=a_), off), local_day(t0 + timedelta(days=b_), off), note,
                       "admin", iso(t0 - timedelta(days=2))))
