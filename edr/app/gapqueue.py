"""Coverage gap work queue: every inventory asset that should run an EDR sensor but does not run a healthy one, as a list
of work items with an owner and a status.

A gap is computed live from the LOB inventories joined to CrowdStrike (inventory_current, rebuilt after every sync and
upload), for assets where EDR is applicable (Live and feasible):
  no_sensor   no agent at all for the asset (edr_state "Not Installed")
  stale       an agent exists but has stopped reporting: inactive past the stale window, removed from the console
              (inactivity auto-removal / deleted) or hidden
  rfm         the agent runs in reduced functionality mode (Falcon RFM = Yes)

What the queue keeps (gap_status, one row per LOB + inventory key, never secrets): the owner (default: the asset's MSP,
else the LOB owner, else the LOB name), the status and its history (gap_log):
  open          new or reopened work
  acknowledged  the owner knows and is working on it
  exception     accepted for now, with a justification and an expiry date; once the date has passed it counts as open
                again ("exception expired")
  fixed         set by hand when the owner says it is done ("awaiting verification"); if the next CrowdStrike sync after
                the mark still shows the gap, it is open again ("reopened")
An asset whose gap has gone (sensor online again, or no longer in scope) is listed as fixed (verified) automatically.

Writes are admin-only (the access middleware refuses a viewer and the VM mirror; the routes check the role again).
Both tables travel to the VM in the laptop's snapshot like every other table.
"""
from datetime import datetime, timedelta, timezone
import re

from fastapi import APIRouter, Body, HTTPException, Request

from . import db
from .exporter import xlsx_response
from .params import int_param

router = APIRouter()

KINDS = {"no_sensor": "No EDR sensor", "stale": "Stale sensor", "rfm": "Reduced functionality"}
KIND_WEIGHT = {"no_sensor": 30, "stale": 20, "rfm": 10}
STATUSES = ("open", "acknowledged", "exception", "fixed")
STATUS_LABEL = {"open": "Open", "acknowledged": "Acknowledged", "exception": "Exception", "fixed": "Fixed"}
STALE_ACTUAL = ("Inactive", "Removed", "Hidden")
MAX_BULK = 50_000


@db.schema_once
def ensure(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS gap_status (
        gap_key TEXT PRIMARY KEY,          -- "<lob_id>|<inventory item key>"
        lob_id INTEGER, item_key TEXT,
        ip TEXT, node_name TEXT, lob TEXT, msp TEXT, kind TEXT,   -- as when last written (so a fixed gap still shows)
        status TEXT NOT NULL DEFAULT 'open',
        owner TEXT, note TEXT, exception_until TEXT,
        created_at TEXT, updated_at TEXT, updated_by TEXT
    );
    CREATE INDEX IF NOT EXISTS ix_gapst_status ON gap_status(status);
    CREATE TABLE IF NOT EXISTS gap_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, gap_key TEXT, at TEXT, action TEXT, detail TEXT, author TEXT
    );
    CREATE INDEX IF NOT EXISTS ix_gaplog_key ON gap_log(gap_key, at);
    """)


def _today():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def gap_key(lob_id, item_key):
    return f"{lob_id}|{item_key}"


def _kind(r):
    if r["edr_state"] == "Not Installed":
        return "no_sensor"
    if (r["edr_actual"] or "") in STALE_ACTUAL:
        return "stale"
    return "rfm"


def live_gaps(c, lob_ids=None):
    """Current gaps from the inventory, worst first not applied here (see effective rows)."""
    where, params = "", []
    if lob_ids:
        where = f" AND ic.lob_id IN ({','.join('?' * len(lob_ids))})"
        params = list(lob_ids)
    rows = db.rows(c, f"""
        SELECT ic.lob_id, l.name lob, l.owner lob_owner, ic.item_key, ic.msp, ic.msp_id, ic.ip, ic.node_name, ic.node_type,
               COALESCE(ic.os_resolved, ic.os) os, ic.edr_state, ic.edr_actual, ic.matched_aid aid, ic.cs_hostname, ic.cs_last_seen,
               ic.cs_agent_version, h.rfm, COALESCE(r.exposed, 0) exposed, COALESCE(r.crit, 0) crit, COALESCE(r.high, 0) high
        FROM inventory_current ic JOIN lobs l ON l.id = ic.lob_id
        LEFT JOIN hosts h ON h.aid = ic.matched_aid
        LEFT JOIN asset_registry r ON r.ip = ic.ip
        WHERE ic.applicable = 1 AND (ic.edr_state = 'Not Installed' OR COALESCE(ic.edr_actual, '') IN ('Inactive', 'Removed', 'Hidden')
              OR (ic.edr_state IN ('Online', 'Offline') AND LOWER(COALESCE(h.rfm, '')) = 'yes')){where}""", params)
    for r in rows:
        r["kind"] = _kind(r)
        r["gap_key"] = gap_key(r["lob_id"], r["item_key"])
    return rows


def last_sync(c):
    """When CrowdStrike data last arrived (the newest successful sync): a "fixed" mark made before it is checked by it."""
    r = c.execute("SELECT MAX(finished_at) FROM sync_runs WHERE status='ok'").fetchone()
    return r[0] if r else None


def _effective(r, st, today, synced=None):
    """Merge a live gap row with its stored status -> the row the queue shows."""
    st = st or {}
    status = st.get("status") or "open"
    expired = reopened = False
    until = st.get("exception_until")
    if status == "exception" and until and until < today:
        status, expired = "open", True
    elif status == "fixed" and synced and (st.get("updated_at") or "") < synced:
        status, reopened = "open", True       # marked fixed, but a sync since then still shows the gap
    owner = st.get("owner") or r.get("msp") or r.get("lob_owner") or r.get("lob") or ""
    prio = KIND_WEIGHT.get(r["kind"], 0) + (50 if r.get("exposed") else 0) + 10 * min(int(r.get("crit") or 0), 5) \
        + 3 * min(int(r.get("high") or 0), 5)
    return {**r, "status": status, "status_label": STATUS_LABEL[status], "kind_label": KINDS.get(r["kind"], r["kind"]),
            "owner": owner, "owner_set": bool(st.get("owner")), "note": st.get("note") or "", "exception_until": until if st.get("status") == "exception" else None,
            "exception_expired": expired, "reopened": reopened, "updated_at": st.get("updated_at"), "updated_by": st.get("updated_by"),
            "tracked_since": st.get("created_at"), "priority": prio, "verified_fixed": False}


def _fixed_rows(c, stored, live_keys, lob_ids=None):
    """Tracked gaps that are gone from the data: fixed (verified)."""
    out = []
    keys = [k for k in stored if k not in live_keys]
    if not keys:
        return out
    cur = {}
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        for r in db.rows(c, f"""SELECT ic.lob_id || '|' || ic.item_key k, ic.edr_state, ic.applicable, ic.coverage_status FROM inventory_current ic
                                WHERE ic.lob_id || '|' || ic.item_key IN ({','.join('?' * len(chunk))})""", chunk):
            cur[r["k"]] = r
    for k in keys:
        st = stored[k]
        if lob_ids and st.get("lob_id") not in lob_ids:
            continue
        now = cur.get(k)
        why = ("removed from the inventory" if not now else f"EDR {now['edr_state']}" if now["applicable"] == 1
               else f"no longer in scope ({now['coverage_status'] or 'not applicable'})")
        out.append({"gap_key": k, "lob_id": st.get("lob_id"), "lob": st.get("lob"), "item_key": st.get("item_key"), "ip": st.get("ip"),
                    "node_name": st.get("node_name"), "msp": st.get("msp"), "kind": st.get("kind"), "kind_label": KINDS.get(st.get("kind"), st.get("kind") or ""),
                    "status": "fixed", "status_label": "Fixed", "verified_fixed": True, "fixed_reason": why, "owner": st.get("owner") or st.get("msp") or st.get("lob") or "",
                    "owner_set": bool(st.get("owner")), "note": st.get("note") or "", "exception_until": None, "exception_expired": False, "reopened": False,
                    "updated_at": st.get("updated_at"), "updated_by": st.get("updated_by"), "tracked_since": st.get("created_at"), "priority": -1,
                    "exposed": 0, "crit": 0, "high": 0})
    return out


def _stored(c):
    ensure(c)
    return {r["gap_key"]: r for r in db.rows(c, "SELECT * FROM gap_status")}


def all_rows(c, lob_ids=None, include_fixed=True):
    today = _today()
    stored = _stored(c)
    live = live_gaps(c, lob_ids)
    synced = last_sync(c)
    rows = [_effective(r, stored.get(r["gap_key"]), today, synced) for r in live]
    if include_fixed:
        rows += _fixed_rows(c, stored, {r["gap_key"] for r in live}, set(lob_ids) if lob_ids else None)
    return rows


def _lob_ids(p):
    v = str(p.get("lob") or "").strip()
    if not v:
        return None
    try:
        return [int(x) for x in v.split("|") if x.strip()]
    except ValueError:
        raise HTTPException(400, "'lob' must be LOB ids separated by |")


def filtered(c, p, rows=None):
    """The queue rows matching the request's filters, sorted (rows: all_rows(...) already computed for the same LOBs)."""
    status = str(p.get("status") or "active").strip()
    if rows is None:
        rows = all_rows(c, _lob_ids(p), include_fixed=status in ("fixed", "all"))
    elif status not in ("fixed", "all"):
        rows = [r for r in rows if not r.get("verified_fixed")]
    kind = [k for k in str(p.get("kind") or "").split("|") if k]
    if kind:
        rows = [r for r in rows if r["kind"] in kind]
    if status == "active":
        rows = [r for r in rows if r["status"] != "fixed"]
    elif status == "expired":
        rows = [r for r in rows if r["exception_expired"]]
    elif status == "reopened":
        rows = [r for r in rows if r["reopened"]]
    elif status != "all":
        wanted = [s for s in status.split("|") if s]
        bad = [s for s in wanted if s not in STATUSES]
        if bad:
            raise HTTPException(400, f"Unknown status {bad[0]!r}")
        rows = [r for r in rows if r["status"] in wanted]
    msp = str(p.get("msp") or "").strip().lower()
    if msp:
        rows = [r for r in rows if (r.get("msp") or "").lower() == msp]
    owner = str(p.get("owner") or "").strip().lower()
    if owner:
        rows = [r for r in rows if owner in (r.get("owner") or "").lower()]
    if str(p.get("exposed") or "") == "1":
        rows = [r for r in rows if r.get("exposed")]
    q = str(p.get("q") or "").strip().lower()
    if q:
        rows = [r for r in rows if q in " ".join(str(r.get(k) or "") for k in ("ip", "node_name", "item_key", "msp", "lob", "owner", "note", "cs_hostname")).lower()]
    sort = str(p.get("sort") or "priority")
    desc = str(p.get("dir") or ("asc" if sort in ("ip", "node_name", "lob", "owner", "exception_until") else "desc")) != "asc"
    if sort not in ("priority", "ip", "node_name", "lob", "owner", "kind", "status", "cs_last_seen", "updated_at", "exception_until", "crit"):
        sort = "priority"
    def sk(r):
        v = r.get(sort)
        return v.lower() if isinstance(v, str) else v
    have = sorted((r for r in rows if r.get(sort) is not None), key=sk, reverse=desc)
    rows = have + [r for r in rows if r.get(sort) is None]
    return rows


def counts(rows, today=None):
    today = today or _today()
    soon = (datetime.strptime(today, "%Y-%m-%d") + timedelta(days=7)).strftime("%Y-%m-%d")
    active = [r for r in rows if r["status"] != "fixed"]
    by_status = {s: 0 for s in STATUSES}
    for r in rows:
        by_status[r["status"]] += 1
    return {"active": len(active), "by_kind": {k: sum(1 for r in active if r["kind"] == k) for k in KINDS},
            "by_status": by_status, "exposed": sum(1 for r in active if r.get("exposed")),
            "expired_exceptions": sum(1 for r in active if r["exception_expired"]), "reopened": sum(1 for r in active if r["reopened"]),
            "expiring_7d": sum(1 for r in active if r["status"] == "exception" and r["exception_until"] and r["exception_until"] <= soon),
            "unassigned": sum(1 for r in active if not r["owner_set"])}


def by_lob(rows):
    out = {}
    for r in rows:
        x = out.setdefault(r.get("lob_id"), {"lob_id": r.get("lob_id"), "lob": r.get("lob"), "active": 0, "no_sensor": 0, "stale": 0, "rfm": 0,
                                              "open": 0, "acknowledged": 0, "exception": 0, "fixed": 0, "exposed": 0})
        x[r["status"]] += 1
        if r["status"] != "fixed":
            x["active"] += 1
            if r["kind"] in KINDS:
                x[r["kind"]] += 1
            x["exposed"] += 1 if r.get("exposed") else 0
    return sorted(out.values(), key=lambda x: (-x["active"], x["lob"] or ""))


@router.get("/api/gaps")
def gaps_list(request: Request):
    p = dict(request.query_params)
    page, size = db.page_args(p, 50, 1000)
    with db.get_conn() as c:
        everything = all_rows(c, _lob_ids(p), include_fixed=True)
        summary = counts(everything)
        rows = filtered(c, p, everything)
    return {"rows": rows[(page - 1) * size: page * size], "total": len(rows), "summary": summary}


@router.get("/api/gaps/summary")
def gaps_summary(request: Request):
    """Counts for the overview and the queue's header: by kind, by status, per LOB; fixed in the last 7 days."""
    p = dict(request.query_params)
    with db.get_conn() as c:
        rows = all_rows(c, _lob_ids(p), include_fixed=True)
        week = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fixed_7d = c.execute("SELECT COUNT(DISTINCT gap_key) FROM gap_log WHERE action='status' AND detail LIKE '%→ fixed%' AND at >= ?",
                             (week,)).fetchone()[0]
    s = counts(rows)
    s["fixed_verified"] = sum(1 for r in rows if r.get("verified_fixed"))
    s["marked_fixed_7d"] = fixed_7d
    s["by_lob"] = by_lob(rows)
    return s


EXPORT_COLS = [("lob", "LOB"), ("msp", "MSP"), ("ip", "IP"), ("node_name", "Node Name"), ("node_type", "Node Type"), ("os", "OS"),
               ("kind_label", "Gap"), ("edr_actual", "EDR Detail"), ("cs_hostname", "CrowdStrike Hostname"), ("cs_last_seen", "Sensor Last Seen"),
               ("cs_agent_version", "Sensor Version"), ("exposed_text", "Internet Exposed"), ("crit", "Open Critical"), ("high", "Open High"),
               ("priority", "Priority"), ("status_label", "Status"), ("flag", "Flag"), ("owner", "Owner"), ("exception_until", "Exception Until"),
               ("note", "Note / Justification"), ("updated_by", "Updated By"), ("updated_at", "Updated At"), ("tracked_since", "Tracked Since")]


@router.get("/api/gaps/export")
def gaps_export(request: Request):
    p = dict(request.query_params)
    with db.get_conn() as c:
        everything = all_rows(c, _lob_ids(p), include_fixed=True)
        lobs = by_lob(everything)
        rows = filtered(c, p, everything)
    for r in rows:
        r["exposed_text"] = "Yes" if r.get("exposed") else "No"
        r["flag"] = ("Exception expired" if r["exception_expired"] else "Reopened (marked fixed, gap still present)" if r["reopened"]
                     else f"Verified: {r.get('fixed_reason')}" if r.get("verified_fixed") else "")
    lob_cols = [("lob", "LOB"), ("active", "Active Gaps"), ("no_sensor", "No Sensor"), ("stale", "Stale Sensor"), ("rfm", "Reduced Functionality"),
                ("exposed", "Internet Exposed"), ("open", "Open"), ("acknowledged", "Acknowledged"), ("exception", "Exception"), ("fixed", "Fixed")]
    return xlsx_response([("Gap queue", EXPORT_COLS, rows), ("By LOB", lob_cols, lobs)], "coverage_gap_queue")


def _author(request):
    u = getattr(getattr(request, "state", None), "user", None) or {}
    return ((u.get("name") or u.get("username") or "admin").strip())[:60]


def _admin(request):
    from . import auth  # late import: auth imports mirror, which is fine, but keep this module light
    if auth.current_role(request) != "admin":
        raise HTTPException(403, "Only an admin can change the gap queue")


_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@router.put("/api/gaps/status")
def gaps_set(data: dict = Body(...), request: Request = None):
    """Set the status and / or owner of gaps: {keys: [...]} or {filter: {...same as the list...}}, status, owner, note,
    exception_until (YYYY-MM-DD, required with status=exception, with a note as the justification)."""
    _admin(request)
    status = data.get("status")
    if status is not None and status not in STATUSES:
        raise HTTPException(400, f"status must be one of {', '.join(STATUSES)}")
    until = (data.get("exception_until") or "").strip() or None
    note = (data.get("note") or "").strip()[:1000] if data.get("note") is not None else None
    if status == "exception":
        if not until or not _DATE.match(until):
            raise HTTPException(400, "An exception needs an expiry date (YYYY-MM-DD)")
        try:
            datetime.strptime(until, "%Y-%m-%d")
        except ValueError:
            raise HTTPException(400, "The expiry date is not a real date")
        if until < _today():
            raise HTTPException(400, "The expiry date is in the past")
        if not note:
            raise HTTPException(400, "An exception needs a justification (note)")
    owner = (data.get("owner") or "").strip()[:120] if "owner" in data else None
    if status is None and owner is None and note is None:
        raise HTTPException(400, "Nothing to change: give a status, an owner or a note")
    author, now = _author(request), db.now_iso()
    with db.get_conn() as c:
        ensure(c)
        if data.get("filter") is not None:
            rows = filtered(c, dict(data.get("filter") or {}))
        else:
            keys = [str(k) for k in (data.get("keys") or []) if str(k).strip()]
            if not keys:
                raise HTTPException(400, "No gaps selected")
            want = set(keys)
            rows = [r for r in all_rows(c, include_fixed=True) if r["gap_key"] in want]
            if not rows:
                raise HTTPException(404, "None of the selected gaps is in the queue")
        if len(rows) > MAX_BULK:
            raise HTTPException(400, f"Too many gaps at once ({len(rows)}); narrow the filter to at most {MAX_BULK}")
        stored = {r["gap_key"]: r for r in db.rows(c, "SELECT * FROM gap_status")}
        changed = 0
        for r in rows:
            k, old = r["gap_key"], stored.get(r["gap_key"]) or {}
            new_status = status or old.get("status") or "open"
            new_owner = owner if owner is not None else old.get("owner")
            new_note = note if note is not None else old.get("note")
            new_until = until if new_status == "exception" else None
            c.execute("""INSERT INTO gap_status(gap_key, lob_id, item_key, ip, node_name, lob, msp, kind, status, owner, note, exception_until,
                         created_at, updated_at, updated_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(gap_key) DO UPDATE SET ip=excluded.ip, node_name=excluded.node_name, lob=excluded.lob, msp=excluded.msp,
                         kind=excluded.kind, status=excluded.status, owner=excluded.owner, note=excluded.note,
                         exception_until=excluded.exception_until, updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
                      (k, r.get("lob_id"), r.get("item_key"), r.get("ip"), r.get("node_name"), r.get("lob"), r.get("msp"), r.get("kind"),
                       new_status, new_owner, new_note, new_until, old.get("created_at") or now, now, author))
            if status is not None and (status != (old.get("status") or "open") or r["status"] != status or until != old.get("exception_until")):
                c.execute("INSERT INTO gap_log(gap_key, at, action, detail, author) VALUES (?,?,?,?,?)",
                          (k, now, "status", f"{r['status']} → {status}" + (f" until {until}" if status == "exception" else "")
                           + (f" · {note[:200]}" if note else ""), author))
            if owner is not None and owner != (old.get("owner") or ""):
                c.execute("INSERT INTO gap_log(gap_key, at, action, detail, author) VALUES (?,?,?,?,?)",
                          (k, now, "owner", f"{old.get('owner') or r.get('owner') or '–'} → {owner or '(default)'}", author))
            if status is None and owner is None and note is not None and note != (old.get("note") or ""):
                c.execute("INSERT INTO gap_log(gap_key, at, action, detail, author) VALUES (?,?,?,?,?)", (k, now, "note", note[:300], author))
            changed += 1
    return {"ok": True, "changed": changed}


@router.get("/api/gaps/log")
def gaps_log(key: str = "", request: Request = None):
    if not key:
        raise HTTPException(400, "key is required")
    p = dict(request.query_params) if request else {}
    limit = int_param(p, "limit", 200, lo=1, hi=2000)
    with db.get_conn() as c:
        ensure(c)
        return {"rows": db.rows(c, "SELECT at, action, detail, author FROM gap_log WHERE gap_key=? ORDER BY at DESC, id DESC LIMIT ?", (key, limit))}


def top_per_lob(rows, n=5):
    """The n highest-priority active gaps of each LOB (weekly report)."""
    out = {}
    for r in sorted((r for r in rows if r["status"] != "fixed"), key=lambda r: -r["priority"]):
        lst = out.setdefault(r.get("lob") or "", [])
        if len(lst) < n:
            lst.append(r)
    return out
