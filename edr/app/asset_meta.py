"""Per-asset analyst metadata: free-text notes, labels/tags and a watchlist. Keyed by the asset's primary identifier
(its IP where it has one, else its hostname) so it follows the asset across the console. No external side effects —
everything is stored locally and read back on the Asset 360 page and the watchlist."""
from datetime import datetime, timezone

from fastapi import APIRouter, Body, HTTPException, Request

from . import db

router = APIRouter()


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@db.schema_once  # once per database / schema, not per request (each CREATE counted as a write)
def ensure(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS asset_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, asset_key TEXT, label TEXT, body TEXT,
        author TEXT, created_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_anotes_key ON asset_notes(asset_key);
    CREATE TABLE IF NOT EXISTS asset_tags (asset_key TEXT, tag TEXT, created_at TEXT, PRIMARY KEY (asset_key, tag));
    CREATE INDEX IF NOT EXISTS ix_atags_tag ON asset_tags(tag);
    CREATE TABLE IF NOT EXISTS asset_watch (asset_key TEXT PRIMARY KEY, label TEXT, note TEXT, added_by TEXT, added_at TEXT);
    -- what analysts did to the asset (note / tag / watch added or removed), for the Asset 360 activity timeline
    CREATE TABLE IF NOT EXISTS asset_meta_log (id INTEGER PRIMARY KEY AUTOINCREMENT, asset_key TEXT, at TEXT, action TEXT, detail TEXT,
        author TEXT);
    CREATE INDEX IF NOT EXISTS ix_ametalog_key ON asset_meta_log(asset_key, at);
    """)


def _log(c, key, action, detail="", author=""):
    c.execute("INSERT INTO asset_meta_log(asset_key, at, action, detail, author) VALUES (?,?,?,?,?)",
              (key, now(), action, (detail or "")[:300], (author or "")[:60]))


def _author(request, data=None):
    """The signed-in user's name (portal / Basic auth), else what the page sent, else "You" — never a spoofed name over a real one."""
    u = getattr(getattr(request, "state", None), "user", None) or {}
    return ((u.get("name") or u.get("username") or (data or {}).get("author") or "You").strip())[:60]


def _key(p):
    k = (p.get("key") or "").strip()
    if not k:
        raise HTTPException(400, "An asset key (IP or hostname) is required")
    return k


def _meta(c, key):
    ensure(c)
    return {"key": key,
            "notes": db.rows(c, "SELECT id, body, author, created_at FROM asset_notes WHERE asset_key=? ORDER BY created_at DESC, id DESC", (key,)),
            "tags": [r["tag"] for r in db.rows(c, "SELECT tag FROM asset_tags WHERE asset_key=? ORDER BY tag", (key,))],
            "watched": bool(c.execute("SELECT 1 FROM asset_watch WHERE asset_key=?", (key,)).fetchone())}


@router.get("/api/asset/meta")
def asset_meta(request: Request):
    key = _key(dict(request.query_params))
    with db.get_conn() as c:
        return _meta(c, key)


@router.post("/api/asset/notes")
def add_note(data: dict = Body(...), request: Request = None):
    key = _key(data)
    body = (data.get("body") or "").strip()
    if not body:
        raise HTTPException(400, "The note is empty")
    with db.get_conn() as c:
        ensure(c)
        c.execute("INSERT INTO asset_notes(asset_key, label, body, author, created_at) VALUES (?,?,?,?,?)",
                  (key, (data.get("label") or "").strip(), body[:4000], _author(request, data), now()))
        _log(c, key, "note_added", body, _author(request, data))
        return _meta(c, key)


@router.delete("/api/asset/notes/{note_id}")
def delete_note(note_id: int, request: Request):
    with db.get_conn() as c:
        ensure(c)
        row = c.execute("SELECT asset_key, body FROM asset_notes WHERE id=?", (note_id,)).fetchone()
        if not row:
            raise HTTPException(404, "No such note")
        c.execute("DELETE FROM asset_notes WHERE id=?", (note_id,))
        _log(c, row[0], "note_deleted", row[1], _author(request))
        return _meta(c, row[0])


@router.post("/api/asset/tags")
def add_tag(data: dict = Body(...), request: Request = None):
    key = _key(data)
    tag = (data.get("tag") or "").strip()[:40]
    if not tag:
        raise HTTPException(400, "The tag is empty")
    with db.get_conn() as c:
        ensure(c)
        if c.execute("INSERT OR IGNORE INTO asset_tags(asset_key, tag, created_at) VALUES (?,?,?)", (key, tag, now())).rowcount:
            _log(c, key, "tag_added", tag, _author(request, data))
        return _meta(c, key)


@router.delete("/api/asset/tags")
def delete_tag(request: Request):
    p = dict(request.query_params)
    key, tag = _key(p), (p.get("tag") or "").strip()
    with db.get_conn() as c:
        ensure(c)
        if c.execute("DELETE FROM asset_tags WHERE asset_key=? AND tag=?", (key, tag)).rowcount:
            _log(c, key, "tag_removed", tag, _author(request, p))
        return _meta(c, key)


@router.put("/api/asset/watch")
def set_watch(data: dict = Body(...), request: Request = None):
    key = _key(data)
    with db.get_conn() as c:
        ensure(c)
        was = c.execute("SELECT 1 FROM asset_watch WHERE asset_key=?", (key,)).fetchone() is not None
        if data.get("on"):
            if not was:
                _log(c, key, "watch_on", (data.get("note") or "").strip(), _author(request, data))
            c.execute("""INSERT INTO asset_watch(asset_key, label, note, added_by, added_at) VALUES (?,?,?,?,?)
                         ON CONFLICT(asset_key) DO UPDATE SET label=excluded.label, note=excluded.note""",
                      (key, (data.get("label") or "").strip(), (data.get("note") or "").strip()[:200], _author(request, data), now()))
        else:
            if was:
                _log(c, key, "watch_off", "", _author(request, data))
            c.execute("DELETE FROM asset_watch WHERE asset_key=?", (key,))
        return _meta(c, key)


@router.get("/api/asset/watchlist")
def watchlist():
    """Watched assets, joined to the registry for live status (EDR, exposure, open crit/high) and tag counts."""
    with db.get_conn() as c:
        ensure(c)
        rows = db.rows(c, """SELECT w.asset_key, w.label, w.note, w.added_at,
            r.name, r.lobs, r.edr_status, r.exposed, r.crit, r.high,
            (SELECT COUNT(*) FROM asset_notes n WHERE n.asset_key=w.asset_key) notes,
            (SELECT GROUP_CONCAT(t.tag, ',') FROM asset_tags t WHERE t.asset_key=w.asset_key) tags
            FROM asset_watch w LEFT JOIN asset_registry r ON r.ip=w.asset_key ORDER BY w.added_at DESC""")
    for r in rows:
        r["tags"] = [t for t in (r["tags"] or "").split(",") if t]
    return {"rows": rows}


ACTION_TEXT = {"note_added": "Note added", "note_deleted": "Note deleted", "tag_added": "Tagged", "tag_removed": "Tag removed",
               "watch_on": "Added to the watchlist", "watch_off": "Removed from the watchlist"}


def history(c, keys):
    """Analyst activity on the asset for the timeline: the log, plus notes / tags / watch rows made before the log existed."""
    ensure(c)
    keys = sorted({k for k in keys if k})
    if not keys:
        return []
    ph = ",".join("?" * len(keys))
    out, seen = [], set()
    for r in db.rows(c, f"SELECT at, action, detail, author FROM asset_meta_log WHERE asset_key IN ({ph}) ORDER BY at DESC LIMIT 500", keys):
        seen.add((r["action"], r["detail"] or ""))
        out.append(r)
    for r in db.rows(c, f"SELECT created_at at, body, author FROM asset_notes WHERE asset_key IN ({ph})", keys):
        if ("note_added", (r["body"] or "")[:300]) not in seen:
            out.append({"at": r["at"], "action": "note_added", "detail": r["body"], "author": r["author"]})
    for r in db.rows(c, f"SELECT created_at at, tag FROM asset_tags WHERE asset_key IN ({ph})", keys):
        if ("tag_added", r["tag"]) not in seen:
            out.append({"at": r["at"], "action": "tag_added", "detail": r["tag"], "author": ""})
    for r in db.rows(c, f"SELECT added_at at, note, added_by FROM asset_watch WHERE asset_key IN ({ph})", keys):
        if not any(a == "watch_on" for a, _ in seen):
            out.append({"at": r["at"], "action": "watch_on", "detail": r["note"] or "", "author": r["added_by"]})
    return out


@router.get("/api/asset/tags/all")
def all_tags():
    """Every tag in use with how many assets carry it — for autocomplete and a tag cloud."""
    with db.get_conn() as c:
        ensure(c)
        return {"tags": db.rows(c, "SELECT tag, COUNT(*) n FROM asset_tags GROUP BY tag ORDER BY n DESC, tag")}
