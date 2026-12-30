"""Saved views: a table's filters (the page's URL query: filters, sort, page size, tab) and column layout saved under a
name, per user, optionally shared with everyone who signs in to the console.

Who is "the user": the portal account (username), or the break-glass Basic-auth user, or "local" when the console runs
open on a laptop. A view belongs to the user who saved it; only they (or an admin) can change or delete it. Every user
may save their own views, viewers included (it changes no asset data): the access middleware lets a viewer POST to
/api/views/save and /api/views/delete only. The VM mirror refuses every write (views travel from the laptop).

The table travels to the VM in the laptop's snapshot; it holds names, page paths, query strings and column lists only.
GET /api/views is never served from the shared response cache (per-user answer; main.py _NO_CACHE).
"""
import json
import re

from fastapi import APIRouter, Body, HTTPException, Request

from . import db

router = APIRouter()

MAX_VIEWS_PER_USER = 300
_PAGE = re.compile(r"^/[A-Za-z0-9/_\-]*$")


@db.schema_once
def ensure(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS saved_views (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        page TEXT NOT NULL,             -- the page path, e.g. /gap-queue/
        name TEXT NOT NULL,
        query TEXT,                     -- the URL query string without '?'
        columns TEXT,                   -- JSON {"cols:<table>": "[hidden keys]", "colorder:<table>": "[order]"}
        owner TEXT NOT NULL,            -- username
        owner_name TEXT,
        shared INTEGER NOT NULL DEFAULT 0,
        is_default INTEGER NOT NULL DEFAULT 0,
        created_at TEXT, updated_at TEXT
    );
    CREATE INDEX IF NOT EXISTS ix_views_page ON saved_views(page, owner);
    """)


def who(request):
    """(username, display name, is_admin) of the request's user."""
    from . import auth
    u = getattr(getattr(request, "state", None), "user", None) or {}
    username = (u.get("username") or "local").strip()[:120] or "local"
    return username, ((u.get("name") or username).strip()[:120]), auth.current_role(request) == "admin"


def _page(v):
    v = (v or "").strip()
    if not v:
        return v
    v = v.split("?", 1)[0]
    if not v.endswith("/"):
        v += "/"
    if not _PAGE.match(v) or len(v) > 120:
        raise HTTPException(400, "Not a console page path")
    return v


def _query(v):
    v = (v or "").strip().lstrip("?")
    if len(v) > 4000:
        raise HTTPException(400, "The filters are too long to save")
    # page number is not part of a view: it opens on the first page
    parts = [x for x in v.split("&") if x and not x.startswith("page=")]
    return "&".join(parts)


def _columns(v):
    if not v:
        return None
    if not isinstance(v, dict):
        raise HTTPException(400, "columns must be an object")
    out = {}
    for k, val in v.items():
        if not isinstance(k, str) or not re.match(r"^(cols|colorder):[A-Za-z0-9_.:\-]{1,80}$", k):
            continue
        s = val if isinstance(val, str) else json.dumps(val)
        try:
            lst = json.loads(s)
        except ValueError:
            continue
        if isinstance(lst, list) and all(isinstance(x, str) for x in lst) and len(lst) <= 300:
            out[k] = json.dumps(lst)
    return json.dumps(out) if out else None


def _out(r, me):
    r = dict(r)
    r["columns"] = db.jloads(r.get("columns"), None)
    r["mine"] = r["owner"] == me
    r["shared"] = bool(r["shared"])
    r["is_default"] = bool(r["is_default"])
    r["href"] = r["page"] + ("?" + r["query"] if r.get("query") else "")
    return r


@router.get("/api/views")
def views_list(request: Request, page: str = ""):
    """The user's own views and the views others shared — for one page (page=/x/) or every page."""
    me, _, _ = who(request)
    pg = _page(page)
    with db.get_conn() as c:
        ensure(c)
        where, params = "(owner=? OR shared=1)", [me]
        if pg:
            where += " AND page=?"
            params.append(pg)
        rows = db.rows(c, f"SELECT * FROM saved_views WHERE {where} ORDER BY page, owner<>?, LOWER(name)", params + [me])
    return {"me": me, "rows": [_out(r, me) for r in rows]}


@router.post("/api/views/save")
def views_save(data: dict = Body(...), request: Request = None):
    """Create a view, or update one of the user's own (id). Same name on the same page = update that view."""
    me, my_name, admin = who(request)
    name = (data.get("name") or "").strip()[:80]
    if not name:
        raise HTTPException(400, "Give the view a name")
    pg = _page(data.get("page"))
    if not pg:
        raise HTTPException(400, "page is required")
    query, cols, now = _query(data.get("query")), _columns(data.get("columns")), db.now_iso()
    shared, default = 1 if data.get("shared") else 0, 1 if data.get("is_default") else 0
    with db.get_conn() as c:
        ensure(c)
        vid = data.get("id")
        if vid is None:
            same = c.execute("SELECT id FROM saved_views WHERE owner=? AND page=? AND LOWER(name)=LOWER(?)", (me, pg, name)).fetchone()
            vid = same[0] if same else None
        if vid is not None:
            row = c.execute("SELECT owner FROM saved_views WHERE id=?", (int(vid),)).fetchone()
            if not row:
                raise HTTPException(404, "No such view")
            if row[0] != me and not admin:
                raise HTTPException(403, "This view belongs to someone else; save it under a new name")
            c.execute("""UPDATE saved_views SET name=?, page=?, query=?, columns=?, shared=?, is_default=?, updated_at=? WHERE id=?""",
                      (name, pg, query, cols, shared, default, now, int(vid)))
        else:
            n = c.execute("SELECT COUNT(*) FROM saved_views WHERE owner=?", (me,)).fetchone()[0]
            if n >= MAX_VIEWS_PER_USER:
                raise HTTPException(400, f"You have {n} saved views; delete some first")
            vid = c.execute("""INSERT INTO saved_views(page, name, query, columns, owner, owner_name, shared, is_default, created_at, updated_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?)""", (pg, name, query, cols, me, my_name, shared, default, now, now)).lastrowid
        if default:  # one default view per user and page
            c.execute("UPDATE saved_views SET is_default=0 WHERE owner=? AND page=? AND id<>?", (me, pg, int(vid)))
        row = db.one(c, "SELECT * FROM saved_views WHERE id=?", (int(vid),))
    return _out(row, me)


@router.post("/api/views/delete")
def views_delete(data: dict = Body(...), request: Request = None):
    me, _, admin = who(request)
    try:
        vid = int(data.get("id"))
    except (TypeError, ValueError):
        raise HTTPException(400, "id is required")
    with db.get_conn() as c:
        ensure(c)
        row = c.execute("SELECT owner FROM saved_views WHERE id=?", (vid,)).fetchone()
        if not row:
            raise HTTPException(404, "No such view")
        if row[0] != me and not admin:
            raise HTTPException(403, "Only the owner of a view (or an admin) can delete it")
        c.execute("DELETE FROM saved_views WHERE id=?", (vid,))
    return {"ok": True}
