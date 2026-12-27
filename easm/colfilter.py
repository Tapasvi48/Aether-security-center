"""Column filters for lists that are built in Python (certificates, web services, risks).

A list endpoint describes its columns as {key: fn(row) -> value, list of values or None}. `apply` keeps the rows that match
every ?c_<key>=a|b parameter and returns, for each column asked for with ?cols=key,key (or `all`), the values to offer
with their counts. Each column is counted over every active filter except its own, so ticking a value never hides its
neighbours — the same rule as the explorer's facets (ui_explorer.py)."""
from datetime import timedelta

from . import db

LIMIT = 200
SEEN = ((1, "Last 24 hours"), (7, "Last 7 days"), (30, "Last 30 days"), (90, "Last 90 days"))


def seen_labels(iso):
    """The "last N days" choices a timestamp falls in; older ones get "Older than 90 days"."""
    if not iso:
        return ["No date"]
    s = str(iso)
    hit = [lab for d, lab in SEEN if s >= db.iso(db.now() - timedelta(days=d))]
    return hit or ["Older than 90 days"]


def num_labels(n):
    n = n or 0
    return ["None"] if n == 0 else ["1–10"] if n <= 10 else ["11–100"] if n <= 100 else ["Over 100"]


def _vals(fn, row):
    v = fn(row)
    out = v if isinstance(v, (list, tuple, set)) else [v]
    out = [str(x).strip() for x in out if x is not None and str(x).strip() != ""]
    return out or ["(empty)"]


def apply(rows, cols, params):
    """(rows matching every column filter, {column: [{value, n}]})."""
    picked = {}
    for k in cols:
        want = {x.strip() for x in str(params.get("c_" + k) or "").split("|") if x.strip()}
        if want:
            picked[k] = want
    ask = str(params.get("cols") or "")
    asked = list(cols) if ask == "all" else [k for k in ask.split(",") if k in cols]
    if not picked and not asked:
        return rows, {}
    cache = [{k: _vals(cols[k], r) for k in set(asked) | set(picked)} for r in rows]
    miss = [[k for k, want in picked.items() if not want.intersection(c[k])] for c in cache]
    facets = {}
    for k in asked:
        cnt = {}
        for c, m in zip(cache, miss):
            if not m or m == [k]:
                for v in c[k]:
                    cnt[v] = cnt.get(v, 0) + 1
        for v in picked.get(k, ()):
            cnt.setdefault(v, 0)
        order = [lab for _d, lab in SEEN] + ["Older than 90 days", "None", "1–10", "11–100", "Over 100"]
        facets[k] = [{"value": v, "n": n} for v, n in
                     sorted(cnt.items(), key=lambda x: (order.index(x[0]) if x[0] in order else -1, -x[1], x[0].lower()))[:LIMIT]]
    return [r for r, m in zip(rows, miss) if not m], facets
