"""Query-parameter parsing for the API: a bad number in a URL is the caller's mistake (HTTP 400 with a readable message),
never a crash (HTTP 500) — and a huge one is clamped before it reaches SQLite (OverflowError) or timedelta."""
import math
from datetime import date

from fastapi import HTTPException

# SQLite stores 64-bit integers; anything outside is an OverflowError at bind time
_INT_MIN, _INT_MAX = -(1 << 63), (1 << 63) - 1


def int_param(p, key, default=None, lo=None, hi=None):
    """p[key] as an int (default when missing or empty). Not a whole number -> HTTP 400; lo / hi clamp the value."""
    v = p.get(key) if hasattr(p, "get") else None
    if v is None or (isinstance(v, str) and v.strip() == ""):
        return default
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        raise HTTPException(400, f"'{key}' must be a whole number (got {str(v)[:40]!r})")
    if lo is not None and n < lo:
        n = lo
    if hi is not None and n > hi:
        n = hi
    if not _INT_MIN <= n <= _INT_MAX:
        raise HTTPException(400, f"'{key}' is out of range")
    return n


def float_param(p, key, default=None, lo=None, hi=None):
    """p[key] as a finite float (default when missing or empty). Not a number -> HTTP 400; lo / hi clamp the value."""
    v = p.get(key) if hasattr(p, "get") else None
    if v is None or (isinstance(v, str) and v.strip() == ""):
        return default
    try:
        x = float(str(v).strip())
    except (TypeError, ValueError):
        raise HTTPException(400, f"'{key}' must be a number (got {str(v)[:40]!r})")
    if not math.isfinite(x):
        raise HTTPException(400, f"'{key}' must be a finite number")
    if lo is not None and x < lo:
        x = lo
    if hi is not None and x > hi:
        x = hi
    return x


def flag_param(p, key):
    """A 0 / 1 filter: 0 or 1, None when not set. Anything else -> HTTP 400."""
    v = p.get(key) if hasattr(p, "get") else None
    if v is None or str(v).strip() == "":
        return None
    v = str(v).strip()
    if v not in ("0", "1"):
        raise HTTPException(400, f"'{key}' must be 0 or 1 (got {v[:40]!r})")
    return int(v)


def int_list(p, key):
    """A multi-select of ids 'a|b|c' as ints. A value that is not a whole number -> HTTP 400."""
    out = []
    for x in str(p.get(key) or "").split("|"):
        if x == "":
            continue
        try:
            out.append(int(x))
        except ValueError:
            raise HTTPException(400, f"'{key}' must be whole numbers separated by | (got {x[:40]!r})")
    return out


def date_param(p, key, default=None):
    """p[key] as a 'YYYY-MM-DD' string (validated). Not a date -> HTTP 400."""
    v = p.get(key) if hasattr(p, "get") else None
    if v is None or str(v).strip() == "":
        return default
    s = str(v).strip()[:10]
    try:
        return date.fromisoformat(s).isoformat()
    except ValueError:
        raise HTTPException(400, f"'{key}' must be a date YYYY-MM-DD (got {str(v)[:40]!r})")
