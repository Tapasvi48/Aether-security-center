"""The portal's module registry: which consoles ("modules") sit behind the one sign-in, their names, icons, roles and
where they are. Standard library only.

Where the list comes from
    SC_MODULES_FILE (default /etc/aether/modules.json): a JSON list of module entries, written by `sc.py` from
    deploy/modules/<id>/module.json plus the resolved addresses. Read once when the portal starts (`load()`; tests
    call it again). No file = the three built-in modules (BUILTIN below: easm, vuln, edr), exactly as before. A file
    that cannot be read or parsed, or that holds no valid entry, also falls back to the built-ins, with a log line.
    A valid file is the WHOLE list: a built-in module that the file does not name is not offered.

One entry (unknown keys are ignored, so a whole module.json may be passed through):
    id          required  ^[a-z][a-z0-9]{1,15}$; the ticket audience and the project_roles key. Not one of
                          portal, api, fonts, static, none.
    name        required  plain text, 1-60 characters (no control characters, no < or >)
    short       optional  plain text, 1-24 characters (default: name cut to 24)
    blurb       optional  plain text, 0-300 characters
    icon        optional  ^[a-z][a-z0-9-]{0,31}$ (default "grid"; the page falls back to "grid" for an icon it lacks)
    color       optional  two colours ["#rrggbb", "#rrggbb"] for the tile gradient (default slate)
    order       optional  integer -100000..100000, smaller first (default 1000; ties by id)
    env_prefix  required  ^[A-Z][A-Z0-9]{1,15}$; names PORTAL_<env_prefix>_SECRET / _URL / _INTERNAL_URL
    roles       required  1-16 of {"id": ^[a-z][a-z0-9_]{0,15}$, "label": text 1-80, "short": optional text 1-24}.
                          "none" (module off) is implicit and always first; a listed "none" is ignored.
    org_roles   optional  role ids from roles that need an organization (VulnManagement: oem, msp)
    sso         required  {"redeem": path, "revoke": path}
    base_path   optional  path (default "/<id>"): where the module sits behind a gateway
    url         optional  the module's browser URL: absolute http(s) URL or a path on the portal's origin
    internal_url optional the module's URL as the portal server reaches it (absolute http(s)), for the revoke push
    port        optional  1-65535: the console's own port when it runs on the portal's host without a gateway
                          (default laptop.default_port when given)
    A path is /seg[/seg...] of letters, digits and . _ ~ - with no "." or ".." segment, no "//", query, "%" or
    whitespace. A URL may carry a path but no user info, query or fragment.
    An entry whose id is a built-in starts from that built-in, so it may give only what differs (e.g. its url).
    Duplicate ids, env prefixes or base paths: the later entry is skipped.

How the SSO paths are joined (one rule for every module)
    A module URL (browser `url` or `internal_url`) is the module's ROOT as that client reaches it, base path included
    when the module is served under one: /edr, https://vm2:8443/edr, http://aether-edr:8765/edr. sso.redeem and
    sso.revoke are relative to that root and simply appended:
        browser:  <url><sso.redeem>?ticket=<pt1>           e.g. /edr + /api/auth/portal
        revoke:   POST <internal_url><sso.revoke>  {"ticket": "<pt1 revoke>"}
    The built-in EASM console keeps its API under /api/easm, so its paths are /api/easm/auth/portal and
    /api/easm/auth/portal/revoke (giving /easm/api/easm/auth/portal behind the gateway, as before).

Which URL wins
    browser: PORTAL_<P>_URL, then the entry's url, then base_path when PORTAL_GATEWAY=1, then (no gateway) the
             portal's host name with `port`, else base_path on the portal's own origin.
    revoke:  PORTAL_<P>_INTERNAL_URL, then the entry's internal_url, else no push.
Secrets never come from the file: PORTAL_<P>_SECRET only.
"""
import json
import os
import re
import sys
from urllib.parse import urlsplit

DEFAULT_FILE = "/etc/aether/modules.json"
MAX_FILE_BYTES = 1024 * 1024
MAX_MODULES = 64

ID_RE = re.compile(r"^[a-z][a-z0-9]{1,15}$")
ENV_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}$")
ROLE_RE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
ICON_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
RESERVED_IDS = frozenset({"portal", "api", "fonts", "static", "none"})
RESERVED_PATHS = frozenset({"api", "fonts", "favicon.ico"})   # first segments the portal itself serves
_TEXT_BAD = re.compile(r"[\x00-\x1f\x7f<>]")
DEFAULT_COLOR = ("#64748b", "#334155")

_BAD_URL_CHARS = re.compile(r"[\\\s\x00-\x1f\x7f]")      # backslash, whitespace, control characters
_REL_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._~-]+)+$")      # /seg[/seg...]: no "//", no query, no scheme, no "%"


# ------------------------------------------------------------------ URL / path checks (shared with app.py)
def http_url(v):
    """An absolute http(s) URL (host required, no user info, query or fragment), without a trailing "/"; else ""."""
    v = (v or "").strip().rstrip("/") if isinstance(v, str) else ""
    if not v or _BAD_URL_CHARS.search(v):
        return ""
    try:
        sp = urlsplit(v)
        sp.port   # raises ValueError on a bad port
    except ValueError:
        return ""
    if sp.scheme not in ("http", "https") or not sp.netloc or "@" in sp.netloc or sp.query or sp.fragment \
            or "?" in v or "#" in v or not sp.hostname:
        return ""
    return v


def _strict_url(v):
    """http_url() plus a clean path (the same rules as rel_path) for URLs that come from the modules file."""
    v = http_url(v)
    path = urlsplit(v).path if v else ""
    if path and rel_path(path) != path:
        return ""
    return v


def rel_path(v):
    """A path on the portal's own origin such as "/edr" or "/tools/edr" (trailing "/" dropped); else "".
    Refuses what a browser could read as another host or scheme: "//evil", "/\\evil", "https:evil", "/%2f..", ".."."""
    v = (v or "").strip() if isinstance(v, str) else ""
    if len(v) > 1:
        v = v.rstrip("/")
    if not v or len(v) > 200 or not _REL_PATH_RE.match(v):
        return ""
    if any(seg in (".", "..") for seg in v.split("/")[1:]):
        return ""
    return v


def module_url(v):
    """A module browser URL as accepted: an absolute http(s) URL or an origin-relative path; "" when empty or refused."""
    v = (v or "").strip() if isinstance(v, str) else ""
    if v.startswith("/"):
        return rel_path(v)
    return http_url(v)


# ------------------------------------------------------------------ the built-in three (the look and behaviour of today)
def _roles(*pairs):
    return [{"id": i, "label": label} for i, label in pairs]


BUILTIN = [
    {"id": "easm", "name": "Aether EASM", "short": "EASM", "icon": "radar", "color": ["#3567ff", "#1531a8"], "order": 10,
     "blurb": "External attack surface: assets, services, exposures and scans.",
     "env_prefix": "EASM", "port": 8770, "base_path": "/easm",
     "roles": _roles(("viewer", "Viewer — read only"), ("admin", "Admin — scans, settings, users")), "org_roles": [],
     "sso": {"redeem": "/api/easm/auth/portal", "revoke": "/api/easm/auth/portal/revoke"}},
    {"id": "vuln", "name": "VulnManagement", "short": "Vuln", "icon": "shield", "color": ["#ff8a4c", "#d9480f"], "order": 20,
     "blurb": "Vulnerability inventory, prioritisation and remediation tracking.",
     "env_prefix": "VULN", "port": 8080, "base_path": "/vuln",
     "roles": _roles(("viewer", "Viewer — read only"), ("analyst", "Analyst — triage and work findings"),
                     ("admin", "Admin — everything"), ("oem", "OEM — one organization's view"),
                     ("msp", "MSP — managed customers' view")),
     "org_roles": ["oem", "msp"],
     "sso": {"redeem": "/api/auth/portal", "revoke": "/api/auth/portal/revoke"}},
    {"id": "edr", "name": "Aether Prism", "short": "Prism", "icon": "cpu", "color": ["#22b8a0", "#0b6e66"], "order": 30,
     "blurb": "EDR fleet, asset inventory, coverage, vulnerabilities.",
     "env_prefix": "EDR", "port": 8765, "base_path": "/edr",
     "roles": _roles(("viewer", "Viewer — read only"), ("admin", "Admin — sync, settings, everything")), "org_roles": [],
     "sso": {"redeem": "/api/auth/portal", "revoke": "/api/auth/portal/revoke"}},
]
BUILTIN_BY_ID = {m["id"]: m for m in BUILTIN}


def log(msg):
    print(f"[portal] {msg}", file=sys.stderr, flush=True)


# ------------------------------------------------------------------ validation
def _text(v, what, lo, hi):
    if not isinstance(v, str):
        raise ValueError(f"{what} must be text")
    v = v.strip()
    if not (lo <= len(v) <= hi):
        raise ValueError(f"{what} must be {lo}-{hi} characters")
    if _TEXT_BAD.search(v):
        raise ValueError(f"{what} must be plain text (no control characters, < or >)")
    return v


def _path(v, what):
    if not isinstance(v, str) or not v.startswith("/") or v != v.strip():
        raise ValueError(f"{what} must be a path starting with /")
    p = rel_path(v)
    if not p or p == "/":
        raise ValueError(f"{what} {v[:60]!r} is not an allowed path (letters, digits, . _ ~ -; no .. or whitespace)")
    return p


def _short_label(label):
    for sep in (" — ", " – ", " - "):
        if sep in label:
            return label.split(sep, 1)[0].strip()[:24] or label[:24]
    return label[:24]


def validate(raw):
    """One registry entry -> the normalized module dict (see the module docstring), or ValueError with the reason."""
    if not isinstance(raw, dict):
        raise ValueError("an entry must be a JSON object")
    mid = raw.get("id")
    if not isinstance(mid, str) or not ID_RE.match(mid):
        raise ValueError(f"id {str(mid)[:40]!r} must match ^[a-z][a-z0-9]{{1,15}}$")
    if mid in RESERVED_IDS:
        raise ValueError(f"id {mid!r} is reserved")
    e = dict(BUILTIN_BY_ID.get(mid, {}))
    e.update(raw)

    name = _text(e.get("name"), "name", 1, 60)
    short = _text(e["short"], "short", 1, 24) if e.get("short") is not None else name[:24]
    blurb = _text(e.get("blurb") or "", "blurb", 0, 300)
    icon = e.get("icon") or "grid"
    if not isinstance(icon, str) or not ICON_RE.match(icon):
        raise ValueError("icon must match ^[a-z][a-z0-9-]{0,31}$")
    color = e.get("color") if e.get("color") is not None else list(DEFAULT_COLOR)
    if not (isinstance(color, list) and len(color) == 2 and all(isinstance(c, str) and COLOR_RE.match(c) for c in color)):
        raise ValueError('color must be two "#rrggbb" values')
    order = e.get("order", 1000)
    if not isinstance(order, int) or isinstance(order, bool) or not (-100000 <= order <= 100000):
        raise ValueError("order must be an integer between -100000 and 100000")
    env = e.get("env_prefix")
    if not isinstance(env, str) or not ENV_RE.match(env):
        raise ValueError("env_prefix must match ^[A-Z][A-Z0-9]{1,15}$")

    roles_in = e.get("roles")
    if not isinstance(roles_in, list) or not roles_in:
        raise ValueError("roles must be a non-empty list of {id, label}")
    role_ids, labels, shorts = ["none"], {"none": "No access"}, {"none": "No access"}
    for r in roles_in:
        if not isinstance(r, dict):
            raise ValueError("each role must be an object {id, label}")
        rid = r.get("id")
        if not isinstance(rid, str) or not ROLE_RE.match(rid):
            raise ValueError(f"role id {str(rid)[:40]!r} must match ^[a-z][a-z0-9_]{{0,15}}$")
        if rid == "none":
            continue
        if rid in labels:
            raise ValueError(f"role {rid!r} is listed twice")
        label = _text(r.get("label") if r.get("label") is not None else rid, f"role {rid} label", 1, 80)
        role_ids.append(rid)
        labels[rid] = label
        shorts[rid] = _text(r["short"], f"role {rid} short", 1, 24) if r.get("short") is not None else _short_label(label)
    if len(role_ids) < 2:
        raise ValueError("roles must list at least one role besides none")
    if len(role_ids) > 17:
        raise ValueError("at most 16 roles")
    org_roles = e.get("org_roles") or []
    if not isinstance(org_roles, list) or any(not isinstance(r, str) or r not in role_ids[1:] for r in org_roles) \
            or len(set(org_roles)) != len(org_roles):
        raise ValueError("org_roles must list roles from roles (no duplicates)")
    if len(org_roles) >= len(role_ids) - 1:
        raise ValueError("at least one role must not need an organization")

    sso = e.get("sso")
    if not isinstance(sso, dict):
        raise ValueError("sso must be an object {redeem, revoke}")
    redeem, revoke = _path(sso.get("redeem"), "sso.redeem"), _path(sso.get("revoke"), "sso.revoke")
    base = _path(e["base_path"], "base_path") if e.get("base_path") is not None else "/" + mid
    if base.split("/")[1] in RESERVED_PATHS:
        raise ValueError(f"base_path {base!r} collides with the portal's own paths")

    url = ""
    if e.get("url") not in (None, ""):
        url = module_url(e["url"])
        if url and not url.startswith("/"):
            url = _strict_url(url)
        if not url or url == "/":
            raise ValueError("url must be an absolute http(s) URL or a /path")
    internal = ""
    if e.get("internal_url") not in (None, ""):
        internal = _strict_url(e["internal_url"])
        if not internal:
            raise ValueError("internal_url must be an absolute http(s) URL (no user info, query or fragment)")
    port = e.get("port")
    if port is None and isinstance(e.get("laptop"), dict):
        port = e["laptop"].get("default_port")
    if port is not None and (not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535):
        raise ValueError("port must be an integer 1-65535")

    return {"id": mid, "name": name, "short": short, "blurb": blurb, "icon": icon, "color": tuple(color), "order": order,
            "env": env, "port": port, "path": base, "roles": tuple(role_ids), "org_roles": tuple(org_roles),
            "role_labels": labels, "role_short": shorts, "redeem": redeem, "revoke": revoke,
            "url": url, "internal_url": internal, "builtin": mid in BUILTIN_BY_ID}


def _sorted(mods):
    return sorted(mods, key=lambda m: (m["order"], m["id"]))


def builtins():
    return _sorted(validate(m) for m in BUILTIN)


def from_entries(entries, source="modules file"):
    """Validate a list of raw entries: (modules in page order, [problem lines]). Bad and duplicate entries are skipped."""
    out, problems, seen_id, seen_env, seen_path = [], [], set(), {}, {}
    if not isinstance(entries, list):
        return [], [f"{source}: must be a JSON list of module entries"]
    if len(entries) > MAX_MODULES:
        problems.append(f"{source}: more than {MAX_MODULES} entries; the rest are ignored")
        entries = entries[:MAX_MODULES]
    for i, raw in enumerate(entries, 1):
        label = f"{source}: entry {i}" + (f" ({str(raw.get('id'))[:20]!r})" if isinstance(raw, dict) else "")
        try:
            m = validate(raw)
        except ValueError as e:
            problems.append(f"{label} skipped: {e}")
            continue
        if m["id"] in seen_id:
            problems.append(f"{label} skipped: duplicate id {m['id']!r}")
            continue
        if m["env"] in seen_env:
            problems.append(f"{label} skipped: env_prefix {m['env']!r} already used by {seen_env[m['env']]!r}")
            continue
        if m["path"] in seen_path:
            problems.append(f"{label} skipped: base_path {m['path']!r} already used by {seen_path[m['path']]!r}")
            continue
        seen_id.add(m["id"])
        seen_env[m["env"]] = m["id"]
        seen_path[m["path"]] = m["id"]
        out.append(m)
    return _sorted(out), problems


def modules_file():
    return (os.environ.get("SC_MODULES_FILE") or DEFAULT_FILE).strip()


def load(path=None, logger=log):
    """(modules in page order, source) where source is the file path or "built-in"."""
    path = path or modules_file()
    if not os.path.exists(path):
        return builtins(), "built-in"
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            raise ValueError(f"larger than {MAX_FILE_BYTES} bytes")
        with open(path, encoding="utf-8") as f:
            entries = json.load(f)
    except (OSError, ValueError) as e:
        logger(f"modules file {path} unreadable ({type(e).__name__}: {str(e)[:200]}); using the built-in modules")
        return builtins(), "built-in"
    mods, problems = from_entries(entries, f"modules file {path}")
    for p in problems:
        logger(p)
    if not mods:
        logger(f"modules file {path} has no valid module; using the built-in modules")
        return builtins(), "built-in"
    logger(f"modules from {path}: {', '.join(m['id'] for m in mods)}")
    return mods, path
