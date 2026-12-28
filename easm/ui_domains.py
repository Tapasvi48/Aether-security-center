"""Domains page: one row per DNS name, who owns the addresses behind it, tags / ownership, and scans of a single name.

    GET  /api/easm/domains/list        every name (domain seeds, sub-domains, named hosts) with filters, facets, paging, CSV
    GET  /api/easm/domains/detail      one name: its addresses with their owner, DNS records, sources
    GET  /api/easm/domains/owners      how many addresses have a known owner; is a look-up running
    POST /api/easm/domains/owners      look up the missing owners now ({"cancel": true} stops it)
    POST /api/easm/domains/tags        add / remove tags on many names
    POST /api/easm/domains/ownership   mark many names owned / third-party / customer / out-of-scope / unverified
    GET  /api/easm/domains/silent      scanned addresses that showed no open port (they are not in the Assets table)

The owner of an address comes from public registry (RDAP) and routing data (easm/intel.py), one look-up per /24.
Nothing here sends a packet to an address or a name's own servers; private addresses are never looked up.
"""
import errno
import json
import logging
import socket
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from fastapi import APIRouter, Body, HTTPException, Request

from . import cdnranges, db, intel
from .attribution import offline, registrable, split_ips
from .ui_explorer import _csv, _int, _multi

router = APIRouter()
log = logging.getLogger("easm.domains")

PAGE_MAX = 500
FACET_MAX = 250
NONE, PRIVATE = "none", "private"      # facet values of a cell without a value / of a private address
OWNER_LABEL = {"owned": "Owned", "third-party": "Third-party", "customer": "Customer", "out-of-scope": "Out of scope",
               "unverified": "Unverified"}
SCANNED = {"open": "Open ports found", "silent": "No open ports", "no": "Not scanned"}
DAYS = (1, 7, 30, 90)
FACETS = ("name", "type", "resolves", "ip", "asn", "netname", "org", "country", "tag", "ownership", "source", "target",
          "scanned", "first_days", "seen_days")
_SPECIAL = {"internal", "local", "localhost", "test", "example", "invalid", "localdomain", "lan"}


def _name(v):
    return str(v or "").strip().lower().rstrip(".")


def _tags(v):
    parts = v if isinstance(v, (list, tuple)) else str(v or "").split(",")
    return list(dict.fromkeys(t for t in (str(x).replace("|", " ").replace(",", " ").strip()[:40] for x in parts) if t))


def _chunks(items, n=500):
    items = list(items)
    for i in range(0, len(items), n):
        yield items[i:i + n]


def _block(ip):
    """What one owner look-up covers: the /24 of an IPv4 address (as intel.host_identity caches it), else the address."""
    return ip.rsplit(".", 1)[0] if ":" not in ip else ip


# ------------------------------------------------------------------ the names
def _type_of(name, seed):
    if seed:
        return "Domain seed"
    if name.rsplit(".", 1)[-1] in _SPECIAL and name.count(".") < 2:
        return "Local name"
    return "Domain" if registrable(name) == name else "Sub-domain"


def _dns_addresses():
    """{(target_id, host): [addresses]} from each seed's latest DNS pass. A record from an older pass is history."""
    out, latest = {}, {}
    rows = db.rows("SELECT target_id, host, value, last_seen FROM dns_records WHERE type IN ('A','AAAA')")
    for r in db.rows("SELECT target_id, MAX(last_seen) m FROM dns_records GROUP BY target_id"):
        latest[r["target_id"]] = _ts(r["m"])
    for r in rows:
        top, at = latest.get(r["target_id"]), _ts(r["last_seen"])
        if top and at and top - at > timedelta(hours=6):
            continue
        out.setdefault((r["target_id"], _name(r["host"])), []).append(r["value"])
    return out


def _ts(v):
    from datetime import datetime, timezone
    try:
        d = datetime.fromisoformat(str(v or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _owner_index(ips=None):
    """{ip: {asn, asn_holder, netname, org, country}} known for these addresses: scanned hosts first, else ip_owner.
    An address nobody looked up yet takes the answer of another address in its /24 (one look-up covers the block)."""
    known, block = {}, {}
    cols = "ip, asn, asn_holder, netname, org, country"
    for sql in (f"SELECT {cols} FROM ip_owner WHERE COALESCE(error,'')=''", f"SELECT {cols} FROM hosts"):
        for r in db.rows(sql):
            if r["asn"] or r["org"] or r["netname"] or r["asn_holder"]:
                known[r["ip"]] = r
                block[_block(r["ip"])] = r
    if ips is None:
        return known
    return {ip: known.get(ip) or block.get(_block(ip)) for ip in ips if intel.is_public(ip) and (ip in known or _block(ip) in block)}


def build():
    """Every name as one row dict, merged across seeds, sub-domains and named live hosts."""
    seeds = db.rows("SELECT id, label, value, kind, tags, enabled, created_at, last_scan_at FROM targets")
    label = {t["id"]: t["label"] or t["value"] for t in seeds}
    dns = _dns_addresses()
    rows = {}

    def row(name):
        return rows.setdefault(name, {"name": name, "ips": [], "tags": [], "sources": [], "own": [], "targets": [],
                                      "first_seen": "", "last_seen": "", "is_seed": False, "seed_id": None, "resolved": None})

    def seen(r, first, last):
        if first and (not r["first_seen"] or first < r["first_seen"]):
            r["first_seen"] = first
        if last and last > r["last_seen"]:
            r["last_seen"] = last

    by_name = {}
    for t in seeds:
        if t["kind"] not in ("domain", "host") or not _name(t["value"]):
            continue
        r = row(_name(t["value"]))
        r.update(is_seed=True, seed_id=t["id"])
        r["own"].append("owned")
        r["targets"].append(t["id"])
        r["tags"] += _tags(t["tags"])
        r["ips"] += dns.get((t["id"], r["name"]), [])
        r["sources"].append("seed")
        by_name[r["name"]] = t["id"]
        seen(r, t["created_at"] or "", t["last_scan_at"] or "")
    for s in db.rows("SELECT target_id, host, ips, source, first_seen, last_seen, attribution, tags FROM subdomains"):
        n = _name(s["host"])
        if not n:
            continue
        r = row(n)
        r["ips"] += split_ips(s["ips"]) or dns.get((s["target_id"], n), [])
        r["tags"] += _tags(s["tags"])
        r["own"].append(s["attribution"] or "unverified")
        r["sources"] += [x for x in str(s["source"] or "").split("+") if x]
        if s["target_id"] in label:
            r["targets"].append(s["target_id"])
            r["seed_id"] = r["seed_id"] or s["target_id"]
        seen(r, s["first_seen"] or "", s["last_seen"] or "")
    live = {}
    for h in db.rows("SELECT ip, hostname, up, target_id, attribution, tags, first_seen, last_seen, open_ports FROM hosts"):
        if h["up"]:
            live[h["ip"]] = h["open_ports"] or 0
        n = _name(h["hostname"])
        if not n or not (h["up"] or n in rows):
            continue
        new = n not in rows
        r = row(n)
        r["tags"] += _tags(h["tags"])
        r["own"].append(h["attribution"] or "unverified")
        if h["up"]:
            r["ips"].append(h["ip"])
        if new or "host" in r["sources"]:
            r["sources"].append("host")   # the name came with a scanned address (reverse DNS or a certificate)
        if h["target_id"] in label:
            r["targets"].append(h["target_id"])
            r["seed_id"] = r["seed_id"] or h["target_id"]
        seen(r, h["first_seen"] or "", h["last_seen"] or "")

    owners = _owner_index({ip for r in rows.values() for ip in r["ips"]})
    quiet = {x["ip"]: x for x in silent_addresses() if x["ip"]}
    out = []
    for r in rows.values():
        r["ips"] = list(dict.fromkeys(r["ips"]))
        r["tags"] = sorted(set(r["tags"]), key=str.casefold)
        r["sources"] = list(dict.fromkeys(r["sources"]))
        r["targets"] = list(dict.fromkeys(r["targets"]))
        own = r.pop("own")
        r["ownership"] = "owned" if r["is_seed"] else next((o for o in (*db.NOT_OURS, "owned") if o in own), "unverified")
        r["type"] = _type_of(r["name"], r["is_seed"])
        r["resolves"] = bool(r["ips"])
        r["private"] = [ip for ip in r["ips"] if not intel.is_public(ip)]
        who = [owners[ip] for ip in r["ips"] if owners.get(ip)]
        r["unknown"] = len([ip for ip in r["ips"] if intel.is_public(ip) and not owners.get(ip)])
        for k, get in (("asns", lambda o: o["asn"]), ("netnames", lambda o: o["netname"]), ("countries", lambda o: o["country"]),
                       ("orgs", lambda o: o["org"] or o["asn_holder"]), ("holders", lambda o: o["asn_holder"])):
            r[k] = list(dict.fromkeys(str(get(o)) for o in who if get(o)))
        r["asn_names"] = {o["asn"]: o["asn_holder"] or "" for o in who if o["asn"]}
        r["seed"] = label.get(r["seed_id"], "")
        r["open_ports"] = sum(live.get(ip, 0) for ip in r["ips"])
        r["scanned"] = "open" if any(ip in live for ip in r["ips"]) else "silent" if any(ip in quiet for ip in r["ips"]) else "no"
        r["note"] = next((quiet[ip]["note"] for ip in r["ips"] if ip in quiet), "") if r["scanned"] == "silent" else ""
        out.append(r)
    out.sort(key=lambda r: (not r["is_seed"], not r["resolves"], r["name"]))
    return out


def _cells(r, key):
    """The filter values of one row for facet `key`."""
    if key in ("asn", "netname", "org", "country"):
        vals = r[{"asn": "asns", "netname": "netnames", "org": "orgs", "country": "countries"}[key]]
        return vals or ([PRIVATE] if r["private"] and not r["unknown"] else [NONE])
    if key == "ip":
        return r["ips"] or [NONE]
    if key == "tag":
        return r["tags"] or [NONE]
    if key == "source":
        return r["sources"] or [NONE]
    if key == "target":
        return [str(t) for t in r["targets"]] or [NONE]
    if key == "resolves":
        return ["private" if r["private"] and len(r["private"]) == len(r["ips"]) else "yes" if r["resolves"] else "no"]
    return [r[key]]


def _age(r, key, cut):
    at = _ts(r["first_seen" if key == "first_days" else "last_seen"])
    return bool(at and at >= cut)


def _want_private(vals):
    return vals | {"private"} if "yes" in vals else vals   # a name with a private address resolves too


def _filters(p):
    f = {}
    for k in FACETS:
        vals = set(_multi(p, k))
        if not vals:
            continue
        if k in ("first_days", "seen_days"):
            n = _int(next(iter(vals)), 0, 0, 3650)
            if n:
                f[k] = db.now() - timedelta(days=n)
        else:
            f[k] = {x.lower() for x in vals} if k == "name" else _want_private(vals) if k == "resolves" else vals
    return f


def _match(r, f, skip=None):
    for k, want in f.items():
        if k == skip:
            continue
        if k in ("first_days", "seen_days"):
            if not _age(r, k, want):
                return False
        elif not want.intersection(_cells(r, k)):
            return False
    return True


def _search(rows, q):
    words = [w for w in str(q or "").lower().split() if w][:8]
    if not words:
        return rows
    out = []
    for r in rows:
        hay = " ".join([r["name"], r["type"], *r["ips"], *r["asns"], *r["holders"], *r["netnames"], *r["orgs"], *r["countries"],
                        *r["tags"], r["ownership"], r["seed"]]).lower()
        if all(w in hay for w in words):
            out.append(r)
    return out


def _facet(rows, key, f, seeds, holders):
    base = [r for r in rows if _match(r, f, skip=key)]
    if key in ("first_days", "seen_days"):
        return [{"value": str(d), "label": f"Last {d} day{'' if d == 1 else 's'}",
                 "n": sum(_age(r, key, db.now() - timedelta(days=d)) for r in base)} for d in DAYS]
    n = Counter(v for r in base for v in set(_cells(r, key)))
    if key == "resolves":   # "Resolves" includes the private ones, which can also be picked alone
        return [{"value": "yes", "label": "Resolves", "n": n["yes"] + n["private"]}, {"value": "no", "label": "Does not resolve", "n": n["no"]},
                {"value": "private", "label": "Private address only", "n": n["private"]}]
    empty = {"tag": "No tag", "ip": "No address", "source": "Not recorded", "target": "No seed"}.get(key, "Not known")

    def lab(v):
        if v == NONE:
            return empty
        if v == PRIVATE and key in ("asn", "netname", "org", "country"):
            return "Private address"
        if key == "asn" and holders.get(v):
            return f"{v} · {holders[v]}"
        return {"ownership": OWNER_LABEL, "scanned": SCANNED, "target": seeds}.get(key, {}).get(v, v)
    out = [{"value": v, "label": lab(v), "n": c} for v, c in n.most_common(FACET_MAX)]
    return out


SORTS = {"name": lambda r: r["name"], "type": lambda r: r["type"], "asn": lambda r: _num((r["asns"] or [""])[0]),
         "ip": lambda r: _num_ip((r["ips"] or [""])[0]), "netname": lambda r: (r["netnames"] or [""])[0].lower(),
         "org": lambda r: (r["orgs"] or [""])[0].lower(), "country": lambda r: (r["countries"] or [""])[0],
         "tag": lambda r: ",".join(r["tags"]).lower(), "ownership": lambda r: r["ownership"],
         "source": lambda r: ",".join(r["sources"]), "target": lambda r: r["seed"].lower(), "scanned": lambda r: r["scanned"],
         "first_seen": lambda r: r["first_seen"], "last_seen": lambda r: r["last_seen"]}


def _num(v):
    d = "".join(c for c in v if c.isdigit())
    return int(d) if d else 0


def _num_ip(v):
    n = db.ip_to_num(v) if v and ":" not in v else None
    return (0, n) if n is not None else (1, v) if v else (0, 0)


def select(p):
    """(all rows, rows matching the search and filters `p`, the parsed filters)."""
    rows = build()
    f = _filters(p)
    found = _search(rows, p.get("q"))
    return rows, found, [r for r in found if _match(r, f)], f


@router.get("/api/easm/domains/list")
def domains_list(request: Request):
    t0, p = time.perf_counter(), dict(request.query_params)
    rows, found, hit, f = select(p)
    key = SORTS.get(p.get("sort") or "")
    if key:   # empty cells last, whichever way the column is sorted
        down = p.get("dir") == "desc"
        full, blank = [r for r in hit if key(r) not in ("", 0, (0, 0))], [r for r in hit if key(r) in ("", 0, (0, 0))]
        hit = sorted(full, key=key, reverse=down) + blank
    if p.get("format") == "csv":
        return _csv("domains", [("Name", "name"), ("Type", "type"), ("Resolves", lambda r: "yes" if r["resolves"] else "no"),
                                ("IP addresses", "ips"), ("ASN", "asns"), ("Network name", "netnames"), ("Organisation", "orgs"),
                                ("Country", "countries"), ("Tags", "tags"), ("Ownership", lambda r: OWNER_LABEL[r["ownership"]]),
                                ("Found by", "sources"), ("Seed", "seed"), ("Scan result", lambda r: r["note"] or SCANNED[r["scanned"]]),
                                ("First seen", "first_seen"), ("Last seen", "last_seen")], hit)
    size = _int(p.get("size"), 25, 1, PAGE_MAX)
    page = _int(p.get("page"), 1, 1, 1_000_000)
    want = [k for k in str(p.get("facets") or ",".join(FACETS)).split(",") if k in FACETS]
    facets = {}
    if want:
        names = {str(t["id"]): t["label"] or t["value"] for t in db.rows("SELECT id, label, value FROM targets")}
        holders = {a: h for r in found for a, h in r["asn_names"].items()} if "asn" in want else {}
        facets = {k: _facet(found, k, f, names, holders) for k in want}
    return {"total": len(hit), "total_all": len(rows), "page": page, "size": size, "rows": hit[(page - 1) * size:page * size],
            "facets": facets, "query": [], "took_ms": round((time.perf_counter() - t0) * 1000, 1)}


# ------------------------------------------------------------------ addresses that were scanned and showed nothing
def silent_addresses():
    """Addresses a finished port scan covered without finding an open port: they are not live assets, so the Assets table
    leaves them out. [{ip, name, target_id, seed, at, claimed: [ports], sources, note}]"""
    from . import scanner   # late: scanner starts the owner look-ups of this module
    whole, single = {}, {}   # seed id -> last finished whole-seed port scan; (seed, ip) -> last finished scan of the address
    every = None
    for s in db.rows("""SELECT target_id, target_ids, asset_ips, finished_at FROM scans
                        WHERE status='ok' AND kind IN ('full','fast') AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 3000"""):
        ips = _list(s["asset_ips"])
        if ips:
            for ip in ips:
                single.setdefault(str(ip), (s["finished_at"], s["target_id"]))
        elif _list(s["target_ids"]) or s["target_id"]:
            for t in _list(s["target_ids"]) or [s["target_id"]]:
                whole.setdefault(t, s["finished_at"])
        else:
            every = every or s["finished_at"]
    if not whole and not single and not every:
        return []
    live, down = set(), {}
    for h in db.rows("SELECT ip, up, target_id, hostname FROM hosts"):
        if h["up"]:
            live.add(h["ip"])
        else:
            down[h["ip"]] = h
    seeds = {t["id"]: t for t in db.rows("SELECT id, label, value, kind, enabled, created_at FROM targets")}
    out = {}

    def at_of(tid):
        t = seeds.get(tid)
        got = [x for x in (whole.get(tid), every if t and every and (t["created_at"] or "") < every else None) if x]
        return max(got) if got else None

    def put(ip, tid, name, at):
        if at and ip not in live and ip not in out and not guard.excluded(ip):
            t = seeds.get(tid) or {}
            out[ip] = {"ip": ip, "name": name or "", "target_id": tid, "seed": t.get("label") or t.get("value") or "", "at": at}

    guard = scanner.Exclusions(db.get_settings())
    dns = _dns_addresses()
    for tid, t in seeds.items():
        if t["kind"] in ("domain", "host"):
            for ip in dns.get((tid, _name(t["value"])), []):
                if ":" not in ip:   # the scanner measures IPv4
                    put(ip, tid, _name(t["value"]), at_of(tid))
        elif t["kind"] == "ip":
            put(str(t["value"]).strip(), tid, "", at_of(tid))
    for ip, h in down.items():
        put(ip, h["target_id"], h["hostname"], (single.get(ip) or (None,))[0] or at_of(h["target_id"]))
    left = [ip for ip in single if ip not in live and ip not in out]
    named = {}
    if left:
        want = set(left)
        for s in db.rows("SELECT host, ips FROM subdomains WHERE COALESCE(ips,'')<>''"):
            for ip in want.intersection(split_ips(s["ips"])):
                named.setdefault(ip, s["host"])
    for ip in left:
        put(ip, single[ip][1], named.get(ip, ""), single[ip][0])
    claims = {}
    for ch in _chunks(out):
        for r in db.rows(f"SELECT ip, port, source FROM ports WHERE state='claimed' AND ip IN ({','.join('?' * len(ch))}) ORDER BY port", ch):
            claims.setdefault(r["ip"], ([], set()))
            claims[r["ip"]][0].append(r["port"])
            claims[r["ip"]][1].update(x for x in str(r["source"] or "").replace(",", "+").split("+") if x)
    for ip, x in out.items():
        ports, src = claims.get(ip, ([], set()))
        x["claimed"], x["sources"] = ports, sorted(_source_label(s) for s in src)
        if ports:
            who = " and ".join(x["sources"][:2]) or "A public database"
            some = ", ".join(map(str, ports[:6])) + (f" and {len(ports) - 6} more" if len(ports) > 6 else "")
            x["note"] = (f"{who} list{'s' if len(x['sources']) < 2 else ''} {some} open; our scan got no answer, "
                         "so a firewall may be blocking this scanner")
        else:
            x["note"] = "Scanned, no open port found"
    return sorted(out.values(), key=lambda x: (not x["claimed"], x["name"] or "~", x["ip"]))


def keep_silent():
    """Addresses scanned before the scanner stored silent ones itself: give each a record, so Assets lists it."""
    from . import scanner
    have = {r["ip"] for r in db.rows("SELECT ip FROM hosts")}
    c = db.get_conn()
    return sum(scanner.keep_silent_host(c, [(x["ip"], x["target_id"], x["name"])], at=x["at"])
               for x in silent_addresses() if x["ip"] not in have)


def _source_label(s):
    s = str(s).strip().lower()
    return {"internetdb": "Shodan", "shodan": "Shodan", "censys": "Censys", "netlas": "Netlas", "fofa": "FOFA"}.get(s, s or "A public database")


def _list(v):
    try:
        x = json.loads(v or "[]")
    except (ValueError, TypeError):
        return []
    return x if isinstance(x, list) else []


@router.get("/api/easm/domains/silent")
def domains_silent():
    rows = silent_addresses()
    return {"rows": rows, "total": len(rows)}


# ------------------------------------------------------------------ one name
@router.get("/api/easm/domains/detail")
def domains_detail(name: str):
    n = _name(name)
    r = next((x for x in build() if x["name"] == n), None)
    if not r:
        raise HTTPException(404, f"{n[:200]} is not in the list")
    who = _owner_index(r["ips"])
    quiet = {x["ip"]: x["note"] for x in silent_addresses() if x["ip"]}
    whois, hosts = {}, {}
    # the registry record is stored with the address that was looked up, which may be another one of the same /24
    for ch in _chunks({*r["ips"], *(o["ip"] for o in who.values())}):
        ph = ",".join("?" * len(ch))
        for sql in (f"SELECT ip, whois FROM ip_owner WHERE ip IN ({ph})", f"SELECT ip, whois FROM hosts WHERE ip IN ({ph})"):
            whois.update({x["ip"]: x["whois"] for x in db.rows(sql, ch) if x["whois"]})
        hosts.update({x["ip"]: x for x in db.rows(f"SELECT ip, up, open_ports FROM hosts WHERE ip IN ({ph})", ch)})
    errs = {x["ip"]: x["error"] for x in db.rows("SELECT ip, error FROM ip_owner WHERE COALESCE(error,'')<>''")}
    r["addresses"] = []
    for ip in r["ips"]:
        o, public = who.get(ip) or {}, intel.is_public(ip)
        try:
            rdap = (json.loads(whois.get(ip) or whois.get(o.get("ip")) or "{}") or {}).get("rdap") or {}
        except (ValueError, AttributeError):
            rdap = {}
        h = hosts.get(ip) or {}
        r["addresses"].append({"ip": ip, "public": public, "asn": o.get("asn") or "", "holder": o.get("asn_holder") or "",
                               "netname": o.get("netname") or "", "org": o.get("org") or "", "country": o.get("country") or "",
                               "range": rdap.get("cidr") or rdap.get("range") or "", "registry": rdap.get("registry") or "",
                               "live": bool(h.get("up")), "open_ports": h.get("open_ports") or 0, "note": quiet.get(ip, ""),
                               "cdn": (cdnranges.provider_of(ip) or "") if public else "", "error": "" if o else errs.get(ip, "")})
    r["dns"] = db.rows("SELECT DISTINCT type, value, last_seen FROM dns_records WHERE LOWER(host)=? ORDER BY type, value LIMIT 200", (n,))
    r["scan"] = scan_plan([n], resolve=False)[0]
    return r


# ------------------------------------------------------------------ tags and ownership of many names
def _picked(data):
    """The names a bulk action is for: an explicit list, or every name matching the list's own filters."""
    if isinstance(data.get("filter"), dict):
        return [r["name"] for r in select({str(k): str(v) for k, v in data["filter"].items()})[2]]
    names = data.get("names")
    if not isinstance(names, list) or not names:
        raise HTTPException(400, "Select at least one name")
    return list(dict.fromkeys(_name(n) for n in names if _name(n)))[:100_000]


def _where_name(col, names):
    return f"LOWER(TRIM({col})) IN ({','.join('?' * len(names))})"


@router.post("/api/easm/domains/tags")
def domains_tags(data: dict = Body(...)):
    add, remove = _tags(data.get("add")), {t.casefold() for t in _tags(data.get("remove"))}
    if not add and not remove:
        raise HTTPException(400, "Choose a tag to add or remove")
    names, conn, changed = _picked(data), db.get_conn(), set()

    def write(table, key, r, extra):
        old = _tags(r["tags"])
        new = [t for t in old if t.casefold() not in remove]
        new += [t for t in extra if t not in new]
        if new != old:
            conn.execute(f"UPDATE {table} SET tags=? WHERE {key}", (",".join(new), *r["key"]))
            changed.add(r["n"])
    for ch in _chunks(names):
        subs = [{**r, "key": (r["target_id"], r["host"]), "n": _name(r["host"])}
                for r in db.rows(f"SELECT target_id, host, tags FROM subdomains WHERE {_where_name('host', ch)}", ch)]
        seeds = [{**r, "key": (r["id"],), "n": _name(r["value"])}
                 for r in db.rows(f"SELECT id, value, tags FROM targets WHERE kind IN ('domain','host') AND {_where_name('value', ch)}", ch)]
        hosts = [{**r, "key": (r["ip"],), "n": _name(r["hostname"])}
                 for r in db.rows(f"SELECT ip, hostname, tags FROM hosts WHERE {_where_name('hostname', ch)}", ch)]
        # a new tag is written once (the seed, else the sub-domain, else the named host); a removed one everywhere
        in_seed, in_sub = {r["n"] for r in seeds}, {r["n"] for r in subs}
        for r in seeds:
            write("targets", "id=?", r, add)
        for r in subs:
            write("subdomains", "target_id=? AND host=?", r, add if r["n"] not in in_seed else [])
        for r in hosts:
            write("hosts", "ip=?", r, add if r["n"] not in in_seed | in_sub else [])
    conn.commit()
    if add:
        from . import server   # late: server includes this router
        server._save_tag_library([*server._tag_library(), *add])
    return {"ok": True, "names": len(names), "changed": len(changed)}


def set_ownership(names, value):
    """Mark names; the host that carries a name follows, unless one of our own names shares its address. -> rows changed"""
    conn, n = db.get_conn(), 0
    for ch in _chunks(names):
        n += conn.execute(f"UPDATE subdomains SET attribution=? WHERE {_where_name('host', ch)}", [value, *ch]).rowcount
    ours = set()
    if value in db.NOT_OURS:
        picked = set(names)
        for s in db.rows(f"SELECT host, ips FROM subdomains WHERE COALESCE(attribution,'') NOT IN {db.NOT_OURS_SQL} AND COALESCE(ips,'')<>''"):
            if _name(s["host"]) not in picked:
                ours.update(split_ips(s["ips"]))
    for ch in _chunks(names):
        for h in db.rows(f"SELECT ip FROM hosts WHERE {_where_name('hostname', ch)}", ch):
            if h["ip"] not in ours:
                n += conn.execute("UPDATE hosts SET attribution=? WHERE ip=?", (value, h["ip"])).rowcount
    conn.commit()
    return n


@router.post("/api/easm/domains/ownership")
def domains_ownership(data: dict = Body(...)):
    value = str(data.get("ownership") or "").strip().lower()
    if value not in db.OWNERSHIP:
        raise HTTPException(400, "ownership must be one of: " + ", ".join(db.OWNERSHIP))
    names = _picked(data)
    seeds = {_name(t["value"]) for t in db.rows("SELECT value FROM targets WHERE kind IN ('domain','host')")}
    todo = [n for n in names if n not in seeds]
    if not todo:
        raise HTTPException(400, "A seed is always yours. Remove or disable the seed on the Assets page instead.")
    set_ownership(todo, value)
    return {"ok": True, "names": len(todo), "seeds_skipped": len(names) - len(todo)}


# ------------------------------------------------------------------ scanning a name
def _resolve(name):
    """The IPv4 addresses `name` has now; [] = it does not resolve; None = could not be asked (offline, DNS trouble)."""
    if offline():
        return None
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, None, socket.AF_INET)})
    except socket.gaierror as e:
        gone = {getattr(socket, k) for k in ("EAI_NONAME", "EAI_NODATA") if hasattr(socket, k)}
        return [] if e.errno in gone else None
    except (OSError, UnicodeError) as e:
        return [] if getattr(e, "errno", None) == errno.ENOENT else None


def scan_plan(names, resolve=True):
    """What "Scan now" does with each name: [{name, target_id, seed, whole, ips, skip}].
    whole: the name is a seed itself. skip: why it is not scanned ("" = it is). target_id None: it belongs to no seed.
    Only the name's own public addresses under its seed are scanned, looked up again first (`resolve`)."""
    seeds = db.rows("SELECT id, label, value, kind FROM targets")
    exact = {_name(t["value"]): t for t in seeds}
    byid = {t["id"]: t for t in seeds}
    parents = sorted((t for t in seeds if t["kind"] in ("domain", "host") and _name(t["value"])), key=lambda t: -len(t["value"]))
    out = []
    for n in dict.fromkeys(_name(x) for x in names):
        p = {"name": n, "target_id": None, "seed": "", "whole": False, "ips": [], "skip": "", "lookup": False}
        out.append(p)
        if n in exact:
            p.update(target_id=exact[n]["id"], seed=exact[n]["value"], whole=True)
            continue
        subs = [s for s in db.rows("SELECT target_id, ips, attribution FROM subdomains WHERE LOWER(host)=?", (n,)) if s["target_id"] in byid]
        hosts = [h for h in db.rows("SELECT ip, target_id, attribution FROM hosts WHERE LOWER(TRIM(hostname))=?", (n,)) if h["target_id"] in byid]
        mark = next((x["attribution"] for x in [*subs, *hosts] if x["attribution"] in db.NOT_OURS), "")
        parent = next((t for t in parents if n.endswith("." + _name(t["value"]))), None)
        tid = subs[0]["target_id"] if subs else hosts[0]["target_id"] if hosts else parent["id"] if parent else None
        if tid is None:
            continue
        # A name known only from a scanned host (reverse DNS, a certificate) proves nothing about where the name points
        # today: it stands for that host's own address. Only names of a domain seed are looked up again.
        p.update(target_id=tid, seed=byid[tid]["value"], lookup=bool(subs or not hosts))
        if mark:
            p["skip"] = f"{n} is marked {OWNER_LABEL[mark].lower()}, so it is not scanned"
            continue
        p["ips"] = list(dict.fromkeys(ip for s in subs for ip in split_ips(s["ips"]))) if subs else [h["ip"] for h in hosts if h["target_id"] == tid]
        p["own"] = {h["ip"] for h in hosts if h["target_id"] == tid}
    ask = [p for p in out if resolve and p["lookup"] and not p["skip"]]
    if ask:
        with ThreadPoolExecutor(max_workers=min(16, len(ask))) as ex:
            for p, now in zip(ask, ex.map(_resolve, [p["name"] for p in ask])):
                if now is not None:   # the look-up asks for IPv4 only: a stored IPv6 address stays on record
                    p["ips"] = now + [ip for ip in p["ips"] if ":" in ip]
    for p in out:
        own = p.pop("own", set())
        if p["whole"] or p["skip"] or not p["target_id"]:
            continue
        found = p["found"] = p["ips"]
        p["ips"] = [ip for ip in found if ":" not in ip and (intel.is_public(ip) or ip in own)]
        if not p["ips"]:
            p["skip"] = (f"{p['name']} does not resolve to an address" if not found else
                         f"{p['name']} only has an IPv6 address, which this scanner does not measure"
                         if any(":" in ip and intel.is_public(ip) for ip in found) else
                         f"{p['name']} only has a private address, which cannot be reached from here")
    return out


def remember(plan):
    """Keep what the look-up before a scan found, so the scope guard and the list agree with what is scanned."""
    from . import scanner
    for p in plan:
        if p["lookup"] and p["ips"] and not p["skip"]:
            scanner._store_subdomains(p["target_id"], [{"host": p["name"], "ips": p["found"], "source": "manual"}])


def seed_of_address(ip):
    """(target_id, name, ownership) of the sub-domain that points at `ip`, or None. One of our own names wins."""
    got = [s for s in db.rows("SELECT target_id, host, ips, attribution FROM subdomains WHERE ips LIKE ? AND target_id IN (SELECT id FROM targets)",
                              (f"%{ip}%",)) if ip in split_ips(s["ips"])]
    got.sort(key=lambda s: s["attribution"] in db.NOT_OURS)
    return (got[0]["target_id"], _name(got[0]["host"]), got[0]["attribution"]) if got else None


# ------------------------------------------------------------------ owner look-ups (background)
AUTO_RUN = True          # tests switch the background work off
WORKERS = 3              # registries ask for restraint: few at a time, one look-up per /24
RETRY_AFTER = 6 * 3600   # a failed look-up is tried again after this
FRESH_DAYS = 60
GIVE_UP = 8              # this many failures in a row: the registry is unreachable, stop and try later
_lock = threading.Lock()
_job = {"running": False, "again": False, "cancel": threading.Event(), "done": 0, "todo": 0, "message": "", "timer": None}


def _listed_addresses():
    return {ip for r in db.rows("SELECT ips FROM subdomains WHERE COALESCE(ips,'')<>''") for ip in split_ips(r["ips"])} | \
           {ip for ips in _dns_addresses().values() for ip in ips}


def _todo(force=False):
    """The /24 blocks (first address, every address) that still need an owner look-up."""
    ips = {ip for ip in _listed_addresses() if intel.is_public(ip)}   # a private address is never looked up
    known = _owner_index(ips)
    recent = db.iso(db.now() - timedelta(seconds=RETRY_AFTER))
    failed = set() if force else {r["ip"] for r in db.rows("SELECT ip FROM ip_owner WHERE COALESCE(error,'')<>'' AND looked_at>?", (recent,))}
    stale = {r["ip"] for r in db.rows("SELECT ip FROM ip_owner WHERE COALESCE(error,'')='' AND looked_at<?",
                                      (db.iso(db.now() - timedelta(days=FRESH_DAYS)),))}
    blocks = {}
    for ip in sorted(ips):
        if ip not in failed and (ip not in known or ip in stale):
            blocks.setdefault(_block(ip), []).append(ip)
    return list(blocks.values())


def lookup_owners(force=False, cancel=None, progress=None):
    """Look up every address without an owner, in batches. -> (blocks answered, blocks failed). Runs in the caller."""
    if offline():
        return 0, 0
    todo, ok, bad, row = _todo(force), 0, 0, 0
    conn = db.get_conn()
    with ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="easm-owner") as ex:
        for i in range(0, len(todo), WORKERS * 4):
            if (cancel and cancel.is_set()) or row >= GIVE_UP:
                break
            part = todo[i:i + WORKERS * 4]
            for ips, got in zip(part, ex.map(_ask, [b[0] for b in part])):
                err = "; ".join(sorted(set((got.get("errors") or {}).values())))[:200] if got else "no answer"
                at = db.iso()
                if err:
                    conn.executemany("""INSERT INTO ip_owner(ip, looked_at, error) VALUES (?,?,?)
                                        ON CONFLICT(ip) DO UPDATE SET looked_at=excluded.looked_at,
                                          error=CASE WHEN COALESCE(ip_owner.asn,'')='' THEN excluded.error ELSE '' END""", [(ip, at, err) for ip in ips])
                else:
                    conn.executemany("INSERT OR REPLACE INTO ip_owner(ip, asn, asn_holder, netname, org, country, whois, looked_at, error)"
                                     " VALUES (?,?,?,?,?,?,?,?,'')",
                                     [(ip, got.get("asn", ""), got.get("asn_holder", ""), got.get("netname", ""), got.get("org", ""),
                                       got.get("country", ""), json.dumps(got.get("whois") or {}), at) for ip in ips])
                ok, bad, row = (ok, bad + 1, row + 1) if err else (ok + 1, bad, 0)
            conn.commit()
            if progress:
                progress(min(len(todo), i + len(part)), len(todo))
    return ok, bad


def _ask(ip):
    try:
        return intel.host_identity(ip)
    except Exception as e:  # noqa: BLE001 - one bad answer must not stop the batch
        return {"errors": {"lookup": str(e)[:120] or "failed"}}


def schedule_owners(force=False):
    """Start the background look-up (or run it once more after the current one). Returns at once; never raises."""
    if not AUTO_RUN or offline():
        return False
    try:
        with _lock:
            if _job["running"]:
                _job["again"] = True
                return True
            _job.update(running=True, again=False, done=0, todo=0, message="")
            _job["cancel"].clear()
        threading.Thread(target=_worker, args=(force, db.DB_PATH), daemon=True, name="owner-lookup").start()
        return True
    except Exception as e:  # noqa: BLE001 - a scan calls this at its end
        with _lock:
            _job["running"] = False
        log.warning("owner look-up not started: %s", e)
        return False


def _worker(force, path):
    bad = 0
    try:
        while path == db.DB_PATH and not _job["cancel"].is_set():
            _ok, bad = lookup_owners(force, _job["cancel"], lambda d, t: _job.update(done=d, todo=t))
            with _lock:
                if not _job["again"]:
                    break
                _job["again"] = False
            force = False
        _job["message"] = f"{bad} look-up{'' if bad == 1 else 's'} got no answer and will be tried again later" if bad else ""
    except Exception as e:  # noqa: BLE001 - background work must never surface as a crash
        log.warning("owner look-up stopped: %s", e)
        _job["message"] = "The look-up stopped early and will be tried again later"
        bad = 1
    finally:
        with _lock:
            _job.update(running=False, again=False)
            if bad and not _job["cancel"].is_set():
                if _job["timer"]:
                    _job["timer"].cancel()
                _job["timer"] = t = threading.Timer(RETRY_AFTER + 60, schedule_owners)
                t.daemon = True
                t.start()
        conn = getattr(db._local, "conn", None)
        if conn is not None:
            conn.close()
            db._local.conn = None


def catch_up():
    """Start-up: addresses found before this version (or while offline) get their owner in the background."""
    if db.get_settings().get("policy_identity", "1") == "1" and AUTO_RUN and not offline() and _todo():
        schedule_owners()


@router.get("/api/easm/domains/owners")
def owners_status():
    ips = _listed_addresses()
    public = {ip for ip in ips if intel.is_public(ip)}
    return {"known": len(_owner_index(public)), "total": len(public), "private": len(ips) - len(public),
            "running": _job["running"], "done": _job["done"], "todo": _job["todo"], "message": _job["message"], "offline": offline()}


@router.post("/api/easm/domains/owners")
def owners_start(data: dict = Body(default={})):
    if data.get("cancel"):
        _job["cancel"].set()
        return {"ok": True, **owners_status()}
    if offline():
        raise HTTPException(400, "This console is set to work offline (EASM_OFFLINE), so owners cannot be looked up")
    return {"ok": schedule_owners(force=True), **owners_status()}
