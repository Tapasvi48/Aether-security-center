"""The addresses one name points at (example.com: an IPv4 and an IPv6 address, or several of either). Each stays an asset
of its own, with its own ports and findings; the asset pages list them together through this."""
from datetime import datetime, timedelta

from . import db, evidence

MAX_ADDRESSES = 32


def _day_before(at):
    try:
        return db.iso(datetime.fromisoformat(str(at).replace("Z", "+00:00")) - timedelta(days=1))
    except ValueError:
        return ""


def groups(ips):
    """{ip: {"name", "addresses": [ip, ...]}} for the addresses that share a name with another one. The name is a seed that
    points at the address, else the address's own hostname when DNS answered with it: a shared or CDN address has hundreds
    of names, and those say nothing about the asset. Only what the name pointed at when it was last looked up."""
    ips = list(dict.fromkeys(ips))
    if not ips:
        return {}
    qs = ",".join("?" * len(ips))
    names = {}
    for r in db.rows(f"""SELECT d.value ip, LOWER(d.host) name, MAX(t.id IS NOT NULL) seed FROM dns_records d
                         LEFT JOIN targets t ON t.kind IN ('host','domain') AND LOWER(t.value)=LOWER(d.host)
                         LEFT JOIN hosts h ON h.ip=d.value
                         WHERE d.value IN ({qs}) AND d.type IN ('A','AAAA') AND (t.id IS NOT NULL OR LOWER(h.hostname)=LOWER(d.host))
                         GROUP BY d.value, LOWER(d.host) ORDER BY seed DESC, LENGTH(d.host), d.host""", ips):
        names.setdefault(r["ip"], []).append(r["name"])
    every = sorted({n for ns in names.values() for n in ns})
    found = {}
    for i in range(0, len(every), 900):
        ch = every[i:i + 900]
        for r in db.rows(f"""SELECT LOWER(host) name, value ip, MAX(last_seen) at FROM dns_records WHERE type IN ('A','AAAA')
                             AND LOWER(host) IN ({','.join('?' * len(ch))}) GROUP BY LOWER(host), value""", ch):
            found.setdefault(r["name"], []).append((r["ip"], r["at"] or ""))
    now = {}
    for n, rows in found.items():
        cut = _day_before(max(at for _ip, at in rows))   # an address the name left days ago is not its address any more
        now[n] = sorted({ip for ip, at in rows if at >= cut}, key=lambda a: (":" in a, a))[:MAX_ADDRESSES]
    out = {}
    for ip, ns in names.items():
        for n in ns:
            if ip in now[n] and len(now[n]) > 1:
                out[ip] = {"name": n, "addresses": now[n]}
                break
    return out


def details(ips):
    """{ip: {"name", "addresses": [{ip, known, up, scanned, ports: [open], listed: [{port, source, state}]}]}}: `ports` our
    scan found open, `listed` those only a public database reports (never mixed)."""
    got = groups(ips)
    every = sorted({a for g in got.values() for a in g["addresses"]})
    if not every:
        return {}
    info = {a: {"ip": a, "known": False, "up": False, "scanned": False, "ports": [], "listed": []} for a in every}
    for i in range(0, len(every), 900):
        ch = every[i:i + 900]
        qs = ",".join("?" * len(ch))
        for r in db.rows(f"SELECT ip, up, port_scanned_at FROM hosts WHERE ip IN ({qs})", ch):
            info[r["ip"]].update(known=True, up=bool(r["up"]), scanned=bool(r["up"] or r["port_scanned_at"]))
        for r in db.rows(f"SELECT ip, port, proto, service, state, source FROM ports WHERE ip IN ({qs}) ORDER BY port", ch):
            if r["state"] == "open":
                info[r["ip"]]["ports"].append({k: r[k] for k in ("port", "proto", "service")})
                continue
            src = [x for x in str(r["source"] or "").replace(",", "+").split("+") if evidence.classify(x) == "passive"]
            if src:
                info[r["ip"]]["listed"].append({"port": r["port"], "source": src[0], "state": r["state"]})
    return {ip: {"name": g["name"], "addresses": [info[a] for a in g["addresses"]]} for ip, g in got.items()}
