"""E-mail identities: what kind of mailbox an address is, where it came from in plain words, and the addresses that are
already in this database but were never listed.

A scan stores addresses from theHarvester, BBOT and the pages it opened. Others arrive inside records kept for another
reason: a DMARC or security contact in a TXT record, the contact of a SOA record, an address in a certificate, the
registration of a domain or a network. `collect` lists those too. It reads stored rows only and asks nobody anything.

An address is taken only when it belongs to a seed's own domain. The abuse desk of a hosting provider or a registry, or
the DMARC reporting service a company uses, is somebody else's mailbox and is left out.
"""
import logging
import re

from . import attribution, cache, db

# read from the local part of the address itself, nothing else
PRIV_LOCAL = ("root", "admin", "administrator", "postmaster", "webmaster", "hostmaster", "abuse", "sysadmin", "devops", "security")
ROLE_LOCAL = frozenset((
    "accounts", "billing", "career", "careers", "ceo", "cert", "cirt", "compliance", "contact", "contactus", "csirt",
    "customercare", "customerservice", "dmarc", "dns", "dnsadmin", "domain", "domains", "dpo", "enquiries", "enquiry",
    "events", "feedback", "finance", "grievance", "hello", "help", "helpdesk", "hr", "info", "information", "infosec",
    "investor", "investors", "invoice", "ipadmin", "it", "jobs", "legal", "mail", "mailer", "marketing", "media",
    "netadmin", "network", "newsletter", "noc", "noreply", "notifications", "office", "operations", "ops", "orders",
    "partners", "payments", "peering", "pr", "press", "privacy", "procurement", "psirt", "recruitment", "registrar",
    "reports", "sales", "service", "services", "soc", "spam", "support", "team", "tech", "tender", "tenders", "vendor",
    "webadmin"))
EMAIL_RX = re.compile(r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
_SOURCE = {"theharvester osint": "theHarvester (public search)", "theharvester": "theHarvester (public search)",
           "bbot": "BBOT (public sources)", "web page": "Web page", "cert-san": "Certificate", "certificate": "Certificate",
           "dns record": "DNS record", "network registration": "Network registration", "domain registration": "Domain registration"}


def is_privileged(name):
    return str(name or "").split("@")[0].strip().lower() in PRIV_LOCAL


def kind_of(name):
    """"Privileged" (admin@, security@ ...), "Role mailbox" (info@, sales.west@ ...) or "Person"."""
    if is_privileged(name):
        return "Privileged"
    local = str(name or "").split("@")[0].strip().lower()
    bare = re.sub(r"[^a-z]", "", local)
    first = re.split(r"[._+-]", local)[0].rstrip("0123456789")
    return "Role mailbox" if bare in ROLE_LOCAL or first in ROLE_LOCAL else "Person"


def source_name(source):
    s = str(source or "").strip()
    return _SOURCE.get(s.lower(), s or "Unknown")


def soa_mailbox(rname):
    """The mailbox of a SOA record: "dns\\.admin.example.com." -> dns.admin@example.com (the first dot that is not
    escaped is the @). Takes the whole record ("ns1 rname serial ...") or the name alone."""
    parts = str(rname or "").split()
    name = (parts[1] if len(parts) > 1 else parts[0] if parts else "").rstrip(".")
    m = re.match(r"((?:\\.|[^.\\])+)\.(.+)$", name)
    addr = f"{m.group(1)}@{m.group(2)}".replace("\\", "").lower() if m else ""
    return addr if EMAIL_RX.fullmatch(addr) else ""


def _dns_addresses(rtype, value):
    if rtype == "SOA":
        a = soa_mailbox(value)
        return [a] if a else []
    return [a.lower() for a in EMAIL_RX.findall(str(value or ""))]


def collect(target_ids=None, scan_id=None):
    """List the addresses the stored DNS, certificate and registration records of these seeds (all when None) carry.
    An upsert: run again, it only moves last_seen. Returns how many addresses it holds evidence for."""
    seeds = db.rows("SELECT id, value FROM targets WHERE enabled=1")
    own = {t["id"]: attribution.registrable(t["value"]) for t in seeds if db.parse_scope(t["value"])[0] == "host"}
    domains = {d for d in own.values() if d}
    ids = [t["id"] for t in seeds if target_ids is None or t["id"] in set(target_ids)]
    found = {}   # (seed, address, source) -> where it was read

    def add(tid, addr, source, where, also=""):
        addr = str(addr or "").strip().lower().rstrip(".")
        if EMAIL_RX.fullmatch(addr) and attribution.registrable(addr.split("@")[1]) in (domains | {also} - {""}):
            found.setdefault((tid, addr, source), where)

    for tid in ids:
        for r in db.rows("SELECT host, type, value FROM dns_records WHERE target_id=? AND type IN ('TXT','SOA','CAA')", (tid,)):
            for a in _dns_addresses(r["type"], r["value"]):
                add(tid, a, "DNS record", f"{r['type']} record of {r['host']}")
        for r in db.rows("""SELECT p.ip, p.port, p.tls, h.hostname FROM ports p JOIN hosts h ON h.ip=p.ip
                            WHERE h.target_id=? AND p.tls LIKE '%@%'""", (tid,)):
            for a in EMAIL_RX.findall(r["tls"]):
                add(tid, a, "Certificate", f"certificate on {r['ip']}:{r['port']}", attribution.registrable(r["hostname"]))
        for r in db.rows("""SELECT CASE WHEN json_valid(whois) THEN json_extract(whois, '$.rdap.abuse_email') END a, MIN(ip) ip
                            FROM hosts WHERE target_id=? AND whois LIKE '%@%' GROUP BY a""", (tid,)):
            add(tid, r["a"], "Network registration", f"registration of the network of {r['ip']}")
        if own.get(tid):
            # the answer an earlier attribution run already holds; nothing is looked up here
            hit = cache.peek("rdap-registrant", own[tid])
            reg = hit[0] if isinstance(hit, (list, tuple)) and hit else hit
            if isinstance(reg, dict):
                add(tid, reg.get("email"), "Domain registration", f"registration of {own[tid]}")
    c, t = db.get_conn(), db.iso()
    for (tid, addr, source), where in found.items():
        c.execute("""INSERT INTO identities(target_id, value, type, source, context, scan_id, first_seen, last_seen)
                     VALUES (?,?,'email',?,?,?,?,?) ON CONFLICT(target_id, value, type, source)
                     DO UPDATE SET last_seen=excluded.last_seen, context=excluded.context,
                       scan_id=COALESCE(excluded.scan_id, identities.scan_id)""", (tid, addr, source, where, scan_id, t, t))
    c.commit()
    return len({a for _t, a, _s in found})


_BACKFILL_MARK = "migration_identities_collected"


def backfill():
    """Once per install: list what the records of earlier scans already hold. Later scans do it at their end."""
    try:
        c = db.get_conn()
        if not c.execute("SELECT 1 FROM settings WHERE key=?", (_BACKFILL_MARK,)).fetchone():
            collect()
            c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, '1')", (_BACKFILL_MARK,))
    except Exception as e:  # noqa: BLE001 - runs beside the start of the app; the next start tries again
        logging.getLogger("easm.identities").warning("listing stored e-mail addresses failed: %s", e)
