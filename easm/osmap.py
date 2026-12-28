"""Operating-system names read out of service banners.

A banner such as `Apache/2.4.7 (Ubuntu)` is the software vendor's claim about the machine it runs on, which is weaker
evidence than an nmap fingerprint. Anything found here is stored with `os_source='banner'` so the UI can label it an
inference instead of a measurement."""
import re

# (display name, pattern matched against lower-cased banner text). Order matters: the more specific distribution
# names come before the family they descend from, so a Raspbian box is not flattened to "Debian".
HINTS = [
    ("Ubuntu", r"\bubuntu\b"), ("Raspbian", r"\braspbian\b"), ("Debian", r"\bdebian\b"),
    ("Fedora", r"\bfedora\b"), ("CentOS", r"\bcentos\b"), ("Red Hat Enterprise Linux", r"\bred\s*hat\b|\brhel\b"),
    ("Amazon Linux", r"\bamzn\d*\b|\bamazon linux\b"), ("AlmaLinux", r"\balma(?:linux)?\b"), ("Rocky Linux", r"\brocky\b"),
    ("SUSE Linux", r"\bsles\b|\bopensuse\b|\bsuse\b"), ("Alpine Linux", r"\balpine\b"),
    ("Windows", r"\bwindows\b|\bwin(?:srv|2003|xp)\b|\biis[/ ]\d|\bms-httpapi\b"),
    ("FreeBSD", r"\bfreebsd\b"), ("OpenBSD", r"\bopenbsd\b"), ("NetBSD", r"\bnetbsd\b"),
    ("macOS", r"\bdarwin\b|\bmacos\b|\bmac os x\b"), ("Android", r"\bandroid\b"),
    ("Juniper Junos", r"\bjunos\b"), ("VxWorks", r"\bvxworks\b"), ("OpenWrt", r"\bopenwrt\b"),
]


def from_texts(texts):
    """First OS name mentioned by any of these strings, or "" when none of them names one."""
    text = " ".join(str(t or "") for t in texts).lower().strip()
    if not text:
        return ""
    for name, pat in HINTS:
        if re.search(pat, text):
            return name
    return ""


def from_banners(rec):
    """OS name from the banners and technology guesses attached to one scan record (ports / web)."""
    parts = []
    for p in rec.get("ports") or []:
        parts.extend(str(p.get(k) or "") for k in ("product", "version", "extrainfo", "service"))
    for w in rec.get("web") or []:
        parts.append(str(w.get("server") or ""))
        parts.extend(str(t) for t in (w.get("tech") or []))
    parts.extend(str(t) for t in (rec.get("os_texts") or []))   # banner-script text, HTTP Server headers (nmap)
    return from_texts(parts)


# ------------------------------------------------------------------ OS evidence from nmap and internet databases
# How each kind of evidence ranks, strongest first. A weaker source never replaces a stronger one (db.better_os).
#   host    the host named its own OS over SMB / NTLM / RDP (smb-os-discovery, rdp-ntlm-info, *-ntlm-info)
#   nessus  imported Nessus OS detection
#   nmap    nmap -O TCP/IP stack fingerprint (needs raw packets: not on Docker Desktop)
#   service nmap -sV matched a service signature that names the OS (ostype="Windows", cpe:/o:...)
#   banner  an OS name appears in a banner or HTTP Server header (Apache/2.4.41 (Ubuntu))
#   passive Shodan InternetDB lists an OS CPE for the address; never confirmed by our own scan
SOURCES = ("host", "nessus", "nmap", "service", "banner", "passive")
_RANK = {s: len(SOURCES) - i for i, s in enumerate(SOURCES)}
GENERIC = {"linux", "windows", "unix", "bsd"}

# Linux distributions and Windows editions belong to a family: a generic family name from a strong source is refined
# by a specific one from a weaker source (nmap -sV says "Linux", the SSH banner says Ubuntu -> "Ubuntu").
_LINUX = ("ubuntu", "raspbian", "debian", "fedora", "centos", "red hat", "amazon linux", "almalinux", "rocky", "suse",
          "alpine", "linux", "android", "openwrt")


def rank(src):
    return _RANK.get(str(src or "").lower(), 0)


def family(name):
    n = str(name or "").lower()
    if "windows" in n:
        return "windows"
    if any(k in n for k in _LINUX):
        return "linux"
    if "bsd" in n:
        return "bsd"
    if n.startswith("unix") or "samba" in n:
        return "unix"
    return n


# Windows builds (the third part of NTLM's Product_Version) -> release names. A client and a server release share a
# build number, so both are named.
WINDOWS_BUILDS = {
    2600: "Windows XP", 3790: "Windows Server 2003", 6001: "Windows Vista / Server 2008", 6002: "Windows Vista / Server 2008",
    6003: "Windows Server 2008", 7600: "Windows 7 / Server 2008 R2", 7601: "Windows 7 / Server 2008 R2",
    9200: "Windows 8 / Server 2012", 9600: "Windows 8.1 / Server 2012 R2", 10240: "Windows 10 1507",
    10586: "Windows 10 1511", 14393: "Windows 10 1607 / Server 2016", 15063: "Windows 10 1703", 16299: "Windows 10 1709",
    17134: "Windows 10 1803", 17763: "Windows 10 1809 / Server 2019", 18362: "Windows 10 1903", 18363: "Windows 10 1909",
    19041: "Windows 10 2004", 19042: "Windows 10 20H2", 19043: "Windows 10 21H1", 19044: "Windows 10 21H2",
    19045: "Windows 10 22H2", 20348: "Windows Server 2022", 22000: "Windows 11 21H2", 22621: "Windows 11 22H2",
    22631: "Windows 11 23H2", 25398: "Windows Server 23H2", 26100: "Windows 11 24H2 / Server 2025",
}


def windows_from_build(ver):
    """'10.0.17763' -> 'Windows 10 1809 / Server 2019'; '' for anything that is not a Windows version string."""
    m = re.match(r"^\s*(\d+)\.(\d+)\.(\d+)", str(ver or ""))
    if not m:
        return ""
    return WINDOWS_BUILDS.get(int(m.group(3))) or f"Windows (build {m.group(1)}.{m.group(2)}.{m.group(3)})"


# cpe:/o:<vendor>:<product> -> display name, for the products whose CPE spelling reads badly
_CPE_PRODUCTS = {
    "linux_kernel": "Linux", "ubuntu_linux": "Ubuntu", "debian_linux": "Debian", "enterprise_linux": "Red Hat Enterprise Linux",
    "fedora": "Fedora", "centos": "CentOS", "freebsd": "FreeBSD", "openbsd": "OpenBSD", "netbsd": "NetBSD",
    "mac_os_x": "macOS", "macos": "macOS", "iphone_os": "iOS", "android": "Android", "ios": "Cisco IOS", "ios_xe": "Cisco IOS XE",
    "ios_xr": "Cisco IOS XR", "nx-os": "Cisco NX-OS", "adaptive_security_appliance_software": "Cisco ASA",
    "junos": "Juniper Junos", "screenos": "Juniper ScreenOS", "fortios": "Fortinet FortiOS", "pan-os": "Palo Alto PAN-OS",
    "routeros": "MikroTik RouterOS", "vxworks": "VxWorks", "esxi": "VMware ESXi", "esx": "VMware ESX", "solaris": "Solaris",
    "sunos": "SunOS", "aix": "IBM AIX", "hp-ux": "HP-UX", "openwrt": "OpenWrt", "windows": "Windows",
    "big-ip": "F5 BIG-IP", "tmos": "F5 BIG-IP TMOS", "eos": "Arista EOS", "comware": "HPE Comware", "vrp": "Huawei VRP",
}


def from_cpe(cpe):
    """Display name for one operating-system CPE (cpe:/o:...), '' for an application or hardware CPE."""
    parts = str(cpe or "").strip().lower().split(":")
    if len(parts) < 4 or parts[0] != "cpe" or parts[1] != "/o":
        return ""
    vendor, product = parts[2], parts[3]
    version = parts[4] if len(parts) > 4 else ""
    if vendor == "microsoft" and product.startswith("windows"):
        rest = product[len("windows"):].strip("_")
        name = "Windows" + (" " + " ".join(w.upper() if w in ("xp", "nt", "r2") else w.capitalize() for w in rest.split("_")) if rest else "")
        if version and version not in ("-", "*"):
            name += " " + (version.upper() if re.fullmatch(r"r2|sp\d", version) else version)
        return name.replace("Server Server", "Server")
    name = _CPE_PRODUCTS.get(product)
    if not name:
        words = [w for w in re.split(r"[_]+", product) if w]
        name = " ".join(w if any(c.isdigit() for c in w) else w.capitalize() for w in words)
        if vendor and vendor not in product:
            name = vendor.capitalize() + " " + name
    if version and version not in ("-", "*") and name not in ("Linux",):
        name += " " + version
    return name


def from_ostype(ostype):
    """nmap -sV's ostype attribute ('Windows', 'Linux', 'IOS', 'Mac OS X') as a display name."""
    t = str(ostype or "").strip()
    return {"ios": "Cisco IOS", "mac os x": "macOS", "unix": "Unix"}.get(t.lower(), t)


_NTLM_SCRIPTS = ("rdp-ntlm-info", "http-ntlm-info", "smtp-ntlm-info", "imap-ntlm-info", "pop3-ntlm-info",
                 "telnet-ntlm-info", "ms-sql-ntlm-info", "nntp-ntlm-info")
HOST_SCRIPTS = ("smb-os-discovery",) + _NTLM_SCRIPTS   # NSE scripts in which the host names its own OS


def from_script(sid, output, elems=None):
    """(OS name, evidence line) a host reported about itself in one NSE script, or ('', '')."""
    elems = elems or {}
    text = str(output or "")
    if sid == "smb-os-discovery":
        name = (elems.get("os") or "").strip()
        if not name:
            m = re.search(r"^\s*OS:\s*(.+?)\s*$", text, re.M)
            name = m.group(1) if m else ""
        name = re.sub(r"\s*\(.*\)\s*$", "", name).strip() if name.lower().startswith("windows") else name.strip()
        lanman = (elems.get("lanmanager") or "").strip()
        if name.lower() == "unix" and "samba" in lanman.lower():
            name = f"Unix ({lanman})"
        return (name, f"smb-os-discovery: {elems.get('os') or name}") if name else ("", "")
    if sid in _NTLM_SCRIPTS:
        ver = (elems.get("Product_Version") or "").strip()
        if not ver:
            m = re.search(r"Product_Version:\s*([\d.]+)", text)
            ver = m.group(1) if m else ""
        name = windows_from_build(ver)
        return (name, f"{sid}: Product_Version {ver}") if name else ("", "")
    return "", ""


def http_header_texts(output):
    """Server / X-Powered-By lines of an http-headers script output: the part of it that can name an OS."""
    return [ln.strip() for ln in str(output or "").splitlines()
            if re.match(r"\s*(server|x-powered-by|x-aspnet-version|microsoftsharepointteamservices)\s*:", ln, re.I)]


def pick(cands):
    """Best (name, source, detail) out of evidence triples: strongest source first, then a specific name over a
    generic one in the same family. A generic winner ('Linux', 'Windows') borrows the specific name of a weaker source
    of the same family ('Ubuntu' from an SSH banner) and says so in the detail."""
    cands = [(str(n).strip(), str(s or ""), str(d or "")) for n, s, d in cands if n and str(n).strip()]
    if not cands:
        return "", "", ""
    cands.sort(key=lambda c: (-rank(c[1]), c[0].lower() in GENERIC))
    name, src, detail = cands[0]
    if name.lower() in GENERIC:
        for n2, s2, d2 in cands[1:]:
            if n2.lower() not in GENERIC and family(n2) == family(name):
                return n2, src, f"{detail}; {d2}" if d2 else detail
    return name, src, detail
