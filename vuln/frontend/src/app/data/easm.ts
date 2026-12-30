/**
 * External ASM data layer (owner: easm area).
 *
 * Modelled on the Aether EASM SQLite schema (easm/db.py): targets (seeds), scans + phases + command artifacts,
 * engine failures, remote scanner nodes, hosts, ports, web services, TLS certificates, findings (vulns), baseline +
 * changes, alerts + delivery, sub-domains, DNS records, takeovers, identities, leaked credentials, remediation actions,
 * attribution candidates, validation campaigns, scan policies and settings.
 *
 *
 * Connected mode: live/easm.ts maps the real /api/easm routes onto these types (pages/easm/store.ts picks the source).
 *
 * Host identity is (surface, LOB, IP) for internal seeds and the IP for external ones. Console assets are linked by
 * IP *within the host's LOB*; assets are never merged by IP, and an IP that maps to several assets is shown as ambiguous.
 */
import { createSlice, uid } from "./store";
import { mulberry32, pick, int, chance, DAY, daysAgo, type Rng } from "./rng";
import { lobsSlice, type Asset, type Lob } from "./core";

/* =========================================================================================== types */
export type EaSev = "critical" | "high" | "medium" | "low" | "info";
export const SEVS: EaSev[] = ["critical", "high", "medium", "low", "info"];
export const SEV_RANK: Record<EaSev, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
export type TargetKind = "cidr" | "range" | "ip" | "host" | "domain" | "asn";
export type ScanProfile = "fast" | "standard" | "thorough";
export type ScanMode = "passive" | "fast" | "full" | "nessus" | "openvas";

export interface EaTarget {
  id: string; label: string; kind: TargetKind; value: string; owner: string; lob: string; tags: string[];
  enabled: boolean; scheduleMinutes: number; maxIps: number; profile: ScanProfile; surface: "external" | "internal";
  scannerId?: string; note: string; createdAt: string; createdBy: string; scopeSize: number;
  lastScanAt?: string; lastScanId?: string; lastScanStatus?: string; expandedFrom?: string;
  /** Rapid7-style seed state: an allowed seed is scanned; a blocked seed is kept (with a reason) and never receives packets. */
  status?: "allowed" | "blocked"; blockReason?: string; source?: "manual" | "attribution" | "asn" | "import" | "api";
}
export interface ScanPhase { key: PhaseKey; label: string; status: "pending" | "running" | "done" | "skipped" | "failed"; engines: string[]; durationMs?: number; found?: number }
export interface ScanLog { at: string; phase: PhaseKey; level: "info" | "warn" | "error"; text: string }
export interface ScanArtifact { id: string; phase: PhaseKey; tool: string; command: string; exitCode: number; durationMs: number; bytesOut: number; truncated: boolean; timedOut: boolean; output: string; ip?: string }
export interface EaScan {
  id: string; num: number; targetId?: string; scope: string; mode: ScanMode; deep: boolean; policy: "ondemand" | "weekly";
  trigger: "manual" | "schedule" | "seed-added" | "weekly" | "remote";
  status: "queued" | "running" | "completed" | "failed" | "cancelled"; startedAt: string; finishedAt?: string;
  progress: number; phases: ScanPhase[]; ipsTotal: number; ipsUp: number; portsFound: number; vulnsFound: number; changes: number;
  nodeId: string; message: string; skipped: { engine: string; reason: string }[]; logs: ScanLog[]; artifacts: ScanArtifact[]; assetIps?: string[];
}
export interface EngineFailure { id: string; scanId: string; targetId?: string; ip: string; engine: string; error: string; status: "failed" | "retrying" | "resolved"; attempts: number; at: string }
export interface ScannerNode {
  id: string; name: string; status: "online" | "busy" | "offline"; version: string; lastSeen?: string; lastIp?: string; tokenHint: string;
  createdAt: string; createdBy: string; queue: number; site: string; note: string; builtIn?: boolean; os: string; cpu: number; maxConcurrent: number;
}
export interface HostIntel {
  vt?: { malicious: number; suspicious: number; harmless: number; undetected: number; at: string };
  internetdb?: { ports: number[]; cpes: string[]; tags: string[]; vulns: string[] };
  rdap?: { netname: string; handle: string; registry: string; range: string; abuse: string; updated: string };
  bgp?: { prefix: string; asn: string; holder: string; peers: number; visible: boolean };
}
export type TestingStatus = "approved" | "not-reviewed" | "rejected" | "not-approved" | "saas" | "unknown";
export type Validation = "validated" | "likely" | "unvalidated" | "false-positive";
export type Attribution = "owned" | "third-party" | "out-of-scope" | "unverified";
export interface EaHost {
  id: string; ip: string; targetId: string; surface: "external" | "internal"; hostname: string; os: string; up: boolean;
  firstSeen: string; lastSeen: string; risk: number; asn: string; asnHolder: string; netname: string; country: string; org: string;
  cloud?: string; cdn?: string; watched: boolean; owner?: string; lob?: string; tags: string[]; attribution: Attribution; intel: HostIntel; role: string;
  testing?: TestingStatus; criticality?: number;
}
export interface EaPort {
  id: string; hostId: string; ip: string; port: number; proto: "tcp" | "udp" | "sctp"; service: string; product: string; version: string;
  state: "open" | "closed"; firstSeen: string; lastSeen: string; baselined: boolean; risk: number; banner?: string; tls?: boolean; title?: string;
}
export interface EaWeb {
  id: string; hostId: string; ip: string; port: number; scheme: "http" | "https"; url: string; status: number; title: string; server: string;
  tech: string[]; headers: string[]; missingHeaders: string[]; tlsGrade?: Grade; cdn?: string; waf?: string; shot: number; shotFile?: string; firstSeen: string; lastSeen: string;
  pages: { url: string; title: string; status: number }[]; api?: boolean; login?: boolean;
}
export type Grade = "A+" | "A" | "B" | "C" | "D" | "F";
export interface EaCert {
  id: string; hostId: string; ip: string; port: number; cn: string; sans: string[]; issuer: string; notBefore: string; notAfter: string;
  grade: Grade; protocols: string[]; keyAlg: string; sigAlg: string; selfSigned: boolean; weakCiphers: string[]; serial: string;
}
export const CATEGORIES = ["Outdated software", "Weak cryptography", "Security headers", "Information disclosure", "Misconfiguration", "Exposed service/interface", "Subdomain takeover"] as const;
export type Category = typeof CATEGORIES[number];
export type Triage = "open" | "in-progress" | "accepted" | "false-positive" | "fixed";
export interface EaFinding {
  id: string; hostId: string; ip: string; port?: number; vulnId: string; name: string; severity: EaSev; cvss: number; epss: number; kev: boolean;
  category: Category; engines: string[]; verdict: "Active" | "Passive"; status: Triage; baselined: boolean; firstSeen: string; lastSeen: string;
  evidence: { matched: string; request?: string; response?: string; output: string }; remediation: string; remark?: string; ticketId?: string;
  telco?: string; cwe?: string; references: string[];
  validation?: Validation; validationLog?: { at: string; by: string; text: string }[]; exploit?: "Weaponized" | "PoC" | "Unproven"; owner?: string; dueAt?: string; pushedAt?: string;
}
export type ChangeKind = "new_port" | "closed_port" | "service_change" | "new_host" | "host_down" | "new_vuln" | "fixed_vuln" | "cert_expiry" | "new_subdomain" | "new_cert";
export interface EaChange { id: string; at: string; hostId?: string; ip: string; port?: number; kind: ChangeKind; severity: EaSev; detail: string; before?: string; after?: string; scanId?: string; acknowledged: boolean }
export interface AlertDelivery { channel: string; status: "sent" | "failed" | "skipped"; detail: string }
export interface EaAlert { id: string; at: string; kind: ChangeKind; severity: EaSev; hostId?: string; ip: string; port?: number; title: string; detail: string; status: "open" | "ack" | "closed"; changeId?: string; ackedAt?: string; remark?: string; delivery: AlertDelivery[] }
export interface EaChannel { id: string; kind: "webhook" | "teams" | "splunk"; name: string; url: string; enabled: boolean; minSeverity: EaSev; token?: string; index?: string; sourcetype?: string; verifyTls: boolean; lastTest?: { at: string; ok: boolean; detail: string } }
export interface EaDomain { id: string; domain: string; targetId?: string; registrar: string; created: string; expires: string; nameservers: string[]; status: string[]; dnssec: boolean; lob: string; registrant?: string; spf?: string; dmarc?: string; testing?: TestingStatus }
export interface EaSubdomain { id: string; host: string; domainId: string; ips: string[]; source: string[]; cname?: string; firstSeen: string; lastSeen: string; attribution: Attribution; live: boolean; testing?: TestingStatus }
export interface EaDns { id: string; host: string; type: "A" | "AAAA" | "CNAME" | "MX" | "TXT" | "NS"; value: string; lastSeen: string }
export interface EaTakeover { id: string; host: string; cname: string; service: string; severity: EaSev; fingerprint: "confirmed" | "likely" | "dns-only"; confidence: "high" | "medium" | "low"; state: "open" | "acknowledged" | "resolved" | "ignored"; evidence: string; firstSeen: string; lastSeen: string }
export interface AttributionCandidate { id: string; kind: "domain" | "ip" | "netblock" | "subdomain"; value: string; reason: string; signals: string[]; confidence: number; seed: string; status: "pending" | "accepted" | "rejected"; proposedAt: string; lob?: string }
export interface EaIdentity { id: string; value: string; type: "email" | "account"; source: string; context: string; privileged: boolean; firstSeen: string; domain: string }
export interface LeakedCred { id: string; account: string; domain: string; source: string; breachDate: string; firstSeen: string; status?: "new" | "reset" | "ignored"; privileged?: boolean; exposure?: "plaintext" | "hash" | "cookie" | "unknown" }
export interface ReconEvent { id: string; type: "CODE_REPOSITORY" | "STORAGE_BUCKET" | "SOCIAL" | "MOBILE_APP" | "AZURE_TENANT" | "EMAIL_ADDRESS" | "DNS_NAME_SISTER"; value: string; source: string; at: string; note: string }
export interface RemediationItem { sig: string; owner: string; status: "open" | "in-progress" | "done"; dueAt?: string; note: string; updatedAt: string }
export interface Campaign {
  id: string; name: string; technique: string; target: string; mode: "Fully Automated" | "Step-by-step"; region: string; timeoutMinutes: number;
  status: "ready" | "running" | "completed" | "stopped"; progress: number; stepIndex: number; steps: { label: string; status: "pending" | "done" | "blocked" | "running"; note?: string }[];
  findings: number; createdAt: string; lastRunAt?: string;
}
export interface SavedQuery { id: string; name: string; type: QueryType; conditions: QueryCond[]; by: string; shipped?: boolean; lastRun?: string }
export type QueryType = "Hosts" | "Services" | "Web apps" | "Certificates" | "Findings" | "Subdomains";
export interface QueryCond { field: string; op: "is" | "is not" | "contains" | ">=" | "<=" | "in list" | "not in list"; value: string }
export interface RefList { id: string; name: string; type: "IP" | "Port" | "Domain" | "Text"; values: string[]; description: string; updatedAt: string }
export interface Workflow { id: string; name: string; description: string; types: QueryType[]; action: "ticket" | "notify" | "tag" | "owner" | "rescan"; param: string; enabled: boolean; shipped?: boolean; runs: { at: string; items: number; detail: string }[] }
export interface AuditEntry { id: string; at: string; actor: string; action: string; target: string; ok: boolean }
export interface Snapshot { at: string; score: number; hosts: number; services: number; web: number; open: number; critical: number; kev: number; certsExpiring: number; telco: number }

/* =========================================================================================== phases & engines */
export type PhaseKey = "discovery" | "ports" | "services" | "web" | "tls" | "vulns" | "screenshots";
export const PHASES: { key: PhaseKey; label: string; engines: string[]; what: string }[] = [
  { key: "discovery", label: "Discovery", engines: ["internetdb", "crtsh", "subfinder", "dnsx"], what: "Passive lookups and sub-domain enumeration; no packets to the target." },
  { key: "ports", label: "Port sweep", engines: ["masscan", "naabu"], what: "SYN sweep of top ports, with a full 65,535 sweep when the seed is due for one." },
  { key: "services", label: "Service ID", engines: ["nmap"], what: "nmap -sV on swept ports plus major/telecom ports; UDP pass on the telecom set." },
  { key: "web", label: "Web", engines: ["httpx", "katana", "wafw00f"], what: "Status, title, tech fingerprint, security headers, CDN/WAF, crawl." },
  { key: "tls", label: "TLS", engines: ["tlsx", "sslscan", "testssl"], what: "Certificates, protocol versions, cipher suites and grade." },
  { key: "vulns", label: "Vulnerabilities", engines: ["nuclei", "nmap-vulners", "nikto"], what: "Non-intrusive templates, version-matched CVEs, safe web checks; deep scan when due." },
  { key: "screenshots", label: "Screenshots", engines: ["httpx-screenshot"], what: "Landing-page screenshots and an HTML mirror of each web service." },
];
export const ALL_ENGINES = ["internetdb", "crtsh", "subfinder", "dnsx", "masscan", "naabu", "nmap", "httpx", "katana", "wafw00f", "tlsx", "sslscan", "testssl", "nuclei", "nmap-vulners", "nikto", "openvas", "httpx-screenshot"];

/* =========================================================================================== telecom knowledge */
export interface TelcoRule { key: string; short: string; plane: string; element: string; severity: EaSev; risk: string; guidance: string; ports?: { port: number; proto: "tcp" | "udp" | "sctp" }[]; match?: RegExp }
/** Telecom signalling, OAM and management interfaces that should never be reachable from the internet.
 *  The guidance text is our own summary of operator-community practice (GSMA FS-series style). */
export const TELCO: TelcoRule[] = [
  { key: "ss7", short: "SS7 / SIGTRAN", plane: "Signalling", element: "STP / signalling gateway", severity: "critical", ports: [{ port: 2905, proto: "sctp" }, { port: 2905, proto: "tcp" }, { port: 14001, proto: "sctp" }, { port: 3565, proto: "sctp" }],
    risk: "SIGTRAN (M3UA/SUA/M2PA) carries SS7 MAP traffic. Reachable from the internet it allows location tracking, SMS interception and fraud against subscribers.",
    guidance: "Keep SIGTRAN links on dedicated signalling transport (private interconnect or IPX) only, filter at the STP with an SS7 firewall, and allow only known peer point codes (the intent of GSMA FS.11)." },
  { key: "diameter", short: "Diameter", plane: "Signalling", element: "HSS / PCRF / DRA", severity: "critical", ports: [{ port: 3868, proto: "tcp" }, { port: 3868, proto: "sctp" }, { port: 5868, proto: "tcp" }],
    risk: "Diameter (S6a, Gx, Gy) authenticates subscribers and sets policy and charging. An open listener invites spoofed requests and denial of service on the core.",
    guidance: "Terminate roaming Diameter on an edge agent (DEA) behind a signalling firewall, require IPsec/TLS to known peers, and never expose HSS/PCRF directly (FS.19 intent)." },
  { key: "gtp", short: "GTP-C / GTP-U", plane: "Mobile core", element: "SGW / PGW / UPF", severity: "critical", ports: [{ port: 2123, proto: "udp" }, { port: 2152, proto: "udp" }, { port: 3386, proto: "udp" }],
    risk: "GTP control and user plane tunnels carry session set-up and subscriber traffic. Exposure allows session hijack, tunnel injection and DoS of packet core nodes.",
    guidance: "Only allow GTP from roaming partners over GRX/IPX, place a GTP firewall on S5/S8 and drop GTP at the internet edge (FS.20 intent)." },
  { key: "pfcp", short: "PFCP", plane: "Mobile core", element: "SMF / UPF (CUPS, 5G)", severity: "critical", ports: [{ port: 8805, proto: "udp" }],
    risk: "PFCP (N4/Sx) lets the control plane program the user plane. A reachable UPF can be told to drop, mirror or redirect subscriber sessions.",
    guidance: "N4 belongs on an isolated transport network between SMF and UPF; block 8805/udp everywhere else and authenticate peers." },
  { key: "ngap", short: "S1-AP / NG-AP", plane: "RAN backhaul", element: "MME / AMF", severity: "critical", ports: [{ port: 36412, proto: "sctp" }, { port: 38412, proto: "sctp" }],
    risk: "S1-MME and N2 carry RAN-to-core signalling. Reachable endpoints let an attacker pose as a base station.",
    guidance: "Carry backhaul in IPsec tunnels to a security gateway (SEG); never route S1/N2 to the public internet." },
  { key: "sip", short: "SIP", plane: "Voice / IMS", element: "P-CSCF / SBC", severity: "high", ports: [{ port: 5060, proto: "udp" }, { port: 5060, proto: "tcp" }, { port: 5061, proto: "tcp" }],
    risk: "Open SIP endpoints are scanned constantly for extension enumeration, registration hijack and toll fraud.",
    guidance: "Expose SIP only through a hardened SBC with rate limits, topology hiding and allow-lists for trunk peers; prefer SIP over TLS." },
  { key: "smpp", short: "SMPP", plane: "Messaging", element: "SMSC / SMS gateway", severity: "high", ports: [{ port: 2775, proto: "tcp" }],
    risk: "SMPP binds submit SMS at scale; a reachable SMSC is used for spam, smishing and grey-route fraud.",
    guidance: "Restrict binds to contracted aggregators by source IP and TLS, with per-account throughput limits." },
  { key: "mgw", short: "H.248 / MGCP", plane: "Voice / IMS", element: "Media gateway controller", severity: "high", ports: [{ port: 2944, proto: "tcp" }, { port: 2427, proto: "udp" }],
    risk: "Media gateway control can tear down or redirect voice calls.", guidance: "Keep gateway control on the private voice core network." },
  { key: "radius", short: "RADIUS", plane: "AAA", element: "AAA server", severity: "high", ports: [{ port: 1812, proto: "udp" }, { port: 1813, proto: "udp" }],
    risk: "RADIUS uses shared secrets over UDP; exposure enables secret brute force and accounting tampering.", guidance: "Restrict to NAS/BNG peers, move to RadSec (RADIUS over TLS) for untrusted paths." },
  { key: "tr069", short: "TR-069 / CWMP", plane: "OAM", element: "ACS (CPE management)", severity: "high", ports: [{ port: 7547, proto: "tcp" }],
    risk: "The auto-configuration server can push firmware and config to every customer router; an exposed ACS or CPE listener is a mass-compromise path.",
    guidance: "Serve CWMP over HTTPS with mutual authentication, restrict to the CPE address pools and never expose the ACS admin UI." },
  { key: "netconf", short: "NETCONF", plane: "OAM", element: "Network element", severity: "high", ports: [{ port: 830, proto: "tcp" }],
    risk: "NETCONF changes network-element configuration directly.", guidance: "OAM interfaces belong on an out-of-band management network reachable only from jump hosts." },
  { key: "snmp", short: "SNMP", plane: "OAM", element: "NMS / network element", severity: "high", ports: [{ port: 161, proto: "udp" }, { port: 162, proto: "udp" }],
    risk: "SNMP v1/v2c uses clear-text community strings; 'public' often reveals full topology and sometimes allows writes.", guidance: "Use SNMPv3 with authPriv, filter to the NMS, and remove default communities." },
  { key: "bgp", short: "BGP", plane: "Routing", element: "PE / border router", severity: "high", ports: [{ port: 179, proto: "tcp" }],
    risk: "A BGP listener open to anyone invites session resets and route-injection attempts.", guidance: "Allow TCP/179 only from configured neighbours, use TCP-AO/MD5 and GTSM." },
  { key: "bmc", short: "BMC (iLO / iDRAC / IPMI)", plane: "Out-of-band", element: "Server BMC", severity: "critical", ports: [{ port: 623, proto: "udp" }], match: /\b(ilo|idrac|ipmi|bmc|supermicro|xclarity)\b/i,
    risk: "Baseboard controllers give full hardware control (power, console, virtual media). IPMI 2.0 leaks password hashes by design.",
    guidance: "BMCs must sit on a dedicated management VLAN with no internet route; disable IPMI-over-LAN where not needed." },
  { key: "ems", short: "Vendor EMS / OSS console", plane: "OAM", element: "Element / network manager", severity: "high", match: /\b(enm|netact|imaster|u2000|u2020|netnumen|element manager|oss-rc|nfm-p)\b/i,
    risk: "Element managers control thousands of RAN and core nodes; a reachable login page is a single credential away from network-wide impact.",
    guidance: "Publish EMS/OSS only through VPN or zero-trust access with MFA, never directly on the internet." },
];
export function telcoClassify(port: number, proto: string, service = "", product = "", title = ""): TelcoRule | undefined {
  const text = `${service} ${product} ${title}`;
  return TELCO.find((t) => t.ports?.some((p) => p.port === port && (p.proto === proto || (p.proto === "sctp" && proto === "tcp")))) ?? TELCO.find((t) => t.match && t.match.test(text));
}

/* =========================================================================================== scope parsing */
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
export const ipNum = (ip: string) => ip.split(".").reduce((a, o) => a * 256 + Number(o), 0);
export const numIp = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
export const hostIdFor = (ip: string, internalLob?: string) => (internalLob ? `h-${internalLob}-` : "h-") + ip.replace(/[^0-9a-fA-F]/g, "-");
export interface ParsedScope { kind?: TargetKind; size: number; error?: string; span?: [number, number]; normalized: string }
export function parseScope(raw: string): ParsedScope {
  const v = raw.trim();
  if (!v) return { size: 0, error: "Enter an IP, CIDR, range, host name, domain or ASN", normalized: v };
  if (v.length > 260) return { size: 0, error: "Too long (260 characters max)", normalized: v };
  const asn = v.match(/^as(?:n:?)?\s*(\d{1,10})$/i);
  if (asn) return { kind: "asn", size: 0, normalized: `AS${asn[1]}` };
  const cidr = v.match(/^([\d.]+)\/(\d{1,2})$/);
  if (cidr) {
    if (!IPV4.test(cidr[1])) return { size: 0, error: "Not a valid IPv4 network address", normalized: v };
    const bits = Number(cidr[2]);
    if (bits > 32) return { size: 0, error: "Prefix length must be 0–32", normalized: v };
    const size = 2 ** (32 - bits);
    const start = Math.floor(ipNum(cidr[1]) / size) * size;
    if (start !== ipNum(cidr[1])) return { size: 0, error: `Host bits set — did you mean ${numIp(start)}/${bits}?`, normalized: v };
    return { kind: "cidr", size, span: [start, start + size - 1], normalized: v };
  }
  const range = v.match(/^([\d.]+)\s*-\s*([\d.]+)$/);
  if (range) {
    const a = range[1]; let b = range[2];
    if (!IPV4.test(a)) return { size: 0, error: "Range start is not a valid IPv4 address", normalized: v };
    if (/^\d{1,3}$/.test(b)) b = a.split(".").slice(0, 3).join(".") + "." + b;
    if (!IPV4.test(b)) return { size: 0, error: "Range end is not a valid IPv4 address", normalized: v };
    const s = ipNum(a), e = ipNum(b);
    if (e < s) return { size: 0, error: "Range end is before its start", normalized: v };
    return { kind: "range", size: e - s + 1, span: [s, e], normalized: `${a}-${b}` };
  }
  if (IPV4.test(v)) return { kind: "ip", size: 1, span: [ipNum(v), ipNum(v)], normalized: v };
  if (/^[0-9a-f:]+(\/\d{1,3})?$/i.test(v) && v.includes(":")) {
    const bits = Number(v.split("/")[1] ?? 128);
    return bits >= 128 ? { kind: "ip", size: 1, normalized: v.toLowerCase() } : { kind: "cidr", size: bits >= 112 ? 2 ** (128 - bits) : Number.MAX_SAFE_INTEGER, normalized: v.toLowerCase() };
  }
  if (/^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i.test(v)) {
    const labels = v.toLowerCase().split(".");
    const twoPartTld = /^(co|com|net|org|gov|ac)\.[a-z]{2}$/.test(labels.slice(-2).join("."));
    return { kind: labels.length === 2 || (twoPartTld && labels.length === 3) ? "domain" : "host", size: 1, normalized: v.toLowerCase() };
  }
  return { size: 0, error: "Not a valid IP, CIDR, range, host name, domain or ASN", normalized: v };
}
/** Existing seeds that already cover all of `value`, and seeds that lie inside it. Internal seeds only collide within their LOB
 *  (lines of business reuse private ranges). */
export function scopeOverlap(value: string, surface: "external" | "internal", lob: string, targets: EaTarget[], ignoreId?: string) {
  const p = parseScope(value);
  const covering: EaTarget[] = [], inside: EaTarget[] = [];
  for (const t of targets) {
    if (t.id === ignoreId || t.surface !== surface || (surface === "internal" && t.lob !== lob)) continue;
    if (!p.span) { if (t.value.toLowerCase() === p.normalized.toLowerCase()) covering.push(t); continue; }
    const ts = parseScope(t.value).span;
    if (!ts) continue;
    if (ts[0] <= p.span[0] && p.span[1] <= ts[1]) covering.push(t);
    else if (p.span[0] <= ts[0] && ts[1] <= p.span[1]) inside.push(t);
  }
  return { covering, inside };
}
/** Announced prefixes for an ASN. */
export function asnPrefixes(asn: string): { cidr: string; addresses: number }[] {
  const n = Number(asn.replace(/\D/g, "")) || 1;
  const r = mulberry32(n);
  const bases = ["192.0.2", "198.51.100", "203.0.113"];
  return Array.from({ length: 3 + (n % 4) }, (_, i) => {
    const bits = pick(r, [24, 25, 26, 27]);
    const size = 2 ** (32 - bits);
    const base = bases[i % 3];
    const start = Math.floor((int(r, 0, 255 - size + 1)) / size) * size;
    return { cidr: `${base}.${start}/${bits}`, addresses: size };
  }).filter((x, i, a) => a.findIndex((y) => y.cidr === x.cidr) === i);
}
export const SCHEDULES: { value: number; label: string }[] = [
  { value: 0, label: "Manual only" }, { value: 60, label: "Hourly" }, { value: 360, label: "Every 6 hours" }, { value: 720, label: "Every 12 hours" },
  { value: 1440, label: "Daily" }, { value: 4320, label: "Every 3 days" }, { value: 10080, label: "Weekly" }, { value: 20160, label: "Every 2 weeks" }, { value: 43200, label: "Monthly" },
];
export const scheduleLabel = (m: number) => SCHEDULES.find((s) => s.value === m)?.label ?? (m ? `Every ${m} min` : "Manual only");
/** LOBs EASM hosts and seeds belong to: the demo LOBs, or (live mode) the backend's. */
export const eaLobs = (): Lob[] => (lobsSlice.get());
/** Default LOB for a new seed or target: demo the IT LOB; live the first live LOB (or none). */
export const defaultEaLob = (): string => (eaLobs()[0]?.id ?? "");
export const lobName = (id?: string) => eaLobs().find((l) => l.id === id)?.name ?? (id || "Unassigned");
export const lobColor = (id?: string) => eaLobs().find((l) => l.id === id)?.color ?? "var(--ink-4)";





/* =========================================================================================== scan builder & simulator */
const CMD: Record<PhaseKey, (ip: string, scope: string) => [string, string][]> = {
  discovery: (ip, scope) => [["internetdb", `GET https://internetdb.shodan.io/${ip}`], ["crtsh", `GET https://crt.sh/?q=%25.${scope.includes(".") && !/^\d/.test(scope) ? scope : "telecomsec.example"}&output=json`], ["subfinder", `subfinder -d telecomsec.example -silent -all`]],
  ports: (_ip, scope) => [["masscan", `masscan ${scope} -p1-65535 --rate 3000 --wait 5 -oJ -`]],
  services: (ip) => [["nmap", `nmap -sV -Pn --version-light -p 22,80,443,2905,3868,5060,8443 ${ip} -oX -`], ["nmap", `nmap -sU -Pn -p 53,161,500,2123,2152,5060,8805 ${ip}`]],
  web: (ip) => [["httpx", `httpx -u ${ip} -sc -title -td -server -cdn -fr -json`], ["katana", `katana -u https://${ip} -d 2 -jc -silent`]],
  tls: (ip) => [["tlsx", `tlsx -u ${ip}:443 -san -cn -so -tv -json`], ["testssl", `testssl.sh --fast --quiet --jsonfile - ${ip}:443`]],
  vulns: (ip) => [["nuclei", `nuclei -u https://${ip} -severity critical,high,medium -etags intrusive,dos -jsonl`], ["nikto", `nikto -h ${ip} -Tuning 123b -maxtime 300s`]],
  screenshots: (ip) => [["httpx-screenshot", `httpx -u https://${ip} -screenshot -system-chrome`]],
};
function mkScan(o: { num: number; t: EaTarget; startedAt: number; dur: number; status: EaScan["status"]; trigger: EaScan["trigger"]; hosts: number; ports: number; vulns: number; r: Rng }): EaScan {
  const { t, r } = o;
  const running = o.status === "running", queued = o.status === "queued";
  const curIdx = running ? 3 : -1;
  const ip = t.kind === "cidr" || t.kind === "range" ? t.value.split(/[/-]/)[0].replace(/\.0$/, ".1") : t.value;
  const skipped: EaScan["skipped"] = [];
  if (t.profile === "fast") skipped.push({ engine: "katana", reason: "Not in the policy's fast profile" }, { engine: "testssl", reason: "Fast profile runs tlsx only" });
  skipped.push({ engine: "naabu", reason: "Policy uses masscan alone (naabu halves each engine's rate)" });
  if (t.kind === "ip" || t.kind === "host") skipped.push({ engine: "subfinder", reason: "Seed is not a domain" });
  if (o.trigger !== "weekly") skipped.push({ engine: "openvas", reason: "Deep scan not due (next in 9 days)" });
  if (t.surface === "internal") skipped.push({ engine: "internetdb", reason: "Internal surface: passive internet sources do not apply" });
  const phases: ScanPhase[] = PHASES.map((p, i) => ({
    key: p.key, label: p.label, engines: p.engines.filter((e) => !skipped.some((s) => s.engine === e)),
    status: queued ? "pending" : o.status === "failed" && i === 4 ? "failed" : o.status === "failed" && i > 4 ? "skipped" : o.status === "cancelled" && i >= 3 ? "skipped" : running ? (i < curIdx ? "done" : i === curIdx ? "running" : "pending") : "done",
    durationMs: queued || (running && i >= curIdx) ? undefined : int(r, 8, 240) * 1000, found: i === 1 ? o.ports : i === 5 ? o.vulns : i === 0 ? o.hosts : undefined,
  }));
  const logs: ScanLog[] = [], artifacts: ScanArtifact[] = [];
  let at = o.startedAt;
  for (const ph of phases) {
    if (ph.status === "pending") break;
    for (const [tool, command] of CMD[ph.key](ip, t.value)) {
      if (skipped.some((s) => s.engine === tool)) continue;
      at += int(r, 5, 90) * 1000;
      logs.push({ at: new Date(at).toISOString(), phase: ph.key, level: "info", text: `${tool}: ${command}` });
      const failedHere = ph.status === "failed" && tool === "testssl";
      artifacts.push({ id: `ar-${o.num}-${artifacts.length}`, phase: ph.key, tool, command, exitCode: failedHere ? 124 : 0, durationMs: int(r, 300, 90000), bytesOut: int(r, 200, 60000), truncated: chance(r, 0.1), timedOut: failedHere, ip,
        output: failedHere ? "Fatal error: TLS handshake did not complete within 120 s" : tool === "masscan" ? `Discovered open port 443/tcp on ${ip}\nDiscovered open port 22/tcp on ${ip}` : tool === "nmap" ? `PORT     STATE SERVICE  VERSION\n22/tcp   open  ssh      OpenSSH 7.4\n443/tcp  open  ssl/http nginx 1.18.0` : tool === "httpx" ? `https://${ip} [200] [Welcome] [nginx/1.18.0] [jQuery:1.12.4]` : tool === "nuclei" ? `[CVE-2021-23017] [network] [high] ${ip}:443` : "ok" });
      if (ph.status === "failed" && tool === "testssl") logs.push({ at: new Date(at).toISOString(), phase: ph.key, level: "error", text: "testssl timed out after 120 s; scan stopped" });
    }
    if (ph.status === "done") logs.push({ at: new Date(at).toISOString(), phase: ph.key, level: "info", text: `${ph.label} complete${ph.found !== undefined ? ` — ${ph.found} found` : ""}` });
  }
  for (const s of skipped) logs.push({ at: new Date(o.startedAt + 2000).toISOString(), phase: "discovery", level: "warn", text: `Skipped ${s.engine}: ${s.reason}` });
  logs.sort((a, b) => a.at.localeCompare(b.at));
  const done = o.status === "completed" || o.status === "failed" || o.status === "cancelled";
  return {
    id: `sc-${o.num}`, num: o.num, targetId: t.id, scope: t.value, mode: t.profile === "fast" ? "fast" : "full", deep: o.trigger === "weekly", policy: o.trigger === "weekly" ? "weekly" : "ondemand", trigger: o.trigger,
    status: o.status, startedAt: new Date(o.startedAt).toISOString(), finishedAt: done ? new Date(o.startedAt + o.dur).toISOString() : undefined,
    progress: done ? 100 : running ? 52 : 0, phases, ipsTotal: Math.min(t.scopeSize, t.maxIps), ipsUp: o.hosts, portsFound: o.ports, vulnsFound: o.vulns, changes: done ? int(r, 0, 6) : 0,
    nodeId: t.scannerId ?? "local", message: o.status === "failed" ? "testssl timed out; partial results kept" : o.status === "cancelled" ? "Cancelled by user" : running ? "Fingerprinting web services" : queued ? "Waiting for a free slot on the scanner" : "Completed",
    skipped, logs, artifacts,
  };
}

/** Start a scan in demo mode. Returns the scan. */
export function startDemoScan(o: { targetId?: string; mode: ScanMode; deep: boolean; nodeId?: string; assetIps?: string[]; trigger?: EaScan["trigger"] }): EaScan {
  const targets = targetsSlice.get();
  const t = targets.find((x) => x.id === o.targetId) ?? targets.find((x) => x.enabled)!;
  const num = Math.max(1000, ...scansSlice.get().map((s) => s.num)) + 1;
  const scan = mkScan({ num, t, startedAt: Date.now(), dur: 0, status: "queued", trigger: o.trigger ?? "manual", hosts: 0, ports: 0, vulns: 0, r: mulberry32(num) });
  scan.mode = o.mode; scan.deep = o.deep; scan.nodeId = o.nodeId || t.scannerId || "local"; scan.assetIps = o.assetIps;
  if (o.deep) scan.skipped = scan.skipped.filter((s) => s.engine !== "openvas");
  if (o.mode === "passive") scan.phases.forEach((p) => { if (p.key !== "discovery") p.status = "skipped"; });
  if (o.mode === "fast") scan.phases.forEach((p) => { if (["web", "tls", "vulns", "screenshots"].includes(p.key)) p.status = "skipped"; });
  scan.logs = [{ at: new Date().toISOString(), phase: "discovery", level: "info", text: `Queued ${o.mode} scan of ${t.label} (${t.value})${o.assetIps?.length ? ` limited to ${o.assetIps.length} asset(s)` : ""} on ${nodesSlice.get().find((n) => n.id === scan.nodeId)?.name ?? "local"}` },
    ...scan.skipped.map((s) => ({ at: new Date().toISOString(), phase: "discovery" as PhaseKey, level: "warn" as const, text: `Skipped ${s.engine}: ${s.reason}` }))];
  scan.message = "Queued";
  scansSlice.set((l) => [...l, scan]);
  targetsSlice.set((l) => l.map((x) => (x.id === t.id ? { ...x, lastScanStatus: "queued", lastScanId: scan.id } : x)));
  return scan;
}


export const targetsSlice = createSlice<EaTarget[]>("easm3.targets", () => [], { live: () => [] });
export const scansSlice = createSlice<EaScan[]>("easm3.scans", () => [], { live: () => [] });
export const failuresSlice = createSlice<EngineFailure[]>("easm3.failures", () => [], { live: () => [] });
export const nodesSlice = createSlice<ScannerNode[]>("easm3.nodes", () => [], { live: () => [] });
export const hostsSlice = createSlice<EaHost[]>("easm3.hosts", () => [], { live: () => [] });
export const portsSlice = createSlice<EaPort[]>("easm3.ports", () => [], { live: () => [] });
export const webSlice = createSlice<EaWeb[]>("easm3.web", () => [], { live: () => [] });
export const certsSlice = createSlice<EaCert[]>("easm3.certs", () => [], { live: () => [] });
export const findingsSlice = createSlice<EaFinding[]>("easm3.findings", () => [], { live: () => [] });
export const changesSlice = createSlice<EaChange[]>("easm3.changes", () => [], { live: () => [] });
export const alertsSlice = createSlice<EaAlert[]>("easm3.alerts", () => [], { live: () => [] });
export const channelsSlice = createSlice<EaChannel[]>("easm3.channels", () => [], { live: () => [] });
export const domainsSlice = createSlice<EaDomain[]>("easm3.domains", () => [], { live: () => [] });
export const subdomainsSlice = createSlice<EaSubdomain[]>("easm3.subdomains", () => [], { live: () => [] });
export const dnsSlice = createSlice<EaDns[]>("easm3.dns", () => [], { live: () => [] });
export const takeoversSlice = createSlice<EaTakeover[]>("easm3.takeovers", () => [], { live: () => [] });
export const candidatesSlice = createSlice<AttributionCandidate[]>("easm3.candidates", () => [], { live: () => [] });
export const identitiesSlice = createSlice<EaIdentity[]>("easm3.identities", () => [], { live: () => [] });
export const leakedSlice = createSlice<LeakedCred[]>("easm3.leaked", () => [], { live: () => [] });
export const reconSlice = createSlice<ReconEvent[]>("easm3.recon", () => [], { live: () => [] });
export const campaignsSlice = createSlice<Campaign[]>("easm3.campaigns", () => [], { live: () => [] });
export const historySlice = createSlice<Snapshot[]>("easm3.history", () => [], { live: () => [] });
export const auditSlice = createSlice<AuditEntry[]>("easm3.audit", () => [], { live: () => [] });
export const remediationSlice = createSlice<Record<string, RemediationItem>>("easm3.remediation", () => ({}), { live: () => ({}) });
/** Live mode: no baseline until someone accepts the current state. */
export const baselineSlice = createSlice<{ at: string; by: string }>("easm3.baseline", () => ({ at: "", by: "" }), { live: () => ({ at: "", by: "" }) });
export const tagLibrarySlice = createSlice<string[]>("easm3.tags", () => ["priority", "telecom", "cloud", "pci", "decommission", "shadow-it", "partner"], { live: "seed" });

export function logEa(action: string, target: string, actor = "tapasvi@telecomsec.io", ok = true) {
  auditSlice.set((l) => [{ id: uid("au"), at: new Date().toISOString(), actor, action, target, ok }, ...l].slice(0, 500));
}

/* ---------------------------------------------------------------- techniques (validation campaigns) */
export const TECHNIQUES: { key: string; label: string; what: string; steps: string[] }[] = [
  { key: "telecom-signalling", label: "Telecom signalling reachability", what: "Confirms which signalling planes (SIGTRAN, Diameter, GTP, PFCP, SIP) answer from the internet, using scan evidence only.", steps: ["Collect telecom-plane ports from the last scans", "Confirm listener answers (handshake only)", "Map to network element and LOB", "Rank by plane severity", "Raise findings + notify owners"] },
  { key: "kev-edge", label: "KEV on edge devices", what: "Chains a CISA KEV-listed version on a VPN, gateway or mail edge to the exposed login surface — no exploitation.", steps: ["List KEV CVEs on external services", "Confirm version from banner + template", "Check login surface and MFA hints", "Correlate with console asset and EDR", "Open priority findings"] },
  { key: "takeover-chain", label: "Dangling DNS chain", what: "Follows CNAMEs to third-party services and confirms the unclaimed fingerprint.", steps: ["Resolve CNAME chains", "Match provider fingerprints", "HTTP probe candidate", "Assess cookie / CSP scope of parent domain", "Raise takeover findings"] },
  { key: "mgmt-plane", label: "Management plane exposure", what: "Finds BMC, EMS/OSS and NETCONF/SNMP surfaces and checks for default credentials hints (no login attempts).", steps: ["Find management fingerprints", "Check TLS and certificate ownership", "Look for default-credential banners", "Map to asset owner", "Raise findings"] },
];

/* ---------------------------------------------------------------- settings */
export interface SettingDef { key: string; group: string; label: string; help: string; type: "bool" | "number" | "text" | "select" | "secret"; options?: string[]; min?: number; max?: number; def: string | number | boolean }
export const SETTINGS: SettingDef[] = [
  { key: "auto_scan", group: "Pipeline", label: "Background scheduler", help: "Run each seed when its own repeat interval is due.", type: "bool", def: true },
  { key: "weekly_scan_enabled", group: "Pipeline", label: "Weekly scan policy", help: "Re-scan every enabled seed 7 days after its last scan.", type: "bool", def: false },
  { key: "passive_enabled", group: "Pipeline", label: "Passive phase", help: "Internet databases first; no packets to the target.", type: "bool", def: true },
  { key: "fast_enabled", group: "Pipeline", label: "Fast discovery", help: "SYN sweep with masscan / naabu before verification.", type: "bool", def: true },
  { key: "active_enabled", group: "Pipeline", label: "Active verification", help: "nmap service/version scan and nuclei templates.", type: "bool", def: true },
  { key: "udp_enabled", group: "Pipeline", label: "UDP pass", help: "nmap -sU on the major and telecom UDP ports (DNS, SNMP, IKE, SIP, GTP, PFCP).", type: "bool", def: true },
  { key: "os_detect_enabled", group: "Pipeline", label: "OS / device fingerprint", help: "nmap -O on live hosts during verification.", type: "bool", def: true },
  { key: "full_sweep_days", group: "Pipeline", label: "Full 65,535-port sweep every (days)", help: "Other scans sweep the top ports plus everything known open.", type: "number", min: 1, max: 90, def: 30 },
  { key: "deep_recheck_hours", group: "Pipeline", label: "Slow-engine recheck (hours)", help: "Unchanged hosts get nuclei / web / screenshots this often; 0 = every scan.", type: "number", min: 0, max: 168, def: 12 },
  { key: "port_close_misses", group: "Pipeline", label: "Misses before a port closes", help: "Consecutive authoritative scans a port or finding must be missing before it is closed / fixed.", type: "number", min: 1, max: 5, def: 2 },
  { key: "tcp_discovery_engine", group: "Engines", label: "TCP discovery engine", help: "masscan is the fastest raw SYN sweep; both double-check at half the rate each.", type: "select", options: ["masscan", "naabu", "both"], def: "masscan" },
  { key: "nmap_enabled", group: "Engines", label: "nmap", help: "Without nmap the active phase is skipped, never simulated.", type: "bool", def: true },
  { key: "nuclei_enabled", group: "Engines", label: "nuclei", help: "Non-intrusive templates on web and network services.", type: "bool", def: true },
  { key: "nuclei_template_days", group: "Engines", label: "nuclei template refresh (days)", help: "How often detection templates are refreshed.", type: "number", min: 1, max: 30, def: 7 },
  { key: "httpx_enabled", group: "Engines", label: "httpx", help: "Status, title, tech, CDN, security headers.", type: "bool", def: true },
  { key: "tlsx_enabled", group: "Engines", label: "tlsx", help: "Certificate facts on TLS ports.", type: "bool", def: true },
  { key: "sslscan_enabled", group: "Engines", label: "sslscan", help: "Protocol / cipher audit, Heartbleed.", type: "bool", def: true },
  { key: "testssl_enabled", group: "Engines", label: "testssl.sh", help: "Fast protocol and cipher checks on the first TLS port per host.", type: "bool", def: true },
  { key: "nikto_enabled", group: "Engines", label: "nikto", help: "Bounded safe web checks on up to two web ports per host.", type: "bool", def: true },
  { key: "katana_enabled", group: "Engines", label: "katana crawl", help: "Crawl live web services and feed endpoints to nuclei.", type: "bool", def: true },
  { key: "screenshot_enabled", group: "Engines", label: "Screenshots", help: "Landing-page screenshot of each web service.", type: "bool", def: true },
  { key: "takeover_enabled", group: "Engines", label: "Takeover check", help: "Check resolved CNAMEs for dangling third-party services.", type: "bool", def: true },
  { key: "bbot_enabled", group: "Engines", label: "BBOT recursive recon", help: "Slow; finds code repos, buckets, sister domains and apps.", type: "bool", def: false },
  { key: "deep_scan_engine", group: "Engines", label: "Deep scan engine", help: "Nessus / OpenVAS deep vulnerability scan driven by policy.", type: "select", options: ["off", "openvas", "nessus", "nessus,openvas"], def: "openvas" },
  { key: "first_scan_deep", group: "Engines", label: "Deep scan on a seed's first scan", help: "", type: "bool", def: true },
  { key: "deep_scan_biweekly", group: "Engines", label: "Deep scan every 14 days", help: "", type: "bool", def: true },
  { key: "passive_sources", group: "Passive & OSINT", label: "Passive sources", help: "Comma list of per-IP passive lookups.", type: "text", def: "internetdb,crtsh,alienvault,virustotal,abuseipdb,leakix,urlhaus" },
  { key: "subfinder_enabled", group: "Passive & OSINT", label: "subfinder", help: "Passive sub-domain discovery for domain seeds.", type: "bool", def: true },
  { key: "amass_enabled", group: "Passive & OSINT", label: "OWASP Amass", help: "Additional passive enumeration (slow).", type: "bool", def: false },
  { key: "asnmap_enabled", group: "Passive & OSINT", label: "Expand ASN / org seeds", help: "Propose announced CIDRs for an ASN seed before scanning.", type: "bool", def: true },
  { key: "theharvester_enabled", group: "Passive & OSINT", label: "theHarvester", help: "Sub-domains and e-mail identities for domain seeds.", type: "bool", def: false },
  { key: "vt_key", group: "Passive & OSINT", label: "VirusTotal API key", help: "Free v3 key enables IP reputation.", type: "secret", def: "" },
  { key: "otx_key", group: "Passive & OSINT", label: "AlienVault OTX key", help: "Required for OTX passive DNS.", type: "secret", def: "" },
  { key: "securitytrails_key", group: "Passive & OSINT", label: "SecurityTrails key", help: "", type: "secret", def: "" },
  { key: "pdcp_key", group: "Passive & OSINT", label: "ProjectDiscovery Cloud key", help: "Needed for asnmap organisation lookups.", type: "secret", def: "" },
  { key: "max_scope", group: "Limits", label: "Largest seed (addresses)", help: "A seed bigger than this is refused; split it or raise the limit.", type: "number", min: 1, max: 16777216, def: 16777216 },
  { key: "discovery_shard_ips", group: "Limits", label: "Shard size (addresses)", help: "Split a range seed larger than this into shards swept in parallel; 0 = never.", type: "number", min: 0, max: 1048576, def: 65536 },
  { key: "fast_rate", group: "Limits", label: "Discovery rate (packets/s)", help: "masscan / naabu packet rate.", type: "number", min: 100, max: 100000, def: 3000 },
  { key: "rate_limit", group: "Limits", label: "nmap --min-rate cap", help: "Packets per second for verification.", type: "number", min: 10, max: 10000, def: 1000 },
  { key: "host_timeout", group: "Limits", label: "Host timeout (s)", help: "Give up on a filtered host instead of hanging.", type: "number", min: 30, max: 3600, def: 420 },
  { key: "max_concurrent_scans", group: "Limits", label: "Concurrent scans", help: "Scans the console runs at once.", type: "number", min: 1, max: 16, def: 3 },
  { key: "max_tool_procs", group: "Limits", label: "Concurrent heavy tools", help: "Process-wide cap on nmap / masscan / nuclei.", type: "number", min: 1, max: 64, def: 12 },
  { key: "screenshot_cap", group: "Limits", label: "Screenshots per scan", help: "", type: "number", min: 0, max: 1000, def: 60 },
  { key: "scan_exclusions", group: "Limits", label: "Never scan (exclusions)", help: "IPs, CIDRs or ranges that never receive packets, whatever the seed says.", type: "text", def: "198.51.100.254, 203.0.113.62" },
  { key: "alert_new_port", group: "Alerts", label: "Alert on new open port", help: "", type: "bool", def: true },
  { key: "alert_new_vuln", group: "Alerts", label: "Alert on new finding", help: "", type: "bool", def: true },
  { key: "alert_new_host", group: "Alerts", label: "Alert on new / returning / offline host", help: "", type: "bool", def: true },
  { key: "alert_new_subdomain", group: "Alerts", label: "Alert on new sub-domain", help: "", type: "bool", def: true },
  { key: "alert_min_vuln_severity", group: "Alerts", label: "Lowest finding severity that alerts", help: "", type: "select", options: ["critical", "high", "medium", "low"], def: "medium" },
  { key: "alert_cert_days", group: "Alerts", label: "Warn before certificate expiry (days)", help: "", type: "number", min: 1, max: 120, def: 30 },
  { key: "ticket_auto_enabled", group: "Integrations", label: "Auto-ticket new confirmed findings", help: "Creates a ticket for each new finding at or above the severity below.", type: "bool", def: false },
  { key: "ticket_auto_min_severity", group: "Integrations", label: "Auto-ticket minimum severity", help: "", type: "select", options: ["critical", "high", "medium"], def: "critical" },
  { key: "siem_splunk_enabled", group: "Integrations", label: "Push changes + findings to Splunk", help: "Uses the Splunk HEC channel.", type: "bool", def: false },
  { key: "siem_push_minutes", group: "Integrations", label: "SIEM push interval (minutes)", help: "", type: "number", min: 5, max: 1440, def: 15 },
  { key: "export_enabled", group: "Integrations", label: "Scheduled inventory export", help: "Writes CSV/JSON exports on the server.", type: "bool", def: false },
  { key: "export_hours", group: "Integrations", label: "Export every (hours)", help: "", type: "number", min: 1, max: 720, def: 24 },
  { key: "report_enabled", group: "Integrations", label: "Scheduled summary report", help: "Sent through the alert channels.", type: "bool", def: false },
  { key: "report_hours", group: "Integrations", label: "Report every (hours)", help: "", type: "number", min: 24, max: 720, def: 168 },
  { key: "artifacts_enabled", group: "Artifacts", label: "Record scan commands", help: "Keep every command a scan ran with exit code and output tail.", type: "bool", def: true },
  { key: "artifact_max_kb", group: "Artifacts", label: "Output tail per command (KB)", help: "", type: "number", min: 0, max: 1024, def: 64 },
  { key: "artifact_retention_days", group: "Artifacts", label: "Keep artifacts (days)", help: "", type: "number", min: 1, max: 365, def: 30 },
];
export type SettingsMap = Record<string, string | number | boolean>;
export const settingsSlice = createSlice<SettingsMap>("easm3.settings", () => Object.fromEntries(SETTINGS.map((s) => [s.key, s.def])), { live: "seed" });

/* ---------------------------------------------------------------- scan policies */
export interface PolicyStep { key: string; label: string; type: "bool" | "tools" | "ports" | "deep"; tools?: string[]; what: string }
export const POLICY_STEPS: PolicyStep[] = [
  { key: "passive", label: "Passive recon", type: "tools", tools: ["internetdb", "crtsh", "reputation", "subfinder", "dnsx", "takeover", "osint"], what: "No packets to the target: InternetDB, crt.sh, reputation feeds, sub-domains, takeover check, OSINT sources." },
  { key: "ports", label: "Port sweep", type: "ports", what: "Top ports, automatic (full sweep when due) or all 65,535 on live hosts." },
  { key: "engines", label: "Discovery engine", type: "tools", tools: ["masscan", "naabu"], what: "masscan alone is fastest; adding naabu double-checks at half rate each." },
  { key: "verify", label: "nmap verification", type: "bool", what: "Service/version on swept + major + known ports, safe NSE (vulners, Heartbleed, SMBv1)." },
  { key: "udp", label: "UDP", type: "bool", what: "UDP probe of DNS, SNMP, IKE, SIP, GTP, PFCP, RADIUS." },
  { key: "katana", label: "Katana crawl", type: "bool", what: "Crawl each web service for extra pages to test." },
  { key: "nuclei", label: "nuclei", type: "bool", what: "Non-intrusive templates on web and network services." },
  { key: "web", label: "Web / TLS", type: "tools", tools: ["httpx", "tlsx", "sslscan", "testssl", "nikto", "whatweb", "wafw00f"], what: "Fingerprint, TLS audit and safe web checks." },
  { key: "mirror", label: "Mirror & screenshots", type: "bool", what: "Landing-page snapshot, HTML mirror and page screenshots." },
  { key: "identity", label: "Identity", type: "bool", what: "ASN / whois owner for hosts that lack it." },
  { key: "bbot", label: "BBOT", type: "bool", what: "Optional recursive recon (slow)." },
  { key: "deep", label: "Deep scan", type: "deep", what: "Off · when due · every run of this policy." },
];
export type PolicyValue = boolean | string | string[];
export type Policy = Record<string, PolicyValue>;
const POLICY_DEFAULT: Policy = { passive: ["internetdb", "crtsh", "reputation", "subfinder", "dnsx", "takeover", "osint"], ports: "full", engines: ["masscan"], verify: true, udp: true, katana: true, nuclei: true, web: ["httpx", "tlsx", "sslscan", "testssl", "nikto", "wafw00f"], mirror: true, identity: true, bbot: false, deep: "due" };
export const policiesSlice = createSlice<{ ondemand: Policy; weekly: Policy; updatedAt: string; updatedBy: string }>("easm3.policies", () => ({ ondemand: { ...POLICY_DEFAULT }, weekly: { ...POLICY_DEFAULT, ports: "auto" }, updatedAt: "", updatedBy: "" }), { live: () => ({ ondemand: { ...POLICY_DEFAULT }, weekly: { ...POLICY_DEFAULT, ports: "auto" }, updatedAt: "", updatedBy: "" }) });
export const POLICY_DEFAULTS = POLICY_DEFAULT;

/* ---------------------------------------------------------------- queries, lists, workflows */
const seedEaQueries = (): SavedQuery[] => [
  { id: "q-1", name: "Telecom signalling on the internet", type: "Services", conditions: [{ field: "telecom", op: "is", value: "yes" }, { field: "surface", op: "is", value: "external" }], by: "system", shipped: true },
  { id: "q-2", name: "Remote admin exposed (RDP / Telnet / SSH)", type: "Services", conditions: [{ field: "port", op: "in list", value: "Remote admin ports" }], by: "system", shipped: true },
  { id: "q-3", name: "KEV findings still open", type: "Findings", conditions: [{ field: "kev", op: "is", value: "yes" }, { field: "status", op: "is", value: "open" }], by: "system", shipped: true },
  { id: "q-4", name: "Certificates expiring in 30 days", type: "Certificates", conditions: [{ field: "days_left", op: "<=", value: "30" }], by: "system", shipped: true },
  { id: "q-5", name: "Web apps missing HSTS", type: "Web apps", conditions: [{ field: "missing_header", op: "contains", value: "Strict-Transport-Security" }], by: "system", shipped: true },
  { id: "q-6", name: "Core LOB hosts with risk ≥ 70", type: "Hosts", conditions: [{ field: "lob", op: "is", value: "lob-core" }, { field: "risk", op: ">=", value: "70" }], by: "priya.nair@telecomsec.io" },
];
/** Live mode: the built-in queries only. */
export const savedQueriesSlice = createSlice<SavedQuery[]>("easm3.queries", () => seedEaQueries().filter((q) => q.shipped), { live: () => seedEaQueries().filter((q) => q.shipped) });
const seedRefLists = (): RefList[] => [
  { id: "rl-1", name: "Remote admin ports", type: "Port", values: ["22", "23", "3389", "5900", "5985"], description: "Ports that should only be reachable through the bastion.", updatedAt: daysAgo(30) },
  { id: "rl-2", name: "Approved CDN edges", type: "IP", values: ["192.0.2.3", "192.0.2.4", "192.0.2.9"], description: "Third-party edges we accept as fronting our apps.", updatedAt: daysAgo(12) },
  { id: "rl-3", name: "Roaming partner signalling peers", type: "IP", values: ["198.51.100.200", "198.51.100.201"], description: "The only sources allowed to reach SIGTRAN / Diameter.", updatedAt: daysAgo(60) },
  { id: "rl-4", name: "Brand domains", type: "Domain", values: ["telecomsec.example", "mytelco.example"], description: "Registered brand domains.", updatedAt: daysAgo(90) },
];
/** Live mode: only the generic port list. */
export const refListsSlice = createSlice<RefList[]>("easm3.reflists", () => seedRefLists().filter((l) => l.type === "Port").map((l) => ({ ...l, updatedAt: new Date().toISOString() })), { live: () => seedRefLists().filter((l) => l.type === "Port").map((l) => ({ ...l, updatedAt: new Date().toISOString() })) });
const seedEaWorkflows = (): Workflow[] => [
  { id: "wf-1", name: "Ticket new KEV findings", description: "Creates a remediation ticket for every open KEV finding without one.", types: ["Findings"], action: "ticket", param: "High", enabled: true, shipped: true, runs: [{ at: daysAgo(2), items: 3, detail: "3 tickets created" }] },
  { id: "wf-2", name: "Notify SOC on telecom exposure", description: "Sends telecom-plane exposures to the SecOps webhook.", types: ["Services"], action: "notify", param: "chn-webhook", enabled: true, shipped: true, runs: [] },
  { id: "wf-3", name: "Tag shadow IT", description: "Tags hosts that are not linked to a console asset as shadow-it.", types: ["Hosts"], action: "tag", param: "shadow-it", enabled: false, runs: [] },
  { id: "wf-4", name: "Re-scan hosts with changed services", description: "Starts a scan of hosts whose service versions changed.", types: ["Hosts"], action: "rescan", param: "full", enabled: true, runs: [{ at: daysAgo(5), items: 2, detail: "2 hosts queued" }] },
];
/** Live mode: the built-in workflows, never run. */
export const workflowsSlice = createSlice<Workflow[]>("easm3.workflows", () => seedEaWorkflows().filter((w) => w.shipped).map((w) => ({ ...w, runs: [] })), { live: () => seedEaWorkflows().filter((w) => w.shipped).map((w) => ({ ...w, runs: [] })) });

/* =========================================================================================== derived analytics */
export const daysLeft = (iso: string) => Math.round((new Date(iso).getTime() - Date.now()) / DAY);
export const isOpen = (f: EaFinding) => f.status === "open" || f.status === "in-progress";
export function surfaceScore(findings: EaFinding[], certs: EaCert[], takeovers: EaTakeover[], ports: EaPort[], hosts: EaHost[], leaked: LeakedCred[] = []) {
  const ext = new Set(hosts.filter((h) => h.surface === "external").map((h) => h.id));
  const telco = findings.filter((f) => isOpen(f) && f.telco && ext.has(f.hostId)).length;
  const { score, grade } = scoreBreakdown(findings, certs, takeovers, ports, hosts, leaked);
  return { score, grade, telco };
}
/** Priority used for the KEV-first fix list: KEV first, then EPSS × CVSS, exposure and asset criticality. */
export function priorityOf(f: EaFinding, h?: EaHost) {
  return (f.kev ? 100 : 0) + f.cvss * 4 + f.epss * 30 + (f.telco ? 18 : 0) + (h?.surface === "external" ? 6 : 0) + SEV_RANK[f.severity] * 3;
}
export function remediationSig(f: EaFinding) { return `${f.vulnId}`; }

/* ---------------------------------------------------------------- console asset linking (IP + LOB, never merged) */
export interface AssetLink { state: "linked" | "ambiguous" | "unlinked"; lob?: string; matches: Asset[]; elsewhere: Asset[] }
export function linkAssets(host: EaHost, targetLob: string | undefined, assets: Asset[]): AssetLink {
  const lob = host.lob ?? targetLob;
  const lobN = eaLobs().find((l) => l.id === lob)?.name;
  const same = assets.filter((a) => a.class === "UnifiedDevice" && a.ip === host.ip);
  const matches = same.filter((a) => a.lob === lobN);
  const elsewhere = same.filter((a) => a.lob !== lobN);
  return { state: matches.length === 1 ? "linked" : matches.length > 1 ? "ambiguous" : "unlinked", lob, matches, elsewhere };
}


/* =========================================================================================== rebuild: extended model
 * Everything below extends the scan-derived world with what an operator needs on top of raw scan data: testing status,
 * cloud resources, finding validation, attack paths, alert rules, exposure policies, reports, tickets, saved views,
 * pushes to the vulnerability module and a 90-day daily history. All of it is optional on the server side: in connected
 * mode these collections are kept locally (see live/easm.ts) unless the server has a matching route. */
export interface CloudResource {
  id: string; provider: "AWS" | "Azure" | "Google Cloud" | "Cloudflare"; kind: "Storage bucket" | "Load balancer" | "CDN distribution" | "Kubernetes API" | "Function URL" | "Database endpoint" | "VM public IP" | "Tenant";
  name: string; account: string; region: string; public: boolean; sanctioned: boolean; lob: string; hostId?: string; ip?: string; url?: string;
  firstSeen: string; lastSeen: string; risk: number; issue?: string; source: string;
}
export interface PathStep { label: string; tactic: string; technique: string; evidence: string; findingId?: string; hostId?: string; kind: "entry" | "pivot" | "impact" }
export interface AttackPath {
  id: string; name: string; summary: string; steps: PathStep[]; impact: string; score: number; likelihood: "high" | "medium" | "low";
  status: "open" | "validating" | "validated" | "mitigated"; lob: string; campaignId?: string; firstSeen: string; breakAt: number; fix: string;
}
export type RuleTrigger = "new_port" | "new_host" | "new_vuln" | "kev" | "telco" | "takeover" | "cert_expiry" | "new_subdomain" | "leaked_cred" | "policy";
export interface AlertRule { id: string; name: string; trigger: RuleTrigger; minSeverity: EaSev; lob: string; channels: string[]; enabled: boolean; throttleMin: number; fired: number; lastFired?: string; createTicket: boolean; shipped?: boolean }
export interface ExposurePolicy { id: string; name: string; framework: "PCI DSS 4.0" | "ISO 27001" | "NIS2" | "GSMA FS.11" | "CIS" | "Internal"; control: string; description: string; check: PolicyCheck; severity: EaSev; enabled: boolean; lob: string }
export type PolicyCheck = "no_telco_internet" | "no_remote_admin" | "tls_modern" | "cert_valid" | "hsts" | "no_kev" | "no_takeover" | "dmarc_enforced" | "no_public_bucket" | "no_db_internet" | "mgmt_not_public" | "no_file_sharing";
export interface ReportDef { id: string; name: string; kind: "executive" | "technical" | "delta" | "telecom" | "compliance"; scope: string; schedule: "none" | "daily" | "weekly" | "monthly"; recipients: string[]; format: "PDF" | "HTML" | "CSV"; lastRun?: string; createdBy: string }
export interface ReportRun { id: string; reportId: string; at: string; by: string; status: "ready" | "failed" | "sent"; pages: number; detail: string }
export interface EaTicket { id: string; system: "jira" | "servicenow"; key: string; url: string; refKind: "finding" | "takeover" | "host" | "path"; refId: string; title: string; severity: EaSev; status: "Open" | "In Progress" | "Resolved" | "Closed"; createdAt: string; syncedAt: string; auto: boolean; assignee?: string; error?: string }
export type AssetType = "domain" | "subdomain" | "ip" | "netblock" | "asn" | "cloud" | "webapp" | "service" | "technology" | "certificate";
export interface SavedView { id: string; type: AssetType; name: string; q: string; filters: Record<string, string[]>; locked?: boolean; by: string; createdAt: string }
export interface VmPush { id: string; at: string; by: string; findingIds: string[]; created: number; updated: number; mode: "demo" | "live"; detail: string }
export interface DailyPoint { at: string; score: number; assets: number; exposures: number; critical: number; kev: number; newAssets: number; fixed: number }
export interface Integration { id: "jira" | "servicenow" | "teams" | "vm" | "splunk" | "webhook"; enabled: boolean; url: string; project?: string; user?: string; token?: string; extra?: Record<string, string>; lastTest?: { at: string; ok: boolean; detail: string } }




export const cloudSlice = createSlice<CloudResource[]>("easm3.cloud", () => [], { live: () => [] });
export const pathsSlice = createSlice<AttackPath[]>("easm3.paths", () => [], { live: () => [] });
export const rulesSlice = createSlice<AlertRule[]>("easm3.rules", () => [], { live: () => [] });
export const exposurePoliciesSlice = createSlice<ExposurePolicy[]>("easm3.exposurePolicies", () => [], { live: () => [] });
export const reportsSlice = createSlice<ReportDef[]>("easm3.reports", () => [], { live: () => [] });
export const reportRunsSlice = createSlice<ReportRun[]>("easm3.reportRuns", () => [], { live: () => [] });
export const eaTicketsSlice = createSlice<EaTicket[]>("easm3.tickets", () => [], { live: () => [] });
export const viewsSlice = createSlice<SavedView[]>("easm3.views", () => [], { live: () => [] });
export const dailySlice = createSlice<DailyPoint[]>("easm3.daily", () => [], { live: () => [] });
export const vmPushSlice = createSlice<VmPush[]>("easm3.vmpush", () => [], { live: () => [] });
const seedEaIntegrations = (): Integration[] => [
  { id: "jira", enabled: true, url: "https://jira.example.com", project: "SECOPS", user: "easm-bot@telecomsec.io", token: "", extra: { issueType: "Bug", priorityMap: "critical=Highest,high=High,medium=Medium,low=Low" }, lastTest: { at: daysAgo(3), ok: true, detail: "Authenticated as easm-bot · project SECOPS" } },
  { id: "servicenow", enabled: true, url: "https://servicenow.example.com", project: "incident", user: "svc_easm", token: "", extra: { assignmentGroup: "Network Security" }, lastTest: { at: daysAgo(3), ok: true, detail: "Table API reachable · incident" } },
  { id: "teams", enabled: true, url: "https://teams.example.com/webhook/attack-surface", extra: {}, lastTest: { at: daysAgo(9), ok: true, detail: "200 OK in 655 ms" } },
  { id: "vm", enabled: true, url: "", extra: { lob: "lob-it", minSeverity: "medium", auto: "off" } },
  { id: "splunk", enabled: true, url: "https://splunk.example.com:8088", extra: { index: "easm", sourcetype: "easm:alert" }, lastTest: { at: daysAgo(1), ok: false, detail: "HTTP 503 Server is busy" } },
  { id: "webhook", enabled: true, url: "https://hooks.example.com/easm/secops", extra: {} },
];
/** Live mode: the same integrations, switched off and not configured. */
export const integrationsSlice = createSlice<Integration[]>("easm3.integrations", () => seedEaIntegrations().map((x) => ({ id: x.id, enabled: false, url: "", ...(x.project !== undefined ? { project: "" } : {}), ...(x.user !== undefined ? { user: "" } : {}), ...(x.token !== undefined ? { token: "" } : {}), extra: {} })),
  { live: () => seedEaIntegrations().map((x) => ({ id: x.id, enabled: false, url: "", ...(x.project !== undefined ? { project: "" } : {}), ...(x.user !== undefined ? { user: "" } : {}), ...(x.token !== undefined ? { token: "" } : {}), extra: {} })) });

/* ---------------------------------------------------------------- derived: score breakdown, priority, aggregates */
export interface ScoreFactor { key: string; label: string; count: number; points: number; to: string }
/** Exposure score 0–100 (higher is safer) with the penalties that explain it. */
export function scoreBreakdown(findings: EaFinding[], certs: EaCert[], takeovers: EaTakeover[], ports: EaPort[], hosts: EaHost[], leaked: LeakedCred[] = []): { score: number; grade: string; factors: ScoreFactor[] } {
  const ext = new Set(hosts.filter((h) => h.surface === "external").map((h) => h.id));
  const open = findings.filter(isOpen);
  // Each kind of problem has a ceiling and its penalty approaches it with diminishing returns, so one noisy category
  // cannot zero the score by itself, and fixing the first items of a category moves the score the most.
  const f = (key: string, label: string, count: number, per: number, to: string, cap: number): ScoreFactor => ({ key, label, count, points: Math.round(cap * (1 - Math.exp((-count * per) / cap))), to });
  const factors = [
    f("kev", "Known-exploited (KEV) findings", open.filter((x) => x.kev).length, 2.8, "/easm/exposures?kev=1", 18),
    f("crit", "Critical findings", open.filter((x) => x.severity === "critical" && !x.kev).length, 1.6, "/easm/exposures?sev=critical", 12),
    f("high", "High findings", open.filter((x) => x.severity === "high" && !x.kev).length, 0.6, "/easm/exposures?sev=high", 10),
    f("telco", "Telecom planes on the internet", open.filter((x) => x.telco && ext.has(x.hostId)).length, 0.6, "/easm/exposures?tab=telecom", 10),
    f("takeover", "Open takeover candidates", takeovers.filter((t) => t.state === "open").length, 1.5, "/easm/exposures?tab=takeover", 7),
    f("expired", "Expired certificates", certs.filter((c) => daysLeft(c.notAfter) < 0).length, 1.2, "/easm/assets?type=certificate&expiry=expired", 5),
    f("risky", "Risky open ports", ports.filter((p) => p.risk >= 70 && ext.has(p.hostId)).length, 0.15, "/easm/assets?type=service&risky=1", 5),
    f("medium", "Medium / low findings", open.filter((x) => (x.severity === "medium" || x.severity === "low") && !x.kev).length, 0.1, "/easm/exposures?sev=medium,low", 4),
    f("leaked", "Unreset leaked credentials", leaked.filter((l) => l.status === "new").length, 0.8, "/easm/shadow?tab=leaked", 7),
  ].filter((x) => x.count > 0 && x.points > 0).sort((a, b) => b.points - a.points);
  const score = Math.max(0, Math.min(100, Math.round(100 - factors.reduce((s, x) => s + x.points, 0))));
  return { score, grade: score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F", factors };
}
export interface PriorityFactor { label: string; points: number }
/** Explainable priority 0–100 for an exposure: severity, exploitation, exposure, asset criticality and validation. */
export function findingPriority(f: EaFinding, h?: EaHost): { score: number; factors: PriorityFactor[] } {
  const fs: PriorityFactor[] = [];
  fs.push({ label: `Severity ${f.severity}${f.cvss ? ` (CVSS ${f.cvss.toFixed(1)})` : ""}`, points: Math.round((f.cvss || SEV_RANK[f.severity] * 1.8) * 3.2) });
  if (f.kev) fs.push({ label: "Listed in CISA KEV", points: 22 });
  else if (f.epss >= 0.1) fs.push({ label: `EPSS ${(f.epss * 100).toFixed(0)}%`, points: Math.round(f.epss * 20) });
  if (f.exploit === "PoC" && !f.kev) fs.push({ label: "Public proof of concept", points: 5 });
  if (h?.surface === "external") fs.push({ label: "Internet-facing", points: 8 });
  if (f.telco) fs.push({ label: "Telecom plane exposure", points: 12 });
  if (h?.criticality) fs.push({ label: `Asset criticality ${h.criticality}/5`, points: (h.criticality - 3) * 3 });
  if (f.validation === "validated") fs.push({ label: "Validated reachable", points: 6 });
  if (f.validation === "unvalidated") fs.push({ label: "Not yet validated (passive)", points: -4 });
  if (f.status === "accepted") fs.push({ label: "Risk accepted", points: -25 });
  const score = Math.max(0, Math.min(100, fs.reduce((s, x) => s + x.points, 0)));
  return { score, factors: fs.filter((x) => x.points !== 0) };
}
export interface TechRow { id: string; name: string; vendor?: string; category: string; versions: string[]; hosts: string[]; services: number; webapps: number; findings: number; kev: number; outdated: boolean }
const TECH_CAT: [RegExp, string][] = [[/nginx|apache|iis|httpd|tomcat|jetty|openresty|varnish|envoy|caddy/i, "Web server"], [/openssh|dropbear/i, "Remote access"], [/fortios|pulse|ivanti|globalprotect|citrix|netscaler|anyconnect|vpn/i, "VPN / edge"],
  [/exchange|postfix|exim|smtp/i, "Mail"], [/bind|dnsmasq|powerdns|unbound/i, "DNS"], [/redis|elastic|mysql|postgres|mongo/i, "Data store"], [/kubernetes|kubelet|k8s|docker/i, "Container platform"],
  [/react|angular|jquery|bootstrap|vue/i, "Frontend library"], [/php|java|spring|node|\.net/i, "Language / framework"], [/cloudflare|akamai|cloudfront/i, "CDN"], [/ericsson|nokia|huawei|zte|samsung|mavenir|oracle|amdocs|kamailio|opensips|sbc|diameter|sigtran|gtp/i, "Telecom"], [/ilo|idrac|xclarity|bmc/i, "Server management"], [/grafana|jenkins|confluence|jira|gitlab/i, "DevOps / tools"]];
const TECH_ALIAS: Record<string, string> = { apache: "Apache httpd", "apache http server": "Apache httpd", httpd: "Apache httpd", iis: "Microsoft IIS", "microsoft-iis": "Microsoft IIS", "microsoft iis httpd": "Microsoft IIS", openssh: "OpenSSH" };
export function technologies(ports: EaPort[], web: EaWeb[], findings: EaFinding[]): TechRow[] {
  const m = new Map<string, TechRow>();
  const where = new Map<string, Set<string>>(); // tech id -> "hostId:port" it runs on
  const add = (raw: string, version: string, hostId: string, port: number, kind: "svc" | "web") => {
    const base = raw.replace(/\s+\d[\w.\-]*$/, "").trim();
    const name = TECH_ALIAS[base.toLowerCase()] ?? base;
    if (!name || name === "—" || name.length < 2) return;
    const id = name.toLowerCase();
    const t = m.get(id) ?? { id, name, category: TECH_CAT.find(([re]) => re.test(name))?.[1] ?? "Other", versions: [], hosts: [], services: 0, webapps: 0, findings: 0, kev: 0, outdated: false };
    if (version && !t.versions.includes(version)) t.versions.push(version);
    if (!t.hosts.includes(hostId)) t.hosts.push(hostId);
    if (kind === "svc") t.services++; else t.webapps++;
    m.set(id, t);
    const w = where.get(id) ?? new Set<string>(); w.add(`${hostId}:${port}`); where.set(id, w);
  };
  for (const p of ports) if (p.state === "open" && p.product) add(p.product, p.version, p.hostId, p.port, "svc");
  for (const w of web) for (const t of w.tech) { const mm = t.match(/^(.*?)[ /]v?(\d[\w.]*)$/); add(mm ? mm[1] : t, mm ? mm[2] : "", w.hostId, w.port, "web"); }
  for (const t of m.values()) {
    // A finding belongs to a technology when it is on a host:port where that technology runs and names it.
    const on = where.get(t.id) ?? new Set<string>();
    const token = new RegExp(`\\b${t.name.split(" ")[0].replace(/[^\w]/g, "")}`, "i");
    const fs = findings.filter((f) => isOpen(f) && (f.category === "Outdated software" || f.kev) && (f.port === undefined || f.port === null ? t.hosts.includes(f.hostId) : on.has(`${f.hostId}:${f.port}`)) && token.test(`${f.name} ${f.evidence.output}`));
    t.findings = fs.length; t.kev = fs.filter((f) => f.kev).length; t.outdated = fs.length > 0;
  }
  return [...m.values()].sort((a, b) => b.kev - a.kev || b.findings - a.findings || b.hosts.length - a.hosts.length);
}
export interface NetblockRow { id: string; cidr: string; asn: string; holder: string; netname: string; country: string; hosts: string[]; ports: number; risk: number; seed?: string; registry: string }
export function netblocks(hosts: EaHost[], ports: EaPort[], targets: EaTarget[]): NetblockRow[] {
  const m = new Map<string, NetblockRow>();
  for (const h of hosts.filter((x) => x.surface === "external")) {
    const cidr = h.intel.bgp?.prefix ?? `${h.ip.split(".").slice(0, 3).join(".")}.0/24`;
    const n = m.get(cidr) ?? { id: cidr, cidr, asn: h.asn, holder: h.asnHolder, netname: h.netname, country: h.country, hosts: [], ports: 0, risk: 0, registry: h.intel.rdap?.registry ?? "—", seed: targets.find((t) => t.id === h.targetId)?.label };
    n.hosts.push(h.id); n.ports += ports.filter((p) => p.hostId === h.id).length; n.risk = Math.max(n.risk, h.risk);
    m.set(cidr, n);
  }
  return [...m.values()].sort((a, b) => b.risk - a.risk);
}
export interface AsnRow { id: string; asn: string; holder: string; country: string; prefixes: string[]; hosts: string[]; risk: number; seeded: boolean }
export function asns(hosts: EaHost[], targets: EaTarget[]): AsnRow[] {
  const m = new Map<string, AsnRow>();
  for (const h of hosts.filter((x) => x.surface === "external" && x.asn && x.asn !== "—")) {
    const a = m.get(h.asn) ?? { id: h.asn, asn: h.asn, holder: h.asnHolder, country: h.country, prefixes: [], hosts: [], risk: 0, seeded: targets.some((t) => t.expandedFrom === h.asn || t.value === h.asn) };
    const pre = h.intel.bgp?.prefix; if (pre && !a.prefixes.includes(pre)) a.prefixes.push(pre);
    a.hosts.push(h.id); a.risk = Math.max(a.risk, h.risk); m.set(h.asn, a);
  }
  return [...m.values()];
}
/** Exposure-policy evaluation: which assets break each policy right now. */
export function evaluatePolicy(p: ExposurePolicy, d: { findings: EaFinding[]; ports: EaPort[]; certs: EaCert[]; web: EaWeb[]; hosts: EaHost[]; takeovers: EaTakeover[]; domains: EaDomain[]; cloud: CloudResource[] }): { id: string; label: string; hostId?: string }[] {
  const ext = new Set(d.hosts.filter((h) => h.surface === "external" && (!p.lob || h.lob === p.lob || !h.lob)).map((h) => h.id));
  const fx = (pred: (f: EaFinding) => boolean) => d.findings.filter((f) => isOpen(f) && ext.has(f.hostId) && pred(f)).map((f) => ({ id: f.id, label: `${f.ip}${f.port ? ":" + f.port : ""} · ${f.name}`, hostId: f.hostId }));
  const px = (pred: (x: EaPort) => boolean) => d.ports.filter((x) => x.state === "open" && ext.has(x.hostId) && pred(x)).map((x) => ({ id: x.id, label: `${x.ip}:${x.port}/${x.proto} · ${x.product || x.service}`, hostId: x.hostId }));
  switch (p.check) {
    case "no_telco_internet": return fx((f) => !!f.telco && !["bmc", "ems"].includes(f.telco));
    case "mgmt_not_public": return fx((f) => f.telco === "bmc" || f.telco === "ems" || f.vulnId === "snmp-public-community");
    case "no_remote_admin": return px((x) => [23, 3389, 5900, 5985].includes(x.port));
    case "no_db_internet": return px((x) => [6379, 9200, 3306, 5432, 27017].includes(x.port));
    case "no_file_sharing": return px((x) => [21, 69, 111, 139, 445, 873, 2049].includes(x.port));
    case "tls_modern": return d.certs.filter((c) => ext.has(c.hostId) && c.protocols.some((v) => v === "TLSv1.0" || v === "TLSv1.1")).map((c) => ({ id: c.id, label: `${c.cn}:${c.port} · ${c.protocols.join(", ")}`, hostId: c.hostId }));
    case "cert_valid": return d.certs.filter((c) => ext.has(c.hostId) && (daysLeft(c.notAfter) < 0 || c.selfSigned || c.sigAlg.startsWith("sha1"))).map((c) => ({ id: c.id, label: `${c.cn}:${c.port} · ${daysLeft(c.notAfter) < 0 ? "expired" : c.selfSigned ? "self-signed" : "SHA-1"}`, hostId: c.hostId }));
    case "hsts": return d.web.filter((w) => ext.has(w.hostId) && w.scheme === "https" && w.missingHeaders.includes("Strict-Transport-Security")).map((w) => ({ id: w.id, label: w.url, hostId: w.hostId }));
    case "no_kev": return fx((f) => f.kev);
    case "no_takeover": return d.takeovers.filter((t) => t.state === "open").map((t) => ({ id: t.id, label: `${t.host} → ${t.service}` }));
    case "dmarc_enforced": return d.domains.filter((x) => !["quarantine", "reject"].includes(x.dmarc ?? "")).map((x) => ({ id: x.id, label: `${x.domain} · DMARC ${x.dmarc ?? "unknown"}` }));
    case "no_public_bucket": return d.cloud.filter((c) => c.kind === "Storage bucket" && c.public).map((c) => ({ id: c.id, label: `${c.provider} · ${c.name}` }));
  }
}
export const dateOnly = (iso: string) => iso.slice(0, 10);
