/**
 * Core domain: vulnerabilities, raw findings, assets, remediation cases, tickets, ownership,
 * risk configuration and users. Seeded deterministically; edits persist in the browser.
 */
import { createSlice, uid } from "./store";
import { daysAgo, DAY, NOW } from "./rng";
import { useSyncExternalStore } from "react";
import {
  adjustmentWeight, assetCritPinsSlice, buildCritIndex, critAdjustmentsSlice, noteCritBaseline, nodeTypePolicySlice, nodeTypesSlice,
  resolveCriticality, slaOverridesSlice, slaSlice, CRIT_SOURCE_LABEL, type CritResolution,
} from "./governance";

/* ============================== types ============================== */
export type Severity = "Critical" | "High" | "Medium" | "Low";
export type Source = "CrowdStrike" | "Qualys" | "SentinelOne" | "Tenable.io" | "Wiz" | "Tenable.sc";
export const SOURCES: Source[] = ["CrowdStrike", "Qualys", "SentinelOne", "Tenable.io", "Wiz", "Tenable.sc"];
export type VulnStatus = "open" | "in_progress" | "resolved";
export type VulnResolution = "patched" | "risk_accepted" | "not_exploitable" | "false_positive" | "mitigated";
export type SolutionStatus = "solution_available" | "solution_not_available" | "resolved";

export interface Vulnerability {
  id: string;            // "uv-0001"
  cve: string;           // CVE id, or a scanner plugin id when there is no CVE
  title: string;
  description: string;
  vendor: string;
  product: string;
  cvss: number;          // base score 0-10
  impact: number;        // CVSS impact subscore 0-6
  epss: number;          // 0-1 probability
  kev: boolean;          // CISA KEV listed
  exploitMaturity: "Weaponized" | "PoC" | "Unproven";
  cwe: string;
  severity: Severity;
  sources: Source[];
  assetIds: string[];
  findingsCount: number;
  firstSeen: string;
  lastSeen: string;
  status: VulnStatus;
  resolution?: VulnResolution;
  solutionStatus: SolutionStatus;
  fix: string;           // remediation guidance
  caseId?: string;
  ticketIds: string[];
  assignee?: string;
  lob: string;
  tags: string[];
  /** Live mode only: the backend's own score (0–100), bucket and factor breakdown for this unified vulnerability. */
  live?: LiveVulnInfo;
}

/** What the backend says about a unified vulnerability (VulnerabilityGroup) beyond the console's fields. */
export interface LiveVulnInfo {
  /** Deterministic weighted score 0–100, null until the first prioritization run. */
  score: number | null;
  bucket: string | null;
  source: string;
  rationale: string | null;
  nodeType: string;
  owner: string | null;
  hostCount: number;
  solutionStatus: string;
  breakdown: Record<string, unknown>;
  exploitSources: string[];
  groupKey: string;
  cves: string[];
  /** Every distinct inventory value the vulnerability's hosts carry, by template field (domain_name, msp, oem, node_name, custom fields...). */
  fieldValues?: Record<string, string[]>;
  /** Host ids are loaded from the detail endpoint; false until then. */
  hostsLoaded: boolean;
  /** The analyst's own tags (the backend keeps system tags such as KEV apart); undefined on older backends. */
  userTags?: string[];
  /** An approved, unexpired exception covers it (from the remediation deadlines register). */
  exception?: { ref: string; expiresAt: string | null; approver: string | null } | null;
}

export interface Finding {
  id: string;
  vulnId: string;
  assetId: string;
  source: Source;
  pluginId: string;
  port?: number;
  detectedAt: string;
  state: "open" | "fixed";
}

export type AssetClass = "UnifiedDevice" | "UnifiedIdentity" | "UnifiedVulnerability" | "SBOM";
export interface Asset {
  id: string;
  displayName: string;
  class: "UnifiedDevice" | "UnifiedIdentity";
  type: string;              // "unified_entity" in the table, plus kind
  kind: string;              // server, workstation, container, network-element, user, service_account, ...
  sources: Source[] | string[];
  os?: string;
  osVersion?: string;
  hostname?: string;
  /** DNS name (FQDN) when it differs from the hostname (live mode). */
  domainName?: string;
  ip?: string;
  mac?: string;
  deviceId?: string;
  encrypted: "Encrypted" | "Not encrypted" | "Unknown";
  protected: "Protected" | "Unprotected";
  managed: "Managed" | "Unmanaged";
  public: boolean;           // internet exposed
  criticality: 1 | 2 | 3 | 4 | 5;
  lob: string;
  ou: string;                // org unit id
  owner?: string;
  region: string;
  environment: "prod" | "uat" | "dev";
  nodeType?: string;
  oem?: string;
  /** The MSP / partner that maintains the node (inventory field support_org); undefined = OEM rule or internal. */
  supportOrg?: string;
  /** EDR agent on the device (CrowdStrike Falcon, SentinelOne, Defender). Identities leave it undefined. */
  edrInstalled?: boolean;
  edrProduct?: string;
  /** CrowdStrike sensor record for this asset (live mode). */
  edrDetails?: { status?: string; sensor_state?: string; last_seen?: string | null; sensor_version?: string; reduced_functionality?: boolean; prevention_policy?: string; agent_id?: string; synced_at?: string; machine_domain?: string; site_name?: string; ou?: string[] | string; manufacturer?: string; model?: string; kernel_version?: string; provision_status?: string; filesystem_containment?: string; host_groups?: number; os_version?: string; platform_name?: string; hostname?: string; external_ip?: string; local_ip?: string };
  /** How the device runs: a VM and the KVM host under it can share one management IP. */
  hostType?: "Virtual machine" | "KVM host" | "Bare metal" | "Container host" | "Cloud instance" | "Endpoint";
  hypervisorId?: string;     // asset id of the KVM host for a VM
  /** Key the platform unifies on: LOB + stable device id (agent id, serial, cloud instance id). Never the IP,
   *  because telco LOBs reuse private ranges and a VM can share its host's management IP. */
  identityKey?: string;
  lastSeen: string;
  tags: string[];
  /** Inventory columns outside the seven template fields, under the file's own headers (live). */
  inventoryAttributes?: Record<string, string>;
  /** The inventory file that last described the asset, and when it was uploaded (live). */
  inventorySource?: { filename: string; uploadedAt: string | null };
  /** Node name from the inventory (template field). */
  nodeName?: string;
  /** In an inventory upload of its line of business (live; undefined when unknown). */
  inInventory?: boolean;
  /** A vulnerability on it is past the product's security end of life (Tenable). */
  endOfLife?: boolean;
  // identity fields
  email?: string;
  mfa?: boolean;
  privileged?: boolean;
  nhi?: boolean;
  nhiType?: string;
  aiPlatform?: string;
}

export type CasePriority = "Critical" | "High" | "Medium" | "Low";
export type CaseStatus = "open" | "awaiting_verification" | "resolved";
export type ClosureReason = "patched" | "compensating_control" | "accepted_risk" | "false_positive";
export interface RemediationCase {
  id: string;              // "CASE-1001"
  title: string;           // "Patch Spring Framework (Spring4Shell)"
  product: string;
  vulnIds: string[];
  assetIds: string[];
  priority: CasePriority;
  riskReduction: number;   // 0-100 points of portfolio risk removed if closed
  status: CaseStatus;
  closureReason?: ClosureReason;
  ou: string;
  owner?: string;
  createdAt: string;
  dueDate: string;
  steps: string[];
  /** How the case came to be: created by hand, or from a vendor advisory. A case holds many tickets
   *  (one per responsible party: OEM / MSP, or internal); they link back with Ticket.caseId. */
  origin?: CaseOrigin;
  /** CVE ids the case watches: a later scan that finds one on the case's product / LOB links it. */
  watchCves?: string[];
  lob?: string;
  vendor?: string;
  description?: string;
  advisoryIds?: string[];
  /** Backend id (live mode); `id` is the backend's CASE-0001 ref. */
  liveId?: string;
}
export type CaseOrigin = "manual" | "advisory";
export const CASE_ORIGIN_LABEL: Record<CaseOrigin, string> = { manual: "Manual", advisory: "Advisory" };

export type TicketStatus = "To Do" | "In Progress" | "Waiting on vendor" | "In Review" | "Done";
export interface TicketComment { id: string; author: string; at: string; body: string }
export interface TicketEvent { id: string; at: string; actor: string; text: string }
export interface Ticket {
  id: string;              // "VMT-142"
  title: string;
  descriptionHtml: string;
  workflowId: string;
  status: TicketStatus;
  resolution?: string;     // Jira resolution name when Done
  priority: "Highest" | "High" | "Medium" | "Low";
  assignee?: string;
  reporter: string;
  caseId?: string;
  vulnIds: string[];
  assetIds: string[];
  lob: string;
  organization?: string;   // OEM / MSP partner the ticket is assigned to
  /** Responsible party when the ticket came from splitting a case: the organization, or "internal". */
  party?: string;
  /** Vulnerability x asset pairs fixed / in scope (from the backend, or computed from findings in demo mode). */
  fixed?: number;
  total?: number;
  createdAt: string;
  updatedAt: string;
  dueDate?: string;
  comments: TicketComment[];
  events: TicketEvent[];
  /** Live mode: the backend ticket id (the console id is the ticket's reference, e.g. TKT-0012). */
  liveId?: string;
  externalSystem?: string | null;
  externalRef?: string | null;
  externalUrl?: string | null;
  externalStatus?: string | null;
}

export interface TicketWorkflow {
  id: string;
  name: string;            // "UVM Test"
  system: "Jira" | "ServiceNow" | "Internal";
  project: string;         // "VMT"
  issueType: string;       // "Task"
  defaultAssignee?: string;
  createdAt: string;
}

export interface OrgUnit {
  id: string;
  name: string;
  type: "Team" | "Integration" | "Account" | "Business unit";
  assetCount: number;
  ownerEmail?: string;
  additionalOwners: string[];
  workflowId?: string;
}

export interface RiskConfig {
  impactWeight: number;          // 0-1, likelihood weight = 1 - impactWeight
  kevEnabled: boolean;
  kevFloor: number;              // 0-1
  exposedMultiplier: number;     // 1.0-1.5
  criticalityMultipliers: Record<string, number>; // "1".."5"
  controlDiscount: number;       // 0-0.5 discount when EDR runs on every affected device
  contextCap: number;            // 1.5
  threshold: number;             // 0-1 prioritization threshold (shown as 0-100)
  planThresholds: { critical: number; high: number; medium: number }; // SD
  ownershipNamespace: OrgUnit["type"];
  /** Threat boost by exploit maturity: threat × (1 + boost). */
  maturityBoost: { Weaponized: number; PoC: number; Unproven: number };
  /** Criticality comes from the node type registry (true) or only from the asset's own value (false). */
  useNodeTypes: boolean;
  /** More affected assets → more risk: 1 + max × min(1, ln(n) / ln(cap)). */
  blastRadius: { enabled: boolean; max: number; cap: number };
  /** Environment weight of the most production-like affected asset. */
  envWeights: { prod: number; uat: number; dev: number };
  /** Optional per-LOB multiplier, keyed by LOB name (missing = ×1.00). */
  lobWeights: Record<string, number>;
  /** Discount while an approved, unexpired risk exception covers the vulnerability. */
  exceptionDiscount: number;
  /** Boost when an open vulnerability is older than its severity's SLA. */
  slaEnabled: boolean;
  slaBoost: number;
  /** Compress scores above 80 so they approach 100 instead of capping (keeps the worst ranked). */
  softCeiling: boolean;
}

export type Role = "admin" | "analyst" | "viewer" | "oem" | "msp";
export interface User {
  id: string;
  name: string;
  email: string;
  role: Role;
  organization?: string;
  lobScope: string[];
  authSource: "local" | "ldap" | "sso" | "portal";
  active: boolean;
  lastLogin?: string;
}

export interface Lob {
  id: string;
  name: string;
  description: string;
  owner: string;
  tenableRepository?: string;
  createdAt: string;
  color: string;
}

export interface AppNotification { id: string; title: string; body: string; at: string; read: boolean; link?: string; tone: "crit" | "high" | "info" | "low" }
export interface ActivityItem { id: string; at: string; actor: string; text: string; link?: string }


export const LOBS_SEED: Lob[] = [
  { id: "lob-core", name: "Core Network", description: "Packet core, IMS and signalling elements", owner: "priya.nair@telecomsec.io", tenableRepository: "core-repo", createdAt: daysAgo(300), color: "#0f766e" },
  { id: "lob-ran", name: "Radio Access", description: "RAN controllers, baseband and OSS", owner: "dan.okafor@telecomsec.io", tenableRepository: "ran-repo", createdAt: daysAgo(280), color: "#6d5ce7" },
  { id: "lob-it", name: "Enterprise IT", description: "Corporate endpoints, identity and collaboration", owner: "maria.lopez@telecomsec.io", tenableRepository: "it-repo", createdAt: daysAgo(250), color: "#2563eb" },
  { id: "lob-cloud", name: "Cloud Platform", description: "AWS and Kubernetes workloads", owner: "sam.chen@telecomsec.io", createdAt: daysAgo(200), color: "#ea580c" },
  { id: "lob-bss", name: "Billing & BSS", description: "Charging, billing and customer care systems", owner: "lena.hoffmann@telecomsec.io", createdAt: daysAgo(180), color: "#db2777" },
  { id: "lob-cm", name: "Capital Markets", description: "Trading, settlement and market data", owner: "raj.torres@telecomsec.io", createdAt: daysAgo(150), color: "#16a34a" },
];

export const PEOPLE = [
  ["Tapasvi Arora", "tapasvi@telecomsec.io"], ["Priya Nair", "priya.nair@telecomsec.io"], ["Dan Okafor", "dan.okafor@telecomsec.io"],
  ["Maria Lopez", "maria.lopez@telecomsec.io"], ["Sam Chen", "sam.chen@telecomsec.io"], ["Lena Hoffmann", "lena.hoffmann@telecomsec.io"],
  ["Raj Torres", "raj.torres@telecomsec.io"], ["Ava Brooks", "ava.brooks@telecomsec.io"], ["Kenji Watanabe", "kenji.watanabe@telecomsec.io"],
  ["Noah Fischer", "noah.fischer@telecomsec.io"], ["Zara Ahmed", "zara.ahmed@telecomsec.io"], ["Leo Martins", "leo.martins@telecomsec.io"],
] as const;
/**
 * Display name for an email. Live mode: the backend's users (never a
 * demo person); falls back to the email itself.
 */
export const personName = (email?: string) => {
  if (!email) return "Unassigned";
  return usersSlice.get().find((u) => u.email.toLowerCase() === email.toLowerCase())?.name || email;
};
/** People for pickers as [name, email]: demo mode the seeded people; live mode the backend's active internal users. */
export function people(): readonly (readonly [string, string])[] {
  return peopleOf(usersSlice.get());
}
let peopleMemo: { users: User[]; out: (readonly [string, string])[] } | undefined;
function peopleOf(users: User[]) {
  if (peopleMemo?.users === users) return peopleMemo.out;
  const out = users.filter((u) => u.active !== false && u.role !== "oem" && u.role !== "msp").map((u) => [u.name || u.email, u.email] as const);
  peopleMemo = { users, out };
  return out;
}
/** Hook form of people(): re-renders when the live user list loads. */
export function usePeople(): readonly (readonly [string, string])[] {
  const users = usersSlice.use();
  return peopleOf(users);
}
/** The signed-in user's email (the actor of local changes). */
export const currentUser = () => sessionSlice.get().userEmail || "system";
export const initials = (name: string) => name.split(/[\s.@]+/).filter(Boolean).slice(0, 2).map((s) => s[0]!.toUpperCase()).join("");

/** The owner org unit of a LOB. */
export function ouForLob(_name: string | undefined): string {
  return "";
}
/** Partner organizations (OEM / MSP) that work tickets in the partner portal. */
export const PARTNER_ORGS = ["Ericsson (OEM)", "Nokia (OEM)", "Accenture (MSP)"];
/** Asset OEM -> the partner organization that maintains its nodes. */
export const PARTNER_OEM: Record<string, string> = { Ericsson: "Ericsson (OEM)", Nokia: "Nokia (OEM)" };
export const INTERNAL_PARTY = "internal";
/** Who fixes this node: its support organization, else the OEM's partner organization, else internal (the LOB owner). */
export function assetParty(a: Pick<Asset, "supportOrg" | "oem">): string {
  if (a.supportOrg) return a.supportOrg;
  // Live mode: only the backend's ownership rules (support organization) name a partner.
  return INTERNAL_PARTY;
}
export const partyLabel = (p: string | undefined) => (!p || p === INTERNAL_PARTY ? "Internal" : p);








/* ============================== slices ============================== */
// Backend slices (live/sync.ts LIVE_SEEDS) say `live: () => []` too; sync supplies their live seed.
export const assetsSlice = createSlice<Asset[]>("assets", () => [], { persist: false, live: () => [] });
export const findingsSlice = createSlice<Finding[]>("findings", () => [], { persist: false, live: () => [] });
export const vulnsSlice = createSlice<Vulnerability[]>("vulns", () => [], { live: () => [] });
export const casesSlice = createSlice<RemediationCase[]>("cases", () => [], { live: () => [] });
export const ticketsSlice = createSlice<Ticket[]>("tickets", () => [], { live: () => [] });
/** Org units (ownership routing): live mode starts with none; the user adds their own. */
export const ousSlice = createSlice<OrgUnit[]>("ous", () => [], { live: () => [] });
export const lobsSlice = createSlice<Lob[]>("lobs", () => [], { live: () => [] });

export const workflowsSlice = createSlice<TicketWorkflow[]>("workflows", () => [], { live: () => [] });

export const DEFAULT_RISK: RiskConfig = {
  impactWeight: 0.4, kevEnabled: true, kevFloor: 0.75, exposedMultiplier: 1.2,
  criticalityMultipliers: { "1": 0.6, "2": 0.75, "3": 0.9, "4": 1.0, "5": 1.1 },
  controlDiscount: 0.15, contextCap: 1.5, threshold: 0.6,
  planThresholds: { critical: 1.5, high: 0.5, medium: -0.5 }, ownershipNamespace: "Team",
  maturityBoost: { Weaponized: 0.15, PoC: 0.05, Unproven: -0.1 },
  useNodeTypes: true,
  blastRadius: { enabled: true, max: 0.15, cap: 40 },
  envWeights: { prod: 1, uat: 0.8, dev: 0.6 },
  lobWeights: {},
  exceptionDiscount: 0.2,
  slaEnabled: true, slaBoost: 0.08, softCeiling: true,
};
/** Saved config merged over the defaults, so configs saved before a field existed keep working. */
export function withRiskDefaults(saved?: Partial<RiskConfig> | null): RiskConfig {
  // "advancedWeightRules" was retired: its rules became the vendor & site adjustments of node types.
  const { advancedWeightRules: _retired, ...s } = (saved ?? {}) as Partial<RiskConfig> & { advancedWeightRules?: boolean };
  return {
    ...DEFAULT_RISK, ...s,
    criticalityMultipliers: { ...DEFAULT_RISK.criticalityMultipliers, ...(s.criticalityMultipliers ?? {}) },
    planThresholds: { ...DEFAULT_RISK.planThresholds, ...(s.planThresholds ?? {}) },
    maturityBoost: { ...DEFAULT_RISK.maturityBoost, ...(s.maturityBoost ?? {}) },
    blastRadius: { ...DEFAULT_RISK.blastRadius, ...(s.blastRadius ?? {}) },
    envWeights: { ...DEFAULT_RISK.envWeights, ...(s.envWeights ?? {}) },
    lobWeights: { ...(s.lobWeights ?? {}) },
  };
}
// v3 key: seeded from a config saved under the old key (merged over the new defaults).
export const riskSlice = createSlice<RiskConfig>("risk.v3", () => ({ ...DEFAULT_RISK }), { live: () => ({ ...DEFAULT_RISK }) });

export const usersSlice = createSlice<User[]>("users", () => [], { live: () => [] });

export const notificationsSlice = createSlice<AppNotification[]>("notifications", () => [], { live: () => [] });
export const activitySlice = createSlice<ActivityItem[]>("activity", () => [], { live: () => [] });
export function logActivity(text: string, actor = currentUser(), link?: string) {
  activitySlice.set((l) => [{ id: uid("a"), at: new Date().toISOString(), actor, text, link }, ...l].slice(0, 200));
}

/** The signed-in demo user and the role they are viewing as (admin by default). */
export const sessionSlice = createSlice<{ userEmail: string; viewAs: Role; organization?: string; /** Live mode: the signed-in user's display name and LOB scope. */ userName?: string; lobScope?: string[]; live?: boolean }>("session", () => ({ userEmail: "", viewAs: "viewer" as Role, live: true }), { live: () => ({ userEmail: "", viewAs: "viewer" as Role, live: true }) });

/* ============================== risk ============================== */
/**
 * One line of a score explanation. `effect` is how many points (0–100 scale) the factor added (+) or
 * removed (−), applying the factors in the order listed; the effects add up to the final score.
 */
export interface RiskFactor { key: string; label: string; value: string; effect: number; layer: "threat" | "context" | "controls" | "time" }
export interface RiskBreakdown {
  threat: number; context: number; controls: number; risk: number; prioritized: boolean;
  criticality: number; exposed: boolean; kevFloorApplied: boolean; passingControls: number;
  /** Impact/likelihood blend before exploit maturity and the KEV floor. */
  threatBase: number;
  maturity: Vulnerability["exploitMaturity"];
  maturityBoost: number;
  /** Where the dominant asset's criticality came from (node type, OEM override, asset override…). */
  criticalitySource: string;
  nodeType?: string;
  /** The affected asset with the highest context (criticality × weight × exposure × environment). */
  dominantAssetId?: string;
  /** Node type business-impact weight × vendor & site adjustments, for the dominant asset. */
  businessWeight: number;
  affectedAssets: number;
  blastFactor: number;
  environment: "prod" | "uat" | "dev" | "none";
  envFactor: number;
  lobWeight: number;
  contextCapped: boolean;
  edrAll: boolean;
  exception: boolean;
  /** Time layer multiplier (SLA breach boost). */
  time: number;
  ageDays: number;
  slaDays: number;
  slaBreached: boolean;
  factors: RiskFactor[];
}

/* ---- inputs that live outside the risk config: node types, adjustments, SLA, exceptions ---- */
export interface ExceptionLike { vulnIds: string[]; status: string; expiresAt: string }
interface ExceptionSource { get: () => ExceptionLike[]; subscribe: (fn: () => void) => () => void }
let excSource: ExceptionSource | undefined;
const EMPTY_EXC: ExceptionLike[] = [];
/** The remediation exceptions slice is registered at startup (by the settings area) so that core
 *  does not import the remediation module. Approved, unexpired exceptions discount the score. */
export function registerExceptionSource(src: ExceptionSource) { excSource = src; ctxCache = undefined; scoredCache = undefined; }
const excSnapshot = () => excSource?.get() ?? EMPTY_EXC;
const excSubscribe = (fn: () => void) => excSource?.subscribe(fn) ?? (() => {});

export interface ScoreContext {
  crit: ReturnType<typeof buildCritIndex>;
  adjustments: ReturnType<typeof critAdjustmentsSlice.get>;
  sla: ReturnType<typeof slaSlice.get>;
  slaByLob: Map<string, ReturnType<typeof slaOverridesSlice.get>[number]>;
  exceptions: Set<string>;
  assetInfo: WeakMap<Asset, { res: CritResolution; adj: number }>;
}
let ctxCache: { deps: unknown[]; ctx: ScoreContext } | undefined;
/** Shared scoring inputs, rebuilt only when one of the underlying slices changes. */
export function getScoreContext(): ScoreContext {
  noteCritBaseline(assetsSlice.get());
  const deps: unknown[] = [nodeTypesSlice.get(), nodeTypePolicySlice.get(), assetCritPinsSlice.get(), critAdjustmentsSlice.get(), slaSlice.get(), slaOverridesSlice.get(), excSnapshot()];
  if (ctxCache && ctxCache.deps.every((d, i) => d === deps[i])) return ctxCache.ctx;
  const now = Date.now();
  const exceptions = new Set<string>();
  for (const e of excSnapshot()) if (e.status === "approved" && new Date(e.expiresAt).getTime() > now) e.vulnIds.forEach((id) => exceptions.add(id));
  const ctx: ScoreContext = {
    crit: buildCritIndex(nodeTypesSlice.get(), nodeTypePolicySlice.get(), assetCritPinsSlice.get()),
    adjustments: critAdjustmentsSlice.get(), sla: slaSlice.get(),
    slaByLob: new Map(slaOverridesSlice.get().map((o) => [o.lob, o])),
    exceptions, assetInfo: new WeakMap(),
  };
  ctxCache = { deps, ctx };
  return ctx;
}
function infoOf(a: Asset, ctx: ScoreContext) {
  let i = ctx.assetInfo.get(a);
  if (!i) { i = { res: resolveCriticality(a, ctx.crit), adj: adjustmentWeight(a, ctx.adjustments) }; ctx.assetInfo.set(a, i); }
  return i;
}
/** Effective criticality and business weight of an asset under a risk configuration. */
export function assetCriticality(a: Asset, cfg: RiskConfig = riskSlice.get(), ctx: ScoreContext = getScoreContext()) {
  const { res, adj } = infoOf(a, ctx);
  const useNt = cfg.useNodeTypes !== false;
  const level = useNt ? res.level : a.criticality;
  const typeWeight = useNt ? res.typeWeight : 1;
  /** Vendor & site adjustments (part of the node type business-impact model). */
  const adjWeight = adj;
  return {
    level, typeWeight, adjWeight, businessWeight: Math.round(typeWeight * adjWeight * 100) / 100,
    source: useNt ? res.source : "own", sourceLabel: useNt ? CRIT_SOURCE_LABEL[res.source] : "Asset's own value",
    nodeType: res.nodeType, classified: res.classified,
  };
}
export function slaDaysFor(v: Vulnerability, ctx: ScoreContext = getScoreContext()): number {
  const o = ctx.slaByLob.get(v.lob) ?? ctx.sla;
  return v.severity === "Critical" ? o.critical : v.severity === "High" ? o.high : v.severity === "Medium" ? o.medium : o.low;
}

/** Above the knee, scores approach 100 smoothly instead of piling up at 100, so the worst stay ranked. */
export const SOFT_KNEE = 0.8;
const SOFT_SCALE = 0.6;
export function softCeil(raw: number): number {
  if (raw <= SOFT_KNEE) return Math.max(0, raw);
  return SOFT_KNEE + (1 - SOFT_KNEE) * (1 - Math.exp(-(raw - SOFT_KNEE) / SOFT_SCALE));
}
const ENV_LABEL = { prod: "Production", uat: "UAT", dev: "Development", none: "No assets" } as const;
const pctStr = (x: number) => `${Math.round(x * 100)}%`;
const mult = (x: number) => `×${x.toFixed(2)}`;
const signedPct = (x: number) => (x === 0 ? "no boost" : `${x > 0 ? "+" : "−"}${Math.round(Math.abs(x) * 100)}%`);

/**
 * Four-layer risk, kept 0–1 internally (screens show it out of 100):
 *   threat   = impact/likelihood blend × (1 + exploit-maturity boost), raised to the KEV floor
 *   context  = criticality × business weight × exposure × blast radius × environment × LOB, capped
 *   controls = (1 − EDR discount) × (1 − exception discount)
 *   time     = 1 + SLA-breach boost
 *   risk     = threat × context × controls × time, softly compressed above 80 (or capped at 100)
 */
export function scoreVuln(v: Vulnerability, assetsById: Map<string, Asset>, cfgIn: RiskConfig, ctx: ScoreContext = getScoreContext()): RiskBreakdown {
  const cfg = cfgIn.maturityBoost && cfgIn.envWeights && cfgIn.blastRadius ? cfgIn : withRiskDefaults(cfgIn);
  const factors: RiskFactor[] = [];
  let shown = 0; // running score in points, as already attributed
  const step = (key: string, label: string, value: string, layer: RiskFactor["layer"], running: number) => {
    const pts = Math.round(running * 100);
    factors.push({ key, label, value, effect: pts - shown, layer });
    shown = pts;
  };

  /* threat */
  const impactNorm = Math.min(1, v.impact / 6);
  const threatBase = cfg.impactWeight * impactNorm + (1 - cfg.impactWeight) * v.epss;
  step("threat", "Impact and likelihood", `impact ${v.impact.toFixed(1)}/6 · EPSS ${pctStr(v.epss)} (${pctStr(cfg.impactWeight)} / ${pctStr(1 - cfg.impactWeight)})`, "threat", threatBase);
  const maturityBoost = cfg.maturityBoost[v.exploitMaturity] ?? 0;
  let threat = Math.max(0, Math.min(1, threatBase * (1 + maturityBoost)));
  step("maturity", "Exploit maturity", `${v.exploitMaturity} · ${signedPct(maturityBoost)}`, "threat", threat);
  let kevFloorApplied = false;
  if (cfg.kevEnabled && v.kev && threat < cfg.kevFloor) { threat = cfg.kevFloor; kevFloorApplied = true; }
  step("kev", "CISA KEV", !v.kev ? "Not listed" : !cfg.kevEnabled ? "Listed · floor off" : kevFloorApplied ? `Listed · raised to the floor of ${Math.round(cfg.kevFloor * 100)}` : "Listed · already above the floor", "threat", threat);

  /* context: each affected asset gets criticality × business weight × exposure × environment; the
     asset with the highest product drives the score (it is the one an attacker would go for). */
  let n = 0, devices = 0, edrDevices = 0, exposedCount = 0;
  let best: { ac: ReturnType<typeof assetCriticality>; a: Asset; crit: number; exp: number; env: number; total: number } | undefined;
  for (const id of v.assetIds) {
    const a = assetsById.get(id); if (!a) continue;
    n++;
    if (a.public) exposedCount++;
    if (a.class === "UnifiedDevice") { devices++; if (a.edrInstalled ?? a.protected === "Protected") edrDevices++; }
    const ac = assetCriticality(a, cfg, ctx);
    const crit = cfg.criticalityMultipliers[String(ac.level)] ?? 1;
    const exp = a.public ? cfg.exposedMultiplier : 1;
    const env = cfg.envWeights[a.environment] ?? 1;
    const total = crit * ac.businessWeight * exp * env;
    if (!best || total > best.total || (total === best.total && ac.level > best.ac.level)) best = { ac, a, crit, exp, env, total };
  }
  const exposed = exposedCount > 0;
  const criticality = best?.ac.level ?? 1;
  const critMult = best?.crit ?? 1;
  const businessWeight = best?.ac.businessWeight ?? 1;
  const expMult = best?.exp ?? 1;
  const envFactor = best?.env ?? 1;
  const env: RiskBreakdown["environment"] = best?.a.environment ?? "none";
  const blastFactor = cfg.blastRadius.enabled && n > 1 ? 1 + cfg.blastRadius.max * Math.min(1, Math.log(n) / Math.log(Math.max(2, cfg.blastRadius.cap))) : 1;
  const lobWeight = cfg.lobWeights[v.lob] ?? 1;
  const who = best ? ` on ${best.a.displayName}` : "";
  let run = threat;
  run *= critMult;
  step("criticality", "Asset criticality", best ? `Level ${criticality}${who} · ${best.ac.sourceLabel}${best.ac.nodeType ? ` (${best.ac.nodeType})` : ""} · ${mult(critMult)}` : "No affected assets found", "context", run);
  run *= businessWeight;
  step("weight", "Business-impact weight", best ? `${mult(businessWeight)}${best.ac.adjWeight !== 1 ? ` (node type ${mult(best.ac.typeWeight)} · vendor & site ${mult(best.ac.adjWeight)})` : best.ac.classified || !best.ac.nodeType ? "" : " (unclassified node type)"}` : "—", "context", run);
  run *= expMult;
  const otherExposed = exposedCount - (best?.a.public ? 1 : 0);
  step("exposure", "Internet exposure", best?.a.public ? `Exposed · ${mult(expMult)}` : `Not exposed${otherExposed > 0 ? ` (${otherExposed} other affected asset${otherExposed === 1 ? " is" : "s are"})` : ""}`, "context", run);
  run *= envFactor;
  step("environment", "Environment", `${ENV_LABEL[env]}${envFactor !== 1 ? ` · ${mult(envFactor)}` : ""}`, "context", run);
  run *= blastFactor;
  step("blast", "Blast radius", `${n} affected asset${n === 1 ? "" : "s"}${blastFactor !== 1 ? ` · ${mult(blastFactor)}` : ""}`, "context", run);
  run *= lobWeight;
  step("lob", "Line of business", `${v.lob}${lobWeight !== 1 ? ` · ${mult(lobWeight)}` : ""}`, "context", run);
  const contextRaw = critMult * businessWeight * expMult * envFactor * blastFactor * lobWeight;
  const contextCapped = contextRaw > cfg.contextCap;
  const context = Math.min(cfg.contextCap, contextRaw);
  if (contextCapped) { run = threat * context; step("cap", "Context cap", `Capped at ${mult(cfg.contextCap)} (was ${mult(contextRaw)})`, "context", run); }

  /* controls */
  const edrAll = devices > 0 && edrDevices === devices;
  const edrMult = edrAll ? 1 - cfg.controlDiscount : 1;
  run *= edrMult;
  step("edr", "EDR coverage", devices === 0 ? "No devices affected" : edrAll ? `EDR on all ${devices} device${devices === 1 ? "" : "s"} · −${pctStr(cfg.controlDiscount)}` : `EDR missing on ${devices - edrDevices} of ${devices}`, "controls", run);
  const exception = ctx.exceptions.has(v.id);
  const excMult = exception ? 1 - cfg.exceptionDiscount : 1;
  run *= excMult;
  step("exception", "Risk exception", exception ? `Approved exception active · −${pctStr(cfg.exceptionDiscount)}` : "None", "controls", run);
  const controls = edrMult * excMult;
  const passingControls = (edrAll ? 1 : 0) + (exception ? 1 : 0);

  /* time */
  const ageDays = Math.max(0, Math.floor((NOW - new Date(v.firstSeen).getTime()) / DAY));
  const slaDays = slaDaysFor(v, ctx);
  const slaBreached = v.status !== "resolved" && ageDays > slaDays;
  const time = cfg.slaEnabled && slaBreached ? 1 + cfg.slaBoost : 1;
  run *= time;
  step("sla", "Age vs SLA", `${ageDays} days open · ${v.severity} SLA ${slaDays} days${slaBreached ? (cfg.slaEnabled ? ` · breached, +${pctStr(cfg.slaBoost)}` : " · breached (boost off)") : ""}`, "time", run);

  const raw = threat * context * controls * time;
  const risk = cfg.softCeiling ? softCeil(raw) : Math.min(1, raw);
  if (risk !== raw) step("ceiling", cfg.softCeiling ? "Soft ceiling" : "Score ceiling", cfg.softCeiling ? `${Math.round(raw * 100)} compressed to ${Math.round(risk * 100)} (scores above ${SOFT_KNEE * 100} approach 100)` : `${Math.round(raw * 100)} capped at 100`, "time", risk);

  return {
    threat, context, controls, risk, prioritized: risk >= cfg.threshold, criticality, exposed, kevFloorApplied, passingControls,
    threatBase, maturity: v.exploitMaturity, maturityBoost, criticalitySource: best?.ac.sourceLabel ?? "—", nodeType: best?.ac.nodeType, businessWeight, dominantAssetId: best?.a.id,
    affectedAssets: n, blastFactor, environment: env, envFactor, lobWeight, contextCapped, edrAll, exception,
    time, ageDays, slaDays, slaBreached, factors,
  };
}

export type ScoredVuln = Vulnerability & { score: RiskBreakdown };

const LIVE_LAYER: Record<string, RiskFactor["layer"]> = {
  exposure_adj: "context", edr: "controls",
  exploit: "threat", exploitability: "threat", epss: "threat", cvss: "threat", kev: "threat", exprt: "threat", cve_risk: "threat", evidence: "threat", threat: "threat", intel: "threat",
  node: "context", node_criticality: "context", criticality: "context", host_count: "context", hosts: "context", exposure: "context", blast: "context", lob: "context",
  control: "controls", controls: "controls", compensating: "controls", exception: "controls",
  age: "time", sla: "time",
};
const liveLayer = (key: string): RiskFactor["layer"] => LIVE_LAYER[key] ?? LIVE_LAYER[key.split("_")[0]] ?? (/control/.test(key) ? "controls" : /node|host|asset|crit/.test(key) ? "context" : /age|sla|time/.test(key) ? "time" : "threat");
/**
 * Live mode: the backend's score is the score. The local model still supplies the context fields the
 * screens show (criticality, exposure, EDR), but risk, the prioritized flag and the factor list come
 * from the backend's weighted signals (each signal's points out of 100).
 */
function liveBreakdown(v: Vulnerability, local: RiskBreakdown, cfg: RiskConfig): RiskBreakdown {
  const live = v.live!;
  const factors = liveFactors(live);
  const risk = Math.max(0, Math.min(1, (live.score ?? 0) / 100));
  const threatPts = factors.filter((f) => f.layer === "threat").reduce((s2, f) => s2 + f.effect, 0);
  const bd = live.breakdown as { base_score?: number; node_criticality?: { value: number; source: string }; context?: { exposed_hosts?: number; edr_hosts?: number; affected_hosts?: number; sla_breached?: boolean; age_days?: number } };
  const nc = bd.node_criticality;
  const ctx = bd.context;
  const base = typeof bd.base_score === "number" && bd.base_score > 0 ? bd.base_score : undefined;
  return {
    ...local,
    risk,
    // Same rule as the backend's prioritized tab: at or above the threshold, still open, not excepted.
    prioritized: live.score !== null && risk >= cfg.threshold && v.status !== "resolved" && !live.exception,
    threat: Math.max(0, Math.min(1, threatPts / 100)),
    context: base && live.score !== null ? live.score / base : 1,
    controls: 1,
    time: 1,
    criticality: nc ? Math.max(1, Math.min(5, Math.ceil(nc.value / 2))) : local.criticality,
    criticalitySource: nc ? `${nc.source.replace(/_/g, " ")} · ${nc.value}/10` : local.criticalitySource,
    nodeType: live.nodeType || local.nodeType,
    exposed: ctx?.exposed_hosts !== undefined ? ctx.exposed_hosts > 0 : local.exposed,
    edrAll: ctx?.edr_hosts !== undefined && ctx.affected_hosts ? ctx.edr_hosts >= ctx.affected_hosts : local.edrAll,
    slaBreached: ctx?.sla_breached ?? local.slaBreached,
    ageDays: ctx?.age_days ?? local.ageDays,
    affectedAssets: Math.max(local.affectedAssets, live.hostCount),
    factors,
  };
}
/**
 * The backend's score as factor lines in points: each weighted signal's points (they add up to the
 * base score), then each applied adjustment (exposure, EDR, controls, SLA…) as the points its
 * multiplier added or removed, then the 0–100 cap.
 */
export function liveFactors(live: LiveVulnInfo): RiskFactor[] {
  const bd = live.breakdown as { contributions?: { key: string; label: string; points: number; detail: string; weight: number }[]; base_score?: number; adjustments?: { key: string; label: string; detail: string; factor: number; applied: boolean }[] };
  const factors: RiskFactor[] = [];
  let running = 0;
  for (const c of bd.contributions ?? []) { factors.push({ key: c.key, label: c.label, value: c.detail || `${Math.round(c.points)} of ${Math.round(c.weight)} points`, effect: c.points, layer: liveLayer(c.key) }); running += c.points; }
  if (typeof bd.base_score === "number") running = bd.base_score;
  for (const a of bd.adjustments ?? []) {
    if (!a.applied || a.factor === 1) { factors.push({ key: a.key, label: a.label, value: a.detail, effect: 0, layer: liveLayer(a.key) }); continue; }
    const next = running * a.factor;
    factors.push({ key: a.key, label: a.label, value: `${a.detail} · ×${a.factor.toFixed(2)}`, effect: next - running, layer: liveLayer(a.key) });
    running = next;
  }
  if (live.score !== null && factors.length && Math.abs(running - live.score) >= 0.5) {
    factors.push({ key: "cap", label: running > live.score ? "Score ceiling" : "Rounding", value: `${Math.round(running)} → ${Math.round(live.score)}`, effect: live.score - running, layer: "time" });
  }
  if (live.score === null) factors.push({ key: "unscored", label: "Not scored yet", value: "Run prioritization on the backend to score it", effect: 0, layer: "threat" });
  return factors;
}
let scoredCache: { v: unknown; a: unknown; c: unknown; x: unknown; out: ScoredVuln[] } | undefined;
export function scoreAll(vulns: Vulnerability[], assets: Asset[], cfg: RiskConfig): ScoredVuln[] {
  noteCritBaseline(assets);
  const ctx = getScoreContext();
  if (scoredCache && scoredCache.v === vulns && scoredCache.a === assets && scoredCache.c === cfg && scoredCache.x === ctx) return scoredCache.out;
  const byId = assetMapFor(assets);
  const out = vulns.map((v) => ({ ...v, score: v.live ? liveBreakdown(v, scoreVuln(v, byId, cfg, ctx), cfg) : scoreVuln(v, byId, cfg, ctx) }));
  scoredCache = { v: vulns, a: assets, c: cfg, x: ctx, out };
  return out;
}
/** Hook: every vulnerability with its live risk score under the current configuration. Re-renders when
 *  the risk config, node types, vendor & site adjustments, SLA policy or exceptions change. */
export function useScoredVulns(): ScoredVuln[] {
  const v = vulnsSlice.use(); const a = assetsSlice.use(); const c = riskSlice.use();
  nodeTypesSlice.use(); nodeTypePolicySlice.use(); assetCritPinsSlice.use(); critAdjustmentsSlice.use(); slaSlice.use(); slaOverridesSlice.use();
  useSyncExternalStore(excSubscribe, excSnapshot, excSnapshot);
  return scoreAll(v, a, c);
}
export function useAssetMap(): Map<string, Asset> {
  const a = assetsSlice.use();
  return assetMapFor(a);
}
let amCache: { a: Asset[]; m: Map<string, Asset> } | undefined;
function assetMapFor(a: Asset[]) { if (amCache?.a === a) return amCache.m; const m = new Map(a.map((x) => [x.id, x])); amCache = { a, m }; return m; }

/** Overall portfolio risk 0-10: weighted mean of the top-decile open risk scores. */
export function portfolioRisk(scored: ScoredVuln[]) {
  const open = scored.filter((v) => v.status !== "resolved").map((v) => v.score.risk).sort((a, b) => b - a);
  if (!open.length) return 0;
  const top = open.slice(0, Math.max(5, Math.ceil(open.length * 0.1)));
  return Math.round((top.reduce((s, x) => s + x, 0) / top.length) * 100) / 10;
}
/** The same portfolio risk on the 0–100 scale every screen uses. */
export function portfolioRisk100(scored: ScoredVuln[]) { return Math.round(portfolioRisk(scored) * 10); }

/* ============================== formatting ============================== */
export function ago(iso?: string) {
  if (!iso) return "—";
  const d = (NOW - new Date(iso).getTime()) / DAY;
  const abs = Math.abs(d);
  const fut = d < 0;
  const s = abs < 1 / 24 ? `${Math.max(1, Math.round(abs * 1440))} min` : abs < 1 ? `${Math.round(abs * 24)} hours` : abs < 30 ? `${Math.round(abs)} day${Math.round(abs) === 1 ? "" : "s"}` : abs < 365 ? `${Math.round(abs / 30)} month${Math.round(abs / 30) === 1 ? "" : "s"}` : `${Math.round(abs / 365)} year${Math.round(abs / 365) === 1 ? "" : "s"}`;
  return fut ? `in ${s}` : `${s} ago`;
}
export function fmtDate(iso?: string) {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}
export function compact(n: number) {
  return n >= 1000 ? `${(n / 1000).toFixed(n >= 10000 ? 0 : 1).replace(/\.0$/, "")}K` : String(n);
}
export const SEV_ORDER: Record<Severity, number> = { Critical: 4, High: 3, Medium: 2, Low: 1 };
export const RESOLUTION_LABEL: Record<VulnResolution, string> = { patched: "Patched", risk_accepted: "Risk accepted", not_exploitable: "Not exploitable", false_positive: "False positive", mitigated: "Mitigated" };
export const STATUS_LABEL: Record<VulnStatus, string> = { open: "Open", in_progress: "In progress", resolved: "Resolved" };
export const CASE_STATUS_LABEL: Record<CaseStatus, string> = { open: "Open", awaiting_verification: "Awaiting verification", resolved: "Resolved" };
export const CLOSURE_LABEL: Record<ClosureReason, string> = { patched: "Patched", compensating_control: "Compensating control in place", accepted_risk: "Accepted risk", false_positive: "False positive" };

/** Risk is kept as 0–1 internally; every screen shows it as a score out of 100. */
export function riskPct(r: number): number { return Math.round(Math.max(0, Math.min(1, r)) * 100 + 1e-9); } // epsilon: 0.565*100 is 56.4999…
export function fmtRisk(r: number): string { return String(riskPct(r)); }
