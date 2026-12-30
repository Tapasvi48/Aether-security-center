/**
 * OWNER: assets area. SBOM components, smart classes, saved queries and query history,
 * LOB upload history and inventory column mappings.
 */
import { createSlice } from "./store";

/* ============================== SBOM ============================== */
export type Ecosystem = "npm" | "maven" | "pypi" | "go" | "deb" | "rpm";
export const ECOSYSTEMS: Ecosystem[] = ["npm", "maven", "pypi", "go", "deb", "rpm"];
export interface SbomComponent {
  id: string;
  name: string;
  version: string;
  ecosystem: Ecosystem;
  purl: string;
  license: string;
  supplier: string;
  /** Vulnerability product name this component maps to (vulnsSlice.product), if any. */
  product?: string;
  /** Version that fixes the known vulnerabilities. */
  fixVersion?: string;
  latestVersion: string;
  direct: boolean;
  assetIds: string[];
  firstSeen: string;
}



/** Live mode: no SBOM until an SBOM source is connected. */
export const sbomSlice = createSlice<SbomComponent[]>("sbom", () => [], { persist: false, live: () => [] });

export const COPYLEFT = /GPL|LGPL|MPL|EPL/;
export function licenseRisk(l: string): "copyleft" | "weak" | "permissive" | "commercial" {
  if (/Oracle|FUTC/.test(l)) return "commercial";
  if (/LGPL|MPL|EPL|Classpath/.test(l)) return "weak";
  if (/GPL/.test(l)) return "copyleft";
  return "permissive";
}

/* ============================== smart classes ============================== */
export type RuleOp = "=" | "!=" | ">" | ">=" | "<" | "<=" | "~=" | "exists" | "missing";
export interface Rule { id: string; prop: string; op: RuleOp; value: string }
export interface SmartClass {
  id: string;
  name: string;
  description: string;
  target: "UnifiedDevice" | "UnifiedIdentity" | "*";
  match: "all" | "any";
  rules: Rule[];
  color: string;
  icon: string;
  owner: string;
  createdAt: string;
  updatedAt: string;
}
export const smartClassesSlice = createSlice<SmartClass[]>("smartClasses", () => [], { live: () => [] });

/* ============================== saved queries + history ============================== */
export interface SavedQuery { id: string; name: string; description: string; query: string; tags: string[]; owner: string; createdAt: string; pinned?: boolean }
export const savedQueriesSlice = createSlice<SavedQuery[]>("savedQueries", () => [], { live: () => [] });
export interface QueryRun { id: string; query: string; at: string; count: number; ms: number; ok: boolean }
export const queryHistorySlice = createSlice<QueryRun[]>("queryHistory", () => [], { live: () => [] });

/* ============================== LOB uploads + inventory mapping ============================== */
export interface UploadRecord {
  id: string;
  lobId: string;
  fileName: string;
  kind: "scan" | "inventory";
  format: "nessus" | "csv" | "xlsx";
  sizeBytes: number;
  uploadedAt: string;
  uploadedBy: string;
  status: "completed" | "awaiting_mapping" | "mapped" | "failed";
  hosts: number;
  findings: number;
  newVulns: number;
  /** Inventory uploads: detected header columns and up to 500 parsed rows. */
  columns?: string[];
  rows?: string[][];
  matched?: number;
  note?: string;
}
export const INVENTORY_FIELDS: { key: string; label: string; hint: string }[] = [
  { key: "nodeType", label: "Node type", hint: "MME, SGW, eNodeB, web server…" },
  { key: "owner", label: "Owner", hint: "Owner email or name" },
  { key: "criticality", label: "Criticality", hint: "1 (low) to 5 (crown jewel)" },
  { key: "oem", label: "Hardware OEM", hint: "Ericsson, Nokia, Cisco…" },
  { key: "appOem", label: "Application OEM", hint: "Vendor of the software stack" },
  { key: "environment", label: "Environment", hint: "prod, uat or dev" },
  { key: "region", label: "Region / site", hint: "Data centre or cloud region" },
  { key: "domain", label: "Domain", hint: "Network domain or circle" },
];
export interface InventoryMapping {
  lobId: string;
  uploadId?: string;
  hostIdColumn: string;
  hostIdField: "hostname" | "ip" | "deviceId";
  fields: Record<string, string>;   // inventory field key -> column name
  updatedAt: string;
  appliedAt?: string;
}

export const uploadsSlice = createSlice<UploadRecord[]>("lobUploads", () => [], { live: () => [] });

export const inventoryMappingsSlice = createSlice<InventoryMapping[]>("inventoryMappings", () => [], { live: () => [] });

/** Query handed to the search console by other pages ("Open as query"); the console runs it on open. */
export const searchDraftSlice = createSlice<{ query: string; at: number } | null>("searchDraft", () => null, { live: "shared" });
export function openInSearch(query: string, navigate: (to: string) => void) {
  searchDraftSlice.set({ query, at: Date.now() });
  navigate("/search");
}
