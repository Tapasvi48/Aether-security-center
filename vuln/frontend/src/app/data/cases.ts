/**
 * Manual remediation cases: created from selected vulnerabilities, from CVE ids to watch (a new
 * PHP CVE no scan has found yet) or from a vendor advisory. Demo mode writes casesSlice; live
 * mode POSTs /api/cases (live/cases.ts). A watched CVE that a later scan finds on the case's
 * product / LOB is linked to the case (backend: after every ingestion).
 */
import {
  type CaseOrigin, type CasePriority, type RemediationCase, type Vulnerability,
} from "./core";
import { liveCreateCase } from "../live/cases";

export const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;

/** Free text → CVE ids (upper case, de-duplicated) and the tokens that are not CVE ids. */
export function parseCves(text: string): { cves: string[]; invalid: string[] } {
  const cves: string[] = [];
  const invalid: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    const t = raw.trim().toUpperCase();
    if (!t) continue;
    if (CVE_ID_RE.test(t)) { if (!cves.includes(t)) cves.push(t); } else invalid.push(raw.trim());
  }
  return { cves, invalid };
}

export function caseOrigin(c: RemediationCase): CaseOrigin { return c.origin ?? "manual"; }

/** Watched CVEs that no vulnerability on the case carries yet. */
export function unseenWatch(c: RemediationCase, byId: Map<string, Vulnerability>): string[] {
  if (!c.watchCves?.length) return [];
  const seen = new Set(c.vulnIds.flatMap((id) => { const v = byId.get(id); return v ? [v.cve.toUpperCase()] : []; }));
  return c.watchCves.filter((cve) => !seen.has(cve));
}

export interface NewCaseInput {
  title: string;
  product?: string;
  vendor?: string;
  lob?: string;
  priority: CasePriority;
  owner?: string;
  dueDate: string; // yyyy-mm-dd
  vulnIds: string[];
  cves: string[];
  advisory?: { id: string; liveId?: string; sourceId: string };
  description?: string;
}


const RANK: Record<CasePriority, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 };


export async function createManualCase(input: NewCaseInput): Promise<RemediationCase> {
  return liveCreateCase({
    title: input.title, description: input.description || null, vulnerability_ids: input.vulnIds.length ? input.vulnIds : undefined,
    cve_ids: input.cves.length ? input.cves : undefined, advisory_id: input.advisory?.liveId, vendor: input.vendor || null,
    product: input.product || null, lob: input.lob || null, priority: input.priority.toLowerCase(), owner: input.owner || null,
    due_date: input.dueDate || null,
  });
}

/** Highest severity of the given vulnerabilities (default High). */
export function priorityOf(vulns: Vulnerability[]): CasePriority {
  return vulns.map((v) => v.severity as CasePriority).sort((a, b) => RANK[a] - RANK[b])[0] ?? "High";
}
