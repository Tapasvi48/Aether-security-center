/**
 * Actions that work in both modes: demo (slices) and connected (real /api/easm routes, then reload the list).
 * Every action resolves to { ok, message } so pages can toast the real outcome.
 */
import { uid } from "../../data/store";
import {
  findingsSlice, candidatesSlice, channelsSlice, settingsSlice,
  logEa, parseScope, SEV_RANK,
  type EaTarget, type Triage, type ScanMode, type EaChannel, type Attribution, type EaTakeover,
} from "../../data/easm";
import { easmFetch, loadRemote, type RemoteKey } from "../../live/easm";

export interface Outcome<T = unknown> { ok: boolean; message: string; data?: T }
const ok = <T,>(message: string, data?: T): Outcome<T> => ({ ok: true, message, data });
const fail = (message: string): Outcome<never> => ({ ok: false, message });
const reload = (...ks: RemoteKey[]) => ks.forEach((k) => void loadRemote(k));

export interface TargetInput { label: string; value: string; owner: string; lob: string; tags: string[]; scheduleMinutes: number; maxIps: number; profile: EaTarget["profile"]; surface: EaTarget["surface"]; scannerId?: string; note: string; autoscan: boolean; confirmOverlap?: boolean; cidrs?: string[]; scan?: string[] }

/** Add a seed. An ASN first returns the announced prefixes to choose from (`data.choose`). */
export async function addTarget(inp: TargetInput): Promise<Outcome<{ choose?: { cidr: string; addresses: number; coveredBy: string }[]; asn?: string }>> {
  const p = parseScope(inp.value);
  if (p.error) return fail(p.error);
  const r = await easmFetch<{ ok: boolean; choose?: boolean; asn?: string; prefixes?: { cidr: string; addresses: number; covered_by: string }[]; id?: number; scan_started?: boolean; cidrs?: number; skipped?: string[]; scans_started?: number }>("/targets", {
    method: "POST", body: { value: p.normalized, label: inp.label || p.normalized, owner: inp.owner, lob: inp.lob, tags: inp.tags.join(","), schedule_minutes: inp.scheduleMinutes, max_ips: inp.maxIps, surface: inp.surface, scanner_id: inp.scannerId || undefined, note: inp.note, autoscan: inp.autoscan, confirm_overlap: inp.confirmOverlap, cidrs: inp.cidrs, scan: inp.scan },
  });
  if (!r.ok) return fail(r.error ?? "Could not add the seed");
  if (r.data?.choose) return ok(`${r.data.asn} announces ${r.data.prefixes?.length ?? 0} prefixes`, { asn: r.data.asn, choose: (r.data.prefixes ?? []).map((x) => ({ cidr: x.cidr, addresses: x.addresses, coveredBy: x.covered_by })) });
  reload("targets", "scans");
  return ok(r.data?.cidrs !== undefined ? `Added ${r.data.cidrs} subnet(s)${r.data.skipped?.length ? `, skipped ${r.data.skipped.length} already covered` : ""}` : `Seed added${r.data?.scan_started ? " — first scan started" : ""}`);
}
export async function editTarget(id: string, changes: Partial<EaTarget>): Promise<Outcome> {
  const body: Record<string, unknown> = {};
  const map: Record<string, string> = { label: "label", owner: "owner", lob: "lob", enabled: "enabled", scheduleMinutes: "schedule_minutes", maxIps: "max_ips", profile: "profile", note: "note", surface: "surface", scannerId: "scanner_id" };
  for (const [k, v] of Object.entries(changes)) if (map[k]) body[map[k]] = typeof v === "boolean" ? (v ? 1 : 0) : v;
  if (changes.tags) body.tags = changes.tags.join(",");
  const r = await easmFetch(`/targets/${encodeURIComponent(id)}`, { method: "PUT", body });
  if (!r.ok) return fail(r.error ?? "Save failed");
  reload("targets");
  return ok("Seed saved");
}
export async function deleteTarget(id: string): Promise<Outcome> {
  const r = await easmFetch(`/targets/${encodeURIComponent(id)}`, { method: "DELETE" });
  if (!r.ok) return fail(r.error ?? "Delete failed");
  reload("targets", "hosts", "ports", "findings");
  return ok("Seed and its results deleted");
}
export async function startScan(o: { targetId?: string; mode: ScanMode; deep: boolean; nodeId?: string; ips?: string[] }): Promise<Outcome> {
  const r = await easmFetch<{ message?: string; job_id?: number }>("/scan", { method: "POST", body: { target_id: o.targetId ? Number(o.targetId) || o.targetId : undefined, mode: o.mode, deep: o.deep, node_id: o.nodeId && o.nodeId !== "local" ? Number(o.nodeId) || o.nodeId : undefined, ips: o.ips } });
  if (!r.ok) return fail(r.error ?? "Could not start the scan");
  reload("scans", "targets");
  return ok(r.data?.message ?? "Scan started");
}
export async function cancelScan(id: string): Promise<Outcome> {
  const jid = id.startsWith("job-") ? id.slice(4) : id;
  const r = await easmFetch(`/scan/${encodeURIComponent(jid)}/cancel`, { method: "POST" });
  if (!r.ok) return fail(r.error ?? "Cancel failed");
  reload("scans");
  return ok("Cancellation requested");
}
export async function retryFailure(id: string): Promise<Outcome> {
  const r = await easmFetch(`/scan/engine-failures/${encodeURIComponent(id)}/retry`, { method: "POST" }); return r.ok ? ok("Retry queued") : fail(r.error ?? "Retry failed");
}
export async function setFindingStatus(ids: string[], status: Triage, remark?: string): Promise<Outcome> {
  const st = status === "false-positive" ? "accepted" : status;
  const rm = status === "false-positive" ? `False positive: ${remark ?? ""}` : remark;
  const r = ids.length === 1 ? await easmFetch(`/vulns/${encodeURIComponent(ids[0])}`, { method: "PUT", body: { status: st, remark: rm } }) : await easmFetch("/vulns/bulk", { method: "POST", body: { ids: ids.map(Number), status: st, remark: rm } });
  if (!r.ok) return fail(r.error ?? "Update failed");
  reload("findings");
  return ok(`${ids.length} finding(s) updated`);
}
export async function setAlertStatus(ids: string[], status: "open" | "ack" | "closed", remark?: string): Promise<Outcome> {
  for (const id of ids) { const r = await easmFetch(`/alerts/${encodeURIComponent(id)}`, { method: "PUT", body: { status, remark } }); if (!r.ok) return fail(r.error ?? "Update failed"); }
  reload("alerts");
  return ok(`${ids.length} alert(s) updated`);
}
export async function ackAllAlerts(): Promise<Outcome> {
  const r = await easmFetch("/alerts/ack-all", { method: "POST" }); if (!r.ok) return fail(r.error ?? "Failed"); reload("alerts"); return ok("All open alerts acknowledged");
}
export async function acceptBaseline(): Promise<Outcome> {
  const r = await easmFetch("/baseline/accept", { method: "POST" }); if (!r.ok) return fail(r.error ?? "Failed"); reload("changes", "ports", "findings"); return ok("Baseline accepted — current state is the new known-good");
}
export async function setHostWatch(_id: string, ip: string, watched: boolean): Promise<Outcome> {
  const r = await easmFetch(`/hosts/${encodeURIComponent(ip)}/watch`, { method: "PUT", body: { watched } }); if (!r.ok) return fail(r.error ?? "Failed"); reload("hosts");
  return ok(watched ? "Added to watchlist" : "Removed from watchlist");
}
export async function setHostOwner(_id: string, ip: string, owner: string, lob: string): Promise<Outcome> {
  const r = await easmFetch(`/host/${encodeURIComponent(ip)}/owner`, { method: "PUT", body: { owner, lob } }); if (!r.ok) return fail(r.error ?? "Failed"); reload("hosts"); return ok("Owner saved");
}
export async function setHostTags(_id: string, ip: string, tags: string[]): Promise<Outcome> {
  const r = await easmFetch(`/host/${encodeURIComponent(ip)}/tags`, { method: "PUT", body: { tags } }); if (!r.ok) return fail(r.error ?? "Failed"); reload("hosts"); return ok("Tags saved");
}
export async function refreshIntel(_id: string, ip: string): Promise<Outcome> {
  const r = await easmFetch(`/host/${encodeURIComponent(ip)}/intel`, { method: "POST" }); if (!r.ok) return fail(r.error ?? "Lookup failed"); reload("hosts"); return ok("Reputation refreshed");
}
export async function setAttribution(kind: "host" | "subdomain", key: string, value: Attribution): Promise<Outcome> {
  const r = await easmFetch("/attribution", { method: "POST", body: { [kind === "host" ? "ip" : "host"]: key, attribution: value } }); if (!r.ok) return fail(r.error ?? "Failed"); reload(kind === "host" ? "hosts" : "subdomains"); return ok("Attribution saved");
}
export async function setTakeoverState(id: string, state: EaTakeover["state"]): Promise<Outcome> {
  const r = await easmFetch(`/takeovers/${encodeURIComponent(id)}`, { method: "POST", body: { state } }); if (!r.ok) return fail(r.error ?? "Failed"); reload("takeovers"); return ok(`Takeover ${state}`);
}
export async function decideCandidate(id: string, status: "accepted" | "rejected"): Promise<Outcome> {
  const r = await easmFetch(`/attribution/candidates/${encodeURIComponent(id)}`, { method: "POST", body: { status: status === "accepted" ? "owned" : "out-of-scope" } }); if (!r.ok) return fail(r.error ?? "Failed");
  candidatesSlice.set((l) => l.map((c) => (c.id === id ? { ...c, status } : c)));
  return ok(status === "accepted" ? "Accepted — added to the inventory for the next scan" : "Rejected");
}
/** Send one sample alert to a channel so the settings can prove it works. */
export async function testChannel(c: EaChannel): Promise<Outcome> {
  const r = await easmFetch<{ ok?: boolean; detail?: string }>("/notify/test", { method: "POST", body: { channel: c.kind } });
  const res = { at: new Date().toISOString(), ok: r.ok && r.data?.ok !== false, detail: r.ok ? r.data?.detail ?? `Delivered (${r.ms} ms)` : r.error ?? "failed" };
  channelsSlice.set((l) => l.map((x) => (x.id === c.id ? { ...x, lastTest: res } : x)));
  return res.ok ? ok(`Test sent to ${c.name}`) : fail(res.detail);
}
export async function saveSettings(changes: Record<string, string | number | boolean>): Promise<Outcome> {
  const body = Object.fromEntries(Object.entries(changes).map(([k, v]) => [k, typeof v === "boolean" ? (v ? "1" : "0") : String(v)]));
  const r = await easmFetch("/settings", { method: "PUT", body });
  if (!r.ok) return fail(r.error ?? "Save failed");
  settingsSlice.set((s) => ({ ...s, ...changes }));
  logEa("Changed settings", Object.keys(changes).join(", "));
  return ok("Settings saved");
}
export function deliveryFor(sev: keyof typeof SEV_RANK) {
  return channelsSlice.get().filter((c) => c.enabled && SEV_RANK[sev] >= SEV_RANK[c.minSeverity]).map((c) => c.name);
}

/* =========================================================================================== rebuild: new actions */
import { createSlice } from "../../data/store";
import {
  leakedSlice, cloudSlice, pathsSlice, reportRunsSlice, reportsSlice, vmPushSlice, integrationsSlice, lobName,
  type TestingStatus, type Validation, type EaFinding, type EaHost, type EaTicket, type LeakedCred, type AttackPath, type Campaign, type ReportDef,
} from "../../data/easm";
import { currentUser } from "../../data/core";
import { liveUploadScan } from "../../live/writes";

/** Analyst decisions the server has no column for (testing status, validation verdicts) are kept here in both modes. */
export interface Overlay { testing: Record<string, TestingStatus>; validation: Record<string, { v: Validation; log: { at: string; by: string; text: string }[] }> }
export const overlaySlice = createSlice<Overlay>("easm3.overlay", () => ({ testing: {}, validation: {} }), { live: () => ({ testing: {}, validation: {} }) });
export const testingOf = (o: Overlay, id: string, base?: TestingStatus): TestingStatus => o.testing[id] ?? base ?? "unknown";
export const validationOf = (o: Overlay, f: EaFinding) => o.validation[f.id] ?? { v: f.validation ?? "unvalidated", log: f.validationLog ?? [] };

export function setTesting(ids: string[], status: TestingStatus): Outcome {
  overlaySlice.set((o) => ({ ...o, testing: { ...o.testing, ...Object.fromEntries(ids.map((id) => [id, status])) } }));
  logEa("Changed testing status", `${ids.length} asset(s) → ${status}`);
  return ok(`${ids.length} asset${ids.length === 1 ? "" : "s"} marked ${status.replace("-", " ")}`);
}

/** Re-test a finding: demo simulates a targeted re-check; connected mode queues a scan of that address. */
export async function validateFindings(list: EaFinding[]): Promise<Outcome> {
  if (!list.length) return fail("Nothing selected");
  const ips = [...new Set(list.map((f) => f.ip).filter((ip) => ip && ip !== "—"))];
  const r = await easmFetch<{ message?: string }>("/scan", { method: "POST", body: { mode: "full", ips } });
  if (!r.ok) return fail(r.error ?? "Could not queue the re-test");
  const at = new Date().toISOString();
  overlaySlice.set((o) => ({ ...o, validation: { ...o.validation, ...Object.fromEntries(list.map((f) => [f.id, { v: (o.validation[f.id]?.v ?? f.validation ?? "unvalidated") as Validation, log: [...(o.validation[f.id]?.log ?? f.validationLog ?? []), { at, by: currentUser(), text: `Re-test queued on the EASM server (${r.data?.message ?? "scan"})` }] }])) } }));
  reload("scans");
  return ok(`Re-test queued for ${ips.length} address(es); verdicts update when the scan finishes`);
}
export function setValidation(f: EaFinding, v: Validation, note: string): Outcome {
  overlaySlice.set((o) => ({ ...o, validation: { ...o.validation, [f.id]: { v, log: [...(o.validation[f.id]?.log ?? f.validationLog ?? []), { at: new Date().toISOString(), by: currentUser(), text: note || `Marked ${v}` }] } } }));
  return ok(`Marked ${v.replace("-", " ")}`);
}

/** Create Jira / ServiceNow tickets. Connected mode goes through the server's own ticketing integration. */
export async function createTickets(items: { refKind: EaTicket["refKind"]; refId: string; title: string; severity: EaFinding["severity"]; owner?: string }[], system: EaTicket["system"]): Promise<Outcome> {
  if (!items.length) return fail("Nothing selected");
  let made = 0; const errs: string[] = [];
  for (const it of items) {
    const r = await easmFetch<{ ok: boolean; ticket?: { ticket_key?: string }; detail?: string }>("/tickets", { method: "POST", body: { ref_kind: it.refKind === "takeover" ? "takeover" : "vuln", ref_id: Number(it.refId), system } });
    if (r.ok) made++; else errs.push(r.error ?? "failed");
  }
  reload("tickets", "findings");
  return made ? ok(`${made} ${system === "jira" ? "Jira" : "ServiceNow"} ticket(s) created${errs.length ? `, ${errs.length} failed` : ""}`) : fail(errs[0] ?? "No ticket created");
}
export async function syncTickets(): Promise<Outcome> {
  const r = await easmFetch<{ synced?: number }>("/tickets/sync", { method: "POST", body: {} }); if (!r.ok) return fail(r.error ?? "Sync failed"); reload("tickets"); return ok(`Synced ${r.data?.synced ?? ""} ticket(s)`.replace("  ", " "));
}

/** Nessus-style CSV the console's scan import understands (Plugin ID, CVE, CVSS v3.0 Base Score, Risk, Host, Protocol, Port, Name, …). */
export function findingsToNessusCsv(list: EaFinding[], hostById: Map<string, EaHost>) {
  const esc = (v: unknown) => { const s = String(v ?? ""); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  const head = ["Plugin ID", "CVE", "CVSS v3.0 Base Score", "Risk", "Host", "Protocol", "Port", "Name", "Synopsis", "Description", "Solution", "Plugin Output", "FQDN", "See Also"];
  const rows = list.map((f) => [f.vulnId.replace(/\W+/g, "-"), f.vulnId.startsWith("CVE-") ? f.vulnId : "", f.cvss || "", f.severity === "info" ? "None" : f.severity[0].toUpperCase() + f.severity.slice(1), f.ip, "tcp", f.port ?? 0, f.name, f.name,
    `${f.category} found by external attack surface scanning (${f.engines.join(", ")}).${f.kev ? " Listed in CISA KEV." : ""}`, f.remediation, f.evidence.output.slice(0, 2000), hostById.get(f.hostId)?.hostname ?? "", f.references.join(" ")]);
  return [head, ...rows].map((r) => r.map(esc).join(",")).join("\n");
}
/** Push confirmed exposures into the vulnerability module. Assets are matched by IP inside the LOB only — never by IP alone. */
export async function pushToVm(list: EaFinding[], hostById: Map<string, EaHost>, lobFor: (h?: EaHost) => string | undefined): Promise<Outcome> {
  const items = list.filter((f) => f.ip && f.ip !== "—" && f.status !== "fixed" && f.status !== "false-positive");
  if (!items.length) return fail("Only open findings on an address can be pushed");
  const at = new Date().toISOString();
  const lob = integrationsSlice.get().find((i) => i.id === "vm")?.extra?.lob || lobFor(hostById.get(items[0].hostId)) || "";
  try {
    const file = new File([findingsToNessusCsv(items, hostById)], `easm-exposures-${at.slice(0, 10)}.csv`, { type: "text/csv" });
    await liveUploadScan(file, lob);
  } catch (e) { return fail(`The vulnerability module refused the import: ${e instanceof Error ? e.message : String(e)}`); }
  vmPushSlice.set((l) => [{ id: uid("vp"), at, by: currentUser(), findingIds: items.map((f) => f.id), created: items.length, updated: 0, mode: "live", detail: `Uploaded as a scan import to ${lobName(lob)}` }, ...l]);
  findingsSlice.set((l) => l.map((f) => (items.some((x) => x.id === f.id) ? { ...f, pushedAt: at } : f)));
  return ok(`${items.length} exposure(s) sent to the vulnerability module as a scan import`);
}

export function setLeakedStatus(ids: string[], status: NonNullable<LeakedCred["status"]>): Outcome {
  leakedSlice.set((l) => l.map((x) => (ids.includes(x.id) ? { ...x, status } : x)));
  return ok(`${ids.length} credential${ids.length === 1 ? "" : "s"} marked ${status}`);
}
export async function importLeaked(text: string): Promise<Outcome> {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const recs = lines.map((l) => l.split(/[,;:\t]/)[0].trim()).filter((a) => /@/.test(a));
  if (!recs.length) return fail("No e-mail accounts found. One account per line; anything after the first comma or colon is ignored (passwords are never stored).");
  const r = await easmFetch<{ imported?: number }>("/leaked/import", { method: "POST", body: { csv: recs.join("\n") } }); if (!r.ok) return fail(r.error ?? "Import failed"); reload("leaked"); return ok(`${r.data?.imported ?? recs.length} account(s) imported`);
}
export function setCloudSanctioned(id: string, sanctioned: boolean): Outcome {
  cloudSlice.set((l) => l.map((c) => (c.id === id ? { ...c, sanctioned } : c)));
  return ok(sanctioned ? "Marked sanctioned — moved out of shadow IT" : "Marked unsanctioned");
}
export function setPathStatus(id: string, status: AttackPath["status"]): Outcome {
  pathsSlice.set((l) => l.map((p) => (p.id === id ? { ...p, status } : p)));
  return ok(`Attack path ${status}`);
}

/* ---------------------------------------------------------------- validation campaigns (server: /pentest) */
export async function createCampaign(c: { name: string; technique: string; target: string; mode: Campaign["mode"]; timeoutMinutes: number }): Promise<Outcome<string>> {
  if (!c.name.trim()) return fail("Name the campaign");
  const r = await easmFetch<{ id: number }>("/pentest", { method: "POST", body: { name: c.name, technique: c.technique, target: c.target, mode: c.mode, region: "auto", timeout_minutes: c.timeoutMinutes } }); if (!r.ok) return fail(r.error ?? "Could not create"); reload("campaigns"); return ok("Campaign created", String(r.data?.id ?? ""));
}
export async function runCampaign(id: string): Promise<Outcome> {
  const r = await easmFetch(`/pentest/${encodeURIComponent(id)}/run`, { method: "POST" }); if (!r.ok) return fail(r.error ?? "Could not start"); reload("campaigns"); return ok("Campaign started on the server");
}
export async function stepCampaign(id: string): Promise<Outcome> {
  return runCampaign(id);
}
export async function stopCampaign(id: string): Promise<Outcome> {
  const r = await easmFetch(`/pentest/${encodeURIComponent(id)}/stop`, { method: "POST" }); if (!r.ok) return fail(r.error ?? "Could not stop"); reload("campaigns"); return ok("Stop requested");
}
export async function deleteCampaign(id: string): Promise<Outcome> {
  const r = await easmFetch(`/pentest/${encodeURIComponent(id)}`, { method: "DELETE" }); if (!r.ok) return fail(r.error ?? "Delete failed"); reload("campaigns"); return ok("Campaign deleted");
}

/* ---------------------------------------------------------------- reports */
export async function runReport(r: ReportDef, send: boolean): Promise<Outcome> {
  const at = new Date().toISOString();
  if (send) {
    const res = await easmFetch<{ ok?: boolean; detail?: string }>("/report/send", { method: "POST", body: { hours: r.kind === "delta" ? 168 : 720 } });
    if (!res.ok) { reportRunsSlice.set((l) => [{ id: uid("rr"), reportId: r.id, at, by: currentUser(), status: "failed", pages: 0, detail: res.error ?? "failed" }, ...l]); return fail(res.error ?? "Send failed"); }
  }
  if (send && !r.recipients.length) return fail("Add at least one recipient to send this report");
  reportRunsSlice.set((l) => [{ id: uid("rr"), reportId: r.id, at, by: currentUser(), status: send ? "sent" : "ready", pages: r.kind === "executive" ? 6 : 14, detail: send ? `Sent to ${r.recipients.join(", ")}` : "Generated — open it to print or save as PDF" }, ...l]);
  reportsSlice.set((l) => l.map((x) => (x.id === r.id ? { ...x, lastRun: at } : x)));
  return ok(send ? `Report sent to ${r.recipients.length} recipient(s)` : "Report generated");
}
