"use client";
import * as React from "react";
import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ArrowUpRight, CalendarClock, Gauge, KeyRound, ListChecks, Play, RefreshCw, Save, Server, Settings2, ShieldAlert, Unplug } from "lucide-react";
import { api } from "@/lib/api";
import { useUrlState } from "@/lib/hooks";
import { fmtDt, fmtN, fmtRel, pct } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Badge, Button, Callout, Card, CardHeader, Checkbox, Field, Input, Kpi, KpiGrid, KV, Loading, PageHeader, SearchInput, Segmented, Select, Sheet } from "@/components/ui";
import { DataTable, SimpleTable, type Column } from "@/components/data-table";
import { Mono, SeverityBadge, SevCounts, When } from "@/components/badges";
import { SyncProgress } from "@/components/sync-progress";

/** Tenable (Security Center / Vulnerability Management / Nessus): scans and their results, new results imported into
 *  Vulnerabilities as VA jobs, Tenable assets matched to the LOB inventories, and which assets Tenable never scans. */

const TABS = [["overview", "Overview", Gauge], ["scans", "Scans", ListChecks], ["assets", "Assets", Server], ["settings", "Settings", Settings2]] as const;
const STATUS_TONE: Record<string, any> = { completed: "good", complete: "good", partial: "warn", running: "info", importing: "info", pending: "info",
  queued: "info", paused: "warn", error: "crit", canceled: "neutral", cancelled: "neutral", aborted: "crit" };
const ScanStatus = ({ s }: { s?: string }) => <Badge tone={STATUS_TONE[(s || "").toLowerCase()] || "neutral"}>{s || "–"}</Badge>;

export default function TenableView() {
  const [state, set, replaceAll] = useUrlState();
  const tab = TABS.some(([id]) => id === state.tab) ? state.tab : "overview";
  const qc = useQueryClient();
  const { data: st, refetch: refetchStatus } = useQuery({ queryKey: ["tenable-sync"], queryFn: () => api<any>("/api/tenable/sync/status"),
    refetchInterval: (q) => ((q.state.data as any)?.running ? 1500 : 30_000) });
  const { data: s, error } = useQuery({ queryKey: ["tenable-summary"], queryFn: () => api<any>("/api/tenable/summary") });
  const wasRunning = React.useRef(false);
  React.useEffect(() => {  // a pull just finished: refresh every Tenable view (and the VA pages it imported into)
    if (wasRunning.current && st && !st.running) {
      qc.invalidateQueries({ predicate: (x) => { const k = String(x.queryKey[0]); return (k.startsWith("tenable") && k !== "tenable-sync") || k.startsWith("/api/tenable") || k.startsWith("/api/vulns"); } });
      st.error ? toast.error(`Tenable pull: ${st.error}`) : toast.success(st.message || "Tenable pull complete");
    }
    wasRunning.current = !!st?.running;
  }, [st, qc]);
  const sync = async () => {
    try { await api<any>("/api/tenable/sync", { method: "POST" }); toast.message("Tenable pull started"); refetchStatus(); }
    catch (e: any) { toast.error(e.message); }
  };
  if (!s) return <Loading error={error} />;
  const cfg = s.status || {};
  return (
    <div>
      <PageHeader title="Tenable"
        sub={<>{cfg.platform_label || "Tenable"} scans, new scan results (imported into Vulnerabilities like an uploaded scan), and Tenable assets matched to the LOB inventories.
          {cfg.last_pull ? ` Last pull ${fmtRel(cfg.last_pull)}.` : ""}{cfg.demo ? " Sample data: a simulated Security Center." : ""}</>}
        actions={<>
          <Badge tone={cfg.connected ? "good" : cfg.configured ? "warn" : "neutral"}>{cfg.detail}</Badge>
          {st?.running ? <Badge tone="info"><RefreshCw className="mr-1 inline size-3 animate-spin" />Pulling…</Badge> : null}
          <Button onClick={() => replaceAll({ tab: "settings" })}><Settings2 /> Settings</Button>
          <Button variant="primary" disabled={st?.running || !cfg.configured} onClick={sync}><RefreshCw className={st?.running ? "animate-spin" : ""} /> Sync now</Button>
        </>} />
      {!cfg.configured && (
        <Callout tone="warn" className="mb-4"><Unplug className="mr-1 inline size-4" /> Tenable is not connected. Pick the platform, enter the URL and API keys under
          {" "}<button className="underline" onClick={() => replaceAll({ tab: "settings" })}>Settings</button>, test, then sync.</Callout>
      )}
      {st?.running && <div className="mb-4"><SyncProgress status={st} compact /></div>}
      <div className="mb-4 flex flex-wrap gap-1 rounded-2xl border border-border bg-surface p-1 shadow-card">
        {TABS.map(([id, label, Icon]) => (
          <button key={id} onClick={() => replaceAll(id === "overview" ? {} : { tab: id })}
            className={cn("flex items-center gap-1.5 whitespace-nowrap rounded-xl px-3 py-1.5 text-[12.5px] font-medium transition",
              tab === id ? "bg-accent text-white shadow" : "text-fg-2 hover:bg-surface-2 hover:text-fg")}><Icon className="size-3.5" />{label}</button>
        ))}
      </div>
      {tab === "overview" && <Overview s={s} go={(t, extra = {}) => replaceAll({ tab: t, ...extra })} />}
      {tab === "scans" && <Scans state={state} set={set} />}
      {tab === "assets" && <Assets state={state} set={set} replaceAll={replaceAll} staleDays={s.stale_days} />}
      {tab === "settings" && <SettingsTab st={st} sync={sync} />}
    </div>
  );
}

/* ---------------- Overview ---------------- */
function Overview({ s, go }: { s: any; go: (t: string, extra?: Record<string, string>) => void }) {
  const last = s.last_scan;
  const cov = s.coverage || {};
  const live = s.live || {};
  const a = s.assets || {};
  const sev = s.severity || {};
  const w7 = s.windows?.d7 || {}, w30 = s.windows?.d30 || {};
  return (
    <div className="space-y-4">
      <Card className="p-4">
        <div className="flex flex-wrap items-start gap-4">
          <span className="grid size-11 shrink-0 place-items-center rounded-xl bg-accent-soft text-accent-fg"><CalendarClock className="size-5" /></span>
          <div className="min-w-0 flex-1">
            <div className="text-[11.5px] font-semibold uppercase tracking-wider text-muted">Last scan run</div>
            {last ? (
              <>
                <button className="mt-0.5 text-left text-[16px] font-semibold hover:underline" onClick={() => go("scans", { scan: last.result_key })}>{last.name}</button>
                <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px] text-fg-2">
                  <span>Finished <b className="text-fg">{fmtDt(last.finished_at)}</b> <span className="text-muted">({fmtRel(last.finished_at)})</span></span>
                  <span><b className="text-fg">{fmtN(last.host_count)}</b> hosts</span>
                  <span><b className="text-fg">{fmtN(last.new_findings)}</b> new findings</span>
                  {last.scanner && <span>Scanner <b className="text-fg">{last.scanner}</b></span>}
                  {last.policy && <span>Policy <b className="text-fg">{last.policy}</b></span>}
                </div>
              </>
            ) : <div className="mt-1 text-[13px] text-muted">No completed scan result pulled yet.</div>}
          </div>
          {last && <SevCounts c={last.crit || 0} h={last.high || 0} m={last.med || 0} l={last.low || 0} />}
        </div>
      </Card>
      <KpiGrid>
        <Kpi label="Scan results · 7 days" value={w7.results ?? 0} foot={`${fmtN(w7.hosts)} hosts scanned · ${fmtN(w7.new_findings)} new findings`} onClick={() => go("scans", { days: "7" })} tone="info" />
        <Kpi label="Scan results · 30 days" value={w30.results ?? 0} foot={`${fmtN(w30.scans)} scans · ${fmtN(w30.hosts)} hosts`} onClick={() => go("scans", { days: "30" })} />
        <Kpi label="Running now" value={s.running ?? 0} foot="running / queued / importing" onClick={() => go("scans", { status: "running" })} />
        <Kpi label="Inventory scanned" value={`${pct(cov.recent || 0, cov.total || 0)}%`} tone={pct(cov.recent || 0, cov.total || 0) >= 90 ? "good" : "warn"}
          foot={`${fmtN(cov.recent)} of ${fmtN(cov.total)} assets in ${s.stale_days} days`} onClick={() => go("assets", { view: "inv_stale" })} />
        <Kpi label="Never scanned" value={cov.never ?? 0} tone={cov.never ? "crit" : "good"} foot="inventory assets Tenable never covered" onClick={() => go("assets", { view: "inv_never" })} />
        <Kpi label="Not in inventory" value={a.not_in_inventory ?? 0} tone={a.not_in_inventory ? "warn" : "good"} foot={`of ${fmtN(a.total)} Tenable assets`} onClick={() => go("assets", { view: "not_in_inventory" })} />
        <Kpi label="Critical findings" value={sev.critical ?? 0} tone="crit" foot={`${fmtN(sev.high)} high · ${fmtN(sev.hosts_crit_high)} hosts crit/high`} />
      </KpiGrid>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader title="Recent scan results" right={<Button size="sm" variant="ghost" onClick={() => go("scans")}>All scans <ArrowUpRight className="size-3.5" /></Button>} />
          <SimpleTable rows={s.recent || []} empty="No scan results yet" onRowClick={(r: any) => go("scans", { scan: r.result_key })} columns={[
            { key: "name", label: "Scan", render: (r: any) => <span className="font-medium">{r.name}</span> },
            { key: "status", label: "Status", render: (r: any) => <ScanStatus s={r.status} /> },
            { key: "finished_at", label: "Finished", render: (r: any) => r.finished_at ? <span title={r.finished_at}>{fmtRel(r.finished_at)}</span> : <span className="text-muted">–</span> },
            { key: "host_count", label: "Hosts", num: true, render: (r: any) => fmtN(r.host_count) },
            { key: "sev", label: "C / H / M / L", render: (r: any) => <SevCounts c={r.crit || 0} h={r.high || 0} m={r.med || 0} l={r.low || 0} /> },
            { key: "imported", label: "VA", render: (r: any) => <Imported r={r} /> },
          ]} />
        </Card>
        <Card>
          <CardHeader title="Inventory coverage by LOB" hint={`scanned by Tenable in the last ${s.stale_days} days`} />
          <div className="space-y-3 p-4 pt-1">
            {(s.by_lob || []).length === 0 && <div className="text-[13px] text-muted">No LOB inventory yet.</div>}
            {(s.by_lob || []).map((l: any) => {
              const p = pct(l.recent || 0, l.total || 0);
              return (
                <button key={l.lob_id} className="block w-full text-left" onClick={() => go("assets", { view: "inv_stale", lob: String(l.lob_id) })}>
                  <div className="flex items-baseline justify-between text-[12.5px]"><span className="font-medium">{l.lob}</span>
                    <span className="text-fg-2">{fmtN(l.recent)} / {fmtN(l.total)} · <span className={l.never ? "text-crit-fg" : "text-muted"}>{fmtN(l.never)} never</span></span></div>
                  <div className="mt-1 h-2 overflow-hidden rounded-full bg-surface-3"><div className={cn("h-full rounded-full", p >= 90 ? "bg-good" : p >= 60 ? "bg-warn" : "bg-crit")} style={{ width: `${p}%` }} /></div>
                </button>
              );
            })}
            <div className="pt-1 text-[11.5px] text-muted">Live inventory assets: {fmtN(live.recent)} of {fmtN(live.total)} scanned in {s.stale_days} days.</div>
          </div>
        </Card>
      </div>
      <Card>
        <CardHeader title="Top critical / high findings" hint="latest Tenable result per host" />
        <SimpleTable rows={s.top || []} empty="No critical or high findings" columns={[
          { key: "severity", label: "Severity", render: (r: any) => <SeverityBadge s={r.severity} /> },
          { key: "name", label: "Plugin", render: (r: any) => <span>{r.name} <span className="text-muted">#{r.plugin_id}</span></span> },
          { key: "vpr", label: "VPR", num: true, render: (r: any) => r.vpr ?? "–" },
          { key: "hosts", label: "Hosts", num: true, render: (r: any) => fmtN(r.hosts) },
        ]} />
      </Card>
    </div>
  );
}

function Imported({ r }: { r: any }) {
  if (r.imported === 1) return <Badge tone="good" title={r.import_note || ""}>Imported</Badge>;
  if (r.imported === 2) return <Badge tone="outline" title={r.import_note || ""}>History</Badge>;
  if ((r.import_note || "").startsWith("Import failed")) return <Badge tone="crit" title={r.import_note}>Failed</Badge>;
  return <Badge tone="neutral" title="Imported when the result completes">Pending</Badge>;
}

/* ---------------- Scans ---------------- */
function Scans({ state, set }: { state: Record<string, string>; set: (p: Record<string, any>, o?: any) => void }) {
  const cols: Column[] = [
    { key: "name", label: "Scan", sort: "name", render: (r) => <span className="font-medium">{r.name}</span> },
    { key: "status", label: "Status", sort: "status", render: (r) => <ScanStatus s={r.status} /> },
    { key: "finished_at", label: "Finished", sort: "finished_at", render: (r) => r.finished_at ? <When ts={r.finished_at} /> : <span className="text-muted">started {fmtRel(r.started_at)}</span> },
    { key: "policy", label: "Policy" },
    { key: "scanner", label: "Scanner", sort: "scanner" },
    { key: "targets", label: "Targets", hidden: true, render: (r) => <span className="line-clamp-1 max-w-[260px]" title={r.targets}>{r.targets || "–"}</span> },
    { key: "host_count", label: "Hosts", num: true, sort: "host_count", render: (r) => fmtN(r.host_count) },
    { key: "sev", label: "C / H / M / L", sort: "crit", render: (r) => <SevCounts c={r.crit || 0} h={r.high || 0} m={r.med || 0} l={r.low || 0} /> },
    { key: "new_findings", label: "New", num: true, sort: "new_findings", render: (r) => r.new_findings == null ? "–" : fmtN(r.new_findings) },
    { key: "imported", label: "Imported to VA", render: (r) => <Imported r={r} /> },
    { key: "owner", label: "Owner", hidden: true },
    { key: "repository", label: "Repository", hidden: true },
  ];
  return (
    <>
      <DataTable endpoint="/api/tenable/scans" columns={cols} state={state} setState={set} omit={["tab", "scan", "hq", "hpage"]} storageKey="tenable-scans"
        noun="scan results" onRowClick={(r) => set({ scan: r.result_key }, { resetPage: false })}
        filters={<>
          <SearchInput className="w-64" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="Scan, policy, scanner, target…" />
          <Select value={state.status || ""} onChange={(v) => set({ status: v })} placeholder="Any status" options={[["completed", "Completed"], ["running", "Running / queued"], ["other", "Other"]]} />
          <Select value={state.days || ""} onChange={(v) => set({ days: v })} placeholder="Any time" options={[["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"]]} />
          <Select value={state.imported || ""} onChange={(v) => set({ imported: v })} placeholder="Imported or not" options={[["1", "Imported"], ["0", "Not yet"], ["2", "History"]]} />
        </>} />
      {state.scan && <ScanDetail id={state.scan} onClose={() => set({ scan: undefined, hq: undefined, hpage: undefined }, { resetPage: false })} />}
    </>
  );
}

function ScanDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const { data: r, error } = useQuery({ queryKey: ["tenable-scan", id], queryFn: () => api<any>(`/api/tenable/scans/${encodeURIComponent(id)}`) });
  const [hs, setHs] = React.useState<Record<string, string>>({});
  const setH = (p: Record<string, any>) => setHs((o) => { const n: Record<string, string> = { ...o }; Object.entries(p).forEach(([k, v]) => (v === undefined || v === "" ? delete n[k] : (n[k] = String(v)))); if (!("page" in p)) delete n.page; return n; });
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()} title={r?.name || "Scan result"} sub={r ? <>{r.policy || "–"} · {r.scanner || "–"} · result {r.result_id}</> : undefined}>
      {!r ? <Loading error={error} /> : (
        <div className="space-y-4">
          <KV items={[
            ["Status", <ScanStatus key="s" s={r.status} />], ["Started", fmtDt(r.started_at)], ["Finished", fmtDt(r.finished_at)],
            ["Hosts", `${fmtN(r.host_count)}${r.hosts_pulled ? ` (${fmtN(r.hosts_in_inventory)} in inventory)` : ""}`], ["New findings", fmtN(r.new_findings)],
            ["Findings pulled", fmtN(r.findings)], ["Owner", r.owner], ["Repository", r.repository], ["Targets", <span key="t" className="break-all text-[12px]">{r.targets || "–"}</span>],
            ["Previous run", r.previous ? `${fmtDt(r.previous.finished_at)} · ${fmtN(r.previous.host_count)} hosts` : "–"],
          ]} />
          <div className="flex flex-wrap items-center gap-2">
            <SevCounts c={r.crit || 0} h={r.high || 0} m={r.med || 0} l={r.low || 0} />
            <span className="text-[12px] text-muted">critical / high / medium / low findings in this result</span>
          </div>
          <Card>
            <CardHeader title="Imported as VA jobs" hint={r.import_note || undefined} />
            {(r.va_jobs || []).length ? (
              <SimpleTable rows={r.va_jobs} columns={[
                { key: "lob", label: "LOB", render: (j: any) => <Link className="font-medium text-accent-fg hover:underline" href={`/vulnerabilities/?lob=${j.lob_id}&tab=scans`}>{j.lob} <ArrowUpRight className="inline size-3" /></Link> },
                { key: "scan_id", label: "VA scan", render: (j: any) => <Mono>#{j.scan_id}</Mono> },
                { key: "hosts", label: "Hosts", num: true, render: (j: any) => fmtN(j.hosts) },
                { key: "new", label: "New", num: true, render: (j: any) => fmtN(j.new) },
                { key: "fixed", label: "Fixed", num: true, render: (j: any) => fmtN(j.fixed) },
                { key: "reopened", label: "Reopened", num: true, render: (j: any) => fmtN(j.reopened) },
              ]} />
            ) : <div className="px-4 pb-4 text-[12.5px] text-muted">{r.imported === 1 ? "Not imported into Vulnerabilities (see the note)." : r.imported === 2 ? "History before the first pull: listed only." : "Imported once the result completes, on the next pull."}</div>}
          </Card>
          {(r.top || []).length > 0 && (
            <Card>
              <CardHeader title="Top findings in this result" />
              <SimpleTable rows={r.top} columns={[
                { key: "severity", label: "Severity", render: (x: any) => <SeverityBadge s={x.severity} /> },
                { key: "name", label: "Plugin", render: (x: any) => <span>{x.name} <span className="text-muted">#{x.plugin_id}</span></span> },
                { key: "hosts", label: "Hosts", num: true, render: (x: any) => fmtN(x.hosts) },
              ]} />
            </Card>
          )}
          {r.hosts_pulled > 0 && (
            <DataTable endpoint={`/api/tenable/scans/${encodeURIComponent(id)}/hosts`} state={hs} setState={setH} noun="hosts" storageKey="tenable-scan-hosts"
              title="Assets in this scan" defaultSize={25}
              filters={<>
                <SearchInput className="w-56" value={hs.q || ""} onChange={(v) => setH({ q: v })} placeholder="IP or host name…" />
                <Segmented value={hs.in_inventory === "0" ? "0" : "all"} onChange={(v) => setH({ in_inventory: v === "0" ? "0" : undefined })} options={[["all", "All"], ["0", "Not in inventory"]]} />
              </>}
              columns={[
                { key: "ip", label: "IP", sort: "ip", render: (x) => <Link className="font-mono text-[12px] text-accent-fg hover:underline" href={`/lookup/?q=${encodeURIComponent(x.ip)}`}>{x.ip}</Link> },
                { key: "hostname", label: "Host name", sort: "hostname" },
                { key: "lob", label: "Inventory", render: (x) => x.lob ? <span>{x.lob} · <span className="text-fg-2">{x.node_name}</span></span> : <Badge tone="warn">Not in inventory</Badge> },
                { key: "sev", label: "C / H / M / L", sort: "crit", render: (x) => <SevCounts c={x.crit || 0} h={x.high || 0} m={x.med || 0} l={x.low || 0} /> },
                { key: "scanned_at", label: "Scanned", sort: "scanned_at", render: (x) => <span title={x.scanned_at}>{fmtRel(x.scanned_at)}</span> },
              ]} />
          )}
        </div>
      )}
    </Sheet>
  );
}

/* ---------------- Assets ---------------- */
const VIEWS: [string, string][] = [["all", "All Tenable assets"], ["not_in_inventory", "Not in inventory"], ["matched", "Matched"], ["stale", "Not scanned recently"],
  ["inv_stale", "Inventory: not scanned"], ["inv_never", "Inventory: never scanned"]];

function Assets({ state, set, replaceAll, staleDays }: { state: Record<string, string>; set: (p: Record<string, any>, o?: any) => void; replaceAll: (o: Record<string, string>) => void; staleDays: number }) {
  const view = VIEWS.some(([v]) => v === state.view) ? state.view : "all";
  const inv = view.startsWith("inv_");
  const days = state.stale_days || String(staleDays || 30);
  const switchView = (v: string) => replaceAll({ tab: "assets", ...(v === "all" ? {} : { view: v }), ...(state.stale_days ? { stale_days: state.stale_days } : {}) });
  const assetCols: Column[] = [
    { key: "ip", label: "IP", sort: "ip", render: (r) => <Link className="font-mono text-[12px] text-accent-fg hover:underline" href={`/lookup/?q=${encodeURIComponent(r.ip || r.hostname)}`}>{r.ip || "–"}</Link> },
    { key: "hostname", label: "Host name", sort: "hostname", render: (r) => r.hostname || r.netbios || <span className="text-muted">–</span> },
    { key: "os", label: "OS", sort: "os", render: (r) => <span className="line-clamp-1 max-w-[220px]" title={r.os}>{r.os || "–"}</span> },
    { key: "inv", label: "Inventory", sort: "inv_lob", render: (r) => r.in_inventory ? <span>{r.inv_lob} · <span className="text-fg-2">{r.inv_node}</span>{r.matched_by === "hostname" && <Badge tone="outline" className="ml-1">by name</Badge>}</span> : <Badge tone="warn">Not in inventory</Badge> },
    { key: "last_scan_at", label: "Last scan", sort: "last_scan_at", render: (r) => r.last_scan_at ? <span title={r.last_scan_at}>{fmtRel(r.last_scan_at)}{r.last_scan_name && <span className="block text-[11.5px] text-muted">{r.last_scan_name}</span>}</span> : <span className="text-muted">–</span> },
    { key: "last_auth_scan", label: "Last authenticated", sort: "last_auth_scan", render: (r) => r.last_auth_scan ? <span title={r.last_auth_scan}>{fmtRel(r.last_auth_scan)}</span> : <Badge tone="neutral">never</Badge> },
    { key: "sev", label: "C / H / M / L", sort: "crit", render: (r) => <SevCounts c={r.crit || 0} h={r.high || 0} m={r.med || 0} l={r.low || 0} /> },
    { key: "exposure_score", label: "Exposure", num: true, sort: "exposure_score", render: (r) => r.exposure_score ?? "–" },
    { key: "acr", label: "ACR", num: true, sort: "acr", hidden: true, render: (r) => r.acr ?? "–" },
    { key: "last_seen", label: "Last seen", sort: "last_seen", hidden: true, render: (r) => r.last_seen ? fmtRel(r.last_seen) : "–" },
    { key: "mac", label: "MAC", hidden: true },
    { key: "repository", label: "Repository", hidden: true },
  ];
  const covCols: Column[] = [
    { key: "lob", label: "LOB", sort: "lob" },
    { key: "ip", label: "IP", sort: "ip", render: (r) => r.ip ? <Link className="font-mono text-[12px] text-accent-fg hover:underline" href={`/lookup/?q=${encodeURIComponent(r.ip)}`}>{r.ip}</Link> : <span className="text-muted">–</span> },
    { key: "node_name", label: "Node name", sort: "node_name" },
    { key: "msp", label: "MSP", sort: "msp" },
    { key: "node_type", label: "Node type" },
    { key: "live", label: "Live" },
    { key: "last_scan_at", label: "Last Tenable scan", sort: "last_scan_at", render: (r) => r.last_scan_at ? <span title={r.last_scan_at}>{fmtRel(r.last_scan_at)}{r.scan_name && <span className="block text-[11.5px] text-muted">{r.scan_name}</span>}</span> : <Badge tone="crit">Never</Badge> },
    { key: "matched_by", label: "Matched by", hidden: true },
  ];
  const fixed = inv ? { view: view === "inv_never" ? "never" : "stale", stale_days: days } : { view, stale_days: days };
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Segmented value={view} onChange={switchView} options={VIEWS.map(([v, l]) => [v, l]) as any} />
        {(view === "stale" || view === "inv_stale") && (
          <Select className="w-36" value={days} onChange={(v) => set({ stale_days: v })} options={[["7", "7 days"], ["14", "14 days"], ["30", "30 days"], ["60", "60 days"], ["90", "90 days"]]} />
        )}
      </div>
      <p className="text-[12.5px] text-fg-2">
        {view === "all" && "Every asset Tenable knows, matched to the LOB inventories by IP, then by host name."}
        {view === "not_in_inventory" && "Assets Tenable scans that no LOB inventory lists: add them to an inventory or confirm they are out of scope."}
        {view === "matched" && "Tenable assets found in a LOB inventory."}
        {view === "stale" && `Tenable assets whose last scan is older than ${days} days.`}
        {view === "inv_stale" && `Inventory assets Tenable did not scan in the last ${days} days (or never).`}
        {view === "inv_never" && "Inventory assets no Tenable scan result or asset record covers."}
      </p>
      {inv ? (
        <DataTable key="cov" endpoint="/api/tenable/coverage" columns={covCols} state={state} setState={set} fixed={fixed} omit={["tab", "view", "stale_days"]}
          storageKey="tenable-coverage" noun="inventory assets"
          filters={<>
            <SearchInput className="w-64" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="IP, node name, MSP…" />
            <Checkbox checked={state.live === "1"} onChange={(v) => set({ live: v ? "1" : undefined })} label="Live only" />
          </>} />
      ) : (
        <DataTable key="assets" endpoint="/api/tenable/assets" columns={assetCols} state={state} setState={set} fixed={fixed} omit={["tab", "view", "stale_days", "lob", "live"]}
          storageKey="tenable-assets" noun="assets"
          filters={<>
            <SearchInput className="w-64" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="IP, host name, OS…" />
            <Select value={state.auth || ""} onChange={(v) => set({ auth: v })} placeholder="Any scan type" options={[["1", "Authenticated"], ["0", "Never authenticated"]]} />
            <Checkbox checked={state.vulnerable === "1"} onChange={(v) => set({ vulnerable: v ? "1" : undefined })} label="Critical / high only" />
          </>} />
      )}
    </div>
  );
}

/* ---------------- Settings ---------------- */
function SettingsTab({ st, sync }: { st: any; sync: () => void }) {
  const qc = useQueryClient();
  const { data: cfg, refetch } = useQuery({ queryKey: ["tenable-config"], queryFn: () => api<any>("/api/tenable/config") });
  const { data: logs } = useQuery({ queryKey: ["tenable-log", st?.finished_at], queryFn: () => api<any>("/api/tenable/sync/log") });
  const [v, setV] = React.useState<any>(null);
  const [busy, setBusy] = React.useState(false);
  const [test, setTest] = React.useState<any>(null);
  const [openRun, setOpenRun] = React.useState<number | null>(null);
  React.useEffect(() => {
    if (cfg && !v) setV({ platform: cfg.platform, url: cfg.url, access_key: "", secret_key: "", verify_ssl: cfg.verify_ssl, ca_path: cfg.ca_path,
      interval_minutes: String(cfg.interval_minutes), lob_mode: cfg.lob_mode, lob_id: String(cfg.lob_id || 0), import_va: cfg.import_va,
      first_pull: cfg.first_pull, lookback_days: String(cfg.lookback_days), stale_days: String(cfg.stale_days) });
  }, [cfg, v]);
  if (!cfg || !v) return <Loading />;
  const up = (p: any) => setV({ ...v, ...p });
  const save = async (thenTest = false) => {
    setBusy(true);
    try {
      const body: any = { ...v };
      if (!body.access_key) delete body.access_key;
      if (!body.secret_key) delete body.secret_key;
      body.lob_id = Number(body.lob_id || 0);
      await api("/api/tenable/config", { method: "PUT", body });
      setV({ ...v, access_key: "", secret_key: "" });
      toast.success("Tenable settings saved");
      qc.invalidateQueries({ queryKey: ["tenable-summary"] });
      qc.invalidateQueries({ queryKey: ["connectors-overview"] });
      await refetch();
      if (thenTest) {
        const r = await api<any>("/api/tenable/test", { method: "POST" });
        setTest(r);
        r.ok ? toast.success(r.detail) : toast.error(r.detail);
        qc.invalidateQueries({ queryKey: ["tenable-summary"] });
      }
    } catch (e: any) { toast.error(e.message); } finally { setBusy(false); }
  };
  const lobs = [{ value: "0", label: v.lob_mode === "fixed" ? "Pick a LOB" : "None (not imported)" }, ...(cfg.lobs || []).map((l: any) => ({ value: String(l.id), label: l.name }))];
  const urlHint = v.platform === "io" ? "https://cloud.tenable.com" : v.platform === "nessus" ? "https://nessus.example.com:8834" : "https://tenable-sc.example.com";
  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
      <Card className="p-4">
        <div className="mb-3 flex items-center gap-2 text-[14px] font-semibold"><KeyRound className="size-4 text-accent-fg" /> Connection</div>
        {cfg.demo && <Callout tone="info" className="mb-3">Sample-data mode: pulls use a simulated Tenable Security Center; what you save here is kept for a real install.</Callout>}
        <div className="grid gap-3 md:grid-cols-2">
          <Field label="Platform" hint="Security Center is the on-prem product (formerly Tenable.sc)">
            <Select className="max-w-none w-full" value={v.platform} onChange={(x) => up({ platform: x })} options={(cfg.platforms || []).map((p: any) => ({ value: p.id, label: p.label }))} />
          </Field>
          <Field label="URL"><Input value={v.url} placeholder={urlHint} onChange={(e) => up({ url: e.target.value })} /></Field>
          <Field label="Access key" hint={cfg.access_key_set ? "saved — leave blank to keep it" : undefined}>
            <Input type="password" autoComplete="new-password" value={v.access_key} placeholder={cfg.access_key_set ? "••••••••" : ""} onChange={(e) => up({ access_key: e.target.value })} />
          </Field>
          <Field label="Secret key" hint={cfg.secret_key_set ? "saved — leave blank to keep it" : undefined}>
            <Input type="password" autoComplete="new-password" value={v.secret_key} placeholder={cfg.secret_key_set ? "••••••••" : ""} onChange={(e) => up({ secret_key: e.target.value })} />
          </Field>
          <div className="flex items-end pb-1"><Checkbox checked={!!v.verify_ssl} onChange={(x) => up({ verify_ssl: x })} label="Verify the TLS certificate" /></div>
          <Field label="CA bundle path (optional)" hint="PEM file on this server, for an internal CA"><Input value={v.ca_path} placeholder="/data/certs/internal-ca.pem" onChange={(e) => up({ ca_path: e.target.value })} /></Field>
        </div>
        <div className="mb-3 mt-5 flex items-center gap-2 text-[14px] font-semibold"><CalendarClock className="size-4 text-accent-fg" /> Pull & import</div>
        <div className="grid gap-3 md:grid-cols-2">
          <Field label="Pull every (minutes)" hint="0 = manual only"><Input type="number" min={0} value={v.interval_minutes} onChange={(e) => up({ interval_minutes: e.target.value })} /></Field>
          <Field label="Scan results looked at (days)"><Input type="number" min={1} value={v.lookback_days} onChange={(e) => up({ lookback_days: e.target.value })} /></Field>
          <Field label="LOB for imported findings">
            <Select className="max-w-none w-full" value={v.lob_mode} onChange={(x) => up({ lob_mode: x })} options={[["auto", "Each IP into the LOB whose inventory has it"], ["fixed", "All into one LOB"]]} />
          </Field>
          <Field label={v.lob_mode === "fixed" ? "LOB" : "LOB for IPs in no inventory"}>
            <Select className="max-w-none w-full" value={v.lob_id} onChange={(x) => up({ lob_id: x })} options={lobs} />
          </Field>
          <Field label="First pull" hint="what happens to results that finished before the first pull">
            <Select className="max-w-none w-full" value={v.first_pull} onChange={(x) => up({ first_pull: x })} options={[["latest", "Import the latest result of each scan"], ["none", "Import only later results"], ["all", "Import every result"]]} />
          </Field>
          <Field label="'Not scanned' after (days)"><Input type="number" min={1} value={v.stale_days} onChange={(e) => up({ stale_days: e.target.value })} /></Field>
          <div className="flex items-end pb-1 md:col-span-2"><Checkbox checked={!!v.import_va} onChange={(x) => up({ import_va: x })} label="Import new scan results into Vulnerabilities (a VA job per LOB, like an uploaded scan)" /></div>
        </div>
        <div className="mt-5 flex flex-wrap items-center gap-2">
          <Button onClick={() => save(false)} disabled={busy}><Save /> Save</Button>
          <Button variant="ghost" onClick={() => save(true)} disabled={busy}><ShieldAlert /> Save & test</Button>
          <Button variant="primary" onClick={sync} disabled={busy || st?.running || !cfg.configured}><Play /> Sync now</Button>
          <Link href="/connectors/"><Button variant="ghost">All connectors <ArrowUpRight className="size-3.5" /></Button></Link>
        </div>
        {test && <Callout tone={test.ok ? "good" : "crit"} className="mt-3">{test.detail}</Callout>}
        {!test && cfg.last_test && <div className="mt-3 text-[12px] text-muted">Last test {fmtRel(cfg.last_test)}: {cfg.last_test_ok ? "passed" : `failed${cfg.error ? ` — ${cfg.error}` : ""}`}</div>}
        <details className="mt-4 text-[12px] text-fg-2">
          <summary className="cursor-pointer text-muted">API paths used ({cfg.platform_label})</summary>
          <div className="mt-2 grid gap-1">{Object.entries(cfg.paths || {}).map(([k, p]: any) => <div key={k}><span className="text-muted">{k}</span> <Mono>{p}</Mono></div>)}</div>
          <div className="mt-1 text-muted">Defaults follow the vendor documentation; override them with the tenable_paths setting if your version differs (docs/tenable.md).</div>
        </details>
      </Card>
      <div className="space-y-4">
        {st?.steps?.length ? <SyncProgress status={st} /> : null}
        {(st?.log || []).length > 0 && (
          <Card>
            <CardHeader title="Pull log" hint={st.running ? "live" : "last pull"} />
            <pre className="max-h-72 overflow-auto px-4 pb-4 text-[11.5px] leading-relaxed text-fg-2 scroll-thin">{st.log.join("\n")}</pre>
          </Card>
        )}
        <Card>
          <CardHeader title="Pull history" />
          <SimpleTable rows={logs?.rows || []} empty="No pulls yet" onRowClick={(r: any) => setOpenRun(openRun === r.id ? null : r.id)} columns={[
            { key: "started_at", label: "Started", render: (r: any) => <span title={r.started_at}>{fmtDt(r.started_at)}</span> },
            { key: "trigger", label: "Trigger" },
            { key: "status", label: "Result", render: (r: any) => <Badge tone={r.status === "ok" ? "good" : r.status === "running" ? "info" : "crit"}>{r.status}</Badge> },
            { key: "new_results", label: "New", num: true, render: (r: any) => fmtN(r.new_results) },
            { key: "assets", label: "Assets", num: true, render: (r: any) => fmtN(r.assets) },
            { key: "message", label: "Message", render: (r: any) => <span className={cn("text-[12px]", openRun === r.id ? "" : "line-clamp-1")} title={r.message}>{r.message}
              {openRun === r.id && (r.log || []).length > 0 && <pre className="mt-2 whitespace-pre-wrap text-[11px] text-fg-2">{r.log.join("\n")}</pre>}</span> },
          ]} />
        </Card>
      </div>
    </div>
  );
}
