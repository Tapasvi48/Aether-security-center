"use client";
import * as React from "react";
import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Activity, AlertTriangle, ArrowRightLeft, CheckCircle2, Copy, Gauge, KeyRound, Network, PlugZap, Radar, RefreshCw, Save, Settings2, ShieldAlert, Siren, Unplug, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { useUrlState } from "@/lib/hooks";
import { fmtDt, fmtN, fmtRel } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Badge, Button, Callout, Card, CardHeader, Checkbox, Chip, Empty, Field, Input, Kpi, KpiGrid, Loading, PageHeader, SearchInput, Select } from "@/components/ui";
import { DataTable, SimpleTable, type Column } from "@/components/data-table";
import { COLORS, DayBars, HBars, TrendLines } from "@/components/charts";
import { SyncProgress } from "@/components/sync-progress";

/** Seceon aiXDR / OTM + NEDR: alerts, incidents, the network assets NEDR sees (and the gaps against the inventory and the EDR),
 *  threat indicators, top talkers and collector health — pulled over Seceon's API (or pushed by its webhook). */

const TABS = [["overview", "Overview", Gauge], ["alerts", "Alerts", Siren], ["incidents", "Incidents", ShieldAlert], ["assets", "Network assets", Network],
  ["indicators", "Indicators", Radar], ["traffic", "Traffic", ArrowRightLeft], ["settings", "Settings", Settings2]] as const;
const SEVS = ["Critical", "High", "Medium", "Low", "Informational"];
const SEV_TONE: Record<string, any> = { Critical: "crit", High: "serious", Medium: "warn", Low: "info", Informational: "neutral" };
const SEV_COLOR: Record<string, string> = { Critical: COLORS.crit, High: COLORS.serious, Medium: COLORS.warn, Low: COLORS.s1, Informational: COLORS.muted };
const HEALTH_TONE: Record<string, any> = { healthy: "good", degraded: "warn", stale: "warn", down: "crit" };
const EDR_TONE: Record<string, any> = { Online: "good", Offline: "warn", "Not Installed": "crit" };

const sevBadge = (s?: string) => <Badge tone={SEV_TONE[s || ""] || "neutral"}>{s || "–"}</Badge>;
const statusBadge = (s?: string) => <Badge tone={/closed|resolved|dismiss|false/i.test(s || "") ? "good" : /progress|investig|assign/i.test(s || "") ? "info" : "warn"}>{s || "Open"}</Badge>;
const when = (t?: string | null) => t ? <span title={fmtDt(t)}>{fmtRel(t)}</span> : <span className="text-muted">–</span>;
const ipLink = (ip?: string | null, label?: React.ReactNode) => ip
  ? <Link className="font-mono text-[12px] text-accent-fg hover:underline" href={`/ip-search/?q=${encodeURIComponent(ip)}`}>{label ?? ip}</Link> : <span className="text-muted">–</span>;
function bytes(b?: number | null) {
  if (b == null) return "–";
  const u = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0, x = b;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
  return `${x >= 100 || i === 0 ? Math.round(x) : x.toFixed(1)} ${u[i]}`;
}

export default function NdrView() {
  const [state, set, replaceAll] = useUrlState();
  const tab = TABS.some(([id]) => id === state.tab) ? state.tab : "overview";
  const qc = useQueryClient();
  const { data: st, refetch: refetchStatus } = useQuery({ queryKey: ["seceon-sync"], queryFn: () => api<any>("/api/seceon/sync/status"),
    refetchInterval: (q) => ((q.state.data as any)?.running ? 1500 : 30_000) });
  const { data: s, error } = useQuery({ queryKey: ["seceon-summary"], queryFn: () => api<any>("/api/seceon/summary"), refetchInterval: 60_000 });
  const wasRunning = React.useRef(false);
  React.useEffect(() => {  // a pull just finished: refresh every Seceon view
    if (wasRunning.current && st && !st.running) {
      qc.invalidateQueries({ predicate: (x) => String(x.queryKey[0]).startsWith("/api/seceon") || (String(x.queryKey[0]).startsWith("seceon") && x.queryKey[0] !== "seceon-sync") });
      st.error ? toast.error(`Seceon pull: ${st.error}`) : toast.success("Seceon pull complete");
    }
    wasRunning.current = !!st?.running;
  }, [st, qc]);
  const sync = async (full = false) => {
    try { const r = await api<any>("/api/seceon/sync", { method: "POST", body: { full } }); r.ok ? toast.message(r.message) : toast.warning(r.message); refetchStatus(); }
    catch (e: any) { toast.error(e.message); }
  };
  if (!s) return <Loading error={error} />;
  const go = (t: string, extra: Record<string, string> = {}) => replaceAll(t === "overview" ? extra : { tab: t, ...extra });
  return (
    <div>
      <PageHeader title="Seceon NDR"
        sub={<>Network detections, incidents and what NEDR sees on the network — joined with the inventory and the EDR to show who is on the network
          but not in the inventory, and who has no EDR agent.{s.last_pull ? ` Last pull ${fmtRel(s.last_pull)}.` : ""}{s.simulated ? " Sample data: Seceon is simulated." : ""}</>}
        actions={<>
          {st?.running ? <Badge tone="info"><RefreshCw className="mr-1 inline size-3 animate-spin" />Pulling…</Badge> : null}
          <ConnBadge hub={s.hub} />
          <Button onClick={() => go("settings")}><Settings2 /> Settings</Button>
          <Button variant="primary" disabled={st?.running || (!s.configured && !s.demo)} onClick={() => sync(false)}><RefreshCw className={st?.running ? "animate-spin" : ""} /> Pull now</Button>
        </>} />
      {!s.configured && !s.demo && tab !== "settings" && (
        <Callout tone="warn" className="mb-4"><Unplug className="mr-1 inline size-4" /> The Seceon API is not connected{s.hub?.webhook_ready ? " (alerts still arrive by webhook)" : ""}.
          {" "}<button className="underline" onClick={() => go("settings")}>Add the Seceon URL and credentials</button> to pull incidents, NEDR assets, indicators, traffic and collector health.</Callout>
      )}
      {s.last_pull_ok === false && s.last_message && tab !== "settings" && (
        <Callout tone="crit" className="mb-4"><AlertTriangle className="mr-1 inline size-4" /> Last pull had errors: {s.last_message}</Callout>
      )}
      {st?.running && <div className="mb-4"><SyncProgress status={st} compact /></div>}
      <div className="mb-4 flex flex-wrap gap-1 rounded-2xl border border-border bg-surface p-1 shadow-card">
        {TABS.map(([id, label, Icon]) => (
          <button key={id} onClick={() => go(id)}
            className={cn("flex items-center gap-1.5 whitespace-nowrap rounded-xl px-3 py-1.5 text-[12.5px] font-medium transition",
              tab === id ? "bg-accent text-white shadow" : "text-fg-2 hover:bg-surface-2 hover:text-fg")}><Icon className="size-3.5" />{label}</button>
        ))}
      </div>
      {tab === "overview" && <Overview s={s} go={go} />}
      {tab === "alerts" && <Alerts state={state} set={set} replaceAll={replaceAll} />}
      {tab === "incidents" && <Incidents state={state} set={set} replaceAll={replaceAll} />}
      {tab === "assets" && <Assets state={state} set={set} replaceAll={replaceAll} />}
      {tab === "indicators" && <Indicators state={state} set={set} replaceAll={replaceAll} />}
      {tab === "traffic" && <Traffic state={state} set={set} replaceAll={replaceAll} />}
      {tab === "settings" && <SettingsTab st={st} sync={sync} />}
    </div>
  );
}

function ConnBadge({ hub }: { hub: any }) {
  if (!hub) return null;
  return <Badge tone={hub.connected ? "good" : hub.configured ? "warn" : "neutral"} title={hub.detail}>
    {hub.connected ? <CheckCircle2 className="mr-1 inline size-3" /> : <XCircle className="mr-1 inline size-3" />}{hub.detail}</Badge>;
}

/* ---------------- Overview ---------------- */
function Overview({ s, go }: { s: any; go: (t: string, extra?: Record<string, string>) => void }) {
  const a24 = s.alerts.by_severity["24h"] || {}, a7 = s.alerts.by_severity["7d"] || {};
  const sum = (o: any) => Object.values(o || {}).reduce((x: number, y: any) => x + (y || 0), 0) as number;
  const ch = (o: any) => (o.Critical || 0) + (o.High || 0);
  const g = s.gaps, col = s.collectors;
  const colBad = (col.counts.down || 0) + (col.counts.stale || 0);
  const sevSeries = ["Critical", "High", "Medium", "Low"].map((k) => ({ key: k, label: k, color: SEV_COLOR[k] }));
  return (
    <div className="space-y-4">
      <KpiGrid className="grid-cols-[repeat(auto-fill,minmax(168px,1fr))]">
        <Kpi label="Alerts · 24 h" value={sum(a24)} tone={ch(a24) ? "crit" : "neutral"} foot={`${fmtN(ch(a24))} critical / high`} onClick={() => go("alerts", { hours: "24" })} />
        <Kpi label="Alerts · 7 days" value={sum(a7)} tone="info" foot={`${fmtN(s.alerts.open_7d)} still open`} onClick={() => go("alerts", { days: "7" })} />
        <Kpi label="Open incidents" value={s.incidents.open} tone={s.incidents.open_by_severity.Critical ? "crit" : s.incidents.open ? "warn" : "good"}
          foot={`${fmtN(s.incidents.unassigned)} unassigned`} onClick={() => go("incidents", { open: "1" })} />
        <Kpi label="Collectors" value={`${fmtN(col.counts.healthy)} / ${fmtN(col.rows.length)}`} tone={colBad ? "crit" : col.counts.degraded ? "warn" : col.rows.length ? "good" : "neutral"}
          foot={colBad ? `${fmtN(colBad)} down or silent` : col.rows.length ? "all sending data" : "no collector data"} />
        <Kpi label="NEDR assets" value={g.total} tone="info" foot={`${fmtN(g.seen_recent)} seen in 24 h`} onClick={() => go("assets")} />
        <Kpi label="Not in inventory" value={g.not_in_inventory} tone={g.not_in_inventory ? "warn" : "good"} foot="on the network, in no inventory" onClick={() => go("assets", { gap: "not_in_inventory" })} />
        <Kpi label="No EDR agent" value={g.no_edr} tone={g.no_edr ? "crit" : "good"} foot="seen by NDR, no CrowdStrike agent" onClick={() => go("assets", { gap: "no_edr" })} />
        <Kpi label={`Not seen · ${g.unseen_days} d`} value={g.inventory_not_seen} tone={g.inventory_not_seen ? "warn" : "good"} foot="inventory assets NEDR has not seen" onClick={() => go("assets", { gap: "inventory_not_seen" })} />
        <Kpi label="Indicators hit" value={s.indicators.touched} tone={s.indicators.touched ? "serious" : "good"} foot={`of ${fmtN(s.indicators.total)} known · ${fmtN(s.indicators.recent)} in 24 h`} onClick={() => go("indicators", { touched: "1" })} />
      </KpiGrid>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader title="Alerts per day" hint="last 14 days, by severity" right={<Button size="sm" variant="ghost" onClick={() => go("alerts")}>All alerts</Button>} />
          <div className="px-3 pb-3">{s.alerts.trend.length ? <DayBars data={s.alerts.trend} series={sevSeries} height={230} /> : <Empty>No alerts in the last 14 days</Empty>}</div>
        </Card>
        <Card>
          <CardHeader title="Coverage gaps over time" hint="daily, after each pull" />
          <div className="px-3 pb-3">{s.coverage_trend.length > 1 ? <TrendLines data={s.coverage_trend} height={230} series={[
            { key: "not_in_inventory", label: "Not in inventory", color: COLORS.warn }, { key: "no_edr", label: "No EDR agent", color: COLORS.crit },
            { key: "inventory_not_seen", label: "Inventory not seen", color: COLORS.s2 }]} /> : <Empty>The trend builds up with each day of pulls</Empty>}</div>
        </Card>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader title="Open incidents" hint="most severe first" right={<Button size="sm" variant="ghost" onClick={() => go("incidents", { open: "1" })}>All incidents</Button>} />
          <div className="px-1 pb-2"><SimpleTable rows={s.incidents.recent} empty="No open incident" columns={[
            { key: "severity", label: "Severity", render: (r: any) => sevBadge(r.severity) },
            { key: "title", label: "Incident", wrap: true, render: (r: any) => <span><b className="text-[12.5px]">{r.title}</b><span className="ml-1.5 text-[11px] text-muted">{r.id}</span></span> },
            { key: "tactic", label: "Tactic" }, { key: "owner", label: "Owner", render: (r: any) => r.owner || <span className="text-warn-fg">unassigned</span> },
            { key: "updated_at", label: "Updated", render: (r: any) => when(r.updated_at) }]} /></div>
        </Card>
        <Card>
          <CardHeader title="Top alerting assets" hint="7 days, critical / high first" />
          <div className="px-1 pb-2"><SimpleTable rows={s.top_assets} empty="No alert on a known asset" columns={[
            { key: "ip", label: "Asset", render: (r: any) => <span className="flex flex-col">{ipLink(r.ip, r.name || r.ip)}{r.name && <span className="font-mono text-[11px] text-muted">{r.ip}</span>}</span> },
            { key: "lob", label: "LOB", render: (r: any) => r.lob || <span className="text-muted">–</span> },
            { key: "edr_status", label: "EDR", render: (r: any) => <Badge tone={EDR_TONE[r.edr_status] || "neutral"}>{r.edr_status || "–"}</Badge> },
            { key: "n", label: "Alerts", num: true, render: (r: any) => fmtN(r.n) }, { key: "ch", label: "Crit / high", num: true, render: (r: any) => <b className={r.ch ? "text-crit-fg" : ""}>{fmtN(r.ch)}</b> },
            { key: "last", label: "Last", render: (r: any) => when(r.last) }]} /></div>
        </Card>
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Card>
          <CardHeader title="Collector health" hint="down = reported down; silent = no data for 30 min" />
          <div className="px-1 pb-2"><SimpleTable rows={col.rows} empty="No collector data" columns={[
            { key: "name", label: "Collector", render: (r: any) => <span className="flex flex-col"><b className="text-[12.5px]">{r.name}</b><span className="text-[11px] text-muted">{r.type} {r.ip && `· ${r.ip}`}</span></span> },
            { key: "health", label: "Health", render: (r: any) => <Badge tone={HEALTH_TONE[r.health] || "neutral"}>{r.health === "stale" ? "silent" : r.health}</Badge> },
            { key: "eps", label: "EPS", num: true, render: (r: any) => fmtN(Math.round(r.eps || 0)) }, { key: "last_data", label: "Last data", render: (r: any) => when(r.last_data) }]} /></div>
        </Card>
        <Card>
          <CardHeader title="Alerts per LOB" hint="7 days" />
          <div className="px-4 pb-4"><HBars items={(s.by_lob || []).map((r: any) => ({ label: r.lob, n: r.n }))} color={COLORS.s2} /></div>
        </Card>
        <Card>
          <CardHeader title="Top outbound talkers" hint={s.flows_at ? `latest snapshot ${fmtRel(s.flows_at)}` : "no traffic data"} right={<Button size="sm" variant="ghost" onClick={() => go("traffic")}>Traffic</Button>} />
          <div className="px-1 pb-2"><SimpleTable rows={s.talkers} empty="No traffic data" columns={[
            { key: "src_ip", label: "Internal", render: (r: any) => ipLink(r.src_ip, r.src_name || r.src_ip) },
            { key: "dst_ip", label: "External", render: (r: any) => <span className="font-mono text-[12px]">{r.dst_ip}{r.country ? <span className="ml-1 text-muted">{r.country}</span> : null}</span> },
            { key: "bytes", label: "Volume", num: true, render: (r: any) => bytes(r.bytes) }, { key: "ports", label: "Ports" }]} /></div>
        </Card>
      </div>
    </div>
  );
}

/* ---------------- Alerts ---------------- */
function Alerts({ state, set, replaceAll }: any) {
  const cols: Column[] = [
    { key: "created_at", label: "When", render: (r) => when(r.created_at) },
    { key: "severity", label: "Severity", render: (r) => sevBadge(r.severity) },
    { key: "name", label: "Alert", wrap: true, render: (r) => <span className="font-medium">{r.name}</span> },
    { key: "category", label: "Tactic / category", sort: false },
    { key: "src_ip", label: "Source", sort: false, render: (r) => ipLink(r.src_ip) },
    { key: "dst_ip", label: "Destination", sort: false, render: (r) => ipLink(r.dst_ip) },
    { key: "asset_name", label: "Asset", sort: false, render: (r) => r.asset_ip ? ipLink(r.asset_ip, r.asset_name || r.asset_ip) : <span className="text-muted">not in registry</span> },
    { key: "lob", label: "LOB", sort: false },
    { key: "edr_status", label: "EDR", sort: false, render: (r) => r.edr_status ? <Badge tone={EDR_TONE[r.edr_status] || "neutral"}>{r.edr_status}</Badge> : null },
    { key: "status", label: "Status", render: (r) => statusBadge(r.status) },
    { key: "source", label: "Received via", sort: false, hidden: true, render: (r) => String(r.source || "").replace(/^upload:.*/, "upload") },
    { key: "host", label: "Host", sort: false, hidden: true },
  ];
  return (
    <DataTable endpoint="/api/seceon/alerts" columns={cols} state={state} setState={set} omit={["tab"]} storageKey="seceon-alerts" noun="alerts" rowKey={(r: any) => r.id}
      onReset={() => replaceAll({ tab: "alerts" })}
      renderExpanded={(r: any) => <div className="px-4 py-3 text-[12.5px] text-fg-2">{r.description || "No description"}<div className="mt-1 text-[11px] text-muted">Alert {r.id.replace(/^seceon:/, "")} · received {fmtDt(r.received_at)}</div></div>}
      filters={<>
        <SearchInput className="w-56" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="Alert, IP, host, tactic" />
        <Select className="w-36" value={state.severity || ""} onChange={(v) => set({ severity: v })} placeholder="Any severity" options={SEVS} />
        <Select className="w-36" value={state.open || ""} onChange={(v) => set({ open: v })} placeholder="Open or closed" options={[["1", "Open only"]]} />
        <Select className="w-36" value={state.hours ? `h${state.hours}` : state.days || ""} onChange={(v) => set(v.startsWith("h") ? { hours: v.slice(1), days: "" } : { days: v, hours: "" })} placeholder="Any time"
          options={[["h24", "Last 24 h"], ["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"]]} />
        <Select className="w-36" value={state.source || ""} onChange={(v) => set({ source: v })} placeholder="Any source" options={[["api", "API pull"], ["webhook", "Webhook"], ["upload", "Upload"]]} />
      </>} />
  );
}

/* ---------------- Incidents ---------------- */
function Incidents({ state, set, replaceAll }: any) {
  const [owners, setOwners] = React.useState<string[]>([]);
  const cols: Column[] = [
    { key: "severity", label: "Severity", render: (r) => sevBadge(r.severity) },
    { key: "title", label: "Incident", wrap: true, render: (r) => <span><span className="font-medium">{r.title}</span><span className="ml-1.5 text-[11px] text-muted">{r.id}</span></span> },
    { key: "status", label: "Status", render: (r) => statusBadge(r.status) },
    { key: "owner", label: "Owner", sort: false, render: (r) => r.owner || <span className="text-warn-fg">unassigned</span> },
    { key: "tactic", label: "MITRE tactic", sort: false }, { key: "technique", label: "Technique", sort: false },
    { key: "alert_count", label: "Alerts", num: true, render: (r) => fmtN(r.alert_count) },
    { key: "ips", label: "Assets", sort: false, render: (r) => <span className="text-[12px]">{r.ips.slice(0, 3).map((ip: string, i: number) => <span key={ip}>{i ? ", " : ""}{ipLink(ip)}</span>)}{r.ips.length > 3 ? <span className="text-muted"> +{r.ips.length - 3}</span> : null}</span> },
    { key: "created_at", label: "Opened", render: (r) => when(r.created_at) },
    { key: "updated_at", label: "Updated", render: (r) => when(r.updated_at) },
  ];
  return (
    <DataTable endpoint="/api/seceon/incidents" columns={cols} state={state} setState={set} omit={["tab"]} storageKey="seceon-incidents" noun="incidents" rowKey={(r: any) => r.id}
      onReset={() => replaceAll({ tab: "incidents" })} onData={(d) => setOwners(d.owners || [])}
      renderExpanded={(r: any) => <IncidentDetail id={r.id} />}
      filters={<>
        <SearchInput className="w-56" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="Title, tactic, owner, IP" />
        <Select className="w-36" value={state.severity || ""} onChange={(v) => set({ severity: v })} placeholder="Any severity" options={SEVS} />
        <Select className="w-36" value={state.open || ""} onChange={(v) => set({ open: v })} placeholder="Open or closed" options={[["1", "Open only"]]} />
        <Select className="w-40" value={state.owner || ""} onChange={(v) => set({ owner: v })} placeholder="Any owner" options={[["none", "Unassigned"], ...owners.map((o) => [o, o] as [string, string])]} />
        <Select className="w-36" value={state.days || ""} onChange={(v) => set({ days: v })} placeholder="Any time" options={[["1", "Updated 24 h"], ["7", "Updated 7 days"], ["30", "Updated 30 days"]]} />
      </>} />
  );
}

function IncidentDetail({ id }: { id: string }) {
  const { data } = useQuery({ queryKey: ["seceon-incident", id], queryFn: () => api<any>(`/api/seceon/incidents/${encodeURIComponent(id)}`) });
  if (!data) return <div className="p-4"><Loading /></div>;
  const i = data.incident;
  return (
    <div className="grid gap-4 px-4 py-3 lg:grid-cols-2">
      <div className="space-y-2 text-[12.5px]">
        {i.description && <p className="text-fg-2">{i.description}</p>}
        <div className="text-[11.5px] text-muted">Alerts listed by Seceon: {fmtN(i.alert_ids.length)} · stored here: {fmtN(data.alerts.length)}</div>
        <SimpleTable rows={data.alerts} maxHeight="240px" empty="None of its alerts is stored here yet" columns={[
          { key: "created_at", label: "When", render: (r: any) => when(r.created_at) }, { key: "severity", label: "Sev", render: (r: any) => sevBadge(r.severity) },
          { key: "name", label: "Alert", wrap: true }, { key: "src_ip", label: "Src", render: (r: any) => ipLink(r.src_ip) }, { key: "dst_ip", label: "Dst", render: (r: any) => ipLink(r.dst_ip) }]} />
      </div>
      <SimpleTable rows={data.assets} maxHeight="280px" empty="No asset IP in this incident" columns={[
        { key: "ip", label: "Asset", render: (r: any) => ipLink(r.ip, r.name || r.ip) }, { key: "lobs", label: "LOB" },
        { key: "edr_status", label: "EDR", render: (r: any) => r.edr_status ? <Badge tone={EDR_TONE[r.edr_status] || "neutral"}>{r.edr_status}</Badge> : <span className="text-muted">unknown</span> },
        { key: "in_inventory", label: "Inventory", render: (r: any) => r.in_inventory ? <Badge tone="good">yes</Badge> : <Badge tone="warn">no</Badge> },
        { key: "risk_score", label: "NEDR risk", num: true, render: (r: any) => r.risk_score != null ? fmtN(Math.round(r.risk_score)) : "–" }]} />
    </div>
  );
}

/* ---------------- Network assets ---------------- */
function Assets({ state, set, replaceAll }: any) {
  const [meta, setMeta] = React.useState<any>(null);
  const gap = state.gap || "";
  const reg = gap === "inventory_not_seen";
  const g = meta?.gaps;
  const gapChips: [string, string, number | undefined][] = [["", "All NEDR assets", g?.total], ["not_in_inventory", "Not in inventory", g?.not_in_inventory],
    ["no_edr", "No EDR agent", g?.no_edr], ["risky", "Risk ≥ 70", g?.risky], ["inventory_not_seen", `Inventory not seen ${g?.unseen_days ?? 7} d`, g?.inventory_not_seen]];
  const nedrCols: Column[] = [
    { key: "ip", label: "IP", render: (r) => r.ip ? ipLink(r.ip) : <span className="text-muted">no IP</span> },
    { key: "hostname", label: "Host name", render: (r) => r.hostname || <span className="text-muted">–</span> },
    { key: "device_type", label: "Device type" }, { key: "os", label: "OS", sort: false },
    { key: "risk_score", label: "Risk", num: true, render: (r) => r.risk_score == null ? "–" : <b className={r.risk_score >= 70 ? "text-crit-fg" : r.risk_score >= 40 ? "text-warn-fg" : ""}>{Math.round(r.risk_score)}</b> },
    { key: "in_inventory", label: "Inventory", sort: false, render: (r) => r.in_inventory ? <span className="text-[12px]">{r.reg_name || "yes"}</span> : r.internal === 0 ? <span className="text-muted">external</span> : <Badge tone="warn">not in inventory</Badge> },
    { key: "edr_status", label: "EDR", sort: false, render: (r) => r.in_edr ? <Badge tone={EDR_TONE[r.edr_status] || "good"}>{r.edr_status || "agent"}</Badge> : r.internal === 0 ? null : <Badge tone="crit">no agent</Badge> },
    { key: "lob", label: "LOB" },
    { key: "last_seen", label: "Last seen", render: (r) => when(r.last_seen) }, { key: "first_seen", label: "First seen", render: (r) => when(r.first_seen) },
    { key: "mac", label: "MAC", sort: false, hidden: true }, { key: "vendor", label: "Vendor", sort: false, hidden: true }, { key: "zone", label: "Zone / segment", sort: false, hidden: true },
    { key: "matched_by", label: "Matched by", sort: false, hidden: true },
  ];
  const regCols: Column[] = [
    { key: "ip", label: "IP", render: (r) => ipLink(r.ip) }, { key: "name", label: "Inventory name" }, { key: "lob", label: "LOB" },
    { key: "node_type", label: "Node type", sort: false }, { key: "live", label: "Live", sort: false },
    { key: "edr_status", label: "EDR", sort: false, render: (r) => <Badge tone={EDR_TONE[r.edr_status] || "neutral"}>{r.edr_status || "–"}</Badge> },
    { key: "nedr_last_seen", label: "Last seen by NEDR", sort: false, render: (r) => r.nedr_last_seen ? when(r.nedr_last_seen) : <span className="text-warn-fg">never</span> },
  ];
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {gapChips.map(([k, l, n]) => <Chip key={k} on={gap === k} count={n} onClick={() => replaceAll(k ? { tab: "assets", gap: k } : { tab: "assets" })}>{l}</Chip>)}
      </div>
      {gap && <div className="text-[12px] text-muted">{{
        not_in_inventory: "Internal devices NEDR sees on the network that match no inventory row (by IP, else host name) — shadow IT, new builds, rogue devices.",
        no_edr: "Internal devices NEDR sees that have no CrowdStrike agent — in the inventory or not.",
        risky: "Devices NEDR scores at 70 or more.",
        inventory_not_seen: "Inventory assets with an IP that NEDR has not seen in the window — decommissioned, outside the monitored segments, or a collector gap.",
      }[gap as string]}</div>}
      <DataTable key={reg ? "reg" : "nedr"} endpoint="/api/seceon/nedr/assets" columns={reg ? regCols : nedrCols} state={state} setState={set} omit={["tab"]}
        storageKey={reg ? "seceon-unseen" : "seceon-assets"} noun={reg ? "inventory assets" : "network assets"} rowKey={(r: any) => r.key || r.ip}
        onReset={() => replaceAll({ tab: "assets", ...(gap ? { gap } : {}) })} onData={setMeta}
        filters={<>
          <SearchInput className="w-56" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder={reg ? "IP, name, LOB" : "IP, host, MAC, OS, vendor"} />
          {reg ? <Select className="w-36" value={state.unseen_days || ""} onChange={(v) => set({ unseen_days: v })} placeholder={`${g?.unseen_days ?? 7} days`}
            options={[["1", "1 day"], ["3", "3 days"], ["7", "7 days"], ["14", "14 days"], ["30", "30 days"]]} /> : <>
            <Select className="w-40" value={state.device_type || ""} onChange={(v) => set({ device_type: v })} placeholder="Any device type" options={meta?.device_types || []} />
            <Select className="w-36" value={state.days || ""} onChange={(v) => set({ days: v })} placeholder="Seen any time" options={[["1", "Seen in 24 h"], ["7", "Seen in 7 days"], ["30", "Seen in 30 days"]]} />
          </>}
        </>} />
    </div>
  );
}

/* ---------------- Indicators ---------------- */
function Indicators({ state, set, replaceAll }: any) {
  const [types, setTypes] = React.useState<any[]>([]);
  const cols: Column[] = [
    { key: "value", label: "Indicator", render: (r) => <span className="font-mono text-[12px]">{r.value}</span> },
    { key: "type", label: "Type", render: (r) => <Badge>{r.type}</Badge> },
    { key: "threat_type", label: "Threat", sort: false }, { key: "severity", label: "Severity", sort: false, render: (r) => r.severity ? sevBadge(r.severity) : null },
    { key: "confidence", label: "Confidence", sort: false },
    { key: "internal_ips", label: "Internal assets that touched it", sort: false, wrap: true, render: (r) => r.internal_ips.length
      ? <span className="text-[12px]">{r.internal_ips.slice(0, 4).map((ip: string, i: number) => <span key={ip}>{i ? ", " : ""}{ipLink(ip)}</span>)}{r.internal_ips.length > 4 ? ` +${r.internal_ips.length - 4}` : ""}</span>
      : <span className="text-muted">none</span> },
    { key: "hits", label: "Hits", num: true, render: (r) => fmtN(r.hits) },
    { key: "last_seen", label: "Last seen", render: (r) => when(r.last_seen) },
    { key: "source", label: "Feed", sort: false, hidden: true }, { key: "first_seen", label: "First seen", render: (r) => when(r.first_seen), hidden: true },
  ];
  return (
    <DataTable endpoint="/api/seceon/indicators" columns={cols} state={state} setState={set} omit={["tab"]} storageKey="seceon-iocs" noun="indicators" rowKey={(r: any) => r.key}
      onReset={() => replaceAll({ tab: "indicators" })} onData={(d) => setTypes(d.types || [])}
      filters={<>
        <SearchInput className="w-56" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="Indicator, threat, asset IP" />
        <Select className="w-36" value={state.type || ""} onChange={(v) => set({ type: v })} placeholder="Any type" options={types.map((t) => [t.type, `${t.type} (${fmtN(t.n)})`] as [string, string])} />
        <Select className="w-48" value={state.touched || ""} onChange={(v) => set({ touched: v })} placeholder="Touched or not" options={[["1", "Touched by an internal asset"]]} />
        <Select className="w-36" value={state.days || ""} onChange={(v) => set({ days: v })} placeholder="Any time" options={[["1", "Last 24 h"], ["7", "Last 7 days"], ["30", "Last 30 days"]]} />
      </>} />
  );
}

/* ---------------- Traffic ---------------- */
function Traffic({ state, set, replaceAll }: any) {
  const [meta, setMeta] = React.useState<any>(null);
  const cols: Column[] = [
    { key: "src_ip", label: "Source", render: (r) => <span className="flex flex-col">{ipLink(r.src_ip, r.src_name || r.src_ip)}{r.src_lob && <span className="text-[11px] text-muted">{r.src_lob}</span>}</span> },
    { key: "dst_ip", label: "Destination", render: (r) => <span className="flex flex-col">{r.dst_name ? ipLink(r.dst_ip, r.dst_name) : <span className="font-mono text-[12px]">{r.dst_ip}</span>}{r.country && <span className="text-[11px] text-muted">{r.country}</span>}</span> },
    { key: "direction", label: "Direction", sort: false, render: (r) => <Badge tone={r.direction === "outbound" ? "serious" : r.direction === "inbound" ? "warn" : "neutral"}>{r.direction}</Badge> },
    { key: "bytes", label: "Total", num: true, render: (r) => <b>{bytes(r.bytes)}</b> },
    { key: "bytes_out", label: "Sent", num: true, render: (r) => bytes(r.bytes_out) }, { key: "bytes_in", label: "Received", num: true, render: (r) => bytes(r.bytes_in) },
    { key: "sessions", label: "Sessions", num: true, render: (r) => fmtN(r.sessions) },
    { key: "ports", label: "Ports", sort: false }, { key: "protocol", label: "Protocol", sort: false },
  ];
  const snaps: string[] = meta?.snapshots || [];
  return (
    <div className="space-y-4">
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader title="Traffic by direction" hint={meta?.at ? `snapshot ${fmtDt(meta.at)}` : undefined} />
          <div className="px-4 pb-4"><HBars items={(meta?.by_direction || []).map((r: any) => ({ label: r.direction, n: r.bytes, title: `${r.direction}: ${bytes(r.bytes)} in ${fmtN(r.n)} conversations` }))} color={COLORS.s3} /></div>
        </Card>
        <Card>
          <CardHeader title="Busiest internal hosts" hint="bytes, outbound + internal" />
          <div className="px-1 pb-2"><SimpleTable rows={meta?.top_internal || []} empty="No data" columns={[
            { key: "ip", label: "Host", render: (r: any) => ipLink(r.ip) }, { key: "bytes", label: "Volume", num: true, render: (r: any) => bytes(r.bytes) },
            { key: "peers", label: "Peers", num: true, render: (r: any) => fmtN(r.peers) }]} /></div>
        </Card>
      </div>
      <DataTable endpoint="/api/seceon/flows" columns={cols} state={state} setState={set} omit={["tab"]} storageKey="seceon-flows" noun="conversations" onData={setMeta}
        onReset={() => replaceAll({ tab: "traffic" })} emptyText="No traffic data — switch on the Top talkers dataset in Settings if Seceon exposes it"
        filters={<>
          <SearchInput className="w-56" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="IP, port, protocol, country" />
          <Select className="w-36" value={state.direction || ""} onChange={(v) => set({ direction: v })} placeholder="Any direction" options={[["outbound", "Outbound"], ["inbound", "Inbound"], ["internal", "Internal"], ["external", "External"]]} />
          <Select className="w-48" value={state.at || ""} onChange={(v) => set({ at: v })} placeholder="Latest snapshot" options={snaps.map((t) => [t, fmtDt(t)] as [string, string])} />
        </>} />
    </div>
  );
}

/* ---------------- Settings ---------------- */
type Ds = { key: string; label: string; enabled: boolean; path: string; default_path: string; list_path: string; since_param: string; params: string };

function SettingsTab({ st, sync }: { st: any; sync: (full?: boolean) => void }) {
  const qc = useQueryClient();
  const { data: cfg } = useQuery({ queryKey: ["seceon-config"], queryFn: () => api<any>("/api/seceon/config") });
  const [v, setV] = React.useState<any>(null);
  const [secrets, setSecrets] = React.useState<Record<string, string>>({});
  const [ds, setDs] = React.useState<Ds[]>([]);
  const [busy, setBusy] = React.useState<string | null>(null);
  const [test, setTest] = React.useState<any>(null);
  React.useEffect(() => { if (cfg && !v) { setV({ ...cfg.api }); setDs(cfg.api.datasets); } }, [cfg, v]);
  if (!cfg || !v) return <Loading />;
  const a = cfg.api;
  const upd = (patch: any) => setV({ ...v, ...patch });
  const save = async () => {
    setBusy("save");
    try {
      const body: any = {};
      for (const k of ["url", "auth", "api_key_header", "user", "oauth_url", "client_id", "scope", "tenant", "tenant_header", "verify_ssl", "ca_path", "page_style",
        "page_param", "size_param", "offset_param", "cursor_param", "cursor_field", "since_format"]) body[k] = v[k];
      for (const k of ["minutes", "page_size", "max_pages", "first_days", "unseen_days", "page_start"]) body[k === "minutes" ? "pull_minutes" : k] = Number(v[k]);
      for (const [k, x] of Object.entries(secrets)) if (x) body[k] = x;
      body.datasets = Object.fromEntries(ds.map((d) => [d.key, { enabled: d.enabled, path: d.path, list_path: d.list_path, since_param: d.since_param, params: d.params }]));
      const r = await api<any>("/api/seceon/config", { method: "PUT", body });
      setV({ ...r }); setDs(r.datasets); setSecrets({});
      toast.success("Seceon settings saved");
      qc.invalidateQueries({ queryKey: ["seceon-config"] }); qc.invalidateQueries({ queryKey: ["seceon-summary"] }); qc.invalidateQueries({ queryKey: ["connectors-overview"] });
    } catch (e: any) { toast.error(e.message); } finally { setBusy(null); }
  };
  const runTest = async () => {
    setBusy("test"); setTest(null);
    try { const r = await api<any>("/api/seceon/test", { method: "POST", body: {} }); setTest(r); r.ok ? toast.success(r.detail) : toast.error(r.detail); qc.invalidateQueries({ queryKey: ["seceon-summary"] }); }
    catch (e: any) { toast.error(e.message); } finally { setBusy(null); }
  };
  const secret = (k: string, label: string, isSet: boolean) => (
    <Field label={label} hint={isSet ? "saved — leave blank to keep it" : undefined}>
      <Input type="password" autoComplete="new-password" placeholder={isSet ? "••••••••" : ""} value={secrets[k] || ""} onChange={(e) => setSecrets({ ...secrets, [k]: e.target.value })} />
    </Field>
  );
  const setD = (i: number, patch: Partial<Ds>) => setDs(ds.map((d, j) => (j === i ? { ...d, ...patch } : d)));
  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_400px]">
      <div className="space-y-4">
        <Card className="p-4">
          <div className="mb-1 flex items-center gap-2 text-[14px] font-semibold"><PlugZap className="size-4 text-accent" /> Seceon API connection
            {a.configured ? <Badge tone="good">configured</Badge> : a.simulated ? <Badge tone="info">sample data</Badge> : <Badge tone="warn">not configured</Badge>}</div>
          <p className="mb-3 text-[12px] text-muted">Nothing is called except this URL (and the OAuth token URL when chosen). Secrets are stored on the console's server and never shown again.</p>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Seceon URL" hint="e.g. https://seceon.corp.local (the aiXDR / OTM console)" className="sm:col-span-2"><Input value={v.url || ""} placeholder="https://" onChange={(e) => upd({ url: e.target.value })} /></Field>
            <Field label="Authentication"><Select className="max-w-none" value={v.auth} onChange={(x) => upd({ auth: x })}
              options={[["apikey", "API key in a header"], ["bearer", "Bearer token"], ["basic", "Basic (user + password)"], ["oauth", "OAuth 2 client credentials"]]} /></Field>
            {v.auth === "apikey" && <>
              <Field label="Header name"><Input value={v.api_key_header || ""} onChange={(e) => upd({ api_key_header: e.target.value })} /></Field>
              {secret("api_key", "API key", a.api_key_set)}
            </>}
            {v.auth === "bearer" && secret("token", "Bearer token", a.token_set)}
            {v.auth === "basic" && <>
              <Field label="User"><Input value={v.user || ""} autoComplete="off" onChange={(e) => upd({ user: e.target.value })} /></Field>
              {secret("password", "Password", a.password_set)}
            </>}
            {v.auth === "oauth" && <>
              <Field label="Token URL" className="sm:col-span-2"><Input value={v.oauth_url || ""} placeholder="https://…/oauth/token" onChange={(e) => upd({ oauth_url: e.target.value })} /></Field>
              <Field label="Client ID"><Input value={v.client_id || ""} autoComplete="off" onChange={(e) => upd({ client_id: e.target.value })} /></Field>
              {secret("client_secret", "Client secret", a.client_secret_set)}
              <Field label="Scope (optional)"><Input value={v.scope || ""} onChange={(e) => upd({ scope: e.target.value })} /></Field>
            </>}
            <Field label="Tenant / organisation ID" hint="sent in the header below and used for {tenant} in paths"><Input value={v.tenant || ""} onChange={(e) => upd({ tenant: e.target.value })} /></Field>
            <Field label="Tenant header" hint="blank = not sent as a header"><Input value={v.tenant_header || ""} onChange={(e) => upd({ tenant_header: e.target.value })} /></Field>
            <Field label="CA bundle path (optional)" hint="a PEM file on the console's server, for an internal CA"><Input value={v.ca_path || ""} onChange={(e) => upd({ ca_path: e.target.value })} /></Field>
            <div className="flex items-end pb-1.5"><Checkbox checked={!!v.verify_ssl} onChange={(x) => upd({ verify_ssl: x })} label="Verify the TLS certificate" /></div>
          </div>
          {v.verify_ssl === false && <Callout tone="warn" className="mt-3">TLS verification is off: use this only on an isolated network; prefer a CA bundle path.</Callout>}
        </Card>

        <Card>
          <CardHeader title="Datasets" hint="each can be switched off — the paths are defaults to check against your Seceon API guide" />
          <div className="overflow-x-auto px-4 pb-4">
            <table className="w-full text-[12.5px]">
              <thead><tr className="text-left text-xs text-fg-2"><th className="py-1.5 pr-2">On</th><th className="pr-2">Dataset</th><th className="pr-2">Endpoint path</th>
                <th className="pr-2">List at (JSON path)</th><th className="pr-2">"Since" parameter</th><th>Extra query</th></tr></thead>
              <tbody>
                {ds.map((d, i) => (
                  <tr key={d.key} className="border-t border-border">
                    <td className="py-1.5 pr-2"><input type="checkbox" className="size-4 accent-[var(--accent)]" checked={d.enabled} onChange={(e) => setD(i, { enabled: e.target.checked })} /></td>
                    <td className="whitespace-nowrap pr-2 font-medium">{d.label}</td>
                    <td className="pr-2"><Input className="h-7 w-56 font-mono text-[12px]" value={d.path} placeholder={d.default_path} onChange={(e) => setD(i, { path: e.target.value })} /></td>
                    <td className="pr-2"><Input className="h-7 w-28 font-mono text-[12px]" value={d.list_path} placeholder="auto" onChange={(e) => setD(i, { list_path: e.target.value })} /></td>
                    <td className="pr-2"><Input className="h-7 w-32 font-mono text-[12px]" value={d.since_param} placeholder="full pull" onChange={(e) => setD(i, { since_param: e.target.value })} /></td>
                    <td><Input className="h-7 w-32 font-mono text-[12px]" value={d.params} placeholder="a=1&b=2" onChange={(e) => setD(i, { params: e.target.value })} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="mt-2 text-[11.5px] text-muted">Field names are matched by alias (alertId / alert_id / id, sourceIp / src_ip, lastSeen / last_seen …), nested objects included. "List at" is only needed
              when the records are not under data / items / results / records. A blank "since" parameter re-reads the whole list on each pull.</p>
          </div>
        </Card>

        <Card className="p-4">
          <div className="mb-3 text-[13px] font-semibold">Schedule & paging</div>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Pull every" hint="0 = manual only"><Select className="max-w-none" value={String(v.minutes)} onChange={(x) => upd({ minutes: x })}
              options={[["0", "Manual only"], ["5", "5 minutes"], ["15", "15 minutes"], ["30", "30 minutes"], ["60", "1 hour"], ["180", "3 hours"], ["1440", "1 day"]]} /></Field>
            <Field label="First pull looks back (days)"><Input type="number" min={1} max={90} value={v.first_days} onChange={(e) => upd({ first_days: e.target.value })} /></Field>
            <Field label="Not seen after (days)" hint="inventory assets NEDR has not seen"><Input type="number" min={1} max={365} value={v.unseen_days} onChange={(e) => upd({ unseen_days: e.target.value })} /></Field>
            <Field label="Paging"><Select className="max-w-none" value={v.page_style} onChange={(x) => upd({ page_style: x })}
              options={[["page", "Page number + size"], ["offset", "Offset + limit"], ["cursor", "Cursor / next link"], ["none", "No paging"]]} /></Field>
            <Field label="Page size"><Input type="number" min={1} max={5000} value={v.page_size} onChange={(e) => upd({ page_size: e.target.value })} /></Field>
            <Field label="Max pages per dataset"><Input type="number" min={1} max={1000} value={v.max_pages} onChange={(e) => upd({ max_pages: e.target.value })} /></Field>
            {v.page_style === "page" && <>
              <Field label="Page parameter"><Input value={v.page_param} onChange={(e) => upd({ page_param: e.target.value })} /></Field>
              <Field label="First page number"><Select className="max-w-none" value={String(v.page_start)} onChange={(x) => upd({ page_start: x })} options={[["1", "1"], ["0", "0"]]} /></Field>
            </>}
            {v.page_style === "offset" && <Field label="Offset parameter"><Input value={v.offset_param} onChange={(e) => upd({ offset_param: e.target.value })} /></Field>}
            {v.page_style === "cursor" && <>
              <Field label="Cursor parameter"><Input value={v.cursor_param} onChange={(e) => upd({ cursor_param: e.target.value })} /></Field>
              <Field label="Next cursor at (JSON path)" hint="blank = auto (next_cursor, next, nextPageToken …)"><Input value={v.cursor_field} onChange={(e) => upd({ cursor_field: e.target.value })} /></Field>
            </>}
            {v.page_style !== "none" && <Field label="Size parameter"><Input value={v.size_param} onChange={(e) => upd({ size_param: e.target.value })} /></Field>}
            <Field label={`"Since" time format`}><Select className="max-w-none" value={v.since_format} onChange={(x) => upd({ since_format: x })}
              options={[["iso", "ISO 8601 (2026-12-29T10:00:00Z)"], ["epoch", "Epoch seconds"], ["epoch_ms", "Epoch milliseconds"]]} /></Field>
          </div>
        </Card>
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" loading={busy === "save"} onClick={save}><Save /> Save</Button>
          <Button loading={busy === "test"} onClick={runTest}><Activity /> Test connection</Button>
          <Button disabled={st?.running || (!a.configured && !a.demo)} onClick={() => sync(false)}><RefreshCw /> Pull now</Button>
          <Button disabled={st?.running || (!a.configured && !a.demo)} onClick={() => sync(true)}>Full pull</Button>
        </div>
        {test && (
          <Card className="p-4">
            <div className="mb-2 flex items-center gap-2 text-[13px] font-semibold">{test.ok ? <CheckCircle2 className="size-4 text-good" /> : <XCircle className="size-4 text-crit" />} {test.detail}</div>
            <SimpleTable rows={test.checks || []} empty="Nothing tested" columns={[
              { key: "label", label: "Dataset" }, { key: "ok", label: "Result", render: (r: any) => <Badge tone={r.ok ? "good" : "crit"}>{r.ok ? "answered" : "failed"}</Badge> },
              { key: "detail", label: "Detail", wrap: true },
              { key: "fields", label: "Fields of the first record", wrap: true, render: (r: any) => <span className="font-mono text-[11px] text-muted">{(r.fields || []).join(", ")}</span> }]} />
          </Card>
        )}
      </div>
      <div className="space-y-4">
        {st?.steps?.length ? <SyncProgress status={st} /> : null}
        <Card>
          <CardHeader title="Pull log" hint={st?.next ? `next ${fmtRel(st.next)}` : st?.minutes === 0 ? "manual only" : undefined} />
          <div className="px-1 pb-2"><SimpleTable rows={st?.runs || []} maxHeight="38vh" empty="No pull yet" columns={[
            { key: "started_at", label: "Started", render: (r: any) => fmtDt(r.started_at) },
            { key: "status", label: "Result", render: (r: any) => <Badge tone={r.status === "ok" ? "good" : r.status === "running" ? "info" : "crit"}>{r.status}</Badge> },
            { key: "trigger", label: "By" }, { key: "message", label: "Message", wrap: true }]} /></div>
        </Card>
        <WebhookCard />
      </div>
    </div>
  );
}

function WebhookCard() {
  const qc = useQueryClient();
  const { data: cfg } = useQuery({ queryKey: ["seceon-config"], queryFn: () => api<any>("/api/seceon/config") });
  const [tok, setTok] = React.useState<string | null>(null);
  if (!cfg) return null;
  const url = typeof window !== "undefined" ? `${window.location.origin}${cfg.path}` : cfg.path;
  const gen = async () => {
    try { const r = await api<any>("/api/seceon/token", { method: "POST" }); setTok(r.token); qc.invalidateQueries({ queryKey: ["seceon-config"] }); qc.invalidateQueries({ queryKey: ["connectors-overview"] }); }
    catch (e: any) { toast.error(e.message); }
  };
  const copy = (t: string) => { navigator.clipboard?.writeText(t).then(() => toast.success("Copied")); };
  return (
    <Card className="p-4 text-[12.5px]">
      <div className="mb-1 flex items-center gap-2 text-[13px] font-semibold"><KeyRound className="size-4 text-accent" /> Webhook (push)
        {cfg.token_set ? <Badge tone="good">token set</Badge> : <Badge>off</Badge>}</div>
      <p className="mb-3 text-fg-2">Seceon can also push alerts as they fire. Pushed and pulled copies of an alert are kept once (same alert ID).
        {cfg.api?.last_webhook ? ` Last pushed alert ${fmtRel(cfg.api.last_webhook)}.` : ""} {fmtN(cfg.via_webhook)} of {fmtN(cfg.alerts)} stored alerts came by webhook.</p>
      <div className="space-y-2">
        <Field label="Webhook URL (POST JSON: one alert or a list)">
          <div className="flex gap-2"><Input readOnly value={url} onFocus={(e) => e.target.select()} /><Button size="icon" onClick={() => copy(url)} title="Copy"><Copy /></Button></div>
        </Field>
        <Field label="Header X-Webhook-Token">
          <div className="flex gap-2">
            <Input readOnly value={tok || (cfg.token_set ? "•••••••• (hidden)" : "")} placeholder="not set" onFocus={(e) => e.target.select()} />
            <Button size="sm" onClick={gen}>{cfg.token_set ? "Rotate" : "Generate"}</Button>
          </div>
        </Field>
        {tok && <Callout tone="warn">Copy the token now and paste it into Seceon's webhook settings — it is not shown again.</Callout>}
      </div>
    </Card>
  );
}
