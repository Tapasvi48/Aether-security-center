/**
 * Line-of-business workspace: header with owner and key numbers, then tabs for the overview, top risks,
 * every vulnerability, assets by node type and OEM, remediation progress and SLA, tickets, contacts,
 * and imports with inventory mapping. Actions: assign owner, send email, create ticket, export CSV.
 */
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, ComposedChart, Legend, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { assetsSlice, ago, fmtDate, lobsSlice, personName, riskPct, STATUS_LABEL, ticketsSlice, type ScoredVuln, type Severity, type Ticket } from "../../data/core";
import { closedBetween, filterExposures, getExposures, mttr, trend } from "../../data/history";
import { NOW } from "../../data/rng";
import { contactsSlice, contactTypesSlice } from "../../data/governance";
import { uploadsSlice } from "../../data/assets";
import { Icon } from "../../ui/icons";
import { Avatar, ConfirmDialog, copyText, CvssPill, DataTable, EmptyState, FilterChip, Kpi, Menu, PageHeader, PageLoading, Progress, SearchInput, Seg, SeverityBadge, Tabs, toCsv, useToast, type Column } from "../../ui/kit";
import { AssetDrawer } from "../../components/AssetDrawer";
import { LiveAssets } from "../../live/LiveAssets";
import { FieldValuesPanel } from "../../live/InventoryFields";
import { SummaryBy } from "../../live/Summary";
import { runPrioritization } from "../../live/PrioritizeIndicator";
import { VulnDrawer } from "../../components/VulnDrawer";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { SendEmailModal } from "../../components/SendEmailModal";
import { BrandIcon, hasBrand } from "../../ui/brands";
import { useEntities } from "./model";
import { EdrPill, RiskScore, VulnCounts } from "./cells";
import { LobModal, LobTicketModal } from "./Lobs";
import { exportCsv, exportMessage, SEVS, slaDays, summaryRow, ticketSeed, useLobStats, type LobStats } from "./lob/model";
import { AssignOwnerModal, ExportMenu, HeatTable, LobMark, MixBar, RiskPill, SEV_VAR, StatCell } from "./lob/ui";
import { LiveBadge, LocalOnly } from "../../live/ui";
import { liveDataSlice, liveStatusSlice } from "../../live/sync";
import { LiveLobMapping, LiveLobUploads } from "../../live/LobImports";
import { liveDeleteLob } from "../../live/writes";
import * as liveApi from "../../live/api";
import { TicketStatusBadge, Priority, TICKET_TONE } from "../remediation/shared";

type TabKey = "overview" | "risks" | "vulnerabilities" | "summary" | "assets" | "remediation" | "tickets" | "contacts" | "imports";
type ImportView = "uploads" | "mapping" | "scans";
const TABS: TabKey[] = ["overview", "risks", "vulnerabilities", "summary", "assets", "remediation", "tickets", "contacts", "imports"];
const SEV_FILL: Record<Severity, string> = { Critical: "#dc2626", High: "#ea580c", Medium: "#eab308", Low: "#16a34a" };
const DAY = 86_400_000;

/** Older links: ?tab=uploads and ?tab=mapping open the imports tab on that view. */
function readTab(raw: string | null): { tab: TabKey; view?: ImportView } {
  if (raw === "uploads" || raw === "mapping") return { tab: "imports", view: raw };
  // The summary reads the backend: in demo mode the link opens the overview.
  return { tab: TABS.includes(raw as TabKey) && (raw !== "summary" || true) ? (raw as TabKey) : "overview" };
}

export function LobWorkspace() {
  const { lobId } = useParams();
  const stats = useLobStats();
  const s = stats.find((x) => x.lob.id === lobId);
  const [params, setParams] = useSearchParams();
  const nav = useNavigate();
  const toast = useToast();
  const status = liveStatusSlice.use();
  const [dialog, setDialog] = useState<"edit" | "owner" | "email" | "ticket" | "delete" | null>(null);
  const { tab, view: legacyView } = readTab(params.get("tab"));
  const view: ImportView = (params.get("view") as ImportView) || legacyView || "uploads";
  const setTab = (t: TabKey, extra?: Record<string, string>) => setParams(t === "overview" && !extra ? {} : { tab: t, ...extra });
  const uploads = uploadsSlice.use();
  const contacts = contactsSlice.use();

  if (!s) {
    const loading = (!status.lobs || status.lobs.state === "loading" || status.lobs.state === "idle");
    return (
      <div className="page"><PageHeader title="Line of business" back={{ label: "Lines of business", to: "/lobs" }} />
        <div className="card">{loading
          ? <PageLoading label="Loading the line of business…" />
          : <EmptyState icon="building" title="This line of business no longer exists" body="It may have been deleted or renamed." action={<button className="btn" onClick={() => nav("/lobs")}>All lines of business</button>} />}</div>
      </div>
    );
  }
  const lobUploads = uploads.filter((u) => u.lobId === s.lob.id);
  const lobContacts = contacts.filter((c) => c.lobs.includes(s.lob.name));
  const seed = ticketSeed(s);
  const exportRows = async (what: "vulns" | "assets" | "breaches" | "summary") => {
    const byId = new Map(assetsSlice.get().map((a) => [a.id, a]));
    const vrow = (v: ScoredVuln) => ({ cve: v.cve, title: v.title, severity: v.severity, cvss: v.cvss, risk_100: riskPct(v.score.risk), prioritized: v.score.prioritized ? "yes" : "no", kev: v.kev ? "yes" : "no", status: STATUS_LABEL[v.status], assignee: v.assignee ?? "", assets_here: v.assetIds.filter((id) => s.assetIds.has(id)).length, sla_due: s.due.get(v.id)?.toISOString().slice(0, 10) ?? (v.status === "resolved" ? "" : "exception"), first_seen: v.firstSeen.slice(0, 10) });
    const rows: Record<string, unknown>[] = what === "summary" ? [summaryRow(s)]
      : what === "vulns" ? s.open.map(vrow)
      : what === "breaches" ? s.open.filter((v) => { const d = s.due.get(v.id); return !!d && d.getTime() < Date.now(); }).map(vrow)
      : [...s.assetIds].map((id) => byId.get(id)).filter(Boolean).map((a) => ({ name: a!.displayName, class: a!.class, node_type: a!.nodeType ?? "", oem: a!.oem ?? "", host_type: a!.hostType ?? "", ip: a!.ip ?? "", environment: a!.environment, criticality: a!.criticality, edr: a!.edrInstalled ? a!.edrProduct ?? "yes" : a!.edrInstalled === false ? "none" : "", owner: a!.owner ?? "" }));
    const label = { vulns: "open vulnerabilities", assets: "assets", breaches: "SLA breaches", summary: "summary row" }[what];
    const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-${label}`, rows), rows.length, label);
    toast(msg, icon);
  };
  const ownerName = s.lob.owner ? personName(s.lob.owner) : "";
  const policy = s.slaPolicy;
  return (
    <div className="page as-page">
      <PageHeader title={s.lob.name} crumbs={[{ label: "Lines of business", to: "/lobs" }]} actions={<>
        <button className="btn sm" onClick={() => setDialog("owner")}><Icon name="user" size={14} /> Assign owner</button>
        <button className="btn sm" onClick={() => setDialog("email")}><Icon name="mail" size={14} /> Send email</button>
        <button className="btn sm" onClick={() => setDialog("ticket")} disabled={!seed.vulnIds.length} title={seed.vulnIds.length ? `Prefilled with ${seed.vulnIds.length} vulnerabilities` : "No open critical, high or prioritized vulnerabilities"}><Icon name="ticket" size={14} /> Create ticket</button>
        <ExportMenu items={[
          { label: `Open vulnerabilities (${s.open.length})`, icon: "bug", onClick: () => void exportRows("vulns"), disabled: !s.open.length },
          { label: `SLA breaches (${s.overdue})`, icon: "clock", onClick: () => void exportRows("breaches"), disabled: !s.overdue },
          { label: `Assets (${s.assets})`, icon: "server", onClick: () => void exportRows("assets"), disabled: !s.assets },
          { label: "Summary row", icon: "table", onClick: () => void exportRows("summary") },
        ]} />
        <Menu items={[
          { label: "Edit details", icon: "pencil", onClick: () => setDialog("edit") },
          { label: "Upload scan or inventory", icon: "upload", onClick: () => setTab("imports", { view: "uploads" }) },
          { label: "Open in asset explorer", icon: "compass", onClick: () => nav(`/assets?lob=${encodeURIComponent(s.lob.name)}`) },
          { label: "Open in vulnerabilities", icon: "bug", onClick: () => nav(`/vulnerabilities?lob=${encodeURIComponent(s.lob.id)}&status=unresolved`) },
          ...([{ label: "Prioritize pending vulnerabilities here", icon: "target", onClick: () => void runPrioritization("pending", s.lob.id).then(() => toast(`Prioritizing the waiting vulnerabilities of ${s.lob.name}`, "checkCircle"), (e) => toast(e instanceof Error ? e.message : String(e), "alert")) }]),
          { sep: true, label: "" },
          { label: "Delete line of business", icon: "trash", danger: true, onClick: () => setDialog("delete") },
        ]} />
      </>} />

      <section className="card lob-ws-head" style={{ ["--lob" as string]: s.lob.color }}>
        <div className="lob-ws-id">
          <LobMark lob={s.lob} size={44} />
          <div className="col grow" style={{ minWidth: 0, gap: 6 }}>
            <div className="muted lob-ws-desc">{s.lob.description || "No description yet."}</div>
            <div className="row wrap small" style={{ gap: 8 }}>
              <span className="lob-owner">
                {ownerName ? <><Avatar name={ownerName} size="sm" /><span className="col" style={{ minWidth: 0, lineHeight: 1.2 }}><span className="strong ellipsis">{ownerName}</span><span className="faint xs ellipsis">Owner · {s.lob.owner}</span></span></> : <span className="faint">No owner yet</span>}
                <button type="button" className="btn xs ghost" onClick={() => setDialog("owner")}>{ownerName ? "Change" : "Assign"}</button>
              </span>
              {s.lob.tenableRepository && <span className="tag mono" title="Tenable repository">repo: {s.lob.tenableRepository}</span>}
              <span className="tag" title={policy.note ?? (policy.source === "backend" ? "From the backend's remediation policy" : "Global SLA policy")}><Icon name="clock" size={12} />SLA {policy.critical}/{policy.high}/{policy.medium}/{policy.low} days{policy.source === "override" ? " · override" : ""}</span>
              <span className="faint xs">Created {fmtDate(s.lob.createdAt)}</span>
            </div>
          </div>
        </div>
        <div className="lob-ws-stats">
          <RiskPill value={s.risk} size="lg" />
          <StatCell label="Critical" value={s.bySev.Critical} tone={s.bySev.Critical ? "var(--crit)" : undefined} onClick={() => setTab("risks", { focus: "Critical" })} hint="Open critical vulnerabilities" />
          <StatCell label="High" value={s.bySev.High} tone={s.bySev.High ? "var(--high)" : undefined} onClick={() => setTab("risks", { focus: "High" })} hint="Open high vulnerabilities" />
          <StatCell label="Prioritized" value={s.prioritized} onClick={() => setTab("vulnerabilities", { more: "prioritized" })} hint="Open, at or above the risk threshold" />
          <StatCell label="KEV" value={s.kev} onClick={() => setTab("vulnerabilities", { more: "kev" })} hint="On the CISA KEV list" />
          <StatCell label="SLA breached" value={s.overdue} tone={s.overdue ? "var(--crit)" : undefined} onClick={() => setTab("remediation")} hint={`${s.sla}% within SLA`} />
          <StatCell label="EDR coverage" value={s.devices ? `${s.edrCoverage}%` : "—"} onClick={() => setTab("assets")} hint={`${s.devices.toLocaleString()} devices`} />
          <StatCell label="Assets" value={s.assets.toLocaleString()} onClick={() => setTab("assets")} />
        </div>
      </section>

      <Tabs value={tab} onChange={(t) => setTab(t)} tabs={[
        { value: "overview", label: "Overview" },
        { value: "risks", label: "Top risks", count: s.top.length },
        { value: "vulnerabilities", label: "Vulnerabilities", count: s.open.length },
        ...([{ value: "summary" as TabKey, label: "Summary by" }]),
        { value: "assets", label: "Assets", count: s.assets },
        { value: "remediation", label: "Remediation & SLA", count: s.overdue || undefined },
        { value: "tickets", label: "Tickets", count: s.openTickets || undefined },
        { value: "contacts", label: "Contacts", count: lobContacts.length },
        { value: "imports", label: "Imports & mapping", count: lobUploads.length || undefined },
      ]} />
      {tab === "contacts" && (
        <div className="row wrap" style={{ gap: 8, margin: "-4px 0 0" }}>
          <LocalOnly what="Contacts" />
          
        </div>
      )}
      {tab === "overview" && <Overview s={s} stats={stats} onTab={setTab} />}
      {tab === "risks" && <TopRisksTab key={params.get("focus") ?? ""} s={s} initialFocus={(params.get("focus") as "Critical" | "High" | null) ?? "both"} />}
      {tab === "vulnerabilities" && <VulnsTab key={params.get("more") ?? ""} s={s} initialMore={params.get("more") ? [params.get("more")!] : []} />}
      {tab === "summary" && true && <SummaryBy lob={{ id: s.lob.id, name: s.lob.name }} defaultGroupBy="node_type" />}
      {tab === "assets" && <AssetsTab s={s} />}
      {tab === "remediation" && <RemediationTab s={s} onTicket={() => setDialog("ticket")} onEmail={() => setDialog("email")} />}
      {tab === "tickets" && <TicketsTab s={s} onCreate={() => setDialog("ticket")} canCreate={seed.vulnIds.length > 0} />}
      {tab === "contacts" && <ContactsTab s={s} onEmail={() => setDialog("email")} onOwner={() => setDialog("owner")} />}
      {tab === "imports" && <ImportsTab s={s} view={view} onView={(v) => setTab("imports", { view: v })} onMap={(id) => setTab("imports", { view: "mapping", upload: id })} initialUpload={params.get("upload") ?? undefined} />}

      {dialog === "edit" && <LobModal initial={s.lob} onClose={() => setDialog(null)} />}
      {dialog === "owner" && <AssignOwnerModal lob={s.lob} onClose={() => setDialog(null)} />}
      {dialog === "ticket" && <LobTicketModal s={s} onClose={() => setDialog(null)} />}
      <SendEmailModal open={dialog === "email"} onClose={() => setDialog(null)} context={{ kind: "lob", id: s.lob.id }} defaultTo={[...new Set([s.lob.owner, ...lobContacts.filter((c) => c.isPrimary).map((c) => c.email)].filter(Boolean))]} />
      <ConfirmDialog open={dialog === "delete"} onClose={() => setDialog(null)} danger title={`Delete ${s.lob.name}?`} confirmLabel="Delete line of business"
        body={<>The line of business is deactivated on the backend and no longer listed. Its {s.assets} assets, vulnerabilities, tickets and scan history are kept.</>}
        onConfirm={() => {
          const { lob } = s;
          void liveDeleteLob(lob.id).then(() => { toast(`${lob.name} deactivated`); nav("/lobs"); }, (e) => toast(`${lob.name} not deleted: ${e instanceof Error ? e.message : String(e)}`, "alert")); return;
        }} />
    </div>
  );
}

/* ------------------------------------------------------------------ shared chart bits */
const TT = {
  contentStyle: { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 10, fontSize: 12, color: "var(--ink)", boxShadow: "var(--shadow-lg)", padding: "8px 10px" },
  labelStyle: { color: "var(--ink)", fontWeight: 600 }, itemStyle: { color: "var(--ink-2)" }, cursor: { fill: "var(--surface-2)" },
};
const AX = { tickLine: false, axisLine: false, tick: { fill: "var(--ink-3)", fontSize: 11 } } as const;




function useTrendData(s: LobStats) {
  const assets = assetsSlice.use();
  return useMemo(() => {
    const list = filterExposures(getExposures(), { lob: [s.lob.name] });
    const from = new Date(NOW); from.setMonth(from.getMonth() - 11);
    return trend(list, from.getTime(), NOW, "month").map((p) => ({ label: p.label, New: p.opened, Closed: p.closed, Open: p.backlog }));
  }, [s.lob.name, assets, s.vulns]); // eslint-disable-line react-hooks/exhaustive-deps
}

function dueBadge(d: Date | null | undefined, sev: Severity, days: number) {
  if (d === null) return <span className="badge tone-violet" title="An approved exception holds this vulnerability">Exception</span>;
  if (!d) return <span className="faint">—</span>;
  const late = d.getTime() < Date.now();
  return <span className={late ? "badge tone-crit" : "muted small"} title={`${days}-day SLA for ${sev.toLowerCase()} · due ${fmtDate(d.toISOString())}`}>{late ? `${ago(d.toISOString()).replace(" ago", "")} overdue` : `due ${ago(d.toISOString())}`}</span>;
}

function Multi({ values, brand }: { values: string[]; brand?: boolean }) {
  if (!values.length) return <span className="faint">—</span>;
  return <span className="row" style={{ gap: 4, maxWidth: 160 }} title={values.join(", ")}>{brand && hasBrand(values[0]) && <BrandIcon name={values[0]} size={15} />}<span className="ellipsis small">{values[0]}</span>{values.length > 1 && <span className="faint xs as-nowrap">+{values.length - 1}</span>}</span>;
}

/* ------------------------------------------------------------------ overview */
function Overview({ s, stats, onTab }: { s: LobStats; stats: LobStats[]; onTab: (t: TabKey, extra?: Record<string, string>) => void }) {
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [assetId, setAssetId] = useState<string | null>(null);
  const g = useEntities();
  const assets = assetsSlice.use();
  const lobs = lobsSlice.use();
  const trendData = useTrendData(s);
  const newTotal = trendData.reduce((a, p) => a + p.New, 0), closedTotal = trendData.reduce((a, p) => a + p.Closed, 0);
  const sevData = SEVS.map((sev) => ({ sev, count: s.bySev[sev] }));
  const riskyAssets = useMemo(() => g.records.filter((r) => s.assetIds.has(r.id) && r._class === "UnifiedDevice" && Number(r.openVulnCount ?? 0) > 0)
    .sort((a, b) => Number(b.maxRisk ?? 0) - Number(a.maxRisk ?? 0) || Number(b.criticalVulnCount ?? 0) - Number(a.criticalVulnCount ?? 0)).slice(0, 8), [g, s.assetIds]);
  const srvEdr = liveDataSlice.useSelect((d) => d.hostCounts?.by_lob.find((b) => (b.lob ?? "Unassigned") === s.lob.name) ?? null);
  const edr = useMemo(() => {
    const devs = assets.filter((a) => s.assetIds.has(a.id) && a.class === "UnifiedDevice");
    if (srvEdr && srvEdr.edr != null) {
      // Live: the whole LOB's split from the backend, not the part of it held in the browser.
      const cs = srvEdr.crowdstrike ?? 0, other = Math.max(0, srvEdr.edr - cs);
      const rows: [string, number][] = [];
      if (cs) rows.push(["CrowdStrike", cs]);
      if (other) rows.push(["Other EDR", other]);
      if (srvEdr.no_edr) rows.push(["No EDR", srvEdr.no_edr]);
      return { total: srvEdr.count, rows, missingCrit: devs.filter((a) => !a.edrInstalled && a.criticality >= 4).length };
    }
    const m = new Map<string, number>();
    for (const a of devs) { const k = a.edrInstalled ? a.edrProduct ?? "Other EDR" : "No EDR"; m.set(k, (m.get(k) ?? 0) + 1); }
    return { total: devs.length, rows: [...m.entries()].sort((a, b) => (a[0] === "No EDR" ? 1 : 0) - (b[0] === "No EDR" ? 1 : 0) || b[1] - a[1]), missingCrit: devs.filter((a) => !a.edrInstalled && a.criticality >= 4).length };
  }, [assets, s.assetIds, srvEdr]);
  const rank = stats.slice().sort((a, b) => b.risk - a.risk || b.bySev.Critical - a.bySev.Critical).findIndex((x) => x.lob.id === s.lob.id) + 1;
  const pctResolved = s.vulns.length ? Math.round((s.resolved / s.vulns.length) * 100) : 0;

  return (
    <>
      <div className="lob-ws-cols">
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Highest-risk critical and high</h3><div className="sub">Riskiest first{stats.length > 1 ? ` · line ranked ${rank} of ${stats.length}` : ""}</div></div>
            <button className="btn sm ghost" onClick={() => onTab("risks")} disabled={!s.top.length}>All {s.top.length}</button></div>
          <div className="card-body" style={{ paddingTop: 4 }}>
            {s.top.length ? s.top.slice(0, 6).map((v) => {
              const here = v.assetIds.filter((id) => s.assetIds.has(id)).length;
              return (
                <div key={v.id} className="list-row" onClick={() => setVulnId(v.id)}>
                  <span className="lob-sev-dot lg" style={{ background: SEV_VAR[v.severity] }} title={v.severity} />
                  <div className="grow" style={{ minWidth: 0 }}>
                    <div className="row" style={{ gap: 6 }}><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit sq">KEV</span>}{v.score.prioritized && <span className="badge outline">Prioritized</span>}</div>
                    <div className="muted small ellipsis" title={v.title}>{v.title}</div>
                  </div>
                  <span className="faint xs as-nowrap">{here} asset{here === 1 ? "" : "s"}</span>
                  <span className="as-nowrap">{dueBadge(s.due.get(v.id), v.severity, slaDays(v.severity, s.slaPolicy))}</span>
                  <RiskScore value={v.score.risk} fraction width={36} />
                </div>
              );
            }) : <EmptyState icon="checkCircle" title="No open critical or high vulnerabilities" body="This line of business has no open critical or high findings." />}
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Remediation progress</h3><div className="sub">{s.resolved.toLocaleString()} of {s.vulns.length.toLocaleString()} vulnerabilities resolved</div></div><button className="btn sm ghost" onClick={() => onTab("remediation")}>Details</button></div>
          <div className="card-body col" style={{ gap: 14 }}>
            <div className="lob-progress-stack" role="img" aria-label={`${s.resolved} resolved, ${s.inProgress} in progress, ${s.open.length - s.inProgress} open`}>
              <span style={{ flex: s.resolved, background: "var(--low)" }} title={`Resolved: ${s.resolved}`} />
              <span style={{ flex: s.inProgress, background: "var(--info)" }} title={`In progress: ${s.inProgress}`} />
              <span style={{ flex: s.open.length - s.inProgress, background: "var(--surface-3)" }} title={`Open: ${s.open.length - s.inProgress}`} />
            </div>
            <div className="lob-legend3">
              <span><i style={{ background: "var(--low)" }} />Resolved <b className="mono">{s.resolved}</b></span>
              <span><i style={{ background: "var(--info)" }} />In progress <b className="mono">{s.inProgress}</b></span>
              <span><i style={{ background: "var(--surface-3)" }} />Open <b className="mono">{s.open.length - s.inProgress}</b></span>
              <span className="faint">{pctResolved}% done</span>
            </div>
            <div className="grid g2" style={{ gap: 12 }}>
              <div className="col" style={{ gap: 4 }}><div className="row xs"><span className="muted grow">Within SLA</span><span className="mono strong">{s.sla}%</span></div><Progress value={s.sla} color={s.sla >= 85 ? "var(--low)" : s.sla >= 65 ? "var(--med)" : "var(--crit)"} /></div>
              <div className="col" style={{ gap: 4 }}><div className="row xs"><span className="muted grow">EDR coverage</span><span className="mono strong">{s.edrCoverage}%</span></div><Progress value={s.edrCoverage} color={s.edrCoverage >= 80 ? "var(--low)" : s.edrCoverage >= 50 ? "var(--med)" : "var(--crit)"} /></div>
            </div>
            <div className="row wrap small" style={{ gap: 14 }}>
              <span><b className="mono" style={{ color: s.overdue ? "var(--crit)" : undefined }}>{s.overdue}</b> <span className="muted">past SLA</span></span>
              <span><b className="mono">{s.dueSoon}</b> <span className="muted">due in 7 days</span></span>
              <span><b className="mono">{s.openTickets}</b> <span className="muted">open tickets</span></span>
            </div>
          </div>
        </section>
      </div>

      <div className="grid g2">
        <section className="card">
          <div className="card-head"><div className="grow"><h3>New vs closed, last 12 months</h3><div className="sub">{newTotal.toLocaleString()} new · {closedTotal.toLocaleString()} closed</div></div></div>
          <div className="card-body" style={{ height: 250 }}>
            <ResponsiveContainer>
              <ComposedChart data={trendData} margin={{ top: 8, right: 8, left: -14, bottom: 0 }}>
                <CartesianGrid vertical={false} stroke="var(--line)" />
                <XAxis dataKey="label" {...AX} interval={1} />
                <YAxis allowDecimals={false} {...AX} />
                <Tooltip {...TT} />
                <Legend wrapperStyle={{ fontSize: 12, color: "var(--ink-3)" }} iconSize={9} />
                <Bar dataKey="New" fill="var(--ink-4)" fillOpacity={0.55} radius={[4, 4, 0, 0]} maxBarSize={16} />
                <Bar dataKey="Closed" fill="#16a34a" fillOpacity={0.8} radius={[4, 4, 0, 0]} maxBarSize={16} />
                <Line type="monotone" dataKey="Open" name="Open backlog" stroke="var(--ink-2)" strokeWidth={2} dot={false} />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Open vulnerabilities by severity</h3><div className="sub">SLA: critical {s.slaPolicy.critical}d · high {s.slaPolicy.high}d · medium {s.slaPolicy.medium}d · low {s.slaPolicy.low}d</div></div></div>
          <div className="card-body" style={{ height: 250 }}>
            <ResponsiveContainer>
              <BarChart data={sevData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid vertical={false} stroke="var(--line)" />
                <XAxis dataKey="sev" {...AX} />
                <YAxis allowDecimals={false} {...AX} />
                <Tooltip {...TT} />
                <Bar dataKey="count" name="Open" radius={[6, 6, 0, 0]} maxBarSize={56}>{sevData.map((d) => <Cell key={d.sev} fill={SEV_FILL[d.sev]} />)}</Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>

      <section className="card">
        <div className="card-head"><div className="grow"><h3>Node type × severity</h3><div className="sub">Open vulnerabilities per node type</div></div><button className="btn sm ghost" onClick={() => onTab("assets")}>Assets by node type</button></div>
        <div className="card-body"><HeatTable stats={[s]} lobs={lobs} lockLob={s.lob.id} /></div>
      </section>

      <div className="grid g2">
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Top risky assets</h3><div className="sub">By riskiest open vulnerability</div></div><button className="btn sm ghost" onClick={() => onTab("assets")}>View all</button></div>
          <div className="card-body" style={{ paddingTop: 6 }}>
            {riskyAssets.length ? riskyAssets.map((r) => (
              <div key={r.id} className="list-row" onClick={() => setAssetId(r.id)}>
                <div className="grow" style={{ minWidth: 0 }}>
                  <div className="strong ellipsis" style={{ fontWeight: 500 }} title={r.displayName}>{r.displayName}</div>
                  <div className="muted small ellipsis">{[r.nodeType, r.oem, r.hostType].filter(Boolean).join(" · ")}</div>
                </div>
                <span className="as-nowrap"><VulnCounts open={r.openVulnCount as number} crit={r.criticalVulnCount as number} high={r.highVulnCount as number} /></span>
                <span className="as-nowrap"><EdrPill installed={r.edrInstalled as boolean} product={r.edrProduct as string | undefined} /></span>
                <RiskScore value={Number(r.maxRisk ?? 0)} width={40} />
              </div>
            )) : <EmptyState icon="checkCircle" title="No device has open vulnerabilities" />}
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>EDR coverage</h3><div className="sub">{(s.edrDevices + s.noEdr).toLocaleString()} devices · {s.edrCoverage}% run an EDR agent</div></div><Link className="btn sm ghost" to={`/assets/devices?lob=${encodeURIComponent(s.lob.name)}&edrInstalled=0`}>Devices without EDR</Link></div>
          <div className="card-body col" style={{ gap: 10 }}>
            <Progress value={s.edrCoverage} color={s.edrCoverage >= 80 ? "var(--low)" : s.edrCoverage >= 50 ? "var(--med)" : "var(--crit)"} style={{ height: 10 }} />
            {edr.rows.map(([k, n]) => (
              <div key={k} className="row" style={{ gap: 10 }}>
                <span className="small row" style={{ width: 190, gap: 6, minWidth: 0 }}>{k === "No EDR" ? <EdrPill installed={false} /> : <><BrandIcon name={k} size={16} /><span className="ellipsis" title={k}>{k}</span></>}</span>
                <div className="grow"><Progress value={edr.total ? (n / edr.total) * 100 : 0} color={k === "No EDR" ? "var(--crit)" : "var(--low)"} /></div>
                <span className="mono small" style={{ width: 54, textAlign: "right" }}>{n.toLocaleString()}</span>
              </div>
            ))}
            {!edr.rows.length && <span className="faint small">No devices yet</span>}
            {edr.missingCrit > 0 && <div className="callout warn small" style={{ padding: "8px 12px" }}><Icon name="alert" size={15} style={{ marginTop: 2 }} /><span>{edr.missingCrit} device{edr.missingCrit === 1 ? "" : "s"} with criticality 4 or 5 have no EDR agent.</span></div>}
            <div className="section-label" style={{ marginTop: 4 }}>Node type mix</div>
            <MixBar items={s.nodeTypes} max={5} />
          </div>
        </section>
      </div>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
    </>
  );
}

/* ------------------------------------------------------------------ top risks */
const vulnCsvRow = (s: LobStats, v: ScoredVuln) => ({
  cve: v.cve, title: v.title, severity: v.severity, cvss: v.cvss, risk_100: riskPct(v.score.risk), prioritized: v.score.prioritized ? "yes" : "no", kev: v.kev ? "yes" : "no",
  status: STATUS_LABEL[v.status], assignee: v.assignee ?? "", assets_here: v.assetIds.filter((id) => s.assetIds.has(id)).length,
  sla_due: v.status === "resolved" ? "" : s.due.get(v.id)?.toISOString().slice(0, 10) ?? "exception", first_seen: v.firstSeen.slice(0, 10),
});

function TopRisksTab({ s, initialFocus }: { s: LobStats; initialFocus: "both" | "Critical" | "High" }) {
  const toast = useToast();
  const assets = assetsSlice.use();
  const byId = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);
  const [focus, setFocus] = useState<"both" | "Critical" | "High">(initialFocus);
  const [hq, setHq] = useState("");
  const [more, setMore] = useState<string[]>([]);
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [sel, setSel] = useState<string[]>([]);
  const [ticket, setTicket] = useState(false);
  // Open critical and high vulnerabilities on this line's assets, with the OEMs and node types they hit here.
  const hot = useMemo(() => s.top.map((v) => {
    const here = v.assetIds.filter((id) => s.assetIds.has(id)).map((id) => byId.get(id)!).filter(Boolean);
    return { v, here: here.length, oems: [...new Set(here.map((a) => a.oem).filter(Boolean) as string[])], nts: [...new Set(here.map((a) => a.nodeType).filter(Boolean) as string[])] };
  }), [s, byId]);
  const now = Date.now();
  const rows = hot.filter((h) => (focus === "both" || h.v.severity === focus)
    && (!hq || `${h.v.cve} ${h.v.title} ${h.oems.join(" ")} ${h.nts.join(" ")}`.toLowerCase().includes(hq.toLowerCase()))
    && more.every((m) => (m === "kev" ? h.v.kev : m === "prioritized" ? h.v.score.prioritized : m === "overdue" ? (s.due.get(h.v.id)?.getTime() ?? Infinity) < now : m === "unassigned" ? !h.v.assignee : true)));
  type Hot = (typeof hot)[number];
  const cols: Column<Hot>[] = [
    { key: "cve", header: "Vulnerability", sort: (h) => h.v.cve, render: (h) => <div style={{ maxWidth: 300 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{h.v.cve}</span>{h.v.kev && <span className="badge tone-crit sq">KEV</span>}{h.v.score.prioritized && <span className="badge outline">Prioritized</span>}</div><div className="muted small ellipsis" title={h.v.title}>{h.v.title}</div></div> },
    { key: "sev", header: "Severity", sort: (h) => (h.v.severity === "Critical" ? 2 : 1), render: (h) => <SeverityBadge severity={h.v.severity} /> },
    { key: "risk", header: "Risk /100", sort: (h) => h.v.score.risk, render: (h) => <RiskScore value={h.v.score.risk} fraction width={36} /> },
    { key: "assets", header: "Assets here", align: "right", sort: (h) => h.here, render: (h) => <span className="mono small">{h.here}</span> },
    { key: "oem", header: "OEM", sort: (h) => h.oems[0] ?? "", render: (h) => <Multi values={h.oems} brand /> },
    { key: "nt", header: "Node type", sort: (h) => h.nts[0] ?? "", render: (h) => <Multi values={h.nts} /> },
    { key: "status", header: "Status", sort: (h) => h.v.status, render: (h) => <span className={`badge tone-${h.v.status === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[h.v.status]}</span> },
    { key: "owner", header: "Owner", sort: (h) => personName(h.v.assignee ?? s.lob.owner), render: (h) => { const who = h.v.assignee ?? s.lob.owner; return who ? <span className="row" style={{ gap: 6, maxWidth: 160 }}><Avatar name={personName(who)} size="sm" /><span className={`ellipsis small${h.v.assignee ? "" : " muted"}`} title={h.v.assignee ? personName(h.v.assignee) : `${personName(who)} (line owner)`}>{personName(who)}</span></span> : <span className="faint small">Unassigned</span>; } },
    { key: "due", header: "SLA", sort: (h) => s.due.get(h.v.id)?.getTime() ?? Infinity, render: (h) => dueBadge(s.due.get(h.v.id), h.v.severity, slaDays(h.v.severity, s.slaPolicy)) },
  ];
  const exportNow = async () => {
    const list = rows.map((h) => ({ ...vulnCsvRow(s, h.v), oems_here: h.oems.join("; "), node_types_here: h.nts.join("; ") }));
    const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-top-risks`, list), list.length, "vulnerabilities");
    toast(msg, icon);
  };
  return (
    <>
      <div className="as-tblcard">
        <DataTable rows={rows} columns={cols} rowKey={(h) => h.v.id} onRowClick={(h) => setVulnId(h.v.id)} selectable selected={sel} onSelectedChange={setSel} pageSize={25} initialSort={{ key: "risk", dir: "desc" }}
          toolbar={<>
            <Seg size="sm" value={focus} onChange={setFocus} options={[
              { value: "both", label: `Both ${hot.length}` }, { value: "Critical", label: `Critical ${s.bySev.Critical}` }, { value: "High", label: `High ${s.bySev.High}` },
            ]} />
            <SearchInput value={hq} onChange={setHq} placeholder="CVE, title, OEM, node type" />
            <FilterChip label="More" options={[{ value: "prioritized", label: "Prioritized" }, { value: "kev", label: "KEV listed" }, { value: "overdue", label: "Past SLA" }, { value: "unassigned", label: "No assignee" }]} selected={more} onChange={setMore} />
            <span className="spacer" />
            {sel.length > 0 && <button className="btn sm primary" onClick={() => setTicket(true)}><Icon name="ticket" size={14} /> Create ticket ({sel.length})</button>}
            <button className="btn sm" onClick={() => void exportNow()} disabled={!rows.length}><Icon name="download" size={14} /> Export CSV</button>
          </>}
          empty={<EmptyState icon="checkCircle" title={hot.length ? "Nothing matches" : "No open critical or high vulnerabilities"} body={hot.length ? "Change the severity, the filters or the search." : "This line of business has no open critical or high findings."} />} />
      </div>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <CreateTicketModal open={ticket} onClose={() => { setTicket(false); setSel([]); }} vulnIds={sel} assetIds={[...new Set(s.vulns.filter((v) => sel.includes(v.id)).flatMap((v) => v.assetIds.filter((id) => s.assetIds.has(id))))]} defaultTitle={`${s.lob.name}: remediate ${sel.length} critical and high vulnerabilities`} />
    </>
  );
}

/* ------------------------------------------------------------------ vulnerabilities */
function VulnsTab({ s, initialMore }: { s: LobStats; initialMore: string[] }) {
  const toast = useToast();
  const [q, setQ] = useState("");
  const [sev, setSev] = useState<string[]>([]);
  const [status, setStatus] = useState<string[]>(["open", "in_progress"]);
  const [extra, setExtra] = useState<string[]>(initialMore.filter((x) => ["kev", "prioritized", "overdue"].includes(x)));
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [sel, setSel] = useState<string[]>([]);
  const [ticket, setTicket] = useState(false);
  const now = Date.now();
  const late = (v: ScoredVuln) => v.status !== "resolved" && (s.due.get(v.id)?.getTime() ?? Infinity) < now;
  const rows = s.vulns.filter((v) =>
    (!q || `${v.cve} ${v.title} ${v.product}`.toLowerCase().includes(q.toLowerCase())) && (!sev.length || sev.includes(v.severity)) && (!status.length || status.includes(v.status)) &&
    extra.every((e) => (e === "kev" ? v.kev : e === "overdue" ? late(v) : e === "prioritized" ? v.score.prioritized : true)));
  const cols: Column<ScoredVuln>[] = [
    { key: "cve", header: "Vulnerability", sort: (v) => v.cve, render: (v) => <div style={{ maxWidth: 380 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit sq">KEV</span>}{v.score.prioritized && v.status !== "resolved" && <span className="badge outline">Prioritized</span>}</div><div className="muted small ellipsis" title={v.title}>{v.title}</div></div> },
    { key: "sev", header: "Severity", sort: (v) => ({ Critical: 4, High: 3, Medium: 2, Low: 1 })[v.severity], render: (v) => <SeverityBadge severity={v.severity} /> },
    { key: "cvss", header: "CVSS", sort: (v) => v.cvss, render: (v) => <CvssPill score={v.cvss} /> },
    { key: "risk", header: "Risk /100", sort: (v) => v.score.risk, render: (v) => <RiskScore value={v.score.risk} fraction width={40} /> },
    { key: "assets", header: "Assets here", align: "right", sort: (v) => v.assetIds.filter((id) => s.assetIds.has(id)).length, render: (v) => <span className="mono small">{v.assetIds.filter((id) => s.assetIds.has(id)).length}</span> },
    { key: "status", header: "Status", sort: (v) => v.status, render: (v) => <span className={`badge tone-${v.status === "resolved" ? "low" : v.status === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[v.status]}</span> },
    { key: "due", header: "SLA due", sort: (v) => (v.status === "resolved" ? Infinity : s.due.get(v.id)?.getTime() ?? Infinity), render: (v) => (v.status === "resolved" ? <span className="faint">—</span> : dueBadge(s.due.get(v.id), v.severity, slaDays(v.severity, s.slaPolicy))) },
    { key: "seen", header: "First seen", sort: (v) => v.firstSeen, render: (v) => <span className="muted as-nowrap">{fmtDate(v.firstSeen)}</span> },
  ];
  const csvRows = () => rows.map((v) => vulnCsvRow(s, v));
  return (
    <>
      <div className="as-tblcard"><DataTable rows={rows} columns={cols} rowKey={(v) => v.id} onRowClick={(v) => setVulnId(v.id)} selectable selected={sel} onSelectedChange={setSel} pageSize={25} initialSort={{ key: "risk", dir: "desc" }}
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="Search CVE, title or product" />
          <FilterChip label="Severity" options={SEVS} selected={sev} onChange={setSev} />
          <FilterChip label="Status" options={[{ value: "open", label: "Open" }, { value: "in_progress", label: "In progress" }, { value: "resolved", label: "Resolved" }]} selected={status} onChange={setStatus} />
          <FilterChip label="More" options={[{ value: "kev", label: "KEV listed" }, { value: "prioritized", label: "Prioritized" }, { value: "overdue", label: "Past SLA" }]} selected={extra} onChange={setExtra} />
          <span className="spacer" />
          {sel.length > 0 && <button className="btn sm primary" onClick={() => setTicket(true)}><Icon name="ticket" size={14} /> Create ticket ({sel.length})</button>}
          <button className="btn sm" disabled={!rows.length} onClick={async () => { const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-vulnerabilities`, csvRows()), rows.length, "vulnerabilities"); toast(msg, icon); }}><Icon name="download" size={14} /> Export CSV</button>
          <button className="btn sm ghost" disabled={!rows.length} onClick={async () => { const ok = await copyText(toCsv(csvRows())); toast(ok ? `Copied ${rows.length} vulnerabilities as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy</button>
        </>}
        empty={<EmptyState icon="bug" title={s.vulns.length ? "No vulnerabilities match" : "No vulnerabilities on this line of business"} body={s.vulns.length ? "Clear a filter or the search." : "Upload a scan, or move assets here, to see their vulnerabilities."} />} /></div>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <CreateTicketModal open={ticket} onClose={() => { setTicket(false); setSel([]); }} vulnIds={sel} assetIds={[...new Set(s.vulns.filter((v) => sel.includes(v.id)).flatMap((v) => v.assetIds.filter((id) => s.assetIds.has(id))))]} defaultTitle={`${s.lob.name}: remediate ${sel.length} vulnerabilities`} />
    </>
  );
}


function AssetsTab({ s }: { s: LobStats }) {
  const [refresh, setRefresh] = useState(0);
  const [pickNt, setPickNt] = useState<{ value: string; seq: number } | null>(null);
  return (
    <>
      <FieldValuesPanel lobId={s.lob.id} lobName={s.lob.name} onChanged={() => setRefresh((n) => n + 1)} onPickNodeType={(v) => setPickNt((p) => ({ value: v, seq: (p?.seq ?? 0) + 1 }))} />
      <LiveAssets lob={s.lob.name} title="Every asset in this line of business" refreshKey={refresh} nodeType={pickNt} />
    </>
  );
}

/* ------------------------------------------------------------------ remediation & SLA */
function RemediationTab({ s, onTicket, onEmail }: { s: LobStats; onTicket: () => void; onEmail: () => void }) {
  const toast = useToast();
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [sel, setSel] = useState<string[]>([]);
  const [ticket, setTicket] = useState(false);
  const [backend, setBackend] = useState<{ state: "idle" | "loading" | "ok" | "error"; data?: liveApi.CisoOverview; error?: string }>({ state: "idle" });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let off = false;
    setBackend((b) => ({ ...b, state: "loading" }));
    liveApi.dashboard.ciso("node_type", s.lob.name).then((data) => { if (!off) setBackend({ state: "ok", data }); }, (e) => { if (!off) setBackend({ state: "error", error: e instanceof Error ? e.message : String(e) }); });
    return () => { off = true; };
  }, [s.lob.name, tick]);

  const now = Date.now();
  const hist = useMemo(() => filterExposures(getExposures(), { lob: [s.lob.name] }), [s.lob.name, s.vulns]); // eslint-disable-line react-hooks/exhaustive-deps
  const closed30 = closedBetween(hist, now - 30 * DAY, now).length;
  const mttrDays = mttr(hist, now - 90 * DAY, now);
  const perSev = SEVS.map((sev) => {
    const all = s.vulns.filter((v) => v.severity === sev);
    const open = all.filter((v) => v.status !== "resolved");
    let breached = 0, soon = 0, exc = 0;
    for (const v of open) { const d = s.due.get(v.id); if (d === null) exc++; else if (d) { if (d.getTime() < now) breached++; else if (d.getTime() < now + 7 * DAY) soon++; } }
    return { sev, days: slaDays(sev, s.slaPolicy), total: all.length, open: open.length, resolved: all.length - open.length, breached, soon, exc, within: open.length ? Math.round(((open.length - breached) / open.length) * 100) : 100 };
  });
  const breaches = s.open.filter((v) => (s.due.get(v.id)?.getTime() ?? Infinity) < now);
  const cols: Column<ScoredVuln>[] = [
    { key: "cve", header: "Vulnerability", sort: (v) => v.cve, render: (v) => <div style={{ maxWidth: 340 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit sq">KEV</span>}</div><div className="muted small ellipsis" title={v.title}>{v.title}</div></div> },
    { key: "sev", header: "Severity", sort: (v) => ({ Critical: 4, High: 3, Medium: 2, Low: 1 })[v.severity], render: (v) => <SeverityBadge severity={v.severity} /> },
    { key: "risk", header: "Risk /100", sort: (v) => v.score.risk, render: (v) => <RiskScore value={v.score.risk} fraction width={36} /> },
    { key: "late", header: "Overdue by", sort: (v) => now - (s.due.get(v.id)?.getTime() ?? now), render: (v) => { const d = s.due.get(v.id)!; return <span className="badge tone-crit as-nowrap">{Math.max(1, Math.round((now - d.getTime()) / DAY))} days</span>; } },
    { key: "status", header: "Status", sort: (v) => v.status, render: (v) => <span className={`badge tone-${v.status === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[v.status]}</span> },
    { key: "who", header: "Assignee", sort: (v) => v.assignee ?? "", render: (v) => (v.assignee ? <span className="small ellipsis">{personName(v.assignee)}</span> : <span className="faint small">Unassigned</span>) },
  ];
  const b = backend.data;
  return (
    <>
      <div className="as-kpis">
        <Kpi value={`${s.sla}%`} label="Within SLA" meta={`${s.open.length.toLocaleString()} open`} tone={s.sla >= 85 ? "low" : s.sla >= 65 ? "med" : "crit"} />
        <Kpi value={<span style={{ color: s.overdue ? "var(--crit)" : undefined }}>{s.overdue}</span>} label="SLA breaches" meta={`${s.kev ? `${breaches.filter((v) => v.kev).length} on KEV` : "None on KEV"}`} />
        <Kpi value={s.dueSoon} label="Due in 7 days" />
        <Kpi value={s.inProgress} label="In progress" meta={`${s.openTickets} open tickets`} />
        <Kpi value={closed30} label="Closed, last 30 days" meta="Exposures fixed" />
        <Kpi value={mttrDays ? `${Math.round(mttrDays)}d` : "—"} label="Mean time to remediate" meta="Closed in the last 90 days" />
      </div>

      <div className="lob-ws-cols">
        <section className="card">
          <div className="card-head"><div className="grow"><h3>SLA by severity</h3><div className="sub">{s.slaPolicy.source === "override" ? `Override for ${s.lob.name}${s.slaPolicy.note ? `: ${s.slaPolicy.note}` : ""}` : s.slaPolicy.source === "backend" ? "Due dates come from the backend's remediation policy" : "Global SLA policy"}</div></div><Link className="btn sm ghost" to="/configure/sla"><Icon name="clock" size={14} /> SLA settings</Link></div>
          <div className="card-body">
            <div className="tbl-wrap">
              <table className="tbl lob-sla-tbl">
                <thead><tr><th>Severity</th><th className="num">SLA</th><th className="num">Open</th><th className="num">Breached</th><th className="num">Due ≤ 7d</th><th>Within SLA</th><th>Resolved</th></tr></thead>
                <tbody>
                  {perSev.map((r) => (
                    <tr key={r.sev}>
                      <td><SeverityBadge severity={r.sev} /></td>
                      <td className="num mono">{r.days}d</td>
                      <td className="num mono">{r.open}</td>
                      <td className="num mono" style={{ color: r.breached ? "var(--crit)" : "var(--ink-4)" }}>{r.breached}</td>
                      <td className="num mono">{r.soon}{r.exc ? <span className="faint xs" title="Held by an approved exception"> · {r.exc} exc.</span> : null}</td>
                      <td><div className="row" style={{ gap: 8, minWidth: 110 }}><div className="grow"><Progress value={r.within} color={r.within >= 85 ? "var(--low)" : r.within >= 65 ? "var(--med)" : "var(--crit)"} /></div><span className="mono xs" style={{ width: 34, textAlign: "right" }}>{r.within}%</span></div></td>
                      <td><div className="row" style={{ gap: 8, minWidth: 110 }}><div className="grow"><Progress value={r.total ? (r.resolved / r.total) * 100 : 0} color="var(--info)" /></div><span className="mono xs as-nowrap" style={{ width: 54, textAlign: "right" }}>{r.resolved}/{r.total}</span></div></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Backend view</h3><div className="sub">{"This line's numbers as the remediation dashboard counts them"}</div></div><LiveBadge /></div>
          <div className="card-body">
            {backend.state === "loading" || backend.state === "idle" ? <div className="col" style={{ gap: 10 }}>{[0, 1, 2, 3].map((i) => <div key={i} className="lob-skel-line" />)}</div>
              : backend.state === "error" ? <EmptyState icon="alert" title="Could not load the dashboard numbers" body={backend.error} action={<button className="btn sm" onClick={() => setTick((t) => t + 1)}>Retry</button>} />
              : b && (
                <div className="col" style={{ gap: 12 }}>
                  <div className="lob-facts">
                    <div><b className="mono">{b.open_total.toLocaleString()}</b><span>Open findings</span></div>
                    <div><b className="mono" style={{ color: b.overdue ? "var(--crit)" : undefined }}>{b.overdue.toLocaleString()}</b><span>Past due</span></div>
                    <div><b className="mono">{b.due_soon.toLocaleString()}</b><span>Due soon</span></div>
                    <div><b className="mono">{b.exceptions.toLocaleString()}</b><span>Under exception</span></div>
                    <div><b className="mono">{b.closed_this_month.toLocaleString()}</b><span>Closed this month</span></div>
                    <div><b className="mono">{b.mean_days_to_close != null ? `${Math.round(b.mean_days_to_close)}d` : "—"}</b><span>Mean days to close</span></div>
                  </div>
                  {b.breakdown.length > 0 && (
                    <div className="tbl-wrap">
                      <table className="tbl lob-sla-tbl">
                        <thead><tr><th>Node type</th><th className="num">Open</th><th className="num">Critical</th><th className="num">High</th><th className="num">Past due</th></tr></thead>
                        <tbody>{b.breakdown.slice(0, 8).map((r) => <tr key={r.key}><td className="ellipsis" style={{ maxWidth: 180 }} title={r.key}>{r.key || "Unknown"}</td><td className="num mono">{r.open}</td><td className="num mono" style={{ color: r.critical ? "var(--crit)" : "var(--ink-4)" }}>{r.critical}</td><td className="num mono" style={{ color: r.high ? "var(--high)" : "var(--ink-4)" }}>{r.high}</td><td className="num mono">{r.overdue}</td></tr>)}</tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
          </div>
        </section>
      </div>

      <div className="as-tblcard">
        <DataTable rows={breaches} columns={cols} rowKey={(v) => v.id} onRowClick={(v) => setVulnId(v.id)} selectable selected={sel} onSelectedChange={setSel} pageSize={15} initialSort={{ key: "late", dir: "desc" }}
          toolbar={<>
            <div className="col" style={{ gap: 2, marginRight: 8 }}><span className="strong" style={{ fontSize: 15 }}>SLA breaches</span><span className="muted xs">Open vulnerabilities past their due date, longest overdue first</span></div>
            <span className="spacer" />
            {sel.length > 0 ? <button className="btn sm primary" onClick={() => setTicket(true)}><Icon name="ticket" size={14} /> Create ticket ({sel.length})</button> : <button className="btn sm" onClick={onTicket}><Icon name="ticket" size={14} /> Create ticket</button>}
            <button className="btn sm" onClick={onEmail}><Icon name="mail" size={14} /> Escalate by email</button>
            <button className="btn sm" disabled={!breaches.length} onClick={async () => { const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-sla-breaches`, breaches.map((v) => vulnCsvRow(s, v))), breaches.length, "SLA breaches"); toast(msg, icon); }}><Icon name="download" size={14} /> Export CSV</button>
          </>}
          empty={<EmptyState icon="checkCircle" title="No SLA breaches" body={s.open.length ? "Every open vulnerability is inside its SLA or held by an exception." : "Nothing is open on this line of business."} />} />
      </div>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <CreateTicketModal open={ticket} onClose={() => { setTicket(false); setSel([]); }} vulnIds={sel} assetIds={[...new Set(s.vulns.filter((v) => sel.includes(v.id)).flatMap((v) => v.assetIds.filter((id) => s.assetIds.has(id))))]} defaultTitle={`${s.lob.name}: ${sel.length} SLA breach${sel.length === 1 ? "" : "es"}`} />
    </>
  );
}

/* ------------------------------------------------------------------ tickets */
function TicketsTab({ s, onCreate, canCreate }: { s: LobStats; onCreate: () => void; canCreate: boolean }) {
  const all = ticketsSlice.use();
  const nav = useNavigate();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [st, setSt] = useState<string[]>([]);
  const vulnIds = useMemo(() => new Set(s.vulns.map((v) => v.id)), [s.vulns]);
  const tickets = useMemo(() => all.filter((t) => t.lob === s.lob.name || t.assetIds.some((id) => s.assetIds.has(id)) || t.vulnIds.some((id) => vulnIds.has(id))), [all, s.lob.name, s.assetIds, vulnIds]);
  const statuses = Object.keys(TICKET_TONE);
  const rows = tickets.filter((t) => (!st.length || st.includes(t.status)) && (!q || `${t.id} ${t.title} ${t.assignee ?? ""} ${t.organization ?? ""} ${t.externalRef ?? ""}`.toLowerCase().includes(q.toLowerCase())));
  const now = Date.now();
  const cols: Column<Ticket>[] = [
    { key: "id", header: "Ticket", sort: (t) => t.id, render: (t) => <div style={{ maxWidth: 380 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{t.id}</span>{t.externalRef && <span className="tag mono" title={t.externalSystem ?? "External ticket"}>{t.externalRef}</span>}{t.lob !== s.lob.name && <span className="badge outline" title={`Filed under ${t.lob}; covers assets here`}>{t.lob}</span>}</div><div className="muted small ellipsis" title={t.title}>{t.title}</div></div> },
    { key: "status", header: "Status", sort: (t) => statuses.indexOf(t.status), render: (t) => <TicketStatusBadge status={t.status} /> },
    { key: "prio", header: "Priority", sort: (t) => ({ Highest: 4, High: 3, Medium: 2, Low: 1 })[t.priority], render: (t) => <Priority value={t.priority} /> },
    { key: "who", header: "Assignee", sort: (t) => t.assignee ?? t.organization ?? "", render: (t) => (t.assignee ? <span className="row" style={{ gap: 6, maxWidth: 170 }}><Avatar name={personName(t.assignee)} size="sm" /><span className="ellipsis small">{personName(t.assignee)}</span></span> : t.organization ? <span className="small ellipsis">{t.organization}</span> : <span className="faint small">Unassigned</span>) },
    { key: "vulns", header: "Vulns", align: "right", sort: (t) => t.vulnIds.length, render: (t) => <span className="mono small">{t.vulnIds.length}</span> },
    { key: "due", header: "Due", sort: (t) => t.dueDate ?? "9", render: (t) => (t.dueDate ? <span className={t.status !== "Done" && new Date(t.dueDate).getTime() < now ? "badge tone-crit as-nowrap" : "muted small as-nowrap"}>{fmtDate(t.dueDate)}</span> : <span className="faint">—</span>) },
    { key: "updated", header: "Updated", sort: (t) => t.updatedAt, render: (t) => <span className="muted small as-nowrap">{ago(t.updatedAt)}</span> },
  ];
  const counts = statuses.map((x) => ({ value: x, label: x, count: tickets.filter((t) => t.status === x).length }));
  return (
    <div className="as-tblcard">
      <DataTable rows={rows} columns={cols} rowKey={(t) => t.id} onRowClick={(t) => nav(`/remediation/tickets/${encodeURIComponent(t.id)}`)} pageSize={20} initialSort={{ key: "updated", dir: "desc" }}
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="Search ticket, title, assignee" />
          <FilterChip label="Status" options={counts} selected={st} onChange={setSt} />
          <span className="spacer" />
          <Link to="/remediation/tickets" className="btn sm ghost"><Icon name="ticket" size={14} /> All tickets</Link>
          <button className="btn sm" disabled={!rows.length} onClick={async () => { const list = rows.map((t) => ({ ticket: t.id, title: t.title, status: t.status, priority: t.priority, assignee: t.assignee ?? "", organization: t.organization ?? "", line_of_business: t.lob, vulnerabilities: t.vulnIds.length, assets: t.assetIds.length, due: t.dueDate?.slice(0, 10) ?? "", external: t.externalRef ?? "", updated: t.updatedAt.slice(0, 10) })); const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-tickets`, list), list.length, "tickets"); toast(msg, icon); }}><Icon name="download" size={14} /> Export CSV</button>
          <button className="btn sm primary" onClick={onCreate} disabled={!canCreate} title={canCreate ? undefined : "No open critical, high or prioritized vulnerabilities to put on a ticket"}><Icon name="plus" size={14} /> Create ticket</button>
        </>}
        empty={<EmptyState icon="ticket" title={tickets.length ? "No tickets match" : "No tickets for this line of business yet"} body={tickets.length ? "Clear the status filter or the search." : "Create one from the riskiest open vulnerabilities, or from a selection on the Top risks tab."} />} />
    </div>
  );
}

/* ------------------------------------------------------------------ contacts */
function ContactsTab({ s, onEmail, onOwner }: { s: LobStats; onEmail: () => void; onOwner: () => void }) {
  const contacts = contactsSlice.use().filter((c) => c.lobs.includes(s.lob.name));
  const types = contactTypesSlice.use();
  const toast = useToast();
  const owner = s.lob.owner;
  return (
    <>
      <section className="card lob-owner-card">
        <div className="card-body row wrap" style={{ gap: 14 }}>
          {owner ? <Avatar name={personName(owner)} /> : <span className="lob-owner-empty"><Icon name="user" size={18} /></span>}
          <div className="grow col" style={{ minWidth: 0, gap: 2 }}>
            <span className="section-label">Owner</span>
            {owner ? <><span className="strong">{personName(owner)}</span><span className="muted small ellipsis">{owner} · accountable for remediation and SLA on {s.lob.name}</span></> : <span className="muted">No owner yet. Assign one so breaches and tickets have someone to go to.</span>}
          </div>
          {owner && <button className="btn sm ghost" onClick={async () => { const ok = await copyText(owner); toast(ok ? "Owner email copied" : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy email</button>}
          <button className="btn sm" onClick={onOwner}><Icon name="user" size={14} /> {owner ? "Change owner" : "Assign owner"}</button>
        </div>
      </section>
      <section className="card">
        <div className="card-head"><div className="grow"><h3>Contacts for {s.lob.name}</h3><div className="sub">Notified and escalated for this line</div></div>
          <button className="btn sm" onClick={onEmail} disabled={!contacts.length && !owner}><Icon name="mail" size={14} /> Email contacts</button>
          <Link to="/configure/contacts" className="btn sm"><Icon name="external" size={14} /> Manage contacts</Link></div>
        <div className="card-body">
          {contacts.length ? (
            <div className="tbl-wrap">
              <table className="tbl">
                <thead><tr><th>Name</th><th>Email</th><th>Organization</th><th>Type</th><th>Role</th><th>Primary</th></tr></thead>
                <tbody>{contacts.map((c) => {
                  const t = types.find((x) => x.id === c.typeId);
                  return (
                    <tr key={c.id}>
                      <td><span className="row" style={{ gap: 8 }}><Avatar name={c.name} size="sm" /><span className="strong" style={{ fontWeight: 500 }}>{c.name}</span></span></td>
                      <td className="muted"><span className="ellipsis" style={{ display: "inline-block", maxWidth: 260 }} title={c.email}>{c.email}{c.phone ? ` · ${c.phone}` : ""}</span></td>
                      <td>{hasBrand(c.organization) ? <span className="row" style={{ gap: 6 }}><BrandIcon name={c.organization} size={15} />{c.organization}</span> : c.organization}</td>
                      <td>{t ? <span className="badge lob-type" style={{ ["--t" as string]: t.color }}>{t.name}</span> : <span className="faint">—</span>}</td>
                      <td className="muted">{c.role}</td>
                      <td>{c.isPrimary ? <span className="badge tone-low">Primary</span> : <span className="faint">—</span>}</td>
                    </tr>
                  );
                })}</tbody>
              </table>
            </div>
          ) : <EmptyState icon="users" title="No contacts cover this line of business" body="Add an OEM, MSP, owner or escalation contact and tag it with this line of business." action={<Link to="/configure/contacts" className="btn primary sm">Add a contact</Link>} />}
        </div>
      </section>
    </>
  );
}

/* ------------------------------------------------------------------ imports */
function ImportsTab({ s, view, onView, onMap, initialUpload }: { s: LobStats; view: ImportView; onView: (v: ImportView) => void; onMap: (id: string) => void; initialUpload?: string }) {
  const v: ImportView = view === "scans" ? "uploads" : view;
  return (
    <>
      <div className="row wrap" style={{ gap: 10 }}>
        <Seg size="sm" value={v} onChange={onView} options={[{ value: "uploads", label: "Uploads" }, { value: "mapping", label: "Inventory mapping" }]} />
        <span className="muted small grow">{v === "uploads" ? "Scan results and asset inventories for this line of business" : "Which column of the inventory file each template field takes"}</span>
        <Link to="/vulnerabilities/imports" className="btn sm ghost"><Icon name="upload" size={14} /> All scan imports</Link>
      </div>
      {v === "uploads" && (<LiveLobUploads lobId={s.lob.id} lobName={s.lob.name} onMap={onMap} />)}
      {v === "mapping" && (<LiveLobMapping key={initialUpload ?? ""} lobId={s.lob.id} lobName={s.lob.name} initialId={initialUpload} />)}
    </>
  );
}



