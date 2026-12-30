/**
 * Integrations: ticketing (Jira, ServiceNow) and SIEM delivery (Splunk HEC, webhook) as the server runs them.
 * Remote: GET /integrations/status, GET /integrations/runs, GET /settings + PUT /settings for the connection fields,
 * POST /connectors/test/{jira|servicenow|siem_splunk|siem_webhook}, POST /siem/push, tickets via actions, and the
 * Vulnerability Management hand-over read-only from GET /vm/push (pushing itself lives on Exposures).
 *
 */
import { useMemo, useState } from "react";
import { useSearchParams, useNavigate } from "react-router-dom";
import { PageHeader, Tabs, DataTable, Modal, Field, Toggle, FilterChip, ConfirmDialog, SearchInput, Spinner, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { personName } from "../../data/core";
import { logEa, SEV_RANK, isOpen, type EaTicket, type EaSev } from "../../data/easm";
import { easmFetch } from "../../live/easm";
import { EaFrame } from "./frame";
import { useEa } from "./store";
import { Sev, ESelect, CopyMenu, cap, fmtN, openFinding, openEntity } from "./common";
import { createTickets, syncTickets } from "./actions";
import { OpsStats, Ago, FilterChips, SECRET_MASK, srvIso, useSrv, saveServerSettings } from "./opsKit";

type Tab = "connectors" | "tickets" | "activity" | "vm";
const TABS: Tab[] = ["connectors", "tickets", "activity", "vm"];
interface SrvRun { id: number; job: string; at: string; ok: number | boolean; detail: string }
interface SrvStatus {
  ticketing: { systems: string[]; auto: boolean; auto_system?: string; auto_min_severity?: string; open: number };
  siem: { destinations: string[]; every_minutes: number };
  export: { enabled: boolean; every_hours: number; format: string };
  report: { enabled: boolean; every_hours: number; channels: string[] };
  last_runs: Record<string, SrvRun>;
}
interface VmPush { config: { enabled?: boolean; auto?: boolean; min_severity?: string; include_accepted?: boolean; default_lob?: string; last?: { at?: string; trigger?: string; hosts?: number; findings?: number; unmatched?: number; imports?: number; failed?: number; scan_id?: number } | null }; lobs: { id: string; name: string }[]; job?: { status: string; label?: string; progress?: { stage?: string; done?: number; total?: number } } | null }
const JOB_LABEL: Record<string, string> = { siem: "SIEM push", export: "Inventory export", report: "Summary report", auto_ticket: "Automatic tickets", ticket_sync: "Ticket sync" };

export function IntegrationsPage() {
  const [sp, setSp] = useSearchParams();
  const tab: Tab = TABS.find((t) => t === sp.get("tab")) ?? "connectors";
  const ea = useEa();
  const st = useSrv<SrvStatus>("/integrations/status", { poll: 60000 });
  const vm = useSrv<VmPush>("/vm/push");
  const go = (t: Tab) => setSp(t === "connectors" ? {} : { tab: t });
  const openTickets = ea.tickets.filter((t) => t.status !== "Closed" && t.status !== "Resolved").length;
  const failing = Object.values(st.data?.last_runs ?? {}).filter((r) => !r.ok).length;
  const ticketSystems = st.data?.ticketing.systems ?? [];
  const siem = st.data?.siem.destinations ?? [];
  const last = vm.data?.config.last;
  return (
    <EaFrame wide>
      <PageHeader title="Integrations" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Integrations" }]} />
      <OpsStats items={[
        { key: "tk", label: "Ticketing", value: ticketSystems.length ? ticketSystems.map((s) => (s === "jira" ? "Jira" : "ServiceNow")).join(", ") : "Off", sub: st.data?.ticketing.auto ? `automatic from ${st.data.ticketing.auto_min_severity ?? "high"}` : "tickets on request", tone: ticketSystems.length ? "good" : undefined, icon: "ticket", active: tab === "connectors", onClick: () => go("connectors") },
        { key: "open", label: "Open tickets", value: fmtN(openTickets), sub: `${fmtN(ea.tickets.length)} in total`, icon: "list", active: tab === "tickets", onClick: () => go("tickets") },
        { key: "siem", label: "SIEM delivery", value: siem.length ? siem.map((s) => (s === "splunk" ? "Splunk" : "Webhook")).join(", ") : "Off", sub: st.data?.siem.every_minutes ? `every ${st.data.siem.every_minutes} min` : "not scheduled", tone: siem.length ? "good" : undefined, icon: "database" },
        { key: "fail", label: "Failing jobs", value: failing, sub: "last run of each job", tone: failing ? "crit" : "good", icon: "alert", active: tab === "activity", onClick: () => go("activity") },
        { key: "vm", label: "Sent to Vulnerability Management", value: last?.findings != null ? fmtN(last.findings) : "—", sub: last?.at ? <Ago at={srvIso(last.at)} prefix="last push " /> : "no push yet", icon: "bug", active: tab === "vm", onClick: () => go("vm") },
      ]} />
      <Tabs value={tab} onChange={go} tabs={[
        { value: "connectors", label: "Connectors" },
        { value: "tickets", label: "Tickets", count: openTickets },
        { value: "activity", label: "Sync history" },
        { value: "vm", label: "Vulnerability Management" },
      ]} />
      {tab === "connectors" && (<ServerConnectors status={st.data} statusError={st.error} reload={st.reload} />)}
      {tab === "tickets" && <Tickets systems={ticketSystems} />}
      {tab === "activity" && <Activity />}
      {tab === "vm" && <VmHandover data={vm.data} error={vm.error} loading={vm.loading} />}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- connectors (server) */
type FieldDef = { k: string; label: string; hint?: string; secret?: boolean; kind?: "bool" | "select"; options?: { value: string; label: string }[] };
interface ConnDef { id: "jira" | "servicenow" | "siem_splunk" | "siem_webhook"; name: string; brand?: string; icon?: string; enableKey: string; what: string; fields: FieldDef[]; job?: string }
const SERVER_CONNECTORS: ConnDef[] = [
  { id: "jira", name: "Jira", brand: "jira", enableKey: "jira_enabled", what: "Opens an issue per finding, takeover or host; status syncs back.", fields: [
    { k: "jira_url", label: "Site URL", hint: "https://your-site.atlassian.net" }, { k: "jira_email", label: "Account e-mail" }, { k: "jira_token", label: "API token", secret: true },
    { k: "jira_project", label: "Project key" }, { k: "jira_issue_type", label: "Issue type", hint: "Task, Bug, …" }, { k: "jira_verify", label: "Verify TLS certificate", kind: "bool" }] },
  { id: "servicenow", name: "ServiceNow", brand: "servicenow", enableKey: "servicenow_enabled", what: "Raises a record (incident by default) per finding; state syncs back.", fields: [
    { k: "servicenow_url", label: "Instance URL", hint: "https://your-instance.service-now.com" }, { k: "servicenow_user", label: "User" }, { k: "servicenow_pass", label: "Password", secret: true },
    { k: "servicenow_table", label: "Table", hint: "incident" }, { k: "servicenow_verify", label: "Verify TLS certificate", kind: "bool" }] },
  { id: "siem_splunk", name: "Splunk HEC", brand: "splunk", enableKey: "siem_splunk_enabled", job: "siem", what: "Streams new findings, changes and alerts to the SIEM on a schedule.", fields: [
    { k: "splunk_hec_url", label: "HEC URL", hint: "https://splunk.example.com:8088" }, { k: "splunk_hec_token", label: "HEC token", secret: true }, { k: "splunk_index", label: "Index" }, { k: "splunk_sourcetype", label: "Source type" }, { k: "splunk_verify", label: "Verify TLS certificate", kind: "bool" }] },
  { id: "siem_webhook", name: "SIEM webhook", icon: "link", enableKey: "siem_webhook_enabled", job: "siem", what: "POSTs the same JSON events to any endpoint, signed with a shared secret.", fields: [
    { k: "siem_webhook_url", label: "Endpoint URL", secret: true, hint: "Stored as a credential, since webhook URLs often carry a token" }, { k: "siem_webhook_secret", label: "Shared secret (HMAC)", secret: true }] },
];
const isOn = (v: unknown) => v === "1" || v === 1 || v === true || v === "true";

function ServerConnectors({ status, statusError, reload }: { status?: SrvStatus; statusError?: string; reload: () => Promise<void> }) {
  const toast = useToast();
  const srv = useSrv<Record<string, unknown>>("/settings");
  const s = srv.data ?? {};
  const [edit, setEdit] = useState<ConnDef | null>(null);
  const [tests, setTests] = useState<Record<string, { ok: boolean; detail: string; at: string; proves?: string }>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [push, setPush] = useState(false);
  const denied = /403|admin/i.test(srv.error ?? "");
  const save = async (c: Record<string, string | number | boolean>, what: string) => {
    const r = await saveServerSettings(c);
    toast(r.ok ? `${what} saved` : r.message, r.ok ? "check" : "alert");
    if (r.ok) { void srv.reload(); void reload(); }
    return r.ok;
  };
  const test = async (c: ConnDef) => {
    setBusy(c.id);
    const r = await easmFetch<{ ok?: boolean; detail?: string; proves?: string }>(`/connectors/test/${c.id}`, { method: "POST", timeoutSec: 60 });
    setBusy(null);
    const out = { ok: r.ok && r.data?.ok !== false, detail: r.ok ? r.data?.detail || "No detail" : r.status === 403 ? "Only an admin can test connectors" : r.error ?? "Test failed", at: new Date().toISOString(), proves: r.data?.proves };
    setTests((x) => ({ ...x, [c.id]: out }));
    logEa("Tested connector", c.name, undefined, out.ok);
    toast(`${c.name}: ${out.detail}`, out.ok ? "check" : "alert");
  };
  const pushNow = async () => {
    setBusy("push");
    const r = await easmFetch<Record<string, { ok?: boolean; detail?: string; sent?: number }>>("/siem/push", { method: "POST", timeoutSec: 120 });
    setBusy(null);
    if (!r.ok) return toast(r.status === 403 ? "Only an admin can push to the SIEM" : r.error ?? "Push failed", "alert");
    const parts = Object.entries(r.data ?? {}).map(([k, v]) => `${k}: ${v?.ok === false ? v.detail ?? "failed" : v?.sent != null ? `${v.sent} sent` : "done"}`);
    toast(parts.join("; ") || "Pushed", Object.values(r.data ?? {}).some((v) => v?.ok === false) ? "alert" : "check");
    void reload();
  };
  const sevOpts = (["critical", "high", "medium", "low"] as EaSev[]).map((x) => ({ value: x, label: cap(x) }));
  return (
    <div className="col" style={{ gap: 12 }}>
      {denied && <div className="callout warn small"><Icon name="lock" size={14} /> Connection settings are visible to admins only. You can still see delivery status, tickets and history.</div>}
      {statusError && <div className="callout warn small"><Icon name="alert" size={14} /> Integration status did not load: {statusError}</div>}
      <div className="small muted">Ticketing and SIEM delivery run on the server with the connection below. Alert channels (Teams, generic webhook, e-mail) are set up under Alerts.</div>
      <div className="ea-integ">
        {SERVER_CONNECTORS.map((c) => {
          const on = isOn(s[c.enableKey]);
          const t = tests[c.id];
          const run = c.job ? status?.last_runs[c.job] : undefined;
          const configured = c.fields.filter((f) => f.kind !== "bool").some((f) => !!s[f.k]);
          return (
            <section key={c.id} className="card ea-integ-card">
              <div className="card-body col" style={{ gap: 10 }}>
                <div className="row" style={{ gap: 10 }}>
                  <span className="ea-integ-logo">{c.brand ? <BrandIcon name={c.brand} size={22} /> : <Icon name={c.icon ?? "plug"} size={20} />}</span>
                  <div className="col grow minw0" style={{ gap: 2 }}><b>{c.name}</b><span className="xs muted ellipsis" title={String(s[c.fields[0].k] ?? "")}>{s[c.fields[0].k] === SECRET_MASK ? "Endpoint stored" : String(s[c.fields[0].k] || "Not configured")}</span></div>
                  <Toggle on={on} disabled={denied || !srv.data} label={`${c.name} enabled`} onChange={(v) => void save({ [c.enableKey]: v }, `${c.name} ${v ? "on" : "off"}`)} />
                </div>
                <div className="small" style={{ color: "var(--ink-2)" }}>{c.what}</div>
                <div className="row small wrap" style={{ gap: 6 }}>
                  {t ? <><span className={`ea-pill ${t.ok ? "live" : "bad"}`}>{t.ok ? "Working" : "Failing"}</span><span className="muted ellipsis" style={{ maxWidth: 300 }} title={t.detail}>{t.detail} · <Ago at={t.at} /></span></>
                    : run ? <><span className={`ea-pill ${run.ok ? "live" : "bad"}`}>{run.ok ? "Last delivery ok" : "Last delivery failed"}</span><span className="muted ellipsis" style={{ maxWidth: 300 }} title={run.detail}><Ago at={srvIso(run.at)} /></span></>
                    : <span className="ea-pill">{configured ? "Not tested" : "Not configured"}</span>}
                </div>
                <div className="row" style={{ gap: 6 }}>
                  <button className="btn sm" disabled={denied || !srv.data} onClick={() => setEdit(c)}><Icon name="settings" size={13} />Configure</button>
                  <button className="btn sm" disabled={busy === c.id || !configured} title={configured ? "" : "Configure it first"} onClick={() => void test(c)}><Icon name="play" size={13} />{busy === c.id ? "Testing…" : c.id.startsWith("siem") ? "Send test event" : "Test"}</button>
                </div>
              </div>
            </section>
          );
        })}
      </div>
      <div className="grid g2">
        <div className="card"><div className="card-head"><h3>Automatic tickets</h3></div><div className="card-body col" style={{ gap: 10 }}>
          <div className="row" style={{ gap: 8 }}><Toggle on={isOn(s.ticket_auto_enabled)} disabled={denied || !srv.data} label="Automatic tickets" onChange={(v) => void save({ ticket_auto_enabled: v }, "Automatic tickets")} /><span className="small">Open a ticket for every new open finding at or above</span>
            <ESelect size="sm" value={String(s.ticket_auto_min_severity || "high")} onChange={(v) => void save({ ticket_auto_min_severity: v }, "Minimum severity")} options={sevOpts} /></div>
          <Field label="System used"><ESelect size="sm" value={String(s.ticket_auto_system || "")} onChange={(v) => void save({ ticket_auto_system: v }, "Ticket system")} options={[{ value: "", label: "First enabled system" }, { value: "jira", label: "Jira" }, { value: "servicenow", label: "ServiceNow" }]} /></Field>
          {status?.last_runs.auto_ticket && <div className="small muted">Last run <Ago at={srvIso(status.last_runs.auto_ticket.at)} />: {status.last_runs.auto_ticket.detail}</div>}
        </div></div>
        <div className="card"><div className="card-head"><h3>SIEM schedule</h3><button className="btn sm" disabled={busy === "push" || !status?.siem.destinations.length} onClick={() => setPush(true)}><Icon name="send" size={13} />{busy === "push" ? "Pushing…" : "Push now"}</button></div><div className="card-body col" style={{ gap: 10 }}>
          <Field label="Push every" hint="0 turns the schedule off; Push now still works."><ESelect size="sm" value={String(s.siem_push_minutes ?? "0")} onChange={(v) => void save({ siem_push_minutes: Number(v) }, "SIEM schedule")} options={[{ value: "0", label: "Off" }, ...["5", "15", "30", "60", "240", "1440"].map((v) => ({ value: v, label: Number(v) >= 60 ? `${Number(v) / 60} h` : `${v} min` }))]} /></Field>
          {status?.last_runs.siem ? <div className="small muted">Last push <Ago at={srvIso(status.last_runs.siem.at)} />: <span className={status.last_runs.siem.ok ? "" : "bad"}>{status.last_runs.siem.ok ? "delivered" : "failed"}</span></div> : <div className="small muted">No push yet.</div>}
        </div></div>
      </div>
      {edit && <ServerConnModal def={edit} values={s} onClose={() => setEdit(null)} onSave={async (c) => { if (await save(c, edit.name)) setEdit(null); }} />}
      <ConfirmDialog open={push} title="Push to the SIEM now?" confirmLabel="Push" onClose={() => setPush(false)} body={<>Sends everything new since the last push to {status?.siem.destinations.join(" and ")}.</>} onConfirm={() => void pushNow()} />
    </div>
  );
}

function ServerConnModal({ def, values, onClose, onSave }: { def: ConnDef; values: Record<string, unknown>; onClose: () => void; onSave: (c: Record<string, string | number | boolean>) => Promise<void> }) {
  const [d, setD] = useState<Record<string, string | boolean>>({});
  const [busy, setBusy] = useState(false);
  const val = (f: FieldDef) => (f.k in d ? d[f.k] : f.kind === "bool" ? isOn(values[f.k] ?? "1") : f.secret ? "" : String(values[f.k] ?? ""));
  const badUrl = def.fields.filter((f) => /url$/.test(f.k) && f.k in d && d[f.k] && !/^https?:\/\/[^\s]+$/.test(String(d[f.k]))).map((f) => f.label);
  return (
    <Modal open onClose={onClose} title={`Configure ${def.name}`} footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn primary" disabled={!Object.keys(d).length || badUrl.length > 0 || busy} onClick={async () => { setBusy(true); await onSave(Object.fromEntries(Object.entries(d).map(([k, v]) => [k, typeof v === "string" ? v.trim() : v]))); setBusy(false); }}>{busy ? "Saving…" : "Save"}</button></>}>
      {def.fields.map((f) => f.kind === "bool"
        ? <label key={f.k} className="row small" style={{ gap: 8 }}><Toggle on={!!val(f)} label={f.label} onChange={(v) => setD((x) => ({ ...x, [f.k]: v }))} />{f.label}</label>
        : <Field key={f.k} label={f.label} hint={f.hint}>
          <input className="input" type={f.secret ? "password" : "text"} autoComplete="off" value={String(val(f))} onChange={(e) => setD((x) => ({ ...x, [f.k]: e.target.value }))} placeholder={f.secret ? (values[f.k] ? "Stored. Type to replace" : "Not set") : ""} />
        </Field>)}
      {badUrl.length > 0 && <div className="small" style={{ color: "var(--crit)" }}>{badUrl.join(", ")}: use an http:// or https:// address</div>}
      <div className="xs faint">Credentials are stored encrypted by the server and are never sent back to the browser. Leave a stored secret empty to keep it.</div>
    </Modal>
  );
}


/* ---------------------------------------------------------------- tickets */
function Tickets({ systems }: { systems: string[] }) {
  const ea = useEa();
  const toast = useToast();
  const nav = useNavigate();
  const [sys, setSys] = useState<string[]>([]);
  const [st, setSt] = useState<string[]>(["Open", "In Progress"]);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const [bulk, setBulk] = useState(false);
  const rows = ea.tickets.filter((t) => (!sys.length || sys.includes(t.system)) && (!st.length || st.includes(t.status)) && (!q || `${t.key} ${t.title}`.toLowerCase().includes(q.toLowerCase())));
  const unticketed = ea.findings.filter((f) => isOpen(f) && f.kev && !f.ticketId && !ea.tickets.some((t) => t.refKind === "finding" && t.refId === f.id));
  const errors = ea.tickets.filter((t) => t.error).length;
  const target = (systems[0] === "servicenow" ? "servicenow" : "jira") as "jira" | "servicenow";
  const openRef = (t: EaTicket) => {
    if (t.refKind === "finding") return openFinding(t.refId);
    if (t.refKind === "host") return openEntity("ip", t.refId);
    if (t.refKind === "takeover") return nav("/easm/exposures?tab=takeover");
    return nav("/easm/redteam");
  };
  const cols: Column<EaTicket>[] = [
    { key: "k", header: "Ticket", sort: (t) => t.key, width: 150, render: (t) => <span className="row" style={{ gap: 6 }}><BrandIcon name={t.system} size={14} />{t.url ? <a className="mono small strong" href={t.url} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}>{t.key || "pending"}</a> : <span className="mono small strong">{t.key || "pending"}</span>}</span> },
    { key: "t", header: "Title", sort: (t) => t.title, width: 380, render: (t) => <span className="col" style={{ gap: 0 }}><span className="small ellipsis" title={t.title}>{t.title}</span><span className="xs muted">{cap(t.refKind)}{t.auto ? " · opened automatically" : ""}{t.error ? <span style={{ color: "var(--crit)" }}> · {t.error}</span> : null}</span></span> },
    { key: "s", header: "Severity", sort: (t) => SEV_RANK[t.severity], render: (t) => <Sev s={t.severity} /> },
    { key: "st", header: "Status", sort: (t) => t.status, render: (t) => <span className={`ea-pill ${t.status === "Open" ? "demo" : t.status === "In Progress" ? "info" : "live"}`}>{t.status}</span> },
    { key: "a", header: "Assignee", sort: (t) => t.assignee ?? "", render: (t) => <span className="small">{t.assignee ? personName(t.assignee) : <span className="faint">—</span>}</span> },
    { key: "c", header: "Created", sort: (t) => t.createdAt, render: (t) => <span className="small muted"><Ago at={t.createdAt} /></span> },
    { key: "y", header: "Synced", sort: (t) => t.syncedAt, render: (t) => <span className="small muted"><Ago at={t.syncedAt} /></span> },
  ];
  const sync = async () => { setBusy(true); const r = await syncTickets(); setBusy(false); toast(r.message, r.ok ? "check" : "alert"); };
  return (
    <div className="col" style={{ gap: 12 }}>
      {unticketed.length > 0 && <div className="callout warn"><Icon name="alert" size={18} style={{ marginTop: 2 }} /><div className="small grow" style={{ color: "var(--ink-2)" }}><b>{unticketed.length} known-exploited finding{unticketed.length === 1 ? " has" : "s have"} no ticket.</b> Known-exploited exposures should always have an owner tracking the fix.</div>
        <button className="btn sm" disabled={!systems.length} title={systems.length ? "" : "Turn on Jira or ServiceNow first"} onClick={() => setBulk(true)}><Icon name="ticket" size={13} />Open {unticketed.length} in {target === "jira" ? "Jira" : "ServiceNow"}</button></div>}
      {errors > 0 && <div className="callout warn small"><Icon name="alert" size={14} /> {errors} ticket(s) failed to reach the ticketing system. Their error is shown under the title.</div>}
      <DataTable rows={rows} columns={cols} rowKey={(t) => t.id} onRowClick={openRef} initialSort={{ key: "c", dir: "desc" }} pageSize={30}
        toolbar={<div className="ea-toolbar">
          <SearchInput value={q} onChange={setQ} placeholder="Search key or title" />
          <FilterChip label="System" options={[{ value: "jira", label: "Jira" }, { value: "servicenow", label: "ServiceNow" }]} selected={sys} onChange={setSys} />
          <FilterChip label="Status" options={(["Open", "In Progress", "Resolved", "Closed"] as const).map((s) => ({ value: s, label: s, count: ea.tickets.filter((t) => t.status === s).length }))} selected={st} onChange={setSt} />
          <span className="spacer" />
          <CopyMenu what="tickets" rows={() => rows.map((t) => ({ key: t.key, system: t.system, title: t.title, severity: t.severity, status: t.status, ref: `${t.refKind}:${t.refId}`, assignee: t.assignee ?? "", created: t.createdAt, synced: t.syncedAt, url: t.url, error: t.error ?? "" }))} />
          <button className="btn sm" disabled={busy} onClick={() => void sync()}><Icon name="refresh" size={13} />{busy ? "Syncing…" : "Sync status"}</button>
        </div>}
        empty={<div className="ea-empty-sm">{ea.tickets.length ? "No ticket matches these filters." : "No tickets yet. Create them from Exposures, an attack path or an asset."}</div>} />
      <FilterChips chips={[...(q ? [{ key: "q", label: `Text: ${q}`, clear: () => setQ("") }] : [])]} onClear={() => setQ("")} />
      <ConfirmDialog open={bulk} title={`Open ${unticketed.length} ticket(s)?`} confirmLabel="Open tickets" onClose={() => setBulk(false)}
        body={<>Creates one {target === "jira" ? "Jira issue" : "ServiceNow record"} per known-exploited finding without a ticket.</>}
        onConfirm={async () => { const r = await createTickets(unticketed.map((f) => ({ refKind: "finding", refId: f.id, title: f.name, severity: f.severity, owner: f.owner })), target); toast(r.message, r.ok ? "check" : "alert"); }} />
    </div>
  );
}

/* ---------------------------------------------------------------- sync history */
function Activity() {
  const [job, setJob] = useState("");
  const [res, setRes] = useState("");
  const [q, setQ] = useState("");
  const runs = useSrv<{ rows: SrvRun[] }>(`/integrations/runs?limit=500${job ? `&job=${encodeURIComponent(job)}` : ""}`);
  const all = runs.data?.rows ?? [];
  const rows = useMemo(() => all.filter((r) => (!res || (res === "ok" ? !!r.ok : !r.ok)) && (!q || r.detail.toLowerCase().includes(q.toLowerCase()))), [all, res, q]);
  const cols: Column<SrvRun>[] = [
    { key: "at", header: "When", sort: (r) => r.at, width: 120, render: (r) => <span className="small"><Ago at={srvIso(r.at)} /></span> },
    { key: "job", header: "Job", sort: (r) => r.job, render: (r) => <span className="tag">{JOB_LABEL[r.job] ?? r.job}</span> },
    { key: "ok", header: "Result", sort: (r) => Number(!!r.ok), render: (r) => <span className={`ea-pill ${r.ok ? "live" : "bad"}`}>{r.ok ? "OK" : "Failed"}</span> },
    { key: "d", header: "Detail", width: 560, render: (r) => <span className="small muted ellipsis" style={{ display: "block", maxWidth: 560 }} title={r.detail}>{r.detail}</span> },
  ];
  const jobs = [...new Set(all.map((r) => r.job).concat(Object.keys(JOB_LABEL)))];
  const failed = all.filter((r) => !r.ok).length;
  return (
    <div className="col" style={{ gap: 12 }}>
      <OpsStats items={[
        { key: "n", label: "Runs", value: fmtN(all.length), sub: job ? JOB_LABEL[job] ?? job : "all jobs", icon: "activity", active: !res, onClick: () => setRes("") },
        { key: "ok", label: "Succeeded", value: fmtN(all.length - failed), tone: "good", icon: "checkCircle", active: res === "ok", onClick: () => setRes(res === "ok" ? "" : "ok") },
        { key: "bad", label: "Failed", value: fmtN(failed), tone: failed ? "crit" : undefined, icon: "alert", active: res === "fail", onClick: () => setRes(res === "fail" ? "" : "fail") },
      ]} />
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Search details" />
        <ESelect value={job} onChange={setJob} placeholder="Any job" options={jobs.map((j) => ({ value: j, label: JOB_LABEL[j] ?? j }))} />
        <ESelect value={res} onChange={setRes} placeholder="Any result" options={[{ value: "ok", label: "Succeeded" }, { value: "fail", label: "Failed" }]} />
        {runs.loading && <Spinner size="sm" />}
        <span className="spacer" />
        <button className="btn sm" onClick={() => void runs.reload()}><Icon name="refresh" size={12} />Refresh</button>
        <CopyMenu what="integration runs" rows={() => rows.map((r) => ({ at: r.at, job: r.job, ok: !!r.ok, detail: r.detail }))} />
      </div>
      <FilterChips chips={[job && { key: "j", label: `Job: ${JOB_LABEL[job] ?? job}`, clear: () => setJob("") }, res && { key: "r", label: res === "ok" ? "Succeeded" : "Failed", clear: () => setRes("") }, q && { key: "q", label: `Text: ${q}`, clear: () => setQ("") }].filter(Boolean) as { key: string; label: string; clear: () => void }[]} onClear={() => { setJob(""); setRes(""); setQ(""); }} />
      {runs.error && <div className="callout warn small">History did not load: {runs.error}</div>}
      <DataTable rows={rows} columns={cols} rowKey={(r) => String(r.id)} initialSort={{ key: "at", dir: "desc" }} empty={<div className="ea-empty-sm">{all.length ? "No run matches." : "No integration has run yet."}</div>} />
    </div>
  );
}

/* ---------------------------------------------------------------- vulnerability management hand-over (read-only) */
function VmHandover({ data, error, loading }: { data?: VmPush; error?: string; loading: boolean }) {
  const nav = useNavigate();
  const ea = useEa();
  const cfg = data?.config;
  const minSev = ((cfg?.min_severity) ?? "medium") as EaSev;
  const ready = ea.findings.filter((f) => isOpen(f) && !f.pushedAt && SEV_RANK[f.severity] >= SEV_RANK[minSev]).length;
  const last = cfg?.last;
  const lob = data?.lobs.find((l) => l.id === cfg?.default_lob)?.name;
  return (
    <div className="col" style={{ gap: 12 }}>
      {error && <div className="callout warn small">The hand-over status did not load: {error}</div>}
      {loading && !data && true ? <div className="ea-empty-sm"><Spinner size="sm" /> Loading…</div> : (
        <div className="grid g2">
          <div className="card"><div className="card-head"><h3>Hand-over settings</h3><span className={`ea-pill ${(cfg?.enabled) ? "live" : ""}`}>{(cfg?.enabled) ? "On" : "Off"}</span></div><div className="card-body">
            <div className="ea-kv">
              <div className="r"><span className="k">Pushes</span><span className="v">{(cfg?.auto ? "Automatically after each scan" : "When someone pushes from Exposures")}</span></div>
              <div className="r"><span className="k">From severity</span><span className="v">{cap(minSev)} and worse</span></div>
              <div className="r"><span className="k">Risk-accepted findings</span><span className="v">{cfg?.include_accepted ? "Included" : "Left out"}</span></div>
              <div className="r"><span className="k">Default LOB</span><span className="v">{lob || <span className="faint">none</span>}</span></div>
            </div>
            <div className="small muted" style={{ marginTop: 8 }}>Assets are linked by address within the same line of business only; an address that matches several assets stays unlinked. Settings are changed on the Exposures page.</div>
          </div></div>
          <div className="card"><div className="card-head"><h3>Last push</h3>{data?.job && <span className="ea-pill info">{data.job.progress?.stage ?? data.job.status}{data.job.progress?.total ? ` ${data.job.progress.done}/${data.job.progress.total}` : ""}</span>}</div><div className="card-body">
            {last ? (
              <>
                <div className="ea-mini" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
                  <div><div className="n">{fmtN(last.findings ?? 0)}</div><div className="l">Findings</div></div>
                  <div><div className="n">{fmtN(last.hosts ?? 0)}</div><div className="l">Hosts</div></div>
                  <div><div className="n">{fmtN(last.unmatched ?? 0)}</div><div className="l">Unmatched</div></div>
                  <div><div className="n">{fmtN(last.imports ?? 0)}{last.failed ? <span style={{ color: "var(--crit)" }}> ({last.failed} failed)</span> : null}</div><div className="l">Imports</div></div>
                </div>
                <div className="small muted" style={{ marginTop: 8 }}><Ago at={srvIso(last.at)} /> · {last.trigger === "auto" ? "automatic" : last.trigger ?? "manual"}{last.scan_id ? ` · up to run #${last.scan_id}` : ""}</div>
              </>
            ) : <div className="ea-empty-sm">{"Nothing pushed yet."}</div>}
          </div></div>
        </div>
      )}
      <div className="card"><div className="card-body row wrap" style={{ gap: 12 }}>
        <Icon name="bug" size={18} />
        <div className="col grow minw0" style={{ gap: 2 }}><b>{fmtN(ready)} open finding(s) at {minSev} or worse not yet sent</b><span className="small muted">Pick and push them from Exposures, or open the vulnerability module to see what arrived.</span></div>
        <button className="btn" onClick={() => nav("/vulnerabilities")}><Icon name="external" size={13} />Open Vulnerabilities</button>
        <button className="btn primary" onClick={() => nav("/easm/exposures")}><Icon name="upload" size={13} />Go to Exposures</button>
      </div></div>
    </div>
  );
}
