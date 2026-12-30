"use client";
import * as React from "react";
import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { AlertTriangle, CheckCircle2, Clock, Download, Eye, Globe2, ShieldOff, ShieldQuestion, UserCog, Users, WifiOff, X } from "lucide-react";
import { api, downloadExcel } from "@/lib/api";
import { useMeta, useUrlState } from "@/lib/hooks";
import { fmtDate, fmtDt, fmtN, fmtRel } from "@/lib/format";
import { Badge, Button, Callout, Card, CardHeader, Field, FilterSelect, Input, Kpi, KpiGrid, Loading, Modal, PageHeader, SearchInput, Segmented, Sheet, type Tone } from "@/components/ui";
import { DataTable, type Column } from "@/components/data-table";
import { useCanEdit } from "@/components/use-can-edit";

const KIND_TONE: Record<string, Tone> = { no_sensor: "crit", stale: "warn", rfm: "violet" };
const STATUS_TONE: Record<string, Tone> = { open: "serious", acknowledged: "info", exception: "violet", fixed: "good" };
const KIND_OPTS: [string, string][] = [["no_sensor", "No EDR sensor"], ["stale", "Stale sensor"], ["rfm", "Reduced functionality"]];
const STATUS_TABS: [string, string][] = [["active", "Active"], ["open", "Open"], ["acknowledged", "Acknowledged"], ["exception", "Exception"],
  ["fixed", "Fixed"], ["all", "All"]];

function StatusCell({ r }: { r: any }) {
  return (
    <div className="flex flex-col items-start gap-0.5">
      <Badge tone={STATUS_TONE[r.status] || "neutral"}>{r.status_label}</Badge>
      {r.exception_expired && <span className="text-[11px] font-medium text-crit-fg">exception expired</span>}
      {r.reopened && <span className="text-[11px] font-medium text-crit-fg" title="Marked fixed, but a sync since then still shows the gap">reopened</span>}
      {r.status === "fixed" && !r.verified_fixed && <span className="text-[11px] text-muted">awaiting next sync</span>}
      {r.verified_fixed && <span className="text-[11px] text-good-fg">verified · {r.fixed_reason}</span>}
      {r.status === "exception" && r.exception_until && <span className="text-[11px] text-muted">until {r.exception_until}</span>}
    </div>
  );
}

export default function GapQueue() {
  const [state, set, replaceAll] = useUrlState({ status: "active" });
  const { data: meta } = useMeta();
  const { canEdit, mirror } = useCanEdit();
  const qc = useQueryClient();
  const sumParams = state.lob ? { lob: state.lob } : {};
  const { data: sum, error, refetch } = useQuery({ queryKey: ["gaps-summary", sumParams], queryFn: () => api<any>("/api/gaps/summary", { params: sumParams }) });
  const [sel, setSel] = React.useState<Set<string>>(new Set());
  const [allMatching, setAllMatching] = React.useState<{ params: Record<string, string>; total: number } | null>(null);
  const [action, setAction] = React.useState<null | "exception" | "owner" | "note">(null);
  const [open, setOpen] = React.useState<any>(null);
  React.useEffect(() => { setSel(new Set()); setAllMatching(null); }, [state.status, state.lob, state.kind, state.q, state.owner, state.exposed, state.msp]);
  if (!sum) return <Loading error={error} retry={() => refetch()} />;

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["/api/gaps"] });
    qc.invalidateQueries({ queryKey: ["gaps-summary"] });
    qc.invalidateQueries({ queryKey: ["gaps-log"] });
  };
  const target = () => (allMatching ? { filter: allMatching.params } : { keys: [...sel] });
  const nSel = allMatching ? allMatching.total : sel.size;
  const apply = async (body: Record<string, any>, done?: () => void) => {
    try {
      const r = await api<any>("/api/gaps/status", { method: "PUT", body: { ...target(), ...body } });
      toast.success(`${fmtN(r.changed)} gap${r.changed === 1 ? "" : "s"} updated`);
      setSel(new Set()); setAllMatching(null); refresh(); done?.();
    } catch (e: any) { toast.error(e.message); }
  };
  const kpi = (label: string, value: number, tone: string, patch: Record<string, string | undefined>, icon: React.ReactNode, foot?: string) => {
    const active = Object.entries(patch).every(([k, v]) => (state[k] || undefined) === v);
    return <Kpi label={label} value={value} tone={tone} icon={icon} foot={foot} active={active}
      onClick={() => replaceAll({ ...(state.lob ? { lob: state.lob } : {}), ...Object.fromEntries(Object.entries(patch).filter(([, v]) => v)) as Record<string, string> })} />;
  };

  const cols: Column[] = [
    { key: "priority", label: "Priority", num: true, render: (r) => r.priority < 0 ? <span className="text-muted">–</span>
      : <span className={r.priority >= 80 ? "font-semibold text-crit-fg" : r.priority >= 50 ? "font-semibold text-serious-fg" : ""}>{r.priority}</span> },
    { key: "node_name", label: "Asset", render: (r) => (
      <div className="min-w-0">
        <Link href={`/ip-search/?q=${encodeURIComponent(r.ip || r.node_name || "")}`} onClick={(e) => e.stopPropagation()}
          className="font-semibold text-accent-fg hover:underline">{r.node_name || r.ip}</Link>
        <div className="font-mono text-[11.5px] text-muted">{r.ip}</div>
      </div>) },
    { key: "lob", label: "LOB / MSP", render: (r) => <div><div>{r.lob}</div><div className="text-[11.5px] text-muted">{r.msp || "–"}</div></div> },
    { key: "kind", label: "Gap", render: (r) => (
      <div>
        <Badge tone={KIND_TONE[r.kind] || "neutral"}>{r.kind_label}</Badge>
        <div className="mt-0.5 text-[11.5px] text-muted">
          {r.kind === "no_sensor" ? "no agent found" : r.kind === "stale" ? <>{r.edr_actual}{r.cs_last_seen ? ` · seen ${fmtRel(r.cs_last_seen)}` : ""}</>
            : r.cs_agent_version ? `sensor ${r.cs_agent_version}` : ""}
        </div>
      </div>) },
    { key: "crit", label: "Risk", sort: "crit", render: (r) => (
      <div className="flex flex-wrap items-center gap-1">
        {r.exposed ? <Badge tone="crit" title="Internet exposed"><Globe2 className="size-3" /> exposed</Badge> : null}
        {r.crit ? <Badge tone="crit">{r.crit} crit</Badge> : null}
        {r.high ? <Badge tone="serious">{r.high} high</Badge> : null}
        {!r.exposed && !r.crit && !r.high && <span className="text-muted">–</span>}
      </div>) },
    { key: "status", label: "Status", render: (r) => <StatusCell r={r} /> },
    { key: "owner", label: "Owner", render: (r) => <span className={r.owner_set ? "font-medium" : "text-fg-2"} title={r.owner_set ? "Assigned" : "Default owner (MSP / LOB owner)"}>{r.owner || "–"}</span> },
    { key: "note", label: "Note", wrap: true, render: (r) => <span className="line-clamp-2 text-[12px] text-fg-2">{r.note || ""}</span> },
    { key: "updated_at", label: "Updated", render: (r) => r.updated_at ? <span title={fmtDt(r.updated_at)}>{fmtRel(r.updated_at)}<div className="text-[11px] text-muted">{r.updated_by}</div></span> : <span className="text-muted">–</span> },
    { key: "os", label: "OS", hidden: true },
    { key: "node_type", label: "Node type", hidden: true },
  ];

  const k = sum.by_kind || {};
  const status = state.status || "active";
  return (
    <div>
      <PageHeader title="Gap work queue"
        sub="Every inventory asset that should run an EDR sensor but does not run a healthy one — no sensor, a stale sensor or reduced functionality — with an owner and a status. Exceptions expire; a fixed mark is checked by the next CrowdStrike sync."
        actions={<>
          <FilterSelect label="LOB" value={state.lob || ""} onChange={(v) => set({ lob: v || undefined })} options={(meta?.lobs || []).map((l: any) => ({ value: String(l.id), label: l.name }))} />
          <Button onClick={() => downloadExcel("/api/gaps/export", Object.fromEntries(Object.entries(state).filter(([key]) => !["page", "size"].includes(key))))}><Download /> Export</Button>
        </>} />
      {mirror && <Callout tone="info" className="mb-4">Read-only copy: statuses and owners are changed on the main console.</Callout>}
      <KpiGrid className="mb-4">
        {kpi("Active gaps", sum.active, "info", { status: undefined, kind: undefined, exposed: undefined }, <AlertTriangle className="size-3.5" />, `${fmtN(sum.by_status?.open)} open · ${fmtN(sum.by_status?.acknowledged)} acknowledged`)}
        {kpi("No EDR sensor", k.no_sensor || 0, "crit", { kind: "no_sensor" }, <ShieldOff className="size-3.5" />)}
        {kpi("Stale sensor", k.stale || 0, "warn", { kind: "stale" }, <WifiOff className="size-3.5" />, "inactive, removed or hidden")}
        {kpi("Reduced functionality", k.rfm || 0, "violet", { kind: "rfm" }, <ShieldQuestion className="size-3.5" />)}
        {kpi("Internet exposed", sum.exposed || 0, "crit", { exposed: "1" }, <Globe2 className="size-3.5" />, "gaps on exposed assets")}
        {kpi("Exceptions expired", sum.expired_exceptions || 0, sum.expired_exceptions ? "crit" : "neutral", { status: "expired" }, <Clock className="size-3.5" />,
          `${fmtN(sum.expiring_7d)} expire within 7 days`)}
        {kpi("Fixed (verified)", sum.fixed_verified || 0, "good", { status: "fixed" }, <CheckCircle2 className="size-3.5" />, `${fmtN(sum.marked_fixed_7d)} marked fixed in 7 days`)}
      </KpiGrid>
      {sum.by_lob?.length > 1 && (
        <Card className="mb-4">
          <CardHeader title="By LOB" hint="active gaps · click a LOB to filter" />
          <div className="flex flex-wrap gap-2 px-4 pb-3">
            {sum.by_lob.filter((x: any) => x.active).map((x: any) => (
              <button key={x.lob_id} onClick={() => set({ lob: String(x.lob_id) })}
                className="rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-left text-[12.5px] hover:border-accent">
                <div className="font-semibold">{x.lob} <span className="tabular text-fg-2">{fmtN(x.active)}</span></div>
                <div className="text-[11px] text-muted">{fmtN(x.no_sensor)} no sensor · {fmtN(x.stale)} stale · {fmtN(x.rfm)} RFM{x.exposed ? ` · ${fmtN(x.exposed)} exposed` : ""}</div>
              </button>
            ))}
          </div>
        </Card>
      )}
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <Segmented value={["active", "open", "acknowledged", "exception", "fixed", "all"].includes(status) ? status : "active"}
          onChange={(v) => set({ status: v === "active" ? undefined : v })} options={STATUS_TABS.map(([v, l]) => [v, l]) as [string, React.ReactNode][]} />
        {status === "expired" && <Badge tone="crit">Expired exceptions <button onClick={() => set({ status: undefined })}><X className="size-3" /></button></Badge>}
      </div>
      {canEdit && nSel > 0 && (
        <Card className="mb-3 border-accent">
          <div className="flex flex-wrap items-center gap-2 px-3.5 py-2.5 text-[13px]">
            <b>{fmtN(nSel)} selected{allMatching ? " (every matching gap)" : ""}</b>
            <span className="text-muted">·</span>
            <Button size="sm" variant="soft" onClick={() => apply({ status: "acknowledged" })}><Eye /> Acknowledge</Button>
            <Button size="sm" variant="soft" onClick={() => setAction("exception")}><Clock /> Exception…</Button>
            <Button size="sm" variant="soft" onClick={() => apply({ status: "fixed" })}><CheckCircle2 /> Mark fixed</Button>
            <Button size="sm" variant="ghost" onClick={() => apply({ status: "open" })}>Reopen</Button>
            <Button size="sm" variant="ghost" onClick={() => setAction("owner")}><UserCog /> Assign owner…</Button>
            <Button size="sm" variant="ghost" onClick={() => setAction("note")}>Note…</Button>
            <Button size="sm" variant="ghost" className="ml-auto" onClick={() => { setSel(new Set()); setAllMatching(null); }}><X /> Clear</Button>
          </div>
        </Card>
      )}
      <DataTable endpoint="/api/gaps" columns={cols} state={state} setState={set} storageKey="gap-queue" noun="gaps" rowKey={(r: any) => r.gap_key}
        onRowClick={(r) => setOpen(r)} onReset={() => replaceAll({})}
        selected={canEdit ? sel : undefined} onSelectedChange={canEdit ? (s) => { setSel(s); setAllMatching(null); } : undefined}
        onSelectAllMatching={canEdit ? (params, total) => { setAllMatching({ params, total }); } : undefined}
        selectedCount={allMatching ? allMatching.total : undefined}
        emptyText={status === "active" ? "No active coverage gaps — every applicable asset runs a healthy sensor." : "No gaps match"}
        filters={<>
          <SearchInput value={state.q || ""} onChange={(v) => set({ q: v || undefined })} placeholder="IP, node, MSP, owner, note…" className="w-64" />
          <FilterSelect label="Gap" value={state.kind || ""} onChange={(v) => set({ kind: v || undefined })} options={KIND_OPTS} />
          <FilterSelect single label="Exposure" value={state.exposed || ""} onChange={(v) => set({ exposed: v || undefined })} any="Any" options={[["1", "Internet exposed"]]} />
          <Input placeholder="Owner contains…" defaultValue={state.owner || ""} className="w-40"
            onKeyDown={(e) => { if (e.key === "Enter") set({ owner: (e.target as HTMLInputElement).value || undefined }); }}
            onBlur={(e) => { if ((e.target.value || undefined) !== (state.owner || undefined)) set({ owner: e.target.value || undefined }); }} />
        </>} />
      {action && <ActionModal kind={action} n={nSel} onClose={() => setAction(null)} onApply={(body) => apply(body, () => setAction(null))} />}
      {open && <GapSheet row={open} canEdit={canEdit} onClose={() => setOpen(null)} onChanged={refresh} />}
    </div>
  );
}

function ActionModal({ kind, n, onClose, onApply }: { kind: "exception" | "owner" | "note"; n: number; onClose: () => void; onApply: (b: Record<string, any>) => void }) {
  const in90 = new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10);
  const [until, setUntil] = React.useState(in90);
  const [note, setNote] = React.useState("");
  const [owner, setOwner] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const go = async () => {
    setBusy(true);
    try {
      if (kind === "exception") await onApply({ status: "exception", exception_until: until, note });
      else if (kind === "owner") await onApply({ owner });
      else await onApply({ note });
    } finally { setBusy(false); }
  };
  const title = kind === "exception" ? "Accept as an exception" : kind === "owner" ? "Assign an owner" : "Add a note";
  const ok = kind === "exception" ? !!(until && note.trim()) : kind === "note" ? !!note.trim() : true;
  return (
    <Modal open onOpenChange={(o) => !o && onClose()} title={`${title} · ${fmtN(n)} gap${n === 1 ? "" : "s"}`}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={!ok} onClick={go}>Apply</Button></>}>
      <div className="grid gap-3">
        {kind === "exception" && <>
          <p className="text-[12.5px] text-fg-2">The gaps leave the open count until the expiry date; after it they are open again and flagged “exception expired”.</p>
          <Field label="Valid until"><Input type="date" value={until} min={new Date().toISOString().slice(0, 10)} onChange={(e) => setUntil(e.target.value)} /></Field>
          <Field label="Justification" hint="Required — e.g. the risk acceptance ticket and why no sensor can run"><textarea className="min-h-20 rounded-lg border border-border-strong bg-surface p-2.5 text-[13px]" value={note} onChange={(e) => setNote(e.target.value)} /></Field>
        </>}
        {kind === "owner" && <Field label="Owner (team or person)" hint="Leave empty to go back to the default owner (the MSP, else the LOB owner)">
          <Input value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="e.g. Retail server team" autoFocus /></Field>}
        {kind === "note" && <Field label="Note"><textarea className="min-h-20 rounded-lg border border-border-strong bg-surface p-2.5 text-[13px]" value={note} onChange={(e) => setNote(e.target.value)} autoFocus /></Field>}
      </div>
    </Modal>
  );
}

function GapSheet({ row, canEdit, onClose, onChanged }: { row: any; canEdit: boolean; onClose: () => void; onChanged: () => void }) {
  const log = useQuery({ queryKey: ["gaps-log", row.gap_key], queryFn: () => api<any>("/api/gaps/log", { params: { key: row.gap_key } }) });
  const [action, setAction] = React.useState<null | "exception" | "owner" | "note">(null);
  const apply = async (body: Record<string, any>) => {
    try {
      await api("/api/gaps/status", { method: "PUT", body: { keys: [row.gap_key], ...body } });
      toast.success("Updated");
      onChanged(); setAction(null); onClose();
    } catch (e: any) { toast.error(e.message); }
  };
  const facts: [string, React.ReactNode][] = [
    ["LOB", row.lob], ["MSP", row.msp || "–"], ["IP", <span key="ip" className="font-mono">{row.ip}</span>], ["Node", row.node_name || "–"],
    ["Node type", row.node_type || "–"], ["OS", row.os || "–"], ["EDR detail", row.edr_actual || "–"], ["CrowdStrike host", row.cs_hostname || "–"],
    ["Sensor last seen", row.cs_last_seen ? fmtDt(row.cs_last_seen) : "–"], ["Sensor version", row.cs_agent_version || "–"],
    ["Internet exposed", row.exposed ? "Yes" : "No"], ["Open critical / high", `${fmtN(row.crit)} / ${fmtN(row.high)}`],
    ["Owner", row.owner || "–"], ["Tracked since", row.tracked_since ? fmtDate(row.tracked_since) : "not yet tracked"],
  ];
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()} width={640} title={row.node_name || row.ip}
      sub={<span className="flex items-center gap-2"><Badge tone={KIND_TONE[row.kind] || "neutral"}>{row.kind_label}</Badge><StatusCell r={row} /></span>}
      actions={<Link href={`/ip-search/?q=${encodeURIComponent(row.ip || row.node_name || "")}`}><Button size="sm">Open Asset 360</Button></Link>}>
      {canEdit && (
        <div className="mb-4 flex flex-wrap gap-2">
          <Button size="sm" variant="soft" onClick={() => apply({ status: "acknowledged" })}><Eye /> Acknowledge</Button>
          <Button size="sm" variant="soft" onClick={() => setAction("exception")}><Clock /> Exception…</Button>
          <Button size="sm" variant="soft" onClick={() => apply({ status: "fixed" })}><CheckCircle2 /> Mark fixed</Button>
          {row.status !== "open" && <Button size="sm" variant="ghost" onClick={() => apply({ status: "open" })}>Reopen</Button>}
          <Button size="sm" variant="ghost" onClick={() => setAction("owner")}><Users /> Owner…</Button>
          <Button size="sm" variant="ghost" onClick={() => setAction("note")}>Note…</Button>
        </div>
      )}
      {row.note && <Callout tone={row.status === "exception" ? "warn" : "info"} className="mb-4">{row.note}</Callout>}
      <dl className="grid grid-cols-[150px_1fr] gap-x-4 gap-y-1.5 text-[13px]">
        {facts.map(([k, v]) => <React.Fragment key={k}><dt className="text-muted">{k}</dt><dd className="min-w-0 break-words">{v}</dd></React.Fragment>)}
      </dl>
      <h3 className="mb-2 mt-6 text-[13px] font-semibold">History</h3>
      {!log.data ? <div className="text-[12.5px] text-muted">Loading…</div> : log.data.rows.length === 0 ? <div className="text-[12.5px] text-muted">No changes yet.</div> : (
        <ol className="space-y-2 border-l border-border pl-4">
          {log.data.rows.map((x: any, i: number) => (
            <li key={i} className="text-[12.5px]">
              <div className="font-medium">{x.action === "status" ? "Status" : x.action === "owner" ? "Owner" : "Note"}: <span className="font-normal text-fg-2">{x.detail}</span></div>
              <div className="text-[11.5px] text-muted">{fmtDt(x.at)} · {x.author}</div>
            </li>
          ))}
        </ol>
      )}
      {action && <ActionModal kind={action} n={1} onClose={() => setAction(null)} onApply={apply} />}
    </Sheet>
  );
}
