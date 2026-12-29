"use client";
import * as React from "react";
import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Database, Eye, FileSpreadsheet, FileText, Plus, RefreshCw, Save, Settings2, Trash2, Upload, X } from "lucide-react";
import { api } from "@/lib/api";
import { fmtDt, fmtN, fmtRel } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Badge, Button, Callout, Card, CardHeader, Checkbox, Field, Input, Loading, PageHeader, Select, Sheet, Tabs } from "@/components/ui";
import { SimpleTable } from "@/components/data-table";

const ICON: Record<string, any> = { manual: Upload, servicenow: Database, jaspersoft: FileText };
const STATUS: Record<string, [any, string]> = {
  connected: ["good", "Connected"], empty: ["warn", "No uploads yet"], planned: ["neutral", "Planned"],
  error: ["crit", "Error"], untested: ["warn", "Not tested"], off: ["neutral", "Not configured"], sample: ["good", "Sample data"],
};
const INTERVALS: [string, string][] = [["60", "Every hour"], ["180", "Every 3 hours"], ["360", "Every 6 hours"], ["720", "Every 12 hours"], ["1440", "Once a day"], ["0", "Manual only"]];

function snStatus(sn: any): string {
  if (!sn) return "off";
  const st = sn.state || {};
  if (sn.demo) return "sample";
  if (!st.configured) return "off";
  if (st.connected) return "connected";
  return st.last_ok === false ? "error" : "untested";
}

/** Where inventory comes from: manual uploads, the ServiceNow CMDB pull (live), Jaspersoft reports (planned). */
export default function InventorySources() {
  const qc = useQueryClient();
  const { data, error, refetch } = useQuery({ queryKey: ["inventory-sources"], queryFn: () => api<any>("/api/inventory-sources") });
  const sn = useQuery({ queryKey: ["servicenow-config"], queryFn: () => api<any>("/api/servicenow/config"),
    refetchInterval: (q) => ((q.state.data as any)?.status?.running ? 2000 : 30_000) });
  const [open, setOpen] = React.useState<string | null>(null);
  if (!data) return <Loading error={error} retry={() => refetch()} />;
  const s = sn.data;
  const syncNow = async () => {
    try { const r = await api<any>("/api/servicenow/sync", { method: "POST" }); toast.message(r.message); qc.invalidateQueries({ queryKey: ["servicenow-config"] }); }
    catch (e: any) { toast.error(e.message); }
  };
  return (
    <div>
      <PageHeader title="Inventory sources"
        sub="Every inventory record says where it came from. Manual uploads and the ServiceNow CMDB pull feed the same LOB inventories, so coverage, feasibility and Asset 360 work the same whatever the source." />
      <div className="grid gap-4 lg:grid-cols-3">
        {data.sources.map((src: any) => {
          const Icon = ICON[src.key] || FileSpreadsheet;
          const status = src.key === "servicenow" ? snStatus(s) : src.status;
          const [tone, label] = STATUS[status] || STATUS.planned;
          return (
            <Card key={src.key} className={cn("flex flex-col p-5", status === "planned" && "border-dashed")}>
              <div className="flex items-center gap-2">
                <span className="grid size-9 place-items-center rounded-lg bg-surface-2"><Icon className="size-4.5" /></span>
                <div className="text-[15px] font-semibold">{src.name}</div>
                <Badge tone={tone} className="ml-auto">{label}</Badge>
              </div>
              <p className="mt-3 text-[13px] text-fg-2">{src.how}</p>
              {src.key === "manual" && <>
                {src.detail && <p className="mt-2 text-[13px] font-medium">{src.detail}</p>}
                {src.last && <p className="mt-1 text-[12px] text-muted">last upload {fmtDt(src.last)}</p>}
              </>}
              {src.key === "servicenow" && s && <SnSummary s={s} />}
              {src.key === "jaspersoft" && (
                <div className="mt-3 rounded-lg bg-surface-2 p-3 text-[12px] text-fg-2">Planned: pull a scheduled report export (CSV) from JasperReports Server and load it like a manual upload.</div>
              )}
              <div className="mt-auto flex flex-wrap gap-2 pt-4">
                {src.key === "manual" && <Link href="/upload/"><Button size="sm" variant="primary"><Upload /> Upload inventory</Button></Link>}
                {src.key === "servicenow" && <>
                  <Button size="sm" variant="primary" onClick={() => setOpen("connection")}><Settings2 /> {s?.state?.configured ? "Configure" : "Connect"}</Button>
                  <Button size="sm" disabled={!s?.state?.configured || s?.status?.running} onClick={syncNow}>
                    <RefreshCw className={s?.status?.running ? "animate-spin" : ""} /> {s?.status?.running ? "Syncing…" : "Sync now"}</Button>
                  <Button size="sm" variant="ghost" onClick={() => setOpen("runs")}>Log</Button>
                </>}
                {src.key === "jaspersoft" && <Button size="sm" disabled>Connect (coming soon)</Button>}
              </div>
            </Card>
          );
        })}
      </div>
      {s?.per_lob?.length > 0 && (
        <Card className="mt-4">
          <CardHeader title="ServiceNow CMDB in the LOB inventories" hint="each LOB gets an inventory type “ServiceNow CMDB” with its own versions; open it from the LOB page" />
          <SimpleTable rows={s.per_lob} columns={[
            { key: "lob", label: "LOB", render: (r: any) => <Link className="font-medium text-accent-fg hover:underline" href={`/lob/?id=${r.lob_id}&tab=inventory&type=${r.type_id}`}>{r.lob}</Link> },
            { key: "cis", label: "CIs in inventory", num: true, render: (r: any) => fmtN(r.cis) },
            { key: "version_no", label: "Version", render: (r: any) => r.version_no ? <Badge tone="info">v{r.version_no}</Badge> : "–" },
            { key: "uploaded_at", label: "Last change", render: (r: any) => r.uploaded_at ? <span title={fmtDt(r.uploaded_at)}>{fmtRel(r.uploaded_at)}</span> : "–" },
            { key: "h", label: "", render: (r: any) => <Link className="text-[12px] text-accent-fg hover:underline" href={`/lob/?id=${r.lob_id}&tab=versions`}>History</Link> },
          ]} />
        </Card>
      )}
      {open && s && <ServiceNowSheet s={s} tab={open} setTab={setOpen} onClose={() => setOpen(null)} />}
    </div>
  );
}

function SnSummary({ s }: { s: any }) {
  const st = s.state || {}, last = s.last || {};
  return (
    <div className="mt-3 space-y-1.5 rounded-lg bg-surface-2 p-3 text-[12px] text-fg-2">
      {st.configured ? <>
        <div className="truncate"><span className="text-muted">Instance</span> <b className="font-mono">{s.url || "–"}</b> · <span className="font-mono">{s.table}</span></div>
        <div><span className="text-muted">In inventories</span> <b>{fmtN(s.cis)}</b> CIs across {fmtN(s.per_lob?.length || 0)} LOBs</div>
        <div>
          <span className="text-muted">Last sync</span>{" "}
          {last.sync_at ? <span className={last.sync_ok ? "" : "text-crit-fg"} title={last.sync_detail}>{fmtRel(last.sync_at)} · {last.sync_ok ? "OK" : "failed"}</span> : "never"}
          {s.next_run && <> · <span className="text-muted">next</span> {fmtDt(s.next_run)}</>}
        </div>
        {s.status?.running ? <div className="text-accent-fg">{s.status.message}</div>
          : last.sync_detail && <div className={cn("line-clamp-2", last.sync_ok ? "text-muted" : "text-crit-fg")}>{last.sync_detail}</div>}
      </> : <div>Connect a read-only integration user (Table API on <code>{s.table}</code>), map the CMDB fields to the inventory columns and pick how CIs map to LOBs. Records show <b>ServiceNow CMDB</b> as their source.</div>}
    </div>
  );
}

function ServiceNowSheet({ s, tab, setTab, onClose }: { s: any; tab: string; setTab: (t: string) => void; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = React.useState<any>(() => ({
    url: s.url, table: s.table, auth: s.auth, user: s.user, token: "", query: s.query, fields: s.fields, page_size: String(s.page_size),
    max_records: String(s.max_records || 0), sync_minutes: String(s.sync_minutes), verify_ssl: s.verify_ssl, ca_path: s.ca_path,
    mapping: { ...s.mapping }, lob_field: s.lob_field, lob_rules: (s.lob_rules || []).map((r: any) => ({ ...r })),
    default_lob: s.default_lob ? String(s.default_lob) : "", skip_known: s.skip_known !== false,
  }));
  const [busy, setBusy] = React.useState("");
  const [test, setTest] = React.useState<any>(null);
  const [preview, setPreview] = React.useState<any>(null);
  const set = (patch: any) => setF((x: any) => ({ ...x, ...patch }));
  const body = () => ({ ...f, page_size: +f.page_size || 1000, max_records: +f.max_records || 0, sync_minutes: +f.sync_minutes,
    default_lob: f.default_lob ? +f.default_lob : 0, lob_rules: f.lob_rules.filter((r: any) => r.value && r.lob_id).map((r: any) => ({ ...r, lob_id: +r.lob_id })) });
  const run = async (what: string, fn: () => Promise<void>) => { setBusy(what); try { await fn(); } catch (e: any) { toast.error(e.message); } finally { setBusy(""); } };
  const persist = async () => { await api("/api/servicenow/config", { method: "PUT", body: body() }); set({ token: "" }); };
  const save = () => run("save", async () => {
    await persist();
    toast.success("ServiceNow settings saved");
    qc.invalidateQueries({ queryKey: ["servicenow-config"] });
    qc.invalidateQueries({ queryKey: ["connectors-overview"] });
  });
  const doTest = () => run("test", async () => {
    await persist();
    setTest(await api<any>("/api/servicenow/test", { method: "POST" }));
    qc.invalidateQueries({ queryKey: ["servicenow-config"] });
    qc.invalidateQueries({ queryKey: ["connectors-overview"] });
  });
  const doPreview = () => run("preview", async () => {
    await persist();
    setPreview(await api<any>("/api/servicenow/preview"));
  });
  const lobOpts = (s.lobs || []).map((l: any) => ({ value: String(l.id), label: l.name }));
  const labels: Record<string, string> = s.fields_label || {};
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()} width={880} title={<span className="flex items-center gap-2"><Database className="size-4" /> ServiceNow CMDB</span>}
      sub="Read-only Table API pull into the LOB inventories. Secrets are stored on this console and never shown again."
      actions={<>
        <Button size="sm" variant="ghost" onClick={doPreview} loading={busy === "preview"} disabled={!!busy}><Eye /> Preview mapping</Button>
        <Button size="sm" onClick={doTest} loading={busy === "test"} disabled={!!busy}>Save & test</Button>
        <Button size="sm" variant="primary" onClick={save} loading={busy === "save"} disabled={!!busy}><Save /> Save</Button>
      </>}>
      {s.demo && <Callout className="mb-3">Sample data mode: the CMDB is simulated — nothing is called. Settings can still be edited.</Callout>}
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "connection", label: "Connection" }, { id: "map", label: "Field map" }, { id: "lob", label: "LOB rules" }, { id: "runs", label: "Sync log" }]} />
      {tab === "connection" && (
        <div className="space-y-3">
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Instance URL"><Input value={f.url} onChange={(e) => set({ url: e.target.value })} placeholder="https://<instance>.service-now.com" /></Field>
            <Field label="Table (CI class)" hint="default cmdb_ci_server; e.g. cmdb_ci_computer, cmdb_ci_linux_server"><Input value={f.table} onChange={(e) => set({ table: e.target.value })} /></Field>
            <Field label="Authentication"><Select className="max-w-none" value={f.auth} onChange={(v) => set({ auth: v })} options={[["basic", "Basic — integration user + password"], ["bearer", "Bearer — OAuth access token"]]} /></Field>
            {f.auth === "basic" && <Field label="Integration user" hint="read-only: itil / cmdb_read on the table"><Input value={f.user} onChange={(e) => set({ user: e.target.value })} autoComplete="off" /></Field>}
            <Field label={f.auth === "bearer" ? "Bearer token" : "Password"} hint={s.token_set && !f.token ? "saved — leave blank to keep it" : undefined}>
              <Input type="password" value={f.token} onChange={(e) => set({ token: e.target.value })} placeholder={s.token_set ? "••••••••" : ""} autoComplete="new-password" /></Field>
            <Field label="Filter (sysparm_query)" hint="encoded query, e.g. operational_status=1^install_status!=7"><Input value={f.query} onChange={(e) => set({ query: e.target.value })} spellCheck={false} /></Field>
            <Field label="Schedule"><Select className="max-w-none" value={f.sync_minutes} onChange={(v) => set({ sync_minutes: v })} options={INTERVALS} /></Field>
            <Field label="Page size (sysparm_limit)"><Input type="number" min={1} max={10000} value={f.page_size} onChange={(e) => set({ page_size: e.target.value })} /></Field>
            <Field label="Max CIs per pull" hint="0 = no limit"><Input type="number" min={0} value={f.max_records} onChange={(e) => set({ max_records: e.target.value })} /></Field>
            <Field label="Fields to read (sysparm_fields)" hint="blank = the mapped fields + useful extras"><Input value={f.fields} onChange={(e) => set({ fields: e.target.value })} spellCheck={false} /></Field>
            <Field label="CA certificate path (optional)" hint="PEM file on this console for an internal CA"><Input value={f.ca_path} onChange={(e) => set({ ca_path: e.target.value })} placeholder="/certs/servicenow-ca.pem" /></Field>
            <div className="flex flex-col justify-end gap-2 pb-1">
              <Checkbox checked={f.verify_ssl} onChange={(v) => set({ verify_ssl: v })} label="Verify the TLS certificate" />
              <Checkbox checked={f.skip_known} onChange={(v) => set({ skip_known: v })} label="Add only CIs not already in the LOB inventory (same IP / hostname)" />
            </div>
          </div>
          {test && <Callout tone={test.ok ? "good" : "crit"}>{test.detail}</Callout>}
          <div className="text-[12px] text-muted">Calls only <span className="font-mono">{f.url || "<instance>"}/api/now/table/{f.table || "cmdb_ci_server"}</span> with sysparm_limit / sysparm_offset paging, display values, and retries on HTTP 429 / 5xx. CIs are de-duplicated by sys_id.</div>
        </div>
      )}
      {tab === "map" && (
        <div>
          <p className="mb-3 text-[12.5px] text-fg-2">CMDB field (column name in the table) for each inventory column. Blank = not filled. Reference fields are read as their display value. Unmapped useful fields (support group, business service, location, environment…) are kept as extra columns of the record. The defaults are the usual field names — check them against your instance.</p>
          <div className="grid gap-3 md:grid-cols-2">
            {Object.keys(s.default_mapping).map((k) => (
              <Field key={k} label={labels[k] || k} hint={s.default_mapping[k] ? `default ${s.default_mapping[k]}` : undefined}>
                <Input value={f.mapping[k] || ""} spellCheck={false} placeholder="not mapped" onChange={(e) => set({ mapping: { ...f.mapping, [k]: e.target.value } })} />
              </Field>
            ))}
          </div>
          <div className="mt-3"><Button size="sm" variant="ghost" onClick={() => set({ mapping: { ...s.default_mapping } })}>Reset to defaults</Button></div>
        </div>
      )}
      {tab === "lob" && (
        <div className="space-y-3">
          <p className="text-[12.5px] text-fg-2">Each CI goes to one LOB, read from one CMDB field. Rules are tried in order (exact value or <code>*</code> wildcard, case-insensitive; a rule may read another field); then a LOB whose name equals the value; then the default LOB. CIs that reach no LOB are counted as unmapped and skipped.</p>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="LOB field" hint="e.g. support_group, business_service, company, u_lob"><Input value={f.lob_field} onChange={(e) => set({ lob_field: e.target.value })} spellCheck={false} /></Field>
            <Field label="Default LOB (no rule matched)"><Select className="max-w-none" value={f.default_lob} onChange={(v) => set({ default_lob: v })} placeholder="none — skip the CI" options={lobOpts} /></Field>
          </div>
          <div className="overflow-hidden rounded-xl border border-border">
            <div className="grid grid-cols-[1fr_1.2fr_1fr_36px] gap-2 border-b border-border bg-surface-2 px-3 py-2 text-[11.5px] font-semibold text-muted">
              <span>Field (blank = LOB field)</span><span>Value</span><span>LOB</span><span />
            </div>
            {f.lob_rules.map((r: any, i: number) => {
              const upd = (patch: any) => set({ lob_rules: f.lob_rules.map((x: any, j: number) => (j === i ? { ...x, ...patch } : x)) });
              return (
                <div key={i} className="grid grid-cols-[1fr_1.2fr_1fr_36px] items-center gap-2 border-b border-border px-3 py-2 last:border-0">
                  <Input value={r.field || ""} placeholder={f.lob_field} onChange={(e) => upd({ field: e.target.value })} />
                  <Input value={r.value || ""} placeholder="e.g. Core Network NOC or ent-*" onChange={(e) => upd({ value: e.target.value })} />
                  <Select className="max-w-none" value={r.lob_id ? String(r.lob_id) : ""} onChange={(v) => upd({ lob_id: v })} placeholder="LOB…" options={lobOpts} />
                  <Button size="icon" variant="ghost" title="Remove rule" onClick={() => set({ lob_rules: f.lob_rules.filter((_: any, j: number) => j !== i) })}><Trash2 /></Button>
                </div>
              );
            })}
            {!f.lob_rules.length && <div className="px-3 py-4 text-center text-[12.5px] text-muted">No rules: CIs go to the LOB named like the field value, else the default LOB.</div>}
          </div>
          <Button size="sm" onClick={() => set({ lob_rules: [...f.lob_rules, { field: "", value: "", lob_id: "" }] })}><Plus /> Add rule</Button>
        </div>
      )}
      {tab === "runs" && <Runs />}
      {preview && (
        <div className="mt-4">
          <div className="mb-2 flex items-center gap-2 text-[13px]">
            <b>Preview</b><span className="text-muted">{fmtN(preview.read)} CIs read · {fmtN(preview.rows.length)} mapped · {fmtN(preview.unmapped)} to no LOB · nothing saved</span>
            <Button size="icon" variant="ghost" className="ml-auto" onClick={() => setPreview(null)} title="Close preview"><X /></Button>
          </div>
          <div className="overflow-hidden rounded-xl border border-border">
            <SimpleTable rows={preview.rows} maxHeight="40vh" empty="No CI mapped to a LOB — check the LOB rules" columns={[
              { key: "lob", label: "LOB" }, { key: "ip", label: "IP" }, { key: "node_name", label: "Node name" }, { key: "node_type", label: "Node type" },
              { key: "os", label: "OS" }, { key: "live", label: "Live" }, { key: "domain", label: "Domain" }]} />
          </div>
        </div>
      )}
    </Sheet>
  );
}

function Runs() {
  const { data } = useQuery({ queryKey: ["servicenow-runs"], queryFn: () => api<any>("/api/servicenow/runs", { params: { limit: 50 } }), refetchInterval: 15_000 });
  if (!data) return <Loading />;
  return (
    <div className="overflow-hidden rounded-xl border border-border">
      <SimpleTable rows={data.rows} maxHeight="60vh" empty="No pull yet" columns={[
        { key: "started_at", label: "Started", render: (r: any) => <span title={fmtDt(r.started_at)}>{fmtRel(r.started_at)}</span> },
        { key: "trigger", label: "Trigger", render: (r: any) => <Badge tone="outline">{r.trigger}</Badge> },
        { key: "status", label: "Result", render: (r: any) => <Badge tone={r.status === "ok" ? "good" : "crit"}>{r.status === "ok" ? "OK" : "Error"}</Badge> },
        { key: "records", label: "CIs", num: true, render: (r: any) => fmtN(r.records) },
        { key: "versions", label: "LOB versions", num: true, render: (r: any) => fmtN(r.versions) },
        { key: "delta", label: "Changes", render: (r: any) => <span className="tabular"><span className="text-accent-fg">+{fmtN(r.added)}</span> · <span className="text-crit-fg">−{fmtN(r.removed)}</span> · <span className="text-warn-fg">~{fmtN(r.modified)}</span></span> },
        { key: "message", label: "Detail", wrap: true, render: (r: any) => <span className={cn("text-[12px]", r.status === "ok" ? "text-fg-2" : "text-crit-fg")}>{r.message}</span> },
      ]} />
    </div>
  );
}
