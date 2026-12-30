"use client";
import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CalendarClock, CalendarX, Coffee, Download, GraduationCap, Link2, LogOut, Pencil, Plane, Siren, UserCheck, Users, Video } from "lucide-react";
import { api, downloadExcel } from "@/lib/api";
import { useUrlState } from "@/lib/hooks";
import { fmtDt, fmtN, today as todayStr } from "@/lib/format";
import { cn } from "@/lib/utils";
import { store } from "@/lib/base";
import { Badge, Button, Callout, Card, CardHeader, Field, FilterSelect, Input, Kpi, KpiGrid, Loading, Modal, PageHeader, Segmented, Select, Tabs, useConfirm } from "@/components/ui";
import { DateRange } from "@/components/date-range";
import { SimpleTable } from "@/components/data-table";

type Meta = { key: string; label: string; tone: any; bar: string; allocatable: boolean };
const ICON: Record<string, React.ReactNode> = {
  available: <UserCheck />, busy: <Siren />, break: <Coffee />, meeting: <Video />, training: <GraduationCap />, leave: <Plane />, offline: <LogOut />,
};
const UNTIL = [["", "No end"], ["15", "15 min"], ["30", "30 min"], ["60", "1 h"], ["time", "Until…"]] as [string, string][];

const p2 = (n: number) => String(n).padStart(2, "0");
const hm = (ts?: string | null) => { if (!ts) return ""; const d = new Date(ts); return `${p2(d.getHours())}:${p2(d.getMinutes())}`; };
export function fmtDur(s?: number | null) {
  if (s == null) return "–";
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  return h < 48 ? `${h}h ${p2(m % 60)}m` : `${Math.round(h / 24)}d`;
}
const since = (ts?: string | null) => (ts ? fmtDur((Date.now() - new Date(ts).getTime()) / 1000) : "–");

/** Analyst attendance: each analyst marks their own status (Active / On break / In meeting / On leave …), with an optional
 *  end time; the live board, today's timeline, history and daily summary. Only Active analysts get SOAR / manual allocations. */
export default function Attendance() {
  const [state, set] = useUrlState();
  const tab = ["timeline", "history", "summary", "leave"].includes(state.tab) ? state.tab : "timeline";
  const { data, error, refetch, isFetching } = useQuery({ queryKey: ["attendance-board"], queryFn: () => api<any>("/api/attendance/board"),
    refetchInterval: 30_000 });
  if (!data) return <Loading error={error} retry={() => refetch()} />;
  const meta: Meta[] = data.statuses;
  const M = Object.fromEntries(meta.map((m) => [m.key, m])) as Record<string, Meta>;
  const c = data.counts;
  return (
    <div>
      <PageHeader title="Analyst attendance"
        sub="Mark your status — Active, Busy, On break, In meeting, Training, On leave or Off shift — with an optional end time. Only Active analysts are given new detections by SOAR and manual allocation; the board refreshes every 30 seconds."
        actions={<>
          {isFetching && <span className="text-xs text-muted">Updating…</span>}
          <Button onClick={() => downloadExcel("/api/attendance/export", { from: state.from, to: state.to, analyst_id: state.analyst, status: state.status })}><Download /> Excel</Button>
        </>} />
      {data.read_only && <Callout tone="info" className="mb-4">Read-only copy: statuses are set on the main console.</Callout>}
      <MyStatus data={data} M={M} meta={meta} />
      <KpiGrid className="mb-4">
        <Kpi label="Active now" value={c.available} tone="good" icon={<UserCheck className="size-3.5" />} foot={`${fmtN(c.allocatable)} can take work · ${fmtN(c.total)} on roster`} />
        <Kpi label="Busy (incident)" value={c.busy} tone="serious" icon={<Siren className="size-3.5" />} />
        <Kpi label="On break" value={c.break} tone="warn" icon={<Coffee className="size-3.5" />} foot={c.overdue ? `${c.overdue} overdue` : undefined} />
        <Kpi label="In meeting" value={c.meeting} tone="info" icon={<Video className="size-3.5" />} />
        <Kpi label="Training" value={c.training} tone="violet" icon={<GraduationCap className="size-3.5" />} />
        <Kpi label="On leave" value={c.leave} icon={<Plane className="size-3.5" />} />
        <Kpi label="Off shift" value={c.offline} icon={<LogOut className="size-3.5" />} />
      </KpiGrid>
      <Board data={data} M={M} meta={meta} />
      <div className="mt-5">
        <Tabs value={tab} onChange={(v) => set({ tab: v })} tabs={[{ id: "timeline", label: "Timeline" }, { id: "history", label: "History" },
          { id: "summary", label: "Daily summary" }, { id: "leave", label: "Planned leave" }]} />
        {tab === "timeline" && <Timeline board={data} M={M} day={state.day} setDay={(d) => set({ day: d })} />}
        {tab === "history" && <History board={data} M={M} meta={meta} state={state} set={set} />}
        {tab === "summary" && <Summary board={data} state={state} set={set} />}
        {tab === "leave" && <LeaveList board={data} />}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ My status */
function useInval() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ predicate: (x) => String(x.queryKey[0]).startsWith("attendance") || ["splunk-analysts", "splunk-socops"].includes(String(x.queryKey[0])) });
}

function untilBody(mode: string, time: string) {
  if (!mode) return {};
  if (mode === "time") {
    if (!time) return {};
    const [h, m] = time.split(":").map(Number);
    const d = new Date(); d.setHours(h, m, 0, 0);
    if (d.getTime() <= Date.now()) d.setDate(d.getDate() + 1);
    return { until: d.toISOString() };
  }
  return { minutes: +mode };
}

function MyStatus({ data, M, meta }: { data: any; M: Record<string, Meta>; meta: Meta[] }) {
  const me = data.me;
  const inval = useInval();
  const [pick, setPick] = React.useState<string>(() => (typeof window !== "undefined" && store.get("attendance-me")) || "");
  const target = me.can_self ? me.analyst_id : me.choose || me.can_admin ? (pick ? +pick : null) : null;
  const mine = data.analysts.find((a: any) => a.id === target);
  const [note, setNote] = React.useState("");
  const [mode, setMode] = React.useState("");
  const [time, setTime] = React.useState("");
  const [leave, setLeave] = React.useState({ from: todayStr(), to: todayStr(), note: "" });
  const [busy, setBusy] = React.useState(false);
  const write = !data.read_only && (me.can_self || me.can_admin);
  const send = async (status: string) => {
    if (!target) return toast.error("Pick who you are first");
    setBusy(true);
    try {
      const body = { status, note, ...(status === "available" || status === "offline" ? {} : untilBody(mode, time)) };
      if (me.can_self) await api("/api/attendance/me", { method: "POST", body });
      else await api(`/api/attendance/analysts/${target}/status`, { method: "PUT", body });
      toast.success(`${mine?.name || "Status"}: ${M[status]?.label}`); setNote(""); inval();
    } catch (e: any) { toast.error(e.message); } finally { setBusy(false); }
  };
  const planLeave = async () => {
    if (!target) return toast.error("Pick who you are first");
    try {
      if (me.can_self) await api("/api/attendance/me", { method: "POST", body: { leave } });
      else await api("/api/attendance/leave", { method: "POST", body: { analyst_id: target, ...leave } });
      toast.success("Leave planned"); setLeave({ from: todayStr(), to: todayStr(), note: "" }); inval();
    } catch (e: any) { toast.error(e.message); }
  };
  if (!write) {
    return <Callout tone="info" className="mb-4">{data.read_only ? "Statuses can't be changed on this copy."
      : "You can see the board. To set your own status, ask an Aether Security Center admin to link your sign-in (" + (me.email || me.username || "your user name") + ") to your roster entry."}</Callout>;
  }
  return (
    <Card className="mb-4">
      <CardHeader title={<span className="flex items-center gap-2"><CalendarClock className="size-4 text-accent" /> My status</span>}
        hint={mine ? <span>{mine.name} · now <b className="text-fg">{M[mine.status]?.label}</b> for {since(mine.since)}{mine.until ? ` · until ${hm(mine.until)}` : ""}</span>
          : me.can_admin && !me.choose ? "your sign-in is not linked to a roster entry — pick a name to set it for someone, or use the board" : "pick who you are"}
        right={!me.can_self ? (
          <Select className="w-48" value={pick} placeholder="I am…" onChange={(v) => { setPick(v); store.set("attendance-me", v); }}
            options={data.analysts.filter((a: any) => a.active).map((a: any) => ({ value: a.id, label: a.name }))} />) : undefined} />
      <div className="flex flex-col gap-3 px-4 pb-4">
        <div className="flex flex-wrap gap-1.5">
          {meta.map((m) => {
            const on = mine?.status === m.key;
            return (
              <button key={m.key} disabled={busy || !target || m.key === "leave"} onClick={() => send(m.key)}
                title={m.key === "leave" ? "Plan leave below (dates)" : m.allocatable ? "Available for new detections" : "Not given new detections"}
                className={cn("inline-flex h-9 items-center gap-1.5 rounded-lg border px-3 text-[13px] font-medium transition-colors [&_svg]:size-4 disabled:opacity-50",
                  on ? "border-accent bg-accent-soft text-accent-fg ring-2 ring-accent/20" : "border-border-strong bg-surface text-fg-2 hover:border-accent hover:text-fg")}>
                <span className={cn("size-2 rounded-full", m.bar)} />{ICON[m.key]}{m.label}
              </button>
            );
          })}
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <Field label="Note (optional)" className="min-w-[260px] flex-1"><Input value={note} maxLength={300} onChange={(e) => setNote(e.target.value)} placeholder="e.g. Lunch, INC-24117 triage, Weekly review…" /></Field>
          <Field label="Until (break, meeting, busy, training)">
            <div className="flex items-center gap-1.5">
              <Segmented value={mode} onChange={setMode} options={UNTIL} />
              {mode === "time" && <Input type="time" className="w-28" value={time} onChange={(e) => setTime(e.target.value)} />}
            </div>
          </Field>
        </div>
        <div className="flex flex-wrap items-end gap-2 border-t border-border pt-3">
          <span className="mb-2 flex items-center gap-1.5 text-[12.5px] font-medium text-fg-2"><Plane className="size-4" /> Plan leave</span>
          <Field label="From"><Input type="date" value={leave.from} onChange={(e) => setLeave({ ...leave, from: e.target.value })} /></Field>
          <Field label="To"><Input type="date" value={leave.to} min={leave.from} onChange={(e) => setLeave({ ...leave, to: e.target.value })} /></Field>
          <Field label="Note" className="min-w-[180px] flex-1"><Input value={leave.note} onChange={(e) => setLeave({ ...leave, note: e.target.value })} placeholder="Annual leave, sick, training course…" /></Field>
          <Button onClick={planLeave} disabled={!target}><CalendarClock /> Plan leave</Button>
          <span className="mb-2 text-[11.5px] text-muted">Shows On leave on those days; back to Off shift after the last day.</span>
        </div>
      </div>
    </Card>
  );
}

/* ------------------------------------------------------------------ Board */
function DayBar({ segs, start, end, M, height = "h-2" }: { segs: any[]; start: string; end: string; M: Record<string, Meta>; height?: string }) {
  const a = new Date(start).getTime(), b = new Date(end).getTime(), span = Math.max(1, b - a);
  return (
    <div className={cn("relative w-full overflow-hidden rounded-full bg-surface-2", height)}>
      {segs.map((s, i) => {
        const x = (new Date(s.from).getTime() - a) / span, w = (new Date(s.to).getTime() - new Date(s.from).getTime()) / span;
        return <span key={i} className={cn("absolute top-0 bottom-0", M[s.status]?.bar || "bg-surface-3")} style={{ left: `${x * 100}%`, width: `${Math.max(w * 100, 0.3)}%` }}
          title={`${M[s.status]?.label || s.status} ${hm(s.from)}–${s.open ? "now" : hm(s.to)}${s.note ? ` · ${s.note}` : ""}`} />;
      })}
    </div>
  );
}

function Board({ data, M, meta }: { data: any; M: Record<string, Meta>; meta: Meta[] }) {
  const inval = useInval();
  const admin = data.me.can_admin;
  const [edit, setEdit] = React.useState<any>(null);
  const setFor = async (id: number, status: string) => {
    try { await api(`/api/attendance/analysts/${id}/status`, { method: "PUT", body: { status } }); inval(); }
    catch (e: any) { toast.error(e.message); }
  };
  const rows = data.analysts.filter((a: any) => a.active);
  return (
    <Card>
      <CardHeader title={<span className="flex items-center gap-2"><Users className="size-4 text-muted" /> Live board</span>} hint={`${data.day} · ${fmtN(rows.length)} analysts · bars show today's statuses`} />
      {!rows.length ? <div className="px-4 pb-4 text-[12.5px] text-muted">No analysts on the roster yet — add your SOC team under Splunk → SOC operations.</div> : (
        <div className="grid gap-3 px-4 pb-4 [grid-template-columns:repeat(auto-fill,minmax(260px,1fr))]">
          {rows.map((a: any) => {
            const m = M[a.status];
            const pct = a.max_load ? Math.min(100, (100 * a.open_load) / a.max_load) : 0;
            return (
              <div key={a.id} className={cn("flex flex-col gap-2 rounded-xl border bg-surface p-3", a.me ? "border-accent" : "border-border", a.overdue && "ring-2 ring-crit/30")}>
                <div className="flex items-start gap-2">
                  <span className={cn("mt-1.5 size-2.5 shrink-0 rounded-full", m?.bar)} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-semibold">{a.name}{a.me && <span className="ml-1.5 text-[11px] font-normal text-accent-fg">(you)</span>}</div>
                    <div className="truncate text-[11.5px] text-muted">{a.shift || "no shift set"}{a.login ? ` · ${a.login}` : ""}</div>
                  </div>
                  {admin && !data.read_only && (
                    <Select className="h-7 w-[140px] shrink-0 pl-2 pr-6 text-xs" value={a.status} onChange={(v) => setFor(a.id, v)} options={meta.map((x) => [x.key, x.label] as [string, string])} />
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone={m?.tone || "neutral"}>{m?.label || a.status}</Badge>
                  <span className="text-[11.5px] text-muted">for {since(a.since)}</span>
                  {a.until && <span className={cn("text-[11.5px]", a.overdue ? "font-semibold text-crit-fg" : "text-muted")}>
                    {a.status === "leave" ? `through ${fmtDt(new Date(new Date(a.until).getTime() - 1000).toISOString()).slice(0, 10)}` : `until ${hm(a.until)}`}{a.overdue && " · overdue"}</span>}
                </div>
                {a.note && <div className="line-clamp-2 text-[12px] text-fg-2" title={a.note}>{a.note}</div>}
                <div className="flex items-center gap-2 text-[11.5px]">
                  <span className="text-muted">Load</span>
                  <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-3"><span className={cn("block h-full rounded-full", pct >= 100 ? "bg-crit" : pct >= 75 ? "bg-warn" : "bg-good")} style={{ width: `${pct}%` }} /></span>
                  <span className="tabular font-medium">{fmtN(a.open_load)} / {fmtN(a.max_load)}</span>
                </div>
                <DayBar segs={a.today} start={data.day_start} end={data.day_end} M={M} />
                <div className="mt-auto flex items-center gap-1.5 border-t border-border pt-2 text-[11px]">
                  {a.allocatable ? <span className="text-good-fg">Can take new detections</span>
                    : <span className="min-w-0 truncate text-muted" title={`Why SOAR / manual allocation skips this analyst: ${a.reason}`}>Skipped: {a.reason}</span>}
                  <span className="ml-auto flex shrink-0 items-center gap-1.5">
                    {a.leave?.length > 0 && !a.leave[0].current && a.status !== "leave" && <Badge tone="outline" title={a.leave[0].note}>Leave {a.leave[0].from_date}</Badge>}
                    {admin && !data.read_only && <button className="rounded p-0.5 text-muted hover:bg-surface-2 hover:text-fg" title="Link to a sign-in" aria-label={`Link ${a.name} to a sign-in`} onClick={() => setEdit(a)}><Link2 className="size-3.5" /></button>}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      )}
      <LinkModal a={edit} onClose={() => setEdit(null)} />
    </Card>
  );
}

function LinkModal({ a, onClose }: { a: any; onClose: () => void }) {
  const inval = useInval();
  const [login, setLogin] = React.useState("");
  React.useEffect(() => setLogin(a?.login || ""), [a]);
  const save = async () => {
    try { await api(`/api/attendance/analysts/${a.id}/login`, { method: "PUT", body: { login } }); toast.success("Saved"); inval(); onClose(); }
    catch (e: any) { toast.error(e.message); }
  };
  return (
    <Modal open={!!a} onOpenChange={(o) => !o && onClose()} title={a ? `Link ${a.name} to a sign-in` : ""}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={save}><Pencil /> Save</Button></>}>
      <Field label="Portal user name or email" hint="When this person signs in through the sign-in portal, My status sets this roster entry. Empty = not linked (their roster email still matches).">
        <Input value={login} onChange={(e) => setLogin(e.target.value)} placeholder={a?.email || "e.g. priya.sharma"} />
      </Field>
    </Modal>
  );
}

/* ------------------------------------------------------------------ Timeline */
function Timeline({ board, M, day, setDay }: { board: any; M: Record<string, Meta>; day?: string; setDay: (d?: string) => void }) {
  const d = day || board.day;
  const { data, error, refetch } = useQuery({ queryKey: ["attendance-timeline", d], queryFn: () => api<any>("/api/attendance/timeline", { params: { day: d } }),
    refetchInterval: d === board.day ? 30_000 : false });
  const hours = [0, 3, 6, 9, 12, 15, 18, 21];
  return (
    <Card>
      <CardHeader title="Timeline" hint="each bar is one day in the SOC's time zone; hover a segment for details"
        right={<Input type="date" className="w-40" value={d} onChange={(e) => setDay(e.target.value || undefined)} />} />
      {!data ? <div className="p-4"><Loading error={error} retry={() => refetch()} /></div> : (
        <div className="px-4 pb-4">
          <div className="mb-1 ml-[170px] flex text-[10.5px] text-muted">
            {hours.map((h) => <span key={h} className="flex-1">{p2(new Date(new Date(data.day_start).getTime() + h * 3600_000).getHours())}:00</span>)}
          </div>
          {!data.rows.length && <div className="py-6 text-center text-[12.5px] text-muted">No statuses recorded on {data.day}</div>}
          {data.rows.map((r: any) => (
            <div key={r.analyst_id} className="flex items-center gap-2.5 border-t border-border py-1.5">
              <span className="w-[160px] truncate text-[12.5px] font-medium">{r.name}</span>
              <DayBar segs={r.segments} start={data.day_start} end={data.day_end} M={M} height="h-4" />
            </div>
          ))}
          <div className="mt-3 flex flex-wrap gap-3 text-[11.5px] text-fg-2">
            {Object.values(M).map((m) => <span key={m.key} className="flex items-center gap-1.5"><span className={cn("size-2.5 rounded-sm", m.bar)} />{m.label}</span>)}
          </div>
        </div>
      )}
    </Card>
  );
}

/* ------------------------------------------------------------------ History */
function History({ board, M, meta, state, set }: { board: any; M: Record<string, Meta>; meta: Meta[]; state: any; set: any }) {
  const page = +(state.page || 1);
  const params = { from: state.from, to: state.to, analyst_id: state.analyst, status: state.status, page, size: 100 };
  const { data, error, refetch } = useQuery({ queryKey: ["attendance-history", params], queryFn: () => api<any>("/api/attendance/history", { params }) });
  const pages = data ? Math.max(1, Math.ceil(data.total / 100)) : 1;
  return (
    <div>
      <Filters board={board} meta={meta} state={state} set={set} withStatus />
      <Card>
        {!data ? <div className="p-4"><Loading error={error} retry={() => refetch()} /></div> : (
          <>
            <SimpleTable rows={data.rows} maxHeight="60vh" empty="No status changes in this range" columns={[
              { key: "started_at", label: "From", render: (r: any) => fmtDt(r.started_at) },
              { key: "ended_at", label: "To", render: (r: any) => r.open ? <Badge tone="info">now</Badge> : fmtDt(r.ended_at) },
              { key: "analyst_name", label: "Analyst", render: (r: any) => <b>{r.analyst_name}</b> },
              { key: "status", label: "Status", render: (r: any) => <Badge tone={M[r.status]?.tone || "neutral"}>{r.label}</Badge> },
              { key: "duration_s", label: "Duration", num: true, render: (r: any) => fmtDur(r.duration_s) },
              { key: "until", label: "Planned until", render: (r: any) => r.until ? fmtDt(r.until) : <span className="text-muted">–</span> },
              { key: "note", label: "Note", wrap: true, render: (r: any) => r.note || <span className="text-muted">–</span> },
              { key: "set_by", label: "Set by", render: (r: any) => <span className="text-[12px]">{r.set_by || "–"}<span className="ml-1 text-muted">({r.source})</span></span> },
            ]} />
            <div className="flex items-center gap-2 border-t border-border px-4 py-2 text-[12px] text-muted">
              {fmtN(data.total)} changes · {data.from} → {data.to}
              <span className="ml-auto flex items-center gap-1.5">
                <Button size="sm" disabled={page <= 1} onClick={() => set({ page: page - 1 })}>Previous</Button>
                <span>Page {page} / {pages}</span>
                <Button size="sm" disabled={page >= pages} onClick={() => set({ page: page + 1 })}>Next</Button>
              </span>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}

function Filters({ board, meta, state, set, withStatus }: { board: any; meta: Meta[]; state: any; set: any; withStatus?: boolean }) {
  return (
    <div className="mb-3 flex flex-wrap items-center gap-2">
      <DateRange label="Days" from={state.from} to={state.to} onChange={(f, t) => set({ from: f, to: t })} />
      <FilterSelect label="Analyst" value={state.analyst} onChange={(v) => set({ analyst: v })} any="Everyone"
        options={board.analysts.map((a: any) => [String(a.id), a.name] as [string, string])} />
      {withStatus && <FilterSelect label="Status" value={state.status} onChange={(v) => set({ status: v })} any="Any"
        options={meta.map((m) => [m.key, m.label] as [string, string])} />}
      <span className="text-[11.5px] text-muted">default: last 7 days</span>
    </div>
  );
}

/* ------------------------------------------------------------------ Daily summary */
function Summary({ board, state, set }: { board: any; state: any; set: any }) {
  const params = { from: state.from, to: state.to, analyst_id: state.analyst };
  const { data, error, refetch } = useQuery({ queryKey: ["attendance-summary", params], queryFn: () => api<any>("/api/attendance/summary", { params }),
    refetchInterval: 60_000 });
  const bar = (r: any) => {
    const tot = Math.max(1, r.available_s + r.busy_s + r.break_s + r.meeting_s + r.training_s);
    return (
      <span className="flex h-2 w-36 overflow-hidden rounded-full bg-surface-3" title="Active · Busy · Break · Meeting · Training">
        {(["available", "busy", "break", "meeting", "training"] as const).map((k) => (
          <span key={k} className={(board.statuses.find((m: Meta) => m.key === k) as Meta)?.bar} style={{ width: `${(100 * r[`${k}_s`]) / tot}%` }} />))}
      </span>
    );
  };
  return (
    <div>
      <Filters board={board} meta={board.statuses} state={state} set={set} />
      <Card>
        {!data ? <div className="p-4"><Loading error={error} retry={() => refetch()} /></div> : (
          <SimpleTable rows={data.rows} maxHeight="60vh" empty="Nothing recorded in this range" columns={[
            { key: "day", label: "Day", render: (r: any) => <span className="tabular">{r.day}</span> },
            { key: "analyst", label: "Analyst", render: (r: any) => <b>{r.analyst}</b> },
            { key: "first_active", label: "First active", render: (r: any) => r.first_active ? hm(r.first_active) : <span className="text-muted">–</span> },
            { key: "last_active", label: "Last active", render: (r: any) => r.last_active ? hm(r.last_active) : <span className="text-muted">–</span> },
            { key: "split", label: "Day split", render: bar },
            { key: "working_s", label: "Working", num: true, render: (r: any) => <b>{fmtDur(r.working_s)}</b> },
            { key: "available_s", label: "Active", num: true, render: (r: any) => fmtDur(r.available_s) },
            { key: "busy_s", label: "Busy", num: true, render: (r: any) => fmtDur(r.busy_s) },
            { key: "break_s", label: "Break", num: true, render: (r: any) => fmtDur(r.break_s) },
            { key: "meeting_s", label: "Meeting", num: true, render: (r: any) => fmtDur(r.meeting_s) },
            { key: "training_s", label: "Training", num: true, render: (r: any) => fmtDur(r.training_s) },
            { key: "on_leave", label: "Leave", render: (r: any) => r.on_leave ? <Badge>On leave</Badge> : "" },
          ]} />
        )}
        <div className="border-t border-border px-4 py-2 text-[11.5px] text-muted">Working = Active + Busy. First / last active = first and last time on duty (Active or Busy) that day, in your browser's time.</div>
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ Planned leave */
function LeaveList({ board }: { board: any }) {
  const inval = useInval();
  const confirm = useConfirm();
  const { data, error, refetch } = useQuery({ queryKey: ["attendance-leave"], queryFn: () => api<any>("/api/attendance/leave") });
  const me = board.me;
  const cancel = async (r: any) => {
    if (!(await confirm({ title: "Cancel leave?", body: `${r.analyst}'s leave ${r.from_date} → ${r.to_date} will be removed from the board.`, ok: "Cancel leave", danger: true }))) return;
    try {
      if (me.can_admin) await api(`/api/attendance/leave/${r.id}`, { method: "DELETE" });
      else await api("/api/attendance/me", { method: "POST", body: { cancel_leave: r.id } });
      toast.success("Leave cancelled"); inval();
    } catch (e: any) { toast.error(e.message); }
  };
  return (
    <Card>
      <CardHeader title="Planned leave" hint="current and upcoming; plan leave under My status" />
      {!data ? <div className="p-4"><Loading error={error} retry={() => refetch()} /></div> : (
        <SimpleTable rows={data.rows} empty="No leave planned" columns={[
          { key: "analyst", label: "Analyst", render: (r: any) => <b>{r.analyst}</b> },
          { key: "from_date", label: "From", render: (r: any) => r.from_date },
          { key: "to_date", label: "To", render: (r: any) => r.to_date },
          { key: "days", label: "Days", num: true, render: (r: any) => fmtN(Math.round((+new Date(r.to_date) - +new Date(r.from_date)) / 86400000) + 1) },
          { key: "current", label: "", render: (r: any) => r.current ? <Badge tone="warn">On leave now</Badge> : <Badge tone="outline">Upcoming</Badge> },
          { key: "note", label: "Note", wrap: true, render: (r: any) => r.note || <span className="text-muted">–</span> },
          { key: "set_by", label: "Planned by", render: (r: any) => <span className="text-[12px]">{r.set_by || "–"}</span> },
          { key: "x", label: "", render: (r: any) => (!board.read_only && (me.can_admin || (me.can_self && r.analyst_id === me.analyst_id))) ? (
            <button className="rounded p-1 text-muted hover:bg-surface-2 hover:text-crit-fg" title="Cancel this leave" onClick={() => cancel(r)}><CalendarX className="size-3.5" /></button>) : null },
        ]} />
      )}
    </Card>
  );
}
