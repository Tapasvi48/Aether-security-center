"use client";
import * as React from "react";
import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ArrowDownRight, ArrowUpRight, Check, Download, Minus, Target, X } from "lucide-react";
import { api, downloadExcel } from "@/lib/api";
import { useMeta, useUrlState } from "@/lib/hooks";
import { fmtN } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Badge, Button, Card, CardHeader, Field, FilterSelect, Input, Kpi, KpiGrid, Loading, Meter, Modal, PageHeader, Segmented } from "@/components/ui";
import { SimpleTable, type Column } from "@/components/data-table";
import { COLORS, Sparkline, TrendLines } from "@/components/charts";

const GRADE_TONE: Record<string, any> = { A: "good", B: "good", C: "warn", D: "serious", E: "crit" };
const CHECKS: [string, string, (t: any) => string][] = [
  ["coverage", "EDR coverage", (t) => `≥ ${t.target_coverage}%`],
  ["offline_pct", "Offline agents", (t) => `≤ ${t.target_offline_pct}% of installed`],
  ["scan_coverage", "Scan coverage", (t) => `≥ ${t.target_scan_coverage}% in ${t.target_scan_days} d`],
  ["crit", "Open critical vulns", (t) => `≤ ${t.target_max_critical}`],
  ["risk_critical", "Critical-risk assets", (t) => `≤ ${t.target_max_risk_critical}`],
];

const pct = (v: any) => (v === null || v === undefined ? "–" : `${v}%`);

/** Delta vs 30 days ago; `goodUp` says whether a rise is an improvement. */
function Delta({ v, goodUp, unit = "" }: { v: number | null | undefined; goodUp: boolean; unit?: string }) {
  if (v === null || v === undefined) return null;
  if (v === 0) return <span className="ml-1 inline-flex items-center text-[11px] text-muted"><Minus className="size-3" /></span>;
  const better = goodUp ? v > 0 : v < 0;
  const Icon = v > 0 ? ArrowUpRight : ArrowDownRight;
  return (
    <span title="change over 30 days" className={cn("ml-1 inline-flex items-center text-[11px] font-medium", better ? "text-good-fg" : "text-crit-fg")}>
      <Icon className="size-3" />{v > 0 ? "+" : ""}{fmtN(v)}{unit}
    </span>
  );
}

function Checks({ r, t }: { r: any; t: any }) {
  return (
    <div className="flex items-center gap-1">
      {CHECKS.map(([k, label, target]) => {
        const v = r.checks?.[k];
        return (
          <span key={k} title={`${label}: target ${target(t)} — ${v === null ? "not measured" : v ? "met" : "missed"}`}
            className={cn("grid size-5 place-items-center rounded-full", v === null ? "bg-surface-3 text-muted" : v ? "bg-good-soft text-good-fg" : "bg-crit-soft text-crit-fg")}>
            {v === null ? <Minus className="size-3" /> : v ? <Check className="size-3" /> : <X className="size-3" />}
          </span>
        );
      })}
      <span className="ml-1 text-[11.5px] tabular text-muted">{r.on_target}/{r.measured}</span>
    </div>
  );
}

/** Roll MSP rows up to one row per LOB (sums, coverage recomputed from the sums). */
function byLob(rows: any[]) {
  const m = new Map<number, any>();
  for (const r of rows) {
    const x = m.get(r.lob_id) || { lob_id: r.lob_id, lob: r.lob, msps: 0, nodes: 0, applicable: 0, installed: 0, online: 0, offline: 0, pending: 0, crit: 0,
      high: 0, crit_high_no_edr: 0, risk_critical: 0, never_scanned: 0, grades: {} as Record<string, number>, on_target: 0, measured: 0 };
    x.msps += 1;
    for (const k of ["nodes", "applicable", "installed", "online", "offline", "pending", "crit", "high", "crit_high_no_edr", "risk_critical", "never_scanned", "on_target", "measured"])
      x[k] += r[k] || 0;
    x.grades[r.grade] = (x.grades[r.grade] || 0) + 1;
    m.set(r.lob_id, x);
  }
  return [...m.values()].map((x) => ({ ...x, coverage: x.applicable ? Math.round((1000 * x.installed) / x.applicable) / 10 : null,
    offline_pct: x.installed ? Math.round((1000 * x.offline) / x.installed) / 10 : null }));
}

export default function Scorecards() {
  const [state, set] = useUrlState();
  const { data: meta } = useMeta();
  const lob = state.lob || "";
  const view = (state.view as "msp" | "lob") || "msp";
  const { data, error, refetch } = useQuery({ queryKey: ["scorecards", lob], queryFn: () => api<any>("/api/scorecards", { params: lob ? { lob } : {} }) });
  const [open, setOpen] = React.useState<string | null>(null);
  const [edit, setEdit] = React.useState(false);
  const trendRef = React.useRef<HTMLDivElement>(null);
  // the trend card opens under a long table: bring it into view
  React.useEffect(() => { if (open) trendRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" }); }, [open]);
  if (!data) return <Loading error={error} retry={() => refetch()} />;
  const t = data.targets, rows: any[] = data.rows;
  const grades: Record<string, number> = rows.reduce((a: Record<string, number>, r) => ({ ...a, [r.grade]: (a[r.grade] || 0) + 1 }), {});
  const allMet = rows.filter((r) => r.measured && r.on_target === r.measured).length;
  const tot = byLob(rows).reduce((a, r) => ({ applicable: a.applicable + r.applicable, installed: a.installed + r.installed, pending: a.pending + r.pending,
    crit: a.crit + r.crit, chne: a.chne + r.crit_high_no_edr }), { applicable: 0, installed: 0, pending: 0, crit: 0, chne: 0 });
  const sel = rows.find((r) => `${r.lob_id}:${r.msp_id}` === open);
  const mspCols: Column[] = [
    { key: "grade", label: "Grade", render: (r) => <Badge tone={GRADE_TONE[r.grade] || "neutral"} className="min-w-7 justify-center text-[12px]">{r.grade}</Badge> },
    { key: "msp", label: "MSP", render: (r) => <div><div className="font-semibold">{r.msp || "Unassigned"}</div><div className="text-[11.5px] text-muted">{r.lob}</div></div> },
    { key: "checks", label: "Targets", render: (r) => <Checks r={r} t={t} /> },
    { key: "coverage", label: "EDR coverage", render: (r) => (
      <div className="w-36">
        <div className="flex items-baseline justify-between text-[12.5px]"><b className="tabular">{pct(r.coverage)}</b><Delta v={r.delta_30d?.coverage} goodUp unit="pp" /></div>
        <Meter value={r.coverage || 0} tone={r.checks?.coverage ? "var(--good)" : "var(--crit)"} />
        <div className="mt-0.5 text-[11px] text-muted">{fmtN(r.installed)} of {fmtN(r.applicable)} · {fmtN(r.pending)} pending</div>
      </div>) },
    { key: "offline_pct", label: "Offline", num: true, render: (r) => <span className={r.checks?.offline_pct === false ? "text-crit-fg" : ""}>{pct(r.offline_pct)}<div className="text-[11px] text-muted">{fmtN(r.offline)} agents</div></span> },
    { key: "scan_coverage", label: "Scan coverage", num: true, render: (r) => <span className={r.checks?.scan_coverage === false ? "text-crit-fg" : ""}>{pct(r.scan_coverage)}<div className="text-[11px] text-muted">{fmtN(r.never_scanned)} never</div></span> },
    { key: "crit", label: "Open critical", num: true, render: (r) => <span><b className={r.checks?.crit === false ? "text-crit-fg" : ""}>{fmtN(r.crit)}</b><Delta v={r.delta_30d?.crit} goodUp={false} /><div className="text-[11px] text-muted">{fmtN(r.high)} high</div></span> },
    { key: "crit_high_no_edr", label: "Crit/high no EDR", num: true, render: (r) => r.crit_high_no_edr ? <b className="text-crit-fg">{fmtN(r.crit_high_no_edr)}</b> : "0" },
    { key: "risk_critical", label: "Critical risk", num: true, render: (r) => <span className={r.checks?.risk_critical === false ? "text-crit-fg" : ""}>{fmtN(r.risk_critical)}</span> },
    { key: "trend", label: "Coverage, 90 d", render: (r) => <Sparkline data={r.trend || []} k="coverage" color={COLORS.s1} /> },
  ];
  const lobCols: Column[] = [
    { key: "lob", label: "LOB", render: (r) => <Link href={`/lob/?id=${r.lob_id}`} className="font-semibold text-accent-fg hover:underline">{r.lob}</Link> },
    { key: "msps", label: "MSPs", num: true },
    { key: "grades", label: "Grades", render: (r) => <div className="flex gap-1">{"ABCDE".split("").filter((g) => r.grades[g]).map((g) => <Badge key={g} tone={GRADE_TONE[g]}>{g} × {r.grades[g]}</Badge>)}</div> },
    { key: "targets", label: "Targets met", num: true, render: (r) => `${r.on_target}/${r.measured}` },
    { key: "coverage", label: "EDR coverage", render: (r) => <div className="w-36"><b className="tabular text-[12.5px]">{pct(r.coverage)}</b><Meter value={r.coverage || 0} /></div> },
    { key: "pending", label: "Pending install", num: true, render: (r) => fmtN(r.pending) },
    { key: "offline_pct", label: "Offline", num: true, render: (r) => pct(r.offline_pct) },
    { key: "crit", label: "Open critical", num: true, render: (r) => fmtN(r.crit) },
    { key: "crit_high_no_edr", label: "Crit/high no EDR", num: true, render: (r) => fmtN(r.crit_high_no_edr) },
    { key: "risk_critical", label: "Critical risk", num: true, render: (r) => fmtN(r.risk_critical) },
  ];
  return (
    <div>
      <PageHeader title="Scorecards"
        sub="Every MSP graded against the same targets — EDR coverage, offline agents, scan coverage, open critical vulnerabilities and critical-risk assets. A = all targets met, each missed target drops one grade."
        actions={<>
          <FilterSelect single label="LOB" value={lob} onChange={(v) => set({ lob: v || undefined })} any="All" options={(meta?.lobs || []).map((l: any) => ({ value: String(l.id), label: l.name }))} />
          <Button onClick={() => downloadExcel("/api/scorecards/export")}><Download /> Export</Button>
        </>} />
      <KpiGrid className="mb-4">
        <Kpi label="MSPs scored" value={rows.length} tone="info" foot={`${fmtN(allMet)} meet every target`} />
        <Kpi label="Grades" value={<div className="flex flex-wrap gap-1 pt-1.5">{"ABCDE".split("").map((g) => <Badge key={g} tone={grades[g] ? GRADE_TONE[g] : "outline"} className="tabular">{g} {fmtN(grades[g] || 0)}</Badge>)}</div>}
          foot="A = every target met" />
        <Kpi label="EDR coverage (all MSPs)" value={pct(tot.applicable ? Math.round((1000 * tot.installed) / tot.applicable) / 10 : null)} tone={tot.applicable && (100 * tot.installed) / tot.applicable >= t.target_coverage ? "good" : "warn"}
          foot={`target ≥ ${t.target_coverage}% · ${fmtN(tot.pending)} pending`} />
        <Kpi label="Open critical vulns" value={tot.crit} tone="crit" foot={`${fmtN(tot.chne)} crit/high hosts without EDR`} />
      </KpiGrid>
      <Card className="mb-4">
        <div className="flex flex-wrap items-center gap-2 px-4 py-3 text-[12.5px]">
          <Target className="size-4 text-muted" /><span className="font-semibold">Targets</span>
          {CHECKS.map(([k, label, target]) => <span key={k} className="rounded-full border border-border bg-surface-2 px-2.5 py-0.5 text-fg-2">{label} <b className="text-fg">{target(t)}</b></span>)}
          <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setEdit(true)}>Change targets</Button>
        </div>
      </Card>
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <Segmented value={view} onChange={(v) => set({ view: v === "msp" ? undefined : v })} options={[["msp", "By MSP"], ["lob", "By LOB"]]} />
        <span className="text-[12px] text-muted">{view === "msp" ? "worst first · click a row for its 90-day trend" : "MSP scores rolled up per LOB"}</span>
      </div>
      <Card>
        {view === "msp"
          ? <SimpleTable rows={rows} columns={mspCols} empty="No MSP with inventory yet" onRowClick={(r: any) => setOpen(`${r.lob_id}:${r.msp_id}` === open ? null : `${r.lob_id}:${r.msp_id}`)} />
          : <SimpleTable rows={byLob(rows)} columns={lobCols} empty="No LOB with inventory yet" />}
      </Card>
      {edit && <TargetsModal t={t} onClose={() => setEdit(false)} />}
      {view === "msp" && sel && (
        <div ref={trendRef} className="scroll-mt-20"><Card className="mt-4">
          <CardHeader title={<span className="flex items-center gap-2">{sel.msp || "Unassigned"} <span className="text-[12px] font-normal text-muted">{sel.lob}</span> <Badge tone={GRADE_TONE[sel.grade]}>Grade {sel.grade}</Badge></span>}
            hint={`daily history · ${sel.trend?.length || 0} days`} right={<Button size="sm" variant="ghost" onClick={() => setOpen(null)}><X /></Button>} />
          {sel.trend?.length > 1 ? (
            <div className="grid gap-4 px-3 pb-3 lg:grid-cols-2">
              <div><div className="px-1 pb-1 text-[12px] font-medium text-fg-2">Coverage and scan coverage (%)</div>
                <TrendLines data={sel.trend} height={220} series={[{ key: "coverage", label: "EDR coverage %", color: COLORS.s1 }, { key: "scan_coverage", label: "Scan coverage %", color: COLORS.s3 }]} /></div>
              <div><div className="px-1 pb-1 text-[12px] font-medium text-fg-2">Open critical, pending install, offline</div>
                <TrendLines data={sel.trend} height={220} series={[{ key: "crit", label: "Open critical", color: COLORS.crit }, { key: "pending", label: "Pending install", color: COLORS.warn }, { key: "offline", label: "Offline", color: COLORS.s5 }]} /></div>
            </div>
          ) : <div className="px-4 pb-4 text-[12.5px] text-muted">No history yet — one point is recorded per day.</div>}
        </Card></div>
      )}
    </div>
  );
}

const TARGET_FIELDS: [string, string][] = [["target_coverage", "EDR coverage at least (%)"], ["target_offline_pct", "Offline agents at most (% of installed)"],
  ["target_scan_coverage", "Scan coverage at least (%)"], ["target_scan_days", "…scanned within (days)"],
  ["target_max_critical", "Open critical vulnerabilities at most"], ["target_max_risk_critical", "Critical-risk assets at most"]];

function TargetsModal({ t, onClose }: { t: any; onClose: () => void }) {
  const qc = useQueryClient();
  const [v, setV] = React.useState<Record<string, string>>(() => Object.fromEntries(TARGET_FIELDS.map(([k]) => [k, String(t[k] ?? "")])));
  const [busy, setBusy] = React.useState(false);
  const save = async () => {
    setBusy(true);
    try {
      await api("/api/settings", { method: "PUT", body: v });
      toast.success("Targets saved — grades recalculated");
      qc.invalidateQueries({ queryKey: ["scorecards"] });
      onClose();
    } catch (e: any) { toast.error(e.message); } finally { setBusy(false); }
  };
  return (
    <Modal open onOpenChange={(o) => !o && onClose()} title="Scorecard targets"
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={save}>Save</Button></>}>
      <p className="mb-3 text-[12.5px] text-fg-2">The same targets apply to every MSP. Grades are recalculated at once; the history is kept.</p>
      <div className="grid gap-3 sm:grid-cols-2">
        {TARGET_FIELDS.map(([k, label]) => (
          <Field key={k} label={label}><Input type="number" min={0} value={v[k]} onChange={(e) => setV({ ...v, [k]: e.target.value })} /></Field>
        ))}
      </div>
    </Modal>
  );
}
