"use client";
import * as React from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { ArrowDownRight, ArrowUpRight, Download, Globe2, Lightbulb, Minus, Printer } from "lucide-react";
import { api, downloadExcel } from "@/lib/api";
import { withBase } from "@/lib/base";
import { useUrlState } from "@/lib/hooks";
import { fmtN, shortDay } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Badge, Button, Card, CardHeader, Input, Kpi, KpiGrid, Loading, Meter, PageHeader } from "@/components/ui";
import { SimpleTable, type Column } from "@/components/data-table";
import { COLORS, TrendLines } from "@/components/charts";

function Delta({ v, goodUp = true, unit = "" }: { v: number | null | undefined; goodUp?: boolean; unit?: string }) {
  if (v === null || v === undefined) return null;
  if (v === 0) return <span className="ml-1 inline-flex items-center text-[11.5px] text-muted"><Minus className="size-3" /></span>;
  const better = goodUp ? v > 0 : v < 0;
  const Icon = v > 0 ? ArrowUpRight : ArrowDownRight;
  return <span title="change on the week before" className={cn("ml-1 inline-flex items-center text-[12px] font-medium", better ? "text-good-fg" : "text-crit-fg")}>
    <Icon className="size-3.5" />{v > 0 ? "+" : ""}{fmtN(v)}{unit}</span>;
}

const pct = (v: any) => (v === null || v === undefined ? "–" : `${v}%`);

/** Weekly summary: fleet health, coverage trend, top gaps per LOB, vulnerabilities — on screen, as Excel, or printable. */
export default function WeeklyReport() {
  const [state, set] = useUrlState();
  const end = state.end || "";
  const { data: r, error, refetch, isFetching } = useQuery({ queryKey: ["weekly", end], queryFn: () => api<any>("/api/reports/weekly", { params: end ? { end } : {} }) });
  if (!r) return <Loading error={error} retry={() => refetch()} />;
  const { period: p, fleet: f, coverage: cov, vulns: v, gaps: g } = r;
  const lobCols: Column[] = [
    { key: "lob", label: "LOB", render: (x) => <Link href={`/lob/?id=${x.lob_id}`} className="font-semibold text-accent-fg hover:underline">{x.lob}</Link> },
    { key: "applicable", label: "Applicable", num: true, render: (x) => fmtN(x.applicable) },
    { key: "installed", label: "Installed", num: true, render: (x) => fmtN(x.installed) },
    { key: "not_installed", label: "No sensor", num: true, render: (x) => x.not_installed ? <b className="text-crit-fg">{fmtN(x.not_installed)}</b> : "0" },
    { key: "coverage", label: "Coverage", render: (x) => <div className="w-40"><div className="flex items-baseline justify-between text-[12.5px]"><b className="tabular">{pct(x.coverage)}</b><Delta v={x.coverage_delta} unit=" pp" /></div><Meter value={x.coverage || 0} tone={(x.coverage || 0) >= 90 ? "var(--good)" : (x.coverage || 0) >= 70 ? "var(--warn)" : "var(--crit)"} /></div> },
  ];
  const gapCols: Column[] = [
    { key: "lob", label: "LOB", render: (x) => <Link href={`/gap-queue/?lob=${x.lob_id}`} className="font-semibold text-accent-fg hover:underline">{x.lob}</Link> },
    { key: "active", label: "Active", num: true, render: (x) => <b>{fmtN(x.active)}</b> },
    { key: "no_sensor", label: "No sensor", num: true, render: (x) => fmtN(x.no_sensor) },
    { key: "stale", label: "Stale", num: true, render: (x) => fmtN(x.stale) },
    { key: "rfm", label: "RFM", num: true, render: (x) => fmtN(x.rfm) },
    { key: "exposed", label: "Exposed", num: true, render: (x) => x.exposed ? <span className="text-crit-fg">{fmtN(x.exposed)}</span> : "0" },
    { key: "top", label: "Top gaps (highest priority)", wrap: true, render: (x) => (
      <div className="flex flex-col gap-0.5">
        {x.top.slice(0, 3).map((t: any) => (
          <Link key={t.ip + t.node_name} href={`/ip-search/?q=${encodeURIComponent(t.ip || t.node_name)}`} className="text-[12px] hover:underline">
            <span className="font-medium">{t.node_name || t.ip}</span> <span className="text-muted">· {t.kind_label}{t.exposed ? " · exposed" : ""}{t.crit ? ` · ${t.crit} crit` : ""} · {t.owner}</span>
          </Link>
        ))}
        {!x.top.length && <span className="text-muted">–</span>}
      </div>) },
  ];
  return (
    <div>
      <PageHeader title="Weekly report"
        sub={<>Week <b>{p.start}</b> to <b>{p.end}</b> (UTC), compared with {p.prev_start} to {p.prev_end}. Fleet health, EDR coverage trend, the top coverage gaps per LOB and the vulnerability trend.</>}
        actions={<>
          <label className="flex items-center gap-1.5 text-[12.5px] text-muted">Week ending
            <Input type="date" value={end || p.end} max={new Date().toISOString().slice(0, 10)} onChange={(e) => set({ end: e.target.value || undefined })} className="w-38" />
          </label>
          {isFetching && <span className="text-xs text-muted">Updating…</span>}
          <Button onClick={() => downloadExcel("/api/reports/weekly/export", end ? { end } : {})}><Download /> Excel</Button>
          <Button variant="primary" onClick={() => window.open(withBase("/api/reports/weekly/html") + (end ? `?end=${end}` : ""), "_blank", "noopener")}><Printer /> Printable</Button>
        </>} />
      <KpiGrid className="mb-4">
        <Kpi label="EDR coverage" value={<span>{pct(cov.coverage)}<Delta v={cov.coverage_delta} unit=" pp" /></span>} tone="info" foot={`${fmtN(cov.installed)} of ${fmtN(cov.applicable)} · ${fmtN(cov.pending)} pending`} />
        <Kpi label="Agents online" value={<span>{pct(f.online_pct)}<Delta v={f.online_pct_delta} unit=" pp" /></span>} tone="good" foot={`${fmtN(f.online)} of ${fmtN(f.total)} in the console`} />
        <Kpi label="Open coverage gaps" value={g.active} tone="warn" href="/gap-queue/" foot={`${fmtN(g.by_kind.no_sensor)} no sensor · ${fmtN(g.by_kind.stale)} stale · ${fmtN(g.by_kind.rfm)} RFM`} />
        <Kpi label="Open critical (VA)" value={<span>{fmtN(v.open_crit)}<Delta v={v.crit_delta} goodUp={false} /></span>} tone="crit" foot={`${fmtN(v.open_high)} high · ${fmtN(v.hosts_crit_high)} hosts`} />
        <Kpi label="New installs" value={f.new_installs} foot={`week before ${fmtN(f.new_installs_prev)} · ${fmtN(f.removed)} removed`} />
        <Kpi label="Internet-exposed gaps" value={g.exposed} tone={g.exposed ? "crit" : "neutral"} href="/gap-queue/?exposed=1" icon={<Globe2 className="size-3.5" />} />
      </KpiGrid>
      <Card className="mb-4">
        <CardHeader title={<span className="flex items-center gap-2"><Lightbulb className="size-4 text-warn" /> Highlights</span>} />
        <ul className="list-disc space-y-1 px-4 pb-4 pl-9 text-[13px] text-fg-2">{r.highlights.map((h: string) => <li key={h}>{h}</li>)}</ul>
      </Card>
      <div className="mb-4 grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader title="Fleet health" hint="agents in the console, daily · 8 weeks" right={<span className="text-[12px] text-muted">{fmtN(f.rfm)} RFM · {fmtN(f.contained)} contained · {fmtN(f.went_offline)} went offline this week</span>} />
          <div className="px-3 pb-3">{f.daily.length > 1 ? <TrendLines data={f.daily} height={220} xFmt={shortDay}
            series={[{ key: "online", label: "Online", color: COLORS.good }, { key: "offline", label: "Offline", color: COLORS.warn }, { key: "total", label: "Total", color: COLORS.s1 }]} />
            : <div className="px-1 pb-2 text-[12.5px] text-muted">No daily history yet — one point is recorded per CrowdStrike sync day.</div>}</div>
        </Card>
        <Card>
          <CardHeader title="EDR coverage trend" hint="all LOBs, daily · 8 weeks" />
          <div className="px-3 pb-3">{cov.daily.length > 1 ? <TrendLines data={cov.daily} height={220} xFmt={shortDay}
            series={[{ key: "coverage", label: "Coverage %", color: COLORS.s1 }]} />
            : <div className="px-1 pb-2 text-[12.5px] text-muted">No coverage history yet — one point is recorded per day.</div>}</div>
        </Card>
      </div>
      <Card className="mb-4">
        <CardHeader title="Coverage by LOB" hint="now, and the change on the week before" />
        <SimpleTable rows={cov.by_lob} columns={lobCols} empty="No LOB inventory yet" />
      </Card>
      <Card className="mb-4">
        <CardHeader title="Top coverage gaps per LOB" hint={<>{fmtN(g.by_status.acknowledged)} acknowledged · {fmtN(g.by_status.exception)} exceptions{g.expired_exceptions ? <> · <Badge tone="crit">{fmtN(g.expired_exceptions)} expired</Badge></> : null}</>}
          right={<Link href="/gap-queue/" className="text-[12.5px] text-accent-fg hover:underline">Open the gap work queue</Link>} />
        <SimpleTable rows={g.by_lob.filter((x: any) => x.active)} columns={gapCols} empty="No coverage gaps" />
      </Card>
      <Card>
        <CardHeader title="Vulnerabilities" hint={`this week: ${fmtN(v.new_crit + v.new_high)} new critical / high, ${fmtN(v.fixed_crit + v.fixed_high)} fixed`}
          right={<span className="text-[12px] text-muted">Spotlight {fmtN(v.spotlight_open)} open · {fmtN(v.spotlight_kev)} CISA KEV · {fmtN(v.crit_high_no_edr)} crit/high hosts without EDR</span>} />
        <div className="px-3 pb-3">{v.daily.length > 1 ? <TrendLines data={v.daily} height={220} xFmt={shortDay}
          series={[{ key: "crit", label: "Open critical", color: COLORS.crit }, { key: "high", label: "Open high", color: COLORS.serious }]} />
          : <div className="px-1 pb-2 text-[12.5px] text-muted">No vulnerability history yet — one point is recorded per day.</div>}</div>
      </Card>
    </div>
  );
}
