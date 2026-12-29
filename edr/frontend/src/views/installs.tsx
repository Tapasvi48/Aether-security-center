"use client";
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { useUrlState } from "@/lib/hooks";
import { daysAgo, fillDays, pct, today } from "@/lib/format";
import { Card, CardHeader, Input, Kpi, KpiGrid, PageHeader, Segmented } from "@/components/ui";
import { COLORS, DayBars } from "@/components/charts";
import { HostTable } from "@/components/host-table";

const PRESETS: [string, string, () => [string, string]][] = [
  ["0", "Today", () => [today(), today()]], ["1", "Yesterday", () => [daysAgo(1), daysAgo(1)]],
  ["6", "7 days", () => [daysAgo(6), today()]], ["29", "30 days", () => [daysAgo(29), today()]], ["89", "90 days", () => [daysAgo(89), today()]],
];

export default function Installs() {
  const defaults = React.useMemo(() => ({ first_from: daysAgo(6), first_to: today(), sort: "first_seen", dir: "desc" }), []);
  const [state, set, replaceAll] = useUrlState(defaults);
  const from = state.first_from || daysAgo(6), to = state.first_to || today();
  const { data } = useQuery({ queryKey: ["series", "installs", from, to], queryFn: () => api<any>("/api/series", { params: { kind: "installs", start: from, end: to } }) });
  const rows: any[] = React.useMemo(() => (data ? fillDays(data.rows, from, to, ["n", "still_active", "reinstalls"]) : []), [data, from, to]);
  const k = React.useMemo(() => {
    const sum = (f: string) => rows.reduce((a, r) => a + (r[f] || 0), 0);
    const peak = rows.reduce((a: any, r) => (!a || r.n > a.n ? r : a), null);
    return { tot: sum("n"), active: sum("still_active"), re: sum("reinstalls"), peak, days: rows.length || 1 };
  }, [rows]);
  const preset = PRESETS.find(([, , f]) => { const [a, b] = f(); return a === from && b === to; })?.[0] || "custom";
  return (
    <div>
      <PageHeader
        title="New installs"
        sub="CrowdStrike agents by first-seen (install) date; click a bar or tile to filter."
        actions={<>
          <Segmented value={preset} onChange={(v) => { const p = PRESETS.find((x) => x[0] === v); if (p) { const [a, b] = p[2](); set({ first_from: a, first_to: b }); } }}
            options={PRESETS.map(([k, l]) => [k, l] as [string, string])} />
          <Input type="date" value={from} onChange={(e) => set({ first_from: e.target.value })} className="w-[150px]" />
          <span className="text-muted">→</span>
          <Input type="date" value={to} onChange={(e) => set({ first_to: e.target.value })} className="w-[150px]" />
        </>}
      />
      <KpiGrid>
        <Kpi label="New agents" value={data ? k.tot : "–"} tone="info" foot={`${from} → ${to}`} active={state.reinstall !== "1"} onClick={() => set({ reinstall: undefined })} />
        <Kpi label="Still in the console" value={data ? k.active : "–"} tone="good" foot={k.tot ? `${pct(k.active, k.tot)}% of new agents` : "of the new agents"} />
        <Kpi label="Removed since" value={data ? k.tot - k.active : "–"} tone="warn" foot="installed in range, gone now" />
        <Kpi label="Reinstalls" value={data ? k.re : "–"} tone="violet" foot="replaced an older agent on the machine" active={state.reinstall === "1"}
          onClick={() => set({ reinstall: state.reinstall === "1" ? undefined : "1" })} />
        <Kpi label="Busiest day" value={k.peak?.n ? k.peak.n : "–"} foot={k.peak?.n ? `${k.peak.day} · avg ${(k.tot / k.days).toFixed(1)} / day` : "no installs in range"} />
      </KpiGrid>
      <Card className="mt-4">
        <CardHeader title="Installs per day" hint={`${from} → ${to} · click a bar to filter`} />
        <div className="px-3 pb-3">
          <DayBars data={rows} height={170} series={[{ key: "n", label: "New agents", color: COLORS.s1 }]}
            onClick={(r) => set({ first_from: r.day, first_to: r.day })} />
        </div>
      </Card>
      <div className="mt-4">
        <HostTable state={state} set={set} reset={() => replaceAll({})} defaults={defaults} fixed={{ state: "all" }} storageKey="installs" title={state.reinstall === "1" ? "Reinstalls first seen in range" : "Agents first seen in range"} />
      </div>
    </div>
  );
}
