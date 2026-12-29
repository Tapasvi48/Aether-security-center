"use client";
import * as React from "react";
import { Download, ListChecks, Play } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { fmtDt, fmtN } from "@/lib/format";
import { withBase } from "@/lib/base";
import { Badge, Button, Card, CardHeader, Chip, PageHeader, type Tone } from "@/components/ui";
import { SimpleTable } from "@/components/data-table";
import { EmptyState, HostLink, Mono, SevCounts, When } from "@/components/badges";

const TONE: Record<string, Tone> = { Online: "good", "Online (stale)": "warn", Offline: "serious", Removed: "crit", Hidden: "crit", "Not Found": "crit", "IP seen in history only": "violet", Unknown: "neutral" };

export default function Lookup() {
  const [text, setText] = React.useState("");
  const [res, setRes] = React.useState<any>(null);
  const [loading, setLoading] = React.useState(false);
  const [filter, setFilter] = React.useState("");
  const count = text.split(/[\s,;]+/).filter(Boolean).length;
  const run = async () => {
    setLoading(true);
    try { setRes(await api("/api/lookup", { method: "POST", body: { text } })); setFilter(""); }
    catch (e: any) { toast.error(e.message); } finally { setLoading(false); }
  };
  const exportXlsx = async () => {
    try {
      const r = await fetch(withBase("/api/lookup/export"), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) });
      if (!r.ok) {
        // an error answer (JSON {detail}) must not be saved as bulk_lookup.xlsx
        const j = await r.json().catch(() => null);
        const d = j && (j.message || j.detail);
        throw new Error(typeof d === "string" ? d : `Export failed (${r.status} ${r.statusText})`);
      }
      const blob = await r.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "bulk_lookup.xlsx";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (e: any) {
      toast.error(e.message || "Export failed");
    }
  };
  const rows = (res?.rows || []).filter((r: any) => !filter || r.status === filter);
  return (
    <div>
      <PageHeader title="Bulk lookup" sub="Paste IPs or hostnames from a ticket, audit or scan; each is checked against CrowdStrike (current, removed, NIC history) and LOB inventories." />
      <div className="grid gap-4 xl:grid-cols-[380px_minmax(0,1fr)]">
        <Card className="flex flex-col p-4">
          <textarea value={text} onChange={(e) => setText(e.target.value)} rows={16}
            placeholder={"10.20.34.17\nCORP-WS-0369\n10.30.12.4, PAY-SRV-0012\n…"}
            className="w-full flex-1 resize-y rounded-lg border border-border-strong bg-surface p-3 font-mono text-[12.5px] outline-none focus:outline-2 focus:outline-accent" />
          <div className="mt-3 flex items-center gap-2">
            <span className="text-xs text-muted tabular">{fmtN(count)} {count === 1 ? "entry" : "entries"}</span>
            <div className="flex-1" />
            <Button variant="ghost" disabled={!text && !res} onClick={() => { setText(""); setRes(null); }}>Clear</Button>
            <Button variant="primary" loading={loading} disabled={!count} onClick={run}><Play /> Check</Button>
          </div>
        </Card>
        <Card className="min-w-0 overflow-hidden">
          <CardHeader title="Results" hint={res ? `${fmtN(res.total)} entries` : undefined} right={res && <Button size="sm" onClick={exportXlsx}><Download /> Excel</Button>} />
          {!res ? (
            <EmptyState icon={<ListChecks />} title="No lookup run yet" className="py-16"
              action={!count ? <Button size="sm" onClick={() => setText("10.20.0.95\nPAY-APP-105\n10.10.0.153")}>Try an example</Button> : <Button size="sm" variant="primary" loading={loading} onClick={run}><Play /> Check {fmtN(count)} entries</Button>}>
              Paste one entry per line (or separated by commas) on the left, then press Check. Results can be exported to Excel.
            </EmptyState>
          ) : (
            <>
              <div className="flex flex-wrap gap-1.5 px-4 pb-3">
                <Chip on={!filter} onClick={() => setFilter("")} count={res.total}>All</Chip>
                {Object.entries(res.summary).map(([s, n]) => <Chip key={s} on={filter === s} onClick={() => setFilter(filter === s ? "" : s)} count={n as number}>{s}</Chip>)}
              </div>
              <SimpleTable rows={rows} maxHeight="calc(100vh - 300px)" columns={[
                { key: "term", label: "Input", render: (r: any) => <Mono>{r.term}</Mono> },
                { key: "status", label: "EDR status", render: (r: any) => <Badge tone={TONE[r.status] || "neutral"}>{r.status}</Badge> },
                { key: "hostname", label: "Falcon host", render: (r: any) => r.aid ? <HostLink aid={r.aid}>{r.hostname || r.aid}</HostLink> : "–" },
                { key: "local_ip", label: "Current IP", render: (r: any) => <Mono>{r.local_ip}</Mono> },
                { key: "last_seen", label: "Last seen", render: (r: any) => r.last_seen ? <When ts={r.last_seen} /> : "–" },
                { key: "agents", label: "Agents", num: true, render: (r: any) => r.total_agents > 1 ? <Badge tone="serious">{r.active_agents} active / {r.total_agents}</Badge> : r.total_agents || "" },
                { key: "os_version", label: "OS" },
                { key: "lobs", label: "LOB" },
                { key: "inv_edr_installed", label: "Inv. EDR installed" },
                { key: "inv_verification", label: "Inv. verification" },
                { key: "vulns", label: "Open C / H / M / L", render: (r: any) => <SevCounts c={r.crit} h={r.high} m={r.med} l={r.low} /> },
                { key: "last_scan", label: "Last scan", render: (r: any) => r.last_scan ? fmtDt(r.last_scan) : <span className="text-muted">Never</span> },
              ]} />
            </>
          )}
        </Card>
      </div>
    </div>
  );
}
