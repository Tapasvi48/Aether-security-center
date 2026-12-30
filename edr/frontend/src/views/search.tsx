"use client";
import * as React from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, Fingerprint, Globe, Monitor, Search as SearchIcon, User } from "lucide-react";
import { useUrlState } from "@/lib/hooks";
import { fmtDt, fmtN, fmtRel } from "@/lib/format";
import { Badge, Card, Empty, PageHeader, SearchInput } from "@/components/ui";
import { EDR_TONE, useAssetSearch } from "@/components/global-search";

const SOURCE_TONE: Record<string, any> = { CrowdStrike: "info", Inventory: "violet", Registry: "neutral", Tenable: "warn" };

/** Global search: one box for hostname / IP / serial / user / agent ID / MAC; each hit opens Asset 360. */
export default function GlobalSearch() {
  const router = useRouter();
  const [state, set] = useUrlState();
  const q = state.q || "";
  const s = useAssetSearch(q, 100);
  const rows: any[] = s.data?.rows || [];
  return (
    <div>
      <PageHeader title="Search" sub="One box for a hostname, IP (exact, earlier IPs of an agent, or a prefix such as 10.20.30.), serial number or asset tag, logged-in user, agent ID or MAC address — across CrowdStrike, the LOB inventories, the asset registry and Tenable. Each result opens Asset 360." />
      <SearchInput big autoFocus value={q} onChange={(v) => set({ q: v || undefined })} placeholder="Hostname, IP, serial, user, agent ID, MAC…" className="mb-4 max-w-3xl" />
      {q.trim().length < 2 ? (
        <Card className="max-w-3xl p-6 text-[13px] text-fg-2">
          <div className="grid gap-3 sm:grid-cols-2">
            {[[Monitor, "Hostname", "PAY-DB-01, or part of it"], [Globe, "IP address", "10.20.30.40, or 10.20.30. for a range"],
              [Fingerprint, "Serial / asset tag", "from CrowdStrike or an inventory column"], [User, "Logged-in user", "CORP\\asha or asha"]].map(([Icon, t, d]: any) => (
              <div key={t} className="flex gap-2.5"><Icon className="mt-0.5 size-4 text-muted" /><div><div className="font-medium text-fg">{t}</div><div className="text-[12px] text-muted">{d}</div></div></div>
            ))}
          </div>
          <p className="mt-4 text-[12px] text-muted">Tip: press Ctrl / ⌘ K anywhere and type — matching assets appear at the top.</p>
        </Card>
      ) : s.isLoading ? <div className="text-[13px] text-muted">Searching…</div> : !rows.length ? (
        <Card className="max-w-3xl"><Empty icon={<SearchIcon className="size-5" />}>Nothing matches “{q}” in any source.</Empty></Card>
      ) : (
        <div className="max-w-5xl">
          <div className="mb-2 text-[12.5px] text-muted">{fmtN(s.data.total)} asset{s.data.total === 1 ? "" : "s"}{s.data.total > rows.length ? ` · showing the best ${rows.length}` : ""}</div>
          <div className="grid gap-2">
            {rows.map((h) => (
              <Card key={(h.ip || "") + "|" + h.title} className="cursor-pointer transition-colors hover:border-accent" >
                <button className="flex w-full items-start gap-3 px-4 py-3 text-left" onClick={() => router.push(h.href)}>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[14px] font-semibold">{h.title}</span>
                      {h.ip && h.ip !== h.title && <span className="font-mono text-[12px] text-fg-2">{h.ip}</span>}
                      {h.edr_status && <Badge tone={EDR_TONE[h.edr_status] || "neutral"}>{h.edr_status}</Badge>}
                      {h.sources.map((x: string) => <Badge key={x} tone={SOURCE_TONE[x] || "outline"}>{x}</Badge>)}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 text-[12px] text-fg-2">
                      {h.lob && <span><span className="text-muted">LOB</span> {h.lob}</span>}
                      {h.os && <span><span className="text-muted">OS</span> {h.os}</span>}
                      {h.serial && <span><span className="text-muted">Serial</span> {h.serial}</span>}
                      {h.user && <span><span className="text-muted">User</span> {h.user}</span>}
                      {h.last_seen && <span title={fmtDt(h.last_seen)}><span className="text-muted">Last seen</span> {fmtRel(h.last_seen)}</span>}
                      {h.hostnames.length > 1 && <span><span className="text-muted">Also</span> {h.hostnames.slice(1, 4).join(", ")}</span>}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-1.5">
                      {h.matches.map((m: any, i: number) => (
                        <span key={i} className="rounded bg-accent-soft px-1.5 py-0.5 text-[11px] text-accent-fg">{m.source} · {m.field}: <b>{m.value}</b></span>
                      ))}
                    </div>
                  </div>
                  <ArrowRight className="mt-1 size-4 shrink-0 text-muted" />
                </button>
              </Card>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
