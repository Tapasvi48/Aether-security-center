"use client";
import { GitCompareArrows } from "lucide-react";
import { useMeta, useUrlState } from "@/lib/hooks";
import { Callout, FilterSelect, PageHeader, SearchInput } from "@/components/ui";
import { DataTable, type Column } from "@/components/data-table";
import { EmptyState, HostLink, Mono, When } from "@/components/badges";

/** Inventory nodes that may be a CrowdStrike agent: the IP is on one of the agent's NICs and the hostnames are close
 *  (abc / abc1, with no other abc<n> anywhere). For review only - these are not counted as installed anywhere. */
export default function PossibleMatches() {
  const [state, set, replaceAll] = useUrlState();
  // the LOB list comes from the shared (cached) meta call, not the much heavier feasibility endpoint
  const { data: meta } = useMeta();
  const cols: Column[] = [
    { key: "lob", label: "LOB", render: (r) => <b>{r.lob}</b> },
    { key: "ip", label: "Inventory IP", render: (r) => <Mono>{r.ip}</Mono> },
    { key: "node_name", label: "Inventory name", render: (r) => <b>{r.node_name}</b> },
    { key: "cs_hostname", label: "CrowdStrike host", render: (r) => <HostLink aid={r.aid}>{r.cs_hostname}</HostLink> },
    { key: "cs_connection_ip", label: "Connection IP", render: (r) => <Mono>{r.cs_connection_ip}</Mono> },
    { key: "cs_local_ip", label: "Local IP", render: (r) => <Mono>{r.cs_local_ip}</Mono> },
    { key: "online_state", label: "State", render: (r) => r.online_state ? <span className={r.online_state === "online" ? "text-good-fg" : "text-fg-2"}>{r.online_state}</span> : "–" },
    { key: "last_seen", label: "Last seen", render: (r) => (r.last_seen ? <When ts={r.last_seen} /> : "–") },
    { key: "reason", label: "Why it may match", render: (r) => <span className="block max-w-[320px] truncate text-[12px] text-fg-2" title={r.reason}>{r.reason}</span> },
  ];
  return (
    <div>
      <PageHeader title="Possible matches"
        sub="Inventory nodes whose IP is on a CrowdStrike agent's NIC (not its connection IP) and whose name is only close to the agent's — e.g. abc and abc1, when no abc2 / abc3 exists in CrowdStrike or the inventories." />
      <Callout className="mb-4">For review only: these are <b>not</b> counted as installed anywhere. If one is right, fix the node name or IP in the inventory so it matches exactly.</Callout>
      <DataTable endpoint="/api/match-candidates" exportPath="/api/match-candidates/export" columns={cols} state={state} setState={set}
        storageKey="possible-matches" noun="possible matches"
        emptyText={state.q || state.lob ? undefined : <EmptyState className="py-0" icon={<GitCompareArrows />} title="No near-matches to review">Every inventory node either matches a CrowdStrike agent exactly or has no agent with a similar name on the same IP.</EmptyState>} rowKey={(r: any) => `${r.lob_id}|${r.item_key}|${r.aid}`} onReset={() => replaceAll({})}
        filters={<>
          <SearchInput className="w-[260px]" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="IP or hostname" />
          <FilterSelect label="LOB" value={state.lob} onChange={(v) => set({ lob: v })} any="All" options={(meta?.lobs || []).map((l: any) => ({ value: l.id, label: l.name }))} />
        </>} />
    </div>
  );
}
