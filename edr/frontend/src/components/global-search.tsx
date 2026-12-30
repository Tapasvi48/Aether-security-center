"use client";
// Global search (hostname, IP, serial, user, agent ID, MAC) across CrowdStrike, the inventories, the registry and Tenable.
// AssetSearchGroup goes into the command palette (Ctrl/⌘ K); the full list is the /search/ page.
import * as React from "react";
import { Command } from "cmdk";
import { useQuery } from "@tanstack/react-query";
import { Globe, Search } from "lucide-react";
import { api } from "@/lib/api";
import { fmtN } from "@/lib/format";
import { Badge, type Tone } from "./ui";

export const EDR_TONE: Record<string, Tone> = { Online: "good", Offline: "warn", Removed: "neutral", "Not Installed": "crit", Hidden: "neutral" };

export function useAssetSearch(q: string, limit = 25, enabled = true) {
  return useQuery({ queryKey: ["global-search", q, limit], queryFn: () => api<any>("/api/search", { params: { q, limit } }),
    enabled: enabled && q.trim().length >= 2, staleTime: 30_000 });
}

/** "matched Serial number: SN123" — the first match of a hit, as a short line. */
export function matchText(hit: any) {
  const m = hit.matches?.[0];
  return m ? `${m.field}: ${m.value}` : "";
}

export function AssetSearchGroup({ q, open, go }: { q: string; open: boolean; go: (href: string) => void }) {
  const s = useAssetSearch(q, 8, open);
  if (q.trim().length < 2) return null;
  const rows: any[] = s.data?.rows || [];
  return (
    <Command.Group heading={`Assets${s.data ? ` · ${fmtN(s.data.total)} found` : ""}`} className="text-[11px] text-muted [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5">
      {rows.map((h) => (
        <Command.Item key={(h.ip || "") + "|" + h.title} value={"asset " + h.href} onSelect={() => go(h.href)}
          className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] text-fg-2 data-[selected=true]:bg-accent-soft data-[selected=true]:text-fg [&_svg]:size-4 [&_svg]:text-muted">
          <Globe />
          <span className="font-medium text-fg">{h.title}</span>
          {h.ip && h.ip !== h.title && <span className="font-mono text-[11.5px] text-muted">{h.ip}</span>}
          <span className="truncate text-[11.5px] text-muted">{matchText(h)}</span>
          {h.edr_status && <span className="ml-auto"><Badge tone={EDR_TONE[h.edr_status] || "neutral"}>{h.edr_status}</Badge></span>}
        </Command.Item>
      ))}
      <Command.Item value={"search-all " + q} onSelect={() => go(`/search/?q=${encodeURIComponent(q.trim())}`)}
        className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] text-fg-2 data-[selected=true]:bg-accent-soft data-[selected=true]:text-fg [&_svg]:size-4 [&_svg]:text-muted">
        <Search /> Search everywhere for <b>{q.trim()}</b> <span className="text-[11.5px] text-muted">hostname, IP, serial, user, agent ID, MAC</span>
      </Command.Item>
    </Command.Group>
  );
}
