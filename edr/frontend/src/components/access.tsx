"use client";
// Security Center sign-in (who is signed in, Sign out), the laptop's "VM synced" chip and the read-only VM copy banner.
// All stay hidden when the console runs standalone (no portal, no VM copy).
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { CloudOff, Eye, LogOut, RefreshCw, ServerCog } from "lucide-react";
import { api, isPortalUrl } from "@/lib/api";
import { fmtDt, fmtRel } from "@/lib/format";
import { Badge } from "./ui";

export function useMirrorStatus() {
  return useQuery({ queryKey: ["mirror-status"], queryFn: () => api<any>("/api/mirror/status"), staleTime: 30_000, retry: false,
    refetchInterval: (q) => ((q.state.data as any)?.push?.running ? 4_000 : 60_000) });
}

/** Laptop with EDR_MIRROR_URL set: one chip in the top bar, "VM synced 5m ago" / "VM sync failed", linking to Settings. */
export function MirrorChip() {
  const { data } = useMirrorStatus();
  const p = data?.role === "console" ? data.push : null;
  if (!p?.configured) return null;
  const last = [p.last_push_at, p.last_checked_at].filter(Boolean).sort().pop();
  let cls = "border-border text-fg-2", icon = <ServerCog className="size-3.5" />, label = last ? `VM synced ${fmtRel(last)}` : "VM not synced yet";
  let title = `Read-only VM copy at ${p.url}. ${last ? `Last in sync ${fmtDt(last)}.` : "Nothing pushed yet."} Open Settings → VM copy.`;
  if (p.running) { icon = <RefreshCw className="size-3.5 animate-spin" />; label = "Pushing to VM…"; }
  else if (p.last_result === "failed") {
    cls = "border-crit/40 bg-crit-soft text-crit-fg"; icon = <CloudOff className="size-3.5" />; label = "VM sync failed";
    title = `Last push to ${p.url} failed${p.last_failed_at ? ` ${fmtRel(p.last_failed_at)}` : ""}: ${p.last_error || "unknown error"}`;
  }
  return (
    <Link href="/settings/#vm-copy" title={title}
      className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11.5px] font-medium hover:bg-surface-2 sm:flex print:hidden ${cls}`}>
      {icon}<span>{label}</span>
    </Link>
  );
}

export function UserMenu() {
  return <><MirrorChip /><PortalUser /></>;
}

function PortalUser() {
  const me = useQuery({ queryKey: ["auth-me"], queryFn: () => api<any>("/api/auth/me"), staleTime: 300_000, retry: false });
  const d = me.data;
  if (!d || d.source !== "portal") return null;
  const signOut = async () => {
    let to = "/";
    try {
      const r = await api<any>("/api/auth/logout", { method: "POST" });
      if (isPortalUrl(r?.portal)) to = r.portal;
    } catch {}
    window.location.href = to;
  };
  return (
    <div className="flex items-center gap-2 text-[12.5px] text-muted">
      <span className="hidden max-w-[180px] truncate sm:inline" title={d.email || d.user}>{d.name || d.user}</span>
      <Badge tone={d.role === "admin" ? "info" : "neutral"} title="Your role in Aether Security Center (set in the sign-in portal)">{d.role}</Badge>
      <button onClick={signOut} title="Sign out of Aether Security Center"
        className="flex items-center gap-1 rounded-md px-1.5 py-1 hover:bg-surface-2 hover:text-fg">
        <LogOut className="size-3.5" /><span className="hidden md:inline">Sign out</span>
      </button>
    </div>
  );
}

export function MirrorBanner() {
  const st = useMirrorStatus();
  if (st.data?.role !== "mirror") return null;
  const b = st.data.banner || {};
  return (
    <div className="mb-4 flex items-center gap-2 rounded-lg border border-border bg-surface-2 px-3 py-2 text-[12.5px] text-fg-2 print:hidden">
      <Eye className="size-3.5 shrink-0" />
      <span>
        Read-only copy of <b>{b.source || "the laptop console"}</b>,{" "}
        {b.last_snapshot_at ? <>last updated <span title={fmtDt(b.last_snapshot_at)}>{fmtRel(b.last_snapshot_at)}</span></> : "no data received yet"}.
        {" "}Changes are made on the laptop.
      </span>
    </div>
  );
}
