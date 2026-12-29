"use client";
// Security Center sign-in (who is signed in, Sign out) and the read-only VM copy banner. Both stay hidden when the
// console runs standalone (no portal, not a mirror).
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { Eye, LogOut } from "lucide-react";
import { api } from "@/lib/api";
import { fmtDt, fmtRel } from "@/lib/format";
import { Badge } from "./ui";

export function UserMenu() {
  const me = useQuery({ queryKey: ["auth-me"], queryFn: () => api<any>("/api/auth/me"), staleTime: 300_000, retry: false });
  const d = me.data;
  if (!d || d.source !== "portal") return null;
  const signOut = async () => {
    let to = "/";
    try {
      const r = await api<any>("/api/auth/logout", { method: "POST" });
      if (r?.portal) to = r.portal;
    } catch {}
    window.location.href = to;
  };
  return (
    <div className="flex items-center gap-2 text-[12.5px] text-muted">
      <span className="hidden max-w-[180px] truncate sm:inline" title={d.email || d.user}>{d.name || d.user}</span>
      <Badge tone={d.role === "admin" ? "info" : "neutral"} title="Your role in the EDR console (set in the Security Center portal)">{d.role}</Badge>
      <button onClick={signOut} title="Sign out of the EDR console"
        className="flex items-center gap-1 rounded-md px-1.5 py-1 hover:bg-surface-2 hover:text-fg">
        <LogOut className="size-3.5" /><span className="hidden md:inline">Sign out</span>
      </button>
    </div>
  );
}

export function MirrorBanner() {
  const st = useQuery({ queryKey: ["mirror-status"], queryFn: () => api<any>("/api/mirror/status"), staleTime: 60_000, refetchInterval: 120_000, retry: false });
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
