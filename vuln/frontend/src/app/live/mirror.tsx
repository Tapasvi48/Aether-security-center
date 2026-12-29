/**
 * Laptop -> VM sync (docs/sync.md). On the VM's read-only copy (VULN_ROLE=mirror) every page shows a small banner:
 * "Read-only copy of the laptop, last updated <time>". GET /api/mirror/status says whether this console is the copy
 * and when the laptop's data last arrived; on a laptop (or an older backend without the endpoint) nothing shows.
 * Changes made here are refused by the backend (403 "mirror_read_only"): they are made on the laptop.
 */
import { useEffect, useState } from "react";
import { backendFetch } from "../data/platform";
import { isLive } from "./sync";

interface MirrorStatus {
  role: "mirror" | "console";
  read_only: boolean;
  banner?: { last_updated_at?: string | null; snapshot_created_at?: string | null; source?: string };
}

const REFRESH_MS = 60 * 1000;

function when(iso?: string | null): string {
  if (!iso) return "not yet";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

/** True when an API error is the read-only copy's refusal (403 "mirror_read_only"). */
export function isMirrorRefusal(err: unknown): boolean {
  const text = err instanceof Error ? err.message : String(err ?? "");
  return /mirror_read_only|read-only copy of the laptop/i.test(text);
}

/** The banner at the top of every page on the VM's read-only copy. */
export function MirrorBanner() {
  const [st, setSt] = useState<MirrorStatus | null>(null);
  useEffect(() => {
    if (!isLive()) return undefined;
    let alive = true;
    const load = () =>
      backendFetch<MirrorStatus>("/api/mirror/status", { background: true }).then((r) => {
        if (alive && r.ok && r.data) setSt(r.data);
      });
    void load();
    const timer = window.setInterval(() => void load(), REFRESH_MS);
    return () => { alive = false; window.clearInterval(timer); };
  }, []);
  if (!st?.read_only) return null;
  const from = st.banner?.source ? ` (${st.banner.source})` : "";
  return (
    <div className="mirror-banner" role="status" title={`Changes are made on the laptop${from} and reach this copy with the next sync.`}
      style={{ margin: "0 0 12px", padding: "6px 12px", borderRadius: 8, fontSize: 13, background: "var(--surface-2, rgba(37,99,235,.08))",
        color: "var(--ink-2)", border: "1px solid var(--line, rgba(37,99,235,.25))" }}>
      Read-only copy of the laptop, last updated {when(st.banner?.last_updated_at)}
    </div>
  );
}
