/**
 * Shared pieces for the External ASM dashboards (Overview, Insights, Anomalies, AI center, Graph):
 * server response types for the aggregate routes, a one-shot GET hook, the KPI stat tile and a few
 * demo-mode equivalents of the server's analytics so both modes render through the same components.
 */
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { cx } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { easmFetch } from "../../live/easm";
import { hostIdFor, type EaSev } from "../../data/easm";
import { openEntity, agoShort, dateTime, fmtN } from "./common";
import { type Ea } from "./store";
import "./css/dash.css";

/* ---------------------------------------------------------------- server shapes (backend/app/easm/server.py, ml.py) */
export interface EvCounts { active?: number; passive?: number; unverified?: number }
export interface SrvSurface { targets?: number; hosts?: number; open_ports?: number; vulns?: number }
export interface SrvScanRow { id: number; target_id?: number | null; scope?: string; kind?: string; profile?: string; status?: string; started_at?: string; finished_at?: string | null; ips_total?: number; ips_up?: number; ports_found?: number; vulns_found?: number; changes?: number; message?: string; trigger?: string }
export interface SrvQueueTarget { id: number; label: string; value: string; profile?: string; enabled?: number; schedule_minutes?: number; last_scan_at?: string | null; last_scan_status?: string | null; last_scan_id?: number | null; status: string; phase?: string; recurring?: boolean; overall?: number }
export interface SrvOverview {
  targets?: { n?: number | null; enabled?: number | null };
  hosts_up?: number; open_ports?: number; risky_ports?: number; web?: number; alerts_open?: number; changes_7d?: number; scanning?: boolean;
  vulns?: { total?: number | null; confirmed?: number | null; critical?: number | null; high?: number | null; medium?: number | null; low?: number | null; info?: number | null; kev?: number | null };
  evidence?: { ports?: EvCounts; vulns?: EvCounts; web?: EvCounts; hosts?: EvCounts };
  tls_stats?: { expired?: number; month?: number; quarter?: number; healthy?: number; total?: number };
  by_target?: { label: string; value: string; hosts: number; top_risk: number; ports: number }[];
  by_asn?: { asn: string; holder: string; hosts: number; top_risk: number; ports: number }[];
  by_owner?: { org: string; country: string; hosts: number; top_risk: number }[];
  categories?: { category: string; n: number }[];
  top_cves?: { vuln_id: string; name: string; severity: string; cvss: number | null; kev: number; epss: number | null; hosts: number }[];
  tls_grades?: { grade: string; n: number }[];
  telecom?: { exposures?: number | null; hosts?: number | null; critical?: number | null };
  assets?: { assets?: number; domains?: number; exposed_ips?: number; apis?: number; web?: number; shadow_it?: number | null; identities?: number };
  posture?: { score?: number; trend?: "improving" | "degrading" | "flat" | string };
  critical_feed?: { ip: string; port: number | null; name: string; severity: string; category: string; kev: number; first_seen: string }[];
  delta?: { new_ports?: number; new_vulns?: number; new_hosts?: number; closed_ports?: number; changes_7d?: number };
  surfaces?: { external?: SrvSurface; internal?: SrvSurface };
  edr?: { configured?: boolean; total?: number; protected?: number; missing?: number };
  scan_queue?: { targets?: SrvQueueTarget[]; counts?: Partial<Record<"running" | "pending" | "scheduled" | "idle" | "blocked", number>> };
  last_scan?: SrvScanRow | null;
  top_risky?: { ip: string; port: number; proto: string; service: string; product: string; version: string; risk: number }[];
  port_dist?: { port: number; service: string; n: number }[];
  scan_history?: { id: number; started_at: string; ips_up: number; ports_found: number; vulns_found: number; changes: number; status: string }[];
}
export interface Series { labels: string[]; values: number[] }
export interface SrvDashboards {
  summary?: { external_ips?: number; network_services?: number; certs?: number; domains?: number; subdomains?: number; trend_network_services?: Series };
  vuln?: { total_cves?: number; kev?: number; non_std?: number; critical_services?: { name: string; id: string; cvss: number }[]; trend_cves?: Series };
  risky?: { total?: number; non_ssh?: number; by_port?: { port: number; n: number }[]; database?: number; rdp?: number; trend?: Series };
  applications?: { versions?: { name: string; n: number }[]; providers?: { name: string; n: number }[]; server_types?: { name: string; n: number }[]; version_series?: Record<string, { label: string; n: number }[]> };
  generated_at?: string;
}
export interface SrvCoverage { rows?: Record<string, { total: number; completeness: number; correlation: number; note?: string }> }
export interface SrvContext { connected?: boolean; file?: string; tables?: string[]; counts?: Record<string, Record<string, number | null> | undefined> }
export interface AiPriority { ip: string; hostname: string; org: string; score: number; drivers: string[]; max_severity: string | null; kev: boolean; epss: number; open_ports: number; risky_ports: number }
export interface AiInsight { title: string; body: string; severity: string; metric: number; href: string }
export interface AiAnomaly {
  window_days?: number; total_changes?: number; unique_ips?: number; mean?: number; stdev?: number; threshold?: number; z_threshold?: number;
  anomalies?: { ip: string; count: number; z: number; sample_kinds: string[] }[];
  burst_days?: { day: string; count: number }[];
  severity_mix?: Record<string, number>;
  error?: string;
}
export interface AiSummary { headline?: string; risk_level?: string; score?: number; top_priorities?: AiPriority[]; insight_count?: number; open_vulns?: number; kev_count?: number; exposed_assets?: number; trending_up?: boolean; error?: string }
export interface AiFilters { severities?: string[]; kev?: boolean; ports?: number[]; category?: string | null; term?: string; raw?: string; exposed?: boolean; no_endpoint?: boolean; expiring?: boolean; risky?: boolean; admin?: boolean }
export interface AiQueryRow { id: number | string; ip: string; port: number | null; vuln_id: string; name: string; severity: string; cvss: number | null; epss: number | null; kev: number | boolean; category: string | null; status: string; hostname?: string | null; org?: string | null; host_risk?: number | null; findingId?: string }
export interface AiQuery { filters?: AiFilters; count?: number; rows?: AiQueryRow[]; error?: string }
export interface SrvGraph { targets?: { id: number; label: string; value: string; kind: string; host_count: number }[]; hosts?: { ip: string; target_id: number; risk: number; open_ports: number; hostname: string; svc: string; telco: boolean }[]; total_hosts?: number; shown?: number }

/* ---------------------------------------------------------------- one-shot GET against /api/easm */
export interface Got<T> { data?: T; loading: boolean; error?: string; at?: string; reload: () => void; enabled: boolean }
/**
 * GET `path` once in remote mode (and again on reload / every `pollSec`). In demo mode nothing is fetched and `enabled` is false.
 * A route that answers 200 with an `error` key (the AI routes do that) still sets `error`, with the data kept.
 */
export function useEaGet<T>(path: string | null, opts: { pollSec?: number } = {}): Got<T> {
  const enabled = !!path;
  const [st, setSt] = useState<{ data?: T; loading: boolean; error?: string; at?: string; key?: string }>({ loading: enabled });
  const seq = useRef(0);
  const load = useCallback(async (background: boolean) => {
    if (!enabled || !path) return;
    const my = ++seq.current;
    setSt((s) => ({ ...s, loading: true, key: path }));
    const r = await easmFetch<T>(path, { background });
    if (my !== seq.current) return;
    const errField = r.ok && r.data && typeof r.data === "object" && "error" in (r.data as object) ? String((r.data as { error?: unknown }).error ?? "") || undefined : undefined;
    setSt({ data: r.ok ? r.data : undefined, loading: false, error: r.ok ? errField : (r.error || `HTTP ${r.status}`), at: new Date().toISOString(), key: path });
  }, [enabled, path]);
  useEffect(() => {
    if (!enabled) { seq.current++; setSt({ loading: false }); return; }
    void load(false);
    if (!opts.pollSec) return;
    const t = setInterval(() => { if (document.visibilityState !== "hidden") void load(true); }, opts.pollSec * 1000);
    return () => { clearInterval(t); seq.current++; };
  }, [enabled, load, opts.pollSec]);
  const fresh = st.key === path;
  return { data: fresh ? st.data : undefined, loading: enabled && (st.loading || !fresh), error: fresh ? st.error : undefined, at: st.at, reload: () => void load(false), enabled };
}

/* ---------------------------------------------------------------- stat tiles */
export type Tone = "crit" | "high" | "med" | "ok" | "accent" | undefined;
export function EaStat({ label, value, sub, icon, tone, onClick, active, delta, title }: { label: ReactNode; value: ReactNode; sub?: ReactNode; icon?: string; tone?: Tone; onClick?: () => void; active?: boolean; delta?: { n: number; good?: "up" | "down"; label?: string }; title?: string }) {
  const Tag = onClick ? "button" : "div";
  const dGood = delta ? (delta.good === "up" ? delta.n > 0 : delta.n < 0) : false;
  return (
    <Tag className={cx("ea-stat", tone && `t-${tone}`, onClick && "click", active && "on")} onClick={onClick} title={title} aria-pressed={onClick && active !== undefined ? active : undefined}>
      <span className="ea-stat-top">{icon && <span className="ea-stat-ic"><Icon name={icon} size={14} /></span>}<span className="ea-stat-l">{label}</span></span>
      <span className="ea-stat-v">{value}</span>
      {(sub || delta) && (
        <span className="ea-stat-s">
          {delta && delta.n !== 0 && <span className={cx("ea-delta", dGood ? "good" : "bad")}>{delta.n > 0 ? "+" : "−"}{fmtN(Math.abs(delta.n))}{delta.label ? ` ${delta.label}` : ""}</span>}
          {delta && delta.n === 0 && <span className="ea-delta">no change{delta.label ? ` ${delta.label}` : ""}</span>}
          {sub && <span className="ellipsis">{sub}</span>}
        </span>
      )}
    </Tag>
  );
}
export function EaStatStrip({ children, cols }: { children: ReactNode; cols?: number }) {
  return <div className="ea-stats" style={cols ? { gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` } : undefined}>{children}</div>;
}
/** A titled panel (lighter than kit Card) with an optional link at the right of its head. */
export function Panel({ title, sub, actions, children, className, pad = true }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean }) {
  return (
    <section className={cx("card ea-panel", className)}>
      <div className="ea-panel-h"><div className="col minw0 grow" style={{ gap: 2 }}><h3 className="ellipsis">{title}</h3>{sub && <span className="xs muted ellipsis">{sub}</span>}</div>{actions}</div>
      <div className={cx("ea-panel-b", !pad && "flush")}>{children}</div>
    </section>
  );
}
export function Updated({ at, onReload, loading }: { at?: string; onReload?: () => void; loading?: boolean }) {
  return (
    <span className="row xs muted" style={{ gap: 6 }}>
      {at && <span title={dateTime(at)}>Updated {agoShort(at)}</span>}
      {onReload && <button className="icon-btn sm" onClick={onReload} disabled={loading} aria-label="Reload" title="Reload"><Icon name="refresh" size={13} /></button>}
    </span>
  );
}
export function ErrNote({ error, onRetry }: { error?: string; onRetry?: () => void }) {
  if (!error) return null;
  return (
    <div className="callout warn small row" style={{ gap: 8 }}>
      <Icon name="alert" size={14} /><span className="grow">The server did not answer this part ({error}).</span>
      {onRetry && <button className="btn sm" onClick={onRetry}>Retry</button>}
    </div>
  );
}

/* ---------------------------------------------------------------- small helpers */
export const n0 = (v: number | null | undefined) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
export const SEV_LIST: EaSev[] = ["critical", "high", "medium", "low", "info"];
export const asSev = (s?: string | null): EaSev => (SEV_LIST.includes(String(s ?? "").toLowerCase() as EaSev) ? (String(s).toLowerCase() as EaSev) : "info");
export const SEV_VAR: Record<EaSev, string> = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)", info: "var(--ink-4)" };
/** Risk 0-100, higher is worse. */
export const riskColor = (v: number) => (v >= 80 ? "var(--crit)" : v >= 60 ? "var(--high)" : v >= 35 ? "var(--med)" : "var(--low)");
export const riskGrade = (v: number) => (v <= 10 ? "A" : v <= 25 ? "B" : v <= 45 ? "C" : v <= 65 ? "D" : "F");
export const riskLevel = (v: number) => (v < 25 ? "Low" : v < 50 ? "Moderate" : v < 75 ? "High" : "Critical");
/** Open the IP drawer for an address (remote host ids are derived from the IP). */
export function openIp(ip: string, ea?: Ea) {
  const h = ea?.hosts.find((x) => x.ip === ip);
  openEntity("ip", h?.id ?? hostIdFor(ip));
}
export function RiskBarV({ v, w = 70 }: { v: number; w?: number }) {
  const c = riskColor(v);
  return <span className="ea-rbar" title={`Risk ${v}/100`}><span className="m" style={{ width: w }}><span style={{ width: `${Math.max(2, Math.min(100, v))}%`, background: c }} /></span><span className="v" style={{ color: c }}>{v}</span></span>;
}
export function Ago({ at }: { at?: string | null }) { return <span title={at ? dateTime(at) : undefined}>{agoShort(at ?? undefined)}</span>; }
/** "M/D" labels from _daily_series → "Mar 4". */
export function dayLabel(l: string) {
  const p = l.split("/");
  if (p.length !== 2) return l;
  const d = new Date(2000, Number(p[0]) - 1, Number(p[1]));
  return Number.isNaN(d.getTime()) ? l : d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}
/** Insight `href` (the standalone UI's hash routes) → a console page. */
export function insightLink(href: string) {
  const h = href.replace(/^#/, "");
  const MAP: Record<string, string> = { qservices: "/easm/assets?type=service&risky=1", vulns: "/easm/exposures", hosts: "/easm/assets?type=ip", telecom: "/easm/exposures?tab=telecom", assetgraph: "/easm/graph", changes: "/easm/changes", web: "/easm/assets?type=certificate&expiry=expired,30", certificates: "/easm/assets?type=certificate" };
  return MAP[h] ?? "/easm/insights";
}

