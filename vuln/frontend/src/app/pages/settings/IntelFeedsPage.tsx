/**
 * Threat intel feeds (/configure/intel-feeds): the public feeds that keep vulnerability scores
 * current - CISA KEV, FIRST EPSS and NVD CVSS. Shows each feed's last successful pull, its age,
 * how many items it returned, what the last refresh changed and any error, with a "Refresh now"
 * button that starts a refresh and follows its progress.
 *
 * Live mode reads GET /api/intel/status (polled; faster while a refresh runs), starts a refresh
 * with POST /api/intel/refresh (admins) and edits the schedule through the exploit-intel
 * settings API. Demo mode shows believable sample status and simulates a refresh.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { Link, Navigate, useSearchParams } from "react-router-dom";
import { Icon } from "../../ui/icons";
import { Badge, Callout, PageLoading, Progress, Spinner, Toggle, useToast } from "../../ui/kit";
import { useLiveSession, LiveBadge } from "../../live/ui";
import * as api from "../../live/api";
import { inBackground } from "../../data/platform";
import type { IntelFeedStatus, IntelRefreshJob, IntelStatus, NewCveStatus, SyncAllSource, SyncAllState } from "../../live/api";
import { SettingsFrame, Section } from "./common";
import { ConnectivitySection, CrowdStrikeCard, PrioritizationInputs } from "./IntelConnectivity";
import { FeedSwitchesSection } from "./FeedSwitches";

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const HOUR = 3_600_000;

/** "3 min ago" / "5 h ago" / "2 d ago" / "in 4 h" against the real clock. */
export function relTime(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "—";
  const diff = now - new Date(iso).getTime();
  const abs = Math.abs(diff);
  const s = abs < 90_000 ? "1 min" : abs < HOUR ? `${Math.round(abs / 60_000)} min` : abs < 48 * HOUR ? `${Math.round(abs / HOUR)} h` : `${Math.round(abs / (24 * HOUR))} d`;
  return diff < 0 ? `in ${s}` : `${s} ago`;
}
const fmtTime = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—");
const fmtNum = (n: number) => n.toLocaleString();

/** The refresh steps in order; the job's `phase` text starts with one of these. */
const STEPS = ["Queued", "CISA KEV", "EPSS", "NVD", "Rescoring", "Done"] as const;
export function stepOf(phase: string | null | undefined): number {
  const i = STEPS.findIndex((s) => (phase ?? "").startsWith(s));
  return i < 0 ? 0 : i;
}

/** A feed is stale when its last success is older than twice the refresh interval (and at least a day). */
function feedState(f: IntelFeedStatus, intervalHours: number): { tone: string; label: string } {
  if (!f.last_success_at) return f.last_attempt_at ? { tone: "crit", label: "Never succeeded" } : { tone: "neutral", label: "Not pulled yet" };
  if (!f.ok) return { tone: "crit", label: "Last pull failed" };
  if (f.last_error) return { tone: "med", label: "Partial" };
  const limit = Math.max(24, (intervalHours || 24) * 2);
  if ((f.age_hours ?? 0) > limit) return { tone: "high", label: "Stale" };
  return { tone: "low", label: "OK" };
}


/** Demo refresh: walks the same phases as the backend job, then marks every feed fresh. */
function summaryText(job: IntelRefreshJob): string {
  const s = job.summary;
  if (!s) return "";
  const kev = s.kev_changed?.length ?? 0;
  const parts = [
    `${fmtNum(s.cves_changed ?? 0)} CVE${s.cves_changed === 1 ? "" : "s"} changed`,
    kev ? `${kev} newly in KEV` : null,
    s.epss_changed ? `${s.epss_changed} EPSS moves` : null,
    s.nvd_changed ? `${s.nvd_changed} new CVSS` : null,
  ].filter(Boolean);
  return `${parts.join(" · ")} — ${fmtNum(s.vulns_rescored ?? 0)} open vulnerabilit${s.vulns_rescored === 1 ? "y" : "ies"} rescored`;
}


/**
 * "Sync new vulnerabilities": CVEs on open vulnerabilities that have no EPSS / CVSS / KEV data yet
 * (new scan imports, new advisories for estate products, CVEs a case watches). Ingestion enriches
 * them right away and the intel scheduler picks up stragglers; this card shows what is pending and
 * runs it now. Live: GET /api/intel/new-cves/status, POST /api/intel/new-cves.
 */
function NewCveSync({ admin, now }: { admin: boolean; now: number }) {
  const toast = useToast();
  const [st, setSt] = useState<NewCveStatus | null>(() => (null));
  const [err, setErr] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const runningRef = useRef(false);
  runningRef.current = !!st?.running;
  const was = useRef(false);

  useEffect(() => {
    let alive = true;
    let timer: number | undefined;
    let first = true;
    const tick = async () => {
      // Later reads are background polls: the shell's loading bar shows only the first.
      try { const s = await inBackground(() => api.newCves.status(), !first); if (alive) { setSt(s); setErr(null); } }
      catch (e) { if (alive) setErr(msg(e)); }
      finally { first = false; if (alive) timer = window.setTimeout(tick, runningRef.current ? 3000 : 30000); }
    };
    void tick();
    return () => { alive = false; window.clearTimeout(timer); };
  }, []);

  useEffect(() => {
    if (!st) return;
    if (was.current && !st.running) {
      if (st.last_result === "failed") toast(`New-vulnerability sync failed: ${st.last_error ?? "unknown error"}`, "alert");
      else toast(`New vulnerabilities synced: ${fmtNum(st.last_cves)} CVE${st.last_cves === 1 ? "" : "s"}, ${fmtNum(st.last_cves_changed)} with new intel`, "checkCircle");
    }
    was.current = st.running;
  }, [st, true, toast]);

  const run = async () => {
    if (!st) return;
    setStarting(true);
    try {
      const r = await api.newCves.run();
      if (!r.started) toast(r.pending_cves ? "A sync is already running" : "No new CVEs are waiting for intel", "info");
      setSt(await api.newCves.status());
    } catch (e) { toast(msg(e), "alert"); } finally { setStarting(false); }
  };

  const tone = !st?.last_result ? "neutral" : st.last_result === "ok" ? "low" : st.last_result === "partial" ? "med" : "crit";
  const label = !st?.last_result ? "Not run yet" : st.last_result === "ok" ? "Last run OK" : st.last_result === "partial" ? "Last run partial" : "Last run failed";
  const busy = !!st?.running || starting;
  return (
    <Section title="Sync new vulnerabilities" icon="zap"
      sub="CVEs on open vulnerabilities that have no EPSS, CVSS or KEV data yet: new scan findings, new advisories for products in the estate and CVEs a case watches. Ingestion enriches them at once; the scheduler picks up any left behind on every intel cycle.">
      {err && <div className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Could not load the status: {err}</div>}
      {!st && !err && <PageLoading compact label="Loading the sync status…" />}
      {st && (
        <div className="row wrap" style={{ gap: 16, alignItems: "center" }}>
          <div className="col" style={{ gap: 2, minWidth: 120 }}>
            <span style={{ fontSize: 22, fontWeight: 600 }}>{fmtNum(st.pending_cves)}</span>
            <span className="muted small">CVE{st.pending_cves === 1 ? "" : "s"} waiting for intel</span>
          </div>
          <div className="col grow" style={{ gap: 4, minWidth: 220 }}>
            {busy ? (
              <span className="row" style={{ gap: 8 }} aria-live="polite"><span className="lv-spin" /><b>Syncing new vulnerabilities…</b></span>
            ) : (
              <span className="row wrap" style={{ gap: 8 }}>
                <Badge tone={tone}>{label}</Badge>
                {st.last_run_at && <span className="small">{fmtTime(st.last_run_at)} ({relTime(st.last_run_at, now)}) — {fmtNum(st.last_cves)} CVE{st.last_cves === 1 ? "" : "s"}, {fmtNum(st.last_cves_changed)} with new intel</span>}
              </span>
            )}
            {st.last_error && !busy && <span className="small" style={{ color: st.last_result === "failed" ? "var(--crit)" : undefined }}><Icon name="info" size={13} /> {st.last_error}</span>}
            {st.last_warning && !busy && <span className="muted small"><Icon name="info" size={13} /> {st.last_warning}</span>}
            {st.last_note && !busy && !st.last_warning && <span className="muted small"><Icon name="info" size={13} /> {st.last_note}</span>}
            {st.refresh_running && <span className="muted small">The full refresh is running; it covers these CVEs too.</span>}
          </div>
          {admin && (
            <button className="btn" disabled={busy || st.offline || st.refresh_running} onClick={() => void run()}
              title={st.offline ? "Public threat intel is offline on this installation" : undefined}>
              {busy ? <Spinner size="sm" /> : <Icon name="refresh" size={15} />} {busy ? "Syncing…" : "Sync new vulnerabilities"}
            </button>
          )}
        </div>
      )}
    </Section>
  );
}

const SYNC_SOURCES: [string, string, string][] = [
  ["crowdstrike_hosts", "CrowdStrike hosts", "Sensor status, last seen and policy for each asset"],
  ["crowdstrike_cves", "CrowdStrike ExPRT", "ExPRT rating, exploit status and actors for scan CVEs"],
  ["cisa_kev", "CISA KEV", "Known exploited vulnerabilities"],
  ["epss", "EPSS", "Exploit prediction score"],
  ["nvd", "NVD", "CVSS and CVE details"],
  ["exploit_refs", "Public exploits", "ExploitDB, Metasploit and nuclei"],
  ["vulncheck_kev", "VulnCheck KEV", "VulnCheck known exploited list (API token)"],
  ["new_cves", "New CVE lookup", "EPSS and NVD for CVEs a scan just brought in"],
  ["rescore", "Rescore", "Open vulnerabilities whose intel changed"],
];
function syncRows(status: SyncAllSource["status"] = "pending"): SyncAllSource[] {
  return SYNC_SOURCES.map(([key, label, description]) => ({ key, label, description, status, message: null, items: null, finished_at: null }));
}
const SYNC_TONE: Record<SyncAllSource["status"], string | undefined> = { success: "low", warning: "med", failed: "crit", skipped: undefined, pending: undefined, running: "accent" };
const SYNC_LABEL: Record<SyncAllSource["status"], string> = { success: "Success", warning: "Warning", failed: "Failed", skipped: "Skipped", pending: "Waiting", running: "Running" };

/** One button for every prioritization source (CrowdStrike, KEV, EPSS, NVD, exploits, the new-CVE
 *  lookup and the rescore), with a result row for each. Live: POST /api/intel/sync-all, polled
 *  at /api/intel/sync-all/status. Results stay in the cache tables the scores read. */
function SyncAllSection({ admin, now, offline, onDone }: { admin: boolean; now: number; offline: boolean; onDone: () => void }) {
  const toast = useToast();
  const [st, setSt] = useState<SyncAllState | null>(() => (null));
  const [err, setErr] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const running = st?.status === "running";
  const runningRef = useRef(running);
  runningRef.current = running;
  const was = useRef(false);

  useEffect(() => {
    let alive = true;
    let timer: number | undefined;
    let first = true;
    const tick = async () => {
      try { const s = await inBackground(() => api.intel.syncAllStatus(), !first); if (alive) { setSt(s); setErr(null); } }
      catch (e) { if (alive) setErr(msg(e)); }
      finally { first = false; if (alive) timer = window.setTimeout(tick, runningRef.current ? 2000 : 30000); }
    };
    void tick();
    return () => { alive = false; window.clearTimeout(timer); };
  }, []);

  useEffect(() => {
    if (!st) return;
    if (was.current && !running) {
      const c = st.counts ?? {};
      const bad = (c.failed ?? 0) + (c.warning ?? 0);
      toast(bad ? `Sync all finished: ${c.success ?? 0} succeeded, ${c.failed ?? 0} failed, ${c.warning ?? 0} with a warning` : `Sync all finished: ${c.success ?? 0} sources up to date`, bad ? "alert" : "checkCircle");
      onDone();
    }
    was.current = running;
  }, [st, running, toast, onDone]);

  const start = async () => {
    setStarting(true);
    try { setSt(await api.intel.syncAll()); }
    catch (e) { toast(msg(e), "alert"); }
    finally { setStarting(false); }
  };

  const rows = st?.sources?.length ? st.sources : syncRows();
  const done = rows.filter((r) => !["pending", "running"].includes(r.status)).length;
  const c = st?.counts ?? {};
  const overall = !st || st.status === "never" ? null
    : st.status === "running" ? null
    : st.status === "complete" ? <Badge tone="low">All good</Badge>
    : st.status === "partial" ? <Badge tone="med">Some sources need a look</Badge>
    : <Badge tone="crit">Failed</Badge>;
  return (
    <Section title="Sync all prioritization sources" icon="refresh"
      sub="One run pulls every source the risk score uses, saves the results in the cache and rescores what changed.">
      <div className="if-sync-head">
        <div className="col grow" style={{ gap: 4 }}>
          {running ? (
            <>
              <span className="row" style={{ gap: 8 }} aria-live="polite"><span className="lv-spin" /><b>{st?.phase ?? "Starting"}</b><span className="muted small">started {relTime(st?.started_at, now)}</span></span>
              <Progress value={Math.round((done / rows.length) * 100)} />
            </>
          ) : st && st.status !== "never" ? (
            <span className="row wrap" style={{ gap: 8 }}>
              {overall}
              <span className="small">{fmtTime(st.finished_at)} ({relTime(st.finished_at, now)})</span>
              <span className="if-sync-counts">
                {!!c.success && <span className="ok">{c.success} succeeded</span>}
                {!!c.warning && <span className="warn">{c.warning} warning{c.warning === 1 ? "" : "s"}</span>}
                {!!c.failed && <span className="bad">{c.failed} failed</span>}
                {!!c.skipped && <span>{c.skipped} skipped</span>}
              </span>
            </span>
          ) : (
            <span className="muted">Not run yet. The sources also sync on their own schedule.</span>
          )}
          {st?.error && !running && <span className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> {st.error}</span>}
          {err && <span className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Could not load the sync status: {err}</span>}
        </div>
        {admin ? (
          <button className="btn primary" disabled={running || starting} onClick={() => void start()}>
            {running || starting ? <Spinner size="sm" /> : <Icon name="refresh" size={15} />} {running ? "Syncing…" : starting ? "Starting…" : "Sync all"}
          </button>
        ) : <span className="muted small">Only an admin can sync</span>}
      </div>
      {offline && <div className="muted small" style={{ marginTop: 6 }}><Icon name="info" size={13} /> Public feeds are turned off on this installation, so only CrowdStrike runs.</div>}
      <table className="lv-table if-sync-table">
        <thead><tr><th>Source</th><th>Result</th><th>Details</th><th style={{ textAlign: "right" }}>Items</th><th>Finished</th></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.key} className={"if-sync-" + r.status}>
              <td><div className="strong">{r.label}</div><div className="muted small">{r.description}</div></td>
              <td>{r.status === "running" ? <span className="row" style={{ gap: 6 }}><span className="lv-spin" /> Running</span> : <Badge tone={SYNC_TONE[r.status]}>{SYNC_LABEL[r.status]}</Badge>}</td>
              <td className="small" style={{ color: r.status === "failed" ? "var(--crit)" : undefined, maxWidth: 420 }}>{r.message ? (r.status === "failed" ? shortFeedError(r.message).line : r.message) : <span className="muted">—</span>}</td>
              <td style={{ textAlign: "right" }}>{r.items == null ? "—" : fmtNum(r.items)}</td>
              <td className="small muted">{r.finished_at ? relTime(r.finished_at, now) : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Section>
  );
}

function AdvisoryEditor({ source, onClose, onSaved }: {
  source: api.AdvisorySourceStatus; onClose: () => void; onSaved: () => void;
}) {
  const [enabled, setEnabled] = useState(source.enabled);
  const [hours, setHours] = useState(String(source.interval_hours));
  const [feeds, setFeeds] = useState<api.AdvisoryFeed[] | null>(source.source === "rss" ? null : []);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    if (source.source !== "rss") return;
    let alive = true;
    api.advisories.settings().then((s) => { if (alive) setFeeds(s.rss.feeds); })
      .catch((e) => { if (alive) setError(msg(e)); });
    return () => { alive = false; };
  }, [source.source]);
  const save = async () => {
    if (!feeds || saving) return;
    setSaving(true); setError("");
    try {
      await api.advisories.updateSource(source.source, {
        enabled, interval_hours: Number(hours), ...(source.source === "rss" ? { feeds } : {}),
      });
      onSaved();
    } catch (e) { setError(msg(e)); setSaving(false); }
  };
  return (
    <form className="col" style={{ gap: 10, padding: 12 }} onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <strong>{source.label}</strong>
      <div className="row wrap" style={{ gap: 12 }}>
        <label><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enabled</label>
        <label>Sync every <input className="input sm" type="number" required min={0} max={720} step="any"
          value={hours} style={{ width: 90 }} onChange={(e) => setHours(e.target.value)} /> hours</label>
        <span className="small muted">Use 0 for manual sync only.</span>
      </div>
      {source.source === "rss" && feeds && <>
        {feeds.map((feed, i) => (
          <div className="row wrap" key={i} style={{ gap: 8 }}>
            {(["name", "vendor", "url"] as const).map((field) => (
              <input key={field} className="input sm" style={{ flex: field === "url" ? 3 : 1, minWidth: 130 }}
                aria-label={`Feed ${i + 1} ${field}`} placeholder={field === "url" ? "https://…" : field === "name" ? "Feed name" : "Vendor"}
                type={field === "url" ? "url" : "text"} required={field === "url"} value={feed[field] ?? ""}
                onChange={(e) => setFeeds(feeds.map((f, j) => j === i ? { ...f, [field]: e.target.value } : f))} />
            ))}
            <button type="button" className="btn sm" onClick={() => setFeeds(feeds.filter((_, j) => j !== i))}>Remove</button>
          </div>
        ))}
        <div><button type="button" className="btn sm" onClick={() => setFeeds([...feeds, { name: "", vendor: "", url: "" }])}>Add RSS or Atom feed</button></div>
      </>}
      {error && <div role="alert" className="small" style={{ color: "var(--crit)" }}>{error}</div>}
      <div className="row" style={{ gap: 8 }}>
        <button type="submit" className="btn sm primary" disabled={saving || !feeds}>{saving ? "Saving…" : "Save source"}</button>
        <button type="button" className="btn sm" disabled={saving} onClick={onClose}>Cancel</button>
      </div>
    </form>
  );
}

const ADV_INFO: Record<string, { icon: string; text: string }> = {
  crowdstrike: { icon: "shieldCheck", text: "Built from CrowdStrike Spotlight's remediations and vendor links. Needs no internet access." },
  csaf: { icon: "file", text: "Cisco, Siemens and Red Hat CSAF feeds: affected products and fixed versions." },
  msrc: { icon: "grid", text: "Microsoft's monthly security updates and the KBs that fix each CVE." },
  rss: { icon: "activity", text: "Your OEM PSIRT pages that publish RSS or Atom (Ericsson, Nokia, Juniper and others)." },
  ghsa: { icon: "code", text: "GitHub's reviewed advisories for open-source packages." },
  osv: { icon: "database", text: "Open-source package advisories. Off by default; turn it on if you scan open-source libraries." },
};
const ADV_ORDER = ["crowdstrike", "csaf", "msrc", "rss", "ghsa", "osv"];

/** A long transport error, shortened to what the user can act on. */
export function shortFeedError(text: string): { line: string; cert: boolean } {
  const cert = /certificate|CERTIFICATE_VERIFY|unknown authority|self.signed/i.test(text);
  if (cert) return { line: "The certificate was not trusted: your proxy or VPN (Zscaler) re-signs this site. Add its root certificate under Connectivity, or turn this source off.", cert };
  if (/cannot reach|unreachable|timed? ?out|ConnectError|Name or service/i.test(text)) return { line: "Could not reach the site from the backend. Run the connectivity test below to see where it stops.", cert };
  return { line: text.length > 220 ? text.slice(0, 217) + "…" : text, cert };
}

export interface AdvisorySummary { master: boolean; on: number; total: number; failing: number; advisories: number; phase: string }

function AdvisorySources({ admin, now, onSummary }: { admin: boolean; now: number; onSummary?: (s: AdvisorySummary) => void }) {
  const toast = useToast();
  const [rows, setRows] = useState<api.AdvisorySourceStatus[] | null>(() => (null));
  const [master, setMaster] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [phase, setPhase] = useState("");
  const [offline, setOffline] = useState(false);
  const [editing, setEditing] = useState<api.AdvisorySourceStatus | null>(null);
  const [jobError, setJobError] = useState<string | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [toggling, setToggling] = useState<string | null>(null);
  const [gh, setGh] = useState<api.ApiKeyStatus | null>(null);
  const [ghDraft, setGhDraft] = useState("");
  useEffect(() => {
    let alive = true;
    let timer: number | undefined;
    let first = true;
    const poll = async () => {
      let delay = 30000;
      try {
        const r = await inBackground(() => api.advisories.sources(), !first);
        if (!alive) return;
        const running = r.job?.status === "running";
        setRows(r.sources);
        setOffline(r.offline);
        setMaster(r.master_enabled !== false);
        setGh(r.github_token ?? null);
        setPhase(running ? r.job?.phase || "Syncing" : "");
        setJobError(r.job?.status === "failed" || r.job?.status === "complete" ? r.job?.error || null : null);
        setErr(null);
        if (running) delay = 5000;
      } catch (e) {
        if (alive) { setErr(msg(e)); setPhase(""); }
      }
      first = false;
      if (alive) timer = window.setTimeout(poll, delay);
    };
    void poll();
    return () => { alive = false; window.clearTimeout(timer); };
  }, [refresh]);
  const ordered = rows ? [...rows].sort((a, b) => ADV_ORDER.indexOf(a.source) - ADV_ORDER.indexOf(b.source)) : null;
  useEffect(() => {
    if (!rows || !onSummary) return;
    onSummary({
      master, on: rows.filter((r) => r.enabled).length, total: rows.length, phase,
      failing: rows.filter((r) => r.enabled && r.last_attempt_at && !r.ok).length,
      advisories: rows.reduce((n, r) => n + (r.advisories ?? 0), 0),
    });
  }, [rows, master, phase, onSummary]);

  const sync = async () => {
    setBusy(true);
    try { await api.advisories.sync(); setPhase("Queued"); setRefresh((x) => x + 1); toast("Advisory sync started", "refresh"); } catch (e) { toast(msg(e), "alert"); } finally { setBusy(false); }
  };
  const flip = async (r: api.AdvisorySourceStatus, on: boolean) => {
    setToggling(r.source);
    try {
      await api.advisories.updateSource(r.source, { enabled: on });
      setRows((l) => l?.map((x) => (x.source === r.source ? { ...x, enabled: on } : x)) ?? l);
      toast(`${r.label} turned ${on ? "on" : "off"}`, "checkCircle");
    } catch (e) { toast(msg(e), "alert"); } finally { setToggling(null); setRefresh((x) => x + 1); }
  };
  const flipMaster = async (on: boolean) => {
    setToggling("*");
    try { await api.advisories.putSettings({ master_enabled: on }); setMaster(on); toast(on ? "Vendor advisories turned on" : "Vendor advisories turned off. Nothing syncs until you turn them on.", "checkCircle"); }
    catch (e) { toast(msg(e), "alert"); } finally { setToggling(null); setRefresh((x) => x + 1); }
  };
  const saveGh = async (clear = false) => {
    try { const r = await api.advisories.putSettings({ github_token: clear ? "" : ghDraft.trim() }); setGh(r.github_token ?? null); setGhDraft(""); toast(clear ? "GitHub token removed" : "GitHub token saved", "checkCircle"); }
    catch (e) { toast(msg(e), "alert"); }
  };
  const total = rows?.reduce((n, r) => n + (r.advisories ?? 0), 0) ?? 0;

  return (
    <div className="col" style={{ gap: 4 }}>
      <Section title="Vendor advisories" icon="file"
        sub={<>Fix guidance from vendors and CrowdStrike, matched to your estate by CVE and product. New advisories that touch the estate land in <Link className="link" to="/vulnerabilities/new">New this week</Link>. They never change a risk score on their own.</>}
        right={<div className="row" style={{ gap: 10 }}>
          {admin && <label className="row small" style={{ gap: 8 }}><Toggle on={master} label="Vendor advisories on" onChange={(v) => { if (toggling !== "*") void flipMaster(v); }} /><b>{master ? "On" : "Off"}</b></label>}
          {admin && <button className="btn sm" disabled={!master || busy || !!phase || !!editing || !rows?.some((r) => r.enabled && r.configured !== false)} onClick={() => void sync()}>{busy || phase ? <Spinner size="sm" /> : <Icon name="refresh" size={13} />} {busy ? "Starting…" : phase ? "Syncing…" : "Sync now"}</button>}
        </div>}>
        <div className="if-adv-head">
          <Link className="if-adv-count" to="/vulnerabilities/advisories"><b>{total.toLocaleString()}</b><span>advisories held · open the list</span><Icon name="chevronRight" size={14} /></Link>
          {phase && <span role="status" className="row small" style={{ gap: 6 }}><span className="lv-spin" />Syncing · {phase}</span>}
          {!master && <span className="small muted">Turned off: nothing syncs, on a schedule or by hand. The advisories already held stay.</span>}
          {offline && <span className="small muted">Public feeds are offline on this installation; only CrowdStrike's advisories are built.</span>}
        </div>
        {editing && <AdvisoryEditor key={editing.source} source={editing} onClose={() => setEditing(null)}
          onSaved={() => { setEditing(null); setRefresh((x) => x + 1); toast("Advisory source saved", "checkCircle"); }} />}
        {jobError && <div role="alert" className="small" style={{ color: "var(--crit)" }}>Last sync: {shortFeedError(jobError).line}</div>}
        {err && <div className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Could not load the advisory sources: {err}</div>}
        {!rows && !err && <PageLoading compact label="Loading the advisory sources…" />}
        {ordered && (
          <div className={"if-src-grid" + (master ? "" : " is-off")}>
            {ordered.map((r) => {
              const info = ADV_INFO[r.source] ?? { icon: "file", text: "" };
              const failed = r.enabled && !!r.last_attempt_at && !r.ok;
              const e = r.last_error ? shortFeedError(r.last_error) : null;
              return (
                <div key={r.source} className={"if-src" + (r.enabled ? "" : " off") + (failed ? " bad" : "")}>
                  <div className="row" style={{ gap: 10, alignItems: "flex-start" }}>
                    <span className="if-src-ico"><Icon name={info.icon} size={16} /></span>
                    <div className="grow col" style={{ gap: 2, minWidth: 0 }}>
                      <div className="row" style={{ gap: 6 }}><span className="strong">{r.label}</span>{r.needs_network === false && <Badge tone="low">Local</Badge>}</div>
                      <div className="small muted">{info.text}</div>
                    </div>
                    {admin && true ? <Toggle on={r.enabled} label={`${r.label} on`} onChange={(v) => { if (!toggling) void flip(r, v); }} /> : null}
                  </div>
                  <div className="if-src-meta">
                    {!r.enabled ? <Badge>Off</Badge> : r.configured === false ? <Badge>Needs setup</Badge> : !r.last_attempt_at ? <Badge>Not synced yet</Badge> : failed ? <Badge tone="crit">Failed</Badge> : r.last_error ? <Badge tone="med">Partial</Badge> : <Badge tone="low">OK</Badge>}
                    <span><b>{(r.advisories ?? 0).toLocaleString()}</b> advisories</span>
                    <span>{r.last_success_at ? `synced ${relTime(r.last_success_at, now)}` : "never synced"}</span>
                    {r.enabled && r.configured !== false && <span>{!r.interval_hours ? "manual" : r.interval_hours === 24 ? "daily" : `every ${r.interval_hours} h`}</span>}
                    {admin && <button className="btn ghost sm" style={{ marginLeft: "auto" }} disabled={!!editing || busy || !!phase} onClick={() => setEditing(r)} aria-label={`Configure ${r.label}`}><Icon name="settings" size={12} /> Settings</button>}
                  </div>
                  {e && r.enabled && <div className={"small " + (r.ok ? "muted" : "")} style={{ color: r.ok ? undefined : "var(--crit)" }}><Icon name={e.cert ? "lock" : "alert"} size={12} /> {e.line}</div>}
                </div>
              );
            })}
          </div>
        )}
      </Section>
      {admin && (
        <Section title="GitHub token" icon="key" sub="Optional. Raises GitHub's rate limit for the GitHub advisories source. Stored on the backend and never shown again.">
          <div className="row wrap" style={{ gap: 8 }}>
            <input className="input" type="password" autoComplete="off" placeholder={gh?.configured ? `Stored (${gh.hint ?? "hidden"}). Type to replace` : "Paste a GitHub token"} value={ghDraft} onChange={(e) => setGhDraft(e.target.value)} style={{ width: 320 }} aria-label="GitHub token" />
            <button className="btn" disabled={!ghDraft.trim()} onClick={() => void saveGh()}>Save</button>
            {gh?.configured && gh.source !== "env" && <button className="btn ghost" onClick={() => void saveGh(true)}>Remove</button>}
          </div>
        </Section>
      )}
    </div>
  );
}

/** API keys for the prioritization feeds: stored masked on the backend, never shown again. */
function IntelKeys({ admin }: { admin: boolean }) {
  const toast = useToast();
  const [keys, setKeys] = useState<{ nvd_key?: api.ApiKeyStatus | null; vulncheck_key: api.ApiKeyStatus; greynoise_key: api.ApiKeyStatus } | null>(
    () => (null));
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [err, setErr] = useState<string | null>(null);
  const [saving, setSaving] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    api.intel.keys().then((k) => { if (alive) setKeys(k); }).catch((e) => { if (alive) setErr(msg(e)); });
    return () => { alive = false; };
  }, []);
  const ROWS: { id: "nvd" | "vulncheck" | "greynoise"; label: string; help: string }[] = [
    { id: "nvd", label: "NVD API key", help: "Raises NVD's limit from 5 to 50 requests per 30 seconds, so CVSS for new CVEs arrives about ten times faster. Free from nvd.nist.gov." },
    { id: "vulncheck", label: "VulnCheck API key", help: "Adds VulnCheck KEV: exploited CVEs that CISA's list does not have yet." },
    { id: "greynoise", label: "GreyNoise API key", help: "Adds whether a CVE is being scanned for or exploited on the internet right now." },
  ];
  const save = async (id: string, clear = false) => {
    setSaving(id);
    try {
      const r = await api.intel.setKeys(clear ? { [`clear_${id}_api_key`]: true } : { [`${id}_api_key`]: (draft[id] ?? "").trim() });
      setKeys(r); setDraft((d) => ({ ...d, [id]: "" }));
      toast(clear ? "Key removed" : "Key saved. It is used from the next refresh.", "checkCircle");
    } catch (e) { toast(msg(e), "alert"); } finally { setSaving(null); }
  };
  return (
    <Section title="API keys" icon="key" sub="Optional keys for the prioritization feeds. Stored on the backend and never shown again; only the last characters are listed.">
      {err && <div className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Could not load the keys: {err}</div>}
      <div className="if-keys">
        {ROWS.map((r) => {
          const st = keys ? (r.id === "nvd" ? keys.nvd_key : r.id === "vulncheck" ? keys.vulncheck_key : keys.greynoise_key) : null;
          return (
            <div key={r.id} className="if-key">
              <div className="col" style={{ gap: 2, minWidth: 0 }}>
                <div className="row" style={{ gap: 8 }}><span className="strong">{r.label}</span>{st?.configured ? <Badge tone="low">Stored{st.hint ? ` · ${st.hint}` : ""}{st.source === "env" ? " · from env" : ""}</Badge> : <Badge>Not set</Badge>}</div>
                <div className="small muted">{r.help}</div>
              </div>
              {admin && <div className="row" style={{ gap: 8 }}>
                <input className="input" type="password" autoComplete="off" aria-label={r.label} placeholder={st?.configured ? "Type to replace" : "Paste the key"}
                  value={draft[r.id] ?? ""} onChange={(e) => setDraft((d) => ({ ...d, [r.id]: e.target.value }))} style={{ width: 240 }} />
                <button className="btn" disabled={saving === r.id || !(draft[r.id] ?? "").trim()} onClick={() => void save(r.id)}>{saving === r.id ? "Saving…" : "Save"}</button>
                {st?.configured && st.source !== "env" && <button className="btn ghost" disabled={saving === r.id} onClick={() => void save(r.id, true)}>Remove</button>}
              </div>}
            </div>
          );
        })}
      </div>
    </Section>
  );
}

/* ------------------------------------------------------------------ page */
export function IntelFeedsPage() {
  const session = useLiveSession();
  const admin = session?.user?.role === "admin";
  const toast = useToast();
  const [status, setStatus] = useState<IntelStatus | null>(() => (null));
  const [loadError, setLoadError] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [interval, setIntervalDraft] = useState<string>("");
  const [savingInterval, setSavingInterval] = useState(false);
  const running = status?.job.status === "running";
  const runningRef = useRef(running);
  runningRef.current = running;
  const wasRunning = useRef(false);
  const [testReq, setTestReq] = useState<{ id: string; n: number } | null>(null);
  const testSource = (id: string) => setTestReq((r) => ({ id, n: (r?.n ?? 0) + 1 }));
  const [params] = useSearchParams();
  const toAdvisories = params.get("half") === "advisories";
  const reload = useCallback(() => { void api.intel.status().then(setStatus).catch(() => undefined); }, []);

  // Live: poll the status - every 2 s while a refresh runs, every 30 s otherwise.
  useEffect(() => {
    let alive = true;
    let timer: number | undefined;
    let first = true;
    const tick = async () => {
      try {
        const s = await inBackground(() => api.intel.status(), !first);
        if (!alive) return;
        setStatus(s);
        setLoadError(null);
      } catch (e) {
        if (alive) setLoadError(msg(e));
      } finally {
        first = false;
        if (alive) timer = window.setTimeout(tick, runningRef.current ? 2000 : 30000);
      }
    };
    void tick();
    return () => { alive = false; window.clearTimeout(timer); };
  }, []);

  // Ages tick on their own; the demo refresh is cancelled when leaving the page.
  useEffect(() => { const t = window.setInterval(() => setNow(Date.now()), 30_000); return () => window.clearInterval(t); }, []);
  useEffect(() => { if (status && interval === "") setIntervalDraft(String(status.interval_hours)); }, [status, interval]);

  // A live refresh that finishes while the page is open is announced once.
  useEffect(() => {
    if (!status) return;
    if (wasRunning.current && !running) {
      if (status.job.status === "complete") toast(`Threat intel refreshed: ${summaryText(status.job)}`, "checkCircle");
      else if (status.job.status === "failed") toast(`Threat intel refresh failed: ${status.job.error ?? "unknown error"}`, "alert");
    }
    wasRunning.current = running;
  }, [running, status, true, toast]);

  const saveInterval = async () => {
    const hours = Number(interval);
    if (!Number.isFinite(hours) || hours < 0 || hours > 168) { toast("Enter 0 to 168 hours (0 turns the schedule off).", "alert"); return; }
    setSavingInterval(true);
    try {
      await api.intel.setInterval(hours);
      setStatus(await api.intel.status());
      toast(hours > 0 ? `Feeds refresh every ${hours} h` : "Scheduled refresh turned off", "checkCircle");
    } catch (e) {
      toast(msg(e), "alert");
    } finally {
      setSavingInterval(false);
    }
  };

  const job = status?.job;
  const step = stepOf(job?.phase);
  const pct = running ? Math.round((Math.max(step, 0.5) / (STEPS.length - 1)) * 100) : 100;
  if (toAdvisories) return <Navigate to="/configure/advisory-sources" replace />;

  return (
    <SettingsFrame id="intel-feeds" title={<span className="row" style={{ gap: 10 }}>Prioritization sources <LiveBadge title="Read live from the backend" /></span>}
      sub={<>Everything the risk score uses: CrowdStrike, CISA KEV, EPSS, NVD and exploit sources. Vendor advisories are on <Link to="/configure/advisory-sources">Advisory sources</Link>.</>}>
      {loadError && (
        <div className="lv-status error" role="alert">
          <Icon name="alert" size={16} className="lv-status-ico" />
          <span className="lv-status-msg"><b>Could not load the feed status.</b> {loadError}</span>
        </div>
      )}
      {!status && !loadError && <PageLoading compact label="Loading feed status from the backend…" />}
      {status?.offline && (
        <Callout tone="warn" title="Public threat intel is offline">
          This installation runs offline (OFFLINE_MODE or PUBLIC_INTEL_OFFLINE): the feeds are never contacted and scores use
          the cached data below. To refresh it, sync on a connected machine and import the export here (docs/offline-vm.md).
        </Callout>
      )}

      {(status || loadError) && <FeedSwitchesSection admin={admin} onChanged={reload} />}
      {(status || loadError) && <SyncAllSection admin={admin} now={now} offline={!!status?.offline} onDone={reload} />}

      {status && job && (
        <Section title="Scheduled refresh" icon="activity"
          sub={status.interval_hours > 0
            ? <>Runs every {status.interval_hours} h{status.next_run_at && !status.offline ? <> · next run {relTime(status.next_run_at, now)} ({fmtTime(status.next_run_at)})</> : null}</>
            : "The scheduled refresh is off; use Sync all."}>
          {running ? (
            <div className="col" style={{ gap: 8 }} aria-live="polite">
              <div className="row" style={{ gap: 8 }}><span className="lv-spin" /><span><b>{job.phase ?? "Starting"}</b>{job.trigger ? <span className="muted"> · {job.trigger} run started {relTime(job.started_at, now)}</span> : null}</span></div>
              <Progress value={pct} />
              <div className="muted small">Step {Math.min(step, STEPS.length - 2) || 1} of 4: CISA KEV → EPSS → NVD CVSS → rescoring. NVD is rate-limited, so that step can take a few minutes.</div>
            </div>
          ) : job.status === "complete" ? (
            <div className="row wrap" style={{ gap: 8 }}>
              <Badge tone="low">Last refresh OK</Badge>
              <span>{fmtTime(job.finished_at)} ({relTime(job.finished_at, now)}, {job.trigger ?? "manual"}) — {summaryText(job)}</span>
              {!!job.summary?.kev_changed?.length && <span className="muted small">New in KEV: {job.summary.kev_changed.slice(0, 5).join(", ")}{job.summary.kev_changed.length > 5 ? ` +${job.summary.kev_changed.length - 5}` : ""}</span>}
            </div>
          ) : job.status === "failed" ? (
            <div className="row wrap" style={{ gap: 8 }}><Badge tone="crit">Last refresh failed</Badge><span>{fmtTime(job.finished_at)} — {job.error}</span></div>
          ) : (
            <div className="muted">No refresh has run yet.</div>
          )}
        </Section>
      )}

      {(status || loadError) && <CrowdStrikeCard admin={admin} />}
      {(status || loadError) && <IntelKeys admin={admin} />}

      {status && (
        <Section title="Cached feed data" icon="database" sub="What each feed holds in the cache. A feed keeps its last good data when a pull fails; the error shows here until the next good pull.">
          <table className="lv-table">
            <thead>
              <tr><th>Feed</th><th>Status</th><th>Last success</th><th>Age</th><th style={{ textAlign: "right" }}>Items</th><th style={{ textAlign: "right" }}>Cached</th><th style={{ textAlign: "right" }}>CVEs changed</th><th style={{ textAlign: "right" }}>Rescored</th></tr>
            </thead>
            <tbody>
              {status.feeds.map((f) => {
                const st = feedState(f, status.interval_hours);
                return [
                  <tr key={f.feed}>
                    <td><div className="strong">{f.label}</div><div className="muted small">{f.description}</div>{f.url && <div className="mono small muted" style={{ wordBreak: "break-all" }}>{f.url}</div>}</td>
                    <td><Badge tone={st.tone}>{st.label}</Badge></td>
                    <td title={f.last_attempt_at ? `Last attempt ${fmtTime(f.last_attempt_at)}` : undefined}>{fmtTime(f.last_success_at)}</td>
                    <td>{f.last_success_at ? relTime(f.last_success_at, now).replace(" ago", "") : "—"}</td>
                    <td style={{ textAlign: "right" }}>{f.last_success_at ? fmtNum(f.item_count) : "—"}</td>
                    <td style={{ textAlign: "right" }}>{fmtNum(f.cached_count)}</td>
                    <td style={{ textAlign: "right" }}>{fmtNum(f.cves_changed)}</td>
                    <td style={{ textAlign: "right" }}>{fmtNum(f.vulns_rescored)}</td>
                  </tr>,
                  f.last_error ? (
                    <tr key={`${f.feed}-err`}>
                      <td colSpan={8} style={{ paddingTop: 0 }}>
                        <span className={f.ok ? "muted small" : "small"} style={{ color: f.ok ? undefined : "var(--crit)" }}>
                          <Icon name={f.ok ? "info" : "alert"} size={13} /> {f.ok ? "Note" : "Error"}{f.last_attempt_at ? ` (${relTime(f.last_attempt_at, now)})` : ""}: {f.ok ? f.last_error : shortFeedError(f.last_error).line}
                        </span>
                        {!f.ok && (
                          <span className="small row wrap" style={{ gap: 8, marginTop: 2 }}>
                            <span className="muted">{f.guard_note ? f.guard_note : f.retry_at ? `Retried after ${fmtTime(f.retry_at)}` : status.interval_hours > 0 && status.next_run_at ? `Next try with the scheduled refresh ${relTime(status.next_run_at, now)}` : "Retried on the next refresh"}{f.host ? ` · host ${f.host}` : ""}</span>
                            {f.source_id && <button className="btn ghost sm" onClick={() => testSource(f.source_id!)}><Icon name="activity" size={12} /> Test connection</button>}
                          </span>
                        )}
                      </td>
                    </tr>
                  ) : null,
                ];
              })}
            </tbody>
          </table>
        </Section>
      )}

      {(status || loadError) && <NewCveSync admin={admin} now={now} />}
      {(status || loadError) && <PrioritizationInputs />}

      {status && (
        <Section title="Schedule" icon="clock" sub="Hours between scheduled refreshes (0 turns the schedule off). Also on the exploit-intel settings API as intel_refresh_interval_hours.">
          <div className="row wrap" style={{ gap: 10, alignItems: "center" }}>
            <input className="input" type="number" min={0} max={168} step={1} style={{ width: 120 }} value={interval} disabled={!admin || savingInterval}
              aria-label="Refresh interval in hours" onChange={(e) => setIntervalDraft(e.target.value)} />
            <span className="muted">hours</span>
            {admin && <button className="btn" disabled={savingInterval || Number(interval) === status.interval_hours || interval === ""} onClick={() => void saveInterval()}>{savingInterval ? "Saving…" : "Save"}</button>}
          </div>
        </Section>
      )}

      {(status || loadError) && <ConnectivitySection admin={admin} request={testReq} />}
    </SettingsFrame>
  );
}

/**
 * Advisory sources (/configure/advisory-sources): vendor advisories (CSAF, OSV, GitHub, MSRC,
 * PSIRT RSS, CrowdStrike remediations). Fix guidance only; they never change a risk score, so they
 * live apart from the prioritization sources.
 */
export function AdvisorySourcesPage() {
  const session = useLiveSession();
  const admin = session?.user?.role === "admin";
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const t = window.setInterval(() => setNow(Date.now()), 30_000); return () => window.clearInterval(t); }, []);
  return (
    <SettingsFrame id="advisory-sources" title={<span className="row" style={{ gap: 10 }}>Advisory sources <LiveBadge title="Read live from the backend" /></span>}
      sub={<>Vendor advisories tell you how to fix a vulnerability: affected products, fixed versions and patches. They never change a risk score. Read them under <Link to="/vulnerabilities/advisories">Vulnerabilities, Advisories</Link>.</>}>
      <AdvisorySources admin={admin} now={now} />
      <ConnectivitySection admin={admin} request={null} />
    </SettingsFrame>
  );
}
