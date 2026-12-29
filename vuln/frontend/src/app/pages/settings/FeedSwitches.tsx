/**
 * Feeds & external connections (part of /configure/intel-feeds): every outside source prioritization
 * and enrichment use, one row each, with an on/off switch, a status dot, the last sync and its error,
 * the host it contacts and a Test button (one small request, nothing stored; it also works while the
 * feed is switched off, so a feed can be checked before it is turned on).
 *
 * Live: GET /api/intel/feeds, PUT /api/intel/feeds/{id} {enabled}, POST /api/intel/feeds/{id}/test
 * (admins; refused in offline mode and on the VM's read-only copy, where the section is read-only).
 * Demo: a believable sample whose switches and tests are simulated.
 */
import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import { Icon } from "../../ui/icons";
import { Badge, Callout, PageLoading, Spinner, StatusDot, Toggle, useToast } from "../../ui/kit";
import { isLive } from "../../live/sync";
import { call } from "../../live/api";
import { inBackground } from "../../data/platform";
import { Section } from "./common";

export interface FeedTest {
  ok: boolean; reachable: boolean; http_status: number | null; auth: "ok" | "failed" | "no_key" | null;
  duration_ms: number | null; detail: string; url: string | null; host: string | null; tested_at: string; enabled?: boolean;
}
export interface FeedRow {
  id: string; name: string; group: string; group_label: string; purpose: string;
  enabled: boolean; default_enabled: boolean; effective: boolean;
  state: "on" | "off" | "offline" | "not_configured" | "error"; note: string | null; configured: boolean; needs_key: boolean;
  switch_source: "feed" | "advisory_sources" | "prioritization_tier" | string;
  hosts: string[]; urls: string[];
  last_attempt_at: string | null; last_sync_at: string | null; last_status: "ok" | "warning" | "failed" | "running" | "never" | string;
  last_error: string | null; item_count: number; last_items: number | null; last_test: FeedTest | null;
}
export interface FeedList { offline: boolean; offline_mode: boolean; read_only: boolean; groups: Record<string, string>; feeds: FeedRow[] }

export const feedsApi = {
  list: () => call<FeedList>("GET", "/api/intel/feeds"),
  set: (id: string, enabled: boolean) => call<FeedRow>("PUT", `/api/intel/feeds/${encodeURIComponent(id)}`, { body: { enabled } }),
  test: (id: string) => call<FeedTest>("POST", `/api/intel/feeds/${encodeURIComponent(id)}/test`, { timeoutSec: 60 }),
};

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const fmtTime = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—";

/** Status dot colour and words for a row. */
function dot(f: FeedRow): { color: string; label: string } {
  if (f.state === "offline") return { color: "var(--ink-3)", label: "Offline mode" };
  if (f.state === "off") return { color: "var(--ink-3)", label: "Off" };
  if (f.state === "not_configured") return { color: "var(--med)", label: "Not configured" };
  if (f.state === "error") return { color: "var(--crit)", label: "Settings error" };
  if (f.last_status === "failed") return { color: "var(--crit)", label: "Last sync failed" };
  if (f.last_status === "warning") return { color: "var(--med)", label: "Partial" };
  if (f.last_status === "ok") return { color: "var(--low)", label: "OK" };
  if (f.last_status === "running") return { color: "var(--med)", label: "Syncing" };
  return { color: "var(--ink-3)", label: "Not synced yet" };
}

function testLine(t: FeedTest): string {
  const parts = [t.detail];
  if (t.auth === "ok") parts.push("key accepted");
  if (t.duration_ms != null) parts.push(`${t.duration_ms} ms`);
  return parts.filter(Boolean).join(" · ");
}

/* ------------------------------------------------------------------ demo sample */
const H = 3_600_000;
function demoFeeds(now = Date.now()): FeedList {
  const at = (h: number) => new Date(now - h * H).toISOString();
  const row = (id: string, name: string, group: string, group_label: string, purpose: string, hosts: string[],
    extra: Partial<FeedRow> = {}): FeedRow => ({
    id, name, group, group_label, purpose, hosts, urls: hosts.map((h) => `https://${h}/`), enabled: true, default_enabled: true,
    effective: true, state: "on", note: null, configured: true, needs_key: false, switch_source: "feed",
    last_attempt_at: at(5), last_sync_at: at(5), last_status: "ok", last_error: null, item_count: 0, last_items: null,
    last_test: null, ...extra,
  });
  return {
    offline: false, offline_mode: false, read_only: false,
    groups: { public_intel: "Public threat intel", exploit: "Public exploit sources", keyed: "Keyed intel services",
      crowdstrike: "CrowdStrike", advisory: "Vendor advisories", ai: "AI model" },
    feeds: [
      row("cisa_kev", "CISA KEV catalog", "public_intel", "Public threat intel", "Known exploited vulnerabilities.", ["www.cisa.gov"], { item_count: 1486 }),
      row("epss", "FIRST EPSS", "public_intel", "Public threat intel", "Exploit prediction score per CVE.", ["api.first.org", "epss.cyentia.com"], { item_count: 2390 }),
      row("nvd", "NVD CVE API", "public_intel", "Public threat intel", "CVSS v3, CWE and exploit-tagged references.", ["services.nvd.nist.gov"],
        { item_count: 2207, last_status: "warning", last_error: "NVD throttled the backfill after 50 request(s)" }),
      row("exploitdb", "ExploitDB", "exploit", "Public exploit sources", "Weaponized public exploit list.", ["gitlab.com"], { item_count: 812 }),
      row("github_poc", "PoC-in-GitHub", "exploit", "Public exploit sources", "Public PoC repositories per CVE.", ["raw.githubusercontent.com"],
        { enabled: false, effective: false, state: "off", note: "Switched off: no outbound call; prioritization uses the data already stored.", item_count: 133 }),
      row("greynoise", "GreyNoise", "keyed", "Keyed intel services", "Exploitation seen in the wild per CVE (needs an API key).", ["api.greynoise.io"],
        { state: "not_configured", effective: false, configured: false, needs_key: true, note: "No API key / credentials saved: nothing is called until one is.", last_status: "never", last_sync_at: null, last_attempt_at: null }),
      row("advisory_csaf", "Vendor CSAF advisories", "advisory", "Vendor advisories", "Cisco, Siemens, Red Hat CSAF providers.", ["www.cisco.com", "cert-portal.siemens.com"],
        { switch_source: "advisory_sources", item_count: 402 }),
    ],
  };
}

/* ------------------------------------------------------------------ section */
export function FeedSwitchesSection({ admin, onChanged }: { admin: boolean; onChanged?: () => void }) {
  const live = isLive();
  const toast = useToast();
  const [data, setData] = useState<FeedList | null>(() => (live ? null : demoFeeds()));
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState<Record<string, "switch" | "test" | undefined>>({});

  const load = useCallback(async (background = false) => {
    if (!live) return;
    try { const d = await inBackground(() => feedsApi.list(), background); setData(d); setErr(null); }
    catch (e) { setErr(msg(e)); }
  }, [live]);

  useEffect(() => {
    if (!live) return undefined;
    void load(false);
    const t = window.setInterval(() => void load(true), 60_000);
    return () => window.clearInterval(t);
  }, [live, load]);

  const readOnly = !admin || !!data?.read_only;
  const testsOff = readOnly || !!data?.offline_mode;
  const groups = useMemo(() => {
    const out: { key: string; label: string; rows: FeedRow[] }[] = [];
    for (const f of data?.feeds ?? []) {
      let g = out.find((x) => x.key === f.group);
      if (!g) { g = { key: f.group, label: f.group_label, rows: [] }; out.push(g); }
      g.rows.push(f);
    }
    return out;
  }, [data]);

  const patch = (id: string, upd: Partial<FeedRow>) =>
    setData((d) => (d ? { ...d, feeds: d.feeds.map((f) => (f.id === id ? { ...f, ...upd } : f)) } : d));

  const flip = async (f: FeedRow, on: boolean) => {
    if (f.switch_source === "prioritization_tier"
      && !window.confirm(`${on ? "Switch on" : "Switch off"} the AI model? This is the AI reasoning tier of prioritization: every open vulnerability is rescored.`)) return;
    if (!live) {
      patch(f.id, { enabled: on, effective: on && f.configured, state: on ? (f.configured ? "on" : "not_configured") : "off",
        note: on ? null : "Switched off: no outbound call; prioritization uses the data already stored." });
      toast(`${f.name} switched ${on ? "on" : "off"}`, "checkCircle");
      return;
    }
    setBusy((b) => ({ ...b, [f.id]: "switch" }));
    try {
      const row = await feedsApi.set(f.id, on);
      patch(f.id, row);
      toast(`${f.name} switched ${on ? "on" : "off"}`, "checkCircle");
      onChanged?.();
    } catch (e) {
      toast(msg(e), "alert");
    } finally {
      setBusy((b) => ({ ...b, [f.id]: undefined }));
    }
  };

  const test = async (f: FeedRow) => {
    if (!live) {
      const t: FeedTest = { ok: f.configured, reachable: f.configured, http_status: f.configured ? 200 : null, auth: f.needs_key ? (f.configured ? "ok" : "no_key") : null,
        duration_ms: f.configured ? 180 + Math.round(Math.random() * 300) : null, detail: f.configured ? "Reachable (HTTP 200)." : (f.note ?? "Not configured"),
        url: f.urls[0] ?? null, host: f.hosts[0] ?? null, tested_at: new Date().toISOString() };
      patch(f.id, { last_test: t });
      return;
    }
    setBusy((b) => ({ ...b, [f.id]: "test" }));
    try {
      const t = await feedsApi.test(f.id);
      patch(f.id, { last_test: t });
      toast(`${f.name}: ${t.ok ? "reachable" : "check failed"}`, t.ok ? "checkCircle" : "alert");
    } catch (e) {
      toast(msg(e), "alert");
    } finally {
      setBusy((b) => ({ ...b, [f.id]: undefined }));
    }
  };

  return (
    <Section title="Feeds & external connections" icon="globe"
      sub={<>Every outside source prioritization and enrichment use. A feed that is off makes no outbound call; scores use the data already stored. Test sends one small request (nothing is stored) and works while a feed is off.</>}
      right={live ? <button className="btn ghost sm" onClick={() => void load(false)} aria-label="Reload feeds"><Icon name="refresh" size={13} /> Reload</button> : undefined}>
      {err && <div role="alert" className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Could not load the feeds: {err}</div>}
      {!data && !err && <PageLoading compact label="Loading feeds…" />}
      {data?.read_only && <Callout tone="info" title="Read-only copy">This is the VM's copy of the laptop console: switches are changed and feeds tested on the laptop.</Callout>}
      {data?.offline_mode && !data.read_only && <Callout tone="warn" title="Offline mode is on">No feed is contacted while offline mode is on, whatever its switch says; the switches still apply once it is off.</Callout>}
      {data && (
        <table className="lv-table">
          <thead>
            <tr><th style={{ width: 56 }}>On</th><th>Feed</th><th>Status</th><th>Last sync</th><th style={{ textAlign: "right" }}>Items</th><th>Contacts</th><th /></tr>
          </thead>
          <tbody>
            {groups.map((g) => (
              <Fragment key={g.key}>
                <tr><td colSpan={7} className="muted small strong" style={{ paddingTop: 12 }}>{g.label}</td></tr>
                {g.rows.map((f) => {
                  const d = dot(f);
                  const t = f.last_test;
                  return (
                    <Fragment key={f.id}>
                      <tr>
                        <td>{busy[f.id] === "switch" ? <Spinner size="sm" /> :
                          <Toggle on={f.enabled} disabled={readOnly || !!busy[f.id]} label={`${f.name} on or off`} onChange={(v) => void flip(f, v)} />}</td>
                        <td>
                          <div className="strong">{f.name}</div>
                          <div className="muted small">{f.purpose}</div>
                          {f.switch_source === "advisory_sources" && <div className="muted small">Same switch as on Advisory sources.</div>}
                        </td>
                        <td><span className="row" style={{ gap: 6, whiteSpace: "nowrap" }}><StatusDot color={d.color} />{d.label}</span></td>
                        <td title={f.last_attempt_at ? `Last attempt ${fmtTime(f.last_attempt_at)}` : undefined}>{fmtTime(f.last_sync_at)}</td>
                        <td style={{ textAlign: "right" }}>{f.item_count ? f.item_count.toLocaleString() : "—"}</td>
                        <td className="mono small" style={{ wordBreak: "break-all" }}>{f.hosts.length ? f.hosts.join(", ") : <span className="muted">—</span>}</td>
                        <td style={{ textAlign: "right" }}>
                          <button className="btn ghost sm" disabled={testsOff || !!busy[f.id]} onClick={() => void test(f)}
                            title={data.offline_mode ? "Offline mode is on: nothing is contacted" : readOnly ? "Only an admin on the laptop console can test" : `One small request to ${f.hosts[0] ?? "the feed"}`}>
                            {busy[f.id] === "test" ? <Spinner size="sm" /> : <Icon name="activity" size={12} />} Test
                          </button>
                        </td>
                      </tr>
                      {(f.note || f.last_error || t) && (
                        <tr>
                          <td />
                          <td colSpan={6} style={{ paddingTop: 0 }}>
                            <div className="col small" style={{ gap: 2 }}>
                              {f.note && <span className="muted"><Icon name="info" size={12} /> {f.note}</span>}
                              {f.last_error && (
                                <span style={{ color: f.last_status === "failed" ? "var(--crit)" : undefined }} className={f.last_status === "failed" ? undefined : "muted"}>
                                  <Icon name={f.last_status === "failed" ? "alert" : "info"} size={12} /> {f.last_status === "failed" ? "Last error" : "Note"}: {f.last_error}
                                </span>
                              )}
                              {t && (
                                <span className="row wrap" style={{ gap: 6 }}>
                                  <Badge tone={t.ok ? "low" : t.reachable ? "med" : "crit"}>{t.ok ? "Test OK" : t.reachable ? "Reached, not OK" : "Test failed"}</Badge>
                                  {t.http_status != null && <span className="mono">HTTP {t.http_status}</span>}
                                  {t.auth === "failed" && <Badge tone="crit">Key refused</Badge>}
                                  <span className="muted">{testLine(t)} · {fmtTime(t.tested_at)}</span>
                                </span>
                              )}
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
