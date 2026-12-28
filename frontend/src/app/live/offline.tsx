/**
 * Offline mode (air-gapped install, docs/offline-vm.md). The backend refuses every outbound call
 * when OFFLINE_MODE is set (or the admin switch is on) and answers the actions that only exist to
 * reach the outside world - connection tests, syncs, emails, External ASM scans - with 409
 * "offline_mode". This module reads that state once (GET /api/system/offline) and shows it:
 *  - a pill in the top bar ("Offline"), with what is switched off in its tooltip;
 *  - a notice on the pages whose actions are switched off, so nobody clicks Sync and waits.
 * Everything that works on the data already in the database (imports of files, prioritization with
 * the stored intel, cases, reports) works as usual.
 */
import { useEffect, useSyncExternalStore } from "react";
import { useLocation } from "react-router-dom";
import { backendFetch } from "../data/platform";
import { isLive } from "./sync";
import { Callout } from "../ui/kit";
import { Icon } from "../ui/icons";

export interface OfflineStatus {
  offline_mode: boolean;
  source: "env" | "setting" | null;
  public_intel_offline: boolean;
  allowed_hosts: string[];
  disabled_features: string[];
}

let state: OfflineStatus | null = null;
let loadedAt = 0;
let loading: Promise<void> | null = null;
const listeners = new Set<() => void>();
const REFRESH_MS = 5 * 60 * 1000;

function load(force = false): Promise<void> {
  if (!isLive()) return Promise.resolve();
  if (loading) return loading;
  if (!force && state && Date.now() - loadedAt < REFRESH_MS) return Promise.resolve();
  loading = backendFetch<OfflineStatus>("/api/system/offline", { background: true })
    .then((r) => {
      if (r.ok && r.data) { state = r.data; loadedAt = Date.now(); listeners.forEach((l) => l()); }
    })
    .finally(() => { loading = null; });
  return loading;
}

/** Re-read the state now (after the admin switch changed it). */
export function refreshOfflineStatus() { return load(true); }

/** The offline state, or null while unknown / in demo mode. */
export function useOfflineStatus(): OfflineStatus | null {
  const snap = useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => state, () => state);
  useEffect(() => { void load(); }, []);
  return isLive() ? snap : null;
}

/** True when the backend makes no outbound calls. */
export function useOfflineMode(): boolean {
  return !!useOfflineStatus()?.offline_mode;
}

/** True when an API error is the backend's offline-mode refusal (409, code "offline_mode"). */
export function isOfflineRefusal(err: unknown): boolean {
  const text = err instanceof Error ? err.message : String(err ?? "");
  return /offline mode is on/i.test(text);
}

const TITLE = "Offline mode: this installation makes no outbound calls";

/** Top-bar pill. */
export function OfflinePill() {
  const st = useOfflineStatus();
  if (!st?.offline_mode) return null;
  const off = st.disabled_features.length ? `\n\nSwitched off: ${st.disabled_features.join(", ")}.` : "";
  const how = st.source === "env" ? "Set by OFFLINE_MODE on the server." : "Switched on by an admin (System > Offline mode).";
  return (
    <span className="lv-offline" title={`${TITLE}. ${how}${off}\n\nScores use the threat intel already stored; refresh it on a connected machine and import it (docs/offline-vm.md).`}>
      <Icon name="lock" size={12} /> Offline
    </span>
  );
}

/** Pages whose own actions need the outside world: (path prefix, what is switched off there). */
const PAGES: [string, string][] = [
  ["/integrations", "Connection tests, syncs and pulls from Tenable, CrowdStrike, Jira, ServiceNow, Teams and the scanner APIs"],
  ["/configure/intel-feeds", "Threat intel refreshes and source tests (CISA KEV, EPSS, NVD, exploit feeds, CrowdStrike)"],
  ["/configure/advisory-sources", "Vendor advisory syncs"],
  ["/configure/jira", "Jira tests and syncs"],
  ["/configure/email-templates", "Sending email"],
  ["/configure/notifications", "Sending email and Teams messages"],
  ["/configure/users", "Active Directory / LDAP tests and sign-in (use console accounts)"],
  ["/easm/scans", "External ASM scans"],
  ["/easm/scanners", "External ASM scans"],
  ["/easm/discovery", "External ASM scans and lookups"],
  ["/easm/integrations", "External ASM connector tests, SIEM pushes, tickets and emailed reports"],
  ["/easm/settings", "External ASM connector tests"],
];

/** A notice at the top of pages whose actions are switched off. */
export function OfflineRouteNotice() {
  const { pathname } = useLocation();
  const st = useOfflineStatus();
  if (!st?.offline_mode) return null;
  const hit = PAGES.find(([p]) => pathname === p || pathname.startsWith(p + "/"));
  if (!hit) return null;
  return (
    <div style={{ marginBottom: 12 }}>
      <Callout tone="warn" icon="lock" title="Offline mode">
        {hit[1]} are switched off on this installation: it makes no outbound calls. Saved settings and the data already
        imported stay as they are; prioritization uses the threat intel already stored. To refresh, run the console on a
        connected machine and import its export here (docs/offline-vm.md).
      </Callout>
    </div>
  );
}
