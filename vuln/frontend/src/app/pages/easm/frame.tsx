import { useEffect, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { Icon } from "../../ui/icons";
import { type AssetType } from "../../data/easm";
import { easmConnSlice, remoteSlice, reloadAll, checkEasm } from "../../live/easm";
import { eaUi, openEntity } from "./common";
import { AssetLayer } from "./drawers";
import { EntityDrawer, FindingDrawer } from "./entity";
import { startConfigSync } from "../../live/easm-config";

const TYPES: AssetType[] = ["domain", "subdomain", "ip", "netblock", "asn", "cloud", "webapp", "service", "technology", "certificate"];

export function ModeBar() {
  const conn = easmConnSlice.use();
  const remote = remoteSlice.use();
  useEffect(() => { if (!conn.lastCheck) void checkEasm(); }, [conn.lastCheck]);
  const errs = Object.entries(remote).filter(([, v]) => v.error);
  if (!errs.length) return null;
  const loading = Object.values(remote).some((v) => v.loading);
  return (
    <div className="ea-mode remote err">
      <span className="ea-pill bad"><Icon name="alert" size={12} />{`${errs.length} request${errs.length === 1 ? "" : "s"} failed`}</span>
      <span className="ellipsis grow small" title={errs.map(([k, v]) => `${k}: ${v.error}`).join("\n")}><b>{errs[0][0]}</b>: {errs[0][1].error}</span>
      <button className="btn sm" onClick={() => reloadAll()} disabled={loading}><Icon name="refresh" size={13} />Retry</button>
    </div>
  );
}

/** Every EASM page renders inside this: error strip, connect state and the shared drawers. */
export function EaFrame({ children, wide }: { children: ReactNode; wide?: boolean }) {
  useEffect(() => { void startConfigSync(); }, []);
  const [sp] = useSearchParams();
  const ent = sp.get("entity") ?? (sp.get("host") ? `ip:${sp.get("host")}` : null), fp = sp.get("finding");
  useEffect(() => {
    if (!ent) return;
    const i = ent.indexOf(":");
    const t = ent.slice(0, i) as AssetType;
    if (TYPES.includes(t)) openEntity(t, ent.slice(i + 1));
  }, [ent]);
  useEffect(() => { if (fp) eaUi.set((s) => ({ ...s, finding: fp })); }, [fp]);
  return (
    <div className="page ea" style={wide ? { maxWidth: 1800 } : undefined}>
      <ModeBar />
      {children}
      <EntityDrawer />
      <FindingDrawer />
      <AssetLayer />
    </div>
  );
}
