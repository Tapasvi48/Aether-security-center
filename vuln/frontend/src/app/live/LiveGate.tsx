/**
 * Live mode sign-in. Decides what the console shows once a backend is configured: first-run setup
 * (the backend says setup_required), sign-in (local, Active Directory or the Aether Portal), a forced password
 * change, the partner portal only (OEM / MSP accounts), or the full console. Signs out on a 401.
 * With no backend configured none of this renders: the console stays on demo data.
 */
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Mark, Icon } from "../ui/icons";
import { backendBase, backendSlice, setBackendToken, SIGNED_OUT_EVENT } from "../data/platform";
import * as api from "./api";
import { applyUser, clearLive, loadAll } from "./sync";
import "./live.css";

type Phase =
  | { kind: "checking" }
  | { kind: "unreachable"; error: string }
  | { kind: "setup"; portal?: api.PortalInfo }
  | { kind: "login"; ldap: boolean; note?: string; portal?: api.PortalInfo }
  | { kind: "password"; user: api.AuthUser }
  | { kind: "ready"; user: api.AuthUser | null; authEnabled: boolean; portal?: api.PortalInfo };

/** The Aether Portal's address in the browser, opened on this console's tile (?app=vuln): PORTAL_URL, else this host
 *  on port 8700. Under the one-port gateway PORTAL_URL is "/" (the portal is at the root): "/?app=vuln". */
export function portalHref(p?: api.PortalInfo | null): string {
  const url = p?.url || `${window.location.protocol}//${window.location.hostname}:8700/`;
  return /[?#]/.test(url) ? url : `${url}?app=vuln`;
}

/** The portal sends the browser to /vuln/#portal_token=<session token> after a portal sign-in: keep the
 *  token like a password sign-in does and take it out of the address bar. Runs before the router
 *  reads the hash. */
export function adoptPortalToken(): boolean {
  try {
    const m = /(?:^#|&)portal_token=([^&]+)/.exec(window.location.hash);
    if (!m) return false;
    setBackendToken(decodeURIComponent(m[1]));
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    return true;
  } catch { return false; }
}

function PortalButton({ portal }: { portal?: api.PortalInfo }) {
  if (!portal?.enabled) return null;
  return (
    <a className="btn lg" href={portalHref(portal)} style={{ justifyContent: "center" }}>
      <Icon name="external" size={15} /> Sign in with Aether Portal
    </a>
  );
}

const errText = (e: unknown) => (e instanceof Error ? e.message.replace(/^HTTP \d+ from \/api\/auth\/[a-z-]+: /, "") : String(e));

function AuthCard({ title, sub, children }: { title: string; sub: ReactNode; children: ReactNode }) {
  return (
    <div className="lv-auth">
      <div className="lv-auth-card">
        <div className="lv-auth-brand"><Mark size={28} /><span>TelecomSec</span><span className="lv-auth-host" title={backendBase()}>{backendBase().replace(/^https?:\/\//, "")}</span></div>
        <h1>{title}</h1>
        <p className="lv-auth-sub">{sub}</p>
        {children}
      </div>
      <button className="lv-auth-demo" onClick={() => { backendSlice.set((b) => ({ ...b, baseUrl: "", forceDemo: true })); window.location.reload(); }}>
        Use the demo instead (no backend)
      </button>
    </div>
  );
}
function Err({ text }: { text: string | null }) { return text ? <div className="lv-auth-err" role="alert"><Icon name="alert" size={15} />{text}</div> : null; }
const PW_HINT = "10+ characters, upper and lower case and a number.";

export function SetupScreen({ onDone, portal }: { onDone: () => void; portal?: api.PortalInfo }) {
  const [f, setF] = useState({ name: "", email: "", password: "" });
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null);
    try { const r = await api.auth.setup(f); setBackendToken(r.token); onDone(); } catch (x) { setErr(errText(x)); } finally { setBusy(false); }
  };
  return (
    <AuthCard title="Create the admin account" sub="First run: this account manages users, OEM and MSP access, and settings.">
      <form className="lv-auth-form" onSubmit={submit}>
        <label>Name<input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required autoFocus /></label>
        <label>Work email<input className="input" type="email" autoComplete="username" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} required /></label>
        <label>Password<input className="input" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} required /><span className="lv-auth-hint">{PW_HINT}</span></label>
        <Err text={err} />
        <button className="btn primary lg" type="submit" disabled={busy}>{busy ? "Creating…" : "Create admin and sign in"}</button>
      </form>
      <PortalButton portal={portal} />
    </AuthCard>
  );
}

export function LoginScreen({ ldap, note, onDone, portal }: { ldap: boolean; note?: string; onDone: () => void; portal?: api.PortalInfo }) {
  // Portal-only consoles keep the password form as break-glass behind ?local=1.
  const localForm = !(portal?.enabled && portal.only) || new URLSearchParams(window.location.search).get("local") === "1";
  const [method, setMethod] = useState<"local" | "ldap">("local");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null);
    try { const r = await api.auth.login({ email, password, method }); setBackendToken(r.token); onDone(); } catch (x) { setErr(errText(x)); } finally { setBusy(false); }
  };
  return (
    <AuthCard title="Sign in" sub={localForm ? "Security team, OEM and MSP partners sign in here." : "This console signs in through the Aether Portal."}>
      {note && <div className="lv-auth-note"><Icon name="info" size={15} />{note}</div>}
      <PortalButton portal={portal} />
      {localForm && ldap && (
        <div className="seg" style={{ alignSelf: "flex-start" }}>
          <button type="button" aria-pressed={method === "local"} onClick={() => setMethod("local")}>Email</button>
          <button type="button" aria-pressed={method === "ldap"} onClick={() => setMethod("ldap")}>Active Directory</button>
        </div>
      )}
      {localForm && <form className="lv-auth-form" onSubmit={submit}>
        <label>{method === "ldap" ? "AD user name" : "Email"}<input className="input" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus /></label>
        <label>Password<input className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></label>
        <Err text={err} />
        <button className="btn primary lg" type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
      </form>}
    </AuthCard>
  );
}

export function PasswordScreen({ onDone }: { onDone: () => void }) {
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setErr(null);
    if (pw !== pw2) return setErr("The two passwords do not match.");
    setBusy(true);
    try { await api.auth.changePassword({ new_password: pw }); onDone(); } catch (x) { setErr(errText(x)); } finally { setBusy(false); }
  };
  return (
    <AuthCard title="Set your password" sub="Your account was created with a temporary password. Choose your own to continue.">
      <form className="lv-auth-form" onSubmit={submit}>
        <label>New password<input className="input" type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} required autoFocus /><span className="lv-auth-hint">{PW_HINT}</span></label>
        <label>Repeat it<input className="input" type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} required /></label>
        <Err text={err} />
        <button className="btn primary lg" type="submit" disabled={busy}>{busy ? "Saving…" : "Save and continue"}</button>
      </form>
    </AuthCard>
  );
}

/** Signed-in user and sign-out, for the shell (account menu) and the partner portal. */
export interface LiveSession { user: api.AuthUser | null; authEnabled: boolean; signOut: () => void; refresh: () => void; portal?: api.PortalInfo }

export function LiveGate({ console: Console, portal: Portal }: { console: (s: LiveSession) => ReactNode; portal: (s: LiveSession) => ReactNode }) {
  const [phase, setPhase] = useState<Phase>({ kind: "checking" });
  const check = useCallback(async (note?: string) => {
    setPhase({ kind: "checking" });
    try {
      const s = await api.auth.status();
      if (s.setup_required) return setPhase({ kind: "setup", portal: s.portal });
      if (s.auth_enabled && !s.user) { setBackendToken(""); return setPhase({ kind: "login", ldap: s.ldap_enabled, note, portal: s.portal }); }
      if (s.user?.must_change_password) return setPhase({ kind: "password", user: s.user });
      if (s.user) applyUser(s.user);
      setPhase({ kind: "ready", user: s.user, authEnabled: s.auth_enabled, portal: s.portal });
      if (!s.user?.external) void loadAll();
    } catch (e) {
      setPhase({ kind: "unreachable", error: errText(e) });
    }
  }, []);
  useEffect(() => { void check(); }, [check]);
  useEffect(() => {
    const out = () => { clearLive(); void check("Your session ended. Sign in again."); };
    window.addEventListener(SIGNED_OUT_EVENT, out);
    return () => window.removeEventListener(SIGNED_OUT_EVENT, out);
  }, [check]);
  const signOut = useCallback(() => { setBackendToken(""); clearLive(); void check(); }, [check]);

  switch (phase.kind) {
    case "checking": return <div className="lv-auth"><div className="lv-auth-wait"><span className="pf-spin" /> Connecting to {backendBase().replace(/^https?:\/\//, "")}…</div></div>;
    case "unreachable": return (
      <AuthCard title="Cannot reach the backend" sub={<>The console is set to use <span className="mono">{backendBase()}</span>.</>}>
        <Err text={phase.error} />
        <button className="btn primary lg" onClick={() => void check()}><Icon name="refresh" size={15} /> Try again</button>
      </AuthCard>
    );
    case "setup": return <SetupScreen portal={phase.portal} onDone={() => void check()} />;
    case "login": return <LoginScreen ldap={phase.ldap} note={phase.note} portal={phase.portal} onDone={() => void check()} />;
    case "password": return <PasswordScreen onDone={() => void check()} />;
    case "ready": {
      const s: LiveSession = { user: phase.user, authEnabled: phase.authEnabled, signOut, refresh: () => void check(), portal: phase.portal };
      return <>{phase.user?.external ? Portal(s) : Console(s)}</>;
    }
  }
}
