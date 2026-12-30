"use client";
import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Command } from "cmdk";
import * as Dialog from "@radix-ui/react-dialog";
import { BadgeCheck, Boxes, Flame, Globe2, Waypoints, History, Radar, ShieldAlert, Upload, AlertTriangle, Building2, Copy, Network, FileSpreadsheet, FileText, Globe, LayoutDashboard, Menu, Monitor, Moon, PackagePlus, PlugZap, RefreshCw, Search, Settings, ShieldCheck, Sun, Target, WifiOff, ShieldQuestion, GitCompare, Database, PackageCheck, ClipboardCheck, Plug, Route, Siren, UsersRound, ListTree, ScanSearch, ChevronRight, PanelLeftClose, PanelLeftOpen, Earth, BellRing, Bug, Cpu, Bot, Crosshair, Layers, BookOpen, Trophy, CalendarCheck, ScanLine, Radio, ListChecks, GitMerge, Puzzle, Laptop, Check } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { fmtN, fmtRel } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Badge, Button } from "./ui";
import { HostStatus } from "./badges";
import { useHostDrawer } from "./host-drawer";
import { ChatDock } from "./ai/chat";
import { nextSyncLabel, useSyncStatus } from "./sync-progress";
import { MirrorBanner, UserMenu } from "./access";
import { SavedViewsButton } from "./saved-views";
import { AssetSearchGroup } from "./global-search";
import { Bookmark as BookmarkIcon, CalendarRange, ListTodo } from "lucide-react";
import { store } from "@/lib/base";

const NAV: { section?: string; items: { href: string; label: string; icon: React.ElementType }[] }[] = [
  { items: [
    { href: "/", label: "Overview", icon: LayoutDashboard },
    { href: "/ip-search/", label: "Asset 360 search", icon: Globe },
    { href: "/search/", label: "Search everything", icon: Search },
    { href: "/saved-views/", label: "Saved views", icon: BookmarkIcon },
  ] },
  { section: "AI SOC", items: [
    { href: "/falcon-mcp/", label: "AI SOC assistant", icon: Bot },
    { href: "/ioc/", label: "IOC check", icon: Crosshair },
    { href: "/falcon-mcp/?tab=fabric", label: "Data fabric", icon: Layers },
    { href: "/falcon-mcp/?tab=kb", label: "Knowledge base", icon: BookOpen },
  ] },
  { section: "SIEM & logging", items: [
    { href: "/splunk/", label: "Splunk overview", icon: Database },
    { href: "/splunk/?tab=socops", label: "SOC operations", icon: UsersRound },
    { href: "/splunk/?tab=coverage", label: "Logging coverage", icon: ShieldAlert },
    { href: "/splunk/?tab=notables", label: "Splunk detections", icon: Siren },
    { href: "/splunk/?tab=usecases", label: "Detection use cases", icon: ClipboardCheck },
    { href: "/splunk/?tab=sync", label: "Splunk sync", icon: RefreshCw },
    { href: "/ndr/", label: "Seceon NDR", icon: Radio },
  ] },
  { section: "Attack surface", items: [
    { href: "/surface/", label: "Attack surface", icon: Earth },
    { href: "/passive-scan/", label: "Internet DB scan", icon: ScanSearch },
    { href: "/subnets/", label: "Subnets & VLANs", icon: Network },
  ] },
  { section: "Leadership & SOC", items: [
    { href: "/alerts/", label: "Alerts", icon: BellRing },
    { href: "/top-risks/", label: "Top riskiest assets", icon: Siren },
    { href: "/attack-paths/", label: "Attack paths", icon: Route },
    { href: "/analysts/", label: "Analyst workload", icon: UsersRound },
    { href: "/attendance/", label: "Analyst attendance", icon: CalendarCheck },
    { href: "/scorecards/", label: "Scorecards", icon: Trophy },
    { href: "/weekly-report/", label: "Weekly report", icon: CalendarRange },
  ] },
  { section: "CrowdStrike", items: [
    { href: "/assets/", label: "CrowdStrike assets", icon: Monitor },
    { href: "/detections/", label: "Detections", icon: Siren },
    { href: "/health/", label: "Offline", icon: WifiOff },
    { href: "/duplicates/", label: "Duplicates", icon: Copy },
    { href: "/routing/", label: "Routing conflicts", icon: Network },
    { href: "/installs/", label: "New installs", icon: PackagePlus },
    { href: "/feasibility/", label: "EDR feasibility", icon: ShieldQuestion },
    { href: "/sensors/", label: "Sensor versions & OS", icon: Cpu },
    { href: "/policies/", label: "Prevention policies", icon: ShieldCheck },
    { href: "/spotlight/", label: "Spotlight vulnerabilities", icon: Bug },
  ] },
  { section: "Inventory", items: [
    { href: "/inventory/", label: "All inventory", icon: Boxes },
    { href: "/lobs/", label: "LOB inventory", icon: Building2 },
    { href: "/inventory-sources/", label: "Inventory sources", icon: Database },
    { href: "/exposure/", label: "Internet exposed", icon: Globe2 },
    { href: "/matrix/", label: "Communication matrix", icon: Waypoints },
    { href: "/coverage/", label: "Coverage gaps", icon: Target },
    { href: "/gap-queue/", label: "Gap work queue", icon: ListTodo },
    { href: "/matrix-ips/", label: "Matrix asset register", icon: ListTree },
    { href: "/possible-matches/", label: "Possible matches", icon: GitMerge },
    { href: "/lookup/", label: "Bulk lookup", icon: ListChecks },
    { href: "/integrations/", label: "Integrations (NIAM)", icon: Puzzle },
    { href: "/templates/", label: "Templates", icon: FileText },
  ] },
  { section: "Vulnerability", items: [
    { href: "/vulnerabilities/", label: "Vulnerabilities", icon: ShieldAlert },
    { href: "/tenable/", label: "Tenable", icon: ScanLine },
    { href: "/scan-gaps/", label: "Scan coverage", icon: Radar },
    { href: "/risk/", label: "Risk ranking", icon: Flame },
    { href: "/exceptions/", label: "Exceptions (SOD)", icon: BadgeCheck },
  ] },
  { section: "Patch & MBSS", items: [
    { href: "/patches/", label: "Patches & errata", icon: PackageCheck },
    { href: "/mbss/", label: "MBSS compliance", icon: ClipboardCheck },
  ] },
  { section: "System", items: [
    { href: "/connectors/", label: "Connectors", icon: Plug },
    { href: "/upload/", label: "Upload center", icon: Upload },
    { href: "/reports/", label: "Reports", icon: FileSpreadsheet },
    { href: "/settings/", label: "Sync & settings", icon: Settings },
  ] },
];

function useSync() {
  const qc = useQueryClient();
  const wasRunning = React.useRef(false);
  const wasRefreshing = React.useRef(false);
  const q = useSyncStatus();
  React.useEffect(() => {  // background re-matching after a large upload: refresh every page's data when it ends
    const r = !!q.data?.refresh?.running;
    if (wasRefreshing.current && !r) {
      if (q.data?.refresh?.error) toast.error(`Matching failed: ${q.data.refresh.error}`);
      else toast.success(`Inventory matched with CrowdStrike · ${q.data?.refresh?.seconds ?? ""}s`);
      qc.invalidateQueries({ predicate: (x) => x.queryKey[0] !== "sync-status" });
    }
    wasRefreshing.current = r;
  }, [q.data, qc]);
  React.useEffect(() => {
    const running = !!q.data?.running;
    if (wasRunning.current && !running) {
      const last = q.data?.runs?.[0];
      if (last?.status === "ok") toast.success(`Sync complete · ${last.message || ""}`);
      else if (last) toast.error(`Sync failed: ${last.message}`);
      qc.invalidateQueries({ predicate: (x) => x.queryKey[0] !== "sync-status" });
    }
    wasRunning.current = running;
  }, [q.data, qc]);
  const start = async () => {
    const r = await api<any>("/api/sync", { method: "POST" });
    r.ok ? toast.message("Sync started") : toast.warning(r.message);
    q.refetch();
  };
  return { status: q.data, start };
}

export function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [currentTab, setCurrentTab] = React.useState<string | null>(null);
  const [mobileNav, setMobileNav] = React.useState(false);
  const [paletteOpen, setPaletteOpen] = React.useState(false);
  // desktop: hide the navigation panel for more room (remembered; Ctrl/⌘ + B toggles)
  const [navHidden, setNavHidden] = React.useState(false);
  React.useEffect(() => { try { setNavHidden(store.get("nav-hidden") === "1"); } catch {} }, []);
  const toggleNav = React.useCallback(() => setNavHidden((v) => {
    try { store.set("nav-hidden", v ? "0" : "1"); } catch {}
    return !v;
  }), []);
  const { status, start } = useSync();
  const meta = useQuery({ queryKey: ["meta"], queryFn: () => api<any>("/api/meta"), staleTime: 60_000 });
  if (meta.data) (globalThis as any).__staleHours = parseFloat(meta.data.settings.stale_online_hours || "1");
  const lastOk = status?.runs?.find((r: any) => r.status === "ok");

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "b") {
        e.preventDefault();
        toggleNav();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [toggleNav]);
  React.useEffect(() => setMobileNav(false), [pathname]);
  // browser tab title: "<page> · Aether Security Center" (the page's nav label; tabs count as their own page)
  React.useEffect(() => {
    const items = NAV.flatMap((g) => g.items);
    const path = pathname.replace(/\/$/, "") || "/";
    const hit = (currentTab && items.find((it) => it.href.split("?")[0].replace(/\/$/, "") === path && it.href.includes(`tab=${currentTab}`)))
      || items.find((it) => (it.href.split("?")[0].replace(/\/$/, "") || "/") === path && !it.href.includes("?"));
    document.title = hit && hit.href !== "/" ? `${hit.label} · Aether Security Center` : "Aether Security Center";
  }, [pathname, currentTab]);

  // sidebar sections fold away; the section of the current page is always open; your choice is remembered
  const [openSections, setOpenSections] = React.useState<Set<string>>(new Set());
  React.useEffect(() => {
    try { const v = store.get("nav-open"); if (v) setOpenSections(new Set(JSON.parse(v))); } catch {}
  }, []);
  const toggleSection = (sec: string) => setOpenSections((prev) => {
    const n = new Set(prev);
    n.has(sec) ? n.delete(sec) : n.add(sec);
    try { store.set("nav-open", JSON.stringify([...n])); } catch {}
    return n;
  });
  if (pathname.startsWith("/ai")) return <>{children}</>; // AI SOC in its own full window / new tab
  // an entry with ?tab=x is active only on that tab; a plain entry is active on its page when no sibling entry claims the tab
  const isActive = (href: string) => {
    const [path, query] = href.split("?");
    const onPath = path === "/" ? pathname === "/" : pathname.replace(/\/$/, "") === path.replace(/\/$/, "") || pathname.startsWith(path.replace(/\/$/, "") + "/");
    if (!onPath) return false;
    const tab = new URLSearchParams(query || "").get("tab");
    if (tab) return currentTab === tab;
    const claimed = NAV.some((g) => g.items.some((it) => it.href.startsWith(path + "?") && new URLSearchParams(it.href.split("?")[1]).get("tab") === currentTab));
    return !currentTab || !claimed;
  };

  return (
    <div className="flex min-h-screen">
      <aside className={cn("print:hidden",
        "fixed inset-y-0 left-0 z-40 flex w-[240px] flex-col border-r border-side-border bg-side text-side-fg transition-transform lg:sticky lg:top-0 lg:h-screen lg:translate-x-0",
        mobileNav ? "translate-x-0" : "-translate-x-full", navHidden && "lg:hidden"
      )}>
        <div className="flex items-center gap-2.5 px-4 pb-3 pt-4">
          <div className="grid size-8 shrink-0 place-items-center rounded-[10px] bg-gradient-to-br from-[#e5483f] to-[#a3221b] shadow-md ring-1 ring-black/5">
            <ShieldCheck className="size-4.5 text-white" />
          </div>
          <div className="min-w-0 flex-1 leading-[1.15]" title="Aether Security Center">
            <div className="truncate text-[15px] font-semibold tracking-tight text-side-strong">Aether</div>
            <div className="truncate text-[11.5px] font-medium text-side-fg">Security Center</div>
          </div>
          <button onClick={toggleNav} title="Hide navigation (Ctrl/⌘ + B)" className="ml-auto hidden rounded-md p-1 text-side-muted hover:bg-side-hover hover:text-side-strong lg:block">
            <PanelLeftClose className="size-4" /></button>
        </div>
        <button onClick={() => setPaletteOpen(true)} className="mx-3 mb-1 flex items-center gap-2 rounded-lg border border-side-border bg-side-input px-2.5 py-1.5 text-left text-xs text-side-muted hover:border-[var(--border-strong)]">
          <Search className="size-3.5" /> Search hosts, IPs…
          <kbd className="ml-auto rounded border border-side-border px-1.5 text-[10px]">⌘K</kbd>
        </button>
        <nav className="flex-1 overflow-y-auto px-2.5 pb-4 scroll-thin">
          {NAV.map((g, i) => {
            const hasActive = g.items.some((it) => isActive(it.href));
            const open = !g.section || hasActive || openSections.has(g.section);
            return (
              <div key={i} className={g.section ? "mt-1" : ""}>
                {g.section && (
                  <button onClick={() => toggleSection(g.section!)}
                    className={cn("flex w-full items-center rounded-md px-2.5 pb-1 pt-3 text-[10.5px] font-semibold uppercase tracking-[.08em] transition-colors hover:text-side-strong",
                      hasActive ? "text-side-strong" : "text-side-muted")}>
                    {g.section}
                    <ChevronRight className={cn("ml-auto size-3.5 transition-transform", open && "rotate-90")} />
                  </button>
                )}
                {open && g.items.map((it) => (
                  <Link key={it.href} href={it.href}
                    className={cn("relative mt-0.5 flex items-center gap-2.5 rounded-lg px-2.5 py-[6px] text-[13px] font-medium transition-colors",
                      isActive(it.href) ? "bg-side-active text-side-active-fg before:absolute before:-left-2.5 before:top-1.5 before:bottom-1.5 before:w-[3px] before:rounded-r before:bg-accent"
                        : "hover:bg-side-hover hover:text-side-strong")}>
                    <it.icon className={cn("size-[16px]", isActive(it.href) ? "text-accent" : "opacity-80")} />
                    {it.label}
                  </Link>
                ))}
              </div>
            );
          })}
        </nav>
        <div className="border-t border-side-border p-3 text-[11.5px]">
          {status?.demo ? (
            <div className="rounded-lg bg-side-hover px-2 py-1.5 text-center text-side-fg">Sample data · syncing off</div>
          ) : status && !status.configured ? (
            <Link href="/settings/" className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-[var(--accent)] py-1.5 font-medium text-white hover:brightness-110">
              <PlugZap className="size-3.5" /> Connect CrowdStrike
            </Link>
          ) : (
            <>
              <div className="mb-2 flex items-center gap-2">
                <span className={cn("size-2 shrink-0 rounded-full", status?.running ? "animate-pulse bg-[var(--accent)]" : status?.runs?.[0]?.status === "error" ? "bg-[var(--crit)]" : lastOk ? "bg-[var(--good)]" : "bg-[var(--warn)]")} />
                <span className="truncate">
                  {status?.running ? status.stage : status?.runs?.[0]?.status === "error" ? "Last sync failed" : lastOk ? `Synced ${fmtRel(lastOk.finished_at)}` : "Never synced"}
                </span>
              </div>
              {!status?.running && <div className="mb-2 truncate text-[10.5px] text-side-muted">{nextSyncLabel(status)}</div>}
              <button onClick={start} disabled={status?.running}
                className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-side-border bg-side-hover py-1.5 font-medium text-side-strong hover:brightness-95 disabled:opacity-60">
                <RefreshCw className={cn("size-3.5", status?.running && "animate-spin")} /> {status?.running ? "Syncing…" : "Sync now"}
              </button>
            </>
          )}
        </div>
      </aside>
      {mobileNav && <div className="fixed inset-0 z-30 bg-black/40 lg:hidden" onClick={() => setMobileNav(false)} />}

      <main className="min-w-0 flex-1">
        <header className="sticky top-0 z-20 flex h-13 print:hidden items-center gap-3 border-b border-border bg-surface/80 px-4 backdrop-blur-md lg:px-6">
          <Button variant="ghost" size="icon" className="lg:hidden" onClick={() => setMobileNav(true)}><Menu /></Button>
          {navHidden && <Button variant="ghost" size="icon" className="hidden lg:inline-flex" title="Show navigation (Ctrl/⌘ + B)" onClick={toggleNav}><PanelLeftOpen /></Button>}
          <button onClick={() => setPaletteOpen(true)} className="flex h-8.5 w-full max-w-md items-center gap-2 rounded-lg border border-border bg-surface-2 px-3 text-left text-[13px] text-muted hover:border-border-strong">
            <Search className="size-4 shrink-0" /> <span className="truncate">Jump to host, IP, AID or page…</span>
            <kbd className="ml-auto hidden rounded border border-border bg-surface px-1.5 text-[10.5px] sm:block">⌘K</kbd>
          </button>
          <div className="flex-1" />
          {status?.running && <Link href="/settings/"><Badge tone="info"><RefreshCw className="size-3 animate-spin" /> {status.stage}</Badge></Link>}
          {status?.refresh?.running && <Badge tone="info" title="Inventory, exposure and risk are being re-matched in the background; pages update when it finishes">
            <span className="mr-1 inline-block size-2 animate-pulse rounded-full bg-accent" />{status.refresh.label || "Updating matches"}…</Badge>}
          {status?.demo && <Badge tone="violet" title="Started with --demo: sample data in data/demo.db, syncing off. Your real database is not used.">Sample data</Badge>}
          {status && !status.configured && !status.demo && <Link href="/settings/"><Badge tone="warn">Not connected</Badge></Link>}
          <React.Suspense fallback={null}><SavedViewsButton /></React.Suspense>
          <UserMenu />
          <ThemeToggle />
        </header>
        <div className="mx-auto w-full max-w-[1720px] px-4 pb-16 pt-5 lg:px-6"><MirrorBanner />{children}</div>
      </main>
      <React.Suspense fallback={null}><TabWatcher onTab={setCurrentTab} /></React.Suspense>
      <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
      <React.Suspense fallback={null}><ChatDock /></React.Suspense>
    </div>
  );
}

type ThemeChoice = "light" | "dark" | "system";
function applyTheme(t: ThemeChoice) {
  const dark = t === "dark" || (t === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  const el = document.documentElement;
  el.classList.add("theme-anim");
  el.classList.toggle("dark", dark);
  window.setTimeout(() => el.classList.remove("theme-anim"), 250);
}
function ThemeToggle() {
  const [choice, setChoice] = React.useState<ThemeChoice>("system");
  const [dark, setDark] = React.useState(false);
  React.useEffect(() => {
    let t: ThemeChoice = "system";
    try { const v = store.get("theme"); if (v === "light" || v === "dark") t = v; } catch {}
    setChoice(t);
    setDark(document.documentElement.classList.contains("dark"));
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => { if ((store.get("theme") || "system") === "system") { applyTheme("system"); setDark(mq.matches); } };
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);
  const pick = (t: ThemeChoice) => {
    setChoice(t);
    try { t === "system" ? store.remove("theme") : store.set("theme", t); } catch {}
    applyTheme(t);
    setDark(document.documentElement.classList.contains("dark"));
  };
  const opts: [ThemeChoice, string, React.ElementType][] = [["light", "Light", Sun], ["dark", "Dark", Moon], ["system", "System", Laptop]];
  return (
    <div className="hidden items-center rounded-lg border border-border bg-surface-2 p-0.5 sm:inline-flex" role="radiogroup" aria-label="Theme">
      {opts.map(([v, label, Icon]) => (
        <button key={v} role="radio" aria-checked={choice === v} title={`${label} theme`} onClick={() => pick(v)}
          className={cn("inline-flex h-7 items-center gap-1 rounded-md px-2 text-[12px] font-medium transition-colors",
            choice === v ? "bg-surface text-fg shadow-card" : "text-muted hover:text-fg")}>
          <Icon className="size-3.5" /><span className="hidden xl:inline">{label}</span>
        </button>
      ))}
      <span className="sr-only">{dark ? "Dark theme on" : "Light theme on"}</span>
    </div>
  );
}

/** Reports ?tab= of the current page (useSearchParams needs its own Suspense boundary in a static export). */
function TabWatcher({ onTab }: { onTab: (t: string | null) => void }) {
  const sp = useSearchParams();
  const tab = sp.get("tab");
  React.useEffect(() => onTab(tab), [tab, onTab]);
  return null;
}

function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (v: boolean) => void }) {
  const router = useRouter();
  const { open: openHost } = useHostDrawer();
  const [q, setQ] = React.useState("");
  const [dq, setDq] = React.useState("");
  React.useEffect(() => { const t = setTimeout(() => setDq(q.trim()), 180); return () => clearTimeout(t); }, [q]);
  React.useEffect(() => { if (!open) setQ(""); }, [open]);
  const hosts = useQuery({
    queryKey: ["palette", dq],
    queryFn: () => api<any>("/api/hosts", { params: { q: dq, state: "all", size: 8, sort: "last_seen" } }),
    enabled: open && dq.length >= 2,
  });
  const go = (href: string) => { onOpenChange(false); router.push(href); };
  const looksIp = /^[\d.\/]+$/.test(dq);
  const pages = NAV.flatMap((g) => g.items);
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/40 anim-fade" />
        <Dialog.Content aria-describedby={undefined} className="fixed left-1/2 top-[12vh] z-50 w-[min(640px,94vw)] -translate-x-1/2 overflow-hidden rounded-2xl border border-border bg-surface shadow-2xl anim-fade">
          <Dialog.Title className="sr-only">Command palette</Dialog.Title>
          <Command shouldFilter={false} className="flex flex-col">
            <div className="flex items-center gap-2 border-b border-border px-4">
              <Search className="size-4 text-muted" />
              <Command.Input value={q} onValueChange={setQ} autoFocus placeholder="Hostname, IP, AID, serial, or a page name…" className="h-12 flex-1 bg-transparent text-[14px] outline-none placeholder:text-muted" />
            </div>
            <Command.List className="max-h-[420px] overflow-y-auto p-2 scroll-thin">
              <AssetSearchGroup q={dq} open={open} go={go} />
              {dq.length >= 2 && (
                <Command.Group heading="Actions" className="text-[11px] text-muted [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5">
                  {looksIp && <PaletteItem onSelect={() => go(`/ip-search/?q=${encodeURIComponent(dq)}`)} icon={<Globe />}>Asset 360 for <b>{dq}</b></PaletteItem>}
                  <PaletteItem onSelect={() => go(`/assets/?q=${encodeURIComponent(dq)}&state=all`)} icon={<Monitor />}>Show all assets matching <b>{dq}</b></PaletteItem>
                </Command.Group>
              )}
              {hosts.data?.rows?.length > 0 && (
                <Command.Group heading={`Hosts · ${fmtN(hosts.data.total)} matches`} className="text-[11px] text-muted [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5">
                  {hosts.data.rows.map((h: any) => (
                    <PaletteItem key={h.aid} onSelect={() => { onOpenChange(false); openHost(h.aid); }} icon={<Monitor />}>
                      <span className="font-medium text-fg">{h.hostname}</span>
                      <span className="font-mono text-[11.5px] text-muted">{h.local_ip}</span>
                      <span className="ml-auto text-xs"><HostStatus r={h} /></span>
                    </PaletteItem>
                  ))}
                </Command.Group>
              )}
              <Command.Group heading="Pages" className="text-[11px] text-muted [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5">
                {pages.filter((p) => !dq || p.label.toLowerCase().includes(dq.toLowerCase())).map((p) => (
                  <PaletteItem key={p.href} onSelect={() => go(p.href)} icon={<p.icon />}>{p.label}</PaletteItem>
                ))}
              </Command.Group>
              {dq.length >= 2 && hosts.isFetched && !hosts.data?.rows?.length && (
                <div className="px-3 py-4 text-center text-[13px] text-muted"><AlertTriangle className="mx-auto mb-1 size-4" />No hosts match “{dq}”</div>
              )}
            </Command.List>
          </Command>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function PaletteItem({ children, onSelect, icon }: { children: React.ReactNode; onSelect: () => void; icon?: React.ReactNode }) {
  return (
    <Command.Item onSelect={onSelect} className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] text-fg-2 data-[selected=true]:bg-accent-soft data-[selected=true]:text-fg [&_svg]:size-4 [&_svg]:text-muted">
      {icon}
      {children}
    </Command.Item>
  );
}


