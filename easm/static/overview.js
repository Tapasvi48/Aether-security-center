/* overview.js — the Overview (landing page): five compact boxes on one screen, after Rapid7 Surface Command —
   Your Attack Surface, Priority Actions, External Attack Surface, Top observations and By seed. Charts and deeper
   breakdowns live on Dashboards.
   Two API calls: /overview (shared with the shell's status poll, cached on the server) and /overview/insights
   (easm/ui_overview.py). Every number is a link to the list page filtered to exactly the rows it counts. */
(function () {
  const ORANGE = "#F04E23";
  const SEV = {
    critical: ["Critical", "text-crit", "bg-crit"], high: ["High", "text-serious", "bg-serious"],
    medium: ["Medium", "text-warn", "bg-warn"], low: ["Low", "text-info", "bg-info"], info: ["Info", "text-muted", "bg-borderStrong"],
  };
  const n0 = (x) => Number(x) || 0;
  const icon = (i, cls) => `<span style="color:${ORANGE}">${ph(i, cls || "text-[22px]")}</span>`;
  const qsv = (o) => Object.entries(o).filter(([, v]) => v !== "" && v != null).map(([k, v]) => `${k}=${encodeURIComponent(v).replace(/%7C/gi, "|")}`).join("&");
  const href = (route, o) => { const q = qsv(o || {}); return `#${route}${q ? "?" + q : ""}`; };

  /* ---------------------------------------------------------------- small pieces */
  const statLink = (n, label, short, go, cap) => `<a href="${go}" class="ov-stat text-center sm:text-right group shrink-0 min-w-0">
      <div class="text-[22px] leading-none font-semibold tnum text-fg">${fmt(n)}</div>
      <div class="text-[12.5px] text-fg2 mt-1.5 inline-flex items-center group-hover:text-accent transition-colors whitespace-nowrap"><span class="sm:hidden">${short}</span><span class="hidden sm:inline">${label}</span><span class="ml-1">›</span></div>
      ${cap ? `<div class="hidden sm:block text-[11.5px] text-muted mt-0.5">${cap}</div>` : ""}</a>`;
  /* the Vulnerabilities page filtered to the open findings of one kind (active = confirmed by our scan | passive) */
  const OPEN = "open|in-progress";
  const vulns = (evidence, o) => href("vulns", Object.assign({}, o, { evidence, status: OPEN }));
  const CONF_TIP = "Confirmed: our own scan measured it on the asset";
  const PASS_TIP = "Passive: databases such as Shodan InternetDB report it for the address; our scan has not confirmed it";
  /* one box holding a row of numbers: { icon, n, label, go, tone, sub, passive: { n, go } }; `top` = a band above them.
     The passive count is its own link beside the cell's, so the cell is a box with a stretched link, not one <a> */
  const strip = (title, link, cells, cols, top) => `<section class="r7card overflow-hidden">
      <div class="px-4 h-11 flex items-center justify-between border-b border-border/70"><h2 class="text-[14px] font-semibold text-fg">${title}</h2>${link}</div>
      ${top || ""}<div class="grid grid-cols-2 ${cols} gap-px bg-border/60">${cells.map((c) => `<div class="relative group bg-surface hover:bg-surface2/50 transition-colors px-4 py-3 min-w-0">
        <span class="flex items-center gap-2">${c.n ? icon(c.icon, "text-[17px]") : `<span class="text-muted">${ph(c.icon, "text-[17px]")}</span>`}<span class="text-[21px] leading-none font-semibold tnum ${c.n == null ? "text-muted" : c.n && c.tone ? c.tone : "text-fg"}">${c.n == null ? "—" : fmt(c.n)}</span></span>
        <a href="${c.go}" class="block text-[12.5px] text-fg2 mt-1.5 truncate group-hover:text-accent after:absolute after:inset-0 after:content-['']" title="${esc(c.label)}">${c.label}</a>${c.sub ? `<span class="block text-[11.5px] text-muted truncate">${c.sub}</span>` : ""}
        ${c.passive ? passiveLink(c.passive.n, c.passive.go, "relative z-[1] text-[11.5px]") : ""}</div>`).join("")}</div></section>`;
  const passiveLink = (n, go, cls) => n ? `<a href="${go}" class="${cls} inline-block align-top leading-4 text-muted hover:text-accent hover:underline tnum whitespace-nowrap" title="${PASS_TIP}">+ ${fmt(n)} passive</a>` : "";
  const more = (go, label) => `<a href="${go}" class="text-[12.5px] font-medium text-accent hover:underline">${label}</a>`;

  /* confirmed and passive findings side by side, each with its own severities; two numbers, never one sum */
  function findingsBand(F) {
    const side = (k, f, title, line, tip) => { const on = k === "active";
      return `<div class="px-4 py-3 min-w-0 ${on ? "bg-surface" : "bg-surface2/40"}">
        <div class="flex items-baseline gap-2 min-w-0"><a href="${vulns(k)}" class="group inline-flex items-baseline gap-2 shrink-0" title="${tip}"><span class="${on ? "text-[21px] text-fg" : "text-[17px] text-fg2"} leading-[21px] font-semibold tnum">${fmt(f.total)}</span><span class="text-[12.5px] ${on ? "font-medium text-fg" : "text-fg2"} group-hover:text-accent">${title}</span></a><span class="hidden lg:block text-[11.5px] text-muted truncate" title="${tip}">${line}</span></div>
        <div class="flex flex-wrap gap-x-3 gap-y-1 mt-1.5 text-[12px]">${f.total ? Object.keys(SEV).filter((s) => f[s]).map((s) => `<a href="${vulns(k, { severity: s })}" class="inline-flex items-center gap-1.5 hover:underline"><span class="size-2 rounded-full ${SEV[s][2]} ${on ? "" : "opacity-60"}"></span><span class="tnum font-medium ${on ? "text-fg" : "text-fg2"}">${fmt(f[s])}</span><span class="text-muted">${SEV[s][0].toLowerCase()}</span></a>`).join("") : `<span class="text-muted">${on ? "None open" : "None reported"}</span>`}</div></div>`; };
    return `<div class="grid md:grid-cols-2 gap-px bg-border/60 border-b border-border/60">
      ${side("active", F.active, "Confirmed vulnerabilities", "measured by our scan", CONF_TIP)}
      ${side("passive", F.passive, "Passive", "reported by databases, not confirmed by our scan", PASS_TIP)}</div>`;
  }

  /* ---------------------------------------------------------------- sections */
  function hero(ov, inv, since) {
    const tot = Math.max(1, inv.hosts || 1);
    const pctOn = inv.hosts ? Math.max(3, Math.min(97, Math.round((inv.on_prem / tot) * 100))) : 50;
    return `<div class="r7card relative overflow-hidden">
      <div class="absolute inset-0 pointer-events-none" style="background:linear-gradient(105deg,#ffffff 0%,#fdf1ea 52%,rgba(245,198,165,.34) 100%)"></div>
      <div class="relative px-5 py-4 ov-hero">
        <div class="flex flex-wrap items-center justify-between gap-3 mb-3">
          <h2 class="flex items-center gap-2.5 text-[16px] font-semibold text-fg">${icon("hexagon", "text-[19px]")}Your Attack Surface</h2>
          <div class="flex items-center gap-3.5 flex-wrap">
            <button id="ov-info" type="button" class="inline-flex items-center gap-1.5 text-[13px] text-fg2 hover:text-fg" aria-label="Understanding your data">${ph("info", "text-[14px]")}<span class="hidden sm:inline">Understanding your data</span></button>
            <a href="#qips" class="h-8 px-3 inline-flex items-center rounded text-[12px] text-white" style="background:#3d4451">Query<span class="hidden sm:inline">&nbsp;your Attack Surface</span></a></div></div>
        <div class="flex flex-wrap items-end justify-between gap-x-10 gap-y-4">
          <div class="min-w-0 w-full md:w-auto md:min-w-[300px] flex-1 max-w-[680px]">
            <div class="flex items-end justify-between text-[22px] font-semibold tnum text-fg">
              <a href="#qips" class="inline-flex items-center gap-2 hover:text-accent" title="Live hosts outside the cloud providers' address space">${ph("building", "text-[18px] font-normal text-fg2")}${fmt(inv.on_prem)}</a>
              <span class="inline-flex items-center gap-2" title="Live hosts whose network owner is a cloud or hosting provider">${ph("cloud", "text-[18px] font-normal text-fg2")}${fmt(inv.cloud)}</span></div>
            <div class="mt-2 h-[8px] rounded-full overflow-hidden flex gap-[2px]" style="background:#ece7e1">
              <div class="h-full rounded-l-full" style="width:${pctOn}%;background:#f04e23"></div>
              <div class="h-full rounded-r-full" style="width:${100 - pctOn}%;background:#8c3a1b"></div></div>
            <div class="mt-1.5 flex justify-between text-[12.5px] text-fg2"><span>On-Premises Assets</span><span>Cloud Assets</span></div></div>
          <div class="ov-stats grid grid-cols-3 gap-x-3 sm:gap-x-8 gap-y-4 w-full sm:w-auto">
            ${statLink(inv.hosts, "Total Assets", "Assets", "#qips", "measured by scans")}
            ${statLink(inv.identities, "Total Identities", "Identities", "#identities", "claimed, not verified")}
            ${statLink(inv.privileged_identities, "Privileged Identities", "Privileged", "#identities", "admin-style mailboxes")}
          </div></div>
        ${sinceLine(since)}</div></div>`;
  }

  function sinceLine(s) {
    if (!s || !s.last_scan) return `<div class="mt-4 pt-3 border-t border-border/70 text-[12.5px] text-muted flex items-center gap-2">${ph("clock-counter-clockwise", "text-[14px]")}No scan has finished yet — <a href="#dashboard" class="text-accent font-medium hover:underline">run one from the Scan Console</a></div>`;
    const ids = (s.scan_ids || []).join("|"), G = s.groups || {};
    const item = (key, sign, label, tone) => { const g = G[key] || { n: 0, kinds: [] };
      return `<a href="${href("changes", { scan: ids, kind: g.kinds.join("|"), after_first: 1 })}" class="inline-flex items-baseline gap-1 hover:underline ${g.n ? tone : "text-muted"}"><span class="font-semibold tnum">${g.n ? sign : ""}${fmt(g.n)}</span><span class="${g.n ? "text-fg2" : ""}">${label}</span></a>`; };
    const ls = s.last_scan;
    const extra = [["hosts_down", "", "hosts offline", "text-fg"], ["fixed_findings", "", "fixed", "text-good"], ["cert_changes", "", "certificate changes", "text-serious"], ["service_changes", "", "service changes", "text-info"]]
      .filter(([k]) => n0((G[k] || {}).n)).map((a) => item(...a));
    return `<div class="mt-4 pt-3 border-t border-border/70 flex flex-wrap items-center gap-x-5 gap-y-2 text-[12.5px]">
      <span class="inline-flex items-center gap-1.5 text-fg font-medium" title="What a host's first scan finds is not counted as new">${ph("clock-counter-clockwise", "text-[14px] text-fg2")}Since last scan</span>
      <a href="#scanrun?scan=${n0(ls.id)}" class="text-muted hover:text-accent" title="${esc(ls.scope || "")}">#${n0(ls.id)}${ls.target_label ? " · " + esc(ls.target_label) : ""} · ${ls.finished_at ? rel(ls.finished_at) : "—"}</a>
      ${item("new_hosts", "+", "hosts", "text-accent")}
      ${item("new_ports", "+", "ports", "text-warn")}
      ${item("closed_ports", "−", "ports closed", "text-fg")}
      ${item("new_findings", "+", "findings", "text-crit")}
      ${extra.join("")}
      <a href="${href("changes", { scan: ids, after_first: 1 })}" class="sm:ml-auto inline-flex items-center gap-1 text-accent font-medium hover:underline">All ${fmt(s.total)} changes${ph("arrow-right", "text-[12px]")}</a></div>`;
  }

  function insightsPanel(all) {
    const list = all.slice(0, 6);
    const groups = ["critical", "high", "medium", "low", "info"].map((s) => [s, all.filter((r) => r.severity === s)]).filter(([, r]) => r.length);
    const counts = groups.map(([s, r]) => `<span class="inline-flex items-center gap-1.5"><span class="size-2 rounded-full ${SEV[s][2]}"></span><span class="tnum font-medium text-fg">${r.length}</span><span class="text-muted">${SEV[s][0].toLowerCase()}</span></span>`).join("");
    const row = (r) => { const S = SEV[r.severity] || SEV.info;
      return `<a href="${esc(r.href)}" class="ov-ins group flex items-center gap-3 px-5 py-2.5 hover:bg-surface2/60 transition-colors">
        <span class="w-1 self-stretch rounded-full ${S[2]} shrink-0"></span>
        <span class="min-w-0 flex-1"><span class="block text-[13px] font-medium text-fg group-hover:text-accent truncate">${esc(r.title)}</span><span class="block text-[11.5px] text-muted truncate">${esc(r.detail)}</span></span>
        <span class="text-right shrink-0"><span class="block text-[14px] font-semibold tnum text-fg">${plural(r.assets, "host")}</span><span class="block text-[11.5px] text-muted tnum">${plural(r.count, r.noun)}</span></span>
        ${ph("caret-right", "text-[13px] text-muted group-hover:text-accent shrink-0")}</a>`; };
    const body = groups.length ? `<div class="divide-y divide-border/50">${list.map(row).join("")}</div>`
      : `<div class="px-5 py-8 text-center text-[13px] text-muted">${ph("seal-check", "text-[22px] text-good block mx-auto mb-2")}No observations — nothing known-exploited, expired or risky is exposed right now.</div>`;
    return `<div class="r7card overflow-hidden xl:col-span-3 flex flex-col">
      <div class="px-4 min-h-11 py-2 border-b border-border/70 flex flex-wrap items-center gap-x-4 gap-y-1.5">
        <div class="flex items-center gap-2">${icon("lightbulb", "text-[18px]")}<span class="text-[14px] font-semibold text-fg">Top observations</span></div>
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">${counts}</div>
        <a href="#risks" class="ml-auto text-[12.5px] text-accent font-medium hover:underline">View all</a></div>
      <div class="pb-2 flex-1">${body}</div></div>`;
  }

  function seedsPanel(seeds) {
    const rows = (seeds || []).filter((s) => s.enabled || s.hosts).slice(0, 6);
    const tr = (s) => `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
      <td class="pl-4 pr-1 py-2.5"><a href="${href("assets", { target: s.id })}" class="block text-[12.5px] font-medium text-fg hover:text-accent truncate max-w-[118px]" title="${esc(s.label || s.value)}">${esc(s.label || s.value)}</a><span class="block font-mono text-[11px] text-muted truncate max-w-[118px]">${esc(s.value)}</span></td>
      <td class="px-1 py-2.5 text-right"><a href="${href("qips", { target: s.id })}" class="tnum text-[12.5px] text-fg2 hover:text-accent">${fmt(s.hosts)}</a></td>
      <td class="px-1 py-2.5 text-right"><a href="${href("qservices", { target: s.id })}" class="tnum text-[12.5px] text-fg2 hover:text-accent">${fmt(s.services)}</a></td>
      <td class="pl-1 pr-4 py-2.5 text-right whitespace-nowrap"><a href="${vulns("active", { target: s.id })}" class="block tnum text-[12.5px] font-medium text-fg hover:text-accent" title="${CONF_TIP}">${fmt(s.findings)}</a>
        ${s.critical ? `<a href="${vulns("active", { target: s.id, severity: "critical" })}" class="mt-0.5 inline-flex rounded px-1.5 py-0.5 text-[10.5px] font-semibold tnum bg-crit/10 text-crit hover:bg-crit/20" title="Critical findings">${fmt(s.critical)} C</a>` : ""}
        ${s.kev ? `<a href="${vulns("active", { target: s.id, kev: 1 })}" class="ml-0.5 inline-flex rounded px-1.5 py-0.5 text-[10.5px] font-semibold tnum bg-serious/10 text-serious hover:bg-serious/20" title="Known-exploited (KEV)">${fmt(s.kev)} KEV</a>` : ""}
        ${s.findings_passive ? `<div>${passiveLink(s.findings_passive, vulns("passive", { target: s.id }), "text-[11px]")}</div>` : ""}</td></tr>`;
    return `<div class="r7card overflow-hidden flex flex-col xl:col-span-2">
      <div class="px-4 min-h-11 py-2 border-b border-border/70 flex items-center gap-2">${icon("crosshair", "text-[18px]")}<span class="text-[14px] font-semibold text-fg">By seed</span>
        <a href="#attacksurface?tab=seeds" class="ml-auto text-[12px] text-accent font-medium hover:underline">Seeds</a></div>
      ${rows.length ? `<div class="overflow-x-auto"><table class="w-full text-[12.5px]" data-tu-nobar data-native-filters="1"><thead><tr class="text-left text-muted border-b border-border/70"><th class="pl-4 pr-1 py-2 font-medium">Seed</th><th class="px-1 py-2 font-medium text-right">Hosts</th><th class="px-1 py-2 font-medium text-right">Services</th><th class="pl-1 pr-4 py-2 font-medium text-right" title="${CONF_TIP}">Findings</th></tr></thead>
        <tbody>${rows.map(tr).join("")}</tbody></table></div>`
        : `<div class="px-5 py-8 text-center text-[13px] text-muted">No seeds yet. <a href="#attacksurface?tab=seeds" class="text-accent font-medium hover:underline">Add one</a></div>`}</div>`;
  }

  /* nothing measured anywhere yet — friendly first-run state with a primary "Run a scan" action */
  function overviewEmpty(v) {
    v.innerHTML = `<div class="r7card relative overflow-hidden anim">
      <div class="absolute inset-0 pointer-events-none" style="background:linear-gradient(105deg,#ffffff 0%,#fdf1ea 60%,rgba(245,198,165,.28) 100%)"></div>
      <div class="relative p-8 sm:p-12 text-center max-w-2xl mx-auto">
        <span class="grid place-items-center size-14 rounded-2xl mx-auto mb-4" style="background:rgba(240,78,35,.12)">${icon("hexagon", "text-[28px]")}</span>
        <div class="text-[20px] font-semibold text-fg">Your attack surface is empty</div>
        <p class="text-[14px] text-fg2 mt-2 max-w-[54ch] mx-auto">Nothing has been measured yet. Add the domains and IP ranges you own as seeds, then run a scan — live hosts, services, findings and certificates will show up here.</p>
        <div class="flex flex-wrap justify-center gap-2.5 mt-6">
          <a href="#dashboard" class="btn btn-accent h-10 px-5 inline-flex items-center gap-2 rounded-lg text-[14px] font-medium">${ph("broadcast", "text-[15px]")}Run a scan</a>
          <a href="#attacksurface?tab=seeds" class="r7btn h-10 px-4 inline-flex items-center gap-2">${ph("crosshair", "text-[14px]")}Add seeds</a></div></div></div>`;
  }

  /* ---------------------------------------------------------------- view */
  async function overviewView(v) {
    const [ov, ins] = await Promise.all([api("/overview"), api("/overview/insights").catch(() => null)]);
    if (viewStale(v)) return;
    const X = ins || { insights: [], trend: { points: [], now: {} }, since: null, inventory: {}, seeds: [], certs: {} };
    const inv = Object.assign({ hosts: ov.hosts_up || 0, on_prem: ov.hosts_up || 0, cloud: 0, services: ov.open_ports || 0, web: ov.web || 0,
      certificates: (ov.tls_stats || {}).total || 0, domains: 0, subdomains: 0, identities: 0, privileged_identities: 0 }, X.inventory || {});
    const C = X.certs || {};
    const SF = ov.surfaces || { external: {}, internal: {} };
    const V = ov.vulns || {}, F = X.findings;                    // F: confirmed and passive, side by side (null if the call failed)
    const kev = F ? n0(F.active.kev) : n0(V.kev), crit = F ? n0(F.active.critical) : n0(V.critical);
    const pas = (k, o) => (F && n0(F.passive[k]) ? { n: F.passive[k], go: vulns("passive", o) } : null);
    const certSoon = n0(C.soon);                                  // expiring within 30 days (d7 + d30)
    const sinceG = (X.since && X.since.groups) || {};
    const newServices = n0((sinceG.new_ports || {}).n);           // ports the latest scans opened, not those of a host's first scan
    const newSvcHref = X.since ? href("changes", { scan: (X.since.scan_ids || []).join("|"), kind: ((sinceG.new_ports || {}).kinds || []).join("|"), after_first: 1 }) : "#changes";
    // nothing measured anywhere → first-run empty state (independent of any queued/failed scan row)
    if (!n0(ov.hosts_up) && !n0(ov.open_ports) && !n0(V.total_all) && !n0(inv.identities)) return overviewEmpty(v);
    const I = SF.internal || {}, internal = n0(I.targets) || n0(I.hosts);
    v.innerHTML = `<div class="space-y-3.5 anim ov-page">
      ${hero(ov, inv, X.since)}
      ${strip("Priority Actions", more("#dashboards", "View dashboards"), [
        { icon: "shield-warning", n: kev, label: "Known-exploited (KEV)", tone: "text-crit", go: vulns("active", { kev: 1 }), passive: pas("kev", { kev: 1 }) },
        { icon: "warning-octagon", n: crit, label: "Critical findings", tone: "text-crit", go: vulns("active", { severity: "critical" }), passive: pas("critical", { severity: "critical" }) },
        { icon: "plugs-connected", n: n0(ov.risky_ports), label: "High-risk services", tone: "text-serious", go: href("qservices", { risky: 1 }) },
        { icon: "certificate", n: ins === null ? null : certSoon, label: "Certificates expiring", sub: ins !== null && n0(C.expired) ? `${fmt(C.expired)} already expired` : "", tone: "text-warn", go: "#certificates" },
        { icon: "git-diff", n: ins === null || !(X.since && X.since.last_scan) ? null : newServices, label: "New services, last scan", go: newSvcHref },
      ], "sm:grid-cols-3 lg:grid-cols-5", F ? findingsBand(F) : "")}
      ${strip("External Attack Surface", more("#attacksurface", "View all"), [
        { icon: "wifi-high", n: n0(inv.hosts), label: "IP addresses", go: "#qips" },
        { icon: "globe-hemisphere-west", n: n0(inv.domains) + n0(inv.subdomains), label: "Domains", go: "#domains" },
        { icon: "plugs-connected", n: n0(inv.services), label: "Services", go: "#qservices" },
        { icon: "browsers", n: n0(inv.web), label: "Web applications", go: "#webexposure" },
        { icon: "certificate", n: n0(inv.certificates), label: "Certificates", go: "#certificates" },
        ...(internal ? [{ icon: "buildings", n: n0(I.hosts), label: "Internal hosts", go: "#assets" }] : []),
      ], `sm:grid-cols-3 ${internal ? "lg:grid-cols-6" : "lg:grid-cols-5"}`)}
      <div class="grid xl:grid-cols-5 gap-3.5 items-start">${insightsPanel(X.insights || [])}${seedsPanel(X.seeds)}</div></div>`;
    const info = v.querySelector("#ov-info");
    if (info) info.onclick = () => toast("How these numbers are counted", false, "Total assets are hosts an active scan proved live. Identities are e-mail addresses found by reconnaissance or imported breach data — claimed, not verified. Confirmed vulnerabilities were measured by our own engines; passive ones are only reported by databases such as Shodan InternetDB and are never added to the confirmed number. What a host's first scan finds is not called new.");
  }

  VIEWS.overview = overviewView;
  if (typeof LIVE_ROUTES !== "undefined" && LIVE_ROUTES.add) LIVE_ROUTES.add("overview");
})();
