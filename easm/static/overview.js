/* overview.js — the Overview (landing page): an executive view of the attack surface on one screen.

     KPI row        live assets, exposed services, confirmed findings, passive claims, new in the last 7 days
                    (sparklines and deltas from the per-scan trend)
     Exposure       live hosts with a confirmed critical finding or a high-risk service open, and what is behind it
     Findings       confirmed findings by severity (donut); passive claims on their own bar, never added in
     Coverage       seeds, domains, addresses, services, web apps, certificates, identities, scans
     Observations   the top observations, with the worst findings named
     Recent changes the latest changes (first-scan sightings left out), and what changed since the last scan
     Assets         live hosts with the most confirmed critical / known-exploited / high findings (counts, no score)
     By seed        per seed: hosts, confirmed findings, passive claims beside them

   Two API calls: /overview (shared with the shell's status poll, cached on the server) and /overview/insights
   (easm/ui_overview.py). Every number links to the list page filtered to exactly the rows it counts. Colours come
   only from the theme tokens (text-crit, bg-surface2, …), so light and dark both follow the theme.
   No priority scores or ranks: EASM shows exposure facts; prioritisation lives in Vulnerability Management. */
(function () {
  const SEV = {
    critical: ["Critical", "text-crit", "bg-crit"], high: ["High", "text-serious", "bg-serious"],
    medium: ["Medium", "text-warn", "bg-warn"], low: ["Low", "text-info", "bg-info"], info: ["Info", "text-muted", "bg-borderStrong"],
  };
  const SEVS = Object.keys(SEV);
  const n0 = (x) => Number(x) || 0;
  const num = (x) => (x == null ? "—" : fmt(x));           // null = not known (the call failed), never shown as 0
  const failed = (what) => `<div class="px-5 py-8 text-center text-[13px] text-fg2">Could not load ${what}. Reload the page to try again.</div>`;
  const qsv = (o) => Object.entries(o).filter(([, v]) => v !== "" && v != null).map(([k, v]) => `${k}=${encodeURIComponent(v).replace(/%7C/gi, "|")}`).join("&");
  const href = (route, o) => { const q = qsv(o || {}); return `#${route}${q ? "?" + q : ""}`; };
  const OPEN = "open|in-progress";
  const vulns = (evidence, o) => href("vulns", Object.assign({}, o, { evidence, status: OPEN }));
  const CONF_TIP = "Confirmed: our own scan measured it on the asset";
  const PASS_TIP = "Passive: databases such as Shodan InternetDB report it for the address; our scan has not confirmed it";
  const CONF_TAG = `<span class="shrink-0 rounded px-1.5 text-[10.5px] leading-[17px] font-semibold bg-crit/10 text-crit whitespace-nowrap" title="${CONF_TIP}">Confirmed</span>`;
  const PASS_TAG = `<span class="shrink-0 rounded px-1.5 text-[10.5px] leading-[15px] font-semibold border border-dashed border-borderStrong text-fg2 whitespace-nowrap" title="${PASS_TIP}">Passive · not confirmed</span>`;
  const pct = (a, b) => (b ? Math.round((a / b) * 100) : 0);

  /* ---------------------------------------------------------------- building blocks */
  const card = (title, icon, link, body, cls, sub) => `<section class="r7card ov-card overflow-hidden flex flex-col min-w-0 ${cls || ""}">
      <header class="px-4 min-h-[46px] py-2 border-b border-border/70 flex items-center gap-2">
        <span class="grid place-items-center size-7 rounded-lg bg-accent/10 text-accent shrink-0">${ph(icon, "text-[15px]")}</span>
        <span class="min-w-0"><h2 class="text-[14px] font-semibold text-fg leading-5">${title}</h2>${sub ? `<span class="block text-[11.5px] text-muted leading-4 truncate">${sub}</span>` : ""}</span>
        ${link ? `<span class="ml-auto shrink-0">${link}</span>` : ""}</header>
      <div class="flex-1 min-h-0 flex flex-col">${body}</div></section>`;
  const more = (go, label) => `<a href="${go}" class="inline-flex items-center gap-1 text-[12.5px] font-medium text-accent hover:underline">${label}${ph("arrow-right", "text-[12px]")}</a>`;
  const empty = (icon, text, extra) => `<div class="flex-1 grid place-items-center px-5 py-8 text-center"><div>
      <span class="grid place-items-center size-10 rounded-full bg-surface2 text-muted mx-auto mb-2">${ph(icon, "text-[19px]")}</span>
      <p class="text-[13px] text-fg2 max-w-[38ch] mx-auto">${text}</p>${extra || ""}</div></div>`;

  /* a sparkline: the values as a line with a soft area under it, drawn in the current text colour */
  function spark(vals, tone) {
    const v = (vals || []).map(n0);
    if (v.length < 2) return "";
    const W = 76, H = 30, P = 2, lo = Math.min(...v), hi = Math.max(...v), flat = hi === lo;
    const y = (n) => (flat ? H / 2 : H - P - ((n - lo) / (hi - lo)) * (H - 2 * P));
    const pts = v.map((n, i) => [P + (i * (W - 2 * P)) / (v.length - 1), y(n)]);
    const line = pts.map(([a, b]) => `${a.toFixed(1)},${b.toFixed(1)}`).join(" ");
    const [lx, ly] = pts[pts.length - 1];
    return `<svg class="${tone} shrink-0" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" aria-hidden="true">
      <polygon points="${P},${H} ${line} ${W - P},${H}" fill="currentColor" fill-opacity=".10"/>
      <polyline points="${line}" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>
      <circle cx="${lx.toFixed(1)}" cy="${ly.toFixed(1)}" r="2.4" fill="currentColor"/></svg>`;
  }
  /* the severities of a set of findings as one thin stacked bar (the passive tile) */
  const sevStrip = (X) => `<span class="flex h-1.5 w-[76px] shrink-0 mb-1 rounded-full overflow-hidden gap-px bg-surface2" aria-hidden="true">${SEVS.filter((s) => X[s]).map((s) => `<span class="${SEV[s][2]} opacity-60" style="width:${(X[s] / Math.max(1, X.total)) * 100}%"></span>`).join("")}</span>`;
  /* change since the previous scan: up is bad for findings (crit), neutral for the size of the surface */
  function delta(vals, upBad, scanLabel) {
    const v = (vals || []).map(n0);
    if (v.length < 2) return "";
    const d = v[v.length - 1] - v[v.length - 2];
    if (!d) return `<span class="text-[11.5px] text-muted tnum" title="No change since the previous scan${scanLabel}">±0</span>`;
    const tone = upBad ? (d > 0 ? "text-crit bg-crit/10" : "text-good bg-good/10") : "text-fg2 bg-surface2";
    return `<span class="inline-flex items-center gap-0.5 rounded px-1.5 text-[11.5px] leading-[18px] font-semibold tnum ${tone}" title="Change since the previous scan${scanLabel}">${ph(d > 0 ? "arrow-up-right" : "arrow-down-right", "text-[11px]")}${fmt(Math.abs(d))}</span>`;
  }
  /* ring of parts [{n, cls}] around a centre label */
  function donut(parts, total, label, size) {
    const S = size || 124, R = S / 2 - 9, C = 2 * Math.PI * R, on = parts.filter((p) => p.n > 0);
    let off = 0;
    const arcs = on.map((p) => {
      const len = (p.n / Math.max(1, total)) * C, gap = on.length > 1 ? Math.min(2, len / 3) : 0;
      const s = `<circle cx="${S / 2}" cy="${S / 2}" r="${R}" fill="none" class="${p.cls}" stroke="currentColor" stroke-width="13" stroke-dasharray="${Math.max(0, len - gap).toFixed(2)} ${C.toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 ${S / 2} ${S / 2})"/>`;
      off += len; return s;
    }).join("");
    return `<div class="relative shrink-0" style="width:${S}px;height:${S}px">
      <svg width="${S}" height="${S}" viewBox="0 0 ${S} ${S}" aria-hidden="true"><circle cx="${S / 2}" cy="${S / 2}" r="${R}" fill="none" class="text-surface2" stroke="currentColor" stroke-width="13"/>${arcs}</svg>
      <div class="absolute inset-0 grid place-items-center text-center"><div><div class="text-[22px] font-semibold tnum text-fg leading-none">${label[0]}</div><div class="text-[11px] text-muted mt-1 leading-3">${label[1]}</div></div></div></div>`;
  }

  /* ---------------------------------------------------------------- toolbar: how to read the page */
  function toolbar(cov) {
    const running = cov && cov.running ? `<a href="#dashboard" class="inline-flex items-center gap-1.5 text-accent font-medium">${ph("circle-notch", "text-[13px] spin")}${plural(cov.running, "scan")} running</a>` : "";
    return `<div class="flex flex-wrap items-center gap-x-5 gap-y-2 text-[12.5px]">
      <span class="inline-flex items-center gap-1.5 text-fg2" title="${CONF_TIP}"><span class="size-2.5 rounded-full bg-crit"></span>Confirmed: measured by our scans</span>
      <span class="inline-flex items-center gap-1.5 text-fg2" title="${PASS_TIP}"><span class="size-2.5 rounded-full border border-dashed border-fg2"></span>Passive: third-party claims, kept apart</span>
      <span class="sm:ml-auto inline-flex flex-wrap items-center gap-x-4 gap-y-2">${running}
        <button id="ov-info" type="button" class="inline-flex items-center gap-1.5 text-fg2 hover:text-fg">${ph("info", "text-[14px]")}How we count</button>
        <a href="#qips" class="r7btn !py-1 !px-3 !text-[12.5px] gap-1.5">${ph("magnifying-glass", "text-[13px]")}Query the surface</a></span></div>`;
  }

  /* ---------------------------------------------------------------- KPI row: 2 across on phones, 3 + 2 up to 1400px, 5 across above */
  const NARROW = "md:col-span-2 min-[1400px]:col-span-1", WIDE = "md:col-span-3 min-[1400px]:col-span-1";
  function kpi(o) {
    return `<a href="${o.go}" class="r7card ov-kpi group flex flex-col px-4 pt-3.5 pb-3 min-w-0 hover:border-borderStrong transition-colors ${o.span || ""} ${o.dashed ? "ov-dashed" : ""}" title="${esc(o.tip || "")}">
      <div class="flex items-center justify-between gap-2"><span class="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-fg2 group-hover:text-accent truncate">${ph(o.icon, `text-[15px] ${o.itone || "text-muted"}`)}${o.label}</span>${o.delta || ""}</div>
      <div class="mt-2.5 flex items-end justify-between gap-2"><span class="text-[28px] leading-none font-semibold tnum text-fg">${num(o.n)}</span>${o.spark || ""}</div>
      <div class="mt-auto pt-2.5 text-[12px] leading-4 text-muted ${o.subWrap ? "line-clamp-2" : "truncate"}">${o.sub || "&nbsp;"}</div></a>`;
  }
  function weekTile(W) {
    if (!W) return kpi({ go: "#changes", icon: "calendar-plus", label: "New this week", n: null, sub: "Could not load", span: WIDE });
    const row = (go, icon, n, label, tone, extra) => `<a href="${go}" class="flex items-center gap-2 py-[3px] group min-w-0">
        <span class="${n ? tone : "text-muted"}">${ph(icon, "text-[14px]")}</span><span class="tnum text-[15px] font-semibold ${n ? "text-fg" : "text-muted"}">${n ? "+" : ""}${fmt(n)}</span>
        <span class="text-[12.5px] text-fg2 truncate group-hover:text-accent">${label}</span>${extra || ""}</a>`;
    const F = W.findings || {}, P = W.findings_passive || {};
    return `<div class="r7card ov-kpi px-4 pt-3.5 pb-2 min-w-0 ${WIDE}" title="Last ${n0(W.days) || 7} days. What a host's first scan finds is not counted as new">
      <div class="flex items-center gap-1.5 text-[12.5px] font-medium text-fg2">${ph("calendar-plus", "text-[15px] text-muted")}New this week</div>
      <div class="mt-1.5">${row(W.new_hosts.href, "plus-circle", n0(W.new_hosts.n), "hosts", "text-accent")}
        ${row(W.new_services.href, "plugs-connected", n0(W.new_services.n), "services", "text-warn")}
        ${row(F.href, "bug-beetle", n0(F.total), P.total ? "confirmed" : "confirmed findings", "text-crit", P.total ? `<span class="ml-auto shrink-0 text-[11px] text-muted tnum" title="${PASS_TIP}">+${fmt(P.total)} passive</span>` : "")}</div></div>`;
  }
  function kpiRow(inv, ov, F, T, W) {
    const pts = (T && T.points) || [], last = pts[pts.length - 1], prev = pts[pts.length - 2];
    const lbl = prev ? ` (#${n0(prev.id)} → #${n0(last.id)})` : "";
    const series = (k) => pts.map((p) => p[k]);
    const A = (F && F.active) || null, P = (F && F.passive) || null;
    const sevLine = A ? `<span class="text-crit font-medium">${fmt(A.critical)} critical</span> · <span class="text-serious font-medium">${fmt(A.high)} high</span> · ${fmt(A.kev)} KEV` : "Could not load the split";
    return `<div class="grid grid-cols-2 md:grid-cols-6 min-[1400px]:grid-cols-5 gap-3">
      ${kpi({ go: "#qips", icon: "hard-drives", label: "Live assets", span: NARROW, n: inv.hosts, spark: spark(series("hosts"), "text-accent"), delta: delta(series("hosts"), false, lbl),
        sub: inv.on_prem == null ? "Hosts an active scan proved live" : `${fmt(inv.on_prem)} on-premises · ${fmt(inv.cloud)} cloud`, tip: "Hosts an active scan proved live" })}
      ${kpi({ go: "#qservices", icon: "plugs-connected", label: "Open services", span: NARROW, n: inv.services, spark: spark(series("ports"), "text-info"), delta: delta(series("ports"), false, lbl),
        sub: `${fmt(n0(ov.risky_ports))} high-risk · ${fmt(n0(inv.web))} web apps`, tip: "Open ports our scans measured on live hosts" })}
      ${kpi({ go: vulns("active"), icon: "shield-warning", itone: "text-crit", label: "Confirmed findings", span: NARROW, n: A ? A.total : null, spark: spark(series("findings"), "text-crit"), delta: delta(series("findings"), true, lbl),
        sub: sevLine, tip: CONF_TIP })}
      ${kpi({ go: vulns("passive"), icon: "binoculars", label: "Passive claims", span: WIDE, n: P ? P.total : null, dashed: true,
        spark: P && P.total ? sevStrip(P) : "", subWrap: true, sub: P ? (P.total ? `<span class="font-medium text-fg2">Not confirmed by our scans</span> · ${fmt(P.critical)} critical · ${fmt(P.kev)} KEV` : "None reported") : "Could not load", tip: PASS_TIP + ". Never added to the confirmed number." })}
      ${weekTile(W)}</div>`;
  }

  /* ---------------------------------------------------------------- Exposure */
  function exposureCard(E, F) {
    if (!E) return card("Exposure", "target", "", failed("the exposure"));
    if (!E.live) return card("Exposure", "target", "", empty("compass", "No live hosts yet. Once a scan proves hosts live, the share that is exposed shows here."));
    const share = pct(E.exposed, E.live), S = 124, R = 50, C = 2 * Math.PI * R, len = (E.exposed / E.live) * C;
    const ring = `<div class="relative shrink-0" style="width:${S}px;height:${S}px" role="img" aria-label="${share}% of live hosts exposed">
      <svg width="${S}" height="${S}" viewBox="0 0 ${S} ${S}" aria-hidden="true"><circle cx="${S / 2}" cy="${S / 2}" r="${R}" fill="none" class="text-surface2" stroke="currentColor" stroke-width="11"/>
        ${E.exposed ? `<circle cx="${S / 2}" cy="${S / 2}" r="${R}" fill="none" class="text-serious" stroke="currentColor" stroke-width="11" stroke-linecap="round" stroke-dasharray="${Math.max(len, 0.01).toFixed(2)} ${C.toFixed(2)}" transform="rotate(-90 ${S / 2} ${S / 2})"/>` : ""}</svg>
      <div class="absolute inset-0 grid place-items-center text-center"><div><div class="text-[26px] font-semibold tnum text-fg leading-none">${share}<span class="text-[15px] text-fg2">%</span></div><div class="text-[11px] text-muted mt-1">of live hosts</div></div></div></div>`;
    const bar = (n, label, tone, tip) => { const w = pct(n, E.live);
      return `<div title="${esc(tip || "")}"><div class="flex items-baseline justify-between gap-2 text-[12.5px]"><span class="text-fg2 truncate">${label}</span><span class="tnum font-semibold ${n ? "text-fg" : "text-muted"}">${fmt(n)}</span></div>
        <div class="mt-1 h-1.5 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full ${tone}" style="width:${n ? Math.max(2, w) : 0}%"></div></div></div>`; };
    const PC = (F && F.passive) || {};
    const body = `<div class="px-4 py-4 flex items-center gap-5 min-w-0">${ring}
        <div class="min-w-0 flex-1"><a href="${esc(E.href)}" class="group block"><div class="text-[22px] leading-none font-semibold tnum text-fg group-hover:text-accent">${fmt(E.exposed)}<span class="text-[13px] font-normal text-fg2"> of ${fmt(E.live)} hosts</span></div>
          <div class="text-[12px] text-fg2 mt-1.5 leading-4">exposed: a confirmed critical finding or a high-risk service open to the internet</div></a></div></div>
      <div class="px-4 pb-3 space-y-2.5">
        ${bar(E.critical, "With a confirmed critical finding", "bg-crit")}
        ${bar(E.kev, "With a known-exploited CVE (KEV)", "bg-crit/70", "Confirmed by our scan and on the CISA KEV list")}
        ${bar(E.risky, "With a high-risk service open", "bg-serious", "Remote desktop, Telnet, databases, in-memory stores and the like")}
        ${bar(E.high, "With a confirmed high finding", "bg-warn")}</div>
      <div class="mt-auto px-4 py-2 border-t border-border/60 text-[12px] leading-4 text-fg2">${E.passive_only
        ? `<a href="${vulns("passive", { severity: "critical" })}" class="hover:text-accent" title="${PASS_TIP}"><span class="tnum font-semibold text-fg">${fmt(E.passive_only)}</span> more ${E.passive_only === 1 ? "host has" : "hosts have"} critical passive claims only, not counted above</a>`
        : PC.total ? `<span class="text-muted">No host is exposed by passive claims alone.</span>` : `<span class="text-muted">Passive claims never make a host exposed.</span>`}</div>`;
    return card("Exposure", "target", more(E.href, "Hosts"), body, "", "Share of live hosts open to attack");
  }

  /* ---------------------------------------------------------------- Findings by severity: confirmed ring, passive bar apart */
  function severityCard(F) {
    if (!F) return card("Findings by severity", "chart-donut", "", failed("the findings"));
    const A = F.active, P = F.passive;
    if (!A.total && !P.total) return card("Findings by severity", "chart-donut", more(vulns("all"), "Vulnerabilities"),
      empty("seal-check", "No open findings. Confirmed findings and passive claims will be counted here, apart."));
    const sv = (s) => (s === "info" ? "info|unknown" : s);
    const legend = SEVS.map((s) => `<a href="${vulns("active", { severity: sv(s) })}" class="flex items-center gap-2 py-[3px] group min-w-0">
        <span class="size-2.5 rounded-sm ${SEV[s][2]} shrink-0"></span><span class="text-[12.5px] text-fg2 group-hover:text-accent">${SEV[s][0]}</span>
        <span class="ml-auto tnum text-[13px] font-semibold ${A[s] ? "text-fg" : "text-muted"}">${fmt(A[s])}</span></a>`).join("");
    const ptot = Math.max(1, P.total);
    const pbar = P.total ? `<div class="flex h-2 rounded-full overflow-hidden gap-px bg-surface2">${SEVS.filter((s) => P[s]).map((s) => `<a href="${vulns("passive", { severity: sv(s) })}" class="${SEV[s][2]} opacity-60 hover:opacity-100" style="width:${(P[s] / ptot) * 100}%" title="${fmt(P[s])} ${SEV[s][0].toLowerCase()} passive"></a>`).join("")}</div>
        <div class="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 text-[11.5px] text-fg2">${SEVS.filter((s) => P[s]).map((s) => `<a href="${vulns("passive", { severity: sv(s) })}" class="hover:text-accent"><span class="tnum font-semibold text-fg">${fmt(P[s])}</span> ${SEV[s][0].toLowerCase()}</a>`).join("")}${P.kev ? `<a href="${vulns("passive", { kev: 1 })}" class="hover:text-accent"><span class="tnum font-semibold text-fg">${fmt(P.kev)}</span> KEV</a>` : ""}</div>`
      : `<p class="text-[12px] text-muted">No passive claims.</p>`;
    const body = `<div class="px-4 pt-4 pb-3 flex items-center gap-5 min-w-0">
        <a href="${vulns("active")}" class="shrink-0 hover:opacity-90" aria-label="${fmt(A.total)} confirmed open findings">${donut(SEVS.map((s) => ({ n: n0(A[s]), cls: SEV[s][1] })), A.total, [fmt(A.total), "confirmed"], 124)}</a>
        <div class="min-w-0 flex-1">${legend}
          ${A.kev ? `<a href="${vulns("active", { kev: 1 })}" class="mt-1 flex items-center gap-2 pt-1.5 border-t border-border/60 group"><span class="text-crit">${ph("skull", "text-[13px]")}</span><span class="text-[12.5px] text-fg2 group-hover:text-accent truncate" title="Confirmed and on the CISA Known Exploited Vulnerabilities list">KEV</span><span class="ml-auto tnum text-[13px] font-semibold text-crit">${fmt(A.kev)}</span></a>` : ""}</div></div>
      <div class="mt-auto mx-4 mb-3 rounded-lg border border-dashed border-borderStrong px-3 py-2.5">
        <a href="${vulns("passive")}" class="flex items-center justify-between gap-2 text-[12.5px] mb-1.5 group" title="${PASS_TIP}"><span class="font-medium text-fg group-hover:text-accent">Passive claims · not confirmed</span><span class="tnum font-semibold text-fg">${fmt(P.total)}</span></a>${pbar}</div>`;
    return card("Findings by severity", "chart-donut", more(vulns("active"), "Vulnerabilities"), body, "", "Passive claims kept apart");
  }

  /* ---------------------------------------------------------------- Discovery coverage */
  function coverageCard(inv, cov, ov) {
    const C = cov || {};
    const row = (go, icon, label, n, extra, tip) => `<a href="${go}" class="flex items-center gap-2.5 px-4 py-[7px] hover:bg-surface2/60 group min-w-0" title="${esc(tip || "")}">
        <span class="text-muted group-hover:text-accent">${ph(icon, "text-[15px]")}</span><span class="text-[12.5px] text-fg2 group-hover:text-accent truncate">${label}</span>
        ${extra ? `<span class="text-[11.5px] truncate min-w-0">${extra}</span>` : ""}<span class="ml-auto tnum text-[13.5px] font-semibold ${n ? "text-fg" : "text-muted"}">${num(n)}</span></a>`;
    const seedsN = C.seeds_enabled != null ? C.seeds_enabled : n0((ov.targets || {}).enabled);
    const warn = [C.seeds_never_scanned ? `<span class="text-serious" title="Enabled seeds with no scan yet">${fmt(C.seeds_never_scanned)} never scanned</span>` : "",
      C.seeds_stale ? `<span class="text-warn" title="Enabled seeds whose last scan is older than 7 days">${fmt(C.seeds_stale)} stale</span>` : ""].filter(Boolean).join(" · ");
    const cloudBar = inv.hosts && inv.on_prem != null ? `<div class="px-4 pt-0.5 pb-1.5"><div class="flex h-1.5 rounded-full overflow-hidden gap-px bg-surface2" title="${fmt(inv.on_prem)} on-premises, ${fmt(inv.cloud)} cloud">
        <div class="bg-accent h-full" style="width:${pct(inv.on_prem, inv.hosts)}%"></div><div class="bg-info/50 h-full" style="width:${100 - pct(inv.on_prem, inv.hosts)}%"></div></div>
        <div class="mt-1 flex justify-between text-[11px] text-muted"><span>${fmt(inv.on_prem)} on-premises</span><span>${fmt(inv.cloud)} cloud</span></div></div>` : "";
    const ls = C.last_scan;
    const body = `<div class="py-1.5">
        ${row("#attacksurface?tab=seeds", "crosshair", "Seeds", seedsN, warn)}
        ${row("#domains", "globe-hemisphere-west", "Domains &amp; sub-domains", inv.domains == null ? null : n0(inv.domains) + n0(inv.subdomains))}
        ${row("#qips", "wifi-high", "Live IP addresses", inv.hosts)}
        ${cloudBar}
        ${row("#qservices", "plugs-connected", "Services", inv.services)}
        ${row("#webexposure", "browsers", "Web applications", inv.web)}
        ${row("#certificates", "certificate", "Certificates", inv.certificates)}
        ${row("#identities", "identification-card", "Identities", inv.identities, inv.identities ? `<span class="text-muted">claimed</span>` : "", "E-mail addresses found by reconnaissance or breach data: claimed, not verified")}</div>
      <div class="mt-auto px-4 py-2 border-t border-border/60 text-[12px] text-fg2 flex flex-wrap gap-x-3 gap-y-0.5">${ls
        ? `<a href="#scanrun?scan=${n0(ls.id)}" class="hover:text-accent">Last scan <span class="font-medium text-fg">${ls.finished_at ? rel(ls.finished_at) : "—"}</span></a><span class="text-muted">${plural(n0(C.scans_7d), "scan")} in 7 days</span>`
        : `<span class="text-muted">No scan has finished yet.</span> <a href="#dashboard" class="text-accent font-medium hover:underline">Run one</a>`}</div>`;
    return card("Discovery coverage", "compass", more("#attacksurface", "Surface"), body, "", "What discovery has reached");
  }

  /* ---------------------------------------------------------------- Top observations, the worst findings named */
  const isCve = (x) => /^CVE-/i.test(x || "");
  const onHost = (x) => `on ${x.hostname || x.ip}${x.port ? ":" + x.port : ""}`;
  function nameThem(rows, n) {
    const id = (x) => (isCve(x.vuln_id) ? x.vuln_id.toUpperCase() : x.name || x.vuln_id);
    const top = (rows || []).slice(0, n === 1 ? 1 : 2);
    if (!top.length) return "";
    return top.map((x) => `${id(x)} ${onHost(x)}`).join(", ") + (n > top.length ? `, and ${fmt(n - top.length)} more` : "");
  }
  function observationsCard(all, ins, F) {
    if (!all) return card("Top observations", "lightbulb", "", failed("the observations"), "xl:col-span-2");
    const A = (ins && ins.attention) || {};
    const groups = SEVS.map((s) => [s, all.filter((r) => r.severity === s)]).filter(([, r]) => r.length);
    const counts = groups.map(([s, r]) => `<span class="inline-flex items-center gap-1"><span class="size-2 rounded-full ${SEV[s][2]}"></span><span class="tnum font-medium text-fg">${r.length}</span><span class="text-muted">${SEV[s][0].toLowerCase()}</span></span>`).join("");
    const FA = (F && F.active) || {};
    const named = { kev: nameThem((A.active || {}).kev, n0(FA.kev)), critical: nameThem((A.active || {}).critical, n0(FA.critical)) };
    const row = (r) => { const S = SEV[r.severity] || SEV.info, detail = named[r.key] || r.detail;
      return `<a href="${esc(r.href)}" class="group flex items-center gap-3 px-4 py-2 hover:bg-surface2/60 transition-colors min-w-0">
        <span class="w-[3px] self-stretch rounded-full ${S[2]} shrink-0"></span>
        <span class="min-w-0 flex-1"><span class="flex items-center gap-2 min-w-0"><span class="truncate text-[13px] font-medium text-fg group-hover:text-accent">${esc(r.title)}</span>${r.key === "kev" || r.key === "critical" ? CONF_TAG : ""}</span>
          <span class="block text-[11.5px] text-muted truncate" title="${esc(detail)}">${esc(detail)}</span></span>
        <span class="text-right shrink-0"><span class="block text-[13.5px] font-semibold tnum text-fg">${plural(r.assets, "host")}</span><span class="block text-[11px] text-muted tnum">${plural(r.count, r.noun)}</span></span>
        ${ph("caret-right", "text-[13px] text-muted group-hover:text-accent shrink-0")}</a>`; };
    const P = (F && F.passive) || {}, AP = A.passive || {};
    const pas = P.kev || P.critical ? `<a href="${vulns("passive", P.kev ? { kev: 1 } : { severity: "critical" })}" class="group flex items-center gap-3 mx-3 my-2 px-3 py-2 rounded-lg border border-dashed border-borderStrong hover:bg-surface2/60 min-w-0" title="${PASS_TIP}">
        <span class="text-fg2">${ph("binoculars", "text-[16px]")}</span>
        <span class="min-w-0 flex-1"><span class="flex items-center gap-2 min-w-0"><span class="truncate text-[13px] font-medium text-fg group-hover:text-accent">${[P.kev ? `${fmt(P.kev)} known-exploited` : "", P.critical ? `${fmt(P.critical)} critical` : ""].filter(Boolean).join(", ")} reported passively</span>${PASS_TAG}</span>
          <span class="block text-[11.5px] text-muted truncate">${esc(nameThem(P.kev ? AP.kev : AP.critical, P.kev || P.critical) || "Run a scan of these hosts to confirm or clear them")}</span></span>
        ${ph("caret-right", "text-[13px] text-muted group-hover:text-accent shrink-0")}</a>` : "";
    const body = all.length ? `<div class="divide-y divide-border/50">${all.slice(0, 7).map(row).join("")}</div>${pas}`
      : `${empty("seal-check", "No observations. Our scans confirmed nothing known-exploited, expired or risky.")}${pas}`;
    return card("Top observations", "lightbulb", `<span class="flex items-center gap-3"><span class="hidden md:flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">${counts}</span>${more("#risks", "View all")}</span>`, body, "xl:col-span-2");
  }

  /* ---------------------------------------------------------------- Recent changes timeline */
  const CHG = {
    new_host: ["New host", "plus-circle", "text-accent"], host_back_up: ["Host back online", "arrow-circle-up", "text-accent"],
    host_down: ["Host offline", "arrow-circle-down", "text-muted"],
    new_port: ["New service", "plugs-connected", "text-warn"], port_open: ["Service opened", "plugs-connected", "text-warn"],
    closed_port: ["Service closed", "plug", "text-muted"], port_closed: ["Service closed", "plug", "text-muted"],
    new_vuln: ["New finding", "bug-beetle", "text-crit"], vuln_confirmed: ["Claim confirmed", "check-circle", "text-crit"],
    vuln_reopened: ["Finding reopened", "arrow-counter-clockwise", "text-crit"], vuln_fixed: ["Finding fixed", "seal-check", "text-good"],
    cert_change: ["Certificate changed", "certificate", "text-serious"], cert_expiring: ["Certificate expiring", "certificate", "text-serious"],
    service_change: ["Service changed", "swap", "text-info"],
  };
  function sinceChips(s) {
    if (!s || !s.last_scan) return "";
    const ids = (s.scan_ids || []).join("|"), G = s.groups || {};
    const item = (key, sign, label, tone) => { const g = G[key] || { n: 0, kinds: [] }; if (!g.n) return "";
      return `<a href="${href("changes", { scan: ids, kind: g.kinds.join("|"), after_first: 1 })}" class="inline-flex items-baseline gap-1 hover:underline"><span class="font-semibold tnum ${tone}">${sign}${fmt(g.n)}</span><span class="text-fg2">${label}</span></a>`; };
    const parts = [item("new_hosts", "+", "hosts", "text-accent"), item("new_ports", "+", "services", "text-warn"), item("closed_ports", "−", "closed", "text-fg"),
      item("new_findings", "+", "findings", "text-crit"), item("fixed_findings", "", "fixed", "text-good"), item("cert_changes", "", "cert changes", "text-serious")].filter(Boolean);
    return `<div class="px-4 py-2 border-b border-border/60 bg-surface2/40 text-[12px] flex flex-wrap items-center gap-x-3 gap-y-1">
      <a href="${href("changes", { scan: ids, after_first: 1 })}" class="font-medium text-fg hover:text-accent" title="Changes written by each seed's latest scan; a host's first scan is not counted">Since last scan</a>
      ${parts.length ? parts.join("") : `<span class="text-muted">no changes</span>`}</div>`;
  }
  function recentCard(rows, since) {
    if (!rows) return card("Recent changes", "git-diff", "", failed("the changes"));
    const item = (r) => { const k = CHG[r.kind] || [String(r.kind || "Change").replace(/_/g, " "), "dot-outline", "text-fg2"];
      const tag = r.evidence === "active" ? CONF_TAG : r.evidence === "passive" ? PASS_TAG : "";
      const asset = r.ip ? `<a href="#" data-host="${esc(r.ip)}" class="shrink-0 max-w-[60%] font-mono text-[11.5px] text-fg2 hover:text-accent truncate">${esc(r.hostname || r.ip)}${r.port ? ":" + n0(r.port) : ""}</a>` : "";
      return `<li class="relative pl-7 pb-3 last:pb-0 min-w-0">
        <span class="absolute left-0 top-0 grid place-items-center size-[20px] rounded-full bg-surface ring-1 ring-border ${k[2]}">${ph(k[1], "text-[12px]")}</span>
        <div class="flex items-center gap-2 min-w-0"><span class="text-[12.5px] font-medium text-fg truncate">${k[0]}</span>${tag}<span class="ml-auto shrink-0 text-[11px] text-muted" title="${esc(r.at || "")}">${r.at ? rel(r.at) : ""}</span></div>
        <div class="flex items-center gap-2 min-w-0 mt-0.5">${asset}<span class="text-[11.5px] text-muted truncate" title="${esc(r.detail || "")}">${esc(r.detail || "")}</span></div></li>`; };
    const list = rows.length ? `<ol class="ov-tl relative px-4 py-3">${rows.map(item).join("")}</ol>`
      : empty("clock-counter-clockwise", since && since.last_scan ? "Nothing has changed since the first scans. New hosts, services and findings will show up here." : "No changes yet. Changes show up after a host's second scan.");
    return card("Recent changes", "git-diff", more("#changes?after_first=1", "All changes"), sinceChips(since) + list);
  }

  /* ---------------------------------------------------------------- Assets with the most confirmed findings */
  function assetsCard(rows) {
    if (!rows) return card("Most exposed assets", "hard-drives", "", failed("the assets"), "xl:col-span-2");
    if (!rows.length) return card("Most exposed assets", "hard-drives", more("#qips", "IP addresses"),
      empty("seal-check", "No live host has a confirmed finding. Passive claims are not counted here."), "xl:col-span-2");
    const pill = (n, cls, go, tip) => (n ? `<a href="${go}" class="inline-flex min-w-[26px] justify-center rounded px-1.5 text-[12px] leading-5 font-semibold tnum ${cls}" title="${tip}">${fmt(n)}</a>` : `<span class="text-muted tnum text-[12px]">0</span>`);
    const tr = (r) => `<tr class="border-t border-border/60">
      <td class="pl-4 pr-2 py-2 max-w-0 w-[38%]"><a href="#" data-host="${esc(r.ip)}" class="block truncate text-[12.5px] font-medium text-fg hover:text-accent" title="${esc(r.hostname || r.ip)}">${esc(r.hostname || r.ip)}</a>
        <span class="block truncate text-[11px] text-muted">${[r.hostname ? `<span class="font-mono">${esc(r.ip)}</span>` : "", esc(r.network || "")].filter(Boolean).join(" · ") || "&nbsp;"}</span></td>
      <td class="px-2 py-2 text-center">${pill(r.critical, "bg-crit/10 text-crit", vulns("active", { asset: r.ip, severity: "critical" }), "Confirmed critical findings")}</td>
      <td class="px-2 py-2 text-center">${pill(r.high, "bg-serious/10 text-serious", vulns("active", { asset: r.ip, severity: "high" }), "Confirmed high findings")}</td>
      <td class="px-2 py-2 text-center">${pill(r.kev, "bg-crit/10 text-crit", vulns("active", { asset: r.ip, kev: 1 }), "Confirmed and on the CISA KEV list")}</td>
      <td class="px-2 py-2 text-right whitespace-nowrap"><a href="${vulns("active", { asset: r.ip })}" class="tnum text-[12.5px] font-semibold text-fg hover:text-accent" title="${CONF_TIP}">${fmt(r.findings)}</a>${r.passive ? `<a href="${vulns("passive", { asset: r.ip })}" class="ml-1.5 inline-flex rounded border border-dashed border-borderStrong px-1 text-[10.5px] leading-4 tnum text-fg2 hover:text-accent" title="${PASS_TIP}">+${fmt(r.passive)} passive</a>` : ""}</td>
      <td class="pl-2 pr-4 py-2 text-right whitespace-nowrap"><a href="${href("qservices", { ips: r.ip })}" class="tnum text-[12.5px] text-fg2 hover:text-accent">${fmt(r.services)}</a>${r.risky_services ? `<span class="ml-1 text-[11px] text-serious tnum" title="High-risk services open">${fmt(r.risky_services)} risky</span>` : ""}</td></tr>`;
    const th = (l, cls, tip) => `<th scope="col" class="${cls} py-2 text-[11.5px] font-medium" ${tip ? `title="${tip}"` : ""}>${l}</th>`;
    const body = `<div class="overflow-x-auto"><table class="w-full" data-tu-nobar data-native-filters="1"><thead><tr>
        ${th("Asset", "pl-4 pr-2 text-left")}${th("Critical", "px-2 !text-center")}${th("High", "px-2 !text-center")}${th("KEV", "px-2 !text-center")}${th("Findings", "px-2 !text-right", CONF_TIP)}${th("Services", "pl-2 pr-4 !text-right")}</tr></thead>
      <tbody>${rows.map(tr).join("")}</tbody></table></div>
      <p class="mt-auto px-4 py-2 border-t border-border/60 text-[11.5px] text-muted">Sorted by confirmed critical, known-exploited and high findings. Passive claims are shown beside them, not counted.</p>`;
    return card("Most exposed assets", "hard-drives", more(href("qips", { critical: 1 }), "Exposed hosts"), body, "xl:col-span-2", "Live hosts with the most confirmed findings");
  }

  /* ---------------------------------------------------------------- By seed */
  const passChip = (n, l, tip, go) => `<a href="${go}" class="mr-1 inline-flex rounded border border-dashed border-crit/50 px-1 text-[10.5px] leading-4 font-semibold tnum text-crit hover:bg-crit/10" title="${tip}">${fmt(n)} ${l}</a>`;
  function seedsCard(seeds) {
    if (!seeds) return card("By seed", "crosshair", "", failed("the seeds"));
    const rows = seeds.filter((s) => s.enabled || s.hosts).slice(0, 6);
    if (!rows.length) return card("By seed", "crosshair", "", empty("crosshair", "No seeds yet. Add the domains and IP ranges you own.", `<a href="#attacksurface?tab=seeds" class="mt-3 inline-flex btn btn-accent h-8 px-3 items-center gap-1.5 text-[12.5px]">${ph("plus", "text-[13px]")}Add seeds</a>`));
    const tr = (s) => `<tr class="border-t border-border/60">
      <td class="pl-4 pr-1 py-2 max-w-0 w-[46%]"><a href="${href("assets", { target: s.id })}" class="block text-[12.5px] font-medium text-fg hover:text-accent truncate" title="${esc(s.label || s.value)}">${esc(s.label || s.value)}</a><span class="block font-mono text-[11px] text-muted truncate">${esc(s.value)}</span></td>
      <td class="px-1 py-2 text-right"><a href="${href("qips", { target: s.id })}" class="tnum text-[12.5px] text-fg2 hover:text-accent">${fmt(s.hosts)}</a></td>
      <td class="pl-1 pr-4 py-2 text-right whitespace-nowrap"><div>${s.critical ? `<a href="${vulns("active", { target: s.id, severity: "critical" })}" class="mr-1 inline-flex rounded px-1 text-[10.5px] leading-4 font-semibold tnum bg-crit/10 text-crit hover:bg-crit/20" title="Critical, confirmed">${fmt(s.critical)} C</a>` : ""}<a href="${vulns("active", { target: s.id })}" class="tnum text-[12.5px] font-medium text-fg hover:text-accent" title="${CONF_TIP}">${fmt(s.findings)}</a></div>
        ${s.findings_passive ? `<div class="mt-0.5 text-[11px]">${s.kev_passive ? passChip(s.kev_passive, "KEV", "Known-exploited, passive: not confirmed yet", vulns("passive", { target: s.id, kev: 1 })) : ""}<a href="${vulns("passive", { target: s.id })}" class="tnum text-fg2 hover:text-accent hover:underline" title="${PASS_TIP}">${fmt(s.findings_passive)} passive</a></div>` : ""}</td></tr>`;
    const body = `<div class="overflow-x-auto"><table class="w-full" data-tu-nobar data-native-filters="1"><thead><tr>
        <th scope="col" class="pl-4 pr-1 py-2 text-left text-[11.5px] font-medium">Seed</th><th scope="col" class="px-1 py-2 !text-right text-[11.5px] font-medium">Hosts</th><th scope="col" class="pl-1 pr-4 py-2 !text-right text-[11.5px] font-medium" title="${CONF_TIP}">Findings</th></tr></thead>
      <tbody>${rows.map(tr).join("")}</tbody></table></div>`;
    return card("By seed", "crosshair", more("#attacksurface?tab=seeds", "Seeds"), body);
  }

  /* nothing measured anywhere yet: friendly first-run state with a primary "Run a scan" action */
  function overviewEmpty(v, X) {
    const C = X.coverage || {}, seeds = n0(C.seeds_enabled);
    const step = (n, done, title, text, go, cta) => `<li class="flex gap-3 min-w-0"><span class="grid place-items-center size-7 shrink-0 rounded-full text-[12.5px] font-semibold ${done ? "bg-good/15 text-good" : "bg-accent/10 text-accent"}">${done ? ph("check", "text-[14px]") : n}</span>
        <div class="min-w-0"><div class="text-[13.5px] font-semibold text-fg">${title}</div><p class="text-[12.5px] text-fg2 mt-0.5">${text}</p>${go ? `<a href="${go}" class="mt-1.5 inline-flex items-center gap-1 text-[12.5px] font-medium text-accent hover:underline">${cta}${ph("arrow-right", "text-[12px]")}</a>` : ""}</div></li>`;
    v.innerHTML = `<div class="space-y-3 anim ov-page">${toolbar(C)}
      <div class="r7card overflow-hidden"><div class="grid md:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
        <div class="p-8 sm:p-10">
          <span class="grid place-items-center size-12 rounded-2xl bg-accent/10 text-accent mb-4">${ph("hexagon", "text-[24px]")}</span>
          <h2 class="text-[20px] font-semibold text-fg">Your attack surface is empty</h2>
          <p class="text-[14px] text-fg2 mt-2 max-w-[52ch]">Nothing has been measured yet. Add the domains and IP ranges you own as seeds, then run a scan: live hosts, services, findings and certificates will show up here.</p>
          <div class="flex flex-wrap gap-2.5 mt-6">
            <a href="#dashboard" class="btn btn-accent h-10 px-5 inline-flex items-center gap-2 rounded-lg text-[14px] font-medium">${ph("broadcast", "text-[15px]")}Run a scan</a>
            <a href="#attacksurface?tab=seeds" class="r7btn h-10 px-4 inline-flex items-center gap-2">${ph("crosshair", "text-[14px]")}Add seeds</a></div></div>
        <ol class="p-8 sm:p-10 space-y-5 border-t md:border-t-0 md:border-l border-border/70 bg-surface2/40">
          ${step(1, seeds > 0, "Add seeds", seeds ? `${plural(seeds, "seed")} enabled.` : "Domains, IP addresses or ranges your organisation owns.", seeds ? "" : "#attacksurface?tab=seeds", "Add a seed")}
          ${step(2, !!C.last_scan, "Run a discovery scan", "Finds live hosts and open services, then checks them with our engines.", C.last_scan ? "" : "#dashboard", "Open the Scan Console")}
          ${step(3, false, "Review what was found", "Confirmed findings are measured by our scans; passive claims from public databases are kept apart.", "", "")}</ol></div></div></div>`;
    bindInfo(v);
  }

  function bindInfo(v) {
    const info = v.querySelector("#ov-info");
    if (info) info.onclick = () => toast("How these numbers are counted", false, "Live assets are hosts an active scan proved live. Exposed hosts have a confirmed critical finding or a high-risk service (remote desktop, Telnet, databases and the like) open to the internet. Confirmed findings were measured by our own engines; passive claims are only reported by databases such as Shodan InternetDB and are never added to the confirmed number or counted as exposure. What a host's first scan finds is not called new. Identities are e-mail addresses found by reconnaissance or breach data: claimed, not verified. No priority scores are shown here; prioritisation lives in Vulnerability Management.");
  }

  /* ---------------------------------------------------------------- view */
  async function overviewView(v) {
    const [ov, ins] = await Promise.all([api("/overview"), api("/overview/insights").catch(() => null)]);
    if (viewStale(v)) return;
    const X = ins || {};                                          // {} = the insights call failed: say so, never print 0
    const inv = Object.assign({ hosts: ov.hosts_up || 0, on_prem: null, cloud: null, services: ov.open_ports || 0, web: ov.web || 0,
      certificates: (ov.tls_stats || {}).total || 0, domains: null, subdomains: null, identities: null, privileged_identities: null }, X.inventory || {});
    const V = ov.vulns || {}, F = X.findings || null;            // F: confirmed and passive, side by side (null if the call failed)
    // nothing measured anywhere → first-run empty state (independent of any queued/failed scan row)
    if (!n0(ov.hosts_up) && !n0(ov.open_ports) && !n0(V.total_all) && ins && !n0(inv.identities)) return overviewEmpty(v, X);
    v.innerHTML = `<div class="space-y-3 anim ov-page">
      ${toolbar(X.coverage)}
      ${kpiRow(inv, ov, F, X.trend, X.week)}
      <div class="grid lg:grid-cols-2 xl:grid-cols-3 gap-3 items-stretch">${exposureCard(X.exposure, F)}${severityCard(F)}${coverageCard(inv, X.coverage, ov)}</div>
      <div class="grid xl:grid-cols-3 gap-3 items-stretch">${observationsCard(X.insights, X, F)}${recentCard(X.recent, X.since)}</div>
      <div class="grid xl:grid-cols-3 gap-3 items-stretch">${assetsCard(X.top_assets)}${seedsCard(X.seeds)}</div></div>`;
    bindInfo(v);
  }

  VIEWS.overview = overviewView;
  if (typeof LIVE_ROUTES !== "undefined" && LIVE_ROUTES.add) LIVE_ROUTES.add("overview");
})();
