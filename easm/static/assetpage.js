/* assetpage.js — the full asset page for one IP (loads after app.js).
   Route: #host?ip=<addr>&tab=<overview|services|vulns|certs|web|history|related|commands>. Tabs are deep-linkable and
   switch without a reload (the URL is replaced in place, the data stays cached for the address).
   Layout follows the asset pages of the large EASM consoles: a header with identity, risk and ownership, a sticky tab
   bar with counts, then one view per tab. Data: GET /host/{ip} (identity, ports, active findings, web rows; again with ?evidence=passive for the passive ones) and
   GET /host/{ip}/detail (certificates, related hosts, logbook, commands — easm/ui_assetpage.py).
   Every `data-host` link and the drawer's "Open full page" land here (openHost is re-pointed at this route below). */
(function () {
  const TABS = [
    ["overview", "Overview", "squares-four"], ["services", "Services", "plugs-connected"], ["vulns", "Vulnerabilities", "warning"],
    ["certs", "Certificates", "certificate"], ["web", "Web", "globe-hemisphere-west"], ["history", "History", "clock-counter-clockwise"],
    ["related", "Related", "graph"], ["commands", "Commands", "terminal-window"],
  ];
  const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const SEV_TXT = { critical: "text-crit", high: "text-serious", medium: "text-warn", low: "text-info", info: "text-muted" };
  const SEV_BG = { critical: "bg-crit", high: "bg-serious", medium: "bg-warn", low: "bg-info", info: "bg-muted" };
  const ST_LABEL = { open: "Open", "in-progress": "In progress", accepted: "Risk accepted", fixed: "Fixed" };
  const cache = { ip: "", h: null, d: null, at: 0 };
  const ui = { svcAll: false, svcQ: "", vKind: "active", vSev: "", vStatus: "open", vSel: new Set(), histF: "", cmdQ: "" };
  const enc = encodeURIComponent;
  // open = open or in progress, the same meaning every count of the console uses (easm/vulnview.py)
  const isOpenV = (v) => v.status === "open" || v.status === "in-progress";
  const findVuln = (id) => [...(cache.h.vulns || []), ...(cache.h.passive || [])].find((x) => String(x.id) === String(id));
  const isNew = (kind, key) => (((cache.d || {}).new || {})[kind] || []).includes(key);
  const newTag = () => `<span class="inline-flex rounded bg-accent/10 text-accent px-1.5 py-0.5 text-[10.5px] font-semibold leading-none align-middle" title="Appeared after the first scan of this asset">New</span>`;
  const hostHref = (ip, tab) => `#host?ip=${enc(ip)}${tab && tab !== "overview" ? "&tab=" + tab : ""}`;

  /* ------------------------------------------------------------------ small pieces */
  const card = (title, body, opts = {}) => `<section class="card overflow-hidden ${opts.cls || ""}">
      <div class="px-4 py-3 border-b border-border flex items-center gap-2 min-w-0">${opts.icon ? ph(opts.icon, "text-[15px] text-accent shrink-0") : ""}
        <h3 class="text-[13px] font-semibold truncate">${title}</h3>${opts.count != null ? `<span class="text-[12px] text-muted tnum">${opts.count}</span>` : ""}
        ${opts.right ? `<div class="ml-auto shrink-0 flex items-center gap-2">${opts.right}</div>` : ""}</div>
      ${body}</section>`;
  const more = (tab, label) => `<button data-ap-tab="${tab}" class="text-accent text-[12px] font-medium hover:underline whitespace-nowrap">${esc(label)}</button>`;
  const emptyRow = (txt, icon = "check-circle") => `<div class="px-4 py-8 text-center text-[12.5px] text-muted flex flex-col items-center gap-2">${ph(icon, "text-[22px] text-muted")}<span>${esc(txt)}</span></div>`;
  const sevPill = (s) => `<span class="inline-flex items-center gap-1.5 text-[11.5px] font-medium capitalize ${SEV_TXT[s] || "text-muted"}"><span class="size-2 rounded-full ${SEV_BG[s] || "bg-muted"}"></span>${esc(s || "info")}</span>`;
  const riskWord = (r) => (r >= 80 ? ["Critical", "text-crit", "bg-crit/10"] : r >= 60 ? ["High", "text-serious", "bg-serious/10"] : r >= 40 ? ["Medium", "text-warn", "bg-warn/10"] : ["Low", "text-good", "bg-good/10"]);
  const daysTxt = (d) => (d == null ? "unknown" : d < 0 ? `expired ${-d}d ago` : d === 0 ? "expires today" : `${d}d left`);
  const daysCls = (d) => (d == null ? "text-muted" : d < 0 ? "text-crit" : d < 7 ? "text-crit" : d < 30 ? "text-warn" : "text-good");
  const fact = (label, val, title, cls = "") => `<div class="min-w-0 ${cls}"><div class="text-[11px] text-muted mb-0.5">${esc(label)}</div><div class="text-[12.5px] text-fg truncate" ${title ? `title="${esc(title)}"` : ""}>${val}</div></div>`;
  const kvRow = (label, val, src) => `<div class="flex items-start gap-3 px-4 py-2 text-[12.5px] border-b border-border/50 last:border-0">
      <span class="w-[118px] shrink-0 text-muted">${esc(label)}</span><span class="min-w-0 flex-1 break-words text-fg">${val}</span>${src ? `<span class="shrink-0 text-[11px] text-muted max-w-[140px] truncate" title="${esc(src)}">${esc(src)}</span>` : ""}</div>`;
  const cap = (x) => String(x || "").charAt(0).toUpperCase() + String(x || "").slice(1);
  const nb = (...v) => v.find((x) => x != null && String(x).trim() && x !== "—");
  const shorten = (s, n) => (String(s || "").length > n ? String(s).slice(0, n - 1) + "…" : String(s || ""));
  const dt = (iso) => { if (!iso) return "—"; const d = new Date(iso); return isNaN(d) ? "—" : d.toLocaleString(undefined, { month: "short", day: "numeric", year: "numeric", hour: "2-digit", minute: "2-digit" }); };
  const hhmm = (iso) => { const d = new Date(iso); return isNaN(d) ? "" : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }); };
  const dayKey = (iso) => { const d = new Date(iso); return isNaN(d) ? "Unknown date" : d.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric", year: "numeric" }); };
  const svcName = (p) => p.service || (typeof SVCNAME !== "undefined" && SVCNAME[p.port]) || "unknown";
  const evOf = (r) => r.evidence || (typeof engClass === "function" ? engClass(r.source) : "unverified");

  const epssTxt = (x) => { const p = x * 100; return `${p >= 10 ? Math.round(p) : p.toFixed(1)}%`; };
  /* ------------------------------------------------------------------ top risks: one ranked list across findings,
     risky services, certificates and web headers, so the overview answers "what do I fix first on this host" */
  function topRisks(h, d) {
    const out = [];
    (h.vulns || []).filter(isOpenV).forEach((v) => out.push({
      rank: (SEV_RANK[v.severity] || 1) * 10 + (v.kev ? 6 : 0) + (v.epss >= 0.5 ? 3 : 0), sev: v.severity,
      title: v.name || v.vuln_id, port: v.port, fix: v.remediation,
      sub: [/^CVE-/i.test(v.vuln_id || "") && !String(v.name || "").toUpperCase().includes(v.vuln_id.toUpperCase()) ? v.vuln_id.toUpperCase() : "", v.cvss ? "CVSS " + v.cvss : "", v.epss ? `EPSS ${epssTxt(v.epss)}` : ""].filter(Boolean).join(" · "), vuln: v.id, kev: v.kev }));
    (h.ports || []).filter((p) => p.state === "open" && (p.risk || 0) >= 60).forEach((p) => out.push({
      rank: p.risk >= 80 ? 38 : 28, sev: p.risk >= 80 ? "high" : "medium",
      title: `${svcName(p).toUpperCase()} is open to the internet`.replace("internet", typeof isPublicIp === "function" && !isPublicIp(h.ip) ? "network" : "internet"), port: p.port,
      sub: `Service risk ${p.risk}${p.product ? " · " + [p.product, p.version].filter(Boolean).join(" ") : ""}`, what: "Close this port, or allow only the addresses that need it." }));
    (d.certificates || []).forEach((c) => {
      if (c.days != null && c.days < 30) out.push({ rank: c.days < 0 ? 36 : c.days < 7 ? 34 : 24, sev: c.days < 7 ? "high" : "medium", title: `Certificate ${c.days < 0 ? "expired" : "expires soon"}`, port: c.port, sub: `${c.cn} · ${daysTxt(c.days)}`, what: "Install a renewed certificate on this port." });
      if (c.self_signed) out.push({ rank: 22, sev: "medium", title: "Self-signed certificate", port: c.port, sub: c.cn, what: "Replace it with a certificate from a trusted authority." });
      if (c.weak) out.push({ rank: 23, sev: "medium", title: "Old TLS version accepted", port: c.port, sub: (c.weak_protocols || []).join(", "), what: "Turn off the old versions and keep TLS 1.2 and 1.3." });
    });
    (h.web || []).forEach((w) => { const mh = jparse(w.missing_headers, []) || []; if (mh.length >= 3) out.push({ rank: 12, sev: "low", title: `${mh.length} security headers missing`, port: w.port, sub: mh.join(", "), what: "Add these headers in the web server settings." }); });
    return out.sort((a, b) => b.rank - a.rank);
  }

  /* ------------------------------------------------------------------ header */
  function header(h, d) {
    const names = d.hostnames || [];
    const seed = h.seed || {};
    const os = h.os_guess ? `${esc(h.os_guess)}` : (h.asset && h.asset.os) ? esc(h.asset.os) : `<span class="text-muted">Not identified</span>`;
    const osTip = h.os_guess ? (OS_HOW[h.os_source] || "Reported by a scan") : (h.asset && h.asset.os) ? "From the correlated inventory record" : "";
    const org = nb(h.org, h.asn_holder) || "—";
    const tags = h.tags || [];
    const c = d.counts, bs = c.by_severity || {}, [band, bandCls, bandBg] = riskWord(h.risk || 0);
    const pill = (html, cls = "border border-border bg-surface2 text-fg2") => `<span class="inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 text-[11.5px] ${cls}">${html}</span>`;
    return `<div class="card p-0 flex flex-col lg:flex-row">
      <div class="min-w-0 flex-1">
        <div class="px-5 pt-4 pb-3.5 flex flex-wrap items-start gap-x-4 gap-y-3">
          <div class="min-w-0 flex-1 basis-[300px]">
            <div class="flex flex-wrap items-center gap-x-2 gap-y-1">
              <h1 class="font-mono text-[22px] font-bold leading-tight ${h.ip.includes(":") ? "break-all" : "whitespace-nowrap"}">${esc(h.ip)}</h1>
              <button data-ap="watch" class="size-7 rounded-md grid place-items-center hover:bg-surface2 ${h.watched ? "text-warn" : "text-muted"}" aria-pressed="${h.watched ? "true" : "false"}" title="${h.watched ? "Remove from watchlist" : "Add to watchlist"}" aria-label="${h.watched ? "Remove from watchlist" : "Add to watchlist"}">${ph(h.watched ? "star-fill" : "star", "text-[15px]")}</button>
              ${pill(`<span class="size-1.5 rounded-full ${h.up ? "bg-good" : "bg-muted"}"></span>${h.up ? "Live" : "Not answering"}`, h.up ? "bg-good/10 text-good font-medium" : "bg-surface2 text-muted font-medium")}
              ${typeof isPublicIp === "function" ? pill(isPublicIp(h.ip) ? "Public" : "Private / reserved") : ""}
              ${tags.map((t) => pill(`${ph("tag", "text-[11px] text-muted")}${esc(t)}`)).join("")}
            </div>
            <div class="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[12.5px] text-fg2 min-w-0">
              ${names.length ? names.slice(0, 3).map((n) => `<span class="font-mono truncate max-w-[260px]" title="${esc(n.name)} · ${esc(n.source)}">${esc(n.name)}</span>`).join('<span class="text-muted">·</span>') : `<span class="text-muted">No hostname recorded</span>`}
              ${names.length > 3 ? `<span class="text-muted" title="${esc(names.slice(3).map((n) => n.name).join(", "))}">+${names.length - 3} more</span>` : ""}
            </div>
          </div>
          <div class="flex flex-wrap items-center gap-1.5">
            <div class="relative">
              <button data-ap="scanmenu" class="btn btn-accent h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("crosshair", "text-[14px]")}Scan${ph("caret-down", "text-[11px]")}</button>
              <div data-ap-pop="scan" class="hidden absolute left-0 lg:left-auto lg:right-0 top-9 z-30 w-[250px] card p-1.5 text-[12.5px]">
                ${[["full", "Scan this asset", "crosshair", "Find open ports and check every service"], ["nessus", "Deep scan with Nessus", "shield-check", "Uses the connected Nessus scanner"], ["openvas", "Deep scan with OpenVAS", "shield-check", "Uses the connected Greenbone OpenVAS"]]
                  .map(([m, l, i, t]) => `<button data-ap-scan="${m}" class="w-full text-left px-2.5 py-2 rounded-lg hover:bg-surface2 flex items-start gap-2">${ph(i, "text-[15px] text-muted mt-px")}<span><span class="block font-medium">${l}</span><span class="block text-[11.5px] text-muted">${t}</span></span></button>`).join("")}
              </div></div>
            <button data-ap="tag" class="btn btn-ghost h-8 px-2.5 inline-flex items-center gap-1.5 text-[12.5px]">${ph("tag", "text-[14px]")}Tag</button>
            <button data-ap="owner" class="btn btn-ghost h-8 px-2.5 inline-flex items-center gap-1.5 text-[12.5px]">${ph("user", "text-[14px]")}Owner</button>
            <button data-ap="copy" class="btn btn-ghost size-8 grid place-items-center" title="Copy link to this page" aria-label="Copy link">${ph("link-simple", "text-[14px]")}</button>
          </div>
        </div>
        <div class="px-5 py-3 border-t border-border grid grid-cols-2 sm:grid-cols-4 gap-x-5 gap-y-2.5">
          ${fact("Seed", seed.value ? `<a href="${h.target_id ? "#qips?target=" + enc(h.target_id) : "#assets"}" class="hover:text-accent">${esc(seed.label || seed.value)}</a>` : "—", [seed.label, seed.value].filter(Boolean).join(" · "))}
          ${fact("Owner", esc([nb(h.owner), nb(h.lob)].filter(Boolean).join(" · ") || "Unassigned"))}
          ${fact("Organization", esc(org), org)}
          ${fact("Network", h.asn ? `<a href="#qips?asn=${enc(h.asn)}" class="font-mono hover:text-accent">${esc(h.asn)}</a>${nb(h.country) ? ` · ${esc(h.country)}` : ""}` : esc(nb(h.country) || "—"))}
          ${fact("Operating system", os, osTip)}
          ${fact("Attribution", `<span class="capitalize">${esc(h.attribution || "unverified")}</span>`, h.identity_at ? `Identity checked ${rel(h.identity_at)}` : "")}
          ${fact("First seen", esc(dform(h.first_seen)), dt(h.first_seen))}
          ${fact("Last seen", esc(rel(h.last_seen)), dt(h.last_seen))}
        </div>
      </div>
      <div class="lg:w-[300px] shrink-0 border-t lg:border-t-0 lg:border-l border-border px-5 py-4 flex flex-col justify-between gap-3">
        <div class="flex items-start justify-between gap-3">
          <div><div class="text-[12px] text-muted">Risk score</div>
            <div class="mt-1 flex items-baseline gap-1"><span class="text-[38px] font-semibold leading-none tnum text-fg">${h.risk || 0}</span><span class="text-[13px] text-muted">/ 100</span></div></div>
          <span class="rounded-md px-2 py-1 text-[12.5px] font-semibold leading-none ${bandCls} ${bandBg}">${band}</span></div>
        <div>
          <button data-ap-tab="vulns" class="text-[12.5px] text-fg hover:text-accent"><span class="font-semibold tnum">${fmt(c.vulns_open)}</span> open finding${c.vulns_open === 1 ? "" : "s"}${c.kev ? `<span class="text-crit"> · ${fmt(c.kev)} known exploited</span>` : ""}</button>
          <div class="mt-2 grid grid-cols-4 divide-x divide-border rounded-lg border border-border overflow-hidden">${["critical", "high", "medium", "low"].map((s) => `<button data-ap-sev="${s}" class="px-1 py-1.5 text-center hover:bg-surface2 transition-colors" title="Show ${s} findings"><span class="block text-[15px] font-semibold leading-tight tnum ${bs[s] ? SEV_TXT[s] : "text-muted"}">${fmt(bs[s] || 0)}</span><span class="block text-[11px] text-muted capitalize">${s}</span></button>`).join("")}</div>
        </div>
      </div></div>`;
  }

  function tabBar(d, tab) {
    const c = d.counts, rel_ = (d.related.certificate || []).length + ["subnet", "asn", "seed"].filter((k) => (d.related[k] || {}).count).length;
    const n = { services: c.services, vulns: c.vulns_open, certs: c.certificates, web: c.web, history: c.history, related: rel_, commands: c.commands };
    return `<div class="sticky top-0 z-20 -mx-1 px-1 bg-bg/95 backdrop-blur"><div class="flex items-center gap-4 overflow-x-auto border-b border-border" role="tablist">
      ${TABS.map(([k, l, i]) => `<a href="${hostHref(cache.ip, k)}" data-ap-tab="${k}" role="tab" aria-selected="${k === tab}" class="asset-tab inline-flex items-center gap-1.5 ${k === tab ? "active" : ""}">${ph(i, "text-[14px]")}${l}${n[k] != null ? `<span class="tnum text-[11px] rounded-full px-1.5 ${k === "vulns" && n[k] ? "bg-crit/10 text-crit" : "bg-surface2 text-muted"}">${fmt(n[k])}</span>` : ""}</a>`).join("")}
    </div></div>`;
  }

  /* ------------------------------------------------------------------ tabs */
  function tabOverview(h, d) {
    const risks = topRisks(h, d);
    const open = (h.ports || []).filter((p) => p.state === "open").sort((a, b) => (b.risk || 0) - (a.risk || 0) || a.port - b.port);
    const c = d.counts, bs = c.by_severity || {}, pas = (h.passive || []).filter(isOpenV);
    const certByPort = Object.fromEntries((d.certificates || []).map((x) => [x.port, x]));
    const webByPort = Object.fromEntries((h.web || []).map((w) => [w.port, w]));
    const vulnsByPort = {}; (h.vulns || []).filter(isOpenV).forEach((v) => { vulnsByPort[v.port] = (vulnsByPort[v.port] || 0) + 1; });
    const fs = d.first_scan || {}, sw = (h.whois && h.whois.rdap) || {}, rt = (h.whois && h.whois.routing) || {};
    const hist = (d.history || []).filter((e) => !e.future).slice(0, 6);
    const certShared = (d.related.certificate || []).reduce((a, g) => a + g.count, 0);
    const row = "w-full text-left flex items-center gap-3 px-4 border-b border-border/50 last:border-0 hover:bg-surface2/60 transition-colors";
    const caret = ph("caret-right", "text-[12px] text-muted shrink-0");
    const relRow = (icon, label, n, sub) => `<button data-ap-tab="related" class="${row} py-2.5">
        ${ph(icon, "text-[16px] text-muted shrink-0")}
        <span class="min-w-0 flex-1"><span class="block text-[12.5px] font-medium">${esc(label)}</span><span class="block text-[11.5px] text-muted truncate">${sub}</span></span>
        <span class="text-[14px] font-semibold tnum ${n ? "" : "text-muted"}">${fmt(n)}</span></button>`;
    const riskRow = (x, i) => `<button ${x.vuln ? `data-ap-vuln="${x.vuln}"` : `data-ap-item="${x.port}|${i}"`} class="${row} py-2.5">
        <span class="w-4 shrink-0 text-[12px] text-muted tnum text-right">${i + 1}</span>
        <span class="w-[70px] shrink-0">${sevPill(x.sev)}</span>
        <span class="min-w-0 flex-1"><span class="flex items-center gap-1 min-w-0">${x.kev ? `<span class="shrink-0 inline-flex">${kev()}</span>` : ""}<span class="truncate min-w-0 text-[13px] font-medium leading-5" title="${esc(x.title)}">${esc(x.title)}</span>${x.vuln && isNew("vulns", x.vuln) ? newTag() : ""}</span>
          ${x.sub || x.fix ? `<span class="block truncate text-[12px] text-muted leading-4 mt-0.5" title="${esc([x.sub, x.fix].filter(Boolean).join(" · "))}">${esc(x.sub || "")}${x.fix ? `${x.sub ? " · " : ""}<span class="text-fg2">${esc(String(x.fix).split(/(?<=[.!?])\s/)[0])}</span>` : ""}</span>` : ""}</span>
        <span class="shrink-0 w-[52px] text-right font-mono text-[12px] text-fg2">${x.port ? ":" + x.port : ""}</span>${caret}</button>`;
    const svcRow = (p) => { const cert = certByPort[p.port], w = webByPort[p.port], n = vulnsByPort[p.port] || 0; return `<button data-ap-item="${p.port}" class="${row} py-2">
        <span class="w-[78px] shrink-0 font-mono text-[12.5px]"><span class="font-semibold">${p.port}</span><span class="text-muted">/${esc(p.proto || "tcp")}</span></span>
        <span class="min-w-0 flex-1"><span class="block text-[12.5px] font-medium truncate">${esc(svcName(p))}${isNew("ports", `${p.port}/${p.proto || "tcp"}`) ? " " + newTag() : ""}</span>
          <span class="block text-[11.5px] text-muted truncate">${esc([[p.product, p.version].filter(Boolean).join(" "), w && w.title].filter(Boolean).join(" · ") || "Product not identified")}</span></span>
        <span class="w-[112px] shrink-0 text-[11.5px] ${daysCls(cert && cert.days)}">${cert ? `${ph("lock-simple", "text-[12px] align-[-1px] mr-1")}${esc(daysTxt(cert.days))}` : ""}</span>
        <span class="w-[74px] shrink-0 text-[12px] ${n ? "text-fg" : "text-muted"} tnum">${n ? plural(n, "finding") : "None"}</span>
        <span class="w-[52px] shrink-0 text-right">${riskPill(p.risk || 0)}</span>${caret}</button>`; };
    /* nothing confirmed open: say so (or that no scan of ours covered the address yet), and list what the public databases report */
    const noActive = () => { const done = h.up || h.port_scanned_at, l = (h.ports || []).filter((p) => p.state !== "open" && p.source);
      return `<div class="flex items-center gap-2 px-4 py-3 text-[13px]"><span class="inline-flex items-center gap-1 rounded-full ${done ? "bg-warn/12 text-warn" : "bg-surface2 text-muted"} px-2 py-0.5 text-[11.5px] font-medium shrink-0">${ph("plugs", "text-[12px]")}${done ? "No active ports" : "Not port-scanned yet"}</span><span class="text-fg2">${done ? "Our scans found no open port on this address." : "No port scan has covered this address."}</span></div>
        ${l.length ? `<div class="px-4 py-1.5 border-y border-border/50 bg-surface2/50 text-[11.5px] text-muted">${done ? "Reported before or by public databases, not open in our scan" : "Listed by public databases, not checked by us"}</div>${l.slice(0, 8).map((p) => `<button data-ap-tab="services" class="${row} py-2"><span class="w-[78px] shrink-0 font-mono text-[12.5px]"><span class="font-semibold">${p.port}</span><span class="text-muted">/${esc(p.proto || "tcp")}</span></span><span class="min-w-0 flex-1 truncate text-[12.5px] text-fg2">${esc(engNames(p.source))}</span>${portStatePill(p.state || "closed")}</button>`).join("")}` : ""}`; };
    /* a name with several addresses (IPv4 + IPv6): all of them here, what our scan found open apart from what databases list */
    const sameName = () => { const g = d.same_name; if (!g) return "";
      const chip = (p, cls) => `<span class="rounded px-1.5 font-mono text-[12px] leading-5 ${cls}">${p.port}</span>`;
      const chips = (l, cls) => `${l.slice(0, 12).map((p) => chip(p, cls)).join("")}${l.length > 12 ? `<span class="text-[12px] text-muted">+${l.length - 12}</span>` : ""}`;
      const line = (a) => { const here = a.ip === h.ip;
        const head = `<span class="md:w-[250px] shrink-0 min-w-0"><span class="block font-mono text-[12.5px] font-semibold break-all">${esc(a.ip)}</span>${here ? `<span class="block text-[11.5px] text-muted">This asset</span>` : ""}</span>
          <span class="min-w-0 flex-1 flex flex-wrap items-center gap-1.5 text-[12.5px]">${a.ports.length ? `<span class="text-fg2">Open:</span>${chips(a.ports, "bg-good/10 text-good font-semibold")}` : `<span class="text-fg2">${a.scanned ? "No open port in our scan" : "Not port-scanned yet"}</span>`}</span>
          <span class="min-w-0 flex-1 flex flex-wrap items-center gap-1.5 text-[12.5px]">${a.listed.length ? `<span class="text-fg2" title="Reported by a public database, not confirmed by our scan">${esc(engNames(a.listed[0].source))} lists:</span>${chips(a.listed, "border border-dashed border-borderStrong text-fg2")}` : ""}</span>`;
        const cls = "flex flex-col md:flex-row md:items-center gap-x-4 gap-y-1.5 px-4 py-2.5 border-b border-border/50 last:border-0";
        return here || !a.known ? `<div class="${cls}">${head}<span class="hidden md:block w-3 shrink-0"></span></div>` : `<a href="${hostHref(a.ip)}" class="${cls} hover:bg-surface2/60 transition-colors">${head}<span class="hidden md:block w-3 shrink-0">${caret}</span></a>`; };
      return card(`IP addresses of ${esc(g.name)}`, `<div>${g.addresses.map(line).join("")}</div>`, { count: g.addresses.length }); };
    const sevMax = Math.max(1, ...["critical", "high", "medium", "low", "info"].map((s) => bs[s] || 0));
    const pasN = (s) => pas.filter((v) => v.severity === s).length;
    const sevs = ["critical", "high", "medium", "low"].concat(bs.info || pasN("info") ? ["info"] : []);
    const sevRow = (s) => `<button data-ap-sev="${s}" class="w-full text-left grid grid-cols-[72px_1fr_34px_52px] items-center gap-2 px-4 py-2 border-b border-border/50 last:border-0 hover:bg-surface2/60 transition-colors">
        ${sevPill(s)}<span class="h-1.5 rounded-full bg-surface2 overflow-hidden"><span class="block h-full rounded-full ${SEV_BG[s]}" style="width:${((bs[s] || 0) / sevMax) * 100}%"></span></span>
        <span class="text-right text-[13px] font-semibold tnum ${bs[s] ? "text-fg" : "text-muted"}">${fmt(bs[s] || 0)}</span><span class="text-right text-[12px] text-muted tnum">${fmt(pasN(s))}</span></button>`;
    const psrc = (x) => { const inner = `<span class="shrink-0 grid place-items-center w-5">${engIcon(x.key, "16px")}</span>
          <span class="min-w-0 flex-1"><span class="block text-[12.5px] font-medium">${esc(x.name)}</span><span class="block text-[11.5px] leading-snug ${x.bad ? "text-crit font-medium" : "text-muted"}">${esc(x.text)}</span></span>
          ${x.state === "needs_key" ? `<span class="text-accent text-[12px] font-medium shrink-0">Add key</span>` : x.at ? `<span class="text-[11.5px] text-muted shrink-0">${esc(rel(x.at))}</span>` : ""}`;
      return x.state === "needs_key" ? `<a href="#connectors" class="${row} py-2">${inner}</a>`
        : x.key === "internetdb" && pas.length ? `<button data-ap-vkind="passive" class="${row} py-2" title="Show the passive findings">${inner}</button>`
        : `<div class="flex items-center gap-3 px-4 py-2 border-b border-border/50 last:border-0">${inner}</div>`; };
    return `<div class="space-y-4 anim">
      ${sameName()}
      <div class="grid lg:grid-cols-3 gap-4 items-stretch">
        <div class="lg:col-span-2 min-w-0 flex flex-col gap-4">
          ${card("Fix first", risks.length ? `<div>${risks.slice(0, 5).map(riskRow).join("")}</div>` : emptyRow("Nothing to fix now: no open findings, risky services or certificate problems."),
            { count: risks.length > 5 ? `5 of ${risks.length}` : null, right: c.vulns_open ? more("vulns", c.vulns_open === 1 ? "Open the finding list" : `All ${fmt(c.vulns_open)} findings`) : "" })}
          ${card("Exposed services", open.length ? `<div class="flex items-center gap-3 px-4 py-1.5 border-b border-border/50 bg-surface2/50 text-[11.5px] text-muted"><span class="w-[78px] shrink-0">Port</span><span class="flex-1">Service</span><span class="w-[112px] shrink-0">Certificate</span><span class="w-[74px] shrink-0">Findings</span><span class="w-[52px] shrink-0 text-right">Risk</span><span class="w-3 shrink-0"></span></div><div>${open.slice(0, 8).map(svcRow).join("")}</div>`
              : noActive(),
            { cls: "flex-1", count: open.length || null, right: more("services", open.length > 8 ? `${open.length - 8} more` : "All services") })}
        </div>
        <div class="min-w-0 flex flex-col gap-4">
          ${card("Findings by severity", `<div class="grid grid-cols-[72px_1fr_34px_52px] gap-2 px-4 py-1.5 border-b border-border/50 bg-surface2/50 text-[11.5px] text-muted"><span class="col-span-3 text-right">Active</span><span class="text-right" title="Reported by databases, not confirmed by our scan">Passive</span></div>${sevs.map(sevRow).join("")}`,
            { right: pas.length ? `<button data-ap-vkind="passive" class="text-accent text-[12px] font-medium hover:underline">${fmt(pas.length)} passive</button>` : "" })}
          ${card("Key facts", `<div>
            ${kvRow("Network", esc(nb(h.netname, sw.name) || "—"))}
            ${kvRow("Prefix", `<span class="font-mono">${esc(nb(sw.cidr, rt.prefix) || "—")}</span>`)}
            ${kvRow("ASN", h.asn ? `<a href="#qips?asn=${enc(h.asn)}" class="hover:text-accent"><span class="font-mono">${esc(h.asn)}</span> ${esc(h.asn_holder || "")}</a>` : "—")}
            ${kvRow("Registrant", esc(nb(sw.org, h.org) || "—"))}
            ${(d.hostnames || []).length ? kvRow("Hostnames", d.hostnames.slice(0, 4).map((n) => `<span class="block font-mono break-all" title="${esc(n.source)}">${esc(n.name)}</span>`).join("")) : ""}
            ${h.port_counts && (h.port_counts.claimed || h.port_counts.unverified) ? kvRow("Unconfirmed ports", `<button data-ap-allports class="hover:text-accent">${fmt((h.port_counts.claimed || 0) + (h.port_counts.unverified || 0))}</button>`) : ""}
            ${kvRow("Web, TLS", `<button data-ap-tab="web" class="hover:text-accent">${plural(c.web, "web service")}</button>, <button data-ap-tab="certs" class="hover:text-accent">${plural(c.certificates, "certificate")}</button>`)}
            ${kvRow("Found by", (h.scan_sources || []).length ? esc(h.scan_sources.join(", ")) : "—")}
            ${fs.at ? kvRow("First scan", `${esc(dform(fs.at))}<span class="block text-[12px] text-muted">${plural(fs.ports, "port")}, ${plural(fs.vulns, "finding")}</span>`) : ""}
            ${kvRow("Nessus", `<span class="capitalize">${esc(String(h.nessus_status || "unknown").replaceAll("_", " "))}</span>`)}
          </div>`, { cls: "flex-1" })}
        </div>
      </div>
      <div class="grid lg:grid-cols-3 gap-4 items-stretch">
        ${card("Passive sources", `<div>${(d.passive_sources || []).map(psrc).join("")}</div>`)}
        ${card("Related assets", `<div>
            ${relRow("certificate", "Share a certificate", certShared, certShared ? `${plural((d.related.certificate || []).length, "certificate")} also served elsewhere` : "No certificate reused on other hosts")}
            ${relRow("tree-structure", "Your assets in the same /24", d.related.subnet.count, esc(d.related.subnet.cidr || "—"))}
            ${relRow("buildings", "Same ASN", d.related.asn.count, esc([d.related.asn.asn, d.related.asn.holder].filter(Boolean).join(" · ") || "—"))}
            ${relRow("plant", "Same seed", d.related.seed.count, esc(d.related.seed.label || d.related.seed.value || "—"))}
          </div>`, { right: more("related", "All related") })}
        ${card("Recent activity", hist.length ? `<div>${hist.map(actRow).join("")}</div>` : emptyRow("No activity recorded yet.", "clock"), { right: more("history", "Full history") })}
      </div></div>`;
  }

  /* the details of one port in a side panel: the problem that was clicked (if any), then the service, its certificate,
     its web page and its findings */
  function openPort(v, port, risk) {
    const { h, d } = cache, p = (h.ports || []).find((x) => x.port === port && x.state === "open") || (h.ports || []).find((x) => x.port === port);
    const c = (d.certificates || []).find((x) => x.port === port), w = (h.web || []).find((x) => x.port === port);
    const vs = [...(h.vulns || []), ...(h.passive || [])].filter((x) => x.port === port && isOpenV(x)), mh = w ? jparse(w.missing_headers, []) || [] : [];
    const back = el(`<div class="easm-drawer fixed inset-0 z-[90]" style="background:rgba(23,24,28,.35)"></div>`);
    const panel = el(`<div class="easm-drawer fixed right-0 top-0 h-screen z-[91] flex flex-col bg-surface border-l border-border" role="dialog" aria-modal="true" aria-label="Port ${port}" style="width:min(560px,96vw)">
      <div class="flex items-start gap-3 px-5 py-4 border-b border-border"><div class="min-w-0 flex-1"><div class="font-mono text-[12px] text-muted">${esc(h.ip)}:${port}</div>
        <h2 class="text-[16px] font-semibold leading-snug mt-0.5 break-words">${esc(risk ? risk.title : `${p ? svcName(p) : "Service"} on port ${port}`)}</h2></div>
        <button data-x class="size-8 rounded-md grid place-items-center text-muted hover:bg-surface2" aria-label="Close">${ph("x", "text-[16px]")}</button></div>
      <div class="flex-1 overflow-y-auto p-5 space-y-4">
        ${risk ? `<div class="rounded-lg border border-border px-4 py-3 text-[12.5px] space-y-1.5"><div>${sevPill(risk.sev)}</div>${risk.sub ? `<div class="text-fg2 break-words">${esc(risk.sub)}</div>` : ""}<div><span class="font-medium">What to do:</span> ${esc(risk.what || "")}</div></div>` : ""}
        ${p ? card("Service", `<div>${kvRow("Port", `<span class="font-mono">${p.port}/${esc(p.proto || "tcp")}</span> ${isNew("ports", `${p.port}/${p.proto || "tcp"}`) ? newTag() : ""}`)}${kvRow("State", portStatePill(p.state))}${kvRow("Service", esc(svcName(p)))}${kvRow("Product", esc([p.product, p.version].filter(Boolean).join(" ") || "Not identified"))}${kvRow("Risk", riskPill(p.risk || 0))}${kvRow("Found by", engChips(p))}${kvRow("First seen", esc(dt(p.first_seen)))}${kvRow("Last seen", esc(dt(p.last_seen)))}</div>`) : ""}
        ${vs.length ? card("Open findings", `<div>${vs.map((x) => `<button data-v="${x.id}" class="w-full text-left flex items-start gap-3 px-4 py-2.5 border-b border-border/50 last:border-0 hover:bg-surface2/60"><span class="w-[70px] shrink-0">${sevPill(x.severity)}</span><span class="min-w-0 flex-1 text-[12.5px] font-medium truncate" title="${esc(x.name || x.vuln_id)}">${esc(x.name || x.vuln_id)}${x.vuln_kind === "passive" ? ` <span class="text-info font-normal">Passive</span>` : ""}</span></button>`).join("")}</div>`, { count: vs.length }) : ""}
        ${c ? card("Certificate", `<div>${kvRow("Name", `<span class="font-mono break-all">${esc(c.cn)}</span>`)}${kvRow("Issuer", esc(c.issuer))}${kvRow("Expires", `${esc(dform(c.expires))} <span class="${daysCls(c.days)}">${esc(daysTxt(c.days))}</span>`)}${kvRow("TLS versions", esc((c.protocols || []).join(", ") || "Not recorded"))}${kvRow("Self-signed", c.self_signed ? "Yes" : "No")}</div>`, { right: `<button data-t="certs" class="text-accent text-[12px] font-medium hover:underline">Open Certificates</button>` }) : ""}
        ${w ? card("Web page", `<div>${kvRow("Title", esc(w.title || "No page title"))}${kvRow("Server", esc(w.server || "Not shown"))}${kvRow("Missing headers", mh.length ? esc(mh.join(", ")) : "None")}</div>`, { right: `<button data-t="web" class="text-accent text-[12px] font-medium hover:underline">Open Web</button>` }) : ""}
      </div></div>`);
    document.body.append(back, panel);
    const close = () => { back.remove(); panel.remove(); };
    back.onclick = close; escClose(panel, close);
    panel.onclick = (e) => {
      if (e.target.closest("[data-x]")) return close();
      const t = e.target.closest("[data-t]"); if (t) { close(); return setTab(v, t.dataset.t); }
      const f = e.target.closest("[data-v]"); if (f) { close(); openVuln(findVuln(f.dataset.v)); } };
  }

  function tabServices(h, d) {
    const certByPort = Object.fromEntries((d.certificates || []).map((c) => [c.port, c]));
    const q = ui.svcQ.trim().toLowerCase();
    const all = (h.ports || []).slice().sort((a, b) => (a.state === "open" ? 0 : 1) - (b.state === "open" ? 0 : 1) || (b.risk || 0) - (a.risk || 0) || a.port - b.port);
    const list = all.filter((p) => (ui.svcAll || p.state === "open") && (!q || [p.port, p.proto, p.service, p.product, p.version, p.extrainfo].join(" ").toLowerCase().includes(q)));
    const nOther = all.filter((p) => p.state !== "open").length;
    const tlsCell = (p) => { const c = certByPort[p.port]; const t = jparse(p.tls, null);
      if (!c && !t) return `<span class="text-muted">—</span>`;
      return `<button data-ap-tab="certs" class="inline-flex items-center gap-1.5 hover:text-accent">${gradePill((c && c.grade) || (t && t.grade) || "")}<span class="text-[11.5px] ${daysCls(c && c.days)}">${c ? esc(daysTxt(c.days)) : "TLS"}</span></button>`; };
    return `<div class="space-y-3 anim">
      <div class="card px-4 py-2.5 flex flex-wrap items-center gap-3">
        <div class="relative w-full sm:w-[300px]">${ph("magnifying-glass", "text-[14px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input data-ap-in="svcQ" value="${esc(ui.svcQ)}" placeholder="Filter port, service, product…" class="h-8 w-full pl-8 pr-3 rounded-lg border border-border bg-surface text-[12.5px] outline-none focus:border-accent"/></div>
        <label class="inline-flex items-center gap-2 text-[12.5px] text-fg2"><input type="checkbox" data-ap-chk="svcAll" ${ui.svcAll ? "checked" : ""} class="size-4 accent-[#2f6bed]"/>Include closed, claimed and unverified <span class="text-muted tnum">(${nOther})</span></label>
        <span class="ml-auto text-[12px] text-muted tnum">${list.length} of ${all.length}</span></div>
      <div class="card overflow-hidden"><div class="overflow-x-auto"><table data-tu-nobar class="w-full text-[12.5px]">
        <thead><tr class="border-b border-border text-left text-muted text-[11.5px]"><th class="pl-4 pr-2 py-2.5 font-medium">Port</th><th class="px-2 py-2.5 font-medium">State</th><th class="px-2 py-2.5 font-medium">Service</th><th class="px-2 py-2.5 font-medium">Product / version</th><th class="px-2 py-2.5 font-medium">TLS</th><th class="px-2 py-2.5 font-medium">Risk</th><th class="px-2 py-2.5 font-medium">Evidence</th><th class="px-2 py-2.5 font-medium">First seen</th><th class="pl-2 pr-4 py-2.5 font-medium">Last seen</th></tr></thead>
        <tbody>${list.map((p) => `<tr data-ap-item="${p.port}" class="cursor-pointer border-b border-border/50 last:border-0 hover:bg-surface2/40 ${p.state === "open" ? "" : "opacity-70"}">
          <td class="pl-4 pr-2 py-2.5 whitespace-nowrap"><span class="font-mono font-semibold">${p.port}</span><span class="text-muted">/${esc(p.proto || "tcp")}</span>${isNew("ports", `${p.port}/${p.proto || "tcp"}`) ? " " + newTag() : ""}</td>
          <td class="px-2 py-2.5">${portStatePill(p.state)}</td>
          <td class="px-2 py-2.5 font-medium">${esc(svcName(p))}</td>
          <td class="px-2 py-2.5 text-fg2"><span class="block max-w-[190px] whitespace-normal break-words" title="${esc([p.product, p.version, p.extrainfo].filter(Boolean).join(" "))}">${esc([p.product, p.version].filter(Boolean).join(" ") || "—")}${p.extrainfo ? ` <span class="text-muted">(${esc(p.extrainfo)})</span>` : ""}</span></td>
          <td class="px-2 py-2.5 whitespace-nowrap">${tlsCell(p)}</td>
          <td class="px-2 py-2.5">${riskPill(p.risk || 0)}</td>
          <td class="px-2 py-2.5">${evPill(p)}</td>
          <td class="px-2 py-2.5 text-muted whitespace-nowrap" title="${esc(dt(p.first_seen))}">${esc(dform(p.first_seen))}</td>
          <td class="pl-2 pr-4 py-2.5 text-muted whitespace-nowrap" title="${esc(dt(p.last_seen))}">${esc(rel(p.last_seen))}</td></tr>`).join("")
          || `<tr><td colspan="9">${emptyRow(q ? "No service matches this filter." : "No open services recorded.", "plugs")}</td></tr>`}</tbody></table></div></div></div>`;
  }

  /* pick-list buckets for the number columns, so a filter reads "9.0 and up" instead of a list of every score */
  const cvssBand = (x) => (x == null || x === "" || !+x ? "No score" : x >= 9 ? "9.0 and up" : x >= 7 ? "7.0 to 8.9" : x >= 4 ? "4.0 to 6.9" : "Under 4.0");
  const epssBand = (x) => (!x ? "No score" : x >= 0.5 ? "50% and up" : x >= 0.1 ? "10% to 49%" : x >= 0.01 ? "1% to 9%" : "Under 1%");
  function tabVulns(h) {
    const kinds = { active: h.vulns || [], passive: h.passive || [] }; kinds.all = [...kinds.active, ...kinds.passive];
    const stOk = (v) => (ui.vStatus === "open" ? isOpenV(v) : ui.vStatus === "closed" ? !isOpenV(v) : true);
    const base = kinds[ui.vKind].filter(stOk);
    const list = base.filter((v) => !ui.vSev || v.severity === ui.vSev)
      .sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) || (b.kev || 0) - (a.kev || 0) || (b.cvss || 0) - (a.cvss || 0));
    [...ui.vSel].forEach((id) => { if (!list.some((v) => v.id === id)) ui.vSel.delete(id); });
    const seg = (attr, k, l, n, on, tip) => `<button ${attr}="${k}" aria-pressed="${on}" ${tip ? `title="${tip}"` : ""} class="h-7 px-3 rounded-md text-[12.5px] font-medium inline-flex items-center gap-1.5 ${on ? "bg-surface text-fg shadow-sm" : "text-fg2 hover:text-fg"}">${l}${n != null ? `<span class="tnum text-[11.5px] text-muted">${fmt(n)}</span>` : ""}</button>`;
    const box = (inner, label) => `<div class="inline-flex items-center gap-0.5 rounded-lg bg-surface2 p-0.5" role="group" aria-label="${label}">${inner}</div>`;
    const sevBtn = (s) => { const n = base.filter((v) => v.severity === s).length; return !n && ui.vSev !== s ? "" : `<button data-ap-sev="${s}" aria-pressed="${ui.vSev === s}" class="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-full border text-[12px] ${ui.vSev === s ? "border-accent/50 bg-accent/10 text-accent" : "border-border bg-surface text-fg2 hover:border-borderStrong"}"><span class="size-2 rounded-full ${SEV_BG[s]}"></span><span class="capitalize">${s}</span><span class="tnum text-[11.5px] opacity-70">${n}</span></button>`; };
    const stSel = (v) => `<select data-ap-st="${v.id}" aria-label="Status of ${esc(v.vuln_id || v.name)}" class="h-7 w-full rounded-md border border-border bg-surface text-[12px] px-1.5 outline-none focus:border-accent ${v.status === "open" ? "text-crit" : v.status === "fixed" ? "text-good" : "text-fg2"}">${Object.entries(ST_LABEL).map(([k, l]) => `<option value="${k}" ${v.status === k ? "selected" : ""}>${l}</option>`).join("")}</select>`;
    const allOn = list.length && list.every((v) => ui.vSel.has(v.id));
    const note = { active: "Found or confirmed by our own scans.", passive: "Reported by databases, not confirmed by our scan. Never counted in the open findings above.", all: "Our own findings and what databases report, together." }[ui.vKind];
    const none = ui.vSev ? "No findings of this severity." : ui.vStatus === "closed" ? "No closed findings."
      : ui.vKind === "passive" ? "No database reports a finding for this address."
      : ui.vKind === "active" && kinds.passive.some(isOpenV) ? `No active findings. ${plural(kinds.passive.filter(isOpenV).length, "passive finding")} can be reviewed under Passive.` : "No open findings on this address.";
    const th = (l) => `<th class="py-2.5 font-medium">${l}</th>`;
    const rowTr = (v) => { const cve = /^CVE-/i.test(v.vuln_id || "") ? v.vuln_id.toUpperCase() : "", eng = engineList(v), names = eng.map((x) => engMeta(x)[0]), pasv = v.vuln_kind === "passive"; return `<tr data-ap-vrow="${v.id}" class="border-b border-border/50 last:border-0 cursor-pointer h-[54px]">
          <td><input type="checkbox" data-ap-sel="${v.id}" ${ui.vSel.has(v.id) ? "checked" : ""} aria-label="Select" class="size-4"/></td>
          <td data-fv="${esc(cap(v.severity || "info"))}" data-sv="${SEV_RANK[v.severity] || 0}">${sevPill(v.severity)}</td>
          <td data-fvm="${esc([v.kev ? "Known exploited" : "", cve || "No CVE", v.name || v.vuln_id].filter(Boolean).map((x) => String(x).replace(/\|/g, "/")).join("|"))}" data-sv="${esc(v.name || v.vuln_id)}"><button data-ap-vuln="${v.id}" class="block w-full min-w-0 text-left hover:text-accent">${findingCell(v, { tail: `${isNew("vulns", v.id) ? newTag() : ""}${v.category ? `<span class="truncate min-w-0">${esc(v.category)}</span>` : ""}` })}</button></td>
          <td data-fv="${cvssBand(v.cvss)}" data-sv="${+v.cvss || 0}" class="tnum">${+v.cvss ? `<span class="font-medium">${(+v.cvss).toFixed(1)}</span>` : `<span class="text-muted">—</span>`}</td>
          <td data-fv="${epssBand(v.epss)}" data-sv="${+v.epss || 0}" class="tnum">${v.epss ? `<span class="${v.epss >= 0.5 ? "text-crit font-medium" : v.epss >= 0.1 ? "text-warn font-medium" : ""}">${epssTxt(v.epss)}</span>` : `<span class="text-muted">—</span>`}</td>
          <td data-fv="${v.port || "Whole host"}" data-sv="${v.port || 0}">${v.port ? `<span class="font-mono">${v.port}</span>` : `<span class="text-muted" title="Applies to the whole host">—</span>`}</td>
          <td data-fvm="${esc((names.length ? names : ["Unknown"]).join("|"))}"><span class="flex items-center gap-1.5 min-w-0" title="${esc(names.join(", "))}">${eng.length ? `<span class="shrink-0">${engIcon(eng[0], "14px")}</span>` : ""}<span class="min-w-0 truncate leading-4">${esc(names[0] || "Unknown")}${names.length > 1 ? ` <span class="text-muted whitespace-nowrap">+${names.length - 1}</span>` : ""}${ui.vKind === "all" ? `<span class="block text-[11.5px] ${pasv ? "text-info" : "text-good"}">${pasv ? "Passive" : "Active"}</span>` : ""}</span></span></td>
          <td data-fv="${esc(dform(v.first_seen))}" data-sv="${esc(v.first_seen || "")}" class="whitespace-nowrap"><span class="block" title="First seen ${esc(dt(v.first_seen))}">${esc(dshort(v.first_seen))}</span><span class="block text-[11.5px] text-muted" title="Last seen ${esc(dt(v.last_seen))}">last ${esc(dshort(v.last_seen))}</span></td>
          <td data-ap-stcell>${stSel(v)}</td></tr>`; };
    return `<div class="space-y-3 anim">
      <div class="card px-4 py-2.5">
        <div class="flex flex-wrap items-center gap-x-3 gap-y-2">
          ${box(["active", "passive", "all"].map((k) => seg("data-ap-vkind", k, cap(k), kinds[k].filter(stOk).length, ui.vKind === k)).join(""), "Evidence")}
          ${box([["open", "Open"], ["closed", "Closed", "Fixed, or risk accepted"], ["", "Any status"]].map(([k, l, t]) => seg("data-ap-vst", k, l, null, ui.vStatus === k, t)).join(""), "Status")}
          <div class="flex flex-wrap items-center gap-1.5 ml-auto">${["critical", "high", "medium", "low", "info"].map(sevBtn).join("")}</div>
        </div>
        <p class="text-[12px] text-muted mt-2">${note}</p>
      </div>
      <div data-ap-bulk class="${ui.vSel.size ? "" : "hidden"} card px-4 py-2 flex flex-wrap items-center gap-2 border-accent/40 bg-accent/5">
        <span class="text-[12.5px] font-medium tnum">${ui.vSel.size} selected</span><span class="text-[12px] text-muted">Set status:</span>
        ${Object.entries(ST_LABEL).map(([k, l]) => `<button data-ap-bulkst="${k}" class="btn btn-ghost h-7 px-2.5 text-[12px]">${l}</button>`).join("")}
        <input data-ap-remark placeholder="Remark (optional)" maxlength="500" class="h-7 flex-1 min-w-[160px] rounded-md border border-border bg-surface px-2 text-[12px] outline-none focus:border-accent"/>
        <button data-ap-bulkclear class="text-[12px] text-muted hover:text-fg">Clear</button></div>
      ${list.length ? `<div class="card overflow-hidden"><div class="overflow-x-auto"><table id="ap-vulns-${esc(h.ip)}-${ui.vKind}" data-tu-nobar class="w-full min-w-[940px] table-fixed text-[12.5px]">
        <colgroup><col style="width:40px"/><col style="width:90px"/><col/><col style="width:70px"/><col style="width:70px"/><col style="width:64px"/><col style="width:100px"/><col style="width:92px"/><col style="width:126px"/></colgroup>
        <thead><tr class="border-b border-border text-left text-muted"><th class="py-2.5"><input type="checkbox" data-ap-selall ${allOn ? "checked" : ""} aria-label="Select all" class="size-4"/></th>${["Severity", "Finding", "CVSS", "EPSS", "Port", "Source", "Seen", "Status"].map(th).join("")}</tr></thead>
        <tbody>${list.map(rowTr).join("")}</tbody></table></div></div>` : `<div class="card">${emptyRow(none)}</div>`}
      <div class="text-[12px] text-muted px-1">Click a finding for its evidence and fix. EPSS: chance of attack in the next 30 days. KEV: attackers already use it.</div></div>`;
  }

  function tabCerts(h, d) {
    const certs = d.certificates || [];
    if (!certs.length) return `<div class="card anim">${emptyRow("No TLS certificate was read on this address.", "certificate")}</div>`;
    const shared = Object.fromEntries((d.related.certificate || []).map((g) => [g.serial, g]));
    return `<div class="grid lg:grid-cols-2 gap-4 anim">${certs.map((c) => { const g = shared[c.same];
      return `<section class="card overflow-hidden">
        <div class="px-4 py-3 border-b border-border flex items-start gap-3">
          <span class="size-9 rounded-lg grid place-items-center shrink-0 ${c.days != null && c.days < 7 ? "bg-crit/10 text-crit" : c.self_signed ? "bg-warn/10 text-warn" : "bg-accent/10 text-accent"}">${ph("certificate", "text-[18px]")}</span>
          <div class="min-w-0 flex-1"><div class="font-mono text-[13.5px] font-semibold truncate" title="${esc(c.cn)}">${esc(c.cn)}</div>
            <div class="text-[11.5px] text-muted mt-0.5">Port <span class="font-mono">${c.port}/${esc(c.transport || "tcp")}</span> · ${esc(c.service || "")} · ${c.source === "web" ? "read by the web probe" : "read by the TLS scan"}</div></div>
          <div class="text-right shrink-0">${gradePill(c.grade || "")}<div class="text-[12px] font-medium mt-1 ${daysCls(c.days)}">${esc(daysTxt(c.days))}</div></div></div>
        <div class="grid grid-cols-2 gap-x-4 gap-y-2.5 px-4 py-3 text-[12px]">
          ${fact("Issuer", esc(c.issuer), c.issuer)}${fact("Expires", esc(dform(c.expires)), dt(c.expires))}
          ${fact("Serial", `<a href="#certificates?serial=${enc(c.serial)}" class="font-mono hover:text-accent">${esc(shorten(c.serial, 26))}</a>`, c.serial)}${fact("Key · signature", esc(`${c.ksize} · ${c.sig}`))}
          ${fact("Protocols", (c.protocols || []).length ? c.protocols.map((p) => `<span class="${(c.weak_protocols || []).includes(p) ? "text-crit font-medium" : ""}">${esc(p)}</span>`).join(", ") : "—")}
          ${fact("Seen", `${esc(dform(c.first_seen))} → ${esc(rel(c.last_seen))}`)}
        </div>
        <div class="px-4 pb-3 flex flex-wrap items-center gap-1.5">
          ${c.self_signed ? `<span class="inline-flex rounded-full bg-warn/10 text-warn px-2 py-0.5 text-[11px] font-medium">Self-signed</span>` : ""}
          ${c.wild ? `<span class="inline-flex rounded-full bg-info/10 text-info px-2 py-0.5 text-[11px] font-medium">Wildcard</span>` : ""}
          ${c.weak ? `<span class="inline-flex rounded-full bg-crit/10 text-crit px-2 py-0.5 text-[11px] font-medium">Legacy protocol</span>` : ""}
          ${(c.sans || []).slice(0, 6).map((s) => chip(s, "font-mono")).join("")}${(c.sans || []).length > 6 ? `<span class="text-[11px] text-muted">+${c.sans.length - 6} names</span>` : ""}
          ${g ? `<button data-ap-tab="related" class="ml-auto inline-flex items-center gap-1 text-[12px] font-medium text-accent hover:underline">${ph("share-network", "text-[13px]")}Also on ${g.count} other host${g.count === 1 ? "" : "s"}</button>` : `<span class="ml-auto text-[11.5px] text-muted">Not seen on other hosts</span>`}
        </div></section>`; }).join("")}</div>`;
  }

  function tabWeb(h) {
    const web = h.web || [];
    if (!web.length) return `<div class="card anim">${emptyRow("No web service fingerprinted on this address. A full scan probes HTTP(S) on the open ports.", "globe-hemisphere-west")}</div>`;
    return `<div class="space-y-4 anim">${web.map((w) => { const mh = jparse(w.missing_headers, []) || []; const tech = jparse(w.tech, []) || []; const url = `${w.scheme || "http"}://${urlHost(h.ip)}:${w.port}`;
      const hdrs = jparse(w.headers, {}) || {};
      const present = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"].filter((k) => Object.keys(hdrs).some((x) => x.toLowerCase() === k));
      return `<section class="card p-4 flex flex-col md:flex-row gap-4">
        <div class="md:w-[260px] shrink-0">${w.screenshot ? shotThumb(h.ip, w, true) : `<div class="aspect-[16/10] rounded-lg border border-dashed border-border bg-surface2 grid place-items-center text-muted text-[11.5px] text-center px-3"><span>${ph("image", "text-[22px] block mx-auto mb-1")}No screenshot yet</span></div>`}</div>
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2"><a href="${esc(url)}" target="_blank" rel="noopener noreferrer" class="font-mono text-[13.5px] font-semibold hover:text-accent break-all">${esc(url)}</a>
            <span class="inline-flex rounded-md px-1.5 py-0.5 text-[11px] font-semibold tnum ${!w.status ? "bg-surface2 text-muted" : w.status < 300 ? "bg-good/10 text-good" : w.status < 400 ? "bg-info/10 text-info" : "bg-warn/10 text-warn"}">${w.status || "—"}</span>
            ${w.tls_grade ? gradePill(w.tls_grade) : ""}${w.login_form ? `<span class="inline-flex items-center gap-1 rounded-full bg-warn/10 text-warn px-2 py-0.5 text-[11px] font-medium">${ph("lock-key", "text-[12px]")}Login form</span>` : ""}</div>
          <div class="text-[13px] mt-1 ${w.title ? "text-fg" : "text-muted"}">${esc(w.title || "No page title")}</div>
          <div class="grid sm:grid-cols-3 gap-x-4 gap-y-2 mt-3">
            ${fact("Server", esc(w.server || "—"), w.server)}${fact("WAF · CDN", esc([w.waf, w.cdn && w.cdn !== w.waf ? w.cdn : ""].filter(Boolean).join(" · ") || "None detected"))}${fact("Seen", `${esc(dform(w.first_seen))} → ${esc(rel(w.last_seen))}`)}</div>
          ${tech.length ? `<div class="mt-3"><div class="text-[11px] text-muted mb-1">Technologies</div><div class="flex flex-wrap gap-1.5">${tech.slice(0, 16).map((x) => techChip(typeof x === "string" ? x : (x && x.name) || "")).join("")}</div></div>` : ""}
          <div class="mt-3"><div class="text-[11px] text-muted mb-1">Security headers</div><div class="flex flex-wrap gap-1.5">
            ${mh.map((x) => `<span class="inline-flex items-center gap-1 rounded-md bg-crit/8 border border-crit/25 text-crit px-1.5 py-0.5 text-[11px]">${ph("x", "text-[11px]")}${esc(x)}</span>`).join("")}
            ${present.map((x) => `<span class="inline-flex items-center gap-1 rounded-md bg-good/8 border border-good/25 text-good px-1.5 py-0.5 text-[11px]">${ph("check", "text-[11px]")}${esc(x)}</span>`).join("")}
            ${!mh.length && !present.length ? `<span class="text-[12px] text-muted">Not recorded</span>` : ""}</div></div>
          <div class="mt-3 flex flex-wrap items-center gap-3 text-[12px]">${evPill(w)}${w.snapshot_path ? `<a href="/api/easm/web/snapshot?ip=${enc(h.ip)}&port=${w.port}" target="_blank" rel="noopener" class="text-accent hover:underline inline-flex items-center gap-1">${ph("file-code", "text-[13px]")}HTML snapshot</a>` : ""}
            ${w.favicon_hash != null ? `<span class="text-muted font-mono" title="Favicon hash">favicon ${esc(String(w.favicon_hash))}</span>` : ""}</div>
        </div></section>`; }).join("")}</div>`;
  }

  /* ------------------------------------------------------------------ history (logbook) */
  const HKIND = {
    new_host: ["Discovered", "bg-accent/12 text-accent", "radar"], new_port: ["Port opened", "bg-warn/12 text-warn", "plug"], port_open: ["Port opened", "bg-warn/12 text-warn", "plug"],
    port_closed: ["Port closed", "bg-surface2 text-fg2", "plugs"], closed_port: ["Port closed", "bg-surface2 text-fg2", "plugs"],
    new_vuln: ["New finding", "bg-crit/12 text-crit", "warning"], vuln: ["New finding", "bg-crit/12 text-crit", "warning"], vuln_reopened: ["Finding back", "bg-crit/12 text-crit", "warning"],
    vuln_fixed: ["Fixed", "bg-good/12 text-good", "check-circle"], cert_change: ["Certificate changed", "bg-info/12 text-info", "certificate"],
    cert_expiring: ["Certificate expiry", "bg-serious/12 text-serious", "hourglass-medium"], web_new: ["Web service", "bg-info/12 text-info", "globe"],
    service_change: ["Service changed", "bg-info/12 text-info", "arrows-clockwise"], host_down: ["Offline", "bg-surface2 text-fg2", "cloud-slash"], host_back_up: ["Online", "bg-info/12 text-info", "cloud-check"],
    first_scan: ["First scan", "bg-accent/12 text-accent", "flag"], passive_vuln: ["Passive report", "bg-info/12 text-info", "binoculars"],
    scan: ["Scanned", "bg-surface2 text-fg2", "crosshair"],
  };
  const HFILTER = [["", "All"], ["change", "Change feed"], ["ports", "Ports"], ["findings", "Findings"], ["certs", "Certificates"], ["scans", "Scans"]];
  const hMatch = (e, f) => !f || (f === "change" ? e.source === "change" : f === "ports" ? /port|host|first_scan/.test(e.kind) : f === "findings" ? /vuln|first_scan/.test(e.kind) : f === "certs" ? /cert/.test(e.kind) : f === "scans" ? /scan/.test(e.kind) : true);
  const hKind = (e) => HKIND[e.kind === "new_vuln" && e.evidence === "passive" ? "passive_vuln" : e.kind === "first_scan" && e.source !== "scan" ? "new_host" : e.kind] || [String(e.kind || "change").replace(/_/g, " "), "bg-surface2 text-fg2", "dot"];
  const hAct = (e) => e.source === "change" && e.id ? `data-ap-event="C${e.id}"` : e.vuln ? `data-ap-vuln="${e.vuln}"` : /scan$/.test(e.kind) && e.scan_id ? `data-ap-go="#artifacts?scan=${e.scan_id}&host=${enc(cache.ip)}"` : e.port ? `data-ap-tab="${/cert/.test(e.kind) ? "certs" : e.kind === "web_new" ? "web" : "services"}"` : "";
  /* one event in the narrow Recent activity card: what happened and when, then the detail in full */
  function actRow(e) {
    const k = hKind(e), act = hAct(e), port = e.port && !String(e.detail || "").includes(String(e.port)) ? `:${e.port} ` : "";
    return `<button ${act} class="w-full text-left flex items-start gap-3 px-4 py-2 border-b border-border/50 last:border-0 hover:bg-surface2/60 transition-colors ${act ? "" : "cursor-default"}">
      ${ph(k[2], "text-[15px] text-muted shrink-0 mt-0.5")}
      <span class="min-w-0 flex-1"><span class="block text-[12.5px] font-medium">${esc(k[0])}</span><span class="text-[11.5px] text-muted leading-snug line-clamp-2" style="overflow-wrap:anywhere" title="${esc(e.detail || "")}">${esc(port + String(e.detail || "").replace(/^First scan: /, ""))}</span></span>
      <span class="text-[11.5px] text-muted shrink-0 mt-0.5" title="${esc(dt(e.at))}">${esc(dshort(e.at))}</span></button>`;
  }
  function histRow(e, compact) {
    const k = hKind(e), act = hAct(e);
    const showPort = e.port && !String(e.detail || "").includes(String(e.port));
    return `<button ${act} class="w-full text-left flex flex-wrap sm:flex-nowrap items-start gap-x-3 gap-y-1 px-4 py-2.5 ${compact ? "border-b border-border/50 last:border-0" : ""} hover:bg-surface2/60 transition-colors ${act ? "" : "cursor-default"}">
      <span class="text-[11.5px] text-muted tnum w-[64px] shrink-0 pt-0.5 whitespace-nowrap">${compact ? esc(dshort(e.at)) : esc(hhmm(e.at))}</span>
      <span class="shrink-0 sm:w-[132px]"><span class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10.5px] font-semibold leading-none mt-0.5 ${k[1]}">${ph(k[2], "text-[11px]")}${esc(k[0])}</span></span>
      <span class="min-w-0 flex-1 basis-full sm:basis-auto order-last sm:order-none text-[12.5px]"><span class="${compact ? "block truncate" : "break-words"}">${showPort ? `<span class="font-mono text-fg2">:${e.port}</span> ` : ""}${esc(e.detail || "")}</span>
        ${compact ? "" : `<span class="block text-[11px] text-muted mt-0.5">${e.source === "change" ? `Change feed${e.scan_id ? " · scan #" + e.scan_id : ""}${e.acknowledged ? " · acknowledged" : ""}` : e.source === "scan" ? esc(e.tool || "scan") : "From the stored record"}</span>`}</span>
      ${e.severity ? `<span class="shrink-0 mt-0.5 ml-auto sm:ml-0">${sevPill(e.severity)}</span>` : ""}</button>`;
  }
  function tabHistory(h, d) {
    const evs = (d.history || []).filter((e) => hMatch(e, ui.histF));
    const upcoming = evs.filter((e) => e.future).sort((a, b) => String(a.at).localeCompare(String(b.at)));
    const past = evs.filter((e) => !e.future);
    const days = []; past.forEach((e) => { const k = dayKey(e.at); const last = days[days.length - 1]; if (last && last.k === k) last.e.push(e); else days.push({ k, e: [e] }); });
    const cnt = (f) => (d.history || []).filter((e) => hMatch(e, f)).length;
    return `<div class="space-y-3 anim">
      <div class="card px-4 py-2.5 flex flex-wrap items-center gap-1.5">${HFILTER.map(([k, l]) => `<button data-ap-hf="${k}" class="h-7 px-3 rounded-full border text-[12px] inline-flex items-center gap-1.5 ${ui.histF === k ? "border-accent/50 bg-accent/10 text-accent" : "border-border bg-surface text-fg2 hover:border-borderStrong"}">${l}<span class="tnum text-[11px] opacity-70">${cnt(k)}</span></button>`).join("")}
        <span class="ml-auto text-[11.5px] text-muted">What was there at the first scan is one event. Everything after it is listed on its own.</span></div>
      ${upcoming.length ? card("Upcoming", `<div>${upcoming.map((e) => histRow(e, true)).join("")}</div>`, { icon: "calendar-dots", count: upcoming.length }) : ""}
      ${days.length ? `<div class="card overflow-hidden">${days.map((g) => `<div class="border-b border-border last:border-0">
          <div class="px-4 py-2 bg-surface2/60 text-[11.5px] font-semibold text-fg2 flex items-center gap-2">${ph("calendar-blank", "text-[13px] text-muted")}${esc(g.k)}<span class="text-muted font-normal tnum">${g.e.length} event${g.e.length === 1 ? "" : "s"}</span></div>
          <div>${g.e.map((e) => histRow(e, false)).join("")}</div></div>`).join("")}</div>`
        : `<div class="card">${emptyRow("Nothing recorded for this filter.", "clock")}</div>`}</div>`;
  }

  /* ------------------------------------------------------------------ related */
  function hostList(hosts, extra) {
    return hosts.length ? `<div>${hosts.map((x) => `<a href="${hostHref(x.ip)}" class="flex items-center gap-3 px-4 py-2 border-b border-border/50 last:border-0 hover:bg-surface2/60 transition-colors">
        <span class="font-mono text-[12.5px] w-[118px] shrink-0">${esc(x.ip)}</span>
        <span class="min-w-0 flex-1 text-[12px] text-muted truncate">${esc(x.hostname || "")}${extra ? extra(x) : ""}</span>
        ${x.open_ports != null ? `<span class="text-[11.5px] text-muted tnum shrink-0">${x.open_ports} port${x.open_ports === 1 ? "" : "s"}</span>` : ""}
        <span class="shrink-0">${riskPill(x.risk || 0)}</span></a>`).join("")}</div>` : emptyRow("No other host here.", "circle-dashed");
  }
  function tabRelated(h, d) {
    const r = d.related;
    const sub = (n, shown, href, label) => n > shown ? `<a href="${href}" class="text-accent text-[12px] font-medium hover:underline whitespace-nowrap">${esc(label)} ${fmt(n)}</a>` : (n ? `<a href="${href}" class="text-accent text-[12px] font-medium hover:underline">Open list</a>` : "");
    const certBlock = (r.certificate || []).length ? (r.certificate || []).map((g) => `<div class="border-b border-border last:border-0">
        <div class="px-4 py-2 bg-surface2/50 flex flex-wrap items-center gap-2 text-[12px]">${ph("certificate", "text-[13px] text-accent")}<span class="font-mono font-medium">${esc(g.cn || "")}</span><span class="text-muted">${esc(g.issuer || "")}</span>
          <a href="#certificates?serial=${enc(g.serial)}" class="ml-auto text-[11.5px] text-accent hover:underline">Open certificate</a><span class="tnum text-[11.5px] font-semibold">${g.count} host${g.count === 1 ? "" : "s"}</span></div>
        ${hostList(g.hosts, (x) => x.ports && x.ports.length ? ` <span class="font-mono">:${x.ports.join(", :")}</span>` : "")}</div>`).join("")
      : emptyRow("No certificate on this address is served by any other host.", "certificate");
    return `<div class="grid lg:grid-cols-2 gap-4 anim">
      ${card("Share a certificate", certBlock, { icon: "share-network", count: (r.certificate || []).reduce((a, g) => a + g.count, 0), right: `<span class="text-[11.5px] text-muted">same certificate on another host</span>` })}
      ${card(`Your assets in the same /24 <span class="font-mono text-muted font-normal">${esc(r.subnet.cidr || "")}</span>`, hostList(r.subnet.hosts), { icon: "tree-structure", count: r.subnet.count, right: r.subnet.cidr ? sub(r.subnet.count, r.subnet.hosts.length, `#qips?cidr=${enc(r.subnet.cidr)}`, "View all") : "" })}
      ${card(`Your assets in the same ASN <span class="font-mono text-muted font-normal">${esc(r.asn.asn || "")}</span>`, hostList(r.asn.hosts), { icon: "buildings", count: r.asn.count, right: r.asn.asn ? sub(r.asn.count, r.asn.hosts.length, `#qips?asn=${enc(r.asn.asn)}`, "View all") : "" })}
      ${card(`Same seed <span class="text-muted font-normal">${esc(r.seed.label || r.seed.value || "")}</span>`, hostList(r.seed.hosts), { icon: "plant", count: r.seed.count, right: r.seed.id ? sub(r.seed.count, r.seed.hosts.length, `#qips?target=${enc(r.seed.id)}`, "View all") : "" })}
    </div>`;
  }

  /* ------------------------------------------------------------------ commands */
  function tabCommands(h, d) {
    const cm = d.commands || { rows: [], total: 0, scans: [] };
    const q = ui.cmdQ.trim().toLowerCase();
    const rows = cm.rows.filter((r) => !q || [r.tool, r.command, r.phase].join(" ").toLowerCase().includes(q));
    const scans = Object.fromEntries((d.scans || []).map((s) => [s.id, s]));
    const groups = []; rows.forEach((r) => { const last = groups[groups.length - 1]; if (last && last.sid === r.scan_id) last.r.push(r); else groups.push({ sid: r.scan_id, r: [r] }); });
    const exitPill = (r) => r.timed_out ? `<span class="inline-flex rounded px-1.5 py-0.5 text-[11px] font-medium bg-warn/10 text-warn">timed out</span>` : r.cancelled ? `<span class="inline-flex rounded px-1.5 py-0.5 text-[11px] font-medium bg-surface2 text-muted">cancelled</span>`
      : `<span class="inline-flex rounded px-1.5 py-0.5 text-[11px] font-medium tnum ${r.exit_code === 0 ? "bg-good/10 text-good" : "bg-crit/10 text-crit"}">exit ${r.exit_code ?? "?"}</span>`;
    const dur = (ms) => (ms == null ? "" : ms < 1000 ? ms + " ms" : ms < 60000 ? (ms / 1000).toFixed(1) + " s" : Math.round(ms / 60000) + " min");
    if (!cm.total) return `<div class="card anim">${emptyRow("No recorded command targeted this address. Commands are kept when Settings → Scan artifacts is on.", "terminal-window")}</div>`;
    return `<div class="space-y-3 anim">
      <div class="card px-4 py-2.5 flex flex-wrap items-center gap-3">
        <div class="relative w-full sm:w-[320px]">${ph("magnifying-glass", "text-[14px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input data-ap-in="cmdQ" value="${esc(ui.cmdQ)}" placeholder="Filter tool, command, stage…" class="h-8 w-full pl-8 pr-3 rounded-lg border border-border bg-surface text-[12.5px] outline-none focus:border-accent"/></div>
        <span class="text-[12px] text-muted">${fmt(cm.total)} command${cm.total === 1 ? "" : "s"} ran against this address or a range that holds it${cm.total > cm.rows.length ? ` · newest ${fmt(cm.rows.length)} shown` : ""}</span>
        <a href="#artifacts" class="ml-auto text-accent text-[12px] font-medium hover:underline">Scan Artifacts</a></div>
      ${groups.map((g) => { const s = scans[g.sid] || {}; return `<section class="card overflow-hidden">
        <div class="px-4 py-2.5 border-b border-border flex flex-wrap items-center gap-2 text-[12.5px]">${ph("crosshair", "text-[14px] text-accent")}
          <span class="font-semibold">${g.sid != null ? `Scan #${esc(String(g.sid))}` : "Without a scan"}</span>${s.kind ? `<span class="text-muted capitalize">${esc(s.kind)}</span>` : ""}${s.status ? `<span class="text-muted">· ${esc(s.status)}</span>` : ""}
          <span class="text-muted">· ${esc(dt(s.started_at || (g.r[0] || {}).created_at))}</span><span class="text-muted tnum">· ${g.r.length} command${g.r.length === 1 ? "" : "s"}</span>
          ${g.sid != null ? `<a href="#artifacts?scan=${enc(g.sid)}&host=${enc(h.ip)}" class="ml-auto text-accent text-[12px] font-medium hover:underline inline-flex items-center gap-1">Open in Scan Artifacts${ph("arrow-square-out", "text-[12px]")}</a>` : ""}</div>
        <div>${g.r.map((r) => `<a href="${g.sid != null ? `#artifacts?scan=${enc(g.sid)}${r.scope === "host" ? `&host=${enc(h.ip)}&tool=${enc(r.tool || "")}` : ""}` : "#artifacts"}" class="flex items-start gap-3 px-4 py-2.5 border-b border-border/50 last:border-0 hover:bg-surface2/60 transition-colors">
            <span class="shrink-0 mt-0.5">${typeof engIcon === "function" ? engIcon(r.tool || "", "16px") : ph("terminal", "text-[15px]")}</span>
            <span class="min-w-0 flex-1"><span class="flex items-center gap-2 text-[12px]"><span class="font-semibold">${esc(r.tool || "command")}</span><span class="rounded px-1.5 py-px text-[10.5px] ${r.scope === "host" ? "bg-accent/10 text-accent" : "bg-surface2 text-muted"}" title="${r.scope === "host" ? "Ran against this address" : "Ran against " + esc(r.ip)}">${r.scope === "host" ? "this host" : esc(r.ip)}</span><span class="text-muted truncate">${esc(r.phase || "")}</span></span>
              <code class="block mt-1 font-mono text-[11.5px] text-fg2 bg-surface2 rounded-md px-2 py-1 break-all whitespace-pre-wrap">${esc(r.command || "")}</code></span>
            <span class="shrink-0 text-right"><span class="block">${exitPill(r)}</span><span class="block text-[11px] text-muted tnum mt-1">${esc(dur(r.duration_ms))}</span><span class="block text-[11px] text-muted mt-0.5">${esc(hhmm(r.created_at))}</span></span></a>`).join("")}</div></section>`; }).join("")
        || `<div class="card">${emptyRow("No command matches this filter.", "terminal-window")}</div>`}</div>`;
  }

  /* ------------------------------------------------------------------ the view */
  async function load(ip, force) {
    if (!force && cache.ip === ip && cache.h && Date.now() - cache.at < 30000) return;
    const [h, d, p] = await Promise.all([api("/host/" + enc(ip)), api("/host/" + enc(ip) + "/detail"), api("/host/" + enc(ip) + "?evidence=passive")]);
    h.passive = p.vulns || [];   // kept apart: only our own findings (h.vulns) are ever counted as open
    if (cache.ip !== ip) { ui.vSel.clear(); ui.svcQ = ""; ui.cmdQ = ""; ui.histF = ""; ui.vKind = "active"; ui.vSev = ""; ui.vStatus = "open"; ui.svcAll = false; }
    Object.assign(cache, { ip, h, d, at: Date.now() });
  }

  function emptyState(v, msg) {
    v.innerHTML = `<div class="card p-8 max-w-xl mx-auto mt-4 text-center anim">
      <span class="grid place-items-center size-11 rounded-2xl bg-accent/10 text-accent mx-auto mb-3">${ph("hard-drives", "text-[22px]")}</span>
      <div class="text-[15px] font-semibold">${esc(msg || "Open an asset")}</div>
      <p class="text-[12.5px] text-muted mt-1">Type an IP address that the scans have seen.</p>
      <form data-ap-go-form class="mt-4 flex gap-2 max-w-sm mx-auto"><input name="ip" placeholder="198.18.0.10" class="h-9 flex-1 rounded-lg border border-border bg-surface px-3 text-[13px] font-mono outline-none focus:border-accent"/><button class="btn btn-accent h-9 px-4">Open</button></form>
      <a href="#qips" class="inline-block mt-3 text-accent text-[12.5px] font-medium hover:underline">Browse IP addresses</a></div>`;
    const f = v.querySelector("[data-ap-go-form]"); if (f) f.onsubmit = (e) => { e.preventDefault(); const x = f.ip.value.trim(); if (x) location.hash = hostHref(x); };
  }

  async function hostView(v) {
    const q = state.routeQuery || {};
    const ip = String(q.ip || "").trim();
    if (!ip) return emptyState(v);
    try { await load(ip, q.refresh === "1"); }
    catch (e) { if (viewStale(v)) return; return emptyState(v, /unknown host|404|not found/i.test(e.message) ? `${ip} is not in the inventory` : e.message); }
    if (viewStale(v)) return;
    paint(v);
  }

  // finding counts follow the cached rows, which a status change here or in the finding drawer edits in place
  function recount() {
    const { h, d } = cache; if (!h || !d) return;
    const open = (h.vulns || []).filter(isOpenV);
    Object.assign(d.counts, { vulns: (h.vulns || []).length, vulns_open: open.length, kev: open.filter((x) => x.kev).length,
      by_severity: Object.fromEntries(Object.keys(SEV_RANK).map((s) => [s, open.filter((x) => x.severity === s).length])) });
  }
  function paint(v) {
    recount();
    const { h, d } = cache;
    const tab = TABS.some((t) => t[0] === (state.routeQuery || {}).tab) ? state.routeQuery.tab : "overview";
    v.innerHTML = `<div class="space-y-4 assetpage-v" data-ap-root>
      <nav class="flex items-center gap-1.5 text-[12.5px] text-muted" aria-label="Breadcrumb"><a href="#qips" class="hover:text-accent">IP Addresses</a>${ph("caret-right", "text-[11px]")}<span class="font-mono text-fg">${esc(h.ip)}</span>
        <button data-ap="refresh" class="ml-auto inline-flex items-center gap-1 hover:text-accent" title="Reload this asset">${ph("arrows-clockwise", "text-[13px]")}Refresh</button></nav>
      ${header(h, d)}
      ${tabBar(d, tab)}
      <div data-ap-body>${body(tab)}</div></div>`;
    wire(v);
    // on a narrow screen the tab strip scrolls: bring the open tab into view
    const strip = v.querySelector("[role=tablist]"), on = strip && strip.querySelector(".asset-tab.active");
    if (strip && on && strip.scrollWidth > strip.clientWidth) strip.scrollLeft = Math.max(0, on.offsetLeft - 24);
  }
  function body(tab) {
    const { h, d } = cache;
    return ({ overview: tabOverview, services: tabServices, vulns: tabVulns, certs: tabCerts, web: tabWeb, history: tabHistory, related: tabRelated, commands: tabCommands }[tab] || tabOverview)(h, d);
  }
  function setTab(v, tab) {
    state.routeQuery = { ...(state.routeQuery || {}), tab };
    if (tab === "overview") delete state.routeQuery.tab;
    history.replaceState(null, "", hostHref(cache.ip, tab));
    const root = v.querySelector("[data-ap-root]"); if (!root) return;
    root.querySelectorAll("[role=tab]").forEach((a) => { const on = a.dataset.apTab === tab; a.classList.toggle("active", on); a.setAttribute("aria-selected", on); });
    repaintBody(v);
    const bar = root.querySelector("[role=tablist]"); if (bar && bar.getBoundingClientRect().top < 0) bar.scrollIntoView({ block: "start" });
  }
  function repaintBody(v) {
    const b = v.querySelector("[data-ap-body]"); if (!b) return;
    const tab = (state.routeQuery || {}).tab || "overview";
    b.innerHTML = body(tab);
  }

  function wire(v) {
    const { h } = cache;
    // one delegated handler per render (render() clears #view's handlers on every route change)
    v.onclick = async (e) => {
      const t = e.target;
      const tabA = t.closest("[data-ap-tab]");
      if (tabA) { e.preventDefault(); if (tabA.dataset.apTab === "vulns") Object.assign(ui, { vKind: "active", vSev: "", vStatus: "open" }); setTab(v, tabA.dataset.apTab); return; }
      const go = t.closest("[data-ap-go]"); if (go) { location.hash = go.dataset.apGo; return; }
      const vb = t.closest("[data-ap-vuln]"); if (vb) { const x = findVuln(vb.dataset.apVuln); if (x) openVuln(x); return; }
      const ev = t.closest("[data-ap-event]"); if (ev) { openEvent(ev.dataset.apEvent); return; }
      const sev = t.closest("[data-ap-sev]"); if (sev) {
        const s = sev.dataset.apSev, inTab = sev.closest("[data-ap-body]") && (state.routeQuery || {}).tab === "vulns";
        if (inTab) { ui.vSev = ui.vSev === s ? "" : s; repaintBody(v); }
        else { ui.vSev = s; ui.vStatus = "open"; ui.vKind = "active"; setTab(v, "vulns"); }   // header and overview count active findings
        return; }
      const vk = t.closest("[data-ap-vkind]"); if (vk) { ui.vKind = vk.dataset.apVkind; if ((state.routeQuery || {}).tab === "vulns") { ui.vSev = ""; repaintBody(v); } else { ui.vSev = ""; ui.vStatus = "open"; setTab(v, "vulns"); } return; }
      const it = t.closest("[data-ap-item]"); if (it) { const [p, i] = it.dataset.apItem.split("|"); openPort(v, +p, i != null ? topRisks(h, cache.d)[+i] : null); return; }
      if (t.closest("[data-ap-allports]")) { ui.svcAll = true; setTab(v, "services"); return; }
      const vst = t.closest("[data-ap-vst]"); if (vst) { ui.vStatus = vst.dataset.apVst; repaintBody(v); return; }
      const hf = t.closest("[data-ap-hf]"); if (hf) { ui.histF = hf.dataset.apHf; repaintBody(v); return; }
      if (t.closest("[data-ap-bulkclear]")) { ui.vSel.clear(); repaintBody(v); return; }
      const bst = t.closest("[data-ap-bulkst]"); if (bst) { await bulkStatus(v, bst.dataset.apBulkst); return; }
      if (t.matches("[data-ap-sel],[data-ap-selall],[data-ap-st]") || t.closest("select,[data-ap-stcell],.ui-sel-btn")) return;   // handled by onchange
      const row = t.closest("[data-ap-vrow]"); if (row) { const x = findVuln(row.dataset.apVrow); if (x) openVuln(x); return; }
      const sc = t.closest("[data-ap-scan]"); if (sc) { closePops(v); await kick(sc.dataset.apScan); return; }
      const a = t.closest("[data-ap]"); if (!a) { if (!t.closest("[data-ap-pop]")) closePops(v); return; }
      const act = a.dataset.ap;
      if (act === "scanmenu") { e.stopPropagation(); v.querySelector('[data-ap-pop="scan"]').classList.toggle("hidden"); return; }
      closePops(v);
      if (act === "watch") return toggleWatch(v, a);
      if (act === "tag") return runWorkflow("Tag Object", h.ip);
      if (act === "owner") return runWorkflow("Set owner & LOB", h.ip);
      if (act === "refresh") { cache.at = 0; return render(); }
      if (act === "copy") { try { await navigator.clipboard.writeText(location.href); toast("Link copied"); } catch { toast("Copy this address from the browser bar: " + location.href); } }
    };
    v.onchange = async (e) => {
      const t = e.target;
      if (t.matches("[data-ap-chk]")) { ui[t.dataset.apChk] = t.checked; repaintBody(v); return; }
      if (t.matches("[data-ap-sel]")) { const id = +t.dataset.apSel; t.checked ? ui.vSel.add(id) : ui.vSel.delete(id); repaintBody(v); return; }
      if (t.matches("[data-ap-selall]")) { const ids = [...v.querySelectorAll("tr:not([hidden]) [data-ap-sel]")].map((x) => +x.dataset.apSel); ids.forEach((id) => (t.checked ? ui.vSel.add(id) : ui.vSel.delete(id))); repaintBody(v); return; }
      if (t.matches("[data-ap-st]")) { await setStatus(v, [+t.dataset.apSt], t.value, ""); return; }
    };
    v.oninput = (e) => {
      const t = e.target; if (!t.matches("[data-ap-in]")) return;
      ui[t.dataset.apIn] = t.value;
      clearTimeout(wire._tm); wire._tm = setTimeout(() => { const pos = t.selectionStart; repaintBody(v); const n = v.querySelector(`[data-ap-in="${t.dataset.apIn}"]`); if (n) { n.focus(); try { n.setSelectionRange(pos, pos); } catch { /* not a text input */ } } }, 160);
    };
  }
  const closePops = (v) => v.querySelectorAll("[data-ap-pop]").forEach((p) => p.classList.add("hidden"));

  async function setStatus(v, ids, status, remark) {
    try {
      for (const id of ids) await api(`/vulns/${id}`, { method: "PUT", body: { status, ...(remark ? { remark } : {}) } });
      [...(cache.h.vulns || []), ...(cache.h.passive || [])].forEach((x) => { if (ids.includes(x.id)) x.status = status; });
      toast(ids.length > 1 ? `${ids.length} findings set to ${ST_LABEL[status].toLowerCase()}` : `Finding set to ${ST_LABEL[status].toLowerCase()}`);
      ui.vSel.clear();
      paint(v);
    } catch (e) { toast(e.message, true); paint(v); }
  }
  async function bulkStatus(v, status) {
    const ids = [...ui.vSel]; if (!ids.length) return;
    const remark = (v.querySelector("[data-ap-remark]") || {}).value || "";
    await setStatus(v, ids, status, remark.trim());
  }
  async function toggleWatch(v, b) {
    b.disabled = true;
    try { const r = await api(`/hosts/${enc(cache.ip)}/watch`, { method: "PUT", body: { watched: !cache.h.watched } }); cache.h.watched = r.watched ? 1 : 0; toast(cache.h.watched ? "Added to watchlist" : "Removed from watchlist"); paint(v); }
    catch (e) { toast(e.message, true); b.disabled = false; }
  }
  async function kick(mode) {
    const label = { full: "Full scan", nessus: "Nessus deep scan", openvas: "OpenVAS deep scan" }[mode] || "Scan";
    try {
      const r = await api("/scan", { method: "POST", body: { mode, ips: [cache.ip] } });
      if (r.ok) { toast(`${label} started for ${cache.ip}`); setTimeout(() => { location.hash = "#dashboard"; }, 200); }
      else toast(r.message || "Scan not started", true);
    } catch (e) { toast(e.message, true); }
  }

  /* ------------------------------------------------------------------ registration */
  VIEWS.host = hostView;
  if (typeof NAV_PARENT === "object") NAV_PARENT.host = "qips";   // the rail keeps IP Addresses lit on an asset page
  if (typeof FOLDED === "object") FOLDED.host = ["Asset details", "Services, findings, certificates, history and related assets of one address."];
  // Every asset link (data-host, command palette, drawers, event / finding drawers) now opens the routed page. The
  // previous full-screen overlay stays reachable as openHostOverlay for anything that still wants it.
  if (typeof openHost === "function") {
    window.openHostOverlay = openHost;
    // eslint-disable-next-line no-global-assign
    openHost = function (ip, tab) {
      document.querySelectorAll(".easm-drawer,.evdrawer,.assetpage").forEach((e) => e.remove());
      const next = hostHref(ip, tab);
      if (location.hash === next) { cache.at = 0; render(); } else location.hash = next;
    };
  }
  window.APAGE = { href: hostHref, open: (ip, tab) => openHost(ip, tab) };
})();
