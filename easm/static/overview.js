/* overview.js — the Overview (landing page): six compact boxes on one screen, after Rapid7 Surface Command —
   Your Attack Surface, What changed, Priority Actions, External Attack Surface, Top observations and By seed. Charts and deeper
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
  const num = (x) => (x == null ? "—" : fmt(x));           // null = not known (the call failed), never shown as 0
  const failed = (what) => `<div class="px-5 py-8 text-center text-[13px] text-fg2">Could not load ${what}. Reload the page to try again.</div>`;
  const icon = (i, cls) => `<span style="color:${ORANGE}">${ph(i, cls || "text-[22px]")}</span>`;
  const qsv = (o) => Object.entries(o).filter(([, v]) => v !== "" && v != null).map(([k, v]) => `${k}=${encodeURIComponent(v).replace(/%7C/gi, "|")}`).join("&");
  const href = (route, o) => { const q = qsv(o || {}); return `#${route}${q ? "?" + q : ""}`; };

  /* ---------------------------------------------------------------- small pieces */
  const statLink = (n, label, short, go, cap) => `<a href="${go}" class="ov-stat text-center sm:text-right group shrink-0 min-w-0">
      <div class="text-[22px] leading-none font-semibold tnum text-fg">${num(n)}</div>
      <div class="text-[12.5px] text-fg2 mt-1.5 inline-flex items-center group-hover:text-accent transition-colors whitespace-nowrap"><span class="sm:hidden">${short}</span><span class="hidden sm:inline">${label}</span><span class="ml-1">›</span></div>
      ${cap ? `<div class="hidden sm:block text-[11.5px] text-muted mt-0.5">${cap}</div>` : ""}</a>`;
  /* the Vulnerabilities page filtered to the open findings of one kind (active = confirmed by our scan | passive) */
  const OPEN = "open|in-progress";
  const vulns = (evidence, o) => href("vulns", Object.assign({}, o, { evidence, status: OPEN }));
  const CONF_TIP = "Confirmed: our own scan measured it on the asset";
  const PASS_TIP = "Passive: databases such as Shodan InternetDB report it for the address; our scan has not confirmed it";
  /* one box holding a row of numbers: { icon, n, label, go } */
  const strip = (title, link, cells, cols) => `<section class="r7card overflow-hidden">
      <div class="px-4 h-11 flex items-center justify-between border-b border-border/70"><h2 class="text-[14px] font-semibold text-fg">${title}</h2>${link}</div>
      <div class="grid grid-cols-2 ${cols} gap-px bg-border/60">${cells.map((c) => `<a href="${c.go}" class="block group bg-surface hover:bg-surface2/50 transition-colors px-4 py-3 min-w-0">
        <span class="flex items-center gap-2">${c.n ? icon(c.icon, "text-[17px]") : `<span class="text-muted">${ph(c.icon, "text-[17px]")}</span>`}<span class="text-[21px] leading-none font-semibold tnum text-fg">${num(c.n)}</span></span>
        <span class="block text-[12.5px] text-fg2 mt-1.5 truncate group-hover:text-accent" title="${esc(c.label)}">${c.label}</span></a>`).join("")}</div></section>`;
  const more = (go, label) => `<a href="${go}" class="text-[12.5px] font-medium text-accent hover:underline">${label}</a>`;

  /* ---------------------------------------------------------------- Priority Actions: what needs a look, confirmed or
     not, in words; beside it the two kinds of finding by severity. Confirmed and passive are never added up. */
  const CONF_TAG = `<span class="shrink-0 rounded px-1.5 py-0.5 text-[11px] leading-4 font-medium bg-crit/10 text-crit whitespace-nowrap" title="${CONF_TIP}">Confirmed</span>`;
  const PASS_TAG = `<span class="shrink-0 rounded px-1.5 text-[11px] leading-[18px] font-medium border border-dashed border-borderStrong text-fg whitespace-nowrap" title="${PASS_TIP}">Passive · not confirmed yet</span>`;
  const isCve = (x) => /^CVE-/i.test(x || "");
  const onHost = (x) => `on ${x.hostname || x.ip}${x.port ? ":" + x.port : ""}`;
  /* one finding: its id, name and asset; several: the worst ones and where they are */
  function nameThem(rows, n) {
    const id = (x) => (isCve(x.vuln_id) ? x.vuln_id.toUpperCase() : x.name || x.vuln_id);
    if (n === 1 && rows[0]) { const x = rows[0], nm = x.name && !x.name.toUpperCase().includes(String(x.vuln_id).toUpperCase()) && isCve(x.vuln_id) ? ` ${x.name}` : "";
      return `${id(x)} ${onHost(x)}${nm ? " ·" + nm : ""}`; }
    const top = rows.slice(0, 2);
    return top.map((x) => `${id(x)} ${onHost(x)}`).join(", ") + (n > top.length && top.length ? `, and ${fmt(n - top.length)} more` : "");
  }
  function priorityItems(ov, ins, F) {
    const A = (ins && ins.attention) || {}, C = (ins && ins.certs) || {}, out = [], zero = [];
    const sides = ["active", "passive"];
    const vuln = (key, one, many, none, ic, params, note) => {
      let any = false;
      sides.forEach((k) => { const n = n0((F[k] || {})[key]); if (!n) return; any = true;
        if (both(k) && key === "critical") return;
        const rows = (A[k] || {})[key] || [], extra = note ? note(k, n) : "";
        out.push({ icon: ic, n, text: both(k) ? `critical ${n === 1 ? "vulnerability" : "vulnerabilities"}, known-exploited` : n === 1 ? one : many, tag: k === "active" ? CONF_TAG : PASS_TAG, tone: "text-crit", detail: [extra, nameThem(rows, n)].filter(Boolean).join(" · "), go: vulns(k, params) }); });
      if (!any) zero.push(none);
    };
    // the same findings are often both: one row says so, instead of two rows that read like two problems
    const both = (k) => { const n = n0((F[k] || {}).kev); return n > 0 && n === n0((F[k] || {}).critical) && n === n0((A[k] || {}).critical_kev); };
    vuln("kev", "known-exploited vulnerability", "known-exploited vulnerabilities", "known-exploited vulnerabilities", "shield-warning", { kev: 1 });
    vuln("critical", "critical vulnerability", "critical vulnerabilities", "critical vulnerabilities", "warning-octagon", { severity: "critical" },
      (k, n) => { const x = n0((A[k] || {}).critical_kev); return !x ? "" : n === 1 ? "also known-exploited" : x === n ? "all known-exploited" : `${fmt(x)} also known-exploited`; });
    const risky = n0(ov.risky_ports);
    if (risky) out.push({ icon: "plugs-connected", n: risky, text: risky === 1 ? "high-risk service" : "high-risk services", tone: "text-serious", detail: "Open to the internet and rated high risk: close or restrict them", go: href("qservices", { risky: 1 }) });
    else zero.push("high-risk services");
    if (ins) {
      const exp = n0(C.expired), soon = n0(C.soon), cert = (n) => (n === 1 ? "certificate" : "certificates");
      if (exp) out.push({ icon: "certificate", n: exp, text: `expired ${cert(exp)}`, tone: "text-serious", detail: "Browsers and clients reject these", go: href("certificates", { bucket: "expired" }) });
      if (soon) out.push({ icon: "certificate", n: soon, text: `${cert(soon)} expiring within 30 days`, tone: "text-warn", detail: "Renew before the end date", go: href("certificates", { bucket: "soon" }) });
      if (!exp) zero.push(soon ? "expired certificates" : "certificates expiring");
    }
    return { out, zero };
  }
  /* Confirmed and Passive by severity: a small table, every number a link */
  function severityTable(F) {
    const num = (k, key, go) => { const n = n0(F[k][key]); return `<td style="padding:5px 0;text-align:right"><a href="${go}" class="tnum text-[14px] ${n ? "font-semibold text-fg" : "text-muted"} hover:text-accent hover:underline">${fmt(n)}</a></td>`; };
    const row = (k, label, tip) => `<tr class="border-t border-border/60 hover:bg-transparent"><th scope="row" style="background:none;padding:5px 0"><a href="${vulns(k)}" class="text-[12.5px] font-medium text-fg hover:text-accent" title="${tip}">${label}</a></th>
        ${num(k, "total", vulns(k))}${Object.keys(SEV).map((s) => num(k, s, vulns(k, { severity: s }))).join("")}</tr>`;
    const head = (l, tone) => `<th scope="col" style="background:none;padding:0 0 5px;text-align:right"><span class="text-[11.5px] font-medium ${tone || "text-fg2"}">${l}</span></th>`;
    return `<div class="px-4 py-2.5 min-w-0 border-t lg:border-t-0 lg:border-l border-border/60">
      <table class="w-full" style="table-layout:fixed" data-tu-nobar data-native-filters="1"><colgroup><col style="width:18%"/></colgroup><thead><tr><th style="background:none;padding:0"><span class="sr-only">Kind</span></th>${head("All")}${Object.keys(SEV).map((s) => head(SEV[s][0], SEV[s][1])).join("")}</tr></thead>
        <tbody>${row("active", "Confirmed", CONF_TIP)}${row("passive", "Passive", PASS_TIP)}</tbody></table>
      <p class="text-[11.5px] leading-4 text-fg2 mt-1.5">Passive: reported by databases, not checked by our scan yet.</p></div>`;
  }
  function priorityBox(ov, ins, F, V) {
    const known = F || { active: { kev: n0(V.kev), critical: n0(V.critical) }, passive: {} };
    const { out, zero } = priorityItems(ov, ins, known);
    const shown = out.slice(0, 4), rest = out.slice(4);
    const TINT = { "text-crit": "bg-crit/10", "text-serious": "bg-serious/10", "text-warn": "bg-warn/10" };
    /* one action: icon, the number in a column of its own, what it is, then where it is on a second line */
    const line = (x) => `<a href="${x.go}" class="group flex items-center gap-3 px-4 py-2 hover:bg-surface2/50 transition-colors min-w-0">
        <span class="size-8 rounded-lg grid place-items-center shrink-0 ${TINT[x.tone] || "bg-surface2"} ${x.tone}">${ph(x.icon, "text-[17px]")}</span>
        <span class="min-w-[38px] text-right shrink-0 text-[19px] leading-6 font-semibold tnum ${x.tone}">${fmt(x.n)}</span>
        <span class="min-w-0 flex-1"><span class="flex flex-wrap sm:flex-nowrap items-center gap-x-2 min-w-0"><span class="truncate text-[13.5px] leading-5 font-semibold text-fg group-hover:text-accent">${x.text}</span>${x.tag || ""}</span>
          ${x.detail ? `<span class="block truncate text-[12px] leading-4 text-fg2 mt-0.5" title="${esc(x.detail)}">${esc(x.detail)}</span>` : ""}</span>
        ${ph("caret-right", "text-[13px] text-muted group-hover:text-accent shrink-0")}</a>`;
    const calm = `<div class="px-4 py-5 flex items-center gap-2.5 text-[13px] text-fg">${ph("seal-check", "text-[20px] text-good")}Nothing needs action right now.</div>`;
    const foot = [rest.length ? `<span>Also: ${rest.map((x) => `<a href="${x.go}" class="font-medium text-fg hover:text-accent hover:underline"><span class="tnum">${fmt(x.n)}</span> ${x.text}</a>`).join(", ")}</span>` : "",
      zero.length ? `<span class="text-muted">${ins ? "Nothing found" : "Nothing confirmed"}: ${zero.join(", ")}</span>` : "",
      !ins ? `<span class="text-serious">Could not load passive findings and certificates. Reload the page to try again.</span>` : ""].filter(Boolean);
    return `<section class="r7card overflow-hidden" id="ov-priority">
      <div class="px-4 h-11 flex items-center justify-between border-b border-border/70"><h2 class="text-[14px] font-semibold text-fg">Priority Actions</h2>${more("#dashboards", "View dashboards")}</div>
      <div class="grid ${F ? "lg:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]" : ""}"><div class="min-w-0 divide-y divide-border/50">${shown.length ? shown.map(line).join("") : ins ? calm : ""}</div>${F ? severityTable(F) : ""}</div>
      ${foot.length ? `<div class="px-4 py-1.5 border-t border-border/60 text-[12px] leading-4 flex flex-wrap gap-x-4 gap-y-1">${foot.join("")}</div>` : ""}</section>`;
  }

  /* ---------------------------------------------------------------- sections */
  function hero(ov, inv) {
    const tot = Math.max(1, inv.hosts || 1);
    const pctOn = inv.hosts && inv.on_prem != null ? (inv.cloud === 0 ? 100 : Math.max(3, Math.min(97, Math.round((inv.on_prem / tot) * 100)))) : 50;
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
              <a href="#qips" class="inline-flex items-center gap-2 hover:text-accent" title="Live hosts outside the cloud providers' address space">${ph("building", "text-[18px] font-normal text-fg2")}${num(inv.on_prem)}</a>
              <span class="inline-flex items-center gap-2" title="Live hosts whose network owner is a cloud or hosting provider">${ph("cloud", "text-[18px] font-normal text-fg2")}${num(inv.cloud)}</span></div>
            <div class="mt-2 h-[8px] rounded-full overflow-hidden flex gap-[2px]" style="background:#ece7e1">
              <div class="h-full rounded-l-full" style="width:${pctOn}%;background:#f04e23"></div>
              ${pctOn < 100 ? `<div class="h-full rounded-r-full" style="width:${100 - pctOn}%;background:#8c3a1b"></div>` : ""}</div>
            <div class="mt-1.5 flex justify-between text-[12.5px] text-fg2"><span>On-Premises Assets</span><span>Cloud Assets</span></div></div>
          <div class="ov-stats grid grid-cols-3 gap-x-3 sm:gap-x-8 gap-y-4 w-full sm:w-auto">
            ${statLink(inv.hosts, "Total Assets", "Assets", "#qips", "measured by scans")}
            ${statLink(inv.identities, "Total Identities", "Identities", "#identities", "claimed, not verified")}
            ${statLink(inv.privileged_identities, "Privileged Identities", "Privileged", "#identities", "admin-style mailboxes")}
          </div></div>
      </div></div>`;
  }

  /* ---------------------------------------------------------------- What changed: the new ports and vulnerabilities of
     the last 7 days by name. What a host's first scan finds is not new. Confirmed and passive are never added up. */
  function changedBox(W, since) {
    const head = (right) => `<div class="px-4 min-h-11 py-2 flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border/70"><h2 class="text-[14px] font-semibold text-fg">What changed</h2>${right}</div>`;
    const wrap = (right, body) => `<section class="r7card overflow-hidden" id="ov-changed">${head(right)}${body}</section>`;
    if (!W) return wrap("", failed("what changed"));
    const ls = since && since.last_scan;
    if (!ls) return wrap("", `<div class="px-4 py-4 text-[13px] text-fg2">No scan has finished yet. <a href="#dashboard" class="text-accent font-medium hover:underline">Run one from the Scan Console</a></div>`);
    const F = W.findings || {}, P = W.findings_passive || {};
    const tiles = [
      ["plugs-connected", (W.new_services || {}).n, "New open ports", (W.new_services || {}).href, "warn"],
      ["bug-beetle", F.total, "New vulnerabilities", F.href, "crit", CONF_TIP],
      ["binoculars", P.total, "New passive findings", P.href, "", PASS_TIP],
      ["monitor", (W.new_hosts || {}).n, "New hosts", (W.new_hosts || {}).href, "info"],
      ["check-circle", n0((W.fixed_findings || {}).n), "Vulnerabilities fixed", (W.fixed_findings || {}).href, "good"],
      ["plugs", (W.closed_ports || {}).n, "Ports closed", (W.closed_ports || {}).href, "good"],
    ];
    const TONE = { warn: ["bg-warn/10", "text-warn"], crit: ["bg-crit/10", "text-crit"], info: ["bg-info/10", "text-info"], good: ["bg-good/10", "text-good"], "": ["bg-surface", "text-fg"] };
    const tile = ([ic, n, label, go, tone, tip]) => { n = n0(n); const [bg, fg] = n ? TONE[tone] : ["bg-surface", "text-muted"];
      return `<a href="${esc(go)}" class="group block min-w-0 bg-surface"${tip ? ` title="${esc(tip)}"` : ""}><span class="block h-full px-4 py-2.5 ${bg}"><span class="flex items-center gap-2 ${fg}">${ph(ic, "text-[17px]")}<span class="text-[20px] leading-6 font-semibold tnum">${n && !/fixed|closed/.test(label) ? "+" : ""}${fmt(n)}</span></span>
        <span class="block text-[12.5px] leading-4 mt-0.5 truncate text-fg2 group-hover:text-accent">${label}</span></span></a>`; };
    const row = (go, lead, title, sub, at) => `<a href="${esc(go)}" class="group flex items-center gap-2.5 px-4 py-1.5 hover:bg-surface2/50 transition-colors min-w-0">${lead}
        <span class="min-w-0 flex-1"><span class="block truncate text-[13px] leading-5 font-medium text-fg group-hover:text-accent" title="${esc(title)}">${esc(title)}</span><span class="block truncate text-[12px] leading-4 text-fg2" title="${esc(sub)}">${esc(sub)}</span></span>
        <span class="shrink-0 text-[11.5px] text-muted whitespace-nowrap">${at ? rel(at) : ""}</span></a>`;
    const asset = (ip, tab) => href("host", { ip, tab });
    const portRow = (x) => { const svc = x.service && x.service !== "unknown" ? x.service : "service not identified";
      return row(asset(x.ip, "services"), `<span class="shrink-0 min-w-[52px] text-center rounded bg-warn/10 text-warn font-mono text-[12.5px] leading-6 font-semibold px-1.5">${x.port}</span>`,
        `${x.hostname || x.ip}`, `${x.hostname ? x.ip + " · " : ""}${svc}${x.state && x.state !== "open" ? " · closed again" : n0(x.risk) >= 80 ? " · high risk" : ""}`, x.at); };
    const vulnRow = (x) => { const s = SEV[x.severity] || SEV.info;
      const nm = isCve(x.vuln_id) && x.name && !x.name.toUpperCase().includes(x.vuln_id.toUpperCase()) ? `${x.vuln_id} ${x.name}` : x.name || x.vuln_id;
      return row(vulns(x.evidence, { ip: x.ip, new: 1, first_days: W.days }), `<span class="shrink-0 w-[58px] inline-flex items-center gap-1.5 text-[12px] font-medium ${s[1]}"><span class="size-2 rounded-full ${s[2]}"></span>${s[0]}</span>`,
        nm, `${x.evidence === "passive" ? "Passive, not confirmed · " : "Confirmed · "}${n0(x.kev) ? "known-exploited · " : ""}${onHost(x)}`, x.at); };
    const col = (title, rows, none, total, go, cls) => `<div class="min-w-0 ${cls}"><div class="px-4 pt-2 pb-1 flex items-center justify-between text-[12px] font-medium text-fg2"><span>${title}</span>${total > rows.length ? `<a href="${esc(go)}" class="text-accent hover:underline">See all ${fmt(total)}</a>` : ""}</div>
        ${rows.length ? `<div class="pb-1.5">${rows.join("")}</div>` : `<div class="px-4 pb-3 flex items-center gap-2 text-[12.5px] text-muted">${ph("check-circle", "text-[15px] text-good")}${none}</div>`}</div>`;
    const pr = (W.ports || []).map(portRow), vr = (W.vulns || []).map(vulnRow), days = `in the last ${W.days} days`;
    const passiveOnly = !n0(F.total) && n0(P.total);
    const right = `<span class="text-[12.5px] text-fg2" title="What a host's first scan finds is not counted as new">Last ${W.days} days</span>
      <a href="#scanrun?scan=${n0(ls.id)}" class="text-[12.5px] text-muted hover:text-accent truncate max-w-[320px]">Latest scan: ${ls.target_label ? esc(ls.target_label) + ", " : ""}${ls.finished_at ? rel(ls.finished_at) : "—"}</a>
      <a href="${esc(W.all)}" class="ml-auto text-[12.5px] font-medium text-accent hover:underline">All changes</a>`;
    return wrap(right, `<div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-px bg-border/60">${tiles.map(tile).join("")}</div>
      <div class="grid lg:grid-cols-2 border-t border-border/60">${col("New open ports", pr, `No new port opened ${days}`, n0((W.new_services || {}).n), (W.new_services || {}).href, "")}
        ${col("New vulnerabilities", vr, `No new vulnerability ${days}`, passiveOnly ? n0(P.total) : n0(F.total), passiveOnly ? P.href : F.href, "border-t lg:border-t-0 lg:border-l border-border/60")}</div>`);
  }

  function insightsPanel(all) {
    const ok = !!all; all = all || [];
    const list = all.slice(0, 6);
    const groups = ["critical", "high", "medium", "low", "info"].map((s) => [s, all.filter((r) => r.severity === s)]).filter(([, r]) => r.length);
    const counts = groups.map(([s, r]) => `<span class="inline-flex items-center gap-1.5"><span class="size-2 rounded-full ${SEV[s][2]}"></span><span class="tnum font-medium text-fg">${r.length}</span><span class="text-muted">${SEV[s][0].toLowerCase()}</span></span>`).join("");
    const row = (r) => { const S = SEV[r.severity] || SEV.info;
      return `<a href="${esc(r.href)}" class="ov-ins group flex items-center gap-3 px-5 py-2.5 hover:bg-surface2/60 transition-colors">
        <span class="w-1 self-stretch rounded-full ${S[2]} shrink-0"></span>
        <span class="min-w-0 flex-1"><span class="block text-[13px] font-medium text-fg group-hover:text-accent truncate">${esc(r.title)}</span><span class="block text-[11.5px] text-muted truncate">${esc(r.detail)}</span></span>
        <span class="text-right shrink-0"><span class="block text-[14px] font-semibold tnum text-fg">${plural(r.assets, "host")}</span><span class="block text-[11.5px] text-muted tnum">${plural(r.count, r.noun)}</span></span>
        ${ph("caret-right", "text-[13px] text-muted group-hover:text-accent shrink-0")}</a>`; };
    const body = !ok ? failed("the observations") : groups.length ? `<div class="divide-y divide-border/50">${list.map(row).join("")}</div>`
      : `<div class="px-5 py-8 text-center text-[13px] text-muted">${ph("seal-check", "text-[22px] text-good block mx-auto mb-2")}No observations. Our scans confirmed nothing known-exploited, expired or risky.</div>`;
    return `<div class="r7card overflow-hidden xl:col-span-3 flex flex-col">
      <div class="px-4 min-h-11 py-2 border-b border-border/70 flex flex-wrap items-center gap-x-4 gap-y-1.5">
        <div class="flex items-center gap-2">${icon("lightbulb", "text-[18px]")}<span class="text-[14px] font-semibold text-fg">Top observations</span></div>
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">${counts}</div>
        <a href="#risks" class="ml-auto text-[12.5px] text-accent font-medium hover:underline">View all</a></div>
      <div class="pb-2 flex-1">${body}</div></div>`;
  }

  const passChip = (n, l, tip, go) => `<a href="${go}" class="mr-1.5 inline-flex rounded border border-dashed border-crit/50 px-1 text-[10.5px] leading-4 font-semibold tnum text-crit hover:bg-crit/10" title="${tip}">${fmt(n)} ${l}</a>`;
  function seedsPanel(seeds) {
    const ok = !!seeds;
    const rows = (seeds || []).filter((s) => s.enabled || s.hosts).slice(0, 6);
    const tr = (s) => `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
      <td class="pl-4 pr-1 py-2.5"><a href="${href("assets", { target: s.id })}" class="block text-[12.5px] font-medium text-fg hover:text-accent truncate max-w-[118px]" title="${esc(s.label || s.value)}">${esc(s.label || s.value)}</a><span class="block font-mono text-[11px] text-muted truncate max-w-[118px]">${esc(s.value)}</span></td>
      <td class="px-1 py-2.5 text-right"><a href="${href("qips", { target: s.id })}" class="tnum text-[12.5px] text-fg2 hover:text-accent">${fmt(s.hosts)}</a></td>
      <td class="px-1 py-2.5 text-right"><a href="${href("qservices", { target: s.id })}" class="tnum text-[12.5px] text-fg2 hover:text-accent">${fmt(s.services)}</a></td>
      <td class="pl-1 pr-4 py-2.5 text-right whitespace-nowrap"><div>${s.critical ? `<a href="${vulns("active", { target: s.id, severity: "critical" })}" class="mr-1 inline-flex rounded px-1 text-[10.5px] leading-4 font-semibold tnum bg-crit/10 text-crit hover:bg-crit/20" title="Critical, confirmed">${fmt(s.critical)} C</a>` : ""}${s.kev ? `<a href="${vulns("active", { target: s.id, kev: 1 })}" class="mr-1 inline-flex rounded px-1 text-[10.5px] leading-4 font-semibold tnum bg-serious/10 text-serious hover:bg-serious/20" title="Known-exploited (KEV), confirmed">${fmt(s.kev)} KEV</a>` : ""}<a href="${vulns("active", { target: s.id })}" class="tnum text-[12.5px] font-medium text-fg hover:text-accent" title="${CONF_TIP}">${fmt(s.findings)}</a></div>
        ${s.findings_passive ? `<div class="mt-0.5 text-[11.5px]">${s.kev_passive ? passChip(s.kev_passive, "KEV", "Known-exploited, passive: not confirmed yet", vulns("passive", { target: s.id, kev: 1 })) : s.critical_passive ? passChip(s.critical_passive, "C", "Critical, passive: not confirmed yet", vulns("passive", { target: s.id, severity: "critical" })) : ""}<a href="${vulns("passive", { target: s.id })}" class="tnum text-fg2 hover:text-accent hover:underline" title="${PASS_TIP}">${fmt(s.findings_passive)} passive</a></div>` : ""}</td></tr>`;
    return `<div class="r7card overflow-hidden flex flex-col xl:col-span-2">
      <div class="px-4 min-h-11 py-2 border-b border-border/70 flex items-center gap-2">${icon("crosshair", "text-[18px]")}<span class="text-[14px] font-semibold text-fg">By seed</span>
        <a href="#attacksurface?tab=seeds" class="ml-auto text-[12px] text-accent font-medium hover:underline">Seeds</a></div>
      ${rows.length ? `<div class="overflow-x-auto"><table class="w-full text-[12.5px]" data-tu-nobar data-native-filters="1"><thead><tr class="text-left text-muted border-b border-border/70"><th class="pl-4 pr-1 py-2 font-medium">Seed</th><th class="px-1 py-2 font-medium text-right">Hosts</th><th class="px-1 py-2 font-medium text-right">Services</th><th class="pl-1 pr-4 py-2 font-medium text-right" title="${CONF_TIP}">Findings</th></tr></thead>
        <tbody>${rows.map(tr).join("")}</tbody></table></div>`
        : !ok ? failed("the seeds") : `<div class="px-5 py-8 text-center text-[13px] text-muted">No seeds yet. <a href="#attacksurface?tab=seeds" class="text-accent font-medium hover:underline">Add one</a></div>`}</div>`;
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
    const X = ins || {};                                          // {} = the insights call failed: say so, never print 0
    const inv = Object.assign({ hosts: ov.hosts_up || 0, on_prem: null, cloud: null, services: ov.open_ports || 0, web: ov.web || 0,
      certificates: (ov.tls_stats || {}).total || 0, domains: null, subdomains: null, identities: null, privileged_identities: null }, X.inventory || {});
    const SF = ov.surfaces || { external: {}, internal: {} };
    const V = ov.vulns || {}, F = X.findings;                    // F: confirmed and passive, side by side (null if the call failed)
    // nothing measured anywhere → first-run empty state (independent of any queued/failed scan row)
    if (!n0(ov.hosts_up) && !n0(ov.open_ports) && !n0(V.total_all) && ins && !n0(inv.identities)) return overviewEmpty(v);
    const I = SF.internal || {}, internal = n0(I.targets) || n0(I.hosts);
    v.innerHTML = `<div class="space-y-3.5 anim ov-page">
      ${hero(ov, inv)}
      ${changedBox(X.week, X.since)}
      ${priorityBox(ov, ins, F, V)}
      ${strip("External Attack Surface", more("#attacksurface", "View all"), [
        { icon: "wifi-high", n: n0(inv.hosts), label: "IP addresses", go: "#qips" },
        { icon: "globe-hemisphere-west", n: inv.domains == null ? null : n0(inv.domains) + n0(inv.subdomains), label: "Domains", go: "#domains" },
        { icon: "plugs-connected", n: n0(inv.services), label: "Services", go: "#qservices" },
        { icon: "browsers", n: n0(inv.web), label: "Web applications", go: "#webexposure" },
        { icon: "certificate", n: n0(inv.certificates), label: "Certificates", go: "#certificates" },
        ...(internal ? [{ icon: "buildings", n: n0(I.hosts), label: "Internal hosts", go: "#assets" }] : []),
      ], `sm:grid-cols-3 ${internal ? "lg:grid-cols-6" : "lg:grid-cols-5"}`)}
      <div class="grid xl:grid-cols-5 gap-3.5 items-start">${insightsPanel(X.insights)}${seedsPanel(X.seeds)}</div></div>`;
    const info = v.querySelector("#ov-info");
    if (info) info.onclick = () => toast("How these numbers are counted", false, "Total assets are hosts an active scan proved live. Identities are e-mail addresses found by reconnaissance or imported breach data — claimed, not verified. Confirmed vulnerabilities were measured by our own engines; passive ones are only reported by databases such as Shodan InternetDB and are never added to the confirmed number. What a host's first scan finds is not called new.");
  }

  VIEWS.overview = overviewView;
  if (typeof LIVE_ROUTES !== "undefined" && LIVE_ROUTES.add) LIVE_ROUTES.add("overview");
})();
