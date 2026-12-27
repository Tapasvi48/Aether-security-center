/* risks.js — Risk → Risks (loads after app.js and explorer.js).

   Findings and exposures grouped by risk type instead of one row per host: one row per CVE / check id, plus exposure
   risks the console derives from its inventory (risky services on open ports, certificate and TLS problems, web
   headers and panels, dangling sub-domains). Backend: GET /api/easm/risks and GET /api/easm/risks/{key}/assets
   (easm/ui_risks.py). Every filter lives in the URL (#risks?severity=critical|high&category=service&open=svc:rdp…).
   A click on a risk opens its detail in a side panel (GET /api/easm/risks/{key}/detail), which works for any key,
   listed or not; finding-based risks can be triaged there by an admin through POST /api/easm/vulns/bulk. */
(function () {
  "use strict";

  const SEVS = [
    ["critical", "Critical", "bg-crit", "text-crit"],
    ["high", "High", "bg-serious", "text-serious"],
    ["medium", "Medium", "bg-warn", "text-warn"],
    ["low", "Low", "bg-info", "text-info"],
    ["info", "Info", "bg-muted", "text-muted"],
  ];
  const SEVL = Object.fromEntries(SEVS.map((s) => [s[0], s]));
  const CAT_ICON = { vulnerability: "bug", misconfiguration: "wrench", service: "plugs-connected", certificate: "certificate",
    tls: "lock-simple-open", web: "globe", dns: "link-break" };
  const STATUSES = [["open", "Open"], ["in-progress", "In progress"], ["accepted", "Accepted"], ["fixed", "Fixed"], ["all", "All"]];
  const KINDS = [["", "All"], ["finding", "Findings"], ["exposure", "Exposures"]];
  const ASTAT = [["open", "Open"], ["accepted", "Accepted"], ["fixed", "Fixed"], ["all", "All"]];
  const STATUS_PILL = { open: ["Open", "bg-crit/10 text-crit"], in_progress: ["In progress", "bg-info/10 text-info"],
    accepted: ["Accepted", "bg-surface2 text-fg2"], fixed: ["Fixed", "bg-good/10 text-good"] };
  const LIST_KEYS = ["severity", "category"];
  const EVK = [["active", "Active", "Confirmed by our own scans"], ["passive", "Passive", "Reported by outside databases, not confirmed by our scans"], ["all", "All", "Active and passive together"]];
  const n0 = (x) => Number(x) || 0;
  const pct = (n, t) => (t ? Math.round((n / t) * 1000) / 10 : 0);
  const isAdmin = () => typeof AUTH === "undefined" || !AUTH.user || AUTH.user.role === "admin";
  const qs = (o) => (window.EX ? EX.qs(o) : new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v != null && !(Array.isArray(v) && !v.length)).map(([k, v]) => [k, Array.isArray(v) ? v.join("|") : v])).toString());
  const list = (v) => String(v || "").split("|").map((x) => x.trim()).filter(Boolean);
  // two lines at most: the whole name is the tooltip and the panel's title
  const CLAMP = "display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden;overflow-wrap:anywhere";
  const epssTxt = (e) => (!Number(e) ? "—" : `${Math.round(Number(e) * 1000) / 10}%`);

  /* where each risk type is listed in full elsewhere in the console */
  function deepLink(r) {
    const k = r.key;
    if (r.kind === "finding") {
      const vid = r.vuln_id || "";
      const ev = r.endpoints_all > r.endpoints_active ? "&evidence=all" : "";
      return [(/^CVE-\d{4}-\d+$/i.test(vid) ? `#vulns?cve_id=${encodeURIComponent(vid)}` : `#vulns?q=${encodeURIComponent(vid || r.name)}`) + ev, "Open in Vulnerabilities", "warning"];
    }
    if (k.startsWith("svc:")) return [`#qservices?port=${encodeURIComponent((r.ports || []).join("|"))}`, "Open in Network Services", "plugs-connected"];
    const certs = { "cert:expired": "bucket=expired", "cert:expiring": "bucket=d7|d30", "cert:self_signed": "self_signed=1", "tls:weak_protocol": "weak=1", "tls:grade_f": "grade=F" };
    if (k.startsWith("cert:") || k.startsWith("tls:")) return [`#certificates${certs[k] ? "?" + certs[k] : ""}`, "Open in Certificates", "certificate"];
    if (k.startsWith("web:")) {
      const web = { "web:panel": "panel=1", "web:cleartext_login": "panel=1&scheme=http", "web:cleartext": "cleartext=1" };
      const q = k.startsWith("web:hdr:") ? `header=${encodeURIComponent(k.slice(8))}` : web[k];
      return [`#webexposure${q ? "?" + q : ""}`, "Open in Web exposure", "globe"];
    }
    if (k.startsWith("dns:")) return ["#takeover", "Open in Takeover Risk", "link-break"];
    return null;
  }

  const sevDot = (s) => `<span class="inline-block size-2 rounded-full shrink-0 ${(SEVL[s] || SEVL.info)[2]}"></span>`;
  const tag = (txt, cls, title) => `<span class="inline-flex items-center rounded px-1.5 py-px text-[10.5px] font-semibold uppercase tracking-wide leading-[1.35] ${cls}"${title ? ` title="${esc(title)}"` : ""}>${esc(txt)}</span>`;

  function kpi({ icon, tone, label, value, sub, attrs, on, cls = "" }) {
    return `<button type="button" ${attrs || ""} aria-pressed="${!!on}" class="${cls} card text-left px-3.5 py-3 min-w-0 w-full transition-colors hover:border-borderStrong ${on ? "ring-2 ring-accent/40 border-accent/50" : ""} ${attrs ? "" : "cursor-default"}">
        <div class="flex items-center gap-2 text-[12px] text-muted"><span class="${tone}">${ph(icon, "text-[15px]")}</span><span class="truncate">${esc(label)}</span></div>
        <div class="mt-1.5 text-[22px] leading-none font-semibold tnum ${tone === "text-muted" ? "text-fg" : tone}">${fmt(value)}</div>
        <div class="text-[11.5px] text-muted mt-1.5 truncate" title="${esc(sub || "")}">${esc(sub || "") || "&nbsp;"}</div></button>`;
  }

  const PASS_TIP = "Reported by outside databases, not confirmed by our scans";
  const passTag = `<span class="inline-flex shrink-0 rounded border border-dashed border-borderStrong px-1.5 text-[11px] leading-[16px] font-medium text-fg whitespace-nowrap" title="${PASS_TIP}">Passive · not confirmed yet</span>`;
  /* confirmed and passive side by side, never added up: two numbers of one size, each opens its own list.
     `on` = the side that is shown now, "" for neither */
  const pair = ({ icon, tone, label, act, a, p, on }) => `<div class="card px-3.5 py-3 min-w-0 w-full ${on ? "ring-2 ring-accent/40 border-accent/50" : ""}">
        <div class="flex items-center gap-2 text-[12px] text-muted"><span class="${tone}">${ph(icon, "text-[15px]")}</span><span class="truncate">${label}</span></div>
        <div class="mt-1.5 flex items-stretch gap-3">${[["active", a, "confirmed", "Confirmed by our own scans"], ["passive", p, "passive", PASS_TIP]].map(([k, n, l, tip], i) => `<button type="button" ${act}="${k}" aria-pressed="${on === k}" title="${tip}" class="group min-w-0 text-left ${i ? "pl-3 border-l border-border" : ""}">
          <span class="block text-[22px] leading-none font-semibold tnum ${n ? (tone === "text-crit" ? "text-crit" : "text-fg") : "text-muted"}">${fmt(n)}</span><span class="block text-[11.5px] mt-1.5 group-hover:text-accent group-hover:underline ${on === k ? "text-accent font-medium" : "text-fg2"}">${l}</span></button>`).join("")}</div></div>`;

  async function risksView(v) {
    const rq = state.routeQuery || {};
    const F = {
      q: rq.q || "", status: STATUSES.some((s) => s[0] === rq.status) ? rq.status : "open", kind: ["finding", "exposure"].includes(rq.kind) ? rq.kind : "",
      target: /^\d+$/.test(rq.target || "") ? rq.target : "", severity: list(rq.severity), category: list(rq.category),
      evidence: ["passive", "all"].includes(rq.evidence) ? rq.evidence : "active",
      sort: rq.sort || "", dir: rq.dir === "asc" ? "asc" : rq.dir === "desc" ? "desc" : "",
      kev: rq.kev === "1", new: rq.new === "1", overdue: rq.overdue === "1",
      c: Object.fromEntries(Object.keys(rq).filter((k) => k.startsWith("c_")).map((k) => [k.slice(2), list(rq[k])])),   // the other columns' filters
    };
    let openKey = rq.open || "";   // the risk shown in the side panel ("" when closed)
    let P = null;                   // that panel: { key, node, risk, close }
    const AS = {};          // per opened risk: asset list state
    let D = null, seq = 0, timer = null;

    const params = () => ({ q: F.q, evidence: F.evidence === "active" ? "" : F.evidence, status: F.status === "open" ? "" : F.status, kind: F.kind, target: F.target, severity: F.severity,
      category: F.category, sort: F.sort, dir: F.sort ? F.dir : "", kev: F.kev, new: F.new, overdue: F.overdue, ...Object.fromEntries(Object.entries(F.c).map(([k, x]) => ["c_" + k, x])) });
    const syncUrl = (push) => {
      const o = { ...params(), open: openKey };
      if (window.EX) EX.setUrl("risks", o, push);
      else history.replaceState(null, "", "#risks" + (qs(o) ? "?" + qs(o) : ""));
    };

    v.innerHTML = `<div class="space-y-3 anim">
      <div id="rk-kpis" class="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">${Array.from({ length: 6 }, () => `<div class="skel h-[84px]"></div>`).join("")}</div>
      <div id="rk-pass" class="hidden"></div>
      <div id="rk-sum" class="grid grid-cols-1 lg:grid-cols-5 gap-3"><div class="skel h-[150px] lg:col-span-3"></div><div class="skel h-[150px] lg:col-span-2"></div></div>
      <div class="card px-3 py-2.5"><div class="flex flex-wrap items-center gap-2">
        <div id="rk-ev" class="inline-flex h-9 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="Which findings to count"></div>
        <div class="relative flex-1 min-w-[200px] max-w-[380px]">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="rk-q" value="${esc(F.q)}" placeholder="Search risks, CVE ids, ports" aria-label="Search risks" class="h-9 w-full rounded-lg border border-border bg-surface pl-9 pr-3 text-[13px] text-fg outline-none focus:border-borderStrong"/></div>
        <span class="ml-auto inline-flex items-center gap-2">
          <span id="rk-took" class="hidden sm:inline text-[11.5px] text-muted tnum"></span>
          <button id="rk-csv" type="button" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]" title="Download every risk that matches the filters">${ph("download-simple", "text-[14px]")}Export CSV</button></span></div>
        <div id="rk-filters" class="mt-2.5 pt-2.5 border-t border-border"></div></div>
      <div class="card overflow-hidden"><div class="overflow-x-auto"><table data-native-filters="1" data-colkey="risks-v2" class="w-full table-fixed !min-w-0 text-[13px]" id="rk-table">
        <thead id="rk-head"></thead><tbody id="rk-body"><tr><td class="p-4"><div class="skel h-64"></div></td></tr></tbody></table></div>
        <div id="rk-foot" class="flex items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;

    /* ---------------------------------------------------------------- filters bar */
    const O = (l) => l.map(([value, label]) => ({ value, label }));
    const RCOLS = { name: ["Risk", "shield-warning"], affected: ["Affected assets", "monitor"], open: ["Open", "circle"], accepted: ["Accepted", "check"], fixed: ["Fixed", "check-circle"], epss: ["EPSS", "chart-line-up"], first_seen: ["First seen", "calendar-plus"], last_seen: ["Last seen", "calendar-blank"], sla: ["SLA", "timer"] };
    const FLAGS = { kev: "Known exploited", new: "New since last scan", overdue: "Past SLA" };
    const defs = () => { const S = (D && D.summary) || {}; return {
      severity: { label: "Severity", icon: "warning", options: SEVS.map((s) => ({ value: s[0], label: s[1], n: n0(((S.severity || {})[s[0]] || {}).risks), tone: s[3] })), tone: (e) => e.tone },
      category: { label: "Category", icon: "tag", options: ((D && D.categories) || []).map((c) => ({ value: c.key, label: c.label, n: n0(((S.category || {})[c.key] || {}).risks) })) },
      status: { label: "Status", icon: "circle-half", single: true, options: O(STATUSES) },
      kind: { label: "Kind", icon: "stack", single: true, options: O(KINDS.filter((k) => k[0])) },
      target: { label: "Seed", icon: "crosshair", single: true, options: ((D && D.targets) || []).map((t) => ({ value: String(t.id), label: t.label || t.value || `Seed ${t.id}` })) },
      ...Object.fromEntries(Object.entries(RCOLS).map(([k, [label, icon]]) => ["c_" + k, { label, icon, options: ((D && D.cols) || {})[k] || [] }])),
      kev: { label: FLAGS.kev, icon: "warning-octagon", toggle: "1" }, new: { label: FLAGS.new, icon: "sparkle", toggle: "1" }, overdue: { label: FLAGS.overdue, icon: "timer", toggle: "1" } }; };
    const fOpts = () => ({ defs: defs(), keys: ["severity", "category", "status", "kind", "target", ...Object.keys(RCOLS).map((k) => "c_" + k), "kev", "new", "overdue"], lead: ["severity", "category", "status"],
      get: (k) => (k.startsWith("c_") ? F.c[k.slice(2)] || [] : Array.isArray(F[k]) ? F[k] : k in FLAGS ? (F[k] ? ["1"] : []) : F[k] ? [F[k]] : []),
      set: (k, vals) => { if (k.startsWith("c_")) F.c[k.slice(2)] = vals; else if (Array.isArray(F[k])) F[k] = vals; else if (k in FLAGS) F[k] = !!vals.length; else F[k] = vals[0] || (k === "status" ? "open" : ""); Object.keys(AS).forEach((x) => delete AS[x]); refresh(); },
      any: F.status !== "open" || !!(F.severity.length || F.category.length || F.kind || F.target || F.kev || F.new || F.overdue || Object.values(F.c).some((x) => x.length)),
      clearAll: () => { Object.assign(F, { c: {}, status: "open", kind: "", target: "", severity: [], category: [], kev: false, new: false, overdue: false }); Object.keys(AS).forEach((x) => delete AS[x]); refresh(); } });
    const paintBar = () => EX.facetBar($("#rk-filters", v), fOpts());

    /* ---------------------------------------------------------------- summary */
    const paintSummary = () => {
      const S = D.summary, since = D.since, evn = (k) => (S.evidence || {})[k] || { risks: 0, findings: 0 }, hit = (k, key) => evn(k)[key] || { n: 0, top: [] };
      $("#rk-ev", v).innerHTML = EVK.map(([k, l, tip]) => `<button type="button" data-rkev="${k}" aria-pressed="${F.evidence === k}" title="${esc(tip)}" class="h-full px-3 rounded-md text-[12.5px] whitespace-nowrap ${F.evidence === k ? "bg-surface text-fg font-medium shadow-sm" : "text-fg2 hover:text-fg"}">${l}${k === "all" ? "" : ` <span class="tnum text-muted">${fmt(evn(k).findings)}</span>`}</button>`).join("");
      $("#rk-kpis", v).innerHTML = [
        kpi({ icon: "shield-warning", tone: "text-accent", label: F.status === "open" ? "Open risk types" : "Risk types", value: S.risks, sub: `${fmt(S.exposures)} are exposures` }),
        kpi({ icon: "monitor", tone: "text-fg2", label: "Assets at risk", value: S.assets, sub: "hosts, sub-domains" }),
        pair({ icon: "seal-check", tone: "text-fg2", label: "Findings", act: "data-rkev", a: evn("active").findings, p: evn("passive").findings, on: "" }),
        kpi({ icon: "sparkle", tone: "text-serious", label: "New in last scan", value: S.new, sub: since ? `in ${plural(S.new_risks, "risk type")}` : "needs a second scan", attrs: `data-rkf="new"`, on: F.new }),
        pair({ icon: "warning-octagon", tone: "text-crit", label: `<span title="Risk types on the CISA known-exploited list">Known exploited</span>`, act: "data-rkkev", a: hit("active", "kev").n, p: hit("passive", "kev").n, on: F.kev && F.evidence !== "all" ? F.evidence : "" }),
        kpi({ icon: "timer", tone: "text-warn", label: "Past SLA", value: S.overdue, sub: "risk types overdue", attrs: `data-rkf="overdue"`, on: F.overdue }),
      ].join("");
      // unconfirmed but serious: said in words above the list, because the confirmed list below does not hold them
      const alerts = F.evidence !== "active" ? [] : [["kev", "known-exploited risk", "text-crit", "shield-warning"], ["critical", "critical risk", "text-crit", "warning-octagon"]].map(([k, l, tone, ic]) => {
        const h = hit("passive", k); if (!h.n) return "";
        const names = h.top.map((x) => (/^CVE-/i.test(x.vuln_id) && !x.name.toUpperCase().includes(x.vuln_id.toUpperCase()) ? `${x.vuln_id} ${x.name}` : x.name)).join(", ") + (h.n > h.top.length ? `, and ${fmt(h.n - h.top.length)} more` : "");
        return `<button type="button" data-rkpass="${k}" class="group w-full flex items-center gap-2.5 px-4 py-2 text-left hover:bg-surface2/50 min-w-0"><span class="${tone} shrink-0">${ph(ic, "text-[17px]")}</span>
          <span class="shrink-0 text-[13px] font-semibold text-fg group-hover:text-accent"><span class="tnum">${fmt(h.n)}</span> ${l}${h.n === 1 ? "" : "s"}</span>${passTag}<span class="hidden sm:block truncate min-w-0 flex-1 text-[12px] text-fg2" title="${esc(names)}">${esc(names)}</span>${ph("caret-right", "ml-auto text-[13px] text-muted shrink-0")}</button>`; }).filter(Boolean);
      const box = $("#rk-pass", v); box.className = alerts.length ? "card overflow-hidden divide-y divide-border/50" : "hidden"; box.innerHTML = alerts.join("");
      const sev = S.severity || {}, totR = SEVS.reduce((a, s) => a + n0((sev[s[0]] || {}).risks), 0);
      const bar = SEVS.filter((s) => n0((sev[s[0]] || {}).risks)).map((s) => `<button type="button" data-rksev="${s[0]}" title="${esc(s[1])}: ${fmt(sev[s[0]].risks)} risk types" class="h-full ${s[2]} transition-opacity ${F.severity.length && !F.severity.includes(s[0]) ? "opacity-30" : "hover:opacity-80"}" style="width:${pct(sev[s[0]].risks, totR)}%"></button>`).join("");
      const sevRows = SEVS.map((s) => { const x = sev[s[0]] || {}, on = F.severity.includes(s[0]);
        return `<button type="button" data-rksev="${s[0]}" aria-pressed="${on}" class="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-left transition-colors min-w-0 ${on ? "bg-accent/10" : "hover:bg-surface2"}">
          <span class="size-2.5 rounded-full shrink-0 ${s[2]}"></span><span class="min-w-0"><span class="block text-[12px] text-fg2">${s[1]}</span>
          <span class="block text-[18px] font-semibold leading-tight tnum ${s[3]}">${fmt(x.risks || 0)}</span><span class="block text-[11px] text-muted truncate">${fmt(n0(x.affected))} assets</span></span></button>`; }).join("");
      // the few risks to fix first: known exploited, then severity, then reach (what the default sort already does)
      const top = (D.rows || []).filter((r) => r.open + r.in_progress > 0).slice().sort((a, b) => (b.kev - a.kev) || (SEVS.findIndex((s) => s[0] === a.severity) - SEVS.findIndex((s) => s[0] === b.severity)) || (b.affected - a.affected)).slice(0, 3);
      const cats = (D.categories || []).map((c) => ({ ...c, ...(S.category || {})[c.key] })).filter((c) => n0(c.risks) || F.category.includes(c.key));
      const cMax = Math.max(1, ...cats.map((c) => n0(c.risks)));
      const catRows = cats.map((c) => { const on = F.category.includes(c.key);
        return `<button type="button" data-rkcat="${esc(c.key)}" aria-pressed="${on}" class="w-full text-left rounded-lg px-2 py-1 transition-colors ${on ? "bg-accent/10" : "hover:bg-surface2"}">
          <div class="flex items-center justify-between gap-3 text-[12.5px]"><span class="inline-flex items-center gap-1.5 text-fg2 truncate">${ph(CAT_ICON[c.key] || "circle", "text-[13px] text-muted")}${esc(c.label)}</span>
          <span class="tnum text-fg shrink-0">${fmt(c.risks || 0)} <span class="text-muted">· ${fmt(c.affected || 0)} assets</span></span></div>
          <div class="mt-0.5 h-1 rounded-full bg-surface2 overflow-hidden"><div class="h-full rounded-full bg-accent/70" style="width:${Math.max(c.risks ? 3 : 0, pct(c.risks, cMax))}%"></div></div></button>`; }).join("");
      $("#rk-sum", v).innerHTML = `<section class="card p-4 lg:col-span-3 min-w-0"><div class="flex items-baseline justify-between gap-2 mb-3"><h3 class="text-[13.5px] font-semibold text-fg">Risk types by severity</h3><span class="text-[11.5px] text-muted">click to filter</span></div>
          <div class="flex h-2.5 rounded-full overflow-hidden bg-surface2 mb-3" role="img" aria-label="Severity distribution">${bar}</div>
          <div class="grid grid-cols-3 sm:grid-cols-5 gap-1">${sevRows}</div>
          ${top.length ? `<div class="mt-3 pt-3 border-t border-border"><div class="text-[12px] font-medium text-fg2 mb-1">Fix first</div>
            <div class="space-y-0.5">${top.map((r) => `<button type="button" data-rkopen="${esc(r.key)}" class="w-full flex items-center gap-2.5 rounded-lg px-2 py-1.5 text-left hover:bg-surface2 transition-colors min-w-0">
              ${sevDot(r.severity)}<span class="truncate text-[12.5px] text-fg flex-1 min-w-0" title="${esc(r.name)}">${esc(r.name)}</span>${r.kev ? tag("KEV", "bg-crit/10 text-crit") : ""}
              <span class="text-[12px] text-muted tnum shrink-0 whitespace-nowrap">${plural(r.affected, "asset")}</span>${ph("caret-right", "text-[12px] text-muted shrink-0")}</button>`).join("")}</div></div>` : ""}</section>
        <section class="card p-4 lg:col-span-2 min-w-0"><div class="flex items-baseline justify-between gap-2 mb-2"><h3 class="text-[13.5px] font-semibold text-fg">By category</h3><span class="text-[11.5px] text-muted">risk types · assets</span></div>
          <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 gap-x-4">${catRows || `<div class="py-6 text-center text-[12.5px] text-muted">No risks to group.</div>`}</div></section>`;
      $("#rk-took", v).textContent = `${plural(D.total, "risk type")}`;
      $("#rk-took", v).title = D.took_ms != null ? `Built in ${D.took_ms} ms` : "";
    };

    /* ---------------------------------------------------------------- table */
    // fixed layout: the Risk column takes what is left. Open / accepted / fixed counts are in the panel on narrower pages.
    const COLS = [
      ["severity", "Severity", "pl-4 pr-2 w-[112px] hidden sm:table-cell"], ["name", "Risk", "px-2"],
      ["category", "Category", "px-2 w-[152px] hidden lg:table-cell"], ["affected", "Affected", "px-2 w-[104px] text-right"],
      ["open", "Open", "px-2 w-[90px] text-right hidden 2xl:table-cell"], ["accepted", "Accepted", "px-2 w-[108px] text-right hidden 2xl:table-cell"],
      ["fixed", "Fixed", "px-2 w-[90px] text-right hidden 2xl:table-cell"], ["epss", "EPSS", "px-2 w-[88px] text-right hidden lg:table-cell"],
      ["first_seen", "First seen", "px-2 w-[120px] hidden 2xl:table-cell"], ["last_seen", "Last seen", "pl-5 pr-2 w-[122px] hidden md:table-cell"],
      ["sla", "SLA", "pl-2 pr-4 w-[112px] hidden lg:table-cell"],
    ];
    const curSort = () => (D && D.sort) || "severity";
    const paintHead = () => {
      const s = curSort(), d = (D && D.dir) || "desc";
      $("#rk-head", v).innerHTML = `<tr class="border-b border-border bg-surface2/50 text-left">${COLS.map(([k, l, cls]) => `<th scope="col" class="${cls} py-2.5 font-medium text-[12px] text-fg2 whitespace-nowrap"><button type="button" data-rksort="${k}" class="inline-flex items-center gap-1 hover:text-fg ${s === k ? "text-fg" : ""}">${l}${s === k ? ph(d === "asc" ? "caret-up" : "caret-down", "text-[11px]") : ""}</button>${["severity", "category"].includes(k) ? TU.funnel(`data-rkfil="${k}"`, F[k].length > 0, l) : TU.funnel(`data-rkfil="c_${k}"`, (F.c[k] || []).length > 0, l)}</th>`).join("")}</tr>`;
    };
    const slaCell = (r) => {
      if (!r.sla_due) return `<span class="text-muted">—</span>`;
      const days = Math.round((new Date(r.sla_due) - Date.now()) / 86400000);
      return r.overdue ? `<span class="inline-flex items-center gap-1 text-crit font-medium" title="Due ${esc(dform(r.sla_due))} (${r.sla_days}-day SLA for ${r.severity})">${ph("timer", "text-[13px]")}${fmt(-days)} d over</span>`
        : `<span class="text-fg2" title="${r.sla_days}-day SLA for ${esc(r.severity)}">${fmt(days)} d left</span>`;
    };
    const row = (r) => {
      const ex = openKey === r.key;
      const sub = [];
      if (r.kind === "finding" && r.vuln_id && r.vuln_id !== r.name) sub.push(`<span class="font-mono text-[11.5px] text-muted truncate" title="${esc(r.vuln_id)}">${esc(r.vuln_id)}</span>`);
      const pas = n0(r.endpoints_all) - n0(r.endpoints_active);
      if (r.kind === "finding" && pas > 0) sub.push(r.endpoints_active ? `<span class="text-[11.5px] text-fg2 whitespace-nowrap" title="${PASS_TIP}">${fmt(r.endpoints_active)} confirmed, ${fmt(pas)} passive</span>` : passTag);
      if (r.kind === "exposure" && (r.ports || []).length) sub.push(`<span class="font-mono text-[11.5px] text-muted">${esc(r.ports.slice(0, 6).join(", "))}${r.ports.length > 6 ? "…" : ""}</span>`);
      if (r.kind === "exposure") sub.push(`<span class="text-[11.5px] text-muted">derived from ${esc(r.source === "service" ? "open ports" : r.source === "certificate" ? "certificates" : r.source === "web" ? "web services" : "DNS records")}</span>`);
      const tags = [r.kev ? tag("KEV", "bg-crit/10 text-crit", "On the CISA Known Exploited Vulnerabilities list") : "",
        r.new ? tag(`+${fmt(r.new)} new`, "bg-serious/10 text-serious", "First seen in the latest scan") : ""].join(" ");
      // derived exposures have no triage state, and certificate / web checks keep no history of what was fixed
      const noAcc = r.kind === "exposure" && r.source !== "dns", noFix = r.source === "certificate" || r.source === "web";
      const na = `<span class="text-muted" title="Not tracked for this kind of risk">—</span>`;
      const num = (n, cls = "") => n ? `<span class="tnum ${cls}">${fmt(n)}</span>` : `<span class="text-muted tnum">0</span>`;
      return `<tr data-rkrow="${esc(r.key)}" tabindex="0" aria-haspopup="dialog" class="rk-row cursor-pointer border-b border-border/60 transition-colors ${ex ? "bg-accent/5" : "hover:bg-surface2/50"}">
        <td class="pl-4 pr-2 py-2.5 hidden sm:table-cell">${badge(r.severity)}</td>
        <td class="px-2 py-2.5 min-w-0 whitespace-normal"><div class="sm:hidden mb-1">${badge(r.severity)}</div>
          <div class="font-medium text-fg leading-5 truncate" title="${esc(r.name)}">${esc(r.name)}</div>
          <div class="flex items-center gap-1.5 h-5 min-w-0 overflow-hidden whitespace-nowrap">${tags.trim() ? `<span class="inline-flex gap-1 shrink-0">${tags}</span>` : ""}${sub.join(`<span class="text-muted" aria-hidden="true">·</span>`)}</div></td>
        <td class="px-2 py-2.5 hidden lg:table-cell"><span class="inline-flex items-center gap-1.5 text-fg2 whitespace-nowrap">${ph(CAT_ICON[r.category] || "circle", "text-[14px] text-muted")}${esc(r.category_label)}</span></td>
        <td class="px-2 py-2.5 text-right"><span class="tnum font-semibold text-fg">${fmt(r.affected)}</span>${r.endpoints > r.affected ? `<div class="text-[11px] text-muted tnum whitespace-nowrap">${fmt(r.endpoints)} items</div>` : ""}</td>
        <td class="px-2 py-2.5 text-right hidden 2xl:table-cell">${num(r.open + r.in_progress, "text-fg")}${r.in_progress ? `<div class="text-[11px] text-info tnum whitespace-nowrap">${fmt(r.in_progress)} in progress</div>` : ""}</td>
        <td class="px-2 py-2.5 text-right hidden 2xl:table-cell">${noAcc ? na : num(r.accepted, "text-fg2")}</td>
        <td class="px-2 py-2.5 text-right hidden 2xl:table-cell">${noFix ? na : num(r.fixed, "text-good")}</td>
        <td class="px-2 py-2.5 text-right hidden lg:table-cell tnum ${n0(r.epss) >= 0.5 ? "text-serious font-medium" : "text-fg2"}">${epssTxt(r.epss)}</td>
        <td class="px-2 py-2.5 text-fg2 whitespace-nowrap hidden 2xl:table-cell">${dform(r.first_seen)}</td>
        <td class="pl-5 pr-2 py-2.5 text-fg2 whitespace-nowrap hidden md:table-cell">${rel(r.last_seen)}</td>
        <td class="pl-2 pr-4 py-2.5 whitespace-nowrap hidden lg:table-cell">${slaCell(r)}</td></tr>`;
    };
    const paintTable = () => {
      paintHead();
      const rows = D.rows || [];
      const filtered = F.q || F.severity.length || F.category.length || F.kind || F.target || F.kev || F.new || F.overdue || F.status !== "open";
      $("#rk-body", v).innerHTML = rows.length ? rows.map(row).join("")
        : emptyRow(COLS.length, filtered ? "No risk matches these filters." : (F.evidence === "active" && n0(((D.summary.evidence || {}).passive || {}).risks) ? "No confirmed risks. Switch to Passive to see what outside databases report." : "No open risks. Every finding and exposure is fixed or accepted."), filtered ? ["Clear filters", "#risks"] : null);
      $("#rk-foot", v).innerHTML = `<span>${plural(D.total, "risk type")}${D.total ? ` · ${plural(D.summary.assets, "asset")} affected` : ""}</span><span class="hidden sm:inline">Click a risk for details, affected assets and how to fix it.</span>`;
    };

    /* ---------------------------------------------------------------- detail panel */
    const sec = (title, body, note = "") => `<section><h3 class="text-[13px] font-semibold text-fg mb-1.5">${title}${note ? ` <span class="font-normal text-muted">${note}</span>` : ""}</h3>${body}</section>`;
    function panelHtml(d) {
      const r = d.risk, link = deepLink(r);
      const exposure = r.kind === "exposure", noAcc = exposure && r.source !== "dns", noFix = r.source === "certificate" || r.source === "web";
      const from = { service: "Our port scan", certificate: "Certificates our scans collected", web: "Web pages our scans fetched", dns: "DNS records" }[r.source];
      const src = exposure ? esc(from || "Inventory") : (d.sources || []).length ? engChips({ source: d.sources.map((x) => x.source).join("+"), evidence: d.evidence_kind === "passive" || !r.endpoints_active && r.endpoints_all ? "passive" : "active" }) : "Not recorded";
      const pas = n0(r.endpoints_all) - n0(r.endpoints_active);
      const facts = [
        ["Affected assets", `<span class="tnum">${fmt(r.affected)}</span>`],
        ["Open", `<span class="tnum">${fmt(r.open + r.in_progress)}</span>${r.in_progress ? ` <span class="text-muted">(${fmt(r.in_progress)} in progress)</span>` : ""}`],
        noAcc ? null : ["Accepted", `<span class="tnum">${fmt(r.accepted)}</span>`], noFix ? null : ["Fixed", `<span class="tnum">${fmt(r.fixed)}</span>`],
        !exposure && pas > 0 ? ["Active / passive", `<span class="tnum">${fmt(r.endpoints_active)} / ${fmt(pas)}</span>`] : null,
        r.cvss ? ["CVSS", `<span class="tnum">${esc(Number(r.cvss).toFixed(1))}</span>`] : null,
        r.epss ? ["EPSS", `<span class="tnum">${epssTxt(r.epss)}</span>`] : null,
        exposure ? null : ["Known exploited", r.kev ? `<span class="text-crit font-medium">Yes (KEV)</span>` : "No"],
        ["First seen", esc(dform(r.first_seen))], ["Last seen", esc(rel(r.last_seen))],
        r.sla_due ? ["SLA", slaCell(r)] : null, r.owner ? ["Owner", esc(r.owner)] : null,
      ].filter(Boolean);
      const what = r.what || (exposure ? `Found on ${plural(r.affected, "asset")}${(r.ports || []).length ? `, ${r.ports.length > 1 ? "ports" : "port"} ${r.ports.slice(0, 8).join(", ")}${r.ports.length > 8 ? "…" : ""}` : ""}. ${from ? `Source: ${from.charAt(0).toLowerCase()}${from.slice(1)}.` : ""}` : "");
      return `<div class="sticky top-0 z-10 bg-surface border-b border-border px-5 py-3.5 flex items-start gap-3">
          <div class="pt-0.5 shrink-0">${badge(r.severity)}</div>
          <div class="min-w-0 flex-1"><h2 class="text-[15.5px] font-semibold leading-snug text-fg" style="overflow-wrap:anywhere">${esc(r.name)}</h2>
            <div class="text-[12px] text-muted mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5"><span class="inline-flex items-center gap-1">${ph(CAT_ICON[r.category] || "circle", "text-[13px]")}${esc(r.category_label)}</span>${r.vuln_id ? `<span class="font-mono" style="overflow-wrap:anywhere">${esc(r.vuln_id)}</span>` : ""}${r.kev ? tag("KEV", "bg-crit/10 text-crit", "On the CISA Known Exploited Vulnerabilities list") : ""}</div></div>
          <button type="button" data-rkclose class="btn btn-ghost size-8 grid place-items-center shrink-0" aria-label="Close">${ph("x", "text-[15px]")}</button></div>
        <div class="p-5 space-y-5">
          <dl class="grid grid-cols-2 sm:grid-cols-4 gap-x-4 gap-y-3 rounded-lg border border-border px-4 py-3 text-[13px]">${facts.map(([k, val]) => `<div class="min-w-0"><dt class="text-[11.5px] text-muted mb-0.5">${k}</dt><dd class="text-fg truncate">${val}</dd></div>`).join("")}</dl>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-5">
            ${what ? sec("What it is", `<p class="text-[13px] text-fg2 leading-relaxed">${esc(what)}</p>`) : ""}
            ${r.description ? sec("Why it matters", `<p class="text-[13px] text-fg2 leading-relaxed">${esc(r.description)}</p>`) : ""}</div>
          ${sec("How to fix", `<div class="rounded-lg border border-border bg-surface2/50 px-3.5 py-2.5 text-[13px] text-fg leading-relaxed" style="overflow-wrap:anywhere">${esc(r.remediation || "The scanner sent no fix for this one.")}</div>`, r.remediation_generic ? "general advice" : "")}
          ${sec("Reported by", `<div class="text-[13px] text-fg2">${src}</div>`)}
          ${(d.evidence || []).length ? sec("Evidence", `<div class="rounded-lg border border-border divide-y divide-border/60">${d.evidence.map((e) => `<div class="px-3.5 py-2 text-[12.5px]"><span class="font-mono text-muted">${esc(e.ip)}${e.port ? ":" + esc(e.port) : ""}</span><div class="text-fg2 mt-0.5" style="overflow-wrap:anywhere">${esc(e.text)}</div></div>`).join("")}</div>`) : ""}
          <section data-rkassets><div class="skel h-40"></div></section>
          <div class="flex flex-wrap gap-2">${link ? `<a href="${esc(link[0])}" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph(link[2], "text-[14px]")}${esc(link[1])}${ph("arrow-right", "text-[12px]")}</a>` : ""}
            ${/^CVE-/i.test(r.vuln_id || "") ? `<a href="${esc(NVD(r.vuln_id))}" target="_blank" rel="noopener noreferrer" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("arrow-square-out", "text-[14px]")}NVD page</a>` : ""}
            <button type="button" data-rkacsv class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph("download-simple", "text-[14px]")}Assets CSV</button></div>
        </div>`;
    }
    const markRow = () => v.querySelectorAll("tr[data-rkrow]").forEach((tr) => { const on = tr.dataset.rkrow === openKey; tr.classList.toggle("bg-accent/5", on); tr.classList.toggle("hover:bg-surface2/50", !on); });
    const evQ = () => (F.evidence === "active" ? "" : F.evidence);

    async function openRisk(key) {
      if (P) P.close(true);
      openKey = key; syncUrl(false); markRow();
      const prev = document.activeElement;
      const back = el(`<div class="easm-drawer fixed inset-0 z-[90]" style="background:rgba(23,24,28,.42)"></div>`);
      const node = el(`<div role="dialog" aria-modal="true" aria-label="Risk details" tabindex="-1" class="easm-drawer fixed right-0 top-0 h-screen z-[91] overflow-y-auto border-l border-border bg-surface shadow-2xl outline-none" style="width:min(760px,96vw);animation:slide .2s ease-out"><div class="p-5 space-y-4"><div class="skel h-12"></div><div class="skel h-28"></div><div class="skel h-40"></div></div></div>`);
      document.body.append(back, node);
      const me = P = { key, node, risk: null, kind: evQ(), close: (swap) => { back.remove(); node.remove(); if (P === me) P = null; if (swap) return; openKey = ""; if (!viewStale(v)) { syncUrl(false); markRow(); if (prev && prev.isConnected) prev.focus({ preventScroll: true }); } } };
      back.onclick = () => me.close();
      escClose(node, () => me.close());
      node.addEventListener("click", (e) => onPanelClick(e, me));
      node.addEventListener("input", (e) => onPanelInput(e, me));
      node.focus({ preventScroll: true });
      await fillPanel(me);
    }
    async function fillPanel(me) {
      let d;
      try { d = await api(`/risks/${encodeURIComponent(me.key)}/detail?${qs({ evidence: evQ(), target: F.target })}`); }
      catch (e) {
        if (me.node.isConnected) me.node.innerHTML = `<div class="p-5"><div class="flex justify-end"><button type="button" data-rkclose class="btn btn-ghost size-8 grid place-items-center" aria-label="Close">${ph("x", "text-[15px]")}</button></div>
          <div class="py-10 text-center text-[13px] text-fg2">${/^(no such risk|not found)$/i.test(e.message) ? "This risk is no longer in the data. A newer scan may have cleared it." : `Could not load this risk: ${esc(e.message)}`}</div></div>`;
        return;
      }
      if (!me.node.isConnected) return;
      me.risk = d.risk; me.kind = d.evidence_kind === "active" ? "" : d.evidence_kind;
      me.node.innerHTML = panelHtml(d);
      // a risk that is only accepted or fixed opens on the list that has rows
      const st = aState(me.key);
      if (!st.touched && st.status === "open" && !(d.risk.open + d.risk.in_progress)) st.status = "all";
      return loadAssets(me);
    }

    const aState = (key) => (AS[key] = AS[key] || { status: F.status === "fixed" ? "fixed" : F.status === "accepted" ? "accepted" : F.status === "all" ? "all" : "open", q: "", page: 1, size: 10, sel: new Set(), seq: 0 });

    async function loadAssets(me) {
      const key = me.key, r = me.risk, box = me.node.querySelector("[data-rkassets]");
      if (!box) return;
      const st = aState(key), my = ++st.seq;
      let d;
      try { d = await api(`/risks/${encodeURIComponent(key)}/assets?${qs({ status: st.status, evidence: me.kind, q: st.q, page: st.page, size: st.size, target: F.target })}`); }
      catch (e) { if (box.isConnected) box.innerHTML = `<div class="text-[12.5px] text-crit py-6">Could not load the affected assets: ${esc(e.message)}</div>`; return; }
      if (my !== st.seq || !box.isConnected || viewStale(v)) return;
      st.total = d.total;
      const triage = r && r.triage && isAdmin();
      const isDns = key.startsWith("dns:");
      const aCols = [triage ? `<th class="pl-3 pr-1 py-2 w-[30px]"><input type="checkbox" data-rkall aria-label="Select all on this page" class="size-4 accent-[#2b4bf2]"/></th>` : "",
        `<th class="${triage ? "px-2" : "pl-3 pr-2"} py-2">Asset</th>`, isDns ? "" : `<th class="px-2 py-2 w-[60px]">Port</th>`,
        `<th class="px-2 py-2 w-[104px] hidden sm:table-cell">Seed</th>`, `<th class="px-2 py-2 hidden sm:table-cell">Detail</th>`, `<th class="px-2 py-2 w-[104px]">Status</th>`,
        `<th class="pl-2 pr-3 py-2 w-[100px] hidden md:table-cell">First seen</th>`].join("");
      const aRow = (a) => {
        const sp = STATUS_PILL[a.status] || STATUS_PILL.open;
        const asset = a.ip ? `${ipLink(a.ip)}${a.hostname ? `<div class="text-[11px] text-muted truncate" title="${esc(a.hostname)}">${esc(a.hostname)}</div>` : ""}` : `<span class="font-mono text-[12.5px] text-fg">${esc(a.asset)}</span>`;
        return `<tr class="border-t border-border/60 hover:bg-surface2/40">
          ${triage ? `<td class="pl-3 pr-1 py-2"><input type="checkbox" data-rkpick="${a.id}" ${st.sel.has(a.id) ? "checked" : ""} aria-label="Select ${esc(a.asset)}" class="size-4 accent-[#2b4bf2]"/></td>` : ""}
          <td class="${triage ? "px-2" : "pl-3 pr-2"} py-2 align-top">${asset}</td>
          ${isDns ? "" : `<td class="px-2 py-2 font-mono text-[12px] text-fg2 align-top">${esc(a.port == null ? "—" : a.port)}</td>`}
          <td class="px-2 py-2 text-fg2 align-top hidden sm:table-cell">${esc(a.target || "—")}</td>
          <td class="px-2 py-2 text-fg2 align-top hidden sm:table-cell whitespace-normal"><span style="${CLAMP}" title="${esc(a.detail || "")}">${a.url ? `<a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer" class="text-accent hover:underline">${esc(a.detail || a.url)}</a>` : esc(a.detail || "—")}</span>${a.new ? `<span class="text-[11px] text-serious">new</span>` : ""}</td>
          <td class="px-2 py-2 align-top"><span class="inline-flex rounded-full px-2 py-0.5 text-[11.5px] font-medium whitespace-nowrap ${sp[1]}">${sp[0]}</span>${a.evidence === "passive" ? `<div class="text-[11px] text-fg2 mt-0.5" title="${PASS_TIP}">Passive, not confirmed</div>` : ""}</td>
          <td class="pl-2 pr-3 py-2 text-fg2 whitespace-nowrap align-top hidden md:table-cell">${dform(a.first_seen)}</td></tr>`;
      };
      const pages = Math.max(1, Math.ceil(d.total / d.size));
      const statusTabs = (r && r.kind === "finding") || isDns ? ASTAT : ASTAT.filter((s) => s[0] !== "accepted");
      box.innerHTML = `<div class="flex flex-wrap items-center gap-2 mb-2">
          <h3 class="text-[13px] font-semibold text-fg mr-1">Affected assets <span class="text-muted font-normal tnum">${fmt(d.total)}</span></h3>
          <div class="inline-flex h-8 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="Asset status">${statusTabs.map(([k, l]) => `<button type="button" data-rkas="${k}" aria-pressed="${st.status === k}" class="h-full px-2.5 rounded-md text-[12px] whitespace-nowrap ${st.status === k ? "bg-surface text-fg font-medium shadow-sm" : "text-fg2 hover:text-fg"}">${l}</button>`).join("")}</div>
          <div class="relative ml-auto w-full sm:w-[220px]">${ph("magnifying-glass", "text-[13px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input data-rkaq value="${esc(st.q)}" placeholder="Filter assets" aria-label="Filter affected assets" class="h-8 w-full rounded-lg border border-border bg-surface pl-8 pr-2.5 text-[12.5px] text-fg outline-none focus:border-borderStrong"/></div></div>
        ${triage && d.total ? `<div class="flex flex-wrap items-center gap-2 mb-2 text-[12.5px]">
          <span class="text-fg2">Set <span class="font-medium text-fg" data-rkseln>${selTxt(st)}</span> to</span>
          <button type="button" data-rkbulkset="in-progress" class="btn btn-ghost h-7 px-2.5 text-[12px]">In progress</button>
          <button type="button" data-rkbulkset="accepted" class="btn btn-ghost h-7 px-2.5 text-[12px]">Accept risk</button>
          <button type="button" data-rkbulkset="fixed" class="btn btn-ghost h-7 px-2.5 text-[12px]">Fixed</button>
          <button type="button" data-rkbulkset="open" class="btn btn-ghost h-7 px-2.5 text-[12px]">Reopen</button>
          <button type="button" data-rkselclear class="${st.sel.size ? "" : "hidden"} text-muted hover:text-fg">Clear selection</button></div>` : ""}
        <div class="rounded-lg border border-border bg-surface overflow-x-auto"><table data-native-filters="1" class="w-full table-fixed text-[12.5px]"><thead><tr class="text-left text-[11.5px] text-muted font-medium">${aCols}</tr></thead>
          <tbody>${d.rows.length ? d.rows.map(aRow).join("") : `<tr><td colspan="7" class="px-3 py-8 text-center text-muted">No ${st.status === "all" ? "" : (ASTAT.find((s) => s[0] === st.status) || ["", ""])[1].toLowerCase() + " "}assets${st.q ? " match the filter" : ""}.</td></tr>`}</tbody></table></div>
        ${pages > 1 ? `<div class="flex items-center justify-end gap-2 mt-2 text-[12px] text-muted"><span class="tnum">Page ${d.page} of ${pages}</span>
          <button type="button" data-rkapg="${d.page - 1}" ${d.page <= 1 ? "disabled" : ""} class="btn btn-ghost size-7 grid place-items-center disabled:opacity-40" aria-label="Previous page">${ph("caret-left", "text-[12px]")}</button>
          <button type="button" data-rkapg="${d.page + 1}" ${d.page >= pages ? "disabled" : ""} class="btn btn-ghost size-7 grid place-items-center disabled:opacity-40" aria-label="Next page">${ph("caret-right", "text-[12px]")}</button></div>` : ""}
        ${r && r.kind === "finding" && !isAdmin() ? `<div class="text-[11.5px] text-muted mt-2">Only an admin can change the status.</div>` : ""}
        ${r && r.kind === "exposure" && !isDns ? `<div class="text-[11.5px] text-muted mt-2">This risk clears by itself when a later scan no longer sees it.</div>` : ""}`;
    }

    async function bulk(me, status) {
      const key = me.key, st = aState(key), r = me.risk;
      const label = { "in-progress": "In progress", accepted: "Accepted (risk accepted)", fixed: "Fixed", open: "Open" }[status];
      try {
        // nothing ticked = every finding this list shows, over all its pages
        const ids = st.sel.size ? [...st.sel] : (await api(`/risks/${encodeURIComponent(key)}/assets?${qs({ status: st.status, evidence: me.kind, q: st.q, target: F.target, ids: 1 })}`)).ids || [];
        if (!ids.length) return;
        if (!(await askConfirm({ title: `Set ${plural(ids.length, "finding")} to ${label}?`, icon: "check-square", verb: "Update",
          body: `${shortName(r.name)}: ${plural(ids.length, "affected endpoint")}. A scan never closes or reopens an accepted finding.` }))) return;
        const res = await api("/vulns/bulk", { method: "POST", body: { ids, status } });
        toast(`${plural(res.updated || 0, "finding")} set to ${label.toLowerCase()}`);
        st.sel.clear(); st.page = 1;
        await load(false);
        if (me.node.isConnected) await fillPanel(me);
      } catch (e) { toast(`Could not update the findings: ${e.message}`, true); }
    }
    const shortName = (t) => (String(t).length > 90 ? String(t).slice(0, 89) + "…" : String(t));
    function selTxt(st) { return st.sel.size ? `${plural(st.sel.size, "ticked finding")}` : st.total === 1 ? "this finding" : `all ${fmt(st.total)} findings`; }

    /* ---------------------------------------------------------------- load */
    async function load(push) {
      const my = ++seq;
      let d;
      try { d = await api(`/risks?${qs({ ...params(), cols: "all" })}`); }
      catch (e) { if (!viewStale(v) && $("#rk-body", v)) $("#rk-body", v).innerHTML = emptyRow(COLS.length, `Could not load risks: ${e.message}`); return; }
      if (my !== seq || viewStale(v)) return;
      D = d;
      syncUrl(push);
      paintBar(); paintSummary(); paintTable();
    }
    const refresh = (push = true) => load(push);
    $("#rk-head", v).addEventListener("click", (e) => { const b = e.target.closest("[data-rkfil]"); if (b) { e.stopPropagation(); EX.openFacet(b, b.dataset.rkfil, fOpts()); } });

    /* ---------------------------------------------------------------- events */
    $("#rk-q", v).addEventListener("input", (e) => { clearTimeout(timer); timer = setTimeout(() => { F.q = e.target.value.trim(); refresh(false); }, 250); });
    $("#rk-csv", v).onclick = () => EX.download(`/risks?${qs({ ...params(), format: "csv" })}`, `${fmt((D && D.total) || 0)} risk types`);
    v.addEventListener("click", (e) => {
      const t = e.target.closest("button, a, input, tr[data-rkrow]");
      if (!t || !v.contains(t)) return;
      const ds = t.dataset;
      if (ds.rkev) { F.evidence = ds.rkev; Object.keys(AS).forEach((x) => delete AS[x]); return refresh(); }
      if (ds.rkkev) { const off = F.kev && F.evidence === ds.rkkev; F.kev = !off; F.evidence = off ? "active" : ds.rkkev; Object.keys(AS).forEach((x) => delete AS[x]); return refresh(); }
      if (ds.rkpass) { F.evidence = "passive"; if (ds.rkpass === "kev") F.kev = true; else F.severity = ["critical"]; Object.keys(AS).forEach((x) => delete AS[x]); return refresh(); }
      if (ds.rkf) { F[ds.rkf] = !F[ds.rkf]; return refresh(); }
      if (ds.rksev) { const i = F.severity.indexOf(ds.rksev); i < 0 ? F.severity.push(ds.rksev) : F.severity.splice(i, 1); return refresh(); }
      if (ds.rkcat) { const i = F.category.indexOf(ds.rkcat); i < 0 ? F.category.push(ds.rkcat) : F.category.splice(i, 1); return refresh(); }
      if (ds.rksort) { const s = curSort(); if (s === ds.rksort) F.dir = (D.dir === "asc" ? "desc" : "asc"); else { F.dir = ["name", "category", "sla"].includes(ds.rksort) ? "asc" : "desc"; } F.sort = ds.rksort; return refresh(); }
      if (ds.rkopen) return openRisk(ds.rkopen);
      const tr = t.closest("tr[data-rkrow]");
      if (tr && t === tr) openRisk(tr.dataset.rkrow);
    });
    v.addEventListener("keydown", (e) => { const tr = e.target.closest && e.target.closest("tr[data-rkrow]"); if (tr && e.target === tr && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openRisk(tr.dataset.rkrow); } });
    function onPanelClick(e, me) {
      const t = e.target.closest("button, input"); if (!t) return;
      const ds = t.dataset, st = aState(me.key), node = me.node;
      if (ds.rkclose != null) return me.close();
      if (ds.rkacsv != null) return EX.download(`/risks/${encodeURIComponent(me.key)}/assets?${qs({ status: st.status, evidence: me.kind, q: st.q, target: F.target, format: "csv" })}`, "the affected assets");
      if (ds.rkas) { st.status = ds.rkas; st.touched = true; st.page = 1; st.sel.clear(); return loadAssets(me); }
      if (ds.rkapg) { st.page = +ds.rkapg; return loadAssets(me); }
      if (ds.rkpick != null) { t.checked ? st.sel.add(+ds.rkpick) : st.sel.delete(+ds.rkpick); return paintSel(node, st); }
      if (ds.rkall != null) { node.querySelectorAll("[data-rkpick]").forEach((c) => { c.checked = t.checked; t.checked ? st.sel.add(+c.dataset.rkpick) : st.sel.delete(+c.dataset.rkpick); }); return paintSel(node, st); }
      if (ds.rkselclear != null) { st.sel.clear(); return loadAssets(me); }
      if (ds.rkbulkset) return bulk(me, ds.rkbulkset);
    }
    function onPanelInput(e, me) {
      const inp = e.target.closest("[data-rkaq]"); if (!inp) return;
      const st = aState(me.key);
      clearTimeout(st.timer); st.timer = setTimeout(() => { st.q = inp.value.trim(); st.page = 1; st.sel.clear(); loadAssets(me).then(() => { const n = me.node.querySelector("[data-rkaq]"); if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } }); }, 250);
    }
    function paintSel(node, st) {
      const n = node.querySelector("[data-rkseln]"); if (n) n.textContent = selTxt(st);
      const c = node.querySelector("[data-rkselclear]"); if (c) c.classList.toggle("hidden", !st.sel.size);
    }

    await load(false);
    if (openKey && !viewStale(v)) openRisk(openKey);   // a link straight to one risk, listed or not
  }

  VIEWS.risks = risksView;
  if (!NAV.some((n) => n[0] === "risks")) {
    const at = NAV.findIndex((n) => n[0] === "vulns");
    NAV.splice(at < 0 ? NAV.length : at, 0,
      ["risks", "Risks", "Risk", "shield-warning", "Findings and exposures grouped by risk type — how many assets each one touches, what is new and what to fix first."]);
  }
})();
