/* policies.js — Scan Policies profile comparison + command preview, and the Settings page search / defaults.
   Loads after policy.js. Backend: GET /api/easm/policies/preview and GET /api/easm/settings/catalog
   (easm/ui_policies.py, read-only). policy.js calls window.POLUI to draw the comparison and each stage's commands;
   the Settings view from app.js is wrapped (not replaced) to add search, groups and default-vs-changed marks. */
(function () {
  const STAGE_CMD = { passive: ["passive"], ports: ["ports"], engines: ["ports"], verify: ["verify"], nmap_mode: ["verify"],
    udp: ["udp"], katana: ["katana"], web: ["web"], screenshots: ["screenshots"], mirror: ["mirror"], identity: ["identity"], deep: ["deep"] };
  const STAGE_LABEL = { passive: "Passive recon", ports: "Port discovery", verify: "Nmap verification", udp: "UDP services",
    katana: "Crawl (hakrawler)", web: "Web / TLS", screenshots: "Landing-page screenshots", mirror: "Site mirror", identity: "Ownership", deep: "Deep scan" };
  const LIMIT_NAME = { host_timeout: "per host", nmap_script_timeout: "per script", udp_host_timeout: "per host", curl_timeout: "curl", whatweb_timeout: "whatweb" };
  const secs = (v) => (v === "" || v == null ? "by mode" : `${v} s`);
  const DOC = () => window.TOOLDOC || { tools: {}, parse: () => ({ items: [] }) };

  /* ---------------------------------------------------------------- one command, as a read-only preview */
  function cmdBlock(c) {
    const isCmd = c.kind === "cmd";
    const parsed = isCmd ? DOC().parse(c.cmd) : { items: [] };
    const lim = (c.limits || []).map((l) => `<span class="inline-flex items-center gap-1 rounded-md border border-border bg-surface px-1.5 py-0.5 text-[11px] ${l.changed ? "text-warn" : "text-fg2"}" title="${esc(l.what)} · setting ${esc(l.key)}${l.changed ? ` · default ${esc(secs(l.default))}` : ""}">${ph("timer", "text-[12px]")}${(c.limits || []).length > 1 ? `<span class="text-muted">${esc(LIMIT_NAME[l.key] || l.key.replace(/_timeout$/, ""))}</span> ` : ""}${esc(l.value === "" && l.effective ? `${l.effective} s` : secs(l.value))}${l.changed ? " · changed" : ""}</span>`).join("");
    return `<div class="rounded-lg border border-border overflow-hidden">
      <div class="px-3 py-2 flex flex-wrap items-center gap-2 bg-surface2/70 border-b border-border/70">
        <span class="text-[12.5px] font-semibold text-fg">${esc(c.tool || "")}</span>
        <span class="rounded px-1.5 py-0.5 text-[10.5px] font-medium ${isCmd ? "bg-accent/10 text-accent" : "bg-good/10 text-good"}">${isCmd ? "runs on the scanner" : "API call · no packets to the target"}</span>
        ${c.note ? `<span class="text-[11.5px] text-muted min-w-0 truncate max-w-[52ch]" title="${esc(c.note)}">${esc(c.note)}</span>` : ""}
        <span class="ml-auto flex flex-wrap items-center gap-1.5">${lim}<button type="button" data-pvcopy="${esc(c.cmd)}" class="inline-flex items-center gap-1 h-6 px-1.5 rounded text-[11.5px] text-accent hover:bg-accent/10">${ph("copy", "text-[12px]")}Copy</button></span></div>
      <pre class="cmd-pre m-0 bg-fg text-surface px-3 py-2.5 text-[11.5px] leading-relaxed whitespace-pre-wrap break-all max-h-[150px] overflow-auto">${isCmd ? '<span class="opacity-60">$ </span>' : ""}${esc(c.cmd)}</pre>
      ${parsed.items.length ? `<details class="group/a border-t border-border/60"><summary class="list-none cursor-pointer px-3 py-1.5 text-[11.5px] font-medium text-fg2 hover:bg-surface2 flex items-center gap-1.5">${ph("caret-right", "text-[11px] transition-transform group-open/a:rotate-90")}Arguments explained <span class="text-muted font-normal">(${parsed.items.length})</span></summary>
        <table data-native-filters="1" class="w-full table-fixed text-[11.5px]"><colgroup><col style="width:24%"><col style="width:30%"><col></colgroup><tbody>${parsed.items.map((x) => `<tr class="border-t border-border/50 align-top"><td class="pl-3 pr-2 py-1.5 font-mono break-all ${x.flag ? "text-accent" : "text-muted"}">${x.flag ? esc(x.flag) : "target"}</td><td class="px-2 py-1.5 font-mono break-all"><span class="block max-h-[72px] overflow-y-auto">${x.value != null ? esc(x.value) : ""}</span></td><td class="pr-3 py-1.5 text-fg2 whitespace-normal">${esc(x.meaning || "")}</td></tr>`).join("")}</tbody></table></details>` : ""}</div>`;
  }

  function bindCopy(root) {
    root.querySelectorAll("[data-pvcopy]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); navigator.clipboard?.writeText(b.dataset.pvcopy); toast("Command copied"); });
  }

  /* ---------------------------------------------------------------- nmap modes side by side */
  function nmapModes(modes, current) {
    if (!modes || !modes.length) return "";
    const yes = (b) => b ? `<span class="text-good">${ph("check", "text-[12px]")} yes</span>` : `<span class="text-muted">no</span>`;
    const rows = [
      ["OS guess (-O)", (m) => yes(m.os_guess)],
      ["Version probes", (m) => esc(m.version)],
      ["nmap default scripts", (m) => yes(m.default_scripts)],
      ["NSE scripts in --script", (m) => esc(String(m.scripts))],
      ["--script-timeout", (m) => `<span class="font-mono">${esc(m.script_timeout)}</span>`],
      ["--host-timeout", (m) => `<span class="font-mono">${esc(m.host_timeout)}</span>`],
    ];
    const col = (m) => m.key === current ? "bg-accent/[.06]" : "";
    return `<div class="mt-7 pt-6 border-t border-border/70">
      <div class="mb-3"><h3 class="text-[13.5px] font-semibold text-fg">Nmap modes</h3><p class="text-[12.5px] text-muted mt-0.5">What changes between the three modes, read from the verification command each one builds.</p></div>
      <div class="overflow-x-auto rounded-lg border border-border"><table data-native-filters="1" class="w-full min-w-[520px] text-[12px]">
        <thead><tr class="text-left"><th class="px-3 py-2 font-medium text-muted w-[34%]"></th>${modes.map((m) => `<th class="px-3 py-2 font-semibold ${col(m)} ${m.key === current ? "text-accent" : "text-fg"}">${esc(m.label)}${m.key === current ? ` <span class="ml-1 rounded-full bg-accent/10 px-1.5 py-0.5 text-[10.5px] font-semibold text-accent">this policy</span>` : ""}</th>`).join("")}</tr></thead>
        <tbody>${rows.map(([l, f]) => `<tr class="border-t border-border/60"><td class="px-3 py-2 text-fg2">${l}</td>${modes.map((m) => `<td class="px-3 py-2 text-fg2 ${col(m)}">${f(m)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></div>`;
  }

  /* ---------------------------------------------------------------- the commands of one stage */
  function stageCommands(commands, stageKeys, opts = {}) {
    const steps = [...new Set(stageKeys.flatMap((k) => STAGE_CMD[k] || []))];
    const blocks = steps.flatMap((s) => (commands[s] || []).map((c) => ({ ...c, step: s })));
    const head = `<div class="flex flex-wrap items-end gap-2 mb-3"><div><h3 class="text-[13.5px] font-semibold text-fg">Command preview <span class="ml-1 rounded-full bg-surface2 px-2 py-0.5 text-[11px] font-medium text-muted align-middle">preview</span></h3>
      <p class="text-[12.5px] text-muted mt-0.5">${opts.dirty ? "For the policy as edited (not saved yet). " : ""}Built by the scanner's own command builders; &lt;host&gt;, &lt;range&gt;, &lt;domain&gt; and &lt;url&gt; stand for the real targets. ${ph("timer", "text-[12px] align-[-1px]")} = the tool's time limit (Connectors page).</p></div></div>`;
    if (!blocks.length) return head + `<div class="rounded-lg border border-dashed border-border px-4 py-5 text-[12.5px] text-muted">Nothing runs in this stage with the current choices.</div>`;
    return head + `<div class="space-y-2.5">${blocks.map(cmdBlock).join("")}</div>`;
  }

  /* ---------------------------------------------------------------- Basic / Standard / Complete side by side */
  function compareCard(pv, ctx) {
    if (!pv || !pv.profiles) return "";
    const P = pv.profiles;
    const now = ctx.now;
    const hl = (p) => p.key === now ? "bg-accent/[.05]" : "";
    const head = (p) => {
      const isCur = p.key === now;
      return `<th scope="col" class="px-4 pt-4 pb-3 align-top text-left font-normal ${hl(p)} ${isCur ? "border-t-2 border-accent" : "border-t-2 border-transparent"}">
        <div class="flex flex-wrap items-center gap-2"><span class="text-[15px] font-semibold text-fg">${esc(p.label)}</span>
          ${isCur ? `<span class="inline-flex items-center gap-1 rounded-full bg-accent px-2 py-0.5 text-[10.5px] font-semibold text-white">${ph("check", "text-[11px]")}Current</span>` : ""}</div>
        <div class="text-[12px] text-muted mt-0.5">${esc(p.speed)}${p.designed_for ? ` · made for ${esc(p.designed_for)}` : ""}</div>
        <div class="mt-3 flex flex-wrap gap-1.5">
          ${isCur ? `<span class="inline-flex items-center h-8 px-3 rounded-lg bg-surface2 text-[12.5px] font-medium text-muted">In use</span>`
            : ctx.canEdit ? `<button type="button" data-switchprofile="${esc(p.key)}" class="btn btn-accent h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5" title="Save the ${esc(p.label)} profile to the ${esc(ctx.curLabel)}">${ph("arrows-left-right", "text-[13px]")}Use ${esc(p.label)}</button>`
            : ""}
          <button type="button" data-pvprofile="${esc(p.key)}" class="btn btn-ghost h-8 px-2.5 text-[12.5px] inline-flex items-center gap-1.5 border border-border" title="Every command this profile runs">${ph("terminal-window", "text-[14px]")}Commands</button></div></th>`;
    };
    const cell = (p, st) => {
      const c = (p.cells || {})[st.key] || { on: false, text: "Off" };
      const count = c.of ? `<span class="ml-1 rounded bg-surface2 px-1 text-[10.5px] text-muted tnum">${c.n}/${c.of}</span>` : "";
      return `<td class="px-4 py-2.5 align-top ${hl(p)}"><div class="flex items-start gap-1.5">${c.on ? ph("check-circle-fill", "text-[14px] text-good mt-px shrink-0") : ph("minus-circle", "text-[14px] text-muted/60 mt-px shrink-0")}
        <span class="min-w-0 break-words whitespace-normal ${c.on ? "text-fg2" : "text-muted"}">${esc(c.text)}${c.on ? count : ""}</span></div></td>`;
    };
    const extra = [
      ["Time for ~1,000 IPs", (p) => `<span class="text-muted italic" title="${esc(pv.timing_note || "")}">${esc(p.time_1000_ips)}</span>`],
    ];
    const custom = now === "custom";
    /* phones: one collapsible block per profile, the current one open */
    const mobileProfile = (p) => {
      const isCur = p.key === now;
      const rows = (pv.stages || []).map((st) => { const c = (p.cells || {})[st.key] || { on: false, text: "Off" };
        return `<div class="flex items-start gap-3 py-2 border-t border-border/50"><span class="w-[118px] shrink-0 text-[12px] font-medium text-fg2">${esc(st.label)}</span><span class="min-w-0 flex-1 flex items-start gap-1.5 text-[12px] ${c.on ? "text-fg2" : "text-muted"}">${c.on ? ph("check-circle-fill", "text-[13px] text-good mt-px shrink-0") : ph("minus-circle", "text-[13px] text-muted/60 mt-px shrink-0")}<span class="min-w-0 break-words">${esc(c.text)}</span></span></div>`; }).join("");
      return `<details class="group/p px-4 py-3 ${isCur ? "bg-accent/[.04]" : ""}" ${isCur ? "open" : ""}><summary class="list-none cursor-pointer flex items-center gap-2">
          ${ph("caret-right", "text-[12px] text-muted transition-transform group-open/p:rotate-90")}<span class="text-[14px] font-semibold text-fg">${esc(p.label)}</span>
          ${isCur ? `<span class="rounded-full bg-accent px-2 py-0.5 text-[10.5px] font-semibold text-white">Current</span>` : ""}<span class="ml-auto text-[11.5px] text-muted truncate">${esc(p.speed)}</span></summary>
        <div class="mt-2">${p.designed_for ? `<div class="text-[12px] text-muted mb-2">Made for ${esc(p.designed_for)}</div>` : ""}${rows}
          <div class="flex items-start gap-3 py-2 border-t border-border/50"><span class="w-[118px] shrink-0 text-[12px] font-medium text-fg2">Time for ~1,000 IPs</span><span class="text-[12px] italic text-muted">${esc(p.time_1000_ips)}</span></div>
          <div class="flex flex-wrap gap-2 pt-2">${!isCur && ctx.canEdit ? `<button type="button" data-switchprofile="${esc(p.key)}" class="btn btn-accent h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5">${ph("arrows-left-right", "text-[13px]")}Use ${esc(p.label)}</button>` : ""}
            <button type="button" data-pvprofile="${esc(p.key)}" class="btn btn-ghost h-8 px-2.5 text-[12.5px] inline-flex items-center gap-1.5 border border-border">${ph("terminal-window", "text-[14px]")}Commands</button></div></div></details>`;
    };
    return `<section class="card overflow-hidden" id="pol-compare">
      <div class="px-5 py-4 flex flex-wrap items-start gap-3 border-b border-border">
        <div class="min-w-0 flex-1 basis-[300px]"><h2 class="text-[14.5px] font-semibold text-fg">Scan profiles</h2>
          <p class="text-[12.5px] text-muted mt-0.5">${custom ? `The ${esc(ctx.curLabel)} matches no profile (edited by hand). ` : ""}Stage by stage, what each profile runs. “Use” saves that profile to the ${esc(ctx.curLabel)}.</p></div>
        <span class="inline-flex items-center gap-1.5 text-[11.5px] text-muted">${ph("info", "text-[13px]")}Scan times for ~1,000 IPs are not measured, so none is shown</span></div>
      <div class="md:hidden divide-y divide-border">${P.map((p) => mobileProfile(p)).join("")}</div>
      <div class="hidden md:block overflow-x-auto"><table data-native-filters="1" class="w-full min-w-[820px] table-fixed text-[12.5px]">
        <colgroup><col style="width:190px">${P.map(() => "<col>").join("")}</colgroup>
        <thead><tr><th class="px-4 pt-4 pb-3 text-left align-bottom text-[11px] font-semibold uppercase tracking-[.06em] text-muted border-t-2 border-transparent">Stage</th>${P.map(head).join("")}</tr></thead>
        <tbody>${(pv.stages || []).map((st) => `<tr class="border-t border-border/60"><th scope="row" class="px-4 py-2.5 text-left align-top font-medium text-fg2">${esc(st.label)}</th>${P.map((p) => cell(p, st)).join("")}</tr>`).join("")}
          ${extra.map(([l, f]) => `<tr class="border-t border-border/60"><th scope="row" class="px-4 py-2.5 text-left align-top font-medium text-fg2">${l}</th>${P.map((p) => `<td class="px-4 py-2.5 ${hl(p)}">${f(p)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></section>`;
  }

  /* ---------------------------------------------------------------- every command of one profile, in a drawer */
  function openProfileCommands(prof, pv) {
    document.querySelectorAll(".pol-cmd-drawer").forEach((e) => e.remove());
    const order = ["passive", "ports", "verify", "udp", "katana", "web", "screenshots", "mirror", "identity", "deep"];
    const sections = order.filter((s) => (prof.commands[s] || []).length).map((s) => `<section><h3 class="text-[12.5px] font-semibold text-fg mb-2">${esc(STAGE_LABEL[s] || s)}</h3><div class="space-y-2">${prof.commands[s].map(cmdBlock).join("")}</div></section>`).join("");
    const lims = (pv.time_limits || []);
    const dr = document.createElement("div");
    dr.className = "pol-cmd-drawer fixed inset-0 z-[80] flex justify-end";
    dr.innerHTML = `<div data-x class="absolute inset-0 bg-black/30"></div>
      <aside class="relative h-full w-full max-w-[860px] bg-surface shadow-2xl overflow-y-auto" role="dialog" aria-label="${esc(prof.label)} profile commands">
        <div class="sticky top-0 z-[1] bg-surface border-b border-border px-5 py-4 flex items-start gap-3">
          <span class="size-10 rounded-xl grid place-items-center shrink-0 bg-accent/10 text-accent">${ph("terminal-window", "text-[20px]")}</span>
          <div class="flex-1 min-w-0"><div class="text-[16px] font-semibold text-fg">${esc(prof.label)} profile <span class="ml-1 rounded-full bg-surface2 px-2 py-0.5 text-[11px] font-medium text-muted align-middle">preview</span></div>
            <div class="text-[12px] text-fg2 mt-0.5">${esc(prof.port_range)}${prof.nmap_mode ? ` · nmap ${esc(prof.nmap_mode)} mode` : ""}</div></div>
          <button type="button" data-x class="size-8 grid place-items-center rounded-lg hover:bg-surface2" aria-label="Close">${ph("x", "text-[15px]")}</button></div>
        <div class="p-5 space-y-6">
          <p class="text-[12px] text-muted">${Object.entries(pv.placeholders || {}).map(([k, v]) => `<span class="font-mono text-fg2">${esc(k)}</span> ${esc(v)}`).join(" · ")}</p>
          ${sections}
          ${nmapModes(pv.nmap_modes, prof.nmap_mode)}
          <section class="pt-2"><h3 class="text-[12.5px] font-semibold text-fg mb-2">Per-tool time limits</h3>
            <div class="overflow-x-auto rounded-lg border border-border"><table data-native-filters="1" class="w-full text-[12px]"><thead><tr class="text-left text-muted"><th class="px-3 py-2 font-medium">Tool</th><th class="px-3 py-2 font-medium">Limit</th><th class="px-3 py-2 font-medium">Setting</th><th class="px-3 py-2 font-medium">What it bounds</th></tr></thead>
              <tbody>${lims.map((l) => `<tr class="border-t border-border/60"><td class="px-3 py-1.5 text-fg">${esc(l.tool)}</td><td class="px-3 py-1.5 tnum ${l.changed ? "text-warn font-medium" : "text-fg2"}">${esc(secs(l.value))}${l.changed ? ` <span class="text-muted font-normal">(default ${esc(secs(l.default))})</span>` : ""}</td><td class="px-3 py-1.5 font-mono text-[11px] text-muted">${esc(l.key)}</td><td class="px-3 py-1.5 text-fg2 whitespace-normal">${esc(l.what)}</td></tr>`).join("")}</tbody></table></div>
            <p class="text-[11.5px] text-muted mt-2">Edited on the <a href="#connectors" class="text-accent hover:underline">Connectors</a> page.</p></section></div></aside>`;
    document.body.appendChild(dr);
    const close = () => { dr.remove(); document.removeEventListener("keydown", onKey); };
    const onKey = (e) => { if (e.key === "Escape") close(); };
    dr.querySelectorAll("[data-x]").forEach((x) => x.onclick = close);
    document.addEventListener("keydown", onKey);
    window.addEventListener("hashchange", close, { once: true });
    bindCopy(dr);
  }

  window.POLUI = { compareCard, stageCommands, nmapModes, openProfileCommands, bindCopy, cmdBlock };

  /* ================================================================ Scan Profiles: builder + CRUD (route #policies)
     Replaces the old fixed preset matrix. A left list of the operator's SAVED profiles and a right builder/editor:
     tick the tools and stages a scan should run, then save it with a name. One default profile ("Custom") always
     exists. Full CRUD. The cadence policies (On-demand / Weekly) and the weekly schedule are set from a compact card.
     Backend: GET/POST/PUT/DELETE /api/easm/scan-profiles over easm/policy.py. */
  const PB_SWEEP = { off: "Off (passive only)", top: "Top + major + known-open", auto: "Auto (top, full when due)", full: "All 65,535 ports" };
  const PB_DEEP = { off: "Off", due: "When due", on: "Every run" };
  const PB_NEEDS_VERIFY = ["udp", "katana", "web", "screenshots", "mirror"];
  const PB_TOOL_KEYS = ["passive", "engines", "web", "reputation_feeds", "osint_sources"];
  const PB_GROUPS = [
    ["Port discovery", ["engines", "ports", "verify", "nmap_mode"]],
    ["Services & vulnerabilities", ["udp", "katana", "nuclei"]],
    ["Web & TLS", ["web"]],
    ["Passive recon", ["passive"]],
    ["Snapshots & mirror", ["screenshots", "mirror"]],
    ["Enrichment", ["identity", "deep"]],
  ];
  const pbClone = (o) => JSON.parse(JSON.stringify(o));
  const pbOn = (p, k) => k === "nmap_mode" ? !!p.verify : PB_TOOL_KEYS.includes(k) ? (p[k] || []).length > 0 : (k === "ports" || k === "deep") ? p[k] !== "off" : !!p[k];
  /* keep a profile runnable while it is edited — the server refuses the same combinations (policy.validate) */
  function pbSettle(p, key) {
    if (PB_NEEDS_VERIFY.includes(key) && pbOn(p, key) && !p.verify) p.verify = true;
    if (key === "engines" && !p.engines.length) p.ports = "off";
    if (key === "ports" && p.ports === "off") p.verify = false;
    if (p.verify && p.ports === "off") p.ports = "top";
    if (p.ports !== "off" && !p.engines.length) p.engines = ["masscan"];
    if (!p.verify) PB_NEEDS_VERIFY.forEach((k) => { p[k] = k === "web" ? [] : false; });
    if (p.ports === "off" && !(p.passive || []).length) p.passive = ["internetdb"];
  }
  const pbSw = (on, attrs, dis) => `<label class="relative inline-flex items-center ${dis ? "cursor-not-allowed opacity-60" : "cursor-pointer"} shrink-0"><input type="checkbox" ${attrs} ${on ? "checked" : ""} ${dis ? "disabled" : ""} class="sr-only peer"/><span class="block w-8 h-[18px] rounded-full bg-[#dfe3ea] peer-checked:bg-accent transition-colors"></span><span class="pointer-events-none absolute left-[2px] top-[2px] size-[14px] rounded-full bg-white shadow-sm transition-transform peer-checked:translate-x-[14px]"></span></label>`;
  const PB_SEL = "h-8 rounded-lg border border-border bg-surface px-2.5 text-[12.5px] text-fg outline-none focus:border-accent";

  async function profilesView(v) {
    let d;
    try { d = await api("/scan-profiles"); } catch (e) { v.innerHTML = `<div class="card p-6 text-crit text-[13px]">${esc(e.message)}</div>`; return; }
    if (typeof viewStale === "function" && viewStale(v)) return;
    const canEdit = (typeof AUTH === "undefined") || !AUTH.user || AUTH.user.role === "admin";
    const byKey = Object.fromEntries((d.steps || []).map((s) => [s.key, s]));
    let ed = null;   // the profile being edited: {key|null, name, description, steps}

    const pick = (key) => { const pr = (d.profiles || []).find((x) => x.key === key); return pr ? { key: pr.key, name: pr.name, description: pr.description || "", steps: pbClone(pr.steps) } : null; };
    ed = pick((state.routeQuery || {}).profile) || pick(((d.profiles || [])[0] || {}).key);

    const summarize = (p) => {
      const parts = [p.ports === "off" ? "passive only" : p.ports === "full" ? "full sweep" : p.ports === "auto" ? "auto sweep" : "top ports"];
      if (p.verify) parts.push("nmap " + (p.nmap_mode || "standard"));
      ["udp", "katana", "nuclei", "screenshots", "mirror"].forEach((k) => { if (p[k]) parts.push((byKey[k] ? byKey[k].label : k).toLowerCase().replace(" & page screenshots", "").replace("landing-page ", "")); });
      if ((p.web || []).length) parts.push(plural(p.web.length, "web tool"));
      if (p.deep !== "off") parts.push("deep " + p.deep);
      return parts.join(" · ");
    };

    /* ---- the step controls of the builder ---- */
    const toolsBlock = (p, step) => {
      const chosen = new Set(p[step.key] || []), labels = step.tool_labels || {};
      const pills = step.tools.map((t) => { const on = chosen.has(t);
        return `<button type="button" data-tt="${step.key}" data-tool="${esc(t)}" ${canEdit ? "" : "disabled"} class="inline-flex items-center gap-1.5 h-8 px-2.5 rounded-lg border text-[12px] font-medium transition-colors ${on ? "border-accent/40 bg-accent/10 text-accent" : "border-border bg-surface text-fg2 hover:border-borderStrong"} ${canEdit ? "" : "opacity-60 cursor-not-allowed"}">${on ? ph("check", "text-[12px]") : ph("plus", "text-[12px] text-muted")}${esc(labels[t] || t)}</button>`; }).join("");
      const tools = canEdit ? `<span class="ml-auto inline-flex gap-1"><button type="button" data-tall="${step.key}" class="h-7 px-2 rounded-md text-[11.5px] text-muted hover:bg-surface2">All</button><button type="button" data-tnone="${step.key}" class="h-7 px-2 rounded-md text-[11.5px] text-muted hover:bg-surface2">None</button></span>` : "";
      return `<div class="py-3 border-t border-border/50 first:border-t-0 first:pt-0">
        <div class="flex items-center gap-2 mb-1.5"><span class="text-[13px] font-medium text-fg">${esc(step.label)}</span><span class="rounded-full bg-surface2 px-1.5 py-0.5 text-[10.5px] text-muted tnum">${chosen.size}/${step.tools.length}</span>${tools}</div>
        ${step.what ? `<p class="text-[11.5px] text-muted leading-snug mb-2 max-w-[90ch]">${esc(step.what)}</p>` : ""}
        <div class="flex flex-wrap gap-1.5">${pills}</div>${subBlock(p, step.key)}</div>`;
    };
    const subBlock = (p, key) => {
      if (key !== "passive") return "";
      let out = "";
      [["reputation", "reputation_feeds"], ["osint", "osint_sources"]].forEach(([need, sk]) => {
        if (!(p.passive || []).includes(need)) return;
        const step = byKey[sk]; if (!step) return;
        const chosen = new Set(p[sk] || []), labels = step.tool_labels || {};
        out += `<div class="mt-3 ml-1 pl-3 border-l-2 border-border/70"><div class="flex items-center gap-2 mb-1.5"><span class="text-[11.5px] font-medium text-fg2">${esc(step.label)}</span><span class="text-[10.5px] text-muted tnum">${chosen.size}/${step.tools.length}</span></div>
          <div class="flex flex-wrap gap-1.5">${step.tools.map((t) => { const on = chosen.has(t);
            return `<button type="button" data-tt="${sk}" data-tool="${esc(t)}" ${canEdit ? "" : "disabled"} class="inline-flex items-center gap-1 h-7 px-2 rounded-md border text-[11.5px] ${on ? "border-accent/40 bg-accent/10 text-accent" : "border-border bg-surface text-fg2 hover:border-borderStrong"}">${on ? ph("check", "text-[11px]") : ph("plus", "text-[11px] text-muted")}${esc(labels[t] || t)}</button>`; }).join("")}</div></div>`;
      });
      return out;
    };
    const stepRow = (p, k) => {
      const step = byKey[k]; if (!step || step.removed) return "";
      if (step.type === "tools") return toolsBlock(p, step);
      let ctrl = "";
      if (step.type === "bool") ctrl = pbSw(!!p[k], `data-sb="${k}" aria-label="${esc(step.label)}"`, !canEdit);
      else if (step.type === "ports") ctrl = `<select data-ss="${k}" class="${PB_SEL}" ${canEdit ? "" : "disabled"} aria-label="Port sweep">${Object.entries(PB_SWEEP).map(([kk, l]) => `<option value="${kk}" ${p.ports === kk ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>`;
      else if (step.type === "choice") ctrl = `<select data-ss="${k}" class="${PB_SEL}" ${(canEdit && !(k === "nmap_mode" && !p.verify)) ? "" : "disabled"} aria-label="${esc(step.label)}">${Object.entries(step.choices || {}).map(([kk, l]) => `<option value="${kk}" ${p[k] === kk ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>`;
      else if (step.type === "deep") ctrl = `<select data-ss="${k}" class="${PB_SEL}" ${canEdit ? "" : "disabled"} aria-label="Deep scan">${Object.entries(PB_DEEP).map(([kk, l]) => `<option value="${kk}" ${p.deep === kk ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>`;
      return `<div class="flex items-start gap-3 py-3 border-t border-border/50 first:border-t-0 first:pt-0">
        <div class="min-w-0 flex-1"><div class="text-[13px] font-medium text-fg">${esc(step.label)}</div>${step.what ? `<p class="text-[11.5px] text-muted leading-snug mt-0.5 max-w-[80ch]">${esc(step.what)}</p>` : ""}</div>
        <div class="shrink-0 pt-0.5">${ctrl}</div></div>`;
    };
    const controlsHtml = (p) => PB_GROUPS.map(([title, keys]) => {
      const rows = keys.map((k) => stepRow(p, k)).filter(Boolean).join("");
      return rows ? `<section class="rounded-xl border border-border bg-surface p-4"><div class="text-[11px] font-semibold uppercase tracking-[.06em] text-muted mb-2">${esc(title)}</div>${rows}</section>` : "";
    }).join("");

    const origOf = () => ed && ed.key ? (d.profiles || []).find((x) => x.key === ed.key) : null;
    const isDirty = () => { if (!ed) return false; if (!ed.key) return true; const o = origOf(); return !o || ed.name !== o.name || (ed.description || "") !== (o.description || "") || JSON.stringify(ed.steps) !== JSON.stringify(o.steps); };

    const builder = () => {
      if (!ed) return `<div class="card p-10 text-center text-[13px] text-muted">${canEdit ? "Create a profile with “New profile”." : "No profile selected."}</div>`;
      const p = ed.steps, isNew = !ed.key, dirty = isDirty();
      return `<section class="card overflow-hidden">
        <div class="px-5 py-4 border-b border-border">
          <div class="flex flex-wrap items-center gap-2">
            <input id="pb-name" value="${esc(ed.name)}" ${canEdit ? "" : "disabled"} placeholder="Profile name" maxlength="80" class="flex-1 min-w-[180px] h-10 rounded-lg border border-border bg-surface px-3 text-[15px] font-semibold text-fg outline-none focus:border-accent"/>
            ${canEdit ? `<div class="flex items-center gap-1.5">
              ${isNew ? "" : `<button type="button" id="pb-dup" class="h-9 px-3 inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface text-[12.5px] font-medium text-fg2 hover:border-borderStrong">${ph("copy", "text-[13px]")}Duplicate</button>`}
              ${isNew ? "" : `<button type="button" id="pb-del" class="h-9 px-3 inline-flex items-center gap-1.5 rounded-lg border border-crit/30 text-crit text-[12.5px] font-medium hover:bg-crit/10">${ph("trash", "text-[13px]")}Delete</button>`}
              <button type="button" id="pb-save" class="btn btn-accent h-9 px-4 inline-flex items-center gap-1.5 text-[12.5px] ${dirty ? "" : "opacity-50 pointer-events-none"}">${ph("check", "text-[13px]")}${isNew ? "Create profile" : "Save"}</button></div>`
              : `<span class="text-[12px] text-muted inline-flex items-center gap-1.5">${ph("lock-simple", "text-[13px]")}Admin only</span>`}
          </div>
          <input id="pb-desc" value="${esc(ed.description || "")}" ${canEdit ? "" : "disabled"} placeholder="Short description (optional)" maxlength="600" class="mt-2 w-full h-9 rounded-lg border border-border bg-surface px-3 text-[12.5px] text-fg2 outline-none focus:border-accent"/>
          <div class="mt-2 text-[11.5px] text-muted">${esc(summarize(p))}</div>
        </div>
        <div class="p-5 grid md:grid-cols-2 gap-3">${controlsHtml(p)}</div>
      </section>`;
    };

    const leftList = () => {
      const items = (d.profiles || []).map((pr) => { const active = ed && ed.key === pr.key;
        const use = []; if (pr.seed_count) use.push(plural(pr.seed_count, "seed"));
        (pr.cadences || []).forEach((c) => use.push((d.cadences.find((x) => x.key === c) || {}).label || c));
        return `<button type="button" data-pick="${esc(pr.key)}" class="w-full text-left rounded-lg px-3 py-2.5 transition-colors ${active ? "bg-accent/[.08]" : "hover:bg-surface2"}">
          <div class="flex items-center gap-2"><span class="text-[13px] font-medium truncate ${active ? "text-accent" : "text-fg"}">${esc(pr.name)}</span>${pr.key === d.default_key ? `<span class="shrink-0 rounded-full bg-surface2 px-1.5 py-0.5 text-[10px] font-medium text-muted">default</span>` : ""}</div>
          <div class="text-[11px] text-muted truncate mt-0.5">${esc(summarize(pr.steps))}</div>
          ${use.length ? `<div class="text-[10.5px] text-muted/80 mt-0.5 truncate inline-flex items-center gap-1">${ph("link-simple", "text-[10px]")}${esc(use.join(", "))}</div>` : ""}</button>`;
      }).join("");
      return `<div class="card p-2 lg:sticky lg:top-[72px] self-start">
        ${canEdit ? `<button type="button" id="pb-new" class="w-full btn btn-accent h-9 mb-1.5 inline-flex items-center justify-center gap-1.5 text-[12.5px]">${ph("plus", "text-[14px]")}New profile</button>` : ""}
        <div class="space-y-0.5 max-h-[calc(100vh-200px)] overflow-y-auto">${items || `<div class="px-3 py-4 text-[12px] text-muted">No saved profiles.</div>`}</div></div>`;
    };

    const cadenceCard = () => {
      const opts = (cur) => (d.profiles || []).map((pr) => `<option value="${esc(pr.key)}" ${cur === pr.key ? "selected" : ""}>${esc(pr.name)}</option>`).join("");
      const row = (c) => { const cd = d.cadences.find((x) => x.key === c.key) || {}, cur = (d.cadence_profiles || {})[c.key] || "";
        return `<div class="flex flex-wrap items-center gap-3 py-2.5">
          <div class="min-w-[160px] flex-1"><div class="text-[13px] font-medium text-fg">${esc(cd.label || c.key)}</div><div class="text-[11.5px] text-muted">${esc(cd.note || "")}</div></div>
          <label class="inline-flex items-center gap-2 text-[12px] text-fg2">Runs profile
            <select data-cadsel="${c.key}" class="${PB_SEL}" ${canEdit ? "" : "disabled"}><option value="" ${cur ? "" : "selected"}>— keeps its own steps —</option>${opts(cur)}</select></label>
          ${c.key === "weekly" ? `<label class="inline-flex items-center gap-2 text-[12px] text-fg2">Run every week ${pbSw(!!d.weekly_enabled, `id="pb-weekly" aria-label="Run the weekly scan"`, !canEdit)}</label>` : ""}</div>`;
      };
      return `<section class="card p-5"><div class="text-[13px] font-semibold text-fg mb-0.5">Cadence policies</div>
        <p class="text-[12px] text-muted mb-1.5 max-w-[100ch]">Which profile the automatic scans run. On-demand covers every “Scan now” and each new seed; Weekly is the recurring re-check. A seed with its own profile (set on the Scan Console) overrides these.</p>
        <div class="divide-y divide-border/60">${(d.cadences || []).map(row).join("")}</div></section>`;
    };

    function paint() {
      v.innerHTML = `<div class="space-y-4 anim pb-10">
        <section class="card p-5"><div class="flex items-start gap-3">
          <span class="size-10 rounded-xl grid place-items-center shrink-0 bg-accent/10 text-accent">${ph("sliders-horizontal", "text-[20px]")}</span>
          <div class="min-w-0"><h1 class="text-[17px] font-semibold text-fg">Scan profiles</h1>
            <p class="text-[12.5px] text-muted mt-0.5 max-w-[100ch]">Build your own scan profiles — tick the tools and stages a scan should run, then save with a name. Create as many as you like; choose one per seed on the Scan Console, or set which profile each cadence runs below.</p></div></div></section>
        ${cadenceCard()}
        <div class="grid lg:grid-cols-[300px_minmax(0,1fr)] gap-4 items-start">${leftList()}<div id="pb-right">${builder()}</div></div>
      </div>`;
      bind();
    }
    const repaintBuilder = () => { const r = $("#pb-right", v); if (r) { r.innerHTML = builder(); bindBuilder(); } };
    const markDirty = () => { const s = $("#pb-save", v); if (!s) return; const dirty = isDirty(); s.classList.toggle("opacity-50", !dirty); s.classList.toggle("pointer-events-none", !dirty); };

    async function reload(selKey) {
      try { d = await api("/scan-profiles"); } catch (e) { toast(e.message, true); return; }
      if (typeof viewStale === "function" && viewStale(v)) return;
      ed = pick(selKey) || pick(((d.profiles || [])[0] || {}).key);
      paint();
    }
    async function doSave() {
      const name = (ed.name || "").trim(); if (!name) { toast("Give the profile a name", true); return; }
      const s = $("#pb-save", v); if (s) s.style.pointerEvents = "none";
      try {
        const body = { name, description: ed.description || "", steps: ed.steps };
        const r = ed.key ? await api(`/scan-profiles/${encodeURIComponent(ed.key)}`, { method: "PUT", body })
                         : await api("/scan-profiles", { method: "POST", body: { ...body, from: "standard" } });
        toast(ed.key ? "Profile saved" : "Profile created");
        await reload(r.profile.key);
      } catch (e) { toast(e.message, true); if (s) s.style.pointerEvents = ""; }
    }
    async function doDup() { try { const r = await api(`/scan-profiles/${encodeURIComponent(ed.key)}/duplicate`, { method: "POST", body: {} }); toast("Profile duplicated"); await reload(r.profile.key); } catch (e) { toast(e.message, true); } }
    async function doDel() {
      const pr = origOf() || {}, inUse = (pr.seed_count || 0) || (pr.cadences || []).length;
      const where = []; if (pr.seed_count) where.push(plural(pr.seed_count, "seed"));
      (pr.cadences || []).forEach((c) => where.push("the " + ((d.cadences.find((x) => x.key === c) || {}).label || c)));
      if (!(await askConfirm({ title: `Delete “${ed.name}”?`, icon: "trash", danger: true, verb: "Delete profile",
        body: inUse ? `It is used by ${where.join(" and ")}, which will move back to the default (a seed to its cadence policy).` : "This scan profile will be removed." }))) return;
      try { await api(`/scan-profiles/${encodeURIComponent(ed.key)}${inUse ? "?reassign=" : ""}`, { method: "DELETE" }); toast("Profile deleted"); await reload(d.default_key); }
      catch (e) { toast(e.message, true); }
    }

    function bindBuilder() {
      const name = $("#pb-name", v), desc = $("#pb-desc", v);
      if (name) name.oninput = () => { ed.name = name.value; markDirty(); };
      if (desc) desc.oninput = () => { ed.description = desc.value; markDirty(); };
      v.querySelectorAll("[data-sb]").forEach((i) => i.onchange = () => { ed.steps[i.dataset.sb] = i.checked; pbSettle(ed.steps, i.dataset.sb); repaintBuilder(); });
      v.querySelectorAll("[data-ss]").forEach((s) => s.onchange = () => { ed.steps[s.dataset.ss] = s.value; pbSettle(ed.steps, s.dataset.ss); repaintBuilder(); });
      v.querySelectorAll("[data-tt]").forEach((b) => b.onclick = () => { const k = b.dataset.tt, t = b.dataset.tool, set = new Set(ed.steps[k] || []); set.has(t) ? set.delete(t) : set.add(t); ed.steps[k] = byKey[k].tools.filter((x) => set.has(x)); pbSettle(ed.steps, k); repaintBuilder(); });
      v.querySelectorAll("[data-tall]").forEach((b) => b.onclick = () => { const k = b.dataset.tall; ed.steps[k] = pbClone(byKey[k].tools); pbSettle(ed.steps, k); repaintBuilder(); });
      v.querySelectorAll("[data-tnone]").forEach((b) => b.onclick = () => { const k = b.dataset.tnone; ed.steps[k] = []; pbSettle(ed.steps, k); repaintBuilder(); });
      const sv = $("#pb-save", v); if (sv) sv.onclick = doSave;
      const du = $("#pb-dup", v); if (du) du.onclick = doDup;
      const dl = $("#pb-del", v); if (dl) dl.onclick = doDel;
    }
    function bind() {
      const nb = $("#pb-new", v); if (nb) nb.onclick = () => { ed = { key: null, name: "", description: "", steps: pbClone(d.default_steps) }; paint(); };
      v.querySelectorAll("[data-pick]").forEach((b) => b.onclick = () => { ed = pick(b.dataset.pick); paint(); });
      v.querySelectorAll("[data-cadsel]").forEach((s) => s.onchange = async () => {
        const c = s.dataset.cadsel, prev = (d.cadence_profiles || {})[c] || "";
        try { await api("/policies", { method: "PUT", body: { cadence_profiles: { [c]: s.value } } }); d.cadence_profiles[c] = s.value; toast(`${(d.cadences.find((x) => x.key === c) || {}).label || c} updated`); }
        catch (e) { toast(e.message, true); s.value = prev; }
      });
      const wk = $("#pb-weekly", v); if (wk) wk.onchange = async () => {
        try { await api("/policies", { method: "PUT", body: { weekly_enabled: wk.checked } }); d.weekly_enabled = wk.checked; toast(wk.checked ? "Weekly scan switched on" : "Weekly scan switched off"); }
        catch (e) { toast(e.message, true); wk.checked = !wk.checked; }
      };
      bindBuilder();
    }
    paint();
  }
  if (typeof VIEWS !== "undefined") VIEWS.policies = profilesView;   // overrides policy.js (loaded earlier): the new builder page

  /* ================================================================ Settings: search, groups, defaults vs changed */
  const show = (v) => (v === "1" ? "On" : v === "0" ? "Off" : v === "" ? "empty" : v);
  function enhanceSettings(v, cat) {
    const root = v.querySelector(".anim");
    if (!root || !cat || v.querySelector("#st-tools")) return;
    const byKey = Object.fromEntries(cat.settings.map((r) => [r.key, r]));
    const sections = [...root.querySelectorAll(":scope > .space-y-5 > section")];
    sections.forEach((s, i) => { s.id = s.id || `st-sec-${i}`; s.dataset.ssec = "1"; s.classList.add("scroll-mt-24"); });

    /* mark every existing control: its row, its key, its default */
    const ctrls = [...root.querySelectorAll("[data-set]")];
    ctrls.forEach((c) => {
      const row = c.closest(".border-b") || c.closest(".rounded-xl") || c.parentElement;
      if (!row || row.dataset.srow) return;
      const key = c.dataset.set, meta = byKey[key];
      row.dataset.srow = key;
      row.dataset.stext = (row.textContent + " " + key + " " + ((meta || {}).what || "")).toLowerCase();
      const title = row.querySelector(".text-\\[13px\\].font-medium, .text-\\[12\\.5px\\].font-medium");
      if (title && !title.querySelector("[data-skey]")) title.insertAdjacentHTML("beforeend", `<span data-skey class="ml-2 align-middle font-mono text-[10.5px] font-normal text-muted">${esc(key)}</span><span data-sdef="${esc(key)}"></span>`);
    });
    const current = (c) => (c.type === "checkbox" ? (c.checked ? "1" : "0") : c.value);
    const paintDefaults = () => {
      ctrls.forEach((c) => {
        const meta = byKey[c.dataset.set], slot = root.querySelector(`[data-sdef="${CSS.escape(c.dataset.set)}"]`);
        if (!meta || !slot) return;
        const changed = String(current(c)) !== String(meta.default);
        const row = c.closest("[data-srow]"); if (row) row.dataset.schanged = changed ? "1" : "";
        slot.innerHTML = changed ? ` <span class="ml-1.5 inline-flex items-center gap-1 rounded-full bg-warn/10 px-1.5 py-0.5 align-middle text-[10.5px] font-medium text-warn">Changed · default ${esc(show(meta.default))}</span><button type="button" data-sreset="${esc(c.dataset.set)}" class="ml-1.5 align-middle text-[11px] font-medium text-accent hover:underline">Reset</button>` : "";
      });
      root.querySelectorAll("[data-sreset]").forEach((b) => b.onclick = (e) => {
        e.preventDefault(); e.stopPropagation();
        const c = root.querySelector(`[data-set="${CSS.escape(b.dataset.sreset)}"]`), meta = byKey[b.dataset.sreset];
        if (!c || !meta) return;
        if (c.type === "checkbox") c.checked = meta.default === "1"; else c.value = meta.default;
        c.dispatchEvent(new Event("change", { bubbles: true }));
        paintDefaults(); filter();
      });
    };

    /* the reference: every setting, grouped, read-only */
    const groups = cat.groups.map((g) => {
      const rows = cat.settings.filter((r) => r.group === g);
      const nCh = rows.filter((r) => r.changed).length;
      return `<details data-sgroup class="group/g border-b border-border/60 last:border-0"><summary class="list-none cursor-pointer flex items-center gap-2 px-4 py-2.5 hover:bg-surface2/60">${ph("caret-right", "text-[12px] text-muted transition-transform group-open/g:rotate-90")}<span class="text-[13px] font-medium text-fg">${esc(g)}</span><span class="text-[11.5px] text-muted">${rows.length}</span>${nCh ? `<span class="rounded-full bg-warn/10 px-1.5 py-0.5 text-[10.5px] font-medium text-warn">${nCh} changed</span>` : ""}</summary>
        <div class="overflow-x-auto"><table data-native-filters="1" class="w-full min-w-[640px] table-fixed text-[12px]"><colgroup><col style="width:30%"><col style="width:17%"><col style="width:17%"><col></colgroup>
          <thead><tr class="text-left text-[11px] text-muted"><th class="px-4 py-1.5 font-medium">Setting</th><th class="px-2 py-1.5 font-medium">Value</th><th class="px-2 py-1.5 font-medium">Default</th><th class="px-2 pr-4 py-1.5 font-medium">What it does</th></tr></thead>
          <tbody>${rows.map((r) => `<tr data-sref="${esc(r.key)}" data-stext="${esc((r.key + " " + r.what + " " + r.group).toLowerCase())}" data-schanged="${r.changed ? "1" : ""}" class="border-t border-border/50 align-top">
            <td class="px-4 py-1.5 font-mono text-[11.5px] text-fg break-all whitespace-normal">${esc(r.key)}</td>
            <td class="px-2 py-1.5 font-mono text-[11.5px] break-all whitespace-normal ${r.changed ? "text-warn font-medium" : "text-fg2"}">${r.secret ? (r.changed ? "set" : `<span class="text-muted">not set</span>`) : esc(show(r.value))}</td>
            <td class="px-2 py-1.5 font-mono text-[11.5px] text-muted break-all whitespace-normal">${r.secret ? "—" : esc(show(r.default))}</td>
            <td class="px-2 pr-4 py-1.5 text-fg2 whitespace-normal break-words">${esc(r.what || "—")}</td></tr>`).join("")}</tbody></table></div></details>`;
    }).join("");
    const ref = `<section class="card p-5 scroll-mt-24" id="st-sec-all" data-ssec="1" data-sall="1">
      <div class="flex items-start gap-3 mb-4"><span class="size-9 rounded-xl grid place-items-center shrink-0 bg-accent/10 text-accent">${ph("list-magnifying-glass", "text-[18px]")}</span>
        <div><div class="text-[15px] font-semibold text-fg">All settings</div><div class="text-[12px] text-muted mt-0.5 leading-snug">Every stored setting with its value and default, read-only. Tools and time limits are edited on <a href="#policies" class="text-accent hover:underline">Scan Policies</a> and <a href="#connectors" class="text-accent hover:underline">Connectors</a>; credentials only show whether they are set.</div></div></div>
      <div class="rounded-xl border border-border overflow-hidden">${groups}</div></section>`;
    const danger = sections.find((s) => s.querySelector("#st-wipe"));
    if (danger) danger.insertAdjacentHTML("beforebegin", ref); else root.querySelector(":scope > .space-y-5")?.insertAdjacentHTML("beforeend", ref);

    /* the toolbar: search, changed only, jump to a group */
    const secs_ = [...root.querySelectorAll("[data-ssec]")];
    const name = (s) => (s.querySelector(".text-\\[15px\\].font-semibold") || {}).textContent || "";
    (root.firstElementChild || root).insertAdjacentHTML(root.firstElementChild ? "afterend" : "afterbegin", `<div id="st-tools" class="md:sticky md:top-[56px] z-20 -mx-1 px-1 pt-1 pb-3 mb-2 bg-bg">
      <div class="card px-3 py-2.5 flex flex-wrap items-center gap-2.5">
        <label class="relative flex-1 min-w-[220px]">${ph("magnifying-glass", "absolute left-3 top-1/2 -translate-y-1/2 text-[15px] text-muted")}
          <input id="st-q" type="search" autocomplete="off" placeholder="Search settings" aria-label="Search settings" class="w-full h-9 rounded-lg border border-border bg-surface pl-9 pr-3 text-[13px] text-fg outline-none focus:border-accent"/></label>
        <label class="inline-flex items-center gap-2 h-9 px-3 rounded-lg border border-border text-[12.5px] font-medium text-fg2 cursor-pointer select-none"><input id="st-only" type="checkbox" class="accent-accent size-3.5"/>Changed only <span class="rounded-full bg-surface2 px-1.5 text-[11px] tnum text-muted" title="Settings whose saved value differs from the default">${cat.changed}</span></label>
        <nav class="flex flex-wrap gap-1" aria-label="Setting groups">${secs_.map((s) => `<a href="#settings" data-sjump="${s.id}" class="h-8 px-2.5 inline-flex items-center rounded-md text-[12px] font-medium text-fg2 hover:bg-surface2">${esc(name(s).trim())}</a>`).join("")}</nav></div>
      <div id="st-empty" class="hidden card mt-2 px-4 py-6 text-center text-[12.5px] text-muted">No setting matches.</div></div>`);
    root.querySelectorAll("[data-sjump]").forEach((a) => a.onclick = (e) => { e.preventDefault(); document.getElementById(a.dataset.sjump)?.scrollIntoView({ behavior: "smooth", block: "start" }); });

    const q = root.querySelector("#st-q"), only = root.querySelector("#st-only");
    function filter() {
      const t = q.value.trim().toLowerCase(), ch = only.checked, active = !!t || ch;
      const hit = (n) => (!t || t.split(/\s+/).every((w) => (n.dataset.stext || "").includes(w))) && (!ch || n.dataset.schanged === "1");
      let any = 0;
      secs_.forEach((s) => {
        const rows = [...s.querySelectorAll("[data-srow], [data-sref]")];
        let n = 0;
        rows.forEach((r) => { const ok = !active || hit(r); r.classList.toggle("hidden", !ok); if (ok) n++; });
        if (s.dataset.sall) s.querySelectorAll("[data-sgroup]").forEach((g) => {
          const m = g.querySelectorAll("[data-sref]:not(.hidden)").length;
          g.classList.toggle("hidden", active && !m); if (active) g.open = m > 0 && (!!t || ch); });
        const keep = !active || n > 0;
        s.classList.toggle("hidden", !keep);
        if (keep && active) any++;
      });
      root.querySelector("#st-empty").classList.toggle("hidden", !active || any > 0);
    }
    q.oninput = filter; only.onchange = filter;
    const prev = v.onchange;   // app.js's save-bar painter (property handler): keep it, add the default marks
    v.onchange = v.oninput = (e) => { if (prev) prev(e); if (!root.isConnected) return; if (e && e.target && e.target.closest && e.target.closest("#st-tools")) return; paintDefaults(); };
    paintDefaults();
  }

  if (typeof VIEWS !== "undefined" && VIEWS.settings) {
    const original = VIEWS.settings;
    VIEWS.settings = async function (v) {
      const catP = api("/settings/catalog").catch(() => null);
      await original.call(this, v);
      const cat = await catP;
      if (typeof viewStale === "function" && viewStale(v)) return;
      if (state.route === "settings") enhanceSettings(v, cat);
    };
  }
})();
