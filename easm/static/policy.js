/* policy.js — Scan Console → Scan Policies (loads after recon.js and tools.js).
   Edits the saved scan profiles (create, rename, duplicate, delete) and which one the On-demand and Weekly scans use.
   One profile is edited at a time, laid out as the pipeline it runs: each stage says what it takes in and what
   it hands to the next, and every tool is a tile — its switch turns it on or off, a click on the tile shows the exact
   command the scan will run (built by the scanner's own command builders) with every argument explained.
   Backend: /scan-profiles (CRUD), GET / PUT /policies (easm/server.py over easm/policy.py); editing is admin-only. */
(function () {
  if (!document.getElementById("cmd-pre-css")) {
    const st = document.createElement("style"); st.id = "cmd-pre-css";
    // the dark command blocks inherited the light-theme selection colour: highlighted text was unreadable
    st.textContent = "pre::selection, pre *::selection { background:#3b82f6; color:#fff; } .cmd-pre::selection, .cmd-pre *::selection { background:#3b82f6; color:#fff; }";
    document.head.appendChild(st);
  }
  // knob is a sibling of the input (not nested in the track) so `peer-checked` can move it
  const sw = (on, attrs, disabled) => `<label class="relative inline-flex items-center ${disabled ? "cursor-not-allowed opacity-60" : "cursor-pointer"} shrink-0" data-noopen><input type="checkbox" ${attrs} ${on ? "checked" : ""} ${disabled ? "disabled" : ""} class="sr-only peer"/><span class="block w-8 h-[18px] rounded-full bg-[#dfe3ea] peer-checked:bg-[#2f6bed] peer-focus-visible:ring-2 peer-focus-visible:ring-[#2f6bed]/40 transition-colors"></span><span class="pointer-events-none absolute left-[2px] top-[2px] size-[14px] rounded-full bg-white shadow-sm transition-transform peer-checked:translate-x-[14px]"></span></label>`;
  const sel = "h-7 rounded-md border border-[#e4e6eb] bg-white pl-2.5 pr-7 text-[12.5px] text-[#17181c] outline-none hover:border-[#cfd4dc] focus:border-[#2f6bed] focus:ring-2 focus:ring-[#2f6bed]/15";
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const NEEDS_VERIFY = ["udp", "katana", "web", "screenshots", "mirror"];
  const TOOL_KEYS = ["passive", "engines", "web"];
  const hours = (m) => m % 1440 === 0 ? plural(m / 1440, "day") : m % 60 === 0 ? plural(m / 60, "hour") : plural(m, "minute");
  const ICON = { ondemand: "lightning", weekly: "calendar-check" };
  const isOn = (p, k) => k === "nmap_mode" ? !!p.verify : TOOL_KEYS.includes(k) ? p[k].length > 0 : k === "ports" || k === "deep" ? p[k] !== "off" : !!p[k];

  /* the pipeline, in the order the scan runs it: what each stage takes in and what it hands on */
  const STAGES = [
    { keys: ["passive"], icon: "binoculars", title: "Passive intel", tone: "#0e7c86",
      input: "The seed: IPs, ranges and domains", output: "Ports and CVEs other databases saw, sub-domains, hostnames, VirusTotal reputation",
      next: "Claimed ports go to nmap to be confirmed; nothing is sent to the target" },
    { keys: ["ports", "engines"], icon: "target", title: "Port discovery", tone: "#2f6bed",
      input: "Every address of the seed", output: "Open TCP ports per live host",
      next: "Handed to nmap verification" },
    { keys: ["verify", "nmap_mode"], icon: "crosshair", title: "Service verification", tone: "#5a3fd1",
      input: "Ports from discovery + ports claimed by passive sources + ports open in earlier scans + ~50 major ports",
      output: "Confirmed services, product and version, OS, version-matched CVEs with CVSS (vulners), Heartbleed, SMBv1",
      next: "Web services go to the web stages; ports not confirmed are closed" },
    { keys: ["udp"], icon: "broadcast", title: "UDP services", tone: "#5a3fd1",
      input: "Live hosts", output: "Open UDP services (DNS, SNMP, NTP, IKE, SIP …)", next: "Stored with the TCP services" },
    { keys: ["web", "katana"], icon: "globe", title: "Web & TLS", tone: "#c2410c",
      input: "HTTP(S) and TLS services nmap confirmed", output: "Title, technology stack, TLS grade and protocols, WAF / CDN, missing headers, nikto findings, OWASP ZAP passive findings (Complete), crawled URLs",
      next: "Shown on Web apps" },
    { keys: ["nuclei"], icon: "bug-beetle", title: "nuclei templates", tone: "#b91c1c",
      input: "Web URLs and services nmap confirmed", output: "Template-based vulnerability and misconfiguration findings. Runs with interactsh off (-ni), no update check, and every template that calls an outside host removed from the image",
      next: "Shown on Findings" },
    { keys: ["screenshots", "mirror"], icon: "camera", title: "Screenshots", tone: "#0f766e",
      input: "Web URLs", output: "A screenshot and an HTML snapshot of each site's home page; the site mirror also follows its links", next: "Shown on Web apps" },
    { keys: ["identity"], icon: "identification-card", title: "Ownership", tone: "#475569",
      input: "Hosts without an owner yet", output: "ASN, owner, network and country (RDAP / RIPEstat, cached a day)", next: "Shown on every asset" },
    { keys: ["bbot"], icon: "robot", title: "BBOT", tone: "#0f766e",
      input: "Domain seeds (skipped for an IP address)", output: "Code repositories, container images, mobile apps, open storage, sister domains and people, from public sources. Callback code is deleted", next: "Shown on Recon intelligence" },
    { keys: ["deep"], icon: "shield-check", title: "Deep scan", tone: "#1e40af",
      input: "Live hosts", output: "Nessus / OpenVAS plugin findings", next: "Merged with the findings above" },
  ];

  // section headings, by the index of the stage they open
  const GROUP_AT = { 0: "Discovery", 4: "Web & vulnerabilities", 7: "Enrichment" };

  /* the two lists of single sources behind the passive stage; the server's "reputation" / "osint" switches follow them */
  const GROUPS = { reputation: "reputation_feeds", osint: "osint_sources" };
  const syncGroups = (p) => { p.passive = p.passive.filter((t) => !GROUPS[t]).concat(Object.keys(GROUPS).filter((t) => (p[GROUPS[t]] || []).length)); };
  const RATE = { min: 10, max: 100000 };
  const sweepTime = (rate) => { const n = Math.round(65535 / rate); return n < 100 ? `${n} s` : `${Math.round(n / 60)} min`; };

  /* keep a policy runnable while it is edited: the server refuses the same combinations (policy.validate) */
  function settle(p, key, byKey) {
    if (NEEDS_VERIFY.includes(key) && isOn(p, key) && !p.verify) p.verify = true;
    if (key === "engines" || p.verify) p.ports = "full";
    if (p.ports !== "off" && !p.engines.length) p.engines = ["masscan"];
    if (!p.verify) NEEDS_VERIFY.forEach((k) => { p[k] = k === "web" ? [] : false; });
    // a policy that runs neither a sweep nor a passive source is refused by the server, so keep one
    syncGroups(p);
    if (p.ports === "off" && !p.passive.length && byKey) p.passive = (byKey.passive || { tools: [] }).tools.slice(0, 2);
  }

  async function policiesView(v) {
    let d, sp;
    const slow = api("/policies").catch(() => null);
    try { sp = await api("/scan-profiles"); d = { steps: sp.steps, settings: {}, seeds: [] }; } catch (e) { v.innerHTML = `<div class="card p-6 text-crit text-[13px]">${esc(e.message)}</div>`; return; }
    if (typeof viewStale === "function" && viewStale(v)) return;
    const canEdit = (typeof AUTH === "undefined") || !AUTH.user || AUTH.user.role === "admin";
    /* the page edits saved scan profiles: `d.policies` / `work` hold each profile's steps, keyed by profile */
    const rq = state.routeQuery || {};
    let work = {}, meta = {}, cads = [], cur = "";
    const load = (data, want) => {
      const keep = cads.filter((k) => k !== cur && dirtyKey(k)).map((k) => [k, work[k], meta[k]]);   // other profiles' unsaved edits
      sp = data;
      const P = sp.profiles || [];
      d.cadences = P.map((p) => ({ key: p.key, label: p.name })); d.policies = Object.fromEntries(P.map((p) => [p.key, clone(p.steps)]));
      d.defaults = Object.fromEntries(P.map((p) => [p.key, clone(sp.default_steps)])); d.weekly_enabled = sp.weekly_enabled;
      cads = P.map((p) => p.key); work = clone(d.policies); meta = Object.fromEntries(P.map((p) => [p.key, { name: p.name }]));
      keep.forEach(([k, w, m]) => { if (cads.includes(k)) { work[k] = w; meta[k] = m; } });
      cur = cads.includes(want) ? want : cads[0];
    };
    load(sp, rq.profile);
    const nameOf = (k) => (meta[k] || {}).name || "", saved = (k) => (sp.profiles || []).find((p) => p.key === k);
    let st = {}, top = 1000;
    const dirtyKey = (k) => JSON.stringify(work[k]) !== JSON.stringify(d.policies[k]) || nameOf(k) !== (saved(k) || {}).name;
    const dirty = () => dirtyKey(cur);
    const changed = (cad, key) => JSON.stringify(work[cad][key]) !== JSON.stringify(d.defaults[cad][key]);
    const byKey = Object.fromEntries(d.steps.map((s) => [s.key, s]));
    const stepKeys = d.steps.map((s) => s.key);
    const toolLabel = (step, t) => (step.tool_labels || {})[t] || t;
    const DOC = () => window.TOOLDOC || { tools: {}, parse: () => ({ items: [] }) };
    const pvCache = {};   // steps -> the exact commands a scan with them would run
    const preview = async (steps) => { const key = JSON.stringify(steps); return (pvCache[key] = pvCache[key] || await api("/policies/preview?steps=" + encodeURIComponent(key))); };
    const rateOf = (p) => p.masscan_rate || Number(st.fast_rate) || 1000;
    const DEEP = { off: "Off", due: "When due", on: "Every run" };

    /* ---- real status of every tool / source (server: _policy_tool_status) ---- */
    let TS = d.tool_status || {};
    let RUN = {}, PL = {}, DP = {};
    slow.then((x) => { if (!x || !v.isConnected || (typeof viewStale === "function" && viewStale(v))) return;
      d.settings = st = x.settings || {}; d.seeds = x.seeds; d.tool_status = TS = x.tool_status || {};
      RUN = TS._runner || {}; PL = x.port_lists || {}; DP = x.deep_profile || {}; paint(); });
    // status only — everything else on the page uses the console's neutral palette and its one accent
    const TONE = { ok: ["#0f9d63", "rgba(15,157,99,.10)", "#0f9d63"], warn: ["#b26a00", "rgba(199,119,0,.10)", "#c77700"], fail: ["#dc2626", "rgba(220,38,38,.08)", "#dc2626"] };
    const statusKey = (stepKey, tool) => stepKey === "mirror" ? "chromium" : tool;
    const badge = (st, big) => { if (!st) return ""; const t = TONE[st.state] || TONE.warn;
      return `<span class="inline-flex items-center gap-1.5 ${big ? "h-6 px-2.5 text-[12px]" : "h-[22px] px-2 text-[11.5px]"} rounded-full font-medium whitespace-nowrap" style="color:${t[0]};background:${t[1]}"><span class="size-1.5 rounded-full" style="background:${t[2]}"></span>${esc(st.label)}</span>`; };
    const ago = (iso) => { if (!iso) return ""; const sec = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
      return sec < 60 ? "just now" : sec < 3600 ? `${Math.round(sec / 60)} min ago` : sec < 86400 ? `${Math.round(sec / 3600)} h ago` : `${Math.round(sec / 86400)} d ago`; };
    /* which tools a stage shows, in order: [stepKey, tool, label, selectable] */
    const stageTools = (sg) => {
      const out = [];
      for (const k of sg.keys) {
        const step = byKey[k]; if (!step) continue;
        if (k === "passive") {
          step.tools.filter((t) => !GROUPS[t]).forEach((t) => out.push([k, t, toolLabel(step, t), true]));
          Object.values(GROUPS).forEach((g) => byKey[g] && byKey[g].tools.forEach((t) => out.push([g, t, toolLabel(byKey[g], t), true, g === "osint_sources" && t === "alienvault" ? "Host names that pointed at the domain" : ""])));
        } else if (step.type === "tools") step.tools.forEach((t) => out.push([k, t, toolLabel(step, t), true]));
        else if (k === "verify") out.push([k, "nmap", "nmap", false]);
        else if (k === "udp") out.push([k, "nmap", "nmap (UDP)", false]);
        else if (k === "katana") out.push([k, "katana", "katana crawler (hakrawler fallback)", false]);
        else if (k === "nuclei") out.push([k, "nuclei", "nuclei", false]);
        else if (k === "screenshots") out.push([k, "chromium", "Chromium (headless)", false]);
        else if (k === "mirror") out.push([k, "mirror", "Site mirror", false]);
        else if (k === "identity") out.push([k, "rdap", "RDAP / RIPEstat", false]);
        else if (k === "bbot") out.push([k, "bbot", "BBOT", false]);
        else if (k === "deep") String(DP.engine || "nessus").split(",").filter((e) => e && e !== "off").forEach((e) => out.push([k, e, e === "openvas" ? "OpenVAS" : "Nessus", false]));
      }
      return out;
    };
    const TOOL_WHAT = { internetdb: "Ports, CVEs and names Shodan already recorded", crtsh: "Certificate-transparency names",
      alienvault: "Threat reports and past host names of each address", virustotal: "Which security vendors flag the address", abuseipdb: "Abuse reports about the address",
      leakix: "Exposed services and leaks already seen", urlhaus: "Malware links hosted on the address",
      hackertarget: "Sub-domains from host search", wayback: "Host names in the web archive", certspotter: "Names in certificate logs", anubis: "Sub-domain database",
      rapiddns: "Names in a public DNS index", gau: "Host names in archived links", findomain: "Names from several certificate logs", urlscan: "Host names in public page scans", subfinder: "subfinder + assetfinder: passive sub-domain enumeration", dnsx: "dnsx (dig as fallback): resolves the names found",
      takeover: "Dangling CNAMEs a third party could claim", masscan: "Fast raw SYN port sweep",
      rdap: "Owner, ASN and country of each host", bbot: "Domains only: code, storage, sister domains and people from public sources. No callbacks", nuclei: "Vulnerability templates; interactsh off, callback templates removed",
      nessus: "Plugin-based deep vulnerability scan", openvas: "Greenbone deep vulnerability scan" };
    const stageState = (cad, sg) => {
      const p = work[cad];
      const on = sg.keys.some((k) => byKey[k] && isOn(p, k));
      if (!on) return { on, worst: null, n: 0 };
      const tools = stageTools(sg).filter(([k, t, , selectable]) => !selectable || (p[k] || []).includes(t));
      const states = tools.map(([k, t]) => (TS[statusKey(k, t)] || {}).state).filter(Boolean);
      return { on, worst: states.includes("fail") ? "fail" : states.includes("warn") ? "warn" : states.length ? "ok" : null, n: tools.length,
               bad: states.filter((x) => x !== "ok").length };
    };
    const TEST_OF = { masscan: "masscan", naabu: "naabu", rdap: "rdap" };
    const SRC_TEST = { virustotal: "virustotal", alienvault: "alienvault", abuseipdb: "abuseipdb", leakix: "leakix", urlhaus: "urlhaus",
      hackertarget: "osint_hackertarget", wayback: "osint_wayback", certspotter: "osint_certspotter", anubis: "osint_anubis", rapiddns: "osint_rapiddns",
      urlscan: "urlscan_key", gau: "gau", findomain: "findomain" };
    /* a switch for including a tool / source in this policy (the button keeps the data-tstep contract) */
    const pill = (cad, stepKey, tool, on, label) => `<button type="button" role="switch" aria-checked="${on}" aria-label="Include ${esc(label)}" data-cad="${cad}" data-tstep="${stepKey}" data-tool="${esc(tool)}" ${canEdit ? "" : "disabled"}
        class="relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors duration-200 ${on ? "bg-accent" : "bg-[#d3d9e2]"} ${canEdit ? "cursor-pointer" : "cursor-not-allowed opacity-60"}" title="${on ? "Included — click to leave it out" : "Left out — click to include"}">
        <span class="inline-block size-4 rounded-full bg-white shadow-sm transition-transform duration-200 ${on ? "translate-x-[18px]" : "translate-x-[2px]"}"></span></button>`;
    const runBtn = (name, label = "Run check") => `<button type="button" data-test="${esc(name)}" class="shrink-0 whitespace-nowrap inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-border bg-surface text-[12.5px] font-medium text-fg2 hover:border-accent/50 hover:text-accent transition-colors" title="Run a live check now">${ph("play", "text-[13px] text-accent")}${label}</button>`;
    const cmdBtn = (stepKey, tool) => `<button type="button" data-open="${stepKey}" data-tool="${esc(tool)}" class="shrink-0 whitespace-nowrap inline-flex items-center gap-1.5 h-8 px-2.5 rounded-lg text-[12.5px] font-medium text-muted hover:bg-surface2 hover:text-fg2 transition-colors" title="Show the exact command this runs" aria-label="Show the command">${ph("terminal-window", "text-[14px]")}<span class="hidden 2xl:inline">Command</span></button>`;
    const lastCheck = (st) => { const t = st && st.tested;
      if (!t) return `<span class="min-w-0 truncate inline-flex items-center gap-1.5 text-[11.5px] text-muted">${ph("clock", "text-[13px]")}Not checked</span>`;
      return `<span class="min-w-0 truncate inline-flex items-center gap-1.5 text-[11.5px]" style="color:${t.ok ? TONE.ok[0] : TONE.fail[0]}" title="${esc(t.detail || "")}">${ph(t.ok ? "check-circle" : "x-circle", "text-[13px]")}${t.ok ? "Check passed" : "Check failed"} · ${esc(ago(t.at))}</span>`; };
    /* a tool / source card: logo, what it does, real status with the reason, include switch, last check, actions */
    const toolCard = (cad, stepKey, tool, label, selectable, on, testName, opts = {}) => {
      const st = TS[statusKey(stepKey, tool)] || TS[tool];
      const what = opts.what || TOOL_WHAT[tool] || (DOC().tools[tool] || {}).what || "";
      return `<div class="flex flex-col rounded-xl border bg-surface transition-shadow ${on ? "border-border hover:shadow-[0_4px_14px_-6px_rgba(16,24,40,.14)]" : "border-dashed border-border bg-[#fbfcfe]"}">
        <div class="flex items-start gap-3 p-4">
          <span class="${opts.compact ? "size-9" : "size-10"} rounded-lg grid place-items-center shrink-0 border border-border bg-surface2 ${on ? "" : "grayscale opacity-50"}">${engIcon(tool, opts.compact ? "18px" : "22px")}</span>
          <div class="min-w-0 flex-1">
            <div class="flex items-center gap-2 min-w-0"><span class="text-[13.5px] font-semibold truncate ${on ? "text-fg" : "text-muted"}">${esc(label)}</span>
              ${selectable ? "" : `<span class="shrink-0 inline-flex items-center gap-1 rounded-md bg-surface2 px-1.5 py-0.5 text-[10.5px] font-medium text-muted" title="Runs whenever this stage is on">${ph("lock-simple", "text-[10px]")}Always on</span>`}</div>
            ${what ? `<p class="text-[12px] text-muted leading-snug mt-0.5 line-clamp-2">${esc(what)}</p>` : ""}
            <div class="mt-2">${on ? badge(st) : `<span class="inline-flex h-[22px] items-center rounded-full bg-surface2 px-2 text-[11.5px] font-medium text-muted">Not included</span>`}</div>
            ${on && st && st.label === "Needs API key" ? `<a href="#connectors" class="inline-block mt-1.5 text-[12px] font-medium text-accent hover:underline">Add its free key</a>` : on && st && st.note ? `<p class="text-[11.5px] text-muted leading-snug mt-1.5 line-clamp-2" title="${esc(st.note)}">${esc(st.note)}</p>` : ""}
          </div>
          ${selectable ? pill(cad, stepKey, opts.toolKey || tool, on, label) : ""}
        </div>
        <div class="mt-auto flex items-center gap-2 border-t border-border/70 px-4 py-2">
          ${lastCheck(st)}
          <span class="ml-auto flex shrink-0 items-center gap-1">${opts.noCmd ? "" : cmdBtn(stepKey, tool)}${testName ? runBtn(testName, opts.compact ? "Check" : "Run check") : ""}</span></div></div>`;
    };
    const cardGrid = (cards, cols = "md:grid-cols-2") => `<div class="grid ${cols} gap-3">${cards}</div>`;
    const count = (n) => `<span class="ml-1.5 rounded-full bg-surface2 px-2 py-0.5 text-[11.5px] font-medium text-fg2 align-middle">${n}</span>`;
    const sectionHead = (title, sub, right = "") => `<div class="flex flex-wrap items-end gap-3 mb-3"><div><h3 class="text-[13.5px] font-semibold text-fg">${title}</h3>${sub ? `<p class="text-[12.5px] text-muted mt-0.5">${sub}</p>` : ""}</div><div class="ml-auto flex items-center gap-2">${right}</div></div>`;
    /* the right-hand panel: one stage in full */
    const stagePanel = (cad, idx) => {
      const sg = STAGES[idx], p = work[cad];
      const keys = sg.keys.filter((k) => byKey[k]);
      const ss = stageState(cad, sg);
      const edited = keys.some((k) => changed(cad, k)) || (keys.includes("passive") && ["reputation_feeds", "osint_sources"].some((k) => changed(cad, k)));
      const box = "inline-flex items-center gap-2.5 h-9 pl-3 pr-2 rounded-lg border border-border text-[12.5px] font-medium text-fg2";
      const controls = keys.includes("ports")
        ? `<span class="${box} pr-3">All 65,535 TCP ports</span>${p.engines.includes("masscan") ? `<label class="${box}" title="masscan --rate: at least ${sweepTime(rateOf(p))} per address">Rate<input type="number" data-rate data-cad="${cad}" min="${RATE.min}" max="${RATE.max}" step="100" value="${rateOf(p)}" ${canEdit ? "" : "disabled"} aria-label="masscan packets per second" class="h-7 w-[84px] rounded-md border border-border bg-surface px-2 text-[12.5px] tnum text-fg outline-none focus:border-accent"/>packets/s</label>` : ""}`
        : (keys.includes("udp") && p.udp ? `<label class="${box}">Ports${control(cad, "udp_scope")}</label>` : "") + (keys.includes("bbot") && p.bbot ? `<label class="${box}" title="How long BBOT may search one domain. It runs beside the other stages. What it found is kept when the limit is reached.">Time limit${control(cad, "bbot_minutes")}</label>` : "") + keys.map((k) => `<label class="inline-flex items-center gap-2.5 h-9 pl-3 pr-2 rounded-lg border border-border text-[12.5px] font-medium text-fg2">${keys.length > 1 ? esc({ web: "Web / TLS", katana: "Crawl", screenshots: "Home pages", mirror: "Site mirror", verify: "Enabled", nmap_mode: "Nmap mode" }[k] || byKey[k].label) : (isOn(p, k) ? "Enabled" : "Disabled")}${control(cad, k)}</label>`).join("");
      const testOf = (k, t) => TEST_OF[t] || (k === "mirror" || k === "screenshots" ? "screenshot" : Object.values(GROUPS).includes(k) ? SRC_TEST[t] || t : t);
      const tools = stageTools(sg);
      const cards = tools.map(([k, t, label, selectable, what]) => toolCard(cad, k, t, label, selectable, selectable ? (p[k] || []).includes(t) : isOn(p, k), testOf(k, t), { what, noCmd: Object.values(GROUPS).includes(k) })).join("");
      const stageTests = tools.filter(([k, t, , sel_]) => !sel_ || (p[k] || []).includes(t)).map(([k, t]) => testOf(k, t));
      let extra = "";
      if (keys.includes("ports") && p.engines.includes("masscan") && rateOf(p) > 1000) extra += `<p class="mt-4 text-[12.5px] text-warn">Above 1,000 packets/s a home router can drop connections and masscan can miss ports. nmap's UDP scan speeds up with it.</p>`;
      if (keys.includes("udp") && p.udp && p.udp_scope === "all") extra += `<p class="mt-4 text-[12.5px] text-muted">Every UDP port on every live host: several minutes or more per host.</p>`;
      if (keys.includes("verify") || (keys.includes("udp") && p.udp_scope !== "all")) {
        const proto = keys.includes("udp") ? "udp" : "tcp", list = PL[proto] || [];
        extra += `<div class="mt-7 pt-6 border-t border-border/70">${sectionHead(`${proto.toUpperCase()} ports nmap always checks${count(`${list.length} · ${PL[proto + "_custom"] ? "custom" : "built-in"}`)}`,
          proto === "tcp" ? "Verified on every live host on top of what the sweep found. Shared by both policies." : "Probed on every live host by the UDP pass. Shared by both policies.",
          `<button type="button" data-ports="${proto}" class="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-border bg-surface text-[12.5px] font-medium text-fg2 hover:border-accent/50 hover:text-accent">${ph("pencil-simple", "text-[13px]")}Edit ports</button>`)}
          <div class="flex flex-wrap gap-1.5">${list.slice(0, 80).map((x) => `<span class="h-7 min-w-[44px] px-2 rounded-md bg-surface2 text-[12px] font-mono text-fg2 grid place-items-center">${x}</span>`).join("")}${list.length > 80 ? `<span class="self-center text-[12px] text-muted px-1">+${list.length - 80} more</span>` : ""}</div></div>`;
      }
            if (window.POLUI && !keys.every((k) => ["nuclei", "bbot"].includes(k))) extra += `<div class="mt-7 pt-6 border-t border-border/70" data-pol-cmds></div>`;
      if (keys.includes("deep") && p.deep !== "off") {
        const eng = String(DP.engine || "").split(",").filter((x) => x && x !== "off");
        extra += `<div class="mt-7 pt-6 border-t border-border/70">${sectionHead("Scan profile", "The template or config the deep scanner runs.")}<div class="grid sm:grid-cols-2 gap-3">${eng.map((e) => `<div class="rounded-xl border border-border bg-surface p-4 flex items-center gap-3">
          <span class="size-10 rounded-lg grid place-items-center border border-border bg-surface2">${engIcon(e, "22px")}</span>
          <div class="min-w-0"><div class="text-[11.5px] text-muted">${e === "openvas" ? "OpenVAS scan config" : "Nessus template / policy"}</div><div class="text-[13.5px] font-semibold text-fg truncate">${esc((e === "openvas" ? DP.openvas : DP.nessus) || (e === "openvas" ? "Full and fast" : "Basic Network Scan"))}</div></div>
          <button type="button" data-profile="${e}" class="ml-auto inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-border bg-surface text-[12.5px] font-medium text-fg2 hover:border-accent/50 hover:text-accent">${ph("pencil-simple", "text-[13px]")}Change</button></div>`).join("")}</div></div>`;
      }
      const on = ss.on || keys.includes("ports");
      return `<section class="card overflow-hidden">
        <div class="px-6 pt-5 pb-5 border-b border-border">
          <div class="flex flex-wrap items-start gap-4">
            <span class="size-11 rounded-xl grid place-items-center shrink-0 ${on ? "bg-accent/10 text-accent" : "bg-surface2 text-muted"}">${ph(sg.icon, "text-[22px]")}</span>
            <div class="min-w-0 flex-1"><div class="flex flex-wrap items-center gap-2"><h2 class="text-[17px] font-semibold tracking-[-0.01em] text-fg">${esc(sg.title)}</h2>${edited ? `<span class="rounded-full px-2 py-0.5 text-[11px] font-medium bg-surface2 text-fg2" title="Changed from the default">edited</span>` : ""}${on && ss.worst && ss.worst !== "ok" ? badge({ state: ss.worst, label: `${ss.bad} need${ss.bad === 1 ? "s" : ""} attention` }, true) : ""}</div>
              <p class="text-[13px] text-muted mt-1 leading-relaxed max-w-[80ch]">${esc(sg.output)}</p></div>
            <div class="flex flex-wrap items-center gap-2">${controls}</div></div>
          </div>
        <div class="px-6 py-6">${on ? `${cards ? sectionHead(`Tools${count(tools.length)}`, tools.some((x) => x[3]) ? "Switch a tool on or off for this profile." : "These run whenever the stage is enabled.", stageTests.length ? runBtn(stageTests.join(","), "Check stage") : "") + cardGrid(cards) : ""}${extra}`
          : `<div class="rounded-xl border border-dashed border-border px-6 py-12 text-center"><span class="mx-auto size-11 rounded-xl grid place-items-center bg-surface2 text-muted">${ph("power", "text-[20px]")}</span><div class="mt-3 text-[13.5px] font-medium text-fg">This stage is disabled in the ${esc(nameOf(cad) || "profile")}</div><div class="text-[12.5px] text-muted mt-1">Enable it above to choose its tools.</div></div>`}</div></section>`;
    };
    /* the left-hand list of stages, grouped */
    const stageNav = (cad) => {
      let html = "";
      STAGES.forEach((sg, i) => {
        if (!sg.keys.some((k) => byKey[k])) return;
        if (GROUP_AT[i]) html += `<div class="px-3 pt-4 pb-1.5 text-[11px] font-semibold uppercase tracking-[.06em] text-muted first:pt-1.5">${GROUP_AT[i]}</div>`;
        const ss = stageState(cad, sg), active = i === state.polStage;
        const t = ss.worst ? TONE[ss.worst] : null;
        const sub = !ss.on ? "Off" : ss.bad ? `On · ${ss.bad} need${ss.bad === 1 ? "s" : ""} attention` : `On · ${plural(ss.n, "tool")} ready`;
        html += `<button type="button" data-stage="${i}" class="relative w-full flex items-center gap-3 px-2.5 py-2 rounded-lg text-left transition-colors ${active ? "bg-accent/[.08]" : "hover:bg-surface2"}">
          ${active ? `<span class="absolute -left-2 top-2 bottom-2 w-[3px] rounded-r-full bg-accent"></span>` : ""}
          <span class="size-8 rounded-lg grid place-items-center shrink-0 ${active ? "bg-accent/15 text-accent" : ss.on ? "bg-surface2 text-fg2" : "bg-surface2 text-muted/60"}">${ph(sg.icon, "text-[16px]")}</span>
          <span class="min-w-0 flex-1"><span class="block text-[13px] font-medium truncate ${active ? "text-accent" : ss.on ? "text-fg" : "text-muted"}">${esc(sg.title)}</span>
            <span class="block text-[11.5px] truncate" style="color:${ss.on && ss.bad && t ? t[0] : "#77828f"}">${sub}</span></span>
          ${!ss.on ? `<span class="shrink-0 rounded-full bg-surface2 px-2 py-0.5 text-[10.5px] font-semibold text-muted" title="Off in this profile">Off</span>`
            : ss.bad ? `<span class="shrink-0 inline-flex items-center gap-0.5 rounded-full px-1.5 py-0.5 text-[10.5px] font-semibold ${ss.worst === "fail" ? "bg-crit/10 text-crit" : "bg-warn/10 text-warn"}" title="${ss.bad} tool${ss.bad === 1 ? "" : "s"} need attention">${ph("warning", "text-[11px]")}${ss.bad}</span>`
            : `<span class="shrink-0 rounded-full bg-good/10 px-2 py-0.5 text-[10.5px] font-semibold text-good" title="Enabled, every tool ready">On</span>`}</button>`;
      });
      return `<nav class="card p-2 lg:sticky lg:top-[72px] self-start">${html}</nav>`;
    };
    const runnerTile = () => {
      const on = RUN.online || [], off = RUN.offline || [];
      const good = !RUN.remote_only || on.length;
      const text = !RUN.remote_only ? `This server${on.length ? ` + ${on.join(", ")}` : ""}` : on.length ? on.join(", ") : "No scanner online";
      const sub = !RUN.remote_only ? "tools installed here" : on.length ? (off.length ? `offline: ${off.join(", ")}` : "all scanners online") : (off.length ? `${off.join(", ")} is offline — nothing can run` : "add one on the Scanners page");
      return `<div class="rounded-lg bg-surface2 px-4 py-3 min-w-[220px]"><div class="text-[11.5px] text-muted">Runs on</div>
        <div class="flex items-center gap-2 mt-0.5"><span class="size-2 rounded-full" style="background:${good ? TONE.ok[2] : TONE.fail[2]}"></span><span class="text-[14px] font-semibold truncate" style="color:${good ? "#16202c" : TONE.fail[0]}">${esc(text)}</span></div>
        <div class="text-[11.5px] truncate mt-0.5" style="color:${good ? "#77828f" : TONE.fail[0]}">${esc(sub)}</div></div>`;
    };

    /* the stage controls (switch / select) for the edited policy */
    const control = (cad, key) => {
      const step = byKey[key], p = work[cad], dis = !canEdit, data = `data-cad="${cad}" data-step="${key}"`;
      if (!step) return "";
      if (step.type === "bool") return sw(!!p[key] && !step.removed, `${data} aria-label="${esc(step.label)}"`, dis || !!step.removed);
      if (step.type === "choice") return `<select ${data} class="${sel}" ${dis ? "disabled" : ""} aria-label="${esc(step.label)}">${Object.entries(step.choices || {}).map(([k, l]) => `<option value="${k}" ${p[key] === k ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>`;
      if (step.type === "minutes") return `<select ${data} data-num="1" class="${sel}" ${dis ? "disabled" : ""} aria-label="${esc(step.label)}"><option value="0">Default (${Math.round((Number(st.bbot_timeout) || 900) / 6) / 10} min)</option>${step.choices.map((m) => `<option value="${m}" ${p[key] === m ? "selected" : ""}>${m} min</option>`).join("")}</select>`;
      if (step.type === "deep") return `<select ${data} class="${sel}" ${dis ? "disabled" : ""} aria-label="Deep scan">${Object.entries(DEEP).map(([k, l]) => `<option value="${k}" ${p.deep === k ? "selected" : ""}>${l}</option>`).join("")}</select>`;
      return sw(p[key].length > 0, `${data} data-group="1" aria-label="${esc(step.label)}"`, dis);
    };

    /* the saved profiles: pick one to edit, or start a new one */
    const usedBy = (p) => [p.seed_count ? plural(p.seed_count, "seed") : "", ...(p.cadences || []).map((c) => (c === "weekly" ? "weekly scan" : "on-demand scan"))].filter(Boolean).join(" · ");
    const profileTile = (k) => { const p = saved(k) || {}, on = k === cur, steps = work[k];
      const icons = ["masscan", "nmap", ...(steps.nuclei ? ["nuclei"] : []), ...(steps.web || []), ...(steps.katana ? ["katana"] : []), ...(steps.passive || []).filter((t) => !GROUPS[t])].filter((t, i) => (i === 0 ? steps.ports !== "off" : i === 1 ? steps.verify : true));
      return `<button type="button" data-pol="${esc(k)}" aria-pressed="${on}" class="text-left rounded-xl border px-4 py-3 min-w-0 transition-colors ${on ? "border-accent bg-accent/[.05] ring-1 ring-accent/30" : "border-border bg-surface hover:border-borderStrong"}">
        <span class="flex items-center gap-2"><span class="text-[13.5px] font-semibold truncate ${on ? "text-accent" : "text-fg"}" data-pname>${esc(nameOf(k) || "Untitled")}</span>${dirtyKey(k) ? `<span data-dot class="size-2 rounded-full bg-accent shrink-0" title="Unsaved changes"></span>` : ""}</span>
        <span class="mt-2 flex items-center gap-1">${icons.slice(0, 7).map((t) => `<span class="size-6 rounded-md grid place-items-center bg-surface2 border border-border/60" title="${esc(t)}">${engIcon(t, "13px")}</span>`).join("")}${icons.length > 7 ? `<span class="text-[11.5px] text-muted pl-1">+${icons.length - 7}</span>` : ""}</span>
        <span class="block mt-1.5 text-[11.5px] text-muted truncate">${esc(usedBy(p) || "Not used yet")}</span></button>`; };
    const useSelect = (c, label) => `<label class="inline-flex items-center gap-2 text-[12.5px] text-fg2">${ph(ICON[c], "text-[15px] text-muted")}${label}<select data-cadsel="${c}" ${canEdit ? "" : "disabled"} class="${sel}" aria-label="${label} profile">${(sp.cadence_profiles || {})[c] ? "" : `<option value="">Earlier setup</option>`}${cads.map((k) => `<option value="${esc(k)}" ${(sp.cadence_profiles || {})[c] === k ? "selected" : ""}>${esc((saved(k) || {}).name)}</option>`).join("")}</select></label>`;

    let painted = false;
    const paintBar = () => { const host = $("#pol-bar", v); if (!host) return; const on = canEdit && dirty();
      const tile = v.querySelector(`[data-pol="${CSS.escape(cur)}"] [data-pname]`); if (tile) tile.textContent = nameOf(cur) || "Untitled";
      host.innerHTML = on ? `<div class="pol-savebar card fixed bottom-14 left-1/2 -translate-x-1/2 z-[60] flex items-center gap-3 pl-4 pr-2 py-2 max-w-[94vw] shadow-[0_12px_32px_-10px_rgba(16,24,40,.35)]">
        <span class="inline-flex items-center gap-2 text-[12.5px] text-fg2 min-w-0"><span class="size-2 rounded-full bg-accent shrink-0"></span><span class="truncate">Unsaved changes to ${esc((saved(cur) || {}).name || "")}</span></span>
        <button type="button" data-discard class="btn btn-ghost h-8 px-3 text-[12.5px]">Discard</button>
        <button id="pol-save" type="button" class="btn btn-accent h-8 px-4 text-[12.5px] whitespace-nowrap">Save changes</button></div>` : "";
      if (!on) return;
      host.querySelector("[data-discard]").onclick = () => { work[cur] = clone(d.policies[cur]); meta[cur].name = saved(cur).name; paint(); };
      host.querySelector("#pol-save").onclick = save; };
    async function save() {
      const btn = $("#pol-save", v), nm = nameOf(cur).trim(); if (!nm) { toast("Give the profile a name first", true); $("#pol-name", v)?.focus(); return; }
      btn.disabled = true;
      try { const r = await api(`/scan-profiles/${encodeURIComponent(cur)}`, { method: "PUT", body: { name: nm, steps: work[cur] } }); toast("Profile saved"); await reload(r.profile.key); }
      catch (e) { toast(e.message, true); btn.disabled = false; }
    }
    const reload = async (want) => { load(await api("/scan-profiles"), want); paint(); };
    function paint() {
      const y = window.scrollY, schedOpen = !!v.querySelector("#pol-sched[open]");
      const now = Date.now();
      const nextRun = (s) => {
        const mins = s.schedule_minutes || (d.weekly_enabled ? 7 * 1440 : 0);
        if (!mins) return `<span class="text-muted">not scheduled</span>`;
        const last = [s.last_scan_at, s.last_attempt].filter(Boolean).sort().pop();
        if (!last) return `<span class="font-medium text-fg">next scheduler tick</span>`;
        const due = tsDate(last).getTime() + mins * 60000;
        return due <= now ? `<span class="font-medium text-fg">due now</span>` : `<span class="text-fg2">${esc(dshort(new Date(due).toISOString()))}</span>`;
      };
      const seeds = (d.seeds || []).map((s) => `<tr class="border-b border-border/40 last:border-0"><td class="pl-4 pr-2 py-2 font-mono text-[12px]">${esc(s.value)}</td><td class="px-2 py-2 text-fg2">${s.schedule_minutes ? "own: every " + hours(s.schedule_minutes) : d.weekly_enabled ? "weekly" : "—"}</td><td class="px-2 pr-4 py-2 text-right">${nextRun(s)}</td></tr>`).join("");
      const p = work[cur];
      const mainKeys = stepKeys.filter((k) => !byKey[k].sub_of);
      const nOn = mainKeys.filter((k) => isOn(p, k)).length;
      if (state.polStage == null || !STAGES[state.polStage]) state.polStage = 0;
      v.innerHTML = `<div class="space-y-4 ${painted ? "" : "anim"} pb-20">
        <section class="card p-5">
          <div class="flex flex-wrap items-center gap-x-5 gap-y-2.5 mb-4"><h2 class="text-[15px] font-semibold text-fg">Scan profiles</h2>
            <span class="ml-auto flex flex-wrap items-center gap-x-5 gap-y-2">${useSelect("ondemand", "On-demand")}${useSelect("weekly", "Weekly")}${sw(!!d.weekly_enabled, `id="pol-weekly" aria-label="Run the weekly scan" title="Run the weekly scan"`, !canEdit)}</span></div>
          <div class="grid sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">${cads.map(profileTile).join("")}
            ${canEdit ? `<button type="button" data-newprofile class="rounded-xl border border-dashed border-borderStrong min-h-[104px] grid place-items-center text-[13px] font-medium text-fg2 hover:border-accent hover:text-accent hover:bg-accent/[.03] transition-colors"><span class="inline-flex items-center gap-2">${ph("plus", "text-[15px]")}New profile</span></button>` : ""}</div>
        </section>
        <section class="card px-5 py-3 flex flex-wrap items-center gap-3">
          <input id="pol-name" value="${esc(nameOf(cur))}" ${canEdit ? "" : "disabled"} maxlength="80" placeholder="Profile name" aria-label="Profile name" class="h-9 w-[240px] rounded-lg border border-border bg-surface px-3 text-[14px] font-semibold text-fg outline-none focus:border-accent"/>
          <span class="text-[12.5px] text-muted">${nOn} of ${mainKeys.length} stages on · all TCP ports</span>
          <span class="ml-auto flex flex-wrap items-center gap-2">${canEdit ? `<button type="button" data-dup class="tu-btn">${ph("copy", "text-[14px]")}Duplicate</button>${cads.length > 1 ? `<button type="button" data-del class="tu-btn">${ph("trash", "text-[14px] text-crit")}Delete</button>` : ""}<button type="button" data-testall class="tu-btn">${ph("play", "text-[13px] text-accent")}Check tools</button>` : `<span class="text-[12px] text-muted">${ph("lock-simple", "text-[13px]")} Admin only</span>`}</span></section>
        <div class="grid lg:grid-cols-[260px_minmax(0,1fr)] gap-4 items-start">
          ${stageNav(cur)}
          ${stagePanel(cur, state.polStage)}
        </div>
        <details id="pol-sched" ${schedOpen ? "open" : ""} class="card overflow-hidden"><summary class="px-4 py-3 cursor-pointer text-[12.5px] font-semibold flex items-center gap-2 list-none">${ph("calendar-blank", "text-[15px] text-[#6b7280]")}Schedule <span class="ml-auto text-[12px] font-normal text-[#6b7280]">${d.weekly_enabled ? "Weekly on" : "Weekly off"} · ${plural((d.seeds || []).length, "seed")}</span>${ph("caret-down", "text-[13px] text-[#9aa1ab]")}</summary>
          <table data-tu-nobar class="w-full text-[12.5px] border-t border-[#eef0f3]"><thead><tr class="text-left text-[11px] text-[#6b7280]"><th class="pl-5 py-2 font-medium">Seed</th><th class="px-2 py-2 font-medium">Repeats</th><th class="px-2 pr-5 py-2 text-right font-medium">Next run</th></tr></thead><tbody>${seeds || `<tr><td colspan="3" class="px-5 py-3 text-[#6b7280]">No enabled seeds.</td></tr>`}</tbody></table></details>
      </div>
      <div id="pol-bar"></div>`;
      bind(); paintBar();
      if (painted && window.scrollY !== y) window.scrollTo(0, y);
      painted = true;
    }

    const setRate = (p, val) => { const n = Math.round(Number(val)); if (Number.isFinite(n) && n > 0) p.masscan_rate = Math.max(RATE.min, Math.min(RATE.max, n)); };

    /* New profile: a name, where to start from, and every tool as a tile to tick — created in one step */
    function newProfile() {
      const base = () => clone(sp.default_steps);
      const empty = () => { const p = base(); p.ports = "full"; p.engines = ["masscan"]; p.verify = true; ["passive", "web", "reputation_feeds", "osint_sources"].forEach((k) => { if (k in p) p[k] = []; }); ["udp", "katana", "nuclei", "screenshots", "mirror"].forEach((k) => { p[k] = false; }); p.deep = "off"; return p; };
      let p = base();
      const G = [["Ports & services", [["verify", null, "nmap services", "nmap"], ["nuclei", null, "nuclei", "nuclei"]]],
        ["Web & TLS", [...byKey.web.tools.map((t) => ["web", t, toolLabel(byKey.web, t), t]), ["katana", null, "katana crawler", "katana"]]],
        ["Passive intel", stageTools(STAGES[0]).map(([k, t, label]) => [k, t, label, t])],
        ["Extras", [["screenshots", null, "Screenshots", "chromium"], ["mirror", null, "Site mirror", "mirror"], ["identity", null, "Ownership", "rdap"]]]];
      const has = ([k, t]) => (t ? (p[k] || []).includes(t) : isOn(p, k));
      const dlg = dialogShell({ title: "New scan profile", verb: "Create profile", icon: "sliders-horizontal", body: `
        <div class="grid grid-cols-2 sm:grid-cols-[1fr_170px_120px_150px] gap-3">
          <label class="block text-[12px] font-medium text-fg2">Name<input data-n maxlength="80" placeholder="e.g. Web servers" autocomplete="off" class="mt-1 h-9 w-full rounded-lg border border-border bg-surface px-3 text-[13.5px] text-fg outline-none focus:border-accent"/></label>
          <label class="block text-[12px] font-medium text-fg2">Start from<select data-from class="mt-1 h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-[13px]"><option value="">Recommended tools</option><option value="-">Ports only</option>${(sp.profiles || []).map((x) => `<option value="${esc(x.key)}">Copy of ${esc(x.name)}</option>`).join("")}</select></label>
          <label class="block text-[12px] font-medium text-fg2">masscan packets/s<input data-prate type="number" min="${RATE.min}" max="${RATE.max}" step="100" class="mt-1 h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-[13px] tnum"/></label>
          <label class="block text-[12px] font-medium text-fg2">UDP ports<select data-udp class="mt-1 h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-[13px]"><option value="off">Off</option>${Object.entries(byKey.udp_scope.choices).map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join("")}</select></label></div>
        <div data-grid class="max-h-[50vh] overflow-y-auto -mx-1 px-1 space-y-3.5"></div>` });
      dlg.panel.style.width = "min(760px, 94vw)";
      const q = (x) => dlg.panel.querySelector(x), grid = q("[data-grid]"), name = q("[data-n]"), err = q("[data-err]");
      const draw = () => { const y = grid.scrollTop; q("[data-prate]").value = rateOf(p); q("[data-udp]").value = p.udp ? p.udp_scope : "off";
        grid.innerHTML = G.map(([title, items], gi) => `<div><div class="flex items-center gap-2 mb-1.5"><span class="text-[12px] font-semibold text-fg">${title}</span><span class="text-[11.5px] text-muted tnum">${items.filter(has).length} of ${items.length}</span></div>
          <div class="grid grid-cols-2 sm:grid-cols-3 gap-2">${items.map((it, ii) => { const on = has(it); return `<button type="button" role="checkbox" aria-checked="${on}" data-t="${gi}.${ii}" class="flex items-center gap-2.5 h-11 px-2.5 rounded-lg border text-left min-w-0 transition-colors ${on ? "border-accent/60 bg-accent/[.06]" : "border-border bg-surface hover:border-borderStrong"}">
            <span class="size-7 rounded-md grid place-items-center shrink-0 bg-surface2 ${on ? "" : "grayscale opacity-60"}">${engIcon(it[3], "16px")}</span><span class="flex-1 min-w-0 truncate text-[12.5px] ${on ? "text-fg font-medium" : "text-fg2"}" title="${esc(it[2])}">${esc(it[2])}</span><span class="text-accent ${on ? "" : "invisible"}">${ph("check-circle", "text-[16px]")}</span></button>`; }).join("")}</div></div>`).join(""); grid.scrollTop = y; };
      grid.onclick = (e) => { const b = e.target.closest("[data-t]"); if (!b) return; const [gi, ii] = b.dataset.t.split(".").map(Number), [k, t] = G[gi][1][ii];
        if (t) { const set = new Set(p[k] || []); set.has(t) ? set.delete(t) : set.add(t); p[k] = byKey[k].tools.filter((x) => set.has(x)); }
        else p[k] = !p[k];
        settle(p, k, byKey); draw(); grid.querySelector(`[data-t="${b.dataset.t}"]`)?.focus({ preventScroll: true }); };
      q("[data-from]").onchange = (e) => { const val = e.target.value; p = val === "-" ? empty() : val ? clone(saved(val).steps) : base(); draw(); };
      q("[data-prate]").onchange = (e) => { setRate(p, e.target.value); draw(); };
      q("[data-udp]").onchange = (e) => { p.udp = e.target.value !== "off"; if (p.udp) p.udp_scope = e.target.value; settle(p, "udp", byKey); draw(); };
      dlg.form.onsubmit = async (e) => { e.preventDefault(); const nm = name.value.trim(), btn = dlg.form.querySelector("[type=submit]");
        const fail = (m) => { err.textContent = m; err.classList.remove("hidden"); name.focus(); };
        if (!nm) return fail("Give the profile a name.");
        if ((sp.profiles || []).some((x) => x.name.trim().toLowerCase() === nm.toLowerCase())) return fail("A profile with this name already exists.");
        btn.disabled = true;
        try { const r = await api("/scan-profiles", { method: "POST", body: { name: nm, steps: p, from: "standard" } }); dlg.close(); toast(`${nm} created`); await reload(r.profile.key); }
        catch (er) { btn.disabled = false; fail(er.message); } };
      draw(); setTimeout(() => name.focus(), 0);
    }

    /* the command drawer: what this tool runs in the chosen policy, every argument explained, and what it feeds */
    async function openCommands(stepKey, tool) {
      let cmds = {}; try { cmds = (await preview(work[cur])).profiles[0].commands || {}; } catch (e) { toast(`Command preview unavailable: ${e.message}`, true); return; }
      document.querySelectorAll(".pol-cmd-drawer").forEach((e) => e.remove());
      const D = DOC();
      const key = stepKey === "engines" ? "ports" : stepKey;
      const stage = STAGES.find((sg) => sg.keys.includes(stepKey)) || {};
      const block = (c) => {
        const p = c.kind === "cmd" ? D.parse(c.cmd) : { items: [] };
        return `<div class="rounded-xl border border-border overflow-hidden">
          <div class="px-3.5 py-2.5 flex items-center gap-2 flex-wrap bg-surface2/60 border-b border-border/70">
            <span class="rounded px-1.5 py-0.5 text-[10.5px] font-medium ${c.kind === "cmd" ? "bg-[#eef3fb] text-[#1e50c9]" : "bg-[#ecf7f0] text-[#1e7f4f]"}">${c.kind === "cmd" ? "runs on the scanner" : "API call · no packets to the target"}</span>
            ${c.note ? `<span class="text-[11.5px] text-fg2">${esc(c.note)}</span>` : ""}
            <button data-copy="${esc(c.cmd)}" class="ml-auto inline-flex items-center gap-1 text-[11.5px] text-[#1e50c9] hover:underline">${ph("copy", "text-[12px]")}Copy</button></div>
          <pre class="cmd-pre bg-[#0f141a] text-[#d7e2ee] px-3.5 py-2.5 text-[11.5px] leading-relaxed whitespace-pre-wrap break-all m-0 max-h-[140px] overflow-auto">${c.kind === "cmd" ? '<span class="text-[#7dd3fc]">$</span> ' : ""}${esc(c.cmd)}</pre>
          ${p.items.length ? `<details class="group/a border-t border-border/60"><summary class="list-none cursor-pointer px-3.5 py-2 text-[11.5px] font-medium text-fg2 hover:bg-surface2/60 flex items-center gap-1.5">${ph("caret-right", "text-[11px] transition-transform group-open/a:rotate-90")}Arguments explained <span class="text-muted font-normal">(${p.items.length})</span></summary>
            <table data-native-filters="1" class="w-full table-fixed text-[11.5px]"><colgroup><col style="width:22%"><col style="width:36%"><col></colgroup><tbody>${p.items.map((x) => `<tr class="border-t border-border/50 align-top"><td class="pl-3.5 pr-2 py-1.5 font-mono whitespace-normal break-all ${x.flag ? "text-[#1e50c9]" : "text-muted"}">${x.flag ? esc(x.flag) : "target"}</td><td class="px-2 py-1.5 font-mono whitespace-normal break-all"><span class="block max-h-[84px] overflow-y-auto whitespace-normal">${x.value != null ? esc(x.value) : ""}</span></td><td class="pr-3.5 py-1.5 text-fg2 whitespace-normal break-words">${esc(x.meaning === "target" ? "What the tool runs against" : x.meaning || "")}</td></tr>`).join("")}</tbody></table></details>` : ""}
        </div>`;
      };
      // the commands come from the SAVED policy; a tool switched on but not saved yet has none to show
      const offWhy = (c) => {
        const p = work[c], st_ = byKey[stepKey];
        const onNow = st_ && st_.type === "tools" ? (p[stepKey] || []).includes(tool) : isOn(p, key);
        if (!onNow) return `${esc(tool)} is off in this profile, so nothing runs.`;
        return "This step has no command preview (it runs only when its condition is met during the scan).";
      };
      const cols = [cur].map((c) => {
        const all = cmds[key] || [];
        const list = tool ? all.filter((x) => x.tool === tool) : all;
        return `<section><div class="flex items-center gap-1.5 mb-2 text-[12.5px] font-semibold text-fg">${ph(ICON[c] || "sliders-horizontal", "text-[14px] text-[#2f6bed]")}${esc(nameOf(c))}</div>
          ${list.length ? `<div class="space-y-2">${list.map(block).join("")}</div>` : `<div class="rounded-xl border border-dashed border-border px-3 py-4 text-[12px] text-muted">${offWhy(c)}</div>`}</section>`;
      }).join("");
      const what = (D.tools[tool] || {}).what || "";
      const dr = document.createElement("div");
      dr.className = "pol-cmd-drawer fixed inset-0 z-[80] flex justify-end";
      dr.innerHTML = `<div data-x class="absolute inset-0 bg-black/30"></div>
        <aside class="relative h-full w-full max-w-[820px] bg-surface shadow-2xl overflow-y-auto">
          <div class="sticky top-0 z-[1] bg-surface border-b border-border px-5 py-4 flex items-start gap-3">
            <span class="size-10 rounded-xl grid place-items-center shrink-0 bg-[#f4f6f9] border border-border/70">${engIcon(tool, "20px")}</span>
            <div class="flex-1 min-w-0"><div class="text-[16px] font-semibold">${esc(tool)} <span class="text-muted font-normal text-[13px]">· ${esc(stage.title || stepKey)}</span></div>
              ${what ? `<div class="text-[12px] text-fg2 mt-0.5">${esc(what)}</div>` : ""}</div>
            <button type="button" data-x class="size-8 grid place-items-center rounded-lg hover:bg-surface2" aria-label="Close">${ph("x", "text-[15px]")}</button></div>
          <div class="p-5 space-y-5">
            <div class="grid gap-5">${cols}</div></div></aside>`;
      document.body.appendChild(dr);
      dr.querySelectorAll("[data-x]").forEach((x) => x.onclick = () => dr.remove());
      dr.querySelectorAll("[data-copy]").forEach((b) => b.onclick = () => { navigator.clipboard?.writeText(b.dataset.copy); toast("Command copied"); });
      const esc_ = (e) => { if (e.key === "Escape") { dr.remove(); document.removeEventListener("keydown", esc_); } };
      document.addEventListener("keydown", esc_);
      window.addEventListener("hashchange", () => dr.remove(), { once: true });   // never outlive the page it belongs to
    }

    /* the TCP / UDP port lists nmap always probes: shared by both policies, editable, resettable to the built-in list */
    function editPorts(proto) {
      const cur_ = (PL[proto] || []).join(", "), dflt = (PL[proto + "_default"] || []).join(", ");
      const dlg = dialogShell({ title: `${proto.toUpperCase()} ports nmap always checks`, verb: "Save ports", icon: "list-numbers",
        body: `<p class="text-[12.5px] text-fg2 leading-relaxed">${proto === "tcp" ? "On every live host, nmap verifies these TCP ports on top of what the discovery sweep found — so a sweep that missed 22 or 3389 never leaves it unchecked." : "The UDP pass probes these ports on every live host (DNS, SNMP, NTP, IKE, SIP, telecom …)."} Applies to both policies. Numbers and ranges, e.g. <span class="font-mono">22, 80, 8000-8100</span>.</p>
          <textarea data-pl rows="7" ${canEdit ? "" : "disabled"} class="w-full rounded-lg border border-border px-3 py-2 font-mono text-[12px] leading-relaxed outline-none focus:border-borderStrong">${esc(cur_)}</textarea>
          <div class="flex items-center justify-between text-[11.5px] text-muted"><span data-plc></span><button type="button" data-pld class="text-accent hover:underline">Reset to the built-in list (${(PL[proto + "_default"] || []).length})</button></div>` });
      dlg.panel.style.width = "min(640px, 96vw)";
      const ta = dlg.panel.querySelector("[data-pl]"), cnt = dlg.panel.querySelector("[data-plc]");
      const count = () => { cnt.textContent = `${(ta.value.match(/\d+(\s*-\s*\d+)?/g) || []).length} entries`; };
      ta.oninput = count; count();
      dlg.panel.querySelector("[data-pld]").onclick = () => { ta.value = dflt; count(); };
      dlg.form.onsubmit = async (e) => {
        e.preventDefault(); if (!canEdit) { dlg.close(); return; }
        const val = ta.value.trim() === dflt ? "" : ta.value.trim();
        try { await api("/settings", { method: "PUT", body: { [proto + "_major_ports"]: val } }); dlg.close(); toast(`${proto.toUpperCase()} ports saved`); policiesView(v); }
        catch (err) { const eb = dlg.panel.querySelector("[data-err]"); eb.textContent = err.message; eb.classList.remove("hidden"); }
      };
    }
    /* which Nessus template / policy or OpenVAS scan config the deep scan uses */
    async function chooseProfile(engine) {
      let pr = null; try { pr = await api("/deep/profiles"); } catch (_e) { pr = null; }
      const P = (pr || {})[engine] || { options: [], current: "" };
      const cur_ = (engine === "openvas" ? DP.openvas : DP.nessus) || "";
      const opts = [...new Set([...(cur_ ? [cur_] : []), ...(P.options || [])])];
      const dlg = dialogShell({ title: `${engine === "openvas" ? "OpenVAS scan config" : "Nessus scan profile"}`, verb: "Use this profile", icon: "sliders",
        body: `<p class="text-[12.5px] text-fg2 leading-relaxed">${P.live ? "Read from the server just now." : `Standard names${P.error ? " — the server could not be read from this console (" + esc(P.error) + ")" : ""}; the scanner running the deep scan looks the name up on its side.`} Type another name to use a custom ${engine === "openvas" ? "config" : "template or saved policy"}.</p>
          <input data-prof list="prof-list" value="${esc(cur_)}" placeholder="${engine === "openvas" ? "Full and fast" : "Basic Network Scan"}" class="h-10 w-full rounded-lg border border-border px-3 text-[13px] outline-none focus:border-borderStrong" ${canEdit ? "" : "disabled"}/>
          <datalist id="prof-list">${opts.map((o) => `<option value="${esc(o)}"></option>`).join("")}</datalist>
          <div class="flex flex-wrap gap-1.5">${opts.slice(0, 14).map((o) => `<button type="button" data-po="${esc(o)}" class="h-7 px-2.5 rounded-md border border-border text-[12px] hover:border-borderStrong ${o === cur_ ? "border-accent/50 bg-accent/10 text-accent" : "text-fg2"}">${esc(o)}</button>`).join("")}</div>` });
      dlg.panel.style.width = "min(560px, 96vw)";
      const inp = dlg.panel.querySelector("[data-prof]");
      dlg.panel.querySelectorAll("[data-po]").forEach((b) => b.onclick = () => { inp.value = b.dataset.po; dlg.panel.querySelectorAll("[data-po]").forEach((x) => x.classList.toggle("text-accent", x === b)); });
      dlg.form.onsubmit = async (e) => {
        e.preventDefault(); if (!canEdit) { dlg.close(); return; }
        try { await api("/settings", { method: "PUT", body: { [engine === "openvas" ? "openvas_config" : "nessus_policy"]: inp.value.trim() } }); dlg.close(); toast("Deep-scan profile saved"); policiesView(v); }
        catch (err) { const eb = dlg.panel.querySelector("[data-err]"); eb.textContent = err.message; eb.classList.remove("hidden"); }
      };
    }

    /* live checks: each name is a connector test; a group (reputation / osint) tests every included member */
    const allTests = () => {
      const p = work[cur], names = new Set();
      STAGES.forEach((sg) => { if (!sg.keys.some((k) => byKey[k] && isOn(p, k))) return;
        stageTools(sg).forEach(([k, t, , selectable]) => { if (!selectable || (p[k] || []).includes(t)) names.add(TEST_OF[t] || (Object.values(GROUPS).includes(k) && SRC_TEST[t]) || (k === "mirror" || k === "screenshots" ? "screenshot" : t)); }); });
      return [...names];
    };
    const expand = (name) => name === "reputation" ? (work[cur].reputation_feeds || []).map((t) => SRC_TEST[t] || t)
      : name === "osint" ? (work[cur].osint_sources || []).map((t) => SRC_TEST[t] || t) : [name];
    async function runTests(names, btn) {
      const list = [...new Set(names.flatMap(expand))].filter((n) => !["reputation", "osint"].includes(n));
      if (!list.length) { toast("Nothing to test here"); return; }
      const prev = btn ? btn.innerHTML : ""; if (btn) { btn.disabled = true; btn.innerHTML = `${ph("circle-notch", "spin text-[15px]")}Checking…`; }
      let ok = 0, bad = [];
      for (const n of list) {
        try { const r = await api(`/connectors/test/${encodeURIComponent(n)}`, { method: "POST" }); r.ok ? ok++ : bad.push(n); } catch (_e) { bad.push(n); }
      }
      try { const fresh = await api("/policies"); TS = fresh.tool_status || TS; } catch (_e) { /* keep the old status */ }
      if (btn && btn.isConnected) { btn.disabled = false; btn.innerHTML = prev; }
      toast(bad.length ? `${ok} passed, ${bad.length} failed: ${bad.slice(0, 4).join(", ")}${bad.length > 4 ? "…" : ""}` : `${plural(ok, "check")} passed`, !!bad.length);
      paint();
    }

    /* the stage's command preview, for the profile as edited */
    async function fillCmds() {
      const slot = v.querySelector("[data-pol-cmds]"); if (!slot || !window.POLUI) return;
      const sg = STAGES[state.polStage];
      try { const r = await preview(work[cur]); if (slot.isConnected) { slot.innerHTML = POLUI.stageCommands(r.profiles[0].commands, sg.keys, { dirty: dirty() }); POLUI.bindCopy(slot); } }
      catch (e) { if (slot.isConnected) slot.innerHTML = `<div class="text-[12.5px] text-muted">Command preview unavailable: ${esc(e.message)}</div>`; }
    }

    function bind() {
      fillCmds();
      const name = $("#pol-name", v);
      if (name) name.oninput = () => { meta[cur].name = name.value; paintBar(); };
      v.querySelectorAll("[data-newprofile]").forEach((b) => b.onclick = () => newProfile());
      v.querySelectorAll("[data-dup]").forEach((b) => b.onclick = async () => { if (dirty()) { toast("Save or discard your changes first", true); return; } try { const r = await api(`/scan-profiles/${encodeURIComponent(cur)}/duplicate`, { method: "POST", body: {} }); toast("Profile duplicated"); await reload(r.profile.key); } catch (e) { toast(e.message, true); } });
      v.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => {
        const p = saved(cur), used = usedBy(p);
        if (!(await askConfirm({ title: `Delete “${p.name}”?`, icon: "trash", danger: true, verb: "Delete profile", body: used ? `Used by ${used}. They go back to the default.` : "This profile is not used by any seed or schedule." }))) return;
        try { await api(`/scan-profiles/${encodeURIComponent(cur)}${used ? "?reassign=" : ""}`, { method: "DELETE" }); toast("Profile deleted"); await reload(sp.default_key); } catch (e) { toast(e.message, true); } });
      v.querySelectorAll("[data-cadsel]").forEach((x) => x.onchange = async () => { const c = x.dataset.cadsel;
        try { await api("/policies", { method: "PUT", body: { cadence_profiles: { [c]: x.value } } }); sp.cadence_profiles[c] = x.value; sp.profiles = (await api("/scan-profiles")).profiles; paint(); toast(`${c === "weekly" ? "Weekly" : "On-demand"} scans now use ${(saved(x.value) || {}).name || "their own steps"}`); }
        catch (e) { toast(e.message, true); paint(); } });
      v.querySelectorAll("[data-stage]").forEach((b) => b.onclick = () => { state.polStage = +b.dataset.stage; paint(); });
      v.querySelectorAll("[data-test]").forEach((b) => b.onclick = () => runTests(b.dataset.test.split(","), b));
      v.querySelectorAll("[data-testall]").forEach((b) => b.onclick = () => runTests(allTests(), b));
      v.querySelectorAll("[data-ports]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); editPorts(b.dataset.ports); });
      v.querySelectorAll("[data-profile]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); chooseProfile(b.dataset.profile); });
      v.querySelectorAll("[data-pol]").forEach((b) => b.onclick = () => { cur = b.dataset.pol; paint(); });
      v.querySelectorAll("[data-open]").forEach((t) => t.onclick = (e) => { e.stopPropagation(); openCommands(t.dataset.open, t.dataset.tool); });
      v.querySelectorAll("input[data-step]").forEach((inp) => inp.onchange = () => {
        const p = work[inp.dataset.cad], k = inp.dataset.step;
        if (inp.dataset.group) {
          const dflt = (d.defaults[inp.dataset.cad] || {})[k] || [];
          p[k] = inp.checked ? clone(dflt.length ? dflt : byKey[k].tools.slice(0, 1)) : [];
          if (k === "passive") Object.values(GROUPS).forEach((g) => { p[g] = inp.checked ? clone((d.defaults[inp.dataset.cad] || {})[g] || byKey[g].tools) : []; });
        } else p[k] = inp.checked;
        settle(p, k, byKey); paint();
      });
      v.querySelectorAll("select[data-step]").forEach((s) => s.onchange = () => { const p = work[s.dataset.cad]; p[s.dataset.step] = s.dataset.num ? Number(s.value) : s.value; settle(p, s.dataset.step, byKey); paint(); });
      v.querySelectorAll("input[data-rate]").forEach((i) => i.onchange = () => { setRate(work[i.dataset.cad], i.value); paint(); });
      v.querySelectorAll("button[data-tstep]").forEach((b) => b.onclick = () => {
        const p = work[b.dataset.cad], k = b.dataset.tstep, t = b.dataset.tool;
        const set = new Set(p[k]); set.has(t) ? set.delete(t) : set.add(t);
        p[k] = byKey[k].tools.filter((x) => set.has(x)); settle(p, k, byKey); paint();
      });
      const wk = $("#pol-weekly", v);
      if (wk) wk.onchange = async () => {
        try { await api("/policies", { method: "PUT", body: { weekly_enabled: wk.checked } }); d.weekly_enabled = wk.checked; paint(); toast(wk.checked ? "Weekly scan switched on" : "Weekly scan switched off"); }
        catch (e) { toast(e.message, true); wk.checked = !wk.checked; }
      };
    }
    paint();
  }

  Object.assign(VIEWS, { policies: policiesView });   // the sidebar entry lives in app.js NAV, beside Scan Console
})();
