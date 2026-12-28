/* explorer.js — fast filtering for the inventory views (loads after app.js and r7views.js).
   Every list here filters, sorts, pages and exports on the server (/api/easm/explore/*), so a 1,500-host surface is
   never cut to the first 500 rows or to the page on screen. Filters live in the URL (#route?k=v): links can be shared
   and the browser's back / forward buttons step through them. "/" focuses the page's search box.
   Shared pieces: EX.facetBar (filter pills with counts), EX.setUrl, EX.download (server CSV), EX.qfetch (binds a
   qpage table to an explore endpoint). The Assets tab is drawn here (exAssets); IP Addresses, Network Services,
   Vulnerabilities and Technologies keep their views in app.js and call into EX. */
(function () {
  const EX = (window.EX = {});
  const MULTI = ["port", "service", "product", "severity", "asn", "country", "target", "cert", "proto", "os", "netname", "attribution", "tag"];
  const SEARCH_HELP = "IP, CIDR, hostname, port, service, product or CVE — e.g. 198.18.4.0/22 3389, svc:redis, CVE-2024-6387";

  /* ---------------------------------------------------------------- URL state */
  EX.qs = (obj) => {
    const u = new URLSearchParams();
    Object.entries(obj || {}).forEach(([k, v]) => {
      if (v == null || v === "" || v === false || (Array.isArray(v) && !v.length)) return;
      u.set(k, Array.isArray(v) ? v.join("|") : v === true ? "1" : String(v));
    });
    return u.toString();
  };
  // replaceState while typing, pushState for a deliberate filter change — back / forward then walk the filters
  EX.setUrl = (route, obj, push) => {
    const q = EX.qs(obj), h = "#" + route + (q ? "?" + q : "");
    if (location.hash === h || (location.hash === "" && h === "#" + route)) return;
    history[push ? "pushState" : "replaceState"](null, "", h);
    state.routeQuery = Object.fromEntries(new URLSearchParams(q));
  };
  EX.list = (v) => String(v || "").split("|").map((x) => x.trim()).filter(Boolean);

  /* ---------------------------------------------------------------- CSV from the server (every matching row) */
  EX.download = async (path, label) => {
    toast(`Preparing ${label || "the export"}…`);
    try {
      const r = await fetch("/api/easm" + path, { credentials: "same-origin" });
      if (r.status === 401 && typeof onAuthLost === "function") onAuthLost();
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
      const blob = await r.blob();
      const m = /filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "");
      const url = URL.createObjectURL(blob), a = document.createElement("a");
      a.href = url; a.download = m ? m[1] : "export.csv"; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch (e) { toast(`Export failed: ${e.message}`, true); }
  };

  /* ---------------------------------------------------------------- facets */
  const cap = (s) => String(s || "").replace(/^./, (c) => c.toUpperCase());
  const SEVTONE = { critical: "text-crit", high: "text-serious", medium: "text-warn", low: "text-info", info: "text-fg2" };
  EX.FACETS = {
    active: { label: "Active ports", icon: "pulse", single: true, fmt: (e) => e.label || (e.value === "1" ? "With active ports" : "No active ports") },
    port: { label: "Port", icon: "plugs-connected", fmt: (e) => `${e.value}${typeof SVCNAME !== "undefined" && SVCNAME[e.value] ? ` · ${SVCNAME[e.value]}` : ""}`, mono: true },
    service: { label: "Service", icon: "plug" },
    product: { label: "Product", icon: "package" },
    severity: { label: "Severity", icon: "warning", fmt: (e) => cap(e.value), tone: (e) => SEVTONE[e.value] },
    asn: { label: "ASN", icon: "tree-structure", fmt: (e) => e.label ? `${e.value} · ${e.label}` : e.value },
    country: { label: "Country", icon: "globe-hemisphere-west" },
    target: { label: "Seed", icon: "crosshair", fmt: (e) => e.label || `Seed ${e.value}` },
    kev: { label: "Known exploited", icon: "warning-octagon", toggle: "1" },
    web: { label: "Web", icon: "globe", single: true },
    cert: { label: "Certificate", icon: "certificate", fmt: (e) => e.label || e.value },
    proto: { label: "Protocol", icon: "arrows-left-right", fmt: (e) => String(e.value).toUpperCase() },
    category: { label: "Tag", icon: "tag" },
    os: { label: "OS", icon: "desktop" }, netname: { label: "Network", icon: "network" },
    name: { label: "Finding", icon: "bug-beetle" }, hostname: { label: "Hostname", icon: "textbox" }, response: { label: "Response", icon: "chat-text" }, first_days: { label: "First seen", icon: "calendar-plus", single: true, fmt: (e) => e.label || `Last ${e.value} days` },
    cloud: { label: "Cloud provider", icon: "cloud" }, vt: { label: "VirusTotal", icon: "shield-check", single: true, fmt: (e) => e.label || cap(e.value) }, nessus: { label: "Nessus scan", icon: "shield-check", fmt: (e) => e.label || cap(String(e.value).replace(/_/g, " ")) }, type: { label: "Type", icon: "tag", fmt: (e) => e.label || "IP address" },
    ips: { label: "Asset", icon: "monitor", fmt: (e) => e.label || e.value, find: async (q) => ((await api(`/explore/hosts?${EX.qs({ q, size: 50, facets: "0", live: "all" })}`)).rows || []).map((r) => ({ value: r.ip, label: r.hostname ? `${r.ip} · ${r.hostname}` : r.ip })) },
    org: { label: "Owner / Org", icon: "buildings" }, public: { label: "Public?", icon: "globe-simple", fmt: (e) => e.label || (e.value === "1" ? "Public" : "Private") }, ipver: { label: "IP version", icon: "hash", fmt: (e) => e.label || `IPv${e.value}` },
    risk_band: { label: "Risk", icon: "gauge", fmt: (e) => e.label || cap(e.value) }, seen_days: { label: "Last seen", icon: "calendar-blank", single: true, fmt: (e) => e.label || `Last ${e.value} days` },
    attribution: { label: "Attribution", icon: "git-fork", fmt: (e) => cap(e.value) }, tag: { label: "Tag", icon: "tag" },
  };
  const fmtVal = (key, e) => { const d = EX.FACETS[key] || {}; return d.fmt ? d.fmt(e) : String(e.value); };

  /* The filter bar. o = { keys, facets, get(key) -> [values], set(key, values), total, totalAll, noun, extraChips, clearAll }
     The first few fields are always there; every other field sits under "Add filter" and joins the bar once it is set.
     Each opens the same searchable pick-list with counts (table-ui.js). */
  const defOf = (o, key) => (o.defs || {})[key] || EX.FACETS[key] || { label: key };
  const openFacet = (anchor, key, o, back) => { const d = defOf(o, key), fmtV = (e) => (d.fmt ? d.fmt(e) : e.label != null ? e.label : str_(e.value));
    return TU.menu(anchor, { title: d.label, single: d.single, search: d.find, back, selected: o.get(key), width: ["ips", "asn", "org", "asset", "name", "product", "response"].includes(key) ? 300 : 240,
      options: (d.options || (o.facets || {})[key] || []).map((e) => ({ value: e.value, label: fmtV(e), n: e.n, tone: d.tone ? d.tone(e) : "" })),
      onApply: (vals) => o.set(key, vals) }); };
  EX.openFacet = openFacet;
  EX.facetBar = (host, o) => {
    if (!host) return;
    const F = o.facets || {}, extra = o.extraChips || [];
    const lab = (key, val) => { const d = defOf(o, key), e = (d.options || F[key] || []).find((x) => str_(x.value) === str_(val)) || { value: val }; return d.fmt ? d.fmt(e) : e.label != null ? e.label : str_(e.value); };
    const lead = o.lead || o.keys.filter((k) => !defOf(o, k).toggle).slice(0, 3);
    const inBar = o.keys.filter((k) => lead.includes(k) || o.get(k).length), any = o.any != null ? o.any : o.keys.some((k) => o.get(k).length) || extra.length;
    const shown = o.total != null ? `<span class="text-[12.5px] text-muted whitespace-nowrap" data-ex-count><b class="text-fg tnum font-semibold">${fmt(o.total)}</b>${o.totalAll != null && o.totalAll !== o.total ? ` of <span class="tnum">${fmt(o.totalAll)}</span>` : ""} ${esc(o.noun || "rows")}</span>` : "";
    host.innerHTML = `<div class="flex flex-wrap items-center gap-1.5">${inBar.map((k) => { const d = defOf(o, k);
      return d.toggle ? `<span class="tu-btn on">${ph(d.icon, "text-[14px] text-crit")}${esc(d.label)}<button type="button" class="rm" data-exx="${k}" aria-label="Remove ${esc(d.label)} filter">${ph("x", "text-[11px]")}</button></span>`
        : TU.pill({ attrs: `data-exp="${k}"`, removeAttrs: `data-exx="${k}"`, label: d.label, icon: d.icon, values: o.get(k).map((x) => lab(k, x)) }); }).join("")}
      ${extra.map((c, i) => `<span class="tu-btn on">${esc(c.label)}<button type="button" class="rm" data-exe="${i}" aria-label="Remove ${esc(c.label)}">${ph("x", "text-[11px]")}</button></span>`).join("")}
      ${o.after || ""}${TU.addBtn("data-exadd")}${any ? TU.resetBtn("data-exreset") : ""}${o.countSlot ? "" : `<span class="ml-auto pl-2">${shown}</span>`}</div>`;
    if (o.countSlot) { o.countSlot.className = "h-8 inline-flex items-center"; o.countSlot.innerHTML = shown; }
    host.querySelectorAll("[data-exx]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); o.set(b.dataset.exx, []); });
    host.querySelectorAll("[data-exe]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); extra[+b.dataset.exe].clear(); });
    host.querySelectorAll("[data-exp]").forEach((b) => b.onclick = () => openFacet(b, b.dataset.exp, o));
    host.querySelector("[data-exadd]").onclick = (e) => { e.stopPropagation(); TU.addFilter(e.currentTarget, o.keys.map((k) => { const d = defOf(o, k);
      return { label: d.label, icon: d.icon, count: o.get(k).length, open: (a, back) => (d.toggle ? o.set(k, o.get(k).length ? [] : [d.toggle]) : openFacet(a, k, o, back)) }; })); };
    const r = host.querySelector("[data-exreset]"); if (r) r.onclick = () => (o.clearAll ? o.clearAll() : o.keys.forEach((k) => o.get(k).length && o.set(k, [], true)));
  };
  function str_(x) { return String(x == null ? "" : x); }

  /* ---------------------------------------------------------------- "/" focuses the page's search box */
  document.addEventListener("keydown", (e) => {
    if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
    const t = e.target, tag = (t && t.tagName) || "";
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(tag) || (t && t.isContentEditable)) return;
    const box = document.querySelector("#view [data-ex-search]") || [...document.querySelectorAll("#view input[type=search], #view input[placeholder]")].find((x) => x.offsetParent && /search|filter/i.test(x.placeholder || ""));
    if (!box) return;
    e.preventDefault(); box.focus(); box.select && box.select();
  });
  EX.searchHint = `<kbd class="hidden sm:inline-grid place-items-center absolute right-2.5 top-1/2 -translate-y-1/2 h-5 min-w-[20px] px-1 rounded border border-border bg-surface2 text-[11px] text-muted font-mono pointer-events-none" title="Press / to search">/</kbd>`;
  EX.SEARCH_HELP = SEARCH_HELP;

  /* ---------------------------------------------------------------- qpage binding (IP Addresses, Network Services)
     o = { v, route, key, path, heads, colParams {head: param}, sortMap {colIndex: sortKey}, facets [keys],
           colFacets {param: facetKey}, extraFacets "os,netname", scope [param names passed through], noun }
     Lays out a facet bar above the qpage table and returns the fetch function qpage expects, extended with
     .colOptions (column filter choices from the server facets) and .csv (export every matching row). */
  EX.qfetch = (o) => {
    const rq = state.routeQuery || {};
    const plain = o.heads.map((h) => String(h).replace(/<[^>]*>/g, "").trim());
    const colOf = Object.fromEntries(Object.entries(o.colParams).map(([h, prm]) => [prm, plain.indexOf(h)]));
    let st = (state[o.key] = Object.assign({ q: "", page: 1, size: 25, sort: null, hidden: {}, colFilters: {} }, state[o.key] || {}));
    // the URL is the source of truth for every filter: a shared link or a back step lands on exactly that slice
    st.q = rq.q || ""; st.page = Math.max(1, +rq.page || 1); st.size = [25, 50, 100, 200].includes(+rq.size) ? +rq.size : (st.size || 25);
    st.colFilters = {}; st.ex = {};
    Object.entries(colOf).forEach(([prm, i]) => { if (rq[prm] && i >= 0) st.colFilters[i] = EX.list(prm === "ips" ? rq[prm].replace(/,/g, "|") : rq[prm]); });
    o.facets.forEach((k) => { if (!(k in colOf) && rq[k]) st.ex[k] = EX.list(rq[k]); });
    if (rq.sort) { const i = Object.entries(o.sortMap).find(([, s]) => s === rq.sort); st.sort = i ? { i: +i[0], dir: rq.dir === "desc" ? -1 : 1 } : null; } else st.sort = null;
    const scope = Object.fromEntries((o.scope || []).filter((k) => rq[k]).map((k) => [k, rq[k]]));
    o.v.innerHTML = `<div class="anim"><div data-extable></div></div>`;
    const bar = el(`<div data-exbar class="w-full"></div>`), table = o.v.querySelector("[data-extable]");
    let facets = {}, lastSig = null, last = null;
    const get = (k) => (k in colOf ? st.colFilters[colOf[k]] || [] : st.ex[k] || []);
    const filterParams = () => {
      const f = { ...scope, q: st.q };
      Object.entries(colOf).forEach(([prm, i]) => { if ((st.colFilters[i] || []).length) f[prm] = st.colFilters[i]; });
      Object.entries(st.ex || {}).forEach(([k, vals]) => { if (vals && vals.length) f[k] = vals; });
      if (st.sort && o.sortMap[st.sort.i]) { f.sort = o.sortMap[st.sort.i]; f.dir = st.sort.dir < 0 ? "desc" : "asc"; }
      return f;
    };
    const reload = () => { const r = table.querySelector("#q-ref"); if (r) r.click(); };
    const set = (k, vals) => {
      if (k in colOf) { if (vals.length) st.colFilters[colOf[k]] = vals; else delete st.colFilters[colOf[k]]; }
      else st.ex[k] = vals;
      st.page = 1; pushNext = true; reload();
    };
    let pushNext = false;
    const paint = (d) => { const slot = table.querySelector("#q-bar"); if (slot && bar.parentNode !== slot) { slot.replaceChildren(bar); }
      if (slot) slot.classList.toggle("own-row", o.facets.some((k) => get(k).length) || Object.keys(scope).length > 0);
      EX.facetBar(bar, { countSlot: table.querySelector("#q-count"), keys: o.facets, facets, get, set, total: d.total, totalAll: d.total_all, noun: o.noun, took: d.took_ms,
      extraChips: Object.keys(scope).map((k) => ({ label: `${k === "target" ? "Seed" : cap(k)}: ${scope[k]}`, clear: () => { delete scope[k]; st.page = 1; pushNext = true; reload(); } })),
      clearAll: () => { st.colFilters = {}; st.ex = {}; Object.keys(scope).forEach((k) => delete scope[k]); st.q = ""; const qq = table.querySelector("#q-q"); if (qq) qq.value = ""; st.page = 1; pushNext = true; reload(); } }); };
    const fetch_ = async (s) => {
      st = s;   // qpage keeps its own copy of state[key]: read the filters from the object it passes in
      const f = filterParams(), sig = EX.qs({ ...f, sort: "", dir: "" });
      const want = sig !== lastSig || !last;
      const qp = EX.qs({ ...f, page: s.page, size: s.size, facets: want ? [...o.facets, ...(o.extraFacets || [])].join(",") : "0" });
      const d = await api(`${o.path}?${qp}`);
      if (want) { facets = d.facets || {}; lastSig = sig; }
      last = d;
      EX.setUrl(o.route, { ...f, page: s.page > 1 ? s.page : "", size: s.size !== 25 ? s.size : "" }, pushNext); pushNext = false;
      if (!viewStale(o.v)) paint(d);
      return d;
    };
    fetch_.colParams = o.colParams;
    fetch_.ownBar = true;
    fetch_.colOptions = (head) => { const prm = o.colParams[head]; const k = (o.colFacets || {})[prm] || prm; return (facets[k] || []).map((e) => ({ value: String(e.value), label: fmtVal(k, e), n: e.n })); };
    fetch_.csv = () => EX.download(`${o.path}?${EX.qs({ ...filterParams(), format: "csv" })}`, `${fmt((last && last.total) || 0)} ${o.noun}`);
    fetch_.afterRender = () => {
      const qq = table.querySelector("#q-q");
      if (qq) { qq.setAttribute("data-ex-search", ""); qq.placeholder = "Search IP, host, port, CVE…"; qq.title = SEARCH_HELP; }
      // a page-size choice next to the pager, kept in the URL
      const foot = table.querySelector("#q-foot");
      if (foot && !foot.querySelector("[data-exsize]")) {
        foot.insertAdjacentHTML("beforeend", `<label class="ml-3 inline-flex items-center gap-1.5 text-[12px]">Rows<select data-exsize class="h-7 rounded-md border border-border bg-surface px-1.5 text-[12px]">${[25, 50, 100, 200].map((n) => `<option ${n === st.size ? "selected" : ""}>${n}</option>`).join("")}</select></label>`);
        foot.querySelector("[data-exsize]").onchange = (e) => { st.size = +e.target.value; st.page = 1; reload(); };
      }
    };
    fetch_.host = table;
    return fetch_;
  };

  /* ---------------------------------------------------------------- Assets tab */
  const ASSET_FACETS = ["active", "ips", "port", "service", "severity", "risk_band", "kev", "asn", "netname", "org", "country", "target", "os", "ipver", "public", "cloud", "type", "nessus", "web", "cert", "attribution", "tag", "seen_days"];
  const ASSET_LEAD = ["active", "port", "service", "severity"];
  const ASSET_SORTS = { ip: "ip", network: "netname", asn: "asn", owner: "org", os: "os", ports: "ports", findings: "findings", risk: "risk", last: "last_seen" };

  async function exAssets(v) {
    const rq = state.routeQuery || {};
    const prev = state.exAssets || {};
    const S = (state.exAssets = {
      q: rq.q || "", page: Math.max(1, +rq.page || 1), size: [25, 50, 100, 200].includes(+rq.size) ? +rq.size : prev.size || 25,
      sort: rq.sort || "", dir: rq.dir === "asc" ? "asc" : rq.sort ? "desc" : "",
      watched: rq.watched === "1", critical: rq.critical === "1", new_ports: rq.new_ports === "1",
      f: Object.fromEntries(ASSET_FACETS.map((k) => [k, k === "ips" ? String(rq.ips || "").split(/[|,]/).filter(Boolean) : EX.list(rq[k])])),
      scope: Object.fromEntries(["cidr", "domain"].filter((k) => rq[k]).map((k) => [k, rq[k]])),
      selected: prev.selected || [],
      cols: {},   // visible columns (rebuilt from the URL below)
    });
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex gap-1 border-b border-[#e4e6eb]"><button data-asset-tab="assets" class="r7tab on shrink-0">Assets</button><button data-asset-tab="seeds" class="r7tab shrink-0">Seeds</button></div>
      <div class="flex flex-wrap items-end justify-between gap-3">
        <div class="text-[13.5px] text-fg2"><span id="as-total" class="tnum font-semibold text-fg">—</span> assets<span id="as-split"></span></div>
        <div class="flex flex-wrap items-center gap-2">
          <button id="as-csv" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px]" title="Download every asset matching the search and filters">${ph("download-simple", "text-[14px]")}Export CSV</button>
          <button id="as-scan" class="btn btn-accent h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px]">${ph("play", "text-[13px]")}Scan surface</button>
          <button id="as-nessus" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px] disabled:opacity-40 disabled:cursor-not-allowed"></button>
          <button id="as-wf" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px] disabled:opacity-40 disabled:cursor-not-allowed">${ph("flow-arrow", "text-[14px]")}Run workflow ${ph("caret-down", "text-[11px]")}</button></div></div>
      <div class="card px-4 py-3 space-y-3">
        <div class="flex flex-wrap items-center gap-2">
          <div class="relative flex-1 min-w-[240px] max-w-[520px]">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="as-q" data-ex-search type="search" value="${esc(S.q)}" placeholder="Search IP, CIDR, hostname, port, service, CVE…" title="${esc(SEARCH_HELP)}" autocomplete="off" class="h-8 w-full rounded-lg border border-border bg-surface pl-9 pr-9 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors"/>${EX.searchHint}</div>
          <button id="as-watch" aria-pressed="${!!S.watched}" class="tu-btn ${S.watched ? "!bg-[#fff4d6] !border-[#e6c15a] !text-[#7a5a00]" : ""}">${ph(S.watched ? "star-fill" : "star", "text-[13px]")}Watchlist</button>
          <button id="as-crit" aria-pressed="${!!S.critical}" class="tu-btn ${S.critical ? "!bg-crit/10 !border-crit/40 !text-crit" : ""}">${ph("warning-octagon", "text-[13px]")}Critical only</button>
          <button id="as-newp" title="Assets with a port that appeared in the last 7 days, after their first scan" aria-pressed="${!!S.new_ports}" class="tu-btn ${S.new_ports ? "!bg-accent/10 !border-accent/40 !text-accent" : ""}">${ph("clock-counter-clockwise", "text-[13px]")}New ports · 7d</button>
          <span id="as-tokens" class="flex flex-wrap items-center gap-1"></span>
          <button id="as-cols" class="tu-btn ml-auto" title="Show or hide columns">${ph("columns", "text-[14px]")}Columns${ph("caret-down", "text-[11px] opacity-70")}</button></div>
        <div id="as-facets"></div></div>
      <div class="card overflow-hidden"><div class="overflow-auto max-h-[70vh]"><table id="as-table" data-native-filters="1" class="text-[13px] w-full">
        <thead id="as-head"></thead>
        <tbody id="as-body"></tbody></table></div>
        <div id="as-pager" class="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;
    const body = $("#as-body", v);
    let facets = {}, lastSig = null, data = { rows: [], total: 0 }, seq = 0, pushNext = false;
    // server params drive the API + CSV export; client-side column filters (cf) and hidden columns live in the hash only
    const params = () => ({ ...S.scope, q: S.q, watched: S.watched, critical: S.critical, new_ports: S.new_ports, ...S.f, ips: (S.f.ips || []).join(","), sort: S.sort, dir: S.sort ? S.dir : "" });
    const hiddenList = () => COLDEFS.filter((c) => c.hideable !== false && S.cols[c.id] === false).map((c) => c.id).join(",");
    const urlState = () => ({ ...params(), cols: hiddenList(), page: S.page > 1 ? S.page : "", size: S.size !== 25 ? S.size : "" });

    const portNums = (r) => [...new Set((r.ports || []).map((p) => +p.port).filter((n) => Number.isFinite(n)))].sort((a, b) => a - b);
    const derive = (r) => { const ip = r.ip || "", a = r.asset || {}, sub = r.hostname || a.name || ""; const portAll = portNums(r), portShow = portAll.slice(0, 6).join(", ") + (portAll.length > 6 ? ` +${portAll.length - 6}` : ""); const org = r.org || a.lobs || "—", meta = [r.country, r.seed, a.lobs].filter(Boolean).join(" · "); return { ip, a, sub, portAll, portShow, org, meta }; };
    const boolPill = (on) => `<span class="inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-0.5 text-[13px] font-medium ${on ? "bg-good/12 text-good" : "bg-surface2 text-fg2"}">${ph(on ? "check-circle" : "prohibit", "text-[13px]")}${on ? "True" : "False"}</span>`;
    const nessusPill = (s) => { const val = typeof s === "object" && s ? s.status : s; const cfg = { pending: ["Pending", "bg-warn/12 text-warn"], running: ["Running", "bg-accent/12 text-accent"], ok: ["Complete", "bg-good/12 text-good"], imported: ["Imported", "bg-good/12 text-good"], error: ["Failed", "bg-crit/12 text-crit"], not_configured: ["Not configured", "bg-surface2 text-muted"] }[String(val || "unknown").toLowerCase()] || [cap(val || "Unknown"), "bg-surface2 text-muted"];
      return `<span title="${esc(typeof s === "object" && s ? s.message || "" : "")}" class="inline-flex rounded-full px-2 py-0.5 text-[11.5px] font-medium ${cfg[1]}">${cfg[0]}</span>`; };

    /* an asset without a confirmed open port: say so, and name the ports a public database lists for it */
    const noPorts = (r) => { const l = r.listed_ports || [], nums = [...new Set(l.map((p) => p.port))], src = l.length ? engNames(l[0].source) : "";
      const tip = !l.length ? "Our scan found no open port here" : `${src} lists ${nums.join(", ")}. ${l.some((p) => p.state === "claimed") ? "Our scan has not confirmed them." : "Our scan did not find them open."}`;
      return `<span title="${esc(tip)}"><span class="inline-flex items-center gap-1 rounded-full bg-warn/12 text-warn px-2 py-0.5 text-[11.5px] font-medium whitespace-nowrap">${ph("plugs", "text-[12px]")}No active ports</span>${l.length ? `<span class="block text-[11.5px] text-muted mt-0.5 truncate">${esc(src)}: <span class="font-mono">${esc(nums.slice(0, 4).join(", "))}${nums.length > 4 ? ` +${nums.length - 4}` : ""}</span></span>` : ""}</span>`; };

    /* the other addresses the same name points at (an IPv4 and an IPv6 one): in the asset's own row, each a link */
    const sameName = (r, d) => { const g = r.same_name; if (!g) return "";
      const rest = g.addresses.filter((a) => a.ip !== d.ip), nums = (l) => l.map((p) => p.port).join(", ");
      const say = (a) => `${a.ip}: ${a.ports.length ? "open " + nums(a.ports) : a.scanned ? "no open port in our scan" : "not port-scanned yet"}${a.listed.length ? `; ${engNames(a.listed[0].source)} lists ${nums(a.listed)}` : ""}`;
      const link = (a) => a.known ? `<a href="#host?ip=${encodeURIComponent(a.ip)}" class="font-mono text-fg2 hover:text-accent hover:underline">${esc(a.ip)}</a>` : `<span class="font-mono">${esc(a.ip)}</span>`;
      return `<div class="text-[11.5px] text-muted mt-0.5 truncate max-w-[220px]" title="${esc(`${g.name} also points at\n${rest.map(say).join("\n")}`)}">+ ${link(rest[0])}${rest.length > 1 ? ` and ${rest.length - 1} more` : ""}</div>`; };

    /* every column defined once: header classes, cell renderer, the server filter its funnel opens, show/hide */
    const COLDEFS = [
      { id: "ip", facet: "ips", label: "Asset", th: "pl-3 pr-2", td: "pl-3 pr-2 py-2.5", sort: "ip", hideable: false,
        val: (r, d) => `${d.ip} ${d.sub}`,
        cell: (r, d) => `<div class="flex items-start gap-1.5"><button data-watch="${esc(d.ip)}" class="shrink-0 mt-0.5 ${r.watched ? "text-[#d29a00]" : "text-muted hover:text-[#d29a00]"} transition-colors" title="${r.watched ? "Remove from watchlist" : "Add to watchlist"}" aria-label="${r.watched ? "Remove from watchlist" : "Add to watchlist"}">${ph(r.watched ? "star-fill" : "star", "text-[15px]")}</button><div class="min-w-0" style="white-space:normal;overflow-wrap:anywhere">${ipLink(d.ip)}${d.sub ? `<div class="text-[11.5px] text-muted mt-0.5 truncate max-w-[220px]" title="${esc(d.sub)}">${esc(d.sub)}</div>` : ""}${sameName(r, d)}</div></div>` },
      { id: "type", extra: true, facet: "type", label: "Type", th: "px-2", td: "px-2 py-2.5 text-fg2",
        val: () => "IP address", cell: () => "IP address" },
      { id: "ipver", extra: true, facet: "ipver", label: "IP version", th: "px-2", td: "px-2 py-2.5 text-fg2",
        val: (r, d) => d.ip.includes(":") ? "IPv6" : "IPv4", cell: (r, d) => d.ip.includes(":") ? "IPv6" : "IPv4" },
      { id: "network", extra: true, facet: "netname", label: "Network", th: "px-2", td: "px-2 py-2.5 text-fg2", sort: "netname",
        val: (r) => r.netname || "", cell: (r) => `<span class="block truncate max-w-[200px]" title="${esc(r.netname || "")}">${esc(r.netname || "—")}</span>` },
      { id: "asn", facet: "asn", label: "ASN", th: "px-2", td: "px-2 py-2.5 text-fg2 font-mono", sort: "asn",
        val: (r) => r.asn || "", cell: (r) => esc(r.asn || "—") },
      { id: "public", extra: true, facet: "public", label: "Public?", th: "px-2", td: "px-2 py-2.5",
        val: (r, d) => isPublicIp(d.ip) ? "True" : "False", cell: (r, d) => boolPill(isPublicIp(d.ip)) },
      { id: "cloud", extra: true, facet: "cloud", label: "Cloud provider", th: "px-2", td: "px-2 py-2.5 text-fg2",
        val: (r, d) => cloudOf(d.org) || "", cell: (r, d) => `<span class="block truncate max-w-[140px]">${esc(cloudOf(d.org) || "—")}</span>` },
      { id: "owner", facet: "org", label: "Owner / Org", th: "px-2", td: "px-2 py-2.5", sort: "org",
        val: (r, d) => d.org === "—" ? "" : d.org,
        cell: (r, d) => `<div class="text-fg2 truncate max-w-[220px]" title="${esc(d.org)}">${esc(d.org)}</div>${d.meta ? `<div class="text-[11.5px] text-muted mt-0.5 truncate max-w-[220px]" title="${esc(d.meta)}">${esc(d.meta)}</div>` : ""}` },
      { id: "os", facet: "os", label: "OS", th: "px-2", td: "px-2 py-2.5 text-fg2", sort: "os",
        val: (r, d) => r.os_guess || d.a.os || r.os || "", cell: (r, d) => `<span class="block truncate max-w-[190px]">${osCell({ ...r, os: d.a.os })}</span>` },
      { id: "ports", facet: "port", label: "Open ports", th: "px-2", td: "px-2 py-2.5", sort: "ports",
        val: (r, d) => d.portAll.length || r.open_ports || 0,
        cell: (r, d) => !d.portAll.length ? noPorts(r) : `<span class="tnum text-fg">${fmt(d.portAll.length || r.open_ports || 0)}</span>${d.portShow ? `<div class="text-[11.5px] text-muted font-mono truncate" title="${esc(d.portAll.join(", "))}">${esc(d.portShow)}</div>` : ""}` },
      { id: "nessus", extra: true, facet: "nessus", label: "Nessus scan", th: "px-2", td: "px-2 py-2.5",
        cell: (r) => nessusPill(r.nessus_status) },
      { id: "findings", facet: "severity", label: "Findings", th: "px-2", td: "px-2 py-2.5", sort: "findings",
        val: (r) => r.vulns || 0,
        cell: (r) => `<span class="tnum ${r.vulns ? "text-crit font-medium" : "text-muted"}">${fmt(r.vulns || 0)}</span>${r.vulns_critical ? `<span class="text-[11px] text-crit font-medium"> · ${fmt(r.vulns_critical)} critical</span>` : ""}${r.vulns_high ? `<span class="text-[11px] text-serious"> · ${fmt(r.vulns_high)} high</span>` : ""}${r.kev ? `<div class="mt-0.5">${kev()}</div>` : ""}` },
      { id: "risk", facet: "risk_band", label: "Risk", th: "px-2", td: "px-2 py-2.5", sort: "risk",
        val: (r) => r.risk || 0,
        cell: (r) => `${riskPill(r.risk || 0)}${r.critical_ports ? `<div class="text-[10.5px] text-crit mt-0.5">${plural(r.critical_ports, "critical port")}</div>` : ""}` },
      { id: "last", facet: "seen_days", label: "Last seen", th: "pl-2 pr-5", td: "pl-2 pr-5 py-2.5 text-fg2 tnum whitespace-nowrap", sort: "last_seen",
        val: (r) => r.last_seen,
        cell: (r) => `${dshort(r.last_seen)}${r.new_ports_7d ? `<div class="text-[10.5px] text-accent mt-0.5">${plural(r.new_ports_7d, "new port")} · 7d</div>` : ""}${r.last_change_at ? `<div class="text-[10.5px] text-muted mt-0.5">changed ${rel(r.last_change_at)}</div>` : ""}` },
    ];

    // rebuild client filters + visible columns from the URL (shared links, back/forward, and the full-view repaint)
    // the table opens with the columns that fit the page; "extra" ones are switched on under Columns, and the choice is kept
    const saveCols = () => { try { localStorage.setItem("easm.assetCols", JSON.stringify(S.cols)); } catch (_e) { /* private window */ } };
    let kept = {}; try { kept = JSON.parse(localStorage.getItem("easm.assetCols") || "{}") || {}; } catch (_e) { /* unreadable: defaults */ }
    COLDEFS.forEach((c) => { if (!(c.id in S.cols)) S.cols[c.id] = c.id in kept ? kept[c.id] !== false : !c.extra; });
    String(rq.cols || "").split(",").map((s) => s.trim()).filter(Boolean).forEach((id) => { const c = COLDEFS.find((x) => x.id === id); if (c && c.hideable !== false) S.cols[id] = false; });
    const filteredRows = () => data.rows || [];

    const skel = () => { const n = COLDEFS.filter((c) => S.cols[c.id] !== false).length + 1; body.innerHTML = Array.from({ length: 8 }).map(() => `<tr class="border-b border-border/50 last:border-0">${Array.from({ length: n }).map((_, i) => `<td class="${i ? "px-2" : "pl-5 pr-2"} py-3"><span class="inline-block h-3 ${i === 1 ? "w-32" : i ? "w-14" : "w-4"} rounded bg-surface2 animate-pulse"></span></td>`).join("")}</tr>`).join(""); };
    const rowTr = (r, vdefs) => { const d = derive(r);
      return `<tr data-host="${esc(d.ip)}" class="border-b border-border/50 last:border-0 hover:bg-surface2/40 cursor-pointer align-top"><td class="pl-5 pr-2 py-2.5"><input data-select-ip="${esc(d.ip)}" type="checkbox" ${S.selected.includes(d.ip) ? "checked" : ""} aria-label="Select ${esc(d.ip)}"/></td>${vdefs.map((c) => `<td class="${c.td}">${c.cell(r, d)}</td>`).join("")}</tr>`; };

    // shares of the table's width: the columns always add up to the page, longer text is cut with its full value on hover
    const W = { ip: 23, asn: 9, owner: 15, os: 8, ports: 14, findings: 13, risk: 9, last: 12, ipver: 10, cloud: 13 };
    const wOf = (c) => W[c.id] || 12, shownW = () => COLDEFS.filter((c) => S.cols[c.id] !== false).reduce((a, c) => a + wOf(c), 0);
    const headTh = (def) => {
      const on = def.sort && S.sort === def.sort, active = !!(def.facet && (S.f[def.facet] || []).length);
      const title = def.sort ? `<button type="button" data-exsort="${def.id}" class="group inline-flex items-center gap-1 hover:text-fg" title="Sort by ${esc(def.label)}">${esc(def.label)}${on ? `<span class="text-accent">${ph(S.dir === "asc" ? "caret-up" : "caret-down", "text-[12px]")}</span>` : ""}</button>` : `<span>${esc(def.label)}</span>`;
      const flt = def.facet ? TU.funnel(`data-colflt="${def.facet}"`, active, def.label) : "";
      return `<th style="width:${(100 * wOf(def) / shownW()).toFixed(2)}%" class="${def.th} py-2.5 whitespace-nowrap sticky top-0 !bg-surface2 z-20 shadow-[inset_0_-1px_0_#e4e6eb]"><span class="inline-flex items-center gap-1">${title}${flt}</span></th>`;
    };
    const renderHead = () => {
      const vdefs = COLDEFS.filter((c) => S.cols[c.id] !== false), head = $("#as-head", v);
      head.innerHTML = `<tr class="border-b border-border text-left text-fg2"><th style="width:40px" class="pl-5 pr-2 py-2.5 sticky top-0 !bg-surface2 z-20 shadow-[inset_0_-1px_0_#e4e6eb]"><input id="as-select-page" type="checkbox" aria-label="Select page assets"/></th>${vdefs.map(headTh).join("")}</tr>`;
      const table = $("#as-table", v); if (table) { table.style.tableLayout = "fixed"; table.style.minWidth = Math.round(40 + shownW() * 8.6) + "px"; }
      head.querySelectorAll("[data-exsort]").forEach((b) => b.onclick = () => { const def = COLDEFS.find((c) => c.id === b.dataset.exsort), s = def.sort; if (S.sort === s) S.dir = S.dir === "asc" ? "desc" : "asc"; else { S.sort = s; S.dir = ["ip", "netname", "asn", "org", "os"].includes(s) ? "asc" : "desc"; } S.page = 1; pushNext = true; renderHead(); load(); });
      head.querySelectorAll("[data-colflt]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); EX.openFacet(b, b.dataset.colflt, facetOpts()); });
      const pb = $("#as-select-page", v); if (pb) pb.onchange = (e) => { const ips = filteredRows().map((r) => r.ip); S.selected = e.target.checked ? [...new Set([...S.selected, ...ips])] : S.selected.filter((ip) => !ips.includes(ip)); draw(); };
      syncPageBox();
    };

    const updateSel = () => {
      const n = S.selected.length, nb = $("#as-nessus", v), wf = $("#as-wf", v);
      if (nb) { nb.disabled = !n; nb.innerHTML = `${ph("shield-check", "text-[14px]")}Nessus for selected${n ? ` (${n})` : ""}`; }
      if (wf) wf.disabled = !n;
    };
    const facetOpts = () => ({
      keys: ASSET_FACETS, lead: ASSET_LEAD, facets, get: (k) => S.f[k] || [], set: (k, vals) => { S.f[k] = vals; S.page = 1; pushNext = true; renderHead(); load(); },
      total: data.total, totalAll: data.total_all, noun: "hosts", took: data.took_ms,
      extraChips: [
        ...Object.keys(S.scope).map((k) => ({ label: `${k === "cidr" ? "Range" : "Domain"}: ${S.scope[k].length > 40 ? S.scope[k].slice(0, 40) + "…" : S.scope[k]}`, clear: () => { delete S.scope[k]; S.page = 1; pushNext = true; load(); } })),
      ],
      clearAll: () => { ASSET_FACETS.forEach((k) => { S.f[k] = []; }); S.scope = {}; S.q = ""; $("#as-q", v).value = ""; S.watched = S.critical = S.new_ports = false; S.page = 1; pushNext = true; exAssetsRepaint(); },
    });
    const paintFacets = () => EX.facetBar($("#as-facets", v), facetOpts());
    const exAssetsRepaint = () => { EX.setUrl("assets", urlState(), true); exAssets(v); };
    const paintTokens = (toks) => { $("#as-tokens", v).innerHTML = (toks || []).filter((t) => t.kind !== "text").map((t) => `<span class="inline-flex items-center h-6 px-2 rounded-md bg-surface2 border border-border text-[11.5px] text-fg2" title="How the search reads this term">${esc({ ip: "IP", ipprefix: "IP prefix", cidr: "Range", port: "Port", service: "Service", product: "Product", cve: "CVE", asn: "ASN", country: "Country", host: "Host", tech: "Tech", seed: "Seed" }[t.kind] || t.kind)}<span class="ml-1 font-mono text-fg">${esc(t.value)}</span></span>`).join(""); };
    const draw = () => {
      const rows = filteredRows(), total = data.total || 0, pages = Math.max(1, Math.ceil(total / S.size));
      const from = total ? (S.page - 1) * S.size + 1 : 0, to = Math.min(total, S.page * S.size);
      $("#as-total", v).textContent = fmt(data.total_all ?? total);
      // counts of the current list with and without active ports; each is a filter
      const sp = $("#as-split", v), cnt = Object.fromEntries((facets.active || []).map((x) => [x.value, x.n])), cur = (S.f.active || [])[0] || "";
      if (sp && facets.active) {
        sp.innerHTML = [["1", "with active ports"], ["0", "with no active ports"]].map(([k, l]) => ` · <button type="button" data-active="${k}" aria-pressed="${cur === k}" class="hover:text-accent hover:underline ${cur === k ? "text-accent font-medium" : ""}"><span class="tnum font-semibold">${fmt(cnt[k] || 0)}</span> ${l}</button>`).join("");
        sp.querySelectorAll("[data-active]").forEach((b) => b.onclick = () => { S.f.active = cur === b.dataset.active ? [] : [b.dataset.active]; S.page = 1; pushNext = true; renderHead(); load(); });
      }
      const anyS = !!(S.q || S.watched || S.critical || S.new_ports || Object.keys(S.scope).length || ASSET_FACETS.some((k) => S.f[k].length));
      const vdefs = COLDEFS.filter((c) => S.cols[c.id] !== false), span = vdefs.length + 1;
      body.innerHTML = rows.length ? rows.map((r) => rowTr(r, vdefs)).join("") : emptyRow(span, anyS ? "No assets match these filters." : "No assets yet — run a scan to populate the unified model.", anyS ? null : ["Run a scan", "#dashboard"]);
      $("#as-pager", v).innerHTML = `<span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(total)}${total !== data.total_all ? ` <span class="text-muted">(filtered from ${fmt(data.total_all)})</span>` : ""}</span>
        <div class="flex items-center gap-2"><label class="inline-flex items-center gap-1.5 text-[12px] mr-2">Rows<select id="as-size" class="h-8 rounded-md border border-border bg-surface px-1.5 text-[12px]">${[25, 50, 100, 200].map((n) => `<option ${n === S.size ? "selected" : ""}>${n}</option>`).join("")}</select></label>
          <button id="as-prev" ${S.page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${fmt(S.page)} of ${fmt(pages)}</span><button id="as-next" ${to >= total ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
      $("#as-prev", v).onclick = () => { S.page--; pushNext = true; load(); };
      $("#as-next", v).onclick = () => { S.page++; pushNext = true; load(); };
      $("#as-size", v).onchange = (e) => { S.size = +e.target.value; S.page = 1; load(); };
      body.querySelectorAll("tr[data-host]").forEach((tr) => tr.onclick = (e) => { if (e.target.closest("button,a,input,select,label")) return; if (typeof openHost === "function") openHost(tr.dataset.host); });
      body.querySelectorAll("[data-select-ip]").forEach((cb) => { cb.onclick = (e) => e.stopPropagation(); cb.onchange = (e) => { const ip = e.target.dataset.selectIp; S.selected = e.target.checked ? [...new Set([...S.selected, ip])] : S.selected.filter((x) => x !== ip); updateSel(); syncPageBox(); }; });
      body.querySelectorAll("[data-watch]").forEach((b) => b.onclick = async (e) => {
        e.preventDefault(); e.stopPropagation(); b.disabled = true;
        const on = !((data.rows || []).find((r) => r.ip === b.dataset.watch) || {}).watched;
        try { await api(`/hosts/${encodeURIComponent(b.dataset.watch)}/watch`, { method: "PUT", body: { watched: on } }); toast(on ? "Added to watchlist" : "Removed from watchlist"); lastSig = null; load(); }
        catch (err) { toast(err.message, true); b.disabled = false; }
      });
      syncPageBox(); updateSel();
    };
    const syncPageBox = () => { const pb = $("#as-select-page", v), ips = filteredRows().map((r) => r.ip); if (pb) { pb.checked = ips.length > 0 && ips.every((ip) => S.selected.includes(ip)); pb.indeterminate = !pb.checked && ips.some((ip) => S.selected.includes(ip)); } };
    const load = async () => {
      const my = ++seq, p = params(), sig = EX.qs({ ...p, sort: "", dir: "" });
      const want = sig !== lastSig;
      if (!data.rows.length) skel(); else body.style.opacity = ".55";
      let d;
      try { d = await api(`/explore/hosts?${EX.qs({ ...p, live: "all", page: S.page, size: S.size, facets: want ? ASSET_FACETS.join(",") : "0" })}`); }
      catch (e) { if (my === seq && !viewStale(v)) body.innerHTML = emptyRow(COLDEFS.filter((c) => S.cols[c.id] !== false).length + 1, e.message || "Could not load assets."); return; }
      if (my !== seq || viewStale(v)) return;   // a newer search, or the reader navigated away mid-fetch
      body.style.opacity = "";
      data = d; if (want) { facets = d.facets || {}; lastSig = sig; }
      const pages = Math.max(1, Math.ceil((d.total || 0) / S.size)); if (S.page > pages) { S.page = pages; return load(); }
      EX.setUrl("assets", urlState(), pushNext); pushNext = false;
      paintTokens(d.query); paintFacets(); draw();
    };

    // show / hide columns
    const openColsMenu = (anchor) => { const redo = () => { saveCols(); EX.setUrl("assets", urlState(), false); renderHead(); draw(); };
      TU.columns(anchor, { items: COLDEFS.map((c) => ({ id: c.id, label: c.label, on: S.cols[c.id] !== false, locked: c.hideable === false })), onToggle: (id, on) => { S.cols[id] = on; redo(); }, onAll: () => { COLDEFS.forEach((c) => { S.cols[c.id] = true; }); redo(); } }); };

    v.querySelectorAll("[data-asset-tab]").forEach((b) => b.onclick = () => { if (b.dataset.assetTab !== "seeds") return; state.r7asTab = "seeds"; location.hash = "#assets?tab=seeds"; });
    let tm; $("#as-q", v).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { S.q = e.target.value.trim(); S.page = 1; load(); }, 250); };
    $("#as-q", v).onkeydown = (e) => { if (e.key === "Enter") { clearTimeout(tm); S.q = e.target.value.trim(); S.page = 1; pushNext = true; load(); } if (e.key === "Escape" && e.target.value) { e.stopPropagation(); e.target.value = ""; S.q = ""; S.page = 1; load(); } };
    const toggle = (k) => () => { S[k] = !S[k]; S.page = 1; exAssetsRepaint(); };
    $("#as-watch", v).onclick = toggle("watched"); $("#as-crit", v).onclick = toggle("critical"); $("#as-newp", v).onclick = toggle("new_ports");
    $("#as-cols", v).onclick = (e) => { e.stopPropagation(); openColsMenu(e.currentTarget); };
    $("#as-csv", v).onclick = () => EX.download(`/explore/hosts?${EX.qs({ ...params(), live: "all", format: "csv" })}`, `${fmt(data.total || 0)} assets`);
    $("#as-scan", v).onclick = async () => { try { const r = await api("/scan", { method: "POST", body: { mode: "full" } }); toast(r.ok ? "Surface scan started" : (r.message || "Scan not started"), !r.ok); if (r.ok && typeof pollStatus === "function") pollStatus(); } catch (e) { toast(e.message, true); } };
    $("#as-wf", v).onclick = (e) => {
      e.stopPropagation();
      if (!S.selected.length) { toast("Select one or more assets first", true); return; }
      const ips = [...S.selected];
      const pop = qsMenu(e.currentTarget, `<div class="px-2 py-1.5 text-[11px] uppercase tracking-wide text-muted font-semibold">Run workflow · ${ips.length} selected</div>` + WF_ITEMS.map((t) => `<button data-bw="${esc(t)}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 truncate">${esc(t)}</button>`).join(""));
      pop.querySelectorAll("[data-bw]").forEach((b) => b.onclick = () => {
        pop.remove();
        if (b.dataset.bw === "Scan now") scanIpsNow(ips);
        else if (b.dataset.bw === "Set owner & LOB") setOwnerLobFor(ips);
        else if (ips.length !== 1) toast("Tag applies to one asset at a time — select just one", true);
        else runWorkflow("Tag Object", ips[0]);
      });
    };
    $("#as-nessus", v).onclick = async () => {
      if (!S.selected.length) { toast("Select one or more assets first", true); return; }
      try { const r = await api("/scan", { method: "POST", body: { mode: "nessus", ips: S.selected } }); toast(r.ok ? `Nessus scan started for ${S.selected.length} selected assets` : (r.message || "Scan not started"), !r.ok); if (r.ok && typeof pollStatus === "function") pollStatus(); }
      catch (e) { toast(e.message, true); }
    };
    renderHead();
    updateSel();
    await load();
  }
  window.exAssets = exAssets;

  /* the Assets route: the Seeds tab stays in r7views.js, the asset list is drawn here */
  if (typeof VIEWS !== "undefined" && VIEWS.assets) {
    const seedsView = VIEWS.assets;
    VIEWS.assets = (v) => {
      // a filtered link (a seed's "View", a facet, a search) always lands on the asset list, even from the Seeds tab
      const rq = state.routeQuery || {};
      if (state.r7asTab === "seeds" && Object.keys(rq).some((k) => k !== "tab")) state.r7asTab = "assets";
      if (rq.tab === "seeds") state.r7asTab = "seeds";
      if (rq.status === "no-open-ports") { rq.active = "0"; delete rq.status; }   // the link of an earlier version
      return state.r7asTab === "seeds" ? seedsView(v) : exAssets(v);
    };
  }
  try {   // a deep link that rendered before this file loaded painted the old view: draw it again
    const vw = document.getElementById("view");
    if (vw && state.route === "assets" && state.r7asTab !== "seeds") render();
  } catch (e) { /* first paint only */ }
})();
