/* domains.js — the Domains page: every DNS name with the owner of the addresses behind it (loads after r7views.js).
   The list is filtered, sorted, paged and exported on the server (/api/easm/domains/list, easm/ui_domains.py); its
   filters live in the URL like the Assets table's (explorer.js: EX.facetBar, EX.setUrl).
   Also here, shared by other pages: offerSeed (a scan button hit something no seed covers), addAsSeed, and the
   "no open ports" line and list of the Assets page. */
(function () {
  const OWN = { owned: "Owned", "third-party": "Third-party", customer: "Customer", "out-of-scope": "Out of scope", unverified: "Unverified" };
  const NOT_OURS = ["third-party", "customer", "out-of-scope"];
  const SRC = { seed: "Seed", host: "Scanned address", manual: "Added by hand" };
  const RESOLVES = { yes: "Resolves", no: "Does not resolve", private: "Private address only" };
  const DEFS = {
    name: { label: "Name", icon: "textbox", find: async (q) => ((await api(`/domains/list?${EX.qs({ q, size: 50, facets: "0" })}`)).rows || []).map((r) => ({ value: r.name, label: r.name })) },
    type: { label: "Type", icon: "tag" }, resolves: { label: "Resolves", icon: "arrows-left-right", options: Object.entries(RESOLVES).map(([value, label]) => ({ value, label })) },
    ip: { label: "IP address", icon: "monitor" }, asn: { label: "ASN", icon: "tree-structure" }, netname: { label: "Network name", icon: "network" },
    org: { label: "Organisation", icon: "buildings" }, country: { label: "Country", icon: "globe-hemisphere-west" }, tag: { label: "Tag", icon: "tag" },
    ownership: { label: "Ownership", icon: "git-fork" }, source: { label: "Found by", icon: "binoculars", fmt: (e) => SRC[e.value] || e.label || e.value }, target: { label: "Seed", icon: "crosshair" },
    scanned: { label: "Scan result", icon: "radar" }, first_days: { label: "First seen", icon: "calendar-plus", single: true }, seen_days: { label: "Last seen", icon: "calendar-blank", single: true },
  };
  const KEYS = Object.keys(DEFS), LEAD = ["resolves", "ownership", "tag"];
  const more = (list, n = 1) => list.length > n ? ` <span class="text-muted" title="${esc(list.join(", "))}">+${list.length - n}</span>` : "";
  const cut = (text, title) => `<span class="block truncate" title="${esc(title || text)}">${esc(text)}</span>`;
  const quiet = (t) => `<span class="block truncate text-muted" title="${esc(t)}">${esc(t)}</span>`;
  const tagPill = (t) => `<span class="inline-flex max-w-full rounded-[4px] px-1.5 py-0.5 text-[11px] font-medium bg-accent/10 text-accent"><span class="truncate">${esc(t)}</span></span>`;
  const ownPill = (o) => `<span class="inline-flex rounded-[4px] px-1.5 py-0.5 text-[11.5px] font-medium whitespace-nowrap ${o === "owned" ? "bg-good/12 text-good" : o === "unverified" ? "bg-surface2 text-muted" : o === "out-of-scope" ? "bg-surface2 text-fg2" : "bg-accent/10 text-accent"}">${esc(OWN[o] || o)}</span>`;
  const owner = (r, list) => list.length ? `<span class="block truncate" title="${esc(list.join(", "))}">${esc(list[0])}${more(list)}</span>` : !r.resolves ? quiet("—") : r.unknown ? `<span class="text-muted whitespace-nowrap" title="The owner of this address has not been looked up yet">Unknown</span>` : r.private.length ? quiet("Private address") : quiet("—");

  const COLS = [
    { id: "name", label: "Name", facet: "name", sort: "name", w: 22, lock: true, cell: (r) => `<button type="button" data-open class="block max-w-full truncate text-left font-medium text-fg hover:text-accent" title="${esc(r.name)}">${esc(r.name)}</button>${r.note ? `<span class="block truncate text-[11.5px] text-muted" title="${esc(r.note)}">${r.scanned === "silent" ? "No open ports" : esc(r.note)}</span>` : ""}` },
    { id: "type", label: "Type", facet: "type", sort: "type", w: 10, off: true, cell: (r) => cut(r.type) },
    { id: "ip", label: "IP addresses", facet: "ip", sort: "ip", w: 16, cell: (r) => !r.ips.length ? quiet("Does not resolve") : `<span class="block truncate font-mono text-[12.5px]" title="${esc(r.ips.join(", "))}">${esc(r.ips[0])}${more(r.ips)}</span>${r.private.length === r.ips.length ? `<span class="block text-[11.5px] text-muted">Private address</span>` : ""}` },
    { id: "asn", label: "ASN", facet: "asn", sort: "asn", w: 11, cell: (r) => owner(r, r.asns) },
    { id: "netname", label: "Network", facet: "netname", sort: "netname", w: 13, cell: (r) => owner(r, r.netnames) },
    { id: "org", label: "Organisation", facet: "org", sort: "org", w: 14, cell: (r) => owner(r, r.orgs) },
    { id: "country", label: "Country", facet: "country", sort: "country", w: 11.5, cell: (r) => r.countries.length ? cut(r.countries.join(", ")) : quiet("—") },
    { id: "tags", label: "Tags", facet: "tag", sort: "tag", w: 9, cell: (r) => `<button type="button" data-tags class="max-w-full flex items-center gap-1 hover:text-accent" title="${esc(r.tags.length ? r.tags.join(", ") : "Add a tag")}">${r.tags.length ? tagPill(r.tags[0]) + more(r.tags) : `<span class="text-muted">${ph("plus", "text-[12px]")}</span>`}</button>` },
    { id: "ownership", label: "Ownership", facet: "ownership", sort: "ownership", w: 13.5, cell: (r) => r.is_seed ? ownPill("owned") : `<button type="button" data-own title="Change ownership">${ownPill(r.ownership)}</button>` },
    { id: "source", label: "Found by", facet: "source", sort: "source", w: 13, off: true, cell: (r) => cut(r.sources.map((s) => SRC[s] || s).join(", ") || "—") },
    { id: "seed", label: "Seed", facet: "target", sort: "target", w: 13, off: true, cell: (r) => cut(r.seed || "No seed") },
    { id: "scanned", label: "Scan result", facet: "scanned", sort: "scanned", w: 14, off: true, cell: (r) => cut(r.scanned === "open" ? plural(r.open_ports, "open port") : r.scanned === "silent" ? "No open ports" : "Not scanned", r.note) },
    { id: "first", label: "First seen", facet: "first_days", sort: "first_seen", w: 10, off: true, cell: (r) => `<span class="whitespace-nowrap tnum">${dshort(r.first_seen)}</span>` },
    { id: "last", label: "Last seen", facet: "seen_days", sort: "last_seen", w: 12, cell: (r) => `<span class="whitespace-nowrap tnum" title="${esc(dform(r.last_seen))}">${dshort(r.last_seen)}</span>` },
  ];

  /* ---------------------------------------------------------------- seeds and scans, shared by every page */
  function addAsSeed(names, done) {
    names = [...new Set((names || []).filter(Boolean))];
    if (!names.length) return;
    const m = openAddSeedsModal(done || (() => { if (["domains", "assets"].includes(state.route)) render(); }));   // the normal dialog with its own checks: only filled in
    const box = m && m.panel && m.panel.querySelector("[data-txt]");
    if (box) { box.value = names.join("\n"); box.dispatchEvent(new Event("input", { bubbles: true })); }
  }
  window.addAsSeed = addAsSeed;
  /* true when `text` is the server's "not part of any seed" refusal: it opens a dialog instead of a message */
  window.offerSeed = (text) => {
    const m = /^(.+?) (?:is|are) not part of any seed/.exec(String(text || ""));
    if (!m) return false;
    const names = m[1].split(/,\s*/), one = names.length === 1;
    askConfirm({ title: "Not part of any seed", icon: "crosshair", verb: "Add as seed",
      body: `${names.slice(0, 5).join("\n")}${names.length > 5 ? `\nand ${names.length - 5} more` : ""}\n\nOnly seeds and the names found under them are scanned. Add ${one ? "it as a seed" : "them as seeds"} to scan ${one ? "it" : "them"}: the first scan starts as soon as the seed is added.` })
      .then((ok) => { if (ok) addAsSeed(names); });
    return true;
  };
  async function scanNames(names) {
    if (!names.length) return;
    if (names.length > 500) { toast("Scan up to 500 names at a time. Filter the list first.", true); return; }
    let body;
    if (names.length === 1) {
      let d; try { d = await api(`/domains/detail?${EX.qs({ name: names[0] })}`); } catch (e) { toast(e.message, true); return; }
      const p = d.scan, cdn = d.addresses.find((a) => a.cdn);
      if (!p.target_id) { window.offerSeed(`${names[0]} is not part of any seed`); return; }
      if (NOT_OURS.includes(d.ownership)) { toast(p.skip, true); return; }
      body = p.whole ? `This is a seed: its whole scan runs, including the search for new sub-domains.`
        : `${p.ips.length ? `Scans only this name, at ${p.ips.join(", ")}${p.lookup ? " (looked up again first)" : ""}.` : "This name has no public address on record. It is looked up again; if it still has none, nothing is scanned."}\nWeb and TLS checks ask for the site by its name.${cdn ? `\nThe address belongs to a CDN (${cdn.cdn}): only common ports are checked, not all 65,535.` : ""}\nThe rest of the seed ${p.seed} is not scanned.`;
    } else body = "Each name is looked up again and scanned at its own public addresses, one scan per seed. A name that is itself a seed gets its whole scan.\nNames marked third-party, customer or out of scope, names that do not resolve and private addresses are skipped.";
    if (await askConfirm({ title: names.length === 1 ? `Scan ${names[0]}` : `Scan ${plural(names.length, "name")}`, body, verb: "Scan now", icon: "play" })) scanIpsNow(names);
  }

  /* ---------------------------------------------------------------- tags and ownership menus */
  async function tagMenu(anchor, target, current, done, removeOnly) {
    let lib = []; try { lib = (await api("/tags")).library || []; } catch (_e) { /* typing a new one still works */ }
    const single = Array.isArray(current), have = new Set(current || []);
    const opts = removeOnly ? removeOnly : [...new Set([...lib, ...have])].sort((a, b) => a.localeCompare(b));
    const opt = (t, on) => `<label class="flex items-center gap-2 px-2 py-1.5 rounded hover:bg-surface2 cursor-pointer"><input type="checkbox" value="${esc(t)}" ${on ? "checked" : ""}/><span class="truncate">${esc(t)}</span></label>`;
    const pop = qsMenu(anchor, `<div class="px-2 pt-1 pb-1 text-[12px] text-muted">${removeOnly ? "Remove tags" : single ? "Tags" : "Add tags"}</div><div data-list class="max-h-56 overflow-y-auto">${opts.map((t) => opt(t, have.has(t))).join("") || `<div data-none class="px-2 py-2 text-muted text-[12px]">${removeOnly ? "These names have no tags." : "No tags yet. Type one below."}</div>`}</div>
      ${removeOnly ? "" : `<div class="border-t border-border mt-1 pt-1.5"><input data-new maxlength="40" placeholder="New tag, then Enter" aria-label="New tag" class="w-full h-8 rounded-lg border border-border bg-surface px-2 text-[12.5px] outline-none focus:border-borderStrong"/></div>`}<div class="mt-1.5 flex justify-end"><button type="button" data-save class="btn btn-accent h-8 px-3 text-[12.5px]">${removeOnly ? "Remove" : "Save"}</button></div>`);
    const input = pop.querySelector("[data-new]"), list = pop.querySelector("[data-list]");
    const take = () => { const t = input ? input.value.replace(/[,|]/g, " ").trim() : ""; if (!t) return; const n = list.querySelector("[data-none]"); if (n) n.remove();
      const old = [...list.querySelectorAll("input")].find((x) => x.value.toLowerCase() === t.toLowerCase()); if (old) old.checked = true; else list.insertAdjacentHTML("afterbegin", opt(t, true)); input.value = ""; };
    if (input) { input.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); take(); } }; setTimeout(() => input.focus(), 0); }
    pop.querySelector("[data-save]").onclick = async () => {
      take();
      const on = [...list.querySelectorAll("input:checked")].map((x) => x.value);
      const add = removeOnly ? [] : on.filter((t) => !have.has(t)), remove = removeOnly ? on : single ? [...have].filter((t) => !on.includes(t)) : [];
      if (!add.length && !remove.length) { pop.remove(); return; }
      try { const r = await api("/domains/tags", { method: "POST", body: { ...target, add, remove } }); state.tagCatalog = null; toast(`Tags updated on ${plural(r.changed, "name")}`); pop.remove(); done(); }
      catch (e) { toast(e.message, true); }
    };
  }
  async function setOwn(target, value, done) {
    try { const r = await api("/domains/ownership", { method: "POST", body: { ...target, ownership: value } });
      toast(`${plural(r.names, "name")} marked ${OWN[value].toLowerCase()}${NOT_OURS.includes(value) ? ". Scans skip them" : ""}${r.seeds_skipped ? `. ${plural(r.seeds_skipped, "seed")} left as owned` : ""}`); done(); }
    catch (e) { toast(e.message, true); }
  }
  const OWN_HELP = { owned: "Ours, may be scanned", "third-party": "Run by a supplier, never scanned", customer: "Belongs to a customer, never scanned", "out-of-scope": "Leave alone, never scanned", unverified: "Not decided yet" };
  function ownMenu(anchor, target, current, done) {
    const pop = qsMenu(anchor, Object.entries(OWN).map(([k, l]) => `<button type="button" data-v="${k}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-start gap-2"><span class="w-4 shrink-0 text-accent">${k === current ? ph("check", "text-[13px]") : ""}</span><span><span class="block">${l}</span><span class="block text-[11.5px] text-muted">${OWN_HELP[k]}</span></span></button>`).join(""));
    pop.querySelectorAll("[data-v]").forEach((b) => b.onclick = () => { pop.remove(); setOwn(target, b.dataset.v, done); });
  }

  /* ---------------------------------------------------------------- side panel of one name */
  async function openName(name, done) {
    const d = slideOver({ eyebrow: "Domain", icon: "globe-hemisphere-west", title: name, body: `<div class="flex items-center gap-2 text-[13px] text-muted py-6">${ph("circle-notch", "spin text-accent text-[16px]")}Loading</div>` });
    let r; try { r = await api(`/domains/detail?${EX.qs({ name })}`); } catch (e) { d.panel.querySelector("[data-sbody]").innerHTML = `<div class="text-[13px] text-muted py-6">${esc(e.message)}</div>`; return; }
    if (!d.panel.isConnected) return;
    const line = (l, v) => v ? `<div class="flex gap-3 text-[13px] py-0.5"><span class="w-28 shrink-0 text-muted">${l}</span><span class="min-w-0 break-words">${v}</span></div>` : "";
    const addr = (a) => `<div class="rounded-xl border border-border p-3" data-prop="${esc([a.ip, a.asn, a.holder, a.netname, a.org].join(" ").toLowerCase())}"><div class="flex items-center gap-2 mb-1">${a.live ? dipLink(a.ip) : `<span class="font-mono text-[13.5px]">${esc(a.ip)}</span>`}<span class="ml-auto text-[12px] text-muted">${a.live ? plural(a.open_ports, "open port") : a.note ? "No open ports" : "Not scanned"}</span></div>
      ${!a.public ? `<div class="text-[13px] text-muted">Private address. It has no public owner and is never looked up.</div>` : a.asn || a.org || a.netname ? line("ASN", esc([a.asn, a.holder].filter(Boolean).join(" · "))) + line("Network name", esc(a.netname)) + line("Range", `<span class="font-mono text-[12.5px]">${esc(a.range)}</span>`.replace(/<span[^>]*><\/span>/, "")) + line("Organisation", esc(a.org)) + line("Country", esc(a.country)) + line("Registry", esc(a.registry)) : `<div class="text-[13px] text-muted">${a.error ? "The owner look-up got no answer. It is tried again later." : "Owner not known yet. Use Look up owners on the Domains page."}</div>`}
      ${line("CDN", esc(a.cdn))}${a.note ? `<div class="mt-1.5 text-[12.5px] text-fg2">${esc(a.note)}</div>` : ""}</div>`;
    const h = (t) => `<div class="mt-5 mb-2 text-[14px] font-semibold text-fg">${t}</div>`;
    d.panel.querySelector("[data-sbody]").innerHTML = `<div class="flex flex-wrap gap-2 mb-2"><button data-a="scan" class="btn btn-accent h-9 px-3.5 text-[13px]">Scan now</button>${r.is_seed ? "" : `<button data-a="seed" class="btn btn-ghost h-9 px-3.5 text-[13px]">Add as seed</button>`}<button data-a="tags" class="btn btn-ghost h-9 px-3.5 text-[13px]">Edit tags</button>${r.is_seed ? "" : `<button data-a="own" class="btn btn-ghost h-9 px-3.5 text-[13px]">Ownership</button>`}</div>
      ${r.scan.skip && r.resolves ? `<div class="text-[12.5px] text-fg2 mb-1">${esc(r.scan.skip)}.</div>` : ""}
      ${h("Addresses")}<div class="space-y-2">${r.addresses.map(addr).join("") || `<div class="text-[13px] text-muted">Does not resolve: no address was found in the last look-up.</div>`}</div>
      ${h("Details")}${line("Type", esc(r.type))}${line("Ownership", ownPill(r.ownership))}${line("Tags", r.tags.map(tagPill).join(" ") || "None")}${line("Seed", esc(r.seed || "No seed"))}${line("Found by", esc(r.sources.map((s) => SRC[s] || s).join(", ")))}${line("First seen", dform(r.first_seen))}${line("Last seen", dform(r.last_seen))}
      ${h("DNS records")}${r.dns.map((x) => `<div class="flex gap-3 text-[12.5px] py-0.5 font-mono" data-prop="${esc((x.type + " " + x.value).toLowerCase())}"><span class="w-14 shrink-0 text-muted">${esc(x.type)}</span><span class="min-w-0 break-all">${esc(x.value)}</span></div>`).join("") || `<div class="text-[13px] text-muted">No records stored.</div>`}`;
    const again = () => { d.close(); if (done) done(); openName(name, done); };
    const act = { scan: () => { d.close(); scanNames([name]); }, seed: () => { d.close(); addAsSeed([name]); }, tags: (b) => tagMenu(b, { names: [name] }, r.tags, again), own: (b) => ownMenu(b, { names: [name] }, r.ownership, again) };
    d.panel.querySelectorAll("[data-a]").forEach((b) => b.onclick = () => act[b.dataset.a](b));
    d.panel.querySelectorAll("[data-dip]").forEach((b) => b.onclick = () => { d.close(); asIpPanel(b.dataset.dip); });
  }

  /* ---------------------------------------------------------------- the page */
  async function domains(v) {
    const rq = state.routeQuery || {}, prev = state.dnames || {};
    let kept = {}; try { kept = JSON.parse(localStorage.getItem("easm.domainCols") || "{}") || {}; } catch (_e) { /* defaults */ }
    const S = state.dnames = { q: rq.q || "", page: Math.max(1, +rq.page || 1), size: [25, 50, 100, 200].includes(+rq.size) ? +rq.size : prev.size || 25, sort: rq.sort || "", dir: rq.dir === "desc" ? "desc" : "asc",
      f: Object.fromEntries(KEYS.map((k) => [k, EX.list(rq[k])])), sel: new Set(), all: false, cols: Object.fromEntries(COLS.map((c) => [c.id, c.id in kept ? kept[c.id] !== false : !c.off])) };
    S.cols.name = true;
    v.innerHTML = `<div class="space-y-4 anim">
      <div class="flex flex-wrap items-center justify-between gap-3"><div class="text-[13.5px] text-fg2"><span id="dn-total" class="tnum font-semibold text-fg">—</span> names<span id="dn-own" class="ml-3 text-muted"></span></div>
        <div class="flex items-center gap-2"><button id="dn-look" class="btn btn-ghost h-9 px-3.5 text-[13px]">Look up owners</button><button id="dn-csv" class="btn btn-ghost h-9 px-3.5 inline-flex items-center gap-1.5 text-[13px]" title="Download every name matching the search and filters">${ph("download-simple", "text-[14px]")}Export CSV</button></div></div>
      <div class="card px-4 py-3 space-y-3"><div class="flex flex-wrap items-center gap-2">
        <div class="relative flex-1 min-w-[240px] max-w-[520px]">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="dn-q" data-ex-search type="search" value="${esc(S.q)}" placeholder="Search name, address, ASN, owner, tag" autocomplete="off" class="h-8 w-full rounded-lg border border-border bg-surface pl-9 pr-9 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors"/>${EX.searchHint}</div>
        <button id="dn-cols" class="tu-btn ml-auto" title="Show or hide columns">${ph("columns", "text-[14px]")}Columns${ph("caret-down", "text-[11px] opacity-70")}</button></div><div id="dn-facets"></div></div>
      <div id="dn-bulk" class="hidden card px-4 py-2 flex flex-wrap items-center gap-2 text-[13px]"></div>
      <div class="card overflow-hidden"><div class="overflow-auto max-h-[70vh]"><table id="dn-table" data-native-filters="1" class="text-[13px] w-full" style="table-layout:fixed"><thead id="dn-head"></thead><tbody id="dn-body"></tbody></table></div>
        <div id="dn-pager" class="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></div></div>`;
    const body = $("#dn-body", v);
    let data = { rows: [], total: 0 }, facets = {}, lastSig = null, seq = 0, push = false;
    const params = () => ({ q: S.q, ...S.f, sort: S.sort, dir: S.sort ? S.dir : "" });
    const filter = () => Object.fromEntries(new URLSearchParams(EX.qs({ q: S.q, ...S.f })));
    const shown = () => COLS.filter((c) => S.cols[c.id]);
    const any = () => !!(S.q || KEYS.some((k) => S.f[k].length));
    const target = () => S.all ? { filter: filter() } : { names: [...S.sel] };
    const refresh = () => { lastSig = null; load(); };
    const clearSel = () => { S.sel.clear(); S.all = false; };
    const facetOpts = () => ({ defs: DEFS, keys: KEYS, lead: LEAD, facets, get: (k) => S.f[k], total: data.total, totalAll: data.total_all, noun: "names",
      set: (k, vals) => { S.f[k] = vals; S.page = 1; push = true; clearSel(); head(); load(); },
      clearAll: () => { KEYS.forEach((k) => { S.f[k] = []; }); S.q = ""; $("#dn-q", v).value = ""; S.page = 1; push = true; clearSel(); head(); load(); } });
    const names = async () => { if (!S.all) return [...S.sel]; const out = [];
      for (let p = 1; out.length < data.total && p < 3; p++) out.push(...(await api(`/domains/list?${EX.qs({ ...params(), page: p, size: 500, facets: "0" })}`)).rows.map((r) => r.name)); return out; };

    const head = () => {
      const cs = shown(), sum = cs.reduce((a, c) => a + c.w, 0);
      $("#dn-table", v).style.minWidth = Math.round(84 + sum * 7.2) + "px";
      $("#dn-head", v).innerHTML = `<tr class="border-b border-border text-left text-fg2"><th style="width:44px" class="pl-5 pr-2 py-2.5 sticky top-0 !bg-surface2 z-20"><input id="dn-page" type="checkbox" aria-label="Select this page"/></th>${cs.map((c) => { const on = S.sort === c.sort;
        return `<th style="width:${(94 * c.w / sum).toFixed(2)}%" class="px-2 py-2.5 whitespace-nowrap sticky top-0 !bg-surface2 z-20"><span class="inline-flex items-center gap-1"><button type="button" data-sort="${c.sort}" class="inline-flex items-center gap-1 hover:text-fg" title="Sort by ${esc(c.label.toLowerCase())}">${esc(c.label)}${on ? `<span class="text-accent">${ph(S.dir === "asc" ? "caret-up" : "caret-down", "text-[12px]")}</span>` : ""}</button>${TU.funnel(`data-flt="${c.facet}"`, S.f[c.facet].length > 0, c.label)}</span></th>`; }).join("")}<th style="width:40px" class="sticky top-0 !bg-surface2 z-20"></th></tr>`;
      $("#dn-head", v).querySelectorAll("[data-sort]").forEach((b) => b.onclick = () => { const s = b.dataset.sort; if (S.sort === s) S.dir = S.dir === "asc" ? "desc" : "asc"; else { S.sort = s; S.dir = /seen/.test(s) ? "desc" : "asc"; } S.page = 1; push = true; head(); load(); });
      $("#dn-head", v).querySelectorAll("[data-flt]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); EX.openFacet(b, b.dataset.flt, facetOpts()); });
      $("#dn-page", v).onchange = (e) => { S.all = false; data.rows.forEach((r) => (e.target.checked ? S.sel.add(r.name) : S.sel.delete(r.name))); draw(); };
      marks();
    };
    const marks = () => { const pb = $("#dn-page", v), on = data.rows.filter((r) => S.all || S.sel.has(r.name)).length; pb.checked = on > 0 && on === data.rows.length; pb.indeterminate = on > 0 && on < data.rows.length; bulk(); };
    const bulk = () => {
      const bar = $("#dn-bulk", v), n = S.all ? data.total : S.sel.size;
      bar.classList.toggle("hidden", !n); if (!n) return;
      const b = (k, l, icon) => `<button data-b="${k}" class="btn btn-ghost h-8 px-3 inline-flex items-center gap-1.5 text-[12.5px]">${ph(icon, "text-[13px]")}${l}</button>`;
      bar.innerHTML = `<b class="tnum">${fmt(n)}</b> selected${!S.all && data.total > n ? `<button data-b="all" class="text-accent hover:underline">Select all ${fmt(data.total)}</button>` : ""}<span class="w-px h-5 bg-border mx-1"></span>${b("tag", "Add tag", "tag")}${b("untag", "Remove tag", "x")}${b("own", "Ownership", "git-fork")}${b("scan", "Scan now", "play")}${b("seed", "Add as seed", "crosshair")}<button data-b="clear" class="ml-auto text-fg2 hover:text-fg">Clear</button>`;
      const after = () => refresh();
      const act = { all: () => { S.all = true; S.sel.clear(); draw(); }, clear: () => { clearSel(); draw(); }, tag: (el_) => tagMenu(el_, target(), null, after),
        untag: (el_) => tagMenu(el_, target(), null, after, (S.all ? (facets.tag || []).map((e) => e.value).filter((x) => x !== "none") : [...new Set([...(facets.tag || []).map((e) => e.value).filter((x) => x !== "none"), ...S.f.tag.filter((x) => x !== "none")])])),
        own: (el_) => ownMenu(el_, target(), "", after), scan: async () => scanNames(await names()),
        seed: async () => { const list = await names(); if (list.length > 200) { toast("Add up to 200 names as seeds at a time.", true); return; } addAsSeed(list); } };
      bar.querySelectorAll("[data-b]").forEach((x) => x.onclick = (e) => { e.stopPropagation(); act[x.dataset.b](x); });
    };
    const rowMenu = (a, r) => {
      const it = (k, l, icon) => `<button type="button" data-m="${k}" class="w-full text-left px-2 py-1.5 rounded-lg hover:bg-surface2 flex items-center gap-2">${ph(icon, "text-[14px] text-muted")}${l}</button>`;
      const pop = qsMenu(a, it("open", "View details", "sidebar-simple") + it("scan", "Scan now", "play") + (r.is_seed ? "" : it("seed", "Add as seed", "crosshair")) + it("tags", "Edit tags", "tag") + (r.is_seed ? "" : it("own", "Ownership", "git-fork")));
      const act = { open: () => openName(r.name, refresh), scan: () => scanNames([r.name]), seed: () => addAsSeed([r.name]), tags: () => tagMenu(a, { names: [r.name] }, r.tags, refresh), own: () => ownMenu(a, { names: [r.name] }, r.ownership, refresh) };
      pop.querySelectorAll("[data-m]").forEach((b) => b.onclick = () => { pop.remove(); act[b.dataset.m](); });
    };
    const draw = () => {
      const cs = shown(), total = data.total || 0, pages = Math.max(1, Math.ceil(total / S.size)), from = total ? (S.page - 1) * S.size + 1 : 0, to = Math.min(total, S.page * S.size);
      $("#dn-total", v).textContent = fmt(data.total_all ?? total);
      body.innerHTML = data.rows.length ? data.rows.map((r, i) => `<tr data-i="${i}" class="border-b border-border/50 last:border-0 hover:bg-surface2/40 cursor-pointer align-top"><td class="pl-5 pr-2 py-2.5"><input type="checkbox" data-pick ${S.all || S.sel.has(r.name) ? "checked" : ""} aria-label="Select ${esc(r.name)}"/></td>${cs.map((c) => `<td class="px-2 py-2.5 text-fg2">${c.cell(r)}</td>`).join("")}<td class="pr-2 py-1.5"><button type="button" data-menu class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Actions for ${esc(r.name)}">${ph("dots-three-vertical", "text-[14px]")}</button></td></tr>`).join("")
        : any() ? emptyRow(cs.length + 2, "No names match these filters.") : emptyRow(cs.length + 2, "No names yet. Add a domain as a seed: its scan finds the sub-domains.", ["Add a seed", "#assets?tab=seeds"]);
      body.querySelectorAll("tr[data-i]").forEach((tr) => { const r = data.rows[+tr.dataset.i];
        tr.onclick = (e) => { if (e.target.closest("[data-pick]")) return; const b = e.target.closest("[data-menu],[data-tags],[data-own]"); if (!b) return openName(r.name, refresh);
          e.stopPropagation(); if ("menu" in b.dataset) rowMenu(b, r); else if ("tags" in b.dataset) tagMenu(b, { names: [r.name] }, r.tags, refresh); else ownMenu(b, { names: [r.name] }, r.ownership, refresh); };
        tr.querySelector("[data-pick]").onchange = (e) => { if (S.all) { S.all = false; data.rows.forEach((x) => S.sel.add(x.name)); } e.target.checked ? S.sel.add(r.name) : S.sel.delete(r.name); marks(); }; });
      $("#dn-pager", v).innerHTML = `<span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(total)}</span><div class="flex items-center gap-2"><label class="inline-flex items-center gap-1.5 mr-2">Rows<select id="dn-size" class="h-8 rounded-md border border-border bg-surface px-1.5 text-[12px]">${[25, 50, 100, 200].map((n) => `<option ${n === S.size ? "selected" : ""}>${n}</option>`).join("")}</select></label>
        <button id="dn-prev" ${S.page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${fmt(S.page)} of ${fmt(pages)}</span><button id="dn-next" ${to >= total ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
      $("#dn-prev", v).onclick = () => { S.page--; push = true; load(); }; $("#dn-next", v).onclick = () => { S.page++; push = true; load(); };
      $("#dn-size", v).onchange = (e) => { S.size = +e.target.value; S.page = 1; load(); };
      marks();
    };
    const load = async () => {
      const my = ++seq, sig = EX.qs({ ...params(), sort: "", dir: "" }), want = sig !== lastSig;
      let d; try { d = await api(`/domains/list?${EX.qs({ ...params(), page: S.page, size: S.size, facets: want ? KEYS.join(",") : "0" })}`); }
      catch (e) { if (my === seq && !viewStale(v)) body.innerHTML = emptyRow(shown().length + 2, e.message || "Could not load the names."); return; }
      if (my !== seq || viewStale(v)) return;
      data = d; if (want) { facets = d.facets || {}; DEFS.resolves.options = facets.resolves || DEFS.resolves.options; lastSig = sig; }
      const pages = Math.max(1, Math.ceil((d.total || 0) / S.size)); if (S.page > pages) { S.page = pages; return load(); }
      EX.setUrl("domains", { ...params(), page: S.page > 1 ? S.page : "", size: S.size !== 25 ? S.size : "" }, push); push = false;
      EX.facetBar($("#dn-facets", v), facetOpts()); draw();
    };
    // owners: a quiet line, refreshed while a look-up runs
    let was = false;
    const own = async () => {
      let o; try { o = await api("/domains/owners"); } catch (_e) { return; }
      if (viewStale(v) || !v.querySelector("#dn-own")) return;
      $("#dn-own", v).textContent = o.total ? `Owner known for ${fmt(o.known)} of ${fmt(o.total)} addresses${o.running ? ", looking up the rest" : o.message ? `. ${o.message}` : ""}` : "";
      const b = $("#dn-look", v); b.textContent = o.running ? "Stop look-up" : "Look up owners"; b.classList.toggle("hidden", !o.running && (o.offline || o.known >= o.total));
      b.onclick = async () => { try { await api("/domains/owners", { method: "POST", body: { cancel: o.running } }); } catch (e) { toast(e.message, true); } own(); };
      if (o.running) setTimeout(own, 3000); else if (was) refresh();
      was = o.running;
    };
    let tm; $("#dn-q", v).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { S.q = e.target.value.trim(); S.page = 1; clearSel(); load(); }, 250); };
    $("#dn-csv", v).onclick = () => EX.download(`/domains/list?${EX.qs({ ...params(), format: "csv" })}`, `${fmt(data.total || 0)} names`);
    $("#dn-cols", v).onclick = (e) => { e.stopPropagation(); const redo = () => { try { localStorage.setItem("easm.domainCols", JSON.stringify(S.cols)); } catch (_e) { /* private window */ } head(); draw(); };
      TU.columns(e.currentTarget, { items: COLS.map((c) => ({ id: c.id, label: c.label, on: S.cols[c.id], locked: c.lock })), onToggle: (id, on) => { S.cols[id] = on; redo(); }, onAll: () => { COLS.forEach((c) => { S.cols[c.id] = true; }); redo(); } }); };
    head(); own(); await load();
  }

  /* ---------------------------------------------------------------- Assets page: scanned, but no open port */
  window.silentLine = async (slot) => {
    if (!slot) return;
    let d; try { d = await api("/domains/silent"); } catch (_e) { return; }
    if (!d.total || !slot.isConnected) return;
    const who = d.rows.slice(0, 2).map((r) => r.name ? `${r.name} (${r.ip})` : r.ip).join(", ");
    slot.className = "text-[13px] text-fg2";
    slot.innerHTML = `${plural(d.total, "scanned address", "scanned addresses")} showed no open ports: ${esc(who)}${d.total > 2 ? ` and ${fmt(d.total - 2)} more` : ""}. <a href="#assets?status=no-open-ports" class="text-accent hover:underline">Show</a>`;
  };
  window.silentAssets = async (v) => {
    v.innerHTML = `<div class="space-y-4 anim"><div class="flex flex-wrap items-center gap-3"><span class="tu-btn on">Status: No open ports<a href="#assets" class="rm" aria-label="Remove filter">${ph("x", "text-[11px]")}</a></span><span id="si-n" class="text-[13px] text-muted"></span></div>
      <div class="text-[13px] text-fg2">These addresses were scanned and showed no open port, so they are not counted as live assets.</div>
      <div class="card overflow-auto"><table class="text-[13px] w-full"><thead><tr class="text-left text-fg2 bg-surface2"><th class="pl-5 pr-2 py-2.5">Address</th><th class="px-2 py-2.5">Name</th><th class="px-2 py-2.5">Seed</th><th class="px-2 py-2.5">What the scan saw</th><th class="px-2 py-2.5">Scanned</th></tr></thead><tbody id="si-b"></tbody></table></div></div>`;
    let d; try { d = await api("/domains/silent"); } catch (e) { $("#si-b", v).innerHTML = emptyRow(5, e.message); return; }
    if (viewStale(v)) return;
    $("#si-n", v).textContent = plural(d.total, "address", "addresses");
    $("#si-b", v).innerHTML = d.rows.map((r) => `<tr class="border-t border-border/50 align-top"><td class="pl-5 pr-2 py-2.5 font-mono whitespace-nowrap">${esc(r.ip)}</td><td class="px-2 py-2.5">${r.name ? `<button type="button" data-name="${esc(r.name)}" class="text-left hover:text-accent">${esc(r.name)}</button>` : quiet("—")}</td><td class="px-2 py-2.5">${esc(r.seed || "—")}</td><td class="px-2 py-2.5">${esc(r.note)}</td><td class="px-2 py-2.5 whitespace-nowrap">${dshort(r.at)}</td></tr>`).join("") || emptyRow(5, "Every scanned address showed at least one open port.");
    v.querySelectorAll("[data-name]").forEach((b) => b.onclick = () => openName(b.dataset.name));
  };

  VIEWS.domains = domains;
  // a deep link painted before this file (and explorer.js, whose helpers it uses) had loaded: draw it again
  document.addEventListener("DOMContentLoaded", () => { if (state.route === "domains") render(); });
})();
