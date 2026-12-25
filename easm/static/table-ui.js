/* table-ui.js — the one table and filter design every page uses (loads right after app.js).
   Modelled on the shadcn/ui data table (faceted filters, "Add filter", quiet header, hover rows) in plain JavaScript:
   the console has no React and no build step.
     TU.menu(anchor, o)     a searchable pick-list with counts; choices apply as they are ticked
     TU.addFilter(anchor, fields)   "+ Add filter": choose a field, then its values
     TU.pill(o) / TU.addBtn / TU.resetBtn / TU.funnel   the matching buttons, as HTML strings
     TU.install()           header filters, sorting and a filter bar for every plain <table> */
(function () {
  const css = document.createElement("style"); css.id = "table-ui-css";
  css.textContent = `
    #view table:has(> thead) > thead > tr > th { font-size:12.5px; font-weight:500; color:rgb(var(--c-muted)); background:rgb(var(--c-surface2) / .6); padding-top:9px; padding-bottom:9px; text-transform:none; letter-spacing:0; vertical-align:middle; }
    #view table:has(> thead) > thead > tr { border-bottom:1px solid rgb(var(--c-border)); background:none; }
    #view table:has(> thead) > tbody > tr > td { padding-top:10px; padding-bottom:10px; }
    #view table:has(> thead) > tbody > tr { transition:background-color .12s; }
    #view table:has(> thead) > tbody > tr:hover { background:rgb(var(--c-surface2) / .5); }
    #view table input[type=checkbox] { accent-color:rgb(var(--c-accent)); }
    .tu-btn { display:inline-flex; align-items:center; gap:6px; height:32px; padding:0 10px; border-radius:8px; border:1px solid rgb(var(--c-border)); background:rgb(var(--c-surface)); color:rgb(var(--c-fg2)); font-size:12.5px; font-weight:500; white-space:nowrap; transition:background-color .12s,border-color .12s; }
    .tu-btn:hover { background:rgb(var(--c-surface2)); color:rgb(var(--c-fg)); }
    .tu-btn:focus-visible, .tu-f:focus-visible, .tu-opt:focus-visible { outline:2px solid rgb(var(--c-accent) / .45); outline-offset:1px; }
    .tu-btn.dashed { border-style:dashed; border-color:rgb(var(--c-borderStrong)); }
    .tu-btn.on { border-style:solid; }
    .tu-btn .sep { width:1px; height:16px; background:rgb(var(--c-border)); margin:0 2px; }
    .tu-tag { display:inline-block; max-width:150px; overflow:hidden; text-overflow:ellipsis; border-radius:5px; background:rgb(var(--c-accent) / .1); color:rgb(var(--c-accent)); padding:1px 6px; font-size:11.5px; font-weight:500; }
    .tu-btn .rm { display:grid; place-items:center; width:18px; height:18px; margin-right:-4px; border-radius:5px; color:rgb(var(--c-muted)); }
    .tu-btn .rm:hover { background:rgb(var(--c-elevated)); color:rgb(var(--c-fg)); }
    .tu-ghost { border-color:transparent; background:transparent; color:rgb(var(--c-muted)); }
    .tu-f { display:inline-grid; place-items:center; width:20px; height:20px; margin-left:3px; border-radius:5px; vertical-align:middle; color:rgb(var(--c-muted)); opacity:.55; transition:opacity .12s,background-color .12s; }
    th:hover .tu-f, .tu-f:hover { opacity:1; }
    .tu-f:hover { background:rgb(var(--c-elevated)); color:rgb(var(--c-fg)); }
    .tu-f.on { opacity:1; color:rgb(var(--c-accent)); background:rgb(var(--c-accent) / .12); }
    .tu-pop { padding:0 !important; overflow:hidden; border-radius:10px !important; box-shadow:0 10px 30px -8px rgba(16,24,40,.22) !important; }
    .tu-head { display:flex; align-items:center; gap:8px; height:40px; padding:0 12px; border-bottom:1px solid rgb(var(--c-border)); color:rgb(var(--c-muted)); }
    .tu-head input { flex:1; min-width:0; height:100%; border:0; outline:0; background:transparent; font-size:13px; color:rgb(var(--c-fg)); }
    .tu-head b { font-weight:500; font-size:13px; color:rgb(var(--c-fg)); }
    .tu-back { display:grid; place-items:center; width:22px; height:22px; margin-left:-4px; border-radius:6px; }
    .tu-back:hover { background:rgb(var(--c-surface2)); color:rgb(var(--c-fg)); }
    .tu-list { max-height:288px; overflow-y:auto; padding:4px; }
    .tu-opt { display:flex; width:100%; align-items:center; gap:9px; min-height:32px; padding:5px 8px; border-radius:6px; text-align:left; font-size:13px; color:rgb(var(--c-fg)); cursor:pointer; }
    .tu-opt:hover, .tu-opt.act { background:rgb(var(--c-surface2)); }
    .tu-box { display:grid; place-items:center; flex:none; width:16px; height:16px; border:1px solid rgb(var(--c-borderStrong)); border-radius:4px; color:transparent; font-size:11px; }
    .tu-box.r { border-radius:50%; }
    .tu-opt[aria-selected=true] .tu-box { background:rgb(var(--c-accent-solid)); border-color:rgb(var(--c-accent-solid)); color:#fff; }
    .tu-opt .l { flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .tu-opt .n { font-size:12px; color:rgb(var(--c-muted)); font-variant-numeric:tabular-nums; }
    .tu-foot { border-top:1px solid rgb(var(--c-border)); padding:4px; }
    .tu-foot button { width:100%; height:32px; border-radius:6px; font-size:12.5px; font-weight:500; color:rgb(var(--c-fg2)); }
    .tu-foot button:hover { background:rgb(var(--c-surface2)); }
    .tu-empty { padding:18px 10px; text-align:center; font-size:12.5px; color:rgb(var(--c-muted)); }
    .tu-bar { display:flex; flex-wrap:wrap; align-items:center; gap:6px; padding:8px 12px; border-bottom:1px solid rgb(var(--c-border)); }
    .tu-bar .cnt { margin-left:auto; font-size:12px; color:rgb(var(--c-muted)); }
    th[data-tu-sort] { cursor:pointer; user-select:none; }
    th[data-tu-sort] > .tu-s { margin-left:3px; font-size:11px; opacity:0; vertical-align:middle; }
    th[data-tu-sort]:hover > .tu-s { opacity:.6; } th[data-tu-sort] > .tu-s.on { opacity:1; color:rgb(var(--c-accent)); }`;
  document.head.appendChild(css);

  const TU = (window.TU = {});
  const str = (x) => String(x == null ? "" : x);
  const byText = (a, b) => str(a.label).localeCompare(str(b.label), undefined, { numeric: true, sensitivity: "base" });
  const norm = (o) => (typeof o === "object" ? { value: str(o.value), label: str(o.label != null ? o.label : o.value), n: o.n, icon: o.icon, tone: o.tone } : { value: str(o), label: str(o) });

  /* count how often each value occurs, as menu options */
  TU.count = (values) => { const m = new Map(); values.forEach((v) => { v = str(v).trim(); if (v && v !== "—") m.set(v, (m.get(v) || 0) + 1); }); return [...m].map(([value, n]) => ({ value, label: value, n })).sort(byText); };

  TU.funnel = (attrs, on, label) => `<button type="button" ${attrs} class="tu-f ${on ? "on" : ""}" title="Filter ${esc(label)}" aria-label="Filter ${esc(label)}">${ph("funnel-simple", "text-[12px]")}</button>`;
  /* a filter in the bar: dashed while empty, showing what is picked once it is set */
  TU.pill = ({ attrs, label, icon, values, removeAttrs }) => { const v = values || [];
    return `<span role="button" tabindex="0" ${attrs} class="tu-btn cursor-pointer ${v.length ? "on" : "dashed"}">${ph(icon || "plus-circle", "text-[14px]")}${esc(label)}${v.length ? `<span class="sep"></span>${v.length > 2 ? `<span class="tu-tag">${v.length} selected</span>` : v.map((x) => `<span class="tu-tag" title="${esc(x)}">${esc(x)}</span>`).join("")}${removeAttrs ? `<button type="button" class="rm" ${removeAttrs} title="Remove this filter" aria-label="Remove ${esc(label)} filter">${ph("x", "text-[11px]")}</button>` : ""}` : ""}</span>`; };
  TU.addBtn = (attrs) => `<button type="button" ${attrs} class="tu-btn dashed">${ph("plus", "text-[13px]")}Add filter</button>`;
  TU.resetBtn = (attrs) => `<button type="button" ${attrs} class="tu-btn tu-ghost">Reset${ph("x", "text-[12px]")}</button>`;

  /* o = { title, options, selected, onApply(values), single, search(q) -> options (server lookup), back() } */
  TU.menu = (anchor, o) => {
    let sel = new Set((o.selected || []).map(str)), all = (o.options || []).map(norm), shown = [], act = -1, timer = null, seq = 0;
    sel.forEach((v) => { if (!all.some((x) => x.value === v)) all.unshift({ value: v, label: v }); });
    all = [...all.filter((x) => sel.has(x.value)), ...all.filter((x) => !sel.has(x.value))];
    const searchable = o.search || all.length > 6;
    const pop = qsMenu(anchor, `<div class="tu-head">${o.back ? `<button type="button" class="tu-back" data-back aria-label="Back to all fields">${ph("arrow-left", "text-[14px]")}</button>` : searchable ? ph("magnifying-glass", "text-[14px]") : ""}${searchable ? `<input placeholder="${esc(o.title)}" aria-label="Search ${esc(o.title)}"/>` : `<b>${esc(o.title)}</b>`}</div><div class="tu-list" role="listbox" aria-multiselectable="${!o.single}" style="min-height:${Math.min(8, Math.max(1, all.length)) * 32}px"></div><div class="tu-foot ${sel.size ? "" : "hidden"}"><button type="button" data-clear>Clear filter</button></div>`);
    pop.classList.add("tu-pop"); pop.style.width = (o.width || 256) + "px";
    const list = pop.querySelector(".tu-list"), input = pop.querySelector("input"), foot = pop.querySelector(".tu-foot");
    const commit = (now) => { clearTimeout(timer); const run = () => o.onApply([...sel]); if (now) run(); else timer = setTimeout(run, 220); };
    const paint = () => {
      const q = input ? input.value.trim().toLowerCase() : "";
      shown = (q ? all.filter((x) => x.label.toLowerCase().includes(q) || x.value.toLowerCase().includes(q)) : all).slice(0, 250);
      if (act >= shown.length) act = shown.length - 1;
      list.innerHTML = shown.map((x, i) => `<button type="button" role="option" tabindex="-1" aria-selected="${sel.has(x.value)}" data-i="${i}" class="tu-opt ${i === act ? "act" : ""}"><span class="tu-box ${o.single ? "r" : ""}">${ph("check", "")}</span>${x.icon ? ph(x.icon, "text-[14px] text-muted") : ""}<span class="l ${x.tone || ""}" title="${esc(x.label)}">${esc(x.label)}</span>${x.n != null ? `<span class="n">${fmt(x.n)}</span>` : ""}</button>`).join("") || `<div class="tu-empty">${q ? "No match" : "Nothing to filter on yet"}</div>`;
      foot.classList.toggle("hidden", !sel.size);
    };
    const toggle = (i) => { const x = shown[i]; if (!x) return;
      if (o.single) { sel = sel.has(x.value) ? new Set() : new Set([x.value]); commit(true); pop.remove(); return; }
      sel.has(x.value) ? sel.delete(x.value) : sel.add(x.value); act = i; const top = list.scrollTop; paint(); list.scrollTop = top; commit(); };
    list.onclick = (e) => { const b = e.target.closest("[data-i]"); if (b) toggle(+b.dataset.i); };
    foot.firstElementChild.onclick = () => { sel = new Set(); commit(true); pop.remove(); };
    const back = pop.querySelector("[data-back]"); if (back) back.onclick = () => { pop.remove(); o.back(); };
    pop.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); act = Math.max(0, Math.min(shown.length - 1, act + (e.key === "ArrowDown" ? 1 : -1))); paint(); const a = list.querySelector(".act"); if (a) a.scrollIntoView({ block: "nearest" }); }
      else if (e.key === "Enter" && act >= 0 && !e.target.closest("[data-clear],[data-back]")) { e.preventDefault(); toggle(act); } });
    if (input) {
      let tm; setTimeout(() => input.focus(), 0);
      input.oninput = () => { act = input.value ? 0 : -1; paint();
        if (!o.search) return; clearTimeout(tm); const my = ++seq;
        tm = setTimeout(async () => { try { const more = (await o.search(input.value.trim())).map(norm); if (my !== seq || !pop.isConnected) return; more.forEach((x) => { if (!all.some((y) => y.value === x.value)) all.push(x); }); paint(); } catch (_e) { /* keep what is listed */ } }, 220); };
    }
    paint();
    return pop;
  };

  /* fields = [{ label, icon, count, open(anchor, back) }] */
  TU.addFilter = (anchor, fields) => {
    const pop = qsMenu(anchor, `<div class="tu-head">${ph("magnifying-glass", "text-[14px]")}<input placeholder="Filter by…" aria-label="Find a field"/></div><div class="tu-list" role="menu"></div>`);
    pop.classList.add("tu-pop"); pop.style.width = "232px";
    const list = pop.querySelector(".tu-list"), input = pop.querySelector("input"); let act = -1, shown = [];
    const paint = () => { const q = input.value.trim().toLowerCase(); shown = fields.filter((f) => !q || f.label.toLowerCase().includes(q));
      list.innerHTML = shown.map((f, i) => `<button type="button" role="menuitem" tabindex="-1" data-i="${i}" class="tu-opt ${i === act ? "act" : ""}">${ph(f.icon || "columns", "text-[15px] text-muted")}<span class="l">${esc(f.label)}</span>${f.count ? `<span class="tu-tag">${f.count}</span>` : ph("caret-right", "text-[11px] text-muted")}</button>`).join("") || `<div class="tu-empty">No such field</div>`; };
    const go = (i) => { const f = shown[i]; if (!f) return; pop.remove(); f.open(anchor, () => TU.addFilter(anchor, fields)); };
    list.onclick = (e) => { const b = e.target.closest("[data-i]"); if (b) go(+b.dataset.i); };
    input.oninput = () => { act = input.value ? 0 : -1; paint(); };
    pop.addEventListener("keydown", (e) => { if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); act = Math.max(0, Math.min(shown.length - 1, act + (e.key === "ArrowDown" ? 1 : -1))); paint(); } else if (e.key === "Enter") { e.preventDefault(); go(Math.max(0, act)); } });
    paint(); setTimeout(() => input.focus(), 0);
    return pop;
  };

  /* an icon for a column, from its heading */
  const ICONS = [[/risk|severity|critical|priority/i, "warning"], [/port/i, "plugs-connected"], [/service|protocol/i, "plug"], [/\bip\b|address|asset|host/i, "monitor"], [/asn|network|range/i, "tree-structure"], [/country|region/i, "globe-hemisphere-west"], [/domain|url|site/i, "globe"], [/seed|target|scope/i, "crosshair"], [/status|state|result/i, "circle-half"], [/date|seen|time|started|updated|created|expir|last|next/i, "calendar-blank"], [/user|owner|org|by\b|role/i, "user"], [/type|kind|category|mode|trigger/i, "tag"], [/cert|tls|issuer/i, "certificate"], [/scanner|node/i, "broadcast"], [/tech|product|os\b|operating/i, "package"]];
  TU.icon = (label) => (ICONS.find(([re]) => re.test(label)) || [, "columns"])[1];

  /* ---------------------------------------------------------------- every plain <table> */
  const STORE = new Map();   // table key -> { f: {column index: [values]}, sort: {i, dir} }: survives a repaint
  const headText = (th) => { const c = th.cloneNode(true); c.querySelectorAll("button,i,svg,.tu-s").forEach((n) => n.remove()); return c.textContent.replace(/\s+/g, " ").trim(); };
  const dataRows = (table, n) => [...table.tBodies].flatMap((b) => [...b.rows]).filter((tr) => tr.cells.length === n);

  function setup(table) {
    const ths = [...table.querySelectorAll(":scope > thead > tr:last-child > th")]; if (ths.length < 2) return;
    const heads = ths.map(headText);
    const key = table.id || (table.closest(".card,.r7card")?.querySelector("h1,h2,h3,[data-table-title]")?.textContent || "table") + ":" + heads.join("|");
    const S = STORE.get(key) || { f: {}, sort: null }; STORE.set(key, S);
    const rows = dataRows(table, ths.length), uniform = rows.length === [...table.tBodies].reduce((a, b) => a + b.rows.length, 0);
    const opts = (i) => TU.count(rows.flatMap((tr) => [...new Set(colCellVals(tr.cells[i]))]));
    const open = (i, anchor, back) => TU.menu(anchor, { title: heads[i], options: opts(i), selected: S.f[i] || [], back, onApply: (vals) => { if (vals.length) S.f[i] = vals; else delete S.f[i]; if (table.isConnected) setup(table); } });
    ths.forEach((th, i) => {
      if (!heads[i]) return;
      let b = th.querySelector("[data-tu-f]");
      if (!b) { th.insertAdjacentHTML("beforeend", TU.funnel(`data-tu-f="${i}"`, false, heads[i])); b = th.querySelector("[data-tu-f]"); }
      b.classList.toggle("on", !!(S.f[i] || []).length);
      b.onclick = (e) => { e.preventDefault(); e.stopPropagation(); open(i, b); };
      if (uniform && rows.length > 1 && !th.onclick && !th.dataset.sort && !th.querySelector("button:not([data-tu-f]),a,input,select")) {
        if (!th.dataset.tuSort) { th.dataset.tuSort = "1"; b.insertAdjacentHTML("beforebegin", `<i class="ph ph-arrows-down-up tu-s"></i>`); }
        const on = S.sort && S.sort.i === i, ic = th.querySelector(".tu-s"); if (ic) ic.className = `ph ph-${on ? (S.sort.dir > 0 ? "caret-up" : "caret-down") : "arrows-down-up"} tu-s ${on ? "on" : ""}`;
        th.onclick = null;
        if (!th._tu) { th._tu = 1; th.addEventListener("click", (e) => { if (e.target.closest("button")) return; const cur = STORE.get(key); cur.sort = cur.sort && cur.sort.i === i ? (cur.sort.dir > 0 ? { i, dir: -1 } : null) : { i, dir: 1 }; setup(table); }); }
      }
    });
    if (S.sort && uniform) {
      const val = (tr) => { const td = tr.cells[S.sort.i]; return td.getAttribute("data-sv") ?? (colCellVals(td)[0] || ""); };
      const want = [...rows].sort((a, b) => qsCmp(val(a), val(b)) * S.sort.dir);
      if (want.some((tr, i) => tr !== rows[i])) want.forEach((tr) => tr.parentNode.appendChild(tr));   // only when out of order: moving rows wakes the observer
    }
    let shown = 0;
    rows.forEach((tr) => { const hide = Object.entries(S.f).some(([i, vals]) => !colCellVals(tr.cells[+i]).some((x) => vals.includes(x))); tr.hidden = hide; if (!hide) shown++; });

    // the filter bar: only where there is a real list to narrow down
    const active = Object.keys(S.f).map(Number), wrap = table.parentElement.matches(".overflow-x-auto,.overflow-auto") ? table.parentElement : table;
    let bar = wrap.previousElementSibling && wrap.previousElementSibling.matches(".tu-bar") ? wrap.previousElementSibling : null;
    if (!table.closest("#view") || (rows.length < 4 && !active.length)) { if (bar) bar.remove(); return; }
    const sig = JSON.stringify([key, S.f, rows.length, shown]);
    if (!bar) { bar = document.createElement("div"); bar.className = "tu-bar"; wrap.before(bar); }
    if (bar.dataset.sig !== sig) {
      bar.dataset.sig = sig;
      bar.innerHTML = active.map((i) => TU.pill({ attrs: `data-tu-p="${i}"`, removeAttrs: `data-tu-x="${i}"`, label: heads[i], icon: TU.icon(heads[i]), values: S.f[i] })).join("") + TU.addBtn("data-tu-add") + (active.length ? TU.resetBtn("data-tu-r") : "") + `<span class="cnt tnum">${active.length ? `${fmt(shown)} of ` : ""}${plural(rows.length, "row")}</span>`;
    }
    bar.querySelectorAll("[data-tu-x]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); delete S.f[+b.dataset.tuX]; setup(table); });
    bar.querySelectorAll("[data-tu-p]").forEach((b) => b.onclick = () => open(+b.dataset.tuP, b));
    bar.querySelector("[data-tu-add]").onclick = (e) => { e.stopPropagation(); TU.addFilter(e.currentTarget, heads.map((h, i) => ({ label: h, icon: TU.icon(h), count: (S.f[i] || []).length, i })).filter((f) => f.label && opts(f.i).length).map((f) => ({ ...f, open: (a, back) => open(f.i, a, back) }))); };
    const r = bar.querySelector("[data-tu-r]"); if (r) r.onclick = () => { S.f = {}; setup(table); };
  }
  TU.install = (root = document) => root.querySelectorAll("table").forEach((t) => { if (t.dataset.nativeFilters !== "1" && t.tHead) setup(t); });

  // a pill is a span (it holds its own remove button): Enter and Space open it like a button
  document.addEventListener("keydown", (e) => { if ((e.key === "Enter" || e.key === " ") && e.target.matches && e.target.matches("span.tu-btn[role=button]")) { e.preventDefault(); e.target.click(); } });
})();
