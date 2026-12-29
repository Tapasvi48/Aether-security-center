/* table-ui.js — the one table and filter design every page uses (loads right after app.js).
   Engine: TanStack Table core 8 ("React Table", window.TableCore) filters, sorts, counts values and hides columns.
   Pop-ups: Floating UI (window.FloatingUIDOM, what shadcn/ui's menus use) keeps them on screen and beside their button.
   Both are bundled in /static/vendor. The look follows the shadcn/ui data table; the console itself has no React.
     TU.float(anchor, pop)  keep a pop-up beside its button, flipped and sized to fit the window
     TU.menu(anchor, o)     the pick-list of every column filter: search box, tick boxes, counts; choices apply as they are ticked
     TU.addFilter(anchor, fields)   "+ Add filter": choose a field, then its values
     TU.columns(anchor, o)  show / hide columns
     TU.pill(o) / TU.addBtn / TU.resetBtn / TU.funnel   the matching buttons, as HTML strings
     TU.install()           all of the above for every plain <table>; data-tu-nobar keeps only the header filters */
(function () {
  const css = document.createElement("style"); css.id = "table-ui-css";
  css.textContent = `
    #view table:has(> thead) > thead > tr > th { font-size:12.5px; font-weight:500; color:rgb(var(--c-muted)); background:rgb(var(--c-surface2) / .6); padding-top:9px; padding-bottom:9px; text-transform:none; letter-spacing:0; vertical-align:middle; }
    #view table:has(> thead) > thead > tr { border-bottom:1px solid rgb(var(--c-border)); background:none; }
    #view table:has(> thead) > tbody > tr > td { padding-top:10px; padding-bottom:10px; }
    #view table:has(> thead) > tbody > tr { transition:background-color .12s; }
    #view table:has(> thead) > tbody > tr:hover { background:rgb(var(--c-surface2) / .5); }
    #view table input[type=checkbox] { accent-color:rgb(var(--c-accent)); }
    #view table :is(td,th) > input[type=checkbox]:only-child { display:block; }
    #view #q-body > tr > td:nth-child(2) { padding-left:8px; }
    #view table .tu-hide { display:none !important; }
    #view .overflow-x-auto, #view .overflow-auto { position:relative; }   /* hidden labels inside stay inside: they widened the page */
    #view table[data-tu-nobar] th .tu-s:not(.on) { display:none; }
    #view table[data-tu-nobar] :is(th,td) { padding-left:8px; padding-right:8px; }
    #view table[data-tu-nobar] :is(th,td):first-child { padding-left:16px; }
    /* the row's buttons stay in view while the table scrolls sideways under them */
    #view table .tu-pin { position:sticky; right:0; z-index:2; background:rgb(var(--c-surface)); box-shadow:-8px 0 8px -8px rgba(16,24,40,.14); }
    #view table thead .tu-pin { z-index:3; background:rgb(var(--c-surface2)) !important; }
    #view table tr:hover > .tu-pin { background:color-mix(in srgb, rgb(var(--c-surface2)) 50%, rgb(var(--c-surface))); }
    #view table td.tu-pin:has([data-qmpop]:not(.hidden)) { z-index:60; }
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
    .tu-f { display:inline-grid; place-items:center; width:20px; height:20px; margin-left:3px; border-radius:5px; vertical-align:middle; color:rgb(var(--c-fg2)); opacity:.9; transition:opacity .12s,background-color .12s; }
    th:hover .tu-f, .tu-f:hover { opacity:1; }
    .tu-f:hover { background:rgb(var(--c-elevated)); color:rgb(var(--c-fg)); }
    .tu-f.on { opacity:1; color:rgb(var(--c-accent)); background:rgb(var(--c-accent) / .12); }
    .qs-menu-pop { overflow-y:auto; overscroll-behavior:contain; }
    .tu-pop { display:flex; flex-direction:column; padding:0 !important; overflow:hidden !important; border-radius:10px !important; box-shadow:0 10px 30px -8px rgba(16,24,40,.22) !important; }
    .tu-head, .tu-foot { flex:none; }
    .tu-head { display:flex; align-items:center; gap:6px; padding:8px; border-bottom:1px solid rgb(var(--c-border)); }
    .tu-head b { font-weight:600; font-size:12.5px; color:rgb(var(--c-fg)); padding-left:4px; }
    .tu-search { display:flex; flex:1; min-width:0; align-items:center; gap:7px; height:32px; padding:0 9px; border:1px solid rgb(var(--c-border)); border-radius:7px; background:rgb(var(--c-surface)); color:rgb(var(--c-muted)); transition:border-color .12s,box-shadow .12s; }
    .tu-search:focus-within { border-color:rgb(var(--c-accent) / .6); box-shadow:0 0 0 2px rgb(var(--c-accent) / .12); }
    .tu-search input { flex:1; min-width:0; width:100%; height:100%; padding:0; border:0; outline:0 !important; box-shadow:none !important; background:transparent; font-size:12.5px; color:rgb(var(--c-fg)); }
    .tu-pop .tu-search input:focus-visible { outline:none !important; }
    .tu-search input::placeholder { color:rgb(var(--c-muted)); }
    .tu-back { display:grid; place-items:center; flex:none; width:26px; height:32px; border-radius:7px; color:rgb(var(--c-muted)); }
    .tu-back:hover { background:rgb(var(--c-surface2)); color:rgb(var(--c-fg)); }
    .tu-list { flex:1 1 auto; min-height:0; max-height:296px; overflow-y:auto; overscroll-behavior:contain; padding:4px; }
    .tu-opt { display:flex; width:100%; align-items:center; gap:8px; min-height:30px; padding:4px 8px; border-radius:6px; text-align:left; font-size:12.5px; color:rgb(var(--c-fg2)); cursor:pointer; }
    .tu-opt:hover, .tu-opt.act { background:rgb(var(--c-surface2)); color:rgb(var(--c-fg)); }
    .tu-opt[aria-selected=true] { color:rgb(var(--c-fg)); font-weight:500; }
    .tu-box { display:grid; place-items:center; flex:none; width:15px; height:15px; border:1px solid rgb(var(--c-borderStrong)); border-radius:4px; background:rgb(var(--c-surface)); color:transparent; font-size:10px; }
    .tu-box.r { border-radius:50%; }
    .tu-opt:hover .tu-box, .tu-opt.act .tu-box { border-color:rgb(var(--c-accent) / .7); }
    .tu-opt[aria-selected=true] .tu-box { background:rgb(var(--c-accent-solid)); border-color:rgb(var(--c-accent-solid)); color:#fff; }
    .tu-opt .l { flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .tu-opt .n { flex:none; margin-left:8px; font-size:11.5px; font-weight:400; color:rgb(var(--c-muted)); font-variant-numeric:tabular-nums; }
    .tu-foot { display:flex; align-items:center; justify-content:space-between; gap:8px; border-top:1px solid rgb(var(--c-border)); padding:4px 6px 4px 12px; font-size:12px; color:rgb(var(--c-muted)); }
    .tu-foot.hidden { display:none; }
    .tu-foot button { height:26px; padding:0 8px; border-radius:6px; font-size:12px; font-weight:500; color:rgb(var(--c-fg2)); }
    .tu-foot button:hover { background:rgb(var(--c-surface2)); color:rgb(var(--c-fg)); }
    .tu-empty { padding:16px 10px; text-align:center; font-size:12.5px; color:rgb(var(--c-muted)); }
    #q-bar.own-row { order:9; flex-basis:100%; }   /* once a filter is set the pills take a row of their own under the search box */
    .tu-bar { display:flex; flex-wrap:wrap; align-items:center; gap:6px; padding:8px 12px; border-bottom:1px solid rgb(var(--c-border)); }
    .tu-bar .cnt { margin-left:auto; font-size:12px; color:rgb(var(--c-muted)); }
    th[data-tu-sort] { cursor:pointer; user-select:none; }
    th[data-tu-sort] > .tu-s { display:inline-block; width:11px; margin-left:2px; font-size:11px; opacity:0; vertical-align:middle; }
    th[data-tu-sort]:hover > .tu-s { opacity:.6; } th[data-tu-sort] > .tu-s.on { opacity:1; color:rgb(var(--c-accent)); }`;
  document.head.appendChild(css);

  const TU = (window.TU = {});
  const TC = window.TableCore, FL = window.FloatingUIDOM;

  /* A filter applied from a menu repaints the bar and replaces the button the menu hangs from. The menu then stays where
     it was (the button's last position) instead of jumping to the corner. */
  TU.float = (anchor, pop, placement) => {
    let last = anchor.getBoundingClientRect(), stop = null;
    const ref = { getBoundingClientRect: () => { if (anchor.isConnected) { const r = anchor.getBoundingClientRect(); if (r.width || r.height) last = r; } return last; } };
    const place = () => {
      if (!pop.isConnected) { if (stop) stop(); return; }
      // open downwards and shrink to the room there is; go up only when below is really short, or the menu covers the page
      const r = ref.getBoundingClientRect(), below = innerHeight - r.bottom - 14, up = below < 230 && r.top > below;
      FL.computePosition(ref, pop, { strategy: "fixed", placement: up ? "top-start" : placement || "bottom-start",
        middleware: [FL.offset(6), FL.shift({ padding: 8 }),
          FL.size({ padding: 8, apply: ({ availableHeight, availableWidth }) => { pop.style.maxHeight = `${Math.max(160, Math.floor(availableHeight))}px`; pop.style.maxWidth = `${Math.max(200, Math.floor(availableWidth))}px`; } })] })
        .then(({ x, y }) => { pop.style.left = `${Math.round(x)}px`; pop.style.top = `${Math.round(y)}px`; });
    };
    pop.style.position = "fixed"; pop.style.right = "auto";
    stop = FL.autoUpdate(anchor, pop, place);
    return stop;
  };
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

  /* the head every menu shares: one compact search box, with a way back when it was opened from "Add filter" */
  const searchHead = (hint, back) => `<div class="tu-head">${back ? `<button type="button" class="tu-back" data-back title="Back to all fields" aria-label="Back to all fields">${ph("arrow-left", "text-[14px]")}</button>` : ""}<label class="tu-search">${ph("magnifying-glass", "text-[13px]")}<input type="text" autocomplete="off" spellcheck="false" placeholder="${esc(hint)}" aria-label="${esc(hint)}"/></label></div>`;
  /* typing searches, the arrows walk the list, Enter picks; Space picks too once the arrows were used (until then it is
     a letter of the search). The box keeps the focus when a row is clicked, so the keys go on working. Esc: qsMenu */
  const keys = (pop, k) => {
    const list = pop.querySelector(".tu-list"), input = pop.querySelector("input"); let act = -1, walked = false;
    const mark = () => { list.querySelectorAll(".tu-opt").forEach((b, i) => b.classList.toggle("act", i === act)); const a = list.querySelector(".act"); if (a) a.scrollIntoView({ block: "nearest" }); };
    list.addEventListener("mousedown", (e) => { if (e.target.closest(".tu-opt")) e.preventDefault(); });
    list.addEventListener("click", (e) => { const b = e.target.closest("[data-i]"); if (b && !b.disabled) { act = +b.dataset.i; k.pick(act); mark(); } });
    pop.addEventListener("keydown", (e) => {
      if (e.target.closest("[data-clear],[data-back],[data-all]")) return;
      const n = k.count();
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); walked = true; act = n ? Math.max(0, Math.min(n - 1, act + (e.key === "ArrowDown" ? 1 : -1))) : -1; mark(); }
      else if ((e.key === "Enter" || (e.key === " " && walked)) && act >= 0 && act < n) { e.preventDefault(); k.pick(act); mark(); }
    });
    input.addEventListener("input", () => { walked = false; act = input.value.trim() ? 0 : -1; k.paint(); mark(); });
    k.paint(); setTimeout(() => input.focus(), 0);
    return mark;
  };

  /* o = { title, options, selected, onApply(values), single, search(q) -> options (server lookup), back() } */
  TU.menu = (anchor, o) => {
    let sel = new Set((o.selected || []).map(str)), all = (o.options || []).map(norm), shown = [], timer = null, seq = 0, tm;
    sel.forEach((v) => { if (!all.some((x) => x.value === v)) all.unshift({ value: v, label: v }); });
    all = [...all.filter((x) => sel.has(x.value)), ...all.filter((x) => !sel.has(x.value))];
    const pop = qsMenu(anchor, `${searchHead(`Search ${o.title.replace(/\b[A-Z][a-z]+\b/g, (w) => w.toLowerCase())}`, o.back)}<div class="tu-list" role="listbox" aria-label="${esc(o.title)}" aria-multiselectable="${!o.single}"></div><div class="tu-foot"><span></span><button type="button" data-clear>Clear</button></div>`);
    pop.classList.add("tu-pop"); pop.style.width = (o.width || 240) + "px";
    const list = pop.querySelector(".tu-list"), input = pop.querySelector("input"), foot = pop.querySelector(".tu-foot");
    const commit = (now) => { clearTimeout(timer); const run = () => o.onApply([...sel]); if (now) run(); else timer = setTimeout(run, 220); };
    const paint = () => {
      const q = input.value.trim().toLowerCase(), top = list.scrollTop;
      shown = (q ? all.filter((x) => x.label.toLowerCase().includes(q) || x.value.toLowerCase().includes(q)) : all).slice(0, 250);
      list.innerHTML = shown.map((x, i) => `<button type="button" role="option" tabindex="-1" aria-selected="${sel.has(x.value)}" data-i="${i}" class="tu-opt"><span class="tu-box ${o.single ? "r" : ""}">${ph("check", "")}</span>${x.icon ? ph(x.icon, "text-[14px] text-muted") : ""}<span class="l ${x.tone || ""}" title="${esc(x.label)}">${esc(x.label)}</span>${x.n != null ? `<span class="n">${fmt(x.n)}</span>` : ""}</button>`).join("") || `<div class="tu-empty">${q ? "No match" : "Nothing to filter on yet"}</div>`;
      list.scrollTop = top;
      foot.classList.toggle("hidden", !sel.size); foot.firstElementChild.textContent = `${fmt(sel.size)} selected`;
    };
    const pick = (i) => { const x = shown[i]; if (!x) return;
      if (o.single) { sel = sel.has(x.value) ? new Set() : new Set([x.value]); commit(true); pop.remove(); return; }
      sel.has(x.value) ? sel.delete(x.value) : sel.add(x.value); paint(); commit(); };
    foot.lastElementChild.onclick = () => { sel = new Set(); commit(true); pop.remove(); };
    const back = pop.querySelector("[data-back]"); if (back) back.onclick = () => { pop.remove(); o.back(); };
    const mark = keys(pop, { pick, paint, count: () => shown.length });
    if (o.search) input.addEventListener("input", () => { clearTimeout(tm); const my = ++seq;
      tm = setTimeout(async () => { try { const more = (await o.search(input.value.trim())).map(norm); if (my !== seq || !pop.isConnected) return; more.forEach((x) => { if (!all.some((y) => y.value === x.value)) all.push(x); }); paint(); mark(); } catch (_e) { /* keep what is listed */ } }, 220); });
    return pop;
  };

  /* fields = [{ label, icon, count, open(anchor, back) }] */
  TU.addFilter = (anchor, fields) => {
    const pop = qsMenu(anchor, `${searchHead("Search fields")}<div class="tu-list" role="menu" aria-label="Filter by"></div>`);
    pop.classList.add("tu-pop"); pop.style.width = "240px";
    const list = pop.querySelector(".tu-list"), input = pop.querySelector("input"); let shown = [];
    const paint = () => { const q = input.value.trim().toLowerCase(); shown = fields.filter((f) => !q || f.label.toLowerCase().includes(q));
      list.innerHTML = shown.map((f, i) => `<button type="button" role="menuitem" tabindex="-1" data-i="${i}" class="tu-opt">${ph(f.icon || "columns", "text-[14px] text-muted")}<span class="l">${esc(f.label)}</span>${f.count ? `<span class="tu-tag">${f.count}</span>` : ph("caret-right", "text-[11px] text-muted")}</button>`).join("") || `<div class="tu-empty">No match</div>`; };
    const pick = (i) => { const f = shown[i]; if (!f) return; pop.remove(); f.open(anchor, () => TU.addFilter(anchor, fields)); };
    keys(pop, { pick, paint, count: () => shown.length });
    return pop;
  };

  /* an icon for a column, from its heading */
  const ICONS = [[/risk|severity|critical|priority/i, "warning"], [/port/i, "plugs-connected"], [/service|protocol/i, "plug"], [/\bip\b|address|asset|host/i, "monitor"], [/asn|network|range/i, "tree-structure"], [/country|region/i, "globe-hemisphere-west"], [/domain|url|site/i, "globe"], [/seed|target|scope/i, "crosshair"], [/status|state|result/i, "circle-half"], [/date|seen|time|started|updated|created|expir|last|next/i, "calendar-blank"], [/user|owner|org|by\b|role/i, "user"], [/type|kind|category|mode|trigger/i, "tag"], [/cert|tls|issuer/i, "certificate"], [/scanner|node/i, "broadcast"], [/tech|product|os\b|operating/i, "package"]];
  TU.icon = (label) => (ICONS.find(([re]) => re.test(label)) || [, "columns"])[1];

  /* show / hide columns: o = { items: [{ id, label, on, locked }], onToggle(id, on), onAll() } */
  TU.columns = (anchor, o) => {
    const pop = qsMenu(anchor, `<div class="tu-head"><b class="flex-1">Columns</b><button type="button" data-all class="text-[12px] text-accent hover:underline pr-1">Show all</button></div><div class="tu-list"></div>`);
    pop.classList.add("tu-pop"); pop.style.width = "232px";
    const list = pop.querySelector(".tu-list"), items = o.items.map((x) => ({ ...x }));
    const paint = () => { const top = list.scrollTop; list.innerHTML = items.map((x, i) => `<button type="button" role="option" aria-selected="${x.on}" data-i="${i}" ${x.locked ? "disabled" : ""} class="tu-opt ${x.locked ? "opacity-50" : ""}"><span class="tu-box">${ph("check", "")}</span><span class="l">${esc(x.label)}</span></button>`).join(""); list.scrollTop = top; };
    list.onclick = (e) => { const b = e.target.closest("[data-i]"); if (!b || b.disabled) return; const x = items[+b.dataset.i];
      if (x.on && items.filter((y) => y.on).length < 2) return;   // never an empty table
      x.on = !x.on; paint(); o.onToggle(x.id, x.on); };
    pop.querySelector("[data-all]").onclick = () => { items.forEach((x) => { x.on = true; }); paint(); o.onAll(); };
    paint(); return pop;
  };
  TU.colsBtn = (attrs, n) => `<button type="button" ${attrs} class="tu-btn" title="Show or hide columns">${ph("columns", "text-[14px]")}Columns${n ? `<span class="tu-tag">${n} hidden</span>` : ""}</button>`;

  /* keep the last column (the row's buttons) in view */
  TU.pin = (table) => { const n = table.tHead && table.tHead.rows.length ? table.tHead.rows[table.tHead.rows.length - 1].cells.length : 0; if (!n) return;
    [...table.rows].forEach((tr) => { if (tr.cells.length === n) tr.cells[n - 1].classList.add("tu-pin"); }); };

  /* ---------------------------------------------------------------- every plain <table>, on the TanStack engine */
  const STORE = new Map();   // table key -> TanStack state (columnFilters, sorting, columnVisibility): survives a repaint
  const HKEY = (window.EASM_LS || "easm:") + "easm.hiddenCols";
  const hiddenAll = () => { try { return JSON.parse(localStorage.getItem(HKEY) || "{}") || {}; } catch (_e) { return {}; } };
  const headText = (th) => { const c = th.cloneNode(true); c.querySelectorAll("button:not([data-sl-sort]),i,svg,.tu-s").forEach((n) => n.remove()); return c.textContent.replace(/\s+/g, " ").trim(); };

  function setup(table) {
    const hr = table.tHead && table.tHead.rows[table.tHead.rows.length - 1]; if (!hr) return;
    const ths = [...hr.cells]; if (ths.length < 2) return;
    const heads = ths.map(headText), n = ths.length;
    const key = table.id || (table.closest(".card,.r7card")?.querySelector("h1,h2,h3,[data-table-title]")?.textContent || "table") + ":" + heads.join("|");
    const every = [...table.tBodies].flatMap((b) => [...b.rows]), rows = every.filter((tr) => tr.cells.length === n), uniform = rows.length === every.length;
    const S = STORE.get(key) || { state: null }; STORE.set(key, S);
    const T = TC.createTable({
      data: rows.map((tr) => ({ tr, v: [...tr.cells].map((td) => [...new Set(colCellVals(td))]) })),
      columns: heads.map((h, i) => ({ id: String(i), header: h, accessorFn: (r) => r.v[i], getUniqueValues: (r) => r.v[i],
        filterFn: (row, id, want) => row.original.v[+id].some((x) => want.includes(x)),
        sortingFn: (a, b, id) => { const val = (r) => r.original.tr.cells[+id].getAttribute("data-sv") ?? (r.original.v[+id][0] || ""); return qsCmp(val(a), val(b)); }, sortUndefined: false })),
      state: {}, onStateChange: () => {}, renderFallbackValue: "",
      getCoreRowModel: TC.getCoreRowModel(), getFilteredRowModel: TC.getFilteredRowModel(), getSortedRowModel: TC.getSortedRowModel(),
      getFacetedRowModel: TC.getFacetedRowModel(), getFacetedUniqueValues: TC.getFacetedUniqueValues(),
    });
    if (!S.state) S.state = { ...T.initialState, columnVisibility: Object.fromEntries((hiddenAll()[key] || []).map((h) => heads.indexOf(h)).filter((i) => i >= 0).map((i) => [String(i), false])) };
    T.setOptions((p) => ({ ...p, state: S.state, onStateChange: (u) => { S.state = typeof u === "function" ? u(S.state) : u; } }));
    const redo = () => { if (table.isConnected) setup(table); };
    const col = (i) => T.getColumn(String(i)), sel = (i) => col(i).getFilterValue() || [];
    const opts = (i) => [...col(i).getFacetedUniqueValues()].filter(([v]) => v && v !== "—").map(([value, c]) => ({ value, label: value, n: c })).sort(byText);
    const setF = (i, vals) => { col(i).setFilterValue(vals.length ? vals : undefined); redo(); };
    const open = (i, anchor, back) => TU.menu(anchor, { title: heads[i], options: opts(i), selected: sel(i), back, onApply: (vals) => setF(i, vals) });
    const isAct = (i) => !heads[i] || /^actions?$/i.test(heads[i]);
    ths.forEach((th, i) => {
      if (isAct(i)) return;
      let b = th.querySelector("[data-tu-f]");
      if (!b) { th.insertAdjacentHTML("beforeend", TU.funnel(`data-tu-f="${i}"`, false, heads[i])); b = th.querySelector("[data-tu-f]"); }
      b.classList.toggle("on", sel(i).length > 0);
      b.onclick = (e) => { e.preventDefault(); e.stopPropagation(); open(i, b); };
      if (uniform && rows.length > 1 && !th.dataset.sort && !th.querySelector("button:not([data-tu-f]),a,input,select")) {
        if (!th.dataset.tuSort) { th.dataset.tuSort = "1"; b.insertAdjacentHTML("afterend", `<i class="ph ph-arrows-down-up tu-s"></i>`); }
        const d = col(i).getIsSorted(), ic = th.querySelector(".tu-s"), cls = `ph ph-${d === "asc" ? "caret-up" : d === "desc" ? "caret-down" : "arrows-down-up"} tu-s ${d ? "on" : ""}`;
        if (ic && ic.className !== cls) ic.className = cls;
        th.onclick = (e) => { if (e.target.closest("button")) return; S.state = { ...S.state, sorting: !d ? [{ id: String(i), desc: false }] : d === "asc" ? [{ id: String(i), desc: true }] : [] }; redo(); };
      }
    });
    const shownRows = T.getRowModel().rows.map((r) => r.original.tr), vis = new Set(shownRows);
    if (S.state.sorting.length && uniform) {   // only when out of order: moving rows wakes the observer
      const cur = rows.filter((tr) => vis.has(tr)); if (shownRows.some((tr, i) => tr !== cur[i])) shownRows.forEach((tr) => tr.parentNode.appendChild(tr));
    }
    rows.forEach((tr) => { tr.hidden = !vis.has(tr); });

    const off = (i) => S.state.columnVisibility[String(i)] === false;
    ths.forEach((th, i) => { th.classList.toggle("tu-hide", off(i)); rows.forEach((tr) => tr.cells[i].classList.toggle("tu-hide", off(i))); });
    table.querySelectorAll("colgroup").forEach((g) => { if (g.children.length === n) [...g.children].forEach((c, i) => c.classList.toggle("tu-hide", off(i))); });
    if (isAct(n - 1) && ths[n - 1].offsetWidth < 170 && rows.some((tr) => tr.cells[n - 1].querySelector("button,a,select"))) TU.pin(table);   // a wide one would cover the data

    // the filter bar: only where there is a list to narrow down
    const active = heads.map((_h, i) => i).filter((i) => sel(i).length), wrap = table.parentElement.matches(".overflow-x-auto,.overflow-auto") ? table.parentElement : table;
    let bar = wrap.previousElementSibling && wrap.previousElementSibling.matches(".tu-bar") ? wrap.previousElementSibling : null;
    const nHid = heads.filter((_h, i) => off(i)).length;
    if (!table.closest("#view") || table.hasAttribute("data-tu-nobar") || (rows.length < 2 && !active.length && !nHid)) { if (bar) bar.remove(); return; }
    const sig = JSON.stringify([key, S.state.columnFilters, nHid, rows.length, vis.size]);
    if (!bar) { bar = document.createElement("div"); bar.className = "tu-bar"; wrap.before(bar); }
    if (bar.dataset.sig !== sig) {
      bar.dataset.sig = sig;
      bar.innerHTML = active.map((i) => TU.pill({ attrs: `data-tu-p="${i}"`, removeAttrs: `data-tu-x="${i}"`, label: heads[i], icon: TU.icon(heads[i]), values: sel(i) })).join("") + TU.addBtn("data-tu-add") + (active.length ? TU.resetBtn("data-tu-r") : "")
        + `<span class="cnt tnum">${active.length ? `${fmt(vis.size)} of ` : ""}${plural(rows.length, "row")}</span>${TU.colsBtn("data-tu-cols", nHid)}`;
    }
    bar.querySelectorAll("[data-tu-x]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); setF(+b.dataset.tuX, []); });
    bar.querySelectorAll("[data-tu-p]").forEach((b) => b.onclick = () => open(+b.dataset.tuP, b));
    bar.querySelector("[data-tu-add]").onclick = (e) => { e.stopPropagation(); TU.addFilter(e.currentTarget, heads.map((h, i) => ({ label: h, icon: TU.icon(h), count: sel(i).length, i })).filter((f) => !isAct(f.i)).map((f) => ({ ...f, open: (a, back) => open(f.i, a, back) }))); };
    const saveVis = (m) => { S.state = { ...S.state, columnVisibility: m }; const all = hiddenAll(), hid = heads.filter((_h, i) => m[String(i)] === false); if (hid.length) all[key] = hid; else delete all[key]; try { localStorage.setItem(HKEY, JSON.stringify(all)); } catch (_e) { /* private mode */ } redo(); };
    bar.querySelector("[data-tu-cols]").onclick = (e) => { e.stopPropagation(); TU.columns(e.currentTarget, { items: heads.map((h, i) => ({ id: String(i), label: h, on: !off(i) })).filter((x) => !isAct(+x.id)), onToggle: (id, on) => saveVis({ ...S.state.columnVisibility, [id]: on }), onAll: () => saveVis({}) }); };
    const r = bar.querySelector("[data-tu-r]"); if (r) r.onclick = () => { S.state = { ...S.state, columnFilters: [] }; redo(); };
  }
  TU.install = (root = document) => root.querySelectorAll("table").forEach((t) => { if (t.dataset.nativeFilters !== "1" && t.tHead) setup(t); });

  // a pill is a span (it holds its own remove button): Enter and Space open it like a button
  document.addEventListener("keydown", (e) => { if ((e.key === "Enter" || e.key === " ") && e.target.matches && e.target.matches("span.tu-btn[role=button]")) { e.preventDefault(); e.target.click(); } });
})();
