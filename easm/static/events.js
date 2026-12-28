/* events.js — the Events page (loads after app.js, table-ui.js and explorer.js).

   One list. Above it, the numbers that also filter it: what our scan confirmed, what databases only report and what nobody
   has checked yet (never added up), then severity, events per day and type. Every number comes from GET /api/easm/events
   and equals the length of the list it opens. The drawer behind a row is openEvent (app.js). */
(function () {
  "use strict";
  const SEVS = [["critical", "Critical", "bg-crit", "text-crit"], ["high", "High", "bg-serious", "text-serious"], ["medium", "Medium", "bg-warn", "text-warn"],
    ["low", "Low", "bg-info", "text-info"], ["info", "Info", "bg-borderStrong", "text-fg2"]];
  const EVID = [["active", "Confirmed", "Seen by our own scans", "check-circle", "text-good"], ["passive", "Passive", "Reported by databases only", "binoculars", "text-info"],
    ["unverified", "Not checked yet", "No scan has tested it", "circle-dashed", "text-muted"]];
  // the stored type names say "New ...", which is wrong for what a first scan finds
  const TYPES = { "Network Vulnerability": ["Vulnerability", "bug"], "New Asset": ["Sub-domain", "globe-hemisphere-west"], "New Exposure": ["Port", "plugs-connected"], "New Technology": ["Technology", "stack"],
    "Service Change": ["Service", "plug"], "Host Unreachable": ["Host offline", "cloud-slash"], "Host Reachability": ["Host online", "broadcast"], "Subdomain Takeover": ["Takeover", "link-break"],
    Certificate: ["Certificate", "certificate"], "Attribution Change": ["Ownership", "git-fork"], "Configuration Change": ["Page change", "git-diff"] };
  const typeOf = (t) => TYPES[t] || [t || "Change", "git-diff"];
  const DEFS = {
    severity: { label: "Severity", icon: "warning", fmt: (e) => String(e.value).replace(/^./, (c) => c.toUpperCase()), tone: (e) => (SEVS.find((s) => s[0] === e.value) || SEVS[4])[3] },
    event: { label: "Event", icon: "bug", find: async (q) => (await api(`/events?${EX.qs({ q, size: 1 })}`)).facets.event },
    type: { label: "Type", icon: "tag", fmt: (e) => typeOf(e.value)[0] },
    asset: { label: "Asset", icon: "monitor", find: async (q) => (await api(`/events?${EX.qs({ q, size: 1 })}`)).facets.asset },
    port: { label: "Port", icon: "plugs-connected", fmt: (e) => (e.value === "none" ? "No port" : String(e.value)) },
    asn: { label: "ASN", icon: "tree-structure", fmt: (e) => (e.value === "none" ? "No ASN" : e.value) },
    source: { label: "Found by", icon: "binoculars", fmt: (e) => (e.value === "none" ? "Not recorded" : engMeta(e.value)[0]) },
    days: { label: "Seen", icon: "calendar-blank", single: true },
  };
  const KEYS = Object.keys(DEFS), LEAD = ["severity", "type", "asset"];
  const COLS = [["severity", "Severity", 118], ["event", "Event", 0], ["type", "Type", 122], ["asset", "Asset", 180], ["port", "Port", 74], ["source", "Found by", 122], ["at", "Seen", 84, "days"], ["status", "Status", 98, ""]];
  const dayText = (d, o) => new Date(d + "T12:00:00").toLocaleDateString(undefined, o || { day: "numeric", month: "short" });

  /* the headline and the smaller line under it, in plain words */
  function words(r) {
    const k = String(r.kind || "").toLowerCase().replace(/-/g, "_"), cve = eventCve(r), about = eventLine(r);
    if (k.includes("vuln") || k.includes("confirm")) {
      const did = k.includes("fixed") ? "Fixed" : k.includes("reopen") ? "Came back" : "";
      return [cve || about || "Vulnerability", [did, cve ? about : ""].filter(Boolean).join(" · ")];
    }
    if (k === "new_port" || k === "port_open") return [`Port ${r.port} ${r.first_scan ? "found open" : "opened"}`, r.first_scan ? "Found by the first scan" : ""];
    if (k.includes("subdomain") && !k.includes("takeover")) return ["Sub-domain found", ""];
    if (k === "new_host") return ["Host found", about];
    if (k === "new_tech") return ["Technology found", about.replace(/^new technology on port \d+:\s*/i, "")];
    if (k === "web_page_changed") return ["Page content changed", about.replace(/^page content changed since the last scan:\s*/i, "")];
    const head = eventTitle(r);
    return [head, about && about !== head ? about : ""];
  }
  const splunk = (r) => {
    if (r.src !== "alert") return "";
    const all = deliveryRows(r.delivery), s = all.find((x) => x.short === "Splunk"), t = { good: ["Splunk sent", "text-good"], crit: ["Splunk failed", "text-crit"] }[s.tone] || [s.status === "Switched off" ? "Splunk off" : "Splunk not set", "text-muted"];
    return `<span class="block mt-0.5 text-[11.5px] ${t[1]}" title="${esc(all.map((x) => `${x.short}: ${x.status}`).join(" · "))}">${t[0]}</span>`;
  };
  const cut = (t, cls) => `<span class="block truncate ${cls || ""}" title="${esc(t)}">${esc(t)}</span>`;
  const cells = {
    severity: (r) => badge(r.severity),
    event: (r) => { const [a, b] = words(r); return `${cut(a, "text-[13.5px] font-semibold text-fg")}${b ? cut(b, "text-[12px] text-muted mt-0.5") : ""}${r.remark ? cut(`Note: ${r.remark}`, "text-[12px] text-fg2 mt-0.5") : ""}`; },
    type: (r) => { const [l, i] = typeOf(r.event_type); return `<span class="inline-flex items-center gap-1.5 text-fg2">${ph(i, "text-[15px] text-muted")}${esc(l)}</span>`; },
    asset: (r) => !r.ip ? `<span class="text-muted">—</span>` : /subdomain/.test(r.kind) ? cut(r.ip, "text-fg") : `<a href="#" data-host="${esc(r.ip)}" title="${esc(r.ip)}" class="block truncate font-mono text-[12.5px] text-fg hover:text-accent">${esc(r.ip)}</a>${r.hostname ? cut(r.hostname, "text-[12px] text-muted mt-0.5") : ""}`,
    port: (r) => (r.port ? `<span class="font-mono text-[12.5px] text-fg2">${r.port}</span>` : `<span class="text-muted">—</span>`),
    source: (r) => { const n = [...new Set((r.engines || []).map((t) => engMeta(engKey(String(t)))[0]))]; return n.length ? `<span title="${esc(n.join(", "))}" class="flex gap-1 text-fg2"><span class="truncate">${esc(n[0])}</span>${n.length > 1 ? `<span class="shrink-0 text-muted">+${n.length - 1}</span>` : ""}</span>` : `<span class="text-muted">—</span>`; },
    at: (r) => `<span class="text-fg2 whitespace-nowrap" title="${esc(tsDate(r.at).toLocaleString())}">${rel(r.at)}</span>`,
    status: (r) => `<span class="inline-flex items-center gap-1.5 ${r.status === "closed" ? "text-muted" : "text-fg"}"><span class="size-1.5 rounded-full ${r.status === "closed" ? "bg-borderStrong" : "bg-accent"}"></span>${r.status === "closed" ? "Closed" : "Open"}</span>${splunk(r)}`,
  };

  async function eventsView(v) {
    const rq = state.routeQuery || {}, prev = state.f_events || {};
    const S = state.f_events = { evidence: ["passive", "unverified", "all"].includes(rq.evidence) ? rq.evidence : "active", status: ["closed", "all"].includes(rq.status) ? rq.status : "open",
      q: rq.q || "", day: rq.day || "", sort: rq.sort || "", dir: rq.dir === "asc" ? "asc" : "desc", page: Math.max(1, +rq.page || 1), size: [25, 50, 100].includes(prev.size) ? prev.size : 25,
      f: Object.fromEntries(KEYS.map((k) => [k, EX.list(rq[k] || (k === "asset" && rq.ip))])) };
    v.innerHTML = `<div class="space-y-3 anim">
      <div id="ev-kinds" class="grid grid-cols-1 sm:grid-cols-3 gap-3" role="group" aria-label="How the events are known"></div>
      <div class="grid grid-cols-1 lg:grid-cols-5 gap-3">
        <section class="card p-4 min-w-0 lg:col-span-3"><h3 class="text-[14px] font-semibold text-fg mb-3">Severity</h3><div id="ev-sevs" class="grid grid-cols-3 sm:grid-cols-5 gap-2"></div><div id="ev-mix" class="mt-3 flex h-2 gap-px rounded-full overflow-hidden bg-surface2"></div><div id="ev-types" class="mt-2.5 -mx-1.5 -mb-1.5 flex flex-wrap items-center gap-1" role="group" aria-label="Type"></div></section>
        <section class="card p-4 min-w-0 lg:col-span-2"><div class="flex items-baseline justify-between gap-3 mb-2"><h3 class="text-[14px] font-semibold text-fg">Per day</h3><span id="ev-dayn" class="text-[12px] text-muted"></span></div><div id="ev-days"></div></section></div>
      <section class="card overflow-hidden">
        <div class="px-4 py-3 space-y-3 border-b border-border">
          <div class="flex flex-wrap items-center gap-2">
            <div id="ev-status" class="inline-flex h-8 rounded-lg border border-border bg-surface2/60 p-0.5" role="group" aria-label="Status"></div>
            <div class="relative flex-1 min-w-[200px] max-w-[420px]">${ph("magnifying-glass", "text-[15px] text-muted absolute left-3 top-1/2 -translate-y-1/2")}<input id="ev-q" data-ex-search type="search" value="${esc(S.q)}" placeholder="Search CVE, address, port, text" aria-label="Search events" autocomplete="off" class="h-8 w-full rounded-lg border border-border bg-surface pl-9 pr-9 text-[13px] outline-none placeholder:text-muted focus:border-borderStrong transition-colors"/>${EX.searchHint}</div></div>
          <div id="ev-facets"></div></div>
        <div class="overflow-x-auto"><table data-native-filters="1" class="w-full text-[13px]" style="table-layout:fixed;min-width:1060px"><thead id="ev-head"></thead><tbody id="ev-body"></tbody></table></div>
        <div id="ev-pager" class="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-t border-border text-[12.5px] text-muted"></div></section></div>`;

    let D = null, seq = 0, push = false;
    const params = () => ({ q: S.q, ...S.f, day: S.day, sort: S.sort, dir: S.sort ? S.dir : "" });
    const go = (fn) => () => { fn(); S.page = 1; push = true; load(); };
    const click = (root, sel, fn) => root.querySelectorAll(sel).forEach((b) => { b.onclick = go(() => fn(b)); });
    const flip = (k, x) => { S.f[k] = S.f[k].includes(x) ? S.f[k].filter((y) => y !== x) : [...S.f[k], x]; };
    const facetOpts = () => ({ defs: DEFS, keys: KEYS, lead: LEAD, facets: D.facets, get: (k) => S.f[k], total: D.total, noun: D.total === 1 ? "event" : "events",
      extraChips: S.day ? [{ label: dayText(S.day), clear: go(() => { S.day = ""; }) }] : [],
      set: (k, x) => go(() => { S.f[k] = x; })(), any: !!(S.q || S.day || KEYS.some((k) => S.f[k].length)),
      clearAll: go(() => { KEYS.forEach((k) => { S.f[k] = []; }); S.q = S.day = ""; $("#ev-q", v).value = ""; }) });

    const top = () => {
      const kinds = $("#ev-kinds", v), sevs = $("#ev-sevs", v), sum = SEVS.reduce((a, s) => a + D.counts[s[0]], 0);
      kinds.innerHTML = EVID.map(([k, l, sub, icon, tone]) => { const on = S.evidence === k, n = D.evidence[k];
        return `<button type="button" data-k="${k}" aria-pressed="${on}" class="card text-left px-4 py-3 min-w-0 flex items-center gap-3.5 transition-colors hover:border-borderStrong ${on ? "ring-2 ring-accent/40 border-accent/50" : ""}">
          <span class="text-[30px] leading-none font-semibold tnum ${n ? "text-fg" : "text-muted"}">${fmt(n)}</span>
          <span class="min-w-0"><span class="flex items-center gap-1.5 text-[13.5px] font-semibold text-fg whitespace-nowrap">${ph(icon, `text-[16px] ${tone}`)}${l}</span><span class="block truncate text-[12px] text-muted mt-0.5" title="${sub}">${sub}</span></span></button>`; }).join("");
      click(kinds, "[data-k]", (b) => { S.evidence = S.evidence === b.dataset.k ? "all" : b.dataset.k; });   // once more: all of them together
      sevs.innerHTML = SEVS.map(([k, l, bg, tone]) => { const n = D.counts[k], on = S.f.severity.includes(k);
        return `<button type="button" data-k="${k}" aria-pressed="${on}" ${n || on ? "" : "disabled"} class="min-w-0 text-left rounded-lg border px-2.5 py-2 transition-colors ${on ? "border-accent/50 bg-accent/10" : `border-border ${n ? "hover:bg-surface2" : ""}`}">
          <span class="block text-[24px] leading-none font-semibold tnum ${n ? tone : "text-muted"}">${fmt(n)}</span><span class="mt-1.5 flex items-center gap-1.5 text-[12px] text-fg2"><span class="size-2 rounded-full shrink-0 ${bg}"></span>${l}</span></button>`; }).join("");
      click(sevs, "[data-k]", (b) => flip("severity", b.dataset.k));
      $("#ev-mix", v).innerHTML = SEVS.filter((s) => D.counts[s[0]]).map(([k, l, bg]) => `<span class="${bg}" style="flex:${D.counts[k]} 0 3px" title="${l}: ${fmt(D.counts[k])} of ${fmt(sum)}"></span>`).join("");

      const { days, series } = D.daily, totals = days.map((_d, i) => SEVS.reduce((a, s) => a + series[s[0]][i], 0)), max = Math.max(1, ...totals);
      $("#ev-dayn", v).textContent = `Last ${days.length} days`;
      $("#ev-days", v).innerHTML = `<div class="flex items-end gap-1 h-[88px]">${days.map((d, i) => { const n = totals[i], tip = `${dayText(d)}: ${plural(n, "event")}`;
        return `<button type="button" data-d="${d}" aria-pressed="${S.day === d}" aria-label="${tip}" title="${tip}" ${n ? "" : "disabled"} class="group flex-1 min-w-0 h-full flex flex-col justify-end ${S.day && S.day !== d ? "opacity-40" : ""}">
          ${n ? `<span class="text-[11px] leading-none mb-1 text-center tnum text-fg2">${n >= 10000 ? `${Math.round(n / 1000)}k` : fmt(n)}</span><span class="flex flex-col-reverse gap-px rounded-sm overflow-hidden group-hover:opacity-80" style="height:${Math.max(4, Math.round((n / max) * 68))}px">${[...SEVS].reverse().filter((s) => series[s[0]][i]).map((s) => `<span class="${s[2]}" style="flex:${series[s[0]][i]} 0 0"></span>`).join("")}</span>` : `<span class="h-[3px] rounded-sm bg-surface2"></span>`}</button>`; }).join("")}</div>
        <div class="flex justify-between text-[11.5px] text-muted mt-1.5"><span>${dayText(days[0])}</span><span>Today</span></div>`;
      click($("#ev-days", v), "[data-d]", (b) => { S.day = S.day === b.dataset.d ? "" : b.dataset.d; });

      const seg = $("#ev-status", v);
      seg.innerHTML = [["open", "Open", D.status.open], ["closed", "Closed", D.status.closed], ["all", "All", D.status.open + D.status.closed]].map(([k, l, n]) => { const on = S.status === k;
        return `<button type="button" data-k="${k}" aria-pressed="${on}" class="px-2.5 rounded-md text-[12.5px] whitespace-nowrap ${on ? "bg-surface text-fg font-semibold shadow-sm" : "text-fg2 hover:text-fg"}">${l} <span class="tnum ${on ? "text-accent" : "text-muted"}">${fmt(n)}</span></button>`; }).join("");
      click(seg, "[data-k]", (b) => { S.status = b.dataset.k; });
      const types = $("#ev-types", v);
      types.innerHTML = D.facets.type.slice(0, 5).map((t) => { const on = S.f.type.includes(t.value), [l, icon] = typeOf(t.value);
        return `<button type="button" data-k="${esc(t.value)}" aria-pressed="${on}" class="h-7 px-1.5 inline-flex items-center gap-1.5 rounded-lg border text-[12.5px] transition-colors ${on ? "border-accent/50 bg-accent/10 text-fg" : "border-transparent text-fg2 hover:bg-surface2"}">${ph(icon, "text-[15px] text-muted")}${esc(l)}<b class="tnum font-semibold text-fg">${fmt(t.n)}</b></button>`; }).join("");
      click(types, "[data-k]", (b) => flip("type", b.dataset.k));
      EX.facetBar($("#ev-facets", v), facetOpts());
    };

    const table = () => {
      const head = $("#ev-head", v), body = $("#ev-body", v), cur = S.sort || "severity";
      head.innerHTML = `<tr class="border-b border-border text-left text-fg2">${COLS.map(([k, l, w, flt], i) => { const f = flt == null ? k : flt, on = cur === k;
        return `<th ${w ? `style="width:${w}px"` : ""} class="${i ? "px-2" : "pl-5 pr-2"} py-2.5 whitespace-nowrap" ${on ? `aria-sort="${S.dir === "asc" ? "ascending" : "descending"}"` : ""}><span class="inline-flex items-center gap-1"><button type="button" data-sort="${k}" class="inline-flex items-center gap-1 hover:text-fg" title="Sort by ${l.toLowerCase()}">${l}${on ? `<span class="text-accent">${ph(S.dir === "asc" ? "caret-up" : "caret-down", "text-[12px]")}</span>` : ""}</button>${k === "status" ? TU.funnel("data-st", S.status === "closed", l) : TU.funnel(`data-flt="${f}"`, S.f[f].length > 0, l)}</span></th>`; }).join("")}<th style="width:80px"></th></tr>`;
      click(head, "[data-sort]", (b) => { const k = b.dataset.sort; if (cur === k) S.dir = S.dir === "asc" ? "desc" : "asc"; else S.dir = ["severity", "at"].includes(k) ? "desc" : "asc"; S.sort = k; });
      head.querySelectorAll("[data-flt]").forEach((b) => { b.onclick = (e) => { e.stopPropagation(); EX.openFacet(b, b.dataset.flt, facetOpts()); }; });
      head.querySelector("[data-st]").onclick = (e) => { e.stopPropagation(); TU.menu(e.currentTarget, { title: "Status", single: true, selected: S.status === "all" ? [] : [S.status],
        options: [{ value: "open", label: "Open", n: D.status.open }, { value: "closed", label: "Closed", n: D.status.closed }], onApply: (x) => go(() => { S.status = x[0] || "all"; })() }); };
      const narrowed = facetOpts().any, else_ = EVID.filter(([k]) => k !== S.evidence && D.evidence[k]);
      const none = narrowed ? "No events match these filters." : S.status === "closed" ? "No closed events here." : `No events here.${S.evidence !== "all" && else_.length ? ` ${else_.map(([k, l]) => `${l}: ${fmt(D.evidence[k])}`).join(", ")}.` : " They appear after a scan finds a change."}`;
      body.innerHTML = D.rows.map((r) => `<tr data-id="${esc(r.id)}" class="group border-b border-border/50 last:border-0 cursor-pointer align-top ${r.status === "closed" ? "opacity-70" : ""}">${COLS.map(([k], i) => `<td class="${i ? "px-2" : "pl-5 pr-2"} text-fg2">${cells[k](r)}</td>`).join("")}
        <td class="pr-3 text-right"><button type="button" ${r.status === "closed" ? "data-ev-reopen" : "data-ev-close"} class="btn btn-ghost h-7 px-2.5 text-[12px]">${r.status === "closed" ? "Reopen" : "Close"}</button></td></tr>`).join("") || emptyRow(COLS.length + 1, none);
      body.querySelectorAll("tr[data-id]").forEach((tr) => { const id = tr.dataset.id;
        tr.onclick = async (e) => { if (e.target.closest("[data-host]")) return;
          if (e.target.closest("[data-ev-reopen]")) { try { await api(`/events/${id}/state`, { method: "POST", body: { state: "open" } }); toast("Event reopened"); load(); } catch (x) { toast(x.message, true); } return; }
          openEvent(id, e.target.closest("[data-ev-close]") ? "triage" : undefined); }; });
      TU.pin(head.parentElement);
      const pages = Math.max(1, Math.ceil(D.total / S.size)), from = D.total ? (D.page - 1) * S.size + 1 : 0, pager = $("#ev-pager", v);
      pager.innerHTML = `<span class="tnum">${fmt(from)}–${fmt(Math.min(D.total, D.page * S.size))} of ${fmt(D.total)}</span><div class="flex items-center gap-2"><label class="inline-flex items-center gap-1.5 mr-2">Rows<select id="ev-size" class="h-8 rounded-md border border-border bg-surface px-1.5 text-[12px]">${[25, 50, 100].map((n) => `<option ${n === S.size ? "selected" : ""}>${n}</option>`).join("")}</select></label>
        <button data-p="-1" ${D.page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum px-1">Page ${fmt(D.page)} of ${fmt(pages)}</span><button data-p="1" ${D.page >= pages ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></div>`;
      pager.querySelectorAll("[data-p]").forEach((b) => { b.onclick = () => { S.page = D.page + +b.dataset.p; push = true; load(); }; });
      $("#ev-size", v).onchange = (e) => { S.size = +e.target.value; S.page = 1; load(); };
    };

    const load = async () => {
      const my = ++seq; let d;
      try { d = await api(`/events?${EX.qs({ ...params(), evidence: S.evidence === "all" ? "" : S.evidence, status: S.status === "all" ? "" : S.status, tz: -new Date().getTimezoneOffset() || "", page: S.page, size: S.size })}`); }
      catch (e) { if (my === seq && !viewStale(v)) $("#ev-body", v).innerHTML = emptyRow(COLS.length + 1, `Could not load the events: ${e.message}`); return; }
      if (my !== seq || viewStale(v)) return;
      D = d; S.page = d.page;
      EX.setUrl("events", { evidence: S.evidence === "active" ? "" : S.evidence, status: S.status === "open" ? "" : S.status, ...params(), page: S.page > 1 ? S.page : "" }, push); push = false;
      top(); table();
    };
    state.evRefresh = () => { if (location.hash.startsWith("#events")) load(); };
    let tm; $("#ev-q", v).oninput = (e) => { clearTimeout(tm); tm = setTimeout(() => { S.q = e.target.value.trim(); S.page = 1; load(); }, 250); };
    await load();
  }
  VIEWS.events = eventsView;
})();
