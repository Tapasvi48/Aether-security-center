/* recon.js — Inventory → Recon intelligence (loads after app.js / r7views.js / integrations.js).
   Shows what BBOT found that has no inventory page of its own (code repositories, cloud storage, sister domains, apps)
   and the people it found. Backend: GET /recon/events (easm/server.py) over the bbot_events table written by
   easm/bbot_engine.py. `state` in that answer says why the page is empty; Identities uses the same texts (RECON). */
(function () {
  const KIND = {
    CODE_REPOSITORY: ["Code repository", "git-branch", "code"], STORAGE_BUCKET: ["Cloud storage", "cloud", "cloud"],
    AZURE_TENANT: ["Microsoft tenant", "buildings", "sister"], SISTER_DOMAIN: ["Sister domain", "globe-simple", "sister"],
    EMAIL_ADDRESS: ["E-mail address", "envelope-simple", "people"], SOCIAL: ["Social profile", "users-three", "people"],
    MOBILE_APP: ["Mobile app", "device-mobile", "apps"], ORG_STUB: ["Organisation name", "identification-badge", "other"],
    WAF: ["WAF", "shield", "other"], FILESYSTEM: ["Downloaded file", "file", "other"], GEOLOCATION: ["Location", "map-pin", "other"],
  };
  const GROUPS = [["code", "Code repositories", "git-branch"], ["cloud", "Cloud storage", "cloud"], ["sister", "Sister domains", "globe-simple"],
    ["people", "People and e-mail", "users-three"], ["apps", "Apps", "device-mobile"], ["other", "Other", "dots-three-circle"]];
  const kind = (t) => KIND[t] || [String(t || "").replace(/_/g, " ").toLowerCase().replace(/^\w/, (c) => c.toUpperCase()), "dot-outline", "other"];
  const isUrl = (s) => /^https?:\/\/[^\s"'<>]+$/i.test(String(s || ""));
  const clock = (iso) => { const d = tsDate(iso); if (!iso || isNaN(d)) return ""; const t = d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }); return d.toDateString() === new Date().toDateString() ? t : `${dshort(iso)} ${t}`; };
  const mins = (s) => (s % 60 ? `${s} s` : `${s / 60} min`);
  const results = (n) => plural(n || 0, "result");

  /* the stored value is either plain text or JSON (BBOT's event data); show the part a person reads first */
  function shown(r) {
    const raw = r.data == null ? "" : String(r.data);
    const o = raw.startsWith("{") ? jparse(raw, null) : null;
    if (!o) return raw;
    if (r.type === "AZURE_TENANT") {
      // one row answers "which Microsoft tenant does this organisation live in" — the fields an analyst reads are
      // the tenant name and id, not the branding URLs BBOT also carries
      const bits = [((o["tenant-names"] || [])[0]) ? `tenant “${o["tenant-names"][0]}”` : "",
        o["tenant-id"] ? `id ${String(o["tenant-id"]).slice(0, 8)}…` : "", o["account-type"], o["cloud-type"], o["tenant-region"]];
      const t = bits.filter(Boolean).join(" · ");
      return t || raw;
    }
    return o.url || o.host || o.description || o.technology || o.name || o.tenant || o.profile_name || o.email || raw;
  }
  function valueCell(r) {
    const v = String(shown(r));
    const raw = r.data == null ? "" : String(r.data);
    const body = isUrl(v) ? `<a href="${esc(v)}" target="_blank" rel="noopener noreferrer" class="text-accent hover:underline">${esc(v.replace(/^https?:\/\//i, "").replace(/\/$/, ""))}</a>` : esc(v);
    // a shortened value must still be readable in full: the hover carries the whole event payload
    const title = (raw.startsWith("{") && v !== raw) ? `${v} — ${raw}` : v;
    return `<span class="block max-w-[340px] truncate" title="${esc(title)}">${body}</span>`;
  }
  const cut = (s, w, cls = "") => (s ? `<span class="block truncate ${cls}" style="max-width:${w}px" title="${esc(s)}">${esc(s)}</span>` : `<span class="text-muted">—</span>`);

  /* ------------------------------------------------ why a page is empty: the server's `state`, in plain words */
  const POL = (st) => `#policies${(st.profile || {}).key ? `?profile=${encodeURIComponent(st.profile.key)}` : ""}`;
  /* [title, text, [button, href]] for one state. `what` is what the page lists ("results" / "e-mail addresses"). */
  function reason(st, what) {
    const live = st.run, last = st.last_run || {}, prof = (st.profile || {}).name;
    const seedBtn = ["Add a domain seed", "#attacksurface?tab=seeds"], scanBtn = ["Start a scan", "#dashboard"];
    switch (st.code) {
      case "running": return ["BBOT is searching now", `It started on ${live.seed} at ${clock(live.started_at)} and may take up to ${mins(live.limit_s)}. ${what[0].toUpperCase() + what.slice(1)} appear here as they are found.`, ["Watch the scan", "#dashboard"]];
      case "no_seed": return ["No seeds yet", `Add the organisation's domain and scan it. ${what[0].toUpperCase() + what.slice(1)} are listed here.`, seedBtn];
      case "only_ip": return ["Only IP address seeds", "BBOT searches public sources by domain name, so an IP address gives it nothing to look for. Add the organisation's domain as a seed.", seedBtn];
      case "off": return ["BBOT is off", `${prof ? `The “${prof}” scan profile does not run BBOT, the tool that finds these. Switch it on there, save` : "The on-demand scan does not run BBOT, the tool that finds these. Switch BBOT on in a profile, save it and pick that profile under On-demand"}, then scan ${st.domain || "a domain seed"} again.`, ["Open Scan Policies", POL(st)]];
      case "remote": return ["Scans run on another machine", "BBOT results are listed for scans this console runs itself. A remote scanner sends back hosts, domains, findings and e-mail addresses, not BBOT's other results.", ["Open Scanners", "#scanners"]];
      case "not_installed": return ["BBOT is not installed", "BBOT is on in the scan profile, but this scanner does not have it. Use the Aether image, which includes it. A BBOT installed by hand is not used: it still has the parts that call outside servers.", null];
      case "failed": return ["BBOT failed in the last scan", `${last.note || "It stopped with an error."} (${last.seed}, ${clock(last.started_at)})`, ["Open Scan Policies", POL(st)]];
      case "not_run": return st.scan
        ? ["A scan is running", `Running since ${clock(st.scan.started_at)}. ${what[0].toUpperCase() + what.slice(1)} appear here as they are found.`, ["Watch the scan", "#dashboard"]]
        : ["Not searched yet", `BBOT is on, but has not finished a run on ${st.domain || "a domain seed"} yet. Scan it to fill this page.`, scanBtn];
      case "nothing": case "found": return ["Nothing found", `BBOT searched ${last.seed} (${clock(last.finished_at || last.started_at)}) and found no ${what}${last.status === "limit" ? ` before its ${mins(last.limit_s)} limit` : ""}.`, last.status === "limit" ? ["Raise the limit", POL(st)] : scanBtn];
      default: return ["Nothing here yet", `No ${what} are stored.`, scanBtn];
    }
  }
  const card = ([title, text, btn], ico, extra = "") => `<div data-reason class="card p-10 text-center anim max-w-xl mx-auto mt-6">
      <span class="grid place-items-center size-12 rounded-2xl bg-surface2 border border-border text-muted mx-auto mb-4">${ph(ico, "text-[24px]")}</span>
      <div class="text-[16px] font-semibold">${esc(title)}</div>
      <p class="text-[13px] text-fg2 mt-2 leading-relaxed">${esc(text)}</p>${extra ? `<p class="text-[13px] text-muted mt-2 leading-relaxed">${esc(extra)}</p>` : ""}
      ${btn ? `<a href="${esc(btn[1])}" class="btn btn-accent h-9 px-4 inline-flex items-center mt-5">${esc(btn[0])}</a>` : ""}</div>`;
  /* one line above a filled list: still searching, or cut at the limit */
  function strip(st) {
    const l = st.last_run || {}, r = st.run;
    const t = r ? [`circle-notch`, `BBOT is searching ${r.seed} since ${clock(r.started_at)}: ${results(r.found)} so far. New ones appear here as they are found.`]
      : st.scan ? ["circle-notch", `A scan is running since ${clock(st.scan.started_at)}. New results appear here as they are found.`]
      : l.status === "limit" ? ["clock", `BBOT reached its ${mins(l.limit_s)} limit on ${l.seed} and kept ${results(l.found)}. A longer limit can find more.`]
      : st.code === "off" ? ["info", "BBOT is off in the scan profile, so the next scan does not refresh its results."] : null;
    if (!t) return "";
    const link = !r && !st.scan ? `<a href="${esc(POL(st))}" class="text-accent font-medium hover:underline shrink-0">Scan Policies</a>` : "";
    return `<div class="card px-4 py-2.5 mb-3 flex items-center gap-2 text-[12.5px] text-fg2">${ph(t[0], `text-[15px] text-muted shrink-0${t[0] === "circle-notch" ? " spin" : ""}`)}<span class="min-w-0 truncate" title="${esc(t[1])}">${esc(t[1])}</span>${link}</div>`;
  }
  /* while a scan runs, ask again every 15 s and hand the new answer to `take`; ends with the page or the scan */
  function follow(v, path, st, take) {
    const mark = v.firstElementChild;   // gone once another page has been drawn into the same #view
    const gone = () => !mark || !mark.isConnected || viewStale(v);
    if (!st || (!st.run && !st.scan) || gone()) return;
    setTimeout(async () => {
      if (gone()) return;
      const d = document.hidden ? null : await api(path).catch(() => null);
      if (gone()) return;
      if (d) take(d);
      follow(v, path, d ? d.state || {} : st, take);
    }, 15000);
  }
  /* reload a qpage table in place, unless the reader is busy in it (typing, ticking rows, on a later page) */
  function reload(host, key) {
    const busy = host.contains(document.activeElement) && document.activeElement.matches("input,select") || host.querySelector("#q-body input:checked") || (state[key] || {}).page > 1 || document.querySelector(".tu-pop");
    if (!busy) host.querySelector("#q-ref")?.click();
  }
  window.RECON = { reason, card, strip, follow, reload };

  const HEADS = ["What was found", "Kind", "Host", "Seed", "Found by", "How", "First seen", "Last seen"];
  const PATH = "/recon/events?size=10000";
  async function reconView(v) {
    let d;
    try { d = await api(PATH); } catch (e) { if (!viewStale(v)) v.innerHTML = `<div class="card p-6 text-crit text-[13px]">${esc(e.message)}</div>`; return; }
    if (viewStale(v)) return;
    const elsewhere = () => (d.covered_elsewhere ? `BBOT's other ${results(d.covered_elsewhere)} (host names, addresses, web and findings) are on the Domains, Network Services and Vulnerabilities pages.` : "");
    if (!(d.rows || []).length) {
      v.innerHTML = card(reason(d.state || {}, "results"), "robot", elsewhere());
      follow(v, PATH, d.state, (n) => { if (n.rows.length || (n.state || {}).code !== (d.state || {}).code) render(); });
      return;
    }
    if (typeof QP_EXTRA !== "undefined") QP_EXTRA.qrecon = ["How", "First seen"];
    v.innerHTML = `<div data-rstrip></div><div data-rtiles class="grid grid-cols-3 lg:grid-cols-6 gap-3 mb-3"></div><div data-rlist></div>`;
    const list = v.querySelector("[data-rlist]");
    const st = () => state.qrecon || {};
    const inGroup = (g) => [...new Set(d.rows.filter((r) => kind(r.type)[2] === g).map((r) => kind(r.type)[0]))];
    const picked = () => (st().colFilters || {})[1] || [];
    const isOn = (g) => { const k = inGroup(g); return k.length > 0 && k.length === picked().length && k.every((x) => picked().includes(x)); };
    const tiles = () => {
      v.querySelector("[data-rstrip]").innerHTML = strip(d.state || {});
      const n = {}; d.rows.forEach((r) => { const g = kind(r.type)[2]; n[g] = (n[g] || 0) + 1; });
      const host = v.querySelector("[data-rtiles]");
      host.innerHTML = GROUPS.map(([g, label, ico]) => `<button type="button" data-rg="${g}" aria-pressed="${isOn(g)}" ${n[g] ? "" : "disabled"} class="card px-3.5 py-3 text-left min-w-0 ${n[g] ? "hover:border-borderStrong" : "opacity-60"} ${isOn(g) ? "border-accent" : ""}" title="${n[g] ? `Show only: ${label}` : `No ${label.toLowerCase()} found`}">
        <span class="flex items-center gap-1.5 text-[12px] text-muted min-w-0">${ph(ico, "text-[14px] shrink-0")}<span class="truncate">${label}</span></span><span class="block text-[20px] font-semibold tnum mt-0.5">${fmt(n[g] || 0)}</span></button>`).join("");
      host.querySelectorAll("[data-rg]").forEach((b) => b.onclick = async () => { const on = isOn(b.dataset.rg); const f = Object.assign({}, st().colFilters); if (on) delete f[1]; else f[1] = inGroup(b.dataset.rg); state.qrecon = Object.assign({}, st(), { colFilters: f, page: 1 }); await table(); });
    };
    const rows = () => ({ all: d.rows.map((r) => Object.assign(r, { _s: [shown(r), kind(r.type)[0], r.host, r.seed, r.module].join(" ") })) });
    rows.client = true;
    rows.afterRender = () => tiles();   // a filter set in the table shows on the tiles too
    const table = () => qpage(list, "qrecon", "Recon intelligence", "RECON", HEADS, "What was found", rows, (r) => {
      const [label, ico] = kind(r.type), active = /active/.test(String(r.evidence || ""));
      return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
        <td class="pl-5 pr-2 py-3">${valueCell(r)}</td>
        <td class="px-2 py-3" data-fv="${esc(label)}"><span class="inline-flex items-center gap-1.5 whitespace-nowrap">${ph(ico, "text-[14px] text-muted")}${esc(label)}</span></td>
        <td class="px-2 py-3 text-fg2">${cut(r.host, 180)}</td>
        <td class="px-2 py-3 text-fg2">${cut(r.seed, 150)}</td>
        <td class="px-2 py-3 text-fg2">${cut(r.module, 120)}</td>
        <td class="px-2 py-3 text-fg2 whitespace-nowrap" title="${active ? "The target was contacted" : "Found in public sources; the target was not contacted"}">${active ? "Active" : "Passive"}</td>
        <td class="px-2 py-3 text-fg2 whitespace-nowrap">${dshort(r.first_seen)}</td>
        <td class="px-2 py-3 text-fg2 whitespace-nowrap">${dshort(r.last_seen)}</td><td></td></tr>`;
    }, "Nothing matches these filters.");
    tiles();
    await table();
    follow(v, PATH, d.state, (n) => { const more = n.total !== d.total; d = n; tiles(); if (more) reload(list, "qrecon"); });
  }

  Object.assign(VIEWS, { recon: reconView });   // the sidebar entry lives in app.js NAV, beside Attribution Review
})();
