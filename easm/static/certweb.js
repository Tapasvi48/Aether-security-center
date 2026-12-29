/* certweb.js — Inventory → Certificates and Inventory → Web exposure (loads after app.js and r7views.js).

   Certificates: GET /api/easm/certificates (paged, sorted, searched and filtered on the server, with a summary of the
   whole scope). The page answers three questions first: what expires soon, what is wrong, who issued it. Each answer is
   a filter for the list below. A certificate opens in a panel with its names, key, protocols and every place it is served.
   Web exposure: GET /api/easm/web/summary (what to look at first, technologies, servers, CDN / WAF, networks, missing
   headers, responses), each a filter for the list from GET /api/easm/web/exposure. */
(function () {
  "use strict";

  /* ------------------------------------------------------------------ shared bits */
  const BUCKETS = [
    ["expired", "Expired", "bg-crit", "text-crit"],
    ["d7", "Under 7 days", "bg-serious", "text-serious"],
    ["d30", "7–30 days", "bg-warn", "text-warn"],
    ["d90", "30–90 days", "bg-info", "text-info"],
    ["later", "90+ days", "bg-good", "text-good"],
    ["unknown", "No expiry date", "bg-borderStrong", "text-muted"],
  ];
  const pct = (n, t) => (t ? Math.round((n / t) * 1000) / 10 : 0);
  const ON = "aria-pressed:bg-accent/10 aria-pressed:border-accent/50";
  const panel = (title, sub, body, extra = "") => `<section class="card p-4 min-w-0 ${extra}"><div class="flex items-baseline justify-between gap-3 mb-2.5"><h3 class="text-[14px] font-semibold text-fg whitespace-nowrap">${title}</h3>${sub ? `<span class="text-[12px] text-muted truncate" title="${esc(sub)}">${esc(sub)}</span>` : ""}</div>${body}</section>`;
  const none = (t) => `<div class="text-[12.5px] text-muted leading-relaxed">${t}</div>`;
  const cutText = (t, w, cls = "") => `<span class="block truncate ${cls}" style="max-width:${w}px" title="${esc(t)}">${esc(t)}</span>`;
  /* one clickable line: icon, name, count, and a thin bar when `of` is given */
  const line = (o) => `<button type="button" ${o.attrs} aria-pressed="${!!o.on}" ${o.n ? "" : "disabled"} title="${esc(o.tip || o.label)}" style="width:calc(100% + 16px)" class="block text-left rounded-lg border border-transparent -mx-2 px-2 py-1 transition-colors enabled:hover:bg-surface2 ${ON}">
      <span class="flex items-center gap-2.5 min-w-0">${o.icon ? `<span class="shrink-0 size-6 grid place-items-center">${o.icon}</span>` : ""}
        <span class="min-w-0 flex-1"><span class="block truncate text-[13px] ${o.n ? "text-fg" : "text-muted"}">${esc(o.label)}</span>${o.sub ? `<span class="block truncate text-[11.5px] text-muted">${esc(o.sub)}</span>` : ""}</span>
        <span class="shrink-0 tnum text-[14px] font-semibold ${o.n ? o.tone || "text-fg" : "text-muted"}">${fmt(o.n)}</span></span>
      ${o.of ? `<span class="block mt-1.5 h-1.5 rounded-full bg-surface2 overflow-hidden"><span class="block h-full rounded-full ${o.color || "bg-accent"}" style="width:${Math.max(o.n ? 2 : 0, Math.min(100, pct(o.n, o.of)))}%"></span></span>` : ""}</button>`;

  /* ------------------------------------------------------------------ company and product marks
     Only marks shipped under /static/logos, matched on the product's own name: a name that merely contains another
     product's name (lighttpd / httpd, phpMyAdmin / PHP, Next.js / React) must not borrow its logo. Anything else gets a
     plain glyph for its kind. */
  const T = (f) => `tech/${f}.svg`;
  const MARKS = [
    [/^lighttpd|^mini_httpd|^thttpd|^micro_httpd|^openresty|^phpmyadmin|^next\.?js|^nuxt|^react native|^apache (traffic|solr|struts|activemq|airflow)/i, null],
    [/^apache tomcat|^tomcat|coyote/i, T("apachetomcat")], [/^apache kafka|^kafka/i, T("apachekafka")], [/^apache\b/i, T("apache")], [/^nginx/i, T("nginx")],
    [/^google cloud|^gcp\b/i, T("googlecloud")], [/^(google|gws\b|gts\b|gfe\b|w[re]\d$)/i, "ph:google-logo:#4285f4"],
    [/^(microsoft|iis\b|asp\.net|azure|sharepoint|exchange\b|outlook|windows)/i, "ph:windows-logo:#0078d4"], [/^(\.net|dotnet)/i, T("dotnet")],
    [/^(amazon|aws\b|awselb|cloudfront)/i, T("amazonwebservices")], [/^cloudflare/i, T("cloudflare")], [/^akamai/i, T("akamai")], [/^fastly/i, T("fastly")],
    [/^github/i, "github.png"], [/^(sectigo|comodo|usertrust)/i, "sectigo.png"], [/^(big-?ip|f5\b)/i, T("f5")], [/^(palo ?alto|globalprotect|pan-?os)/i, T("paloaltonetworks")],
    [/^(fortinet|fortigate|fortiweb|fortios)/i, T("fortinet")], [/^cisco/i, T("cisco")], [/^huawei/i, T("huawei")], [/^(mikrotik|routeros)/i, T("mikrotik")],
    [/^(vmware|esxi|vcenter|vsphere)/i, T("vmware")], [/^synology/i, T("synology")], [/^(ubiquiti|unifi)/i, T("ubiquiti")], [/^netgear/i, T("netgear")], [/^tp-?link/i, T("tplink")],
    [/^envoy/i, T("envoyproxy")], [/^traefik/i, T("traefikproxy")], [/^vue(\.?js)?\b/i, T("vuedotjs")], [/^node\.?js/i, T("nodedotjs")], [/^postgres/i, T("postgresql")],
    [/^(ruby on rails|rails)\b/i, T("rubyonrails")], [/^red ?hat/i, T("redhat")], [/^k8s\b/i, T("kubernetes")], [/^angular/i, T("angular")], [/^weblogic/i, T("oracle")], [/^elastic\b/i, T("elasticsearch")],
    ...["wordpress", "drupal", "joomla", "magento", "shopify", "wix", "squarespace", "php", "jquery", "bootstrap", "react", "express", "spring", "laravel", "django", "flask", "jenkins",
      "grafana", "kibana", "elasticsearch", "gitlab", "jira", "confluence", "atlassian", "docker", "kubernetes", "prometheus", "oracle", "mysql", "mongodb", "redis", "rabbitmq", "keycloak",
      "okta", "auth0", "nextcloud", "owncloud", "webmin", "cpanel", "plesk", "roundcube", "openssl", "vercel", "netlify", "heroku", "digitalocean", "hetzner", "ovh", "caddy", "ubuntu", "debian",
      "centos", "fedora", "freebsd", "openbsd"].map((n) => [new RegExp(`^${n}\\b`, "i"), T(n)]),
  ];
  const mark = (name, px, glyph = "stack") => {
    const hit = MARKS.find(([re]) => re.test(String(name || "").trim())), f = hit && hit[1];
    if (!f) return ph(glyph, "shrink-0 text-muted").replace("<i ", `<i style="font-size:${px}px" `);
    if (f.startsWith("ph:")) { const [, g, c] = f.split(":"); return ph(g, "shrink-0").replace("<i ", `<i style="font-size:${px + 2}px;color:${c}" `); }
    // near-black marks need a light plate on the dark theme
    const plate = /(amazonwebservices|django|express|flask|angular|apachekafka|confluence|mikrotik|netgear|owncloud|squarespace|vercel)\.svg$|^github/.test(f) ? "dark:bg-white dark:rounded-sm dark:p-px" : "";
    return `<img src="${easmUrl("/static/logos/" + f)}" alt="" class="${plate} shrink-0 object-contain inline-block" style="width:${px}px;height:${px}px">`;
  };
  /* a CA signs with short-named intermediates (R11, WR2); say whose they are */
  const caName = (i) => { const n = String(i || ""); return /^(R|E|YE|YR)\d{1,2}$/.test(n) ? `Let's Encrypt ${n}` : /^W[RE]\d$|^GTS /.test(n) ? `Google Trust Services ${n}` : n; };
  const caMark = (i, px) => mark(i, px, i === "Self-signed" ? "user" : "certificate");
  const setHash = (route, params) => {
    const qs = new URLSearchParams(Object.entries(params).filter(([, x]) => x !== "" && x != null && x !== false)).toString();
    history.replaceState(null, "", `#${route}${qs ? "?" + qs : ""}`);
  };

  /* ------------------------------------------------------------------ Certificates */
  const CERT_FLAGS = [["mismatch", "Wrong name"], ["self_signed", "Self-signed"], ["weak_any", "Weak encryption"], ["weak", "Old protocol"], ["wildcard", "Wildcard"], ["shared", "On several endpoints"]];
  const CERT_HEADS = ["Certificate", "Served on", "Issuer", "Expires", "Problems", "Grade", "Key", "Protocol", "Signature", "ASN", "First seen", "Last seen"];
  const CERT_EXTRA = ["Key", "Protocol", "Signature", "ASN", "First seen", "Last seen"];   // one click away under Columns
  const CERT_SORT = ["cn", "ip", "issuer", "days", "problem", "grade", "ksize", "proto", "sig", "asn", "first", "last"];   // by column
  const SOONEST = { i: 3, dir: 1 };
  const daysText = (d) => d == null ? "No date" : d < 0 ? `${plural(-d, "day")} ago` : d === 0 ? "Today" : `in ${plural(d, "day")}`;
  const daysTone = (d) => d == null ? "text-muted" : d < 0 ? "text-crit font-medium" : d < 7 ? "text-serious font-medium" : d < 30 ? "text-warn font-medium" : "text-muted";
  const certProblems = (c) => [
    c.days != null && c.days < 0 && ["Expired", "crit", `Expired on ${dform(c.expires)}. Browsers refuse it.`],
    c.days != null && c.days >= 0 && c.days < 30 && ["Expires soon", "warn", `Expires ${daysText(c.days).toLowerCase()}. Renew it before then.`],
    c.mismatch && ["Wrong name", "crit", c.asked_for ? `${c.asked_for} is served with this certificate, but is not one of its names.` : "The host name is not one of the names on this certificate."],
    c.self_signed && ["Self-signed", "warn", "Signed by itself, not by a certificate authority. Browsers warn about it."],
    (c.weak_why || []).length && ["Weak encryption", "warn", `${c.weak_why.join(", ")}.`],
  ].filter(Boolean);
  const PILL = { crit: "bg-crit/10 text-crit", warn: "bg-warn/10 text-warn" };
  const probPill = ([label, tone, why]) => `<span class="inline-flex rounded px-1.5 py-0.5 text-[11.5px] font-medium whitespace-nowrap ${PILL[tone]}" title="${esc(why)}">${esc(label)}</span>`;

  function certRow(c) {
    const ck = qreg("cert", c.key, c), P = certProblems(c), td = "px-2 py-2.5";
    const label = String(c.cn || "").replace(/^CN=/, "");
    return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40 cursor-pointer">
        <td class="pl-5 pr-2 py-2.5"><a href="#" data-qkind="cert" data-qrow="${esc(ck)}" class="r7link hover:underline block truncate font-medium" style="max-width:200px" title="${esc(label)}">${esc(label)}</a></td>
        <td class="${td}"><span class="block whitespace-nowrap">${ipLink(c.ip)}<span class="text-muted whitespace-nowrap">:${esc(c.port)}</span></span>${c.shared_n > 1 ? `<span class="block text-[11.5px] text-muted" title="The same certificate is served on ${fmt(c.shared_n)} endpoints">and ${fmt(c.shared_n - 1)} more</span>` : ""}</td>
        <td class="${td}"><span class="flex items-center gap-2 min-w-0">${caMark(c.issuer, 16)}${cutText(caName(c.issuer), 150, "text-fg2")}</span></td>
        <td class="${td} whitespace-nowrap" data-sv="${c.days == null ? 9e9 : c.days}"><span class="block text-fg2">${dform(c.expires)}</span><span class="block text-[11.5px] ${daysTone(c.days)}">${daysText(c.days)}</span></td>
        <td class="${td}" data-sv="${-P.length}"><span class="flex flex-wrap gap-1" style="max-width:210px">${P.map(probPill).join(" ") || `<span class="text-muted">None</span>`}</span></td>
        <td class="${td}" data-sv="${esc(c.grade || "Z")}">${c.grade ? gradePill(c.grade) : `<span class="text-muted">—</span>`}</td>
        <td class="${td} text-fg2 whitespace-nowrap">${esc(c.ksize)}</td>
        <td class="${td} text-fg2">${cutText((c.protocols || []).join(", ") || "—", 140)}</td>
        <td class="${td} text-fg2">${cutText(c.sig, 160)}</td>
        <td class="${td} text-fg2 whitespace-nowrap">${esc(c.asn || "—")}</td>
        <td class="${td} text-fg2 whitespace-nowrap" data-sv="${esc(c.first || "")}">${dform(c.first)}</td>
        <td class="${td} text-fg2 whitespace-nowrap" data-sv="${esc(c.last || "")}">${dform(c.last)}</td>
        <td class="relative ${td} text-right"><button data-qm-open class="btn btn-ghost size-7 grid place-items-center text-muted" aria-label="Workflows">${ph("dots-three-vertical", "text-[14px]")}</button>${wfMenu("CERTIFICATE", c.ip)}</td></tr>`;
  }

  /* the certificate panel: what is wrong, whose it is, how strong it is, and every endpoint that serves it */
  async function openCert(c) {
    const P = certProblems(c), cn = String(c.cn || "").replace(/^CN=/, ""), sans = c.sans || [];
    const sec = (t) => `<h3 class="mt-5 mb-1 text-[14px] font-semibold text-fg">${t}</h3>`;
    const row = (k, val) => `<div data-prop="${esc(k.toLowerCase())}" class="flex gap-3 py-2 border-b border-border/60 text-[13px]"><span class="w-[118px] shrink-0 text-muted">${k}</span><span class="min-w-0 flex-1 break-words text-fg">${val}</span></div>`;
    const place = (x) => `<a href="#" data-host="${esc(x.ip)}" class="flex items-center gap-2.5 rounded-lg border border-border px-3 py-2 text-[13px] hover:border-borderStrong hover:bg-surface2">${ph("hard-drives", "text-[15px] text-muted shrink-0")}<span class="min-w-0 flex-1"><span class="block font-mono text-fg">${esc(x.ip)}:${esc(x.port)}</span>${x.hostname ? `<span class="block truncate text-[12px] text-muted" title="${esc(x.hostname)}">${esc(x.hostname)}</span>` : ""}</span>${ph("caret-right", "text-[13px] text-muted shrink-0")}</a>`;
    const d = slideOver({ eyebrow: "Certificate", icon: "certificate", title: cn, body: `
      ${P.length ? `<div class="space-y-1.5">${P.map(([l, tone, why]) => `<div class="rounded-lg px-3 py-2 text-[13px] ${PILL[tone]}"><b class="font-semibold">${esc(l)}.</b> <span class="text-fg2">${esc(why)}</span></div>`).join("")}</div>` : ""}
      ${sec("Subject")}${row("Common name", esc(cn))}${c.org ? row("Organization", esc(c.org)) : ""}
      ${row(sans.length ? `Other names (${fmt(sans.length)})` : "Other names", sans.length ? `<span class="flex flex-wrap gap-1 max-h-[150px] overflow-y-auto">${sans.map((x) => `<span class="rounded border border-border bg-surface2 px-1.5 py-0.5 text-[12px] break-all">${esc(x)}</span>`).join("")}</span>` : `<span class="text-muted">None recorded</span>`)}
      ${sec("Issuer and validity")}${row("Issuer", `<span class="flex items-center gap-2">${caMark(c.issuer, 16)}<span class="min-w-0">${esc(caName(c.issuer))}</span></span>`)}
      ${row("Valid until", `${dform(c.expires)} <span class="${daysTone(c.days)}">${c.days == null ? "" : daysText(c.days)}</span>`)}${c.serial === "—" ? "" : row("Serial", `<span class="font-mono text-[12px] break-all">${esc(c.serial)}</span>`)}
      ${sec("Encryption")}${c.grade ? row("TLS grade", gradePill(c.grade)) : ""}${row("Key", esc(c.ksize))}${row("Signature", esc(c.sig))}
      ${row("Protocols", (c.protocols || []).map((x) => `<span class="${(c.weak_protocols || []).includes(x) ? "text-warn font-medium" : ""}">${esc(x)}</span>`).join(", ") || "—")}${c.cipher ? row("Cipher", `<span class="font-mono text-[12px]">${esc(c.cipher)}</span>`) : ""}
      ${sec("Served on")}<div data-cw-places class="space-y-1.5 mt-2">${place(c)}</div>
      <div class="mt-4 text-[12px] text-muted">First seen ${dform(c.first)}, last seen ${dform(c.last)}</div>` });
    if (!(c.shared_n > 1)) return;
    const box = d.panel.querySelector("[data-cw-places]");
    try {
      const all = await api(`/certificates?${new URLSearchParams({ serial: c.same, issuer: c.issuer, sort: "ip", size: 50 })}`);
      if (!box.isConnected) return;
      box.innerHTML = all.rows.map(place).join("") + (all.total > 1 ? `<a href="#certificates?serial=${encodeURIComponent(c.same)}" data-cw-list class="inline-block pt-1 text-[12.5px] text-accent font-medium hover:underline">Show all ${fmt(all.total)} in the list</a>` : "");
      const l = box.querySelector("[data-cw-list]"); if (l) l.addEventListener("click", d.close);
    } catch (e) { if (box.isConnected) box.insertAdjacentHTML("beforeend", none("The other endpoints could not be loaded.")); }
  }

  function certSummaryHtml(S, F) {
    const B = S.buckets || {}, tot = S.total || 0;
    const onB = (k) => F.bucket === k || (F.bucket === "soon" && (k === "d7" || k === "d30"));
    const bands = BUCKETS.filter((b) => b[0] !== "unknown" || B.unknown);
    const expiry = `<section class="card overflow-hidden"><div class="px-4 pt-3 flex items-baseline justify-between gap-3"><h3 class="text-[14px] font-semibold">When certificates expire</h3>${S.intercepted ? `<span class="text-[12px] text-muted truncate">${fmt(S.intercepted)} re-signed by a proxy left out</span>` : ""}</div>
        <div class="px-2 pt-1 pb-2 grid gap-1" style="grid-template-columns:repeat(${bands.length},minmax(0,1fr))">${bands.map(([k, label, bg, tx]) => { const n = B[k] || 0; return `<button type="button" data-cwb="${k}" aria-pressed="${onB(k)}" ${n ? "" : "disabled"} title="${esc(label)}: ${pct(n, tot)}% of certificates" class="text-left min-w-0 rounded-lg border border-transparent px-2 py-1.5 transition-colors enabled:hover:bg-surface2 ${ON}">
          <span class="block text-[26px] leading-none font-semibold tnum ${n ? (["later", "d90", "unknown"].includes(k) ? "text-fg" : tx) : "text-muted"}">${fmt(n)}</span><span class="block mt-1.5 text-[12.5px] text-fg2 truncate">${esc(label)}</span>
          <span class="block mt-2 h-1.5 rounded-full bg-surface2 overflow-hidden"><span class="block h-full rounded-full ${bg}" style="width:${n ? Math.max(3, pct(n, tot)) : 0}%"></span></span></button>`; }).join("")}</div></section>`;
    const flag = (k, icon, tone, label, sub, n) => line({ attrs: `data-cwf="${k}"`, on: F[k], icon: ph(icon, `text-[18px] ${n ? tone : "text-muted"}`), label, sub, n, tone });
    const problems = flag("mismatch", "identification-badge", "text-crit", "Wrong name", "Host is not on the certificate", S.mismatch || 0)
      + flag("weak_any", "lock-open", "text-warn", "Weak encryption", "Old protocol, key or signature", S.weak_any || 0)
      + flag("self_signed", "seal-warning", "text-warn", "Self-signed", "Browsers do not trust it", S.self_signed || 0)
      + flag("shared", "copy", "text-fg", "Shared", S.shared_certs ? `${plural(S.shared_certs, "certificate")} on several endpoints` : "", S.shared_endpoints || 0);
    const grades = Object.entries(S.grades || {});
    const gradeHtml = grades.some(([g]) => g !== "—") ? grades.map(([g, n]) => line({ attrs: `data-cwg="${esc(g)}"`, on: F.grade === g, icon: g === "—" ? ph("minus", "text-[15px] text-muted") : gradePill(g), label: g === "—" ? "No grade" : `Grade ${g}`, n })).join("") : none("No TLS grades yet. A full scan grades every HTTPS service.");
    const issuers = S.issuers || [];
    const issuerHtml = issuers.length ? issuers.slice(0, 5).map((i) => line({ attrs: `data-cwi="${esc(i.name)}"`, on: F.issuer === i.name, icon: caMark(i.name, 18), label: caName(i.name), n: i.n })).join("") : none("No issuers yet.");
    return `${expiry}<div class="grid grid-cols-1 lg:grid-cols-3 gap-3">${panel("What to check", "", problems)}${panel("Issued by", issuers.length > 5 ? `${fmt(issuers.length - 5)} more in the Issuer filter` : "", issuerHtml)}${panel("TLS grade", "", gradeHtml)}</div>`;
  }

  async function certificatesView(v) {
    const rq = state.routeQuery || {};
    const scope = rq.ips ? { ips: rq.ips, domain: rq.domain || "" } : null;
    const dscope = Object.fromEntries(["target", "asn", "country"].filter((k) => rq[k]).map((k) => [k, rq[k]]));   // from a Dashboards link
    state.qcertsFilter = scope;
    const F = state.certF = { bucket: rq.bucket || "", issuer: rq.issuer || "", grade: rq.grade || "", serial: rq.serial || "" };
    CERT_FLAGS.forEach(([k]) => { F[k] = rq[k] === "1"; });
    Object.keys(rq).forEach((k) => { if (k.startsWith("c_")) F[k] = rq[k]; });
    if (rq.q && state.qcerts) state.qcerts.q = rq.q;
    else if (rq.q) state.qcerts = { q: rq.q };
    const qs = state.qcerts = state.qcerts || {};
    if (!qs.cw) Object.assign(qs, { cw: true, colsSet: true, sort: { ...SOONEST }, hidden: Object.fromEntries(CERT_EXTRA.map((h) => [h, true])) });
    if (!qs.sort) qs.sort = { ...SOONEST };   // soonest expiry first
    v.innerHTML = `<div class="space-y-3 anim">
      ${scope ? `<div class="card px-4 py-2.5 flex items-center gap-2 text-[12.5px]"><span class="text-muted">Certificates on</span><span class="rounded-md bg-accent/12 text-accent px-2 py-0.5 font-medium">${esc(scope.domain || "selected addresses")}</span><span class="text-muted">· ${plural(scope.ips.split(",").length, "address", "addresses")}</span><a href="#certificates" class="ml-auto text-accent font-medium hover:underline">Show all certificates</a></div>` : ""}
      ${Object.keys(dscope).length ? `<div class="card px-4 py-2.5 flex items-center gap-2 text-[12.5px]"><span class="text-muted">Scoped to</span>${Object.entries(dscope).map(([k, x]) => `<span class="rounded-md bg-accent/12 text-accent px-2 py-0.5 font-medium">${esc(webFilterLabel(k, x))}</span>`).join("")}<a href="#certificates" class="ml-auto text-accent font-medium hover:underline">Show all certificates</a></div>` : ""}
      <div id="cw-sum" class="space-y-3"><div class="card h-[120px] animate-pulse bg-surface2/60"></div></div>
      <div id="cw-table"></div></div>`;
    const sumEl = $("#cw-sum", v), tableEl = $("#cw-table", v), filtEl = el(`<div class="w-full"></div>`);
    const mountBar = () => { const s = tableEl.querySelector("#q-bar"); if (s && filtEl.parentNode !== s) { s.className = "flex-1 min-w-[260px]"; s.replaceChildren(filtEl); } };
    let lastSummary = null;
    const syncHash = () => setHash("certificates", { ...(scope || {}), ...dscope, bucket: F.bucket, issuer: F.issuer, grade: F.grade, serial: F.serial,
      ...Object.fromEntries(Object.entries(F).filter(([k]) => k.startsWith("c_"))), ...Object.fromEntries(CERT_FLAGS.map(([k]) => [k, F[k] ? "1" : ""])) });
    const reload = () => { syncHash(); paint(); tableEl.querySelectorAll("[data-qfilter]").forEach((b) => { const h = b.closest("th").textContent.trim(); b.classList.toggle("on", !!F[colKey[h]]); }); const st = state.qcerts; if (st) st.page = 1; tableEl.querySelector("#q-ref")?.click(); };
    const toggle = (k, val) => { F[k] = F[k] === val ? (typeof val === "boolean" ? false : "") : val; reload(); };
    const clearCerts = () => { Object.assign(F, { bucket: "", issuer: "", grade: "", serial: "" }); Object.keys(F).forEach((k) => { if (k.startsWith("c_")) F[k] = ""; }); CERT_FLAGS.forEach(([k]) => { F[k] = false; }); reload(); };
    const CCOLS = [["cn", "Certificate", "certificate"], ["name", "Address", "monitor"], ["problem", "Problem", "warning"], ["ksize", "Key", "key"], ["proto", "Protocol", "plug"], ["sig", "Signature", "signature"], ["asn", "ASN", "tree-structure"], ["first", "First seen", "calendar-plus"], ["last", "Last seen", "calendar-blank"]];
    let certCols = {};
    const cOpts = () => { const S = lastSummary || {}, B = S.buckets || {}; return {
      defs: { ...Object.fromEntries(CCOLS.map(([k, label, icon]) => ["c_" + k, { label, icon, options: certCols[k] || [] }])), bucket: { label: "Expiry", icon: "calendar-blank", single: true, options: [...BUCKETS.map((b) => ({ value: b[0], label: b[1], n: B[b[0]] })), { value: "soon", label: "Within 30 days" }] },
        issuer: { label: "Issuer", icon: "certificate", single: true, options: (S.issuers || []).map((i) => ({ value: i.name, label: caName(i.name), n: i.n })) },
        grade: { label: "TLS grade", icon: "seal-check", single: true, options: Object.entries(S.grades || {}).map(([g, n]) => ({ value: g, label: g === "—" ? "No grade" : `Grade ${g}`, n })) }, serial: { label: "Certificate", icon: "copy", single: true, options: F.serial ? [{ value: F.serial, label: /^same-/.test(F.serial) ? "Same certificate" : `Serial ${F.serial}` }] : [] },
        ...Object.fromEntries(CERT_FLAGS.map(([k, l]) => [k, { label: l, icon: "shield-warning", toggle: "1" }])) },
      keys: ["bucket", "issuer", "grade", ...CCOLS.map(([k]) => "c_" + k), ...CERT_FLAGS.map(([k]) => k), ...(F.serial ? ["serial"] : [])], lead: ["bucket", "c_problem", "issuer"],
      get: (k) => (k.startsWith("c_") ? EX.list(F[k]) : F[k] ? [typeof F[k] === "boolean" ? "1" : F[k]] : []), set: (k, vals) => { F[k] = k.startsWith("c_") ? vals.join("|") : typeof F[k] === "boolean" ? !!vals.length : vals[0] || ""; reload(); }, clearAll: clearCerts }; };
    const paint = () => {
      if (!lastSummary) return;
      sumEl.innerHTML = certSummaryHtml(lastSummary, F);
      EX.facetBar(filtEl, cOpts());
      sumEl.querySelectorAll("[data-cwb]").forEach((b) => b.onclick = () => toggle("bucket", b.dataset.cwb));
      sumEl.querySelectorAll("[data-cwg]").forEach((b) => b.onclick = () => toggle("grade", b.dataset.cwg));
      sumEl.querySelectorAll("[data-cwi]").forEach((b) => b.onclick = () => toggle("issuer", b.dataset.cwi));
      sumEl.querySelectorAll("[data-cwf]").forEach((b) => b.onclick = () => toggle(b.dataset.cwf, true));
    };
    const certFetch = async (st) => {
      const q = new URLSearchParams({ page: st.page, size: st.size });
      if (st.q) q.set("q", st.q);
      if (scope) q.set("ips", scope.ips);
      Object.entries(dscope).forEach(([k, x]) => q.set(k, x));
      if (F.bucket) q.set("bucket", F.bucket === "soon" ? "d7|d30" : F.bucket);
      const iss = [F.issuer, (st.serverFilters || {}).issuer].filter(Boolean).join("|");
      if (iss) q.set("issuer", iss);
      if (F.grade) q.set("grade", F.grade);
      if (F.serial) q.set("serial", F.serial);
      CERT_FLAGS.forEach(([k]) => { if (F[k]) q.set(k, "1"); });
      Object.entries(F).forEach(([k, x]) => { if (k.startsWith("c_") && x) q.set(k, x); });
      q.set("cols", "all");
      const s = st.sort || SOONEST;
      q.set("sort", CERT_SORT[s.i] || "days"); q.set("dir", s.dir < 0 ? "desc" : "asc");
      const d = await api(`/certificates?${q.toString()}`);
      if (d.summary && v.isConnected) {
        const first = !lastSummary;
        lastSummary = d.summary;
        certCols = d.cols || {};
        mountBar();
        if (first) paint(); else EX.facetBar(filtEl, cOpts());
      }
      return d;
    };
    certFetch.ownBar = true;   // the bar above the table
    const colKey = { "Certificate": "c_cn", "Served on": "c_name", "Issuer": "issuer", "Expires": "bucket", "Problems": "c_problem", "Grade": "grade", "Key": "c_ksize", "Protocol": "c_proto", "Signature": "c_sig", "ASN": "c_asn", "First seen": "c_first", "Last seen": "c_last" };
    certFetch.afterRender = () => tableEl.querySelectorAll("#q-body [data-qkind=cert]").forEach((a) => {   // our panel, from the name or anywhere on the row
      const c = _qreg[a.dataset.qrow]; if (!c) return;
      a.onclick = (e) => { e.preventDefault(); e.stopPropagation(); openCert(c); };
      a.closest("tr").onclick = (e) => { if (!e.target.closest("a,button,input,[data-qmpop]")) openCert(c); };
    });
    certFetch.colOpen = Object.fromEntries(Object.entries(colKey).map(([h, k]) => [h, (a, back) => EX.openFacet(a, k, cOpts(), back)]));
    certFetch.colOn = (h) => !!F[colKey[h]];
    const title = scope && scope.domain ? `Certificates · ${scope.domain}` : "All Certificates";
    await qpage(tableEl, "qcerts", title, "CERTIFICATE",
      CERT_HEADS, "Certificate",
      certFetch, certRow,
      "No SSL certificates yet. A certificate is read from every HTTPS service a full scan reaches. Run a full scan on a seed that exposes port 443 or another TLS service to start.");
    if (!lastSummary && sumEl.isConnected) sumEl.innerHTML = "";
  }

  /* ------------------------------------------------------------------ Web exposure */
  const STATUS_TONE = { "2xx": "bg-good", "3xx": "bg-info", "4xx": "bg-warn", "5xx": "bg-crit", none: "bg-borderStrong" };
  const STATUS_LABEL = { "2xx": "Page served (2xx)", "3xx": "Redirect (3xx)", "4xx": "Refused or missing (4xx)", "5xx": "Server error (5xx)", none: "No answer code" };
  const WEB_KEYS = ["status", "header", "grade", "title", "tech", "server", "panel", "cleartext", "scheme", "cdn", "waf", "noedge", "q", "target", "asn", "country", "c_service", "c_last"];

  function webFilterLabel(k, val) {
    return ({ status: `Status ${val}`, header: `Missing ${val}`, grade: val === "none" ? "HTTPS without a grade" : `TLS grade ${val}`, title: `Title “${val}”`,
      tech: `Technology: ${val}`, server: `Server: ${val}`, panel: "Login / admin panels", cleartext: "Unencrypted pages", cdn: `CDN: ${val}`, waf: `WAF: ${val}`, noedge: "No CDN or WAF seen", scheme: val.toUpperCase(), q: `“${val}”`,
      target: `Seed ${String(val).split("|").map((x) => (window.__seedLabels || {})[x] || x).join(", ")}`, asn: `ASN ${String(val).replace(/\|/g, ", ")}`, country: `Country ${String(val).replace(/\|/g, ", ")}` })[k] || `${k}: ${val}`;
  }

  async function webExposureView(v) {
    const rq = state.routeQuery || {};
    const F = state.webxF = Object.fromEntries(WEB_KEYS.map((k) => [k, rq[k] || ""]));
    let page = 1;
    const S = await api("/web/summary");
    if (viewStale(v)) return;
    const tot = S.total || 0;
    const empty = !tot;
    const on = (k, val) => String(F[k]) === String(val);
    const wx = (k, val) => ({ attrs: `data-wx="${k}" data-val="${esc(val)}"`, on: on(k, val) });
    const big = (k, val, icon, tone, n, label, sub) => { const o = wx(k, val); return `<button type="button" ${o.attrs} aria-pressed="${o.on}" ${n ? "" : "disabled"} class="card text-left min-w-0 px-4 py-3.5 flex items-start gap-3 transition-colors enabled:hover:border-borderStrong ${ON}">
        <span class="shrink-0 mt-0.5 ${n ? tone : "text-muted"}">${ph(icon, "text-[24px]")}</span><span class="min-w-0 flex-1"><span class="block text-[26px] leading-none font-semibold tnum ${n ? "text-fg" : "text-muted"}">${fmt(n)}</span>
        <span class="block mt-1.5 text-[13px] font-medium text-fg truncate">${esc(label)}</span><span class="block text-[12px] text-muted truncate" title="${esc(sub)}">${esc(sub)}</span></span></button>`; };
    const gradeF = (S.tls_grades || []).filter((g) => g.grade === "F").reduce((a, g) => a + g.n, 0);
    const tiles = `<div class="grid grid-cols-2 lg:grid-cols-4 gap-3">
        ${big("panel", "1", "sign-in", "text-crit", S.panels || 0, "Login and admin pages", S.panels ? `On ${plural(S.panel_hosts || 0, "host")}` : "None found")}
        ${big("cleartext", "1", "lock-open", "text-serious", S.http_cleartext || 0, "Unencrypted pages", "Plain HTTP, no redirect")}
        ${big("grade", "F", "shield-warning", "text-crit", gradeF, "Broken encryption", "TLS grade F")}
        ${big("scheme", "https", "lock-simple", "text-good", S.https || 0, "Use HTTPS", `${Math.round(pct(S.https || 0, tot))}% of ${plural(tot, "web service")}`)}
      </div>`;
    const techs = S.top_tech || [], srv = S.top_servers || [], cdns = S.cdns || [], wafs = S.wafs || [], nets = S.networks || [], hdrs = S.missing_headers || [];
    const techHtml = techs.length ? `<div class="grid grid-cols-2 sm:grid-cols-3 gap-2">${techs.slice(0, 9).map((t) => { const o = wx("tech", t.name); return `<button type="button" ${o.attrs} aria-pressed="${o.on}" title="${esc(t.name)}" class="flex items-center gap-3 min-w-0 rounded-lg border border-border px-3 py-2.5 text-left transition-colors hover:border-borderStrong hover:bg-surface2 ${ON}">
        <span class="shrink-0 size-9 grid place-items-center rounded-lg bg-white border border-border/70">${mark(t.name, 22)}</span><span class="min-w-0"><span class="block truncate text-[13px] font-medium text-fg">${esc(t.name)}</span><span class="block text-[12px] text-muted tnum">${plural(t.n, "service")}</span></span></button>`; }).join("")}</div>
        <a href="#technologies" class="inline-block mt-3 text-[12.5px] text-accent font-medium hover:underline">All technologies</a>` : none("No technologies recognized yet. A full scan reads them from each web page.");
    const srvHtml = srv.length ? srv.slice(0, 6).map((t) => line({ ...wx("server", t.name), icon: mark(t.name, 20, "hard-drives"), label: t.name, n: t.n })).join("") : none("No web service names its server.");
    // scanners write one provider as "cloudflare" or "Cloudflare (Cloudflare Inc.)"
    const edgeName = (n) => { const x = String(n).replace(/\s*\([^)]*\)\s*$/, ""); return x === x.toLowerCase() ? x.charAt(0).toUpperCase() + x.slice(1) : x; };
    const edge = (k, list, glyph, sub) => list.slice(0, 2).map((t) => line({ ...wx(k, t.name), icon: mark(t.name, 20, glyph), label: edgeName(t.name), sub, n: t.n })).join("");
    const edgeHtml = edge("cdn", cdns, "cloud", "CDN") + edge("waf", wafs, "shield-check", "WAF")
      + line({ ...wx("noedge", "1"), icon: ph("shield-slash", "text-[18px] text-muted"), label: "None seen", n: S.no_edge || 0 });
    const netHtml = nets.length ? nets.slice(0, 6).map((t) => line({ ...wx("asn", t.asn), icon: mark(t.name, 20, "buildings"), label: t.name, tip: `${t.name} (${t.asn})`, n: t.n })).join("") : none("No network owners known yet.");
    const hdrHtml = hdrs.length ? hdrs.map((h) => line({ ...wx("header", h.key), label: h.header, n: h.n, of: h.of || tot, color: "bg-warn", tip: `${h.header}: missing on ${fmt(h.n)} of ${fmt(h.of || tot)} pages checked` })).join("") : none("No missing security headers recorded.");
    const classes = Object.entries(S.status_classes || {}).sort((a, b) => a[0].localeCompare(b[0]));
    const statusHtml = classes.length ? classes.map(([k, n]) => line({ ...wx("status", k), label: STATUS_LABEL[k] || k, n, of: tot, color: STATUS_TONE[k] || "bg-borderStrong" })).join("") : none("No answers recorded yet.");
    v.innerHTML = `<div class="space-y-3 anim">
      ${empty ? `<div class="card p-10 text-center text-[13px] text-muted">No web services yet. A full scan reads every web page it reaches: title, server, technologies, headers and encryption. <a href="#dashboard" class="text-accent font-medium hover:underline">Run a scan</a></div>` : `${tiles}
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-3">
        ${panel("Technologies", "Most used first", techHtml, "lg:col-span-2")}
        ${panel("Web servers", "", srvHtml)}
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        ${panel("CDN and WAF", "", edgeHtml)}
        ${panel("Hosted by", "", netHtml)}
        ${panel("Missing headers", "", hdrHtml)}
        ${panel("How they answer", "", statusHtml)}
      </div>`}
      <section class="card overflow-hidden ${empty ? "hidden" : ""}" id="wx-list"></section></div>`;
    const listEl = $("#wx-list", v);
    const syncHash = () => setHash("webexposure", F);
    const wOpts = (d) => { const nm = (l, f) => (l || []).map(f); return {
      defs: { status: { label: "Status", icon: "circle-half", single: true, options: [...classes.map(([k, n]) => ({ value: k, label: STATUS_LABEL[k] || k, n })), ...nm((S.status_codes || []).filter((c) => c.status != null), (c) => ({ value: c.status, n: c.n }))] },
        tech: { label: "Technology", icon: "stack", single: true, options: nm(S.top_tech, (t) => ({ value: t.name, n: t.n })) }, server: { label: "Server", icon: "hard-drives", single: true, options: nm(S.top_servers, (t) => ({ value: t.name, n: t.n })) },
        grade: { label: "TLS grade", icon: "seal-check", single: true, options: [...nm(S.tls_grades, (g) => ({ value: g.grade, label: `Grade ${g.grade}`, n: g.n })), ...(S.https_ungraded ? [{ value: "none", label: "No grade", n: S.https_ungraded }] : [])] },
        header: { label: "Missing header", icon: "shield-slash", single: true, options: nm(S.missing_headers, (h) => ({ value: h.key, label: h.header, n: h.n })) }, title: { label: "Page title", icon: "text-t", single: true, options: nm(S.top_titles, (t) => ({ value: t.title, n: t.n })) },
        scheme: { label: "Protocol", icon: "lock-simple", single: true, options: [{ value: "https", label: "HTTPS", n: S.https }, { value: "http", label: "HTTP" }] },
        c_service: { label: "Address", icon: "monitor", options: (d.cols || {}).service || [] }, c_last: { label: "Last seen", icon: "calendar-blank", options: (d.cols || {}).last || [] },
        cdn: { label: "CDN", icon: "cloud", single: true, options: nm(S.cdns, (t) => ({ value: t.name, n: t.n })) }, waf: { label: "WAF", icon: "shield-check", single: true, options: nm(S.wafs, (t) => ({ value: t.name, n: t.n })) }, noedge: { label: "No CDN or WAF seen", icon: "shield-slash", toggle: "1" },
        panel: { label: "Login or admin page", icon: "sign-in", toggle: "1" }, cleartext: { label: "Unencrypted page", icon: "lock-open", toggle: "1" } },
      keys: ["status", "tech", "server", "grade", "header", "title", "c_service", "c_last", "scheme", "cdn", "waf", "noedge", "panel", "cleartext"], lead: ["status", "tech", "server"],
      get: (k) => (k.startsWith("c_") ? EX.list(F[k]) : F[k] ? [F[k]] : []), set: (k, vals) => { F[k] = k.startsWith("c_") ? vals.join("|") : vals[0] || ""; apply(); }, total: d.total, totalAll: tot, noun: "web services",
      extraChips: ["target", "asn", "country"].filter((k) => F[k]).map((k) => ({ label: webFilterLabel(k, F[k]), clear: () => { F[k] = ""; apply(); } })),
      clearAll: () => { WEB_KEYS.forEach((k) => { F[k] = ""; }); apply(); } }; };
    const loadList = async () => {
      const q = new URLSearchParams({ page, size: 25, cols: "all" });
      WEB_KEYS.forEach((k) => { if (F[k]) q.set(k, F[k]); });
      listEl.innerHTML = `<div class="px-5 py-10 text-center text-muted text-[13px] animate-pulse">Loading…</div>`;
      let d;
      try { d = await api(`/web/exposure?${q}`); } catch (e) { if (listEl.isConnected) listEl.innerHTML = `<div class="px-5 py-8 text-center text-crit text-[13px]">${esc(e.message)}</div>`; return; }
      if (!listEl.isConnected) return;
      const active = WEB_KEYS.filter((k) => F[k]);
      const pages = Math.max(1, Math.ceil(d.total / d.size)), from = d.total ? (d.page - 1) * d.size + 1 : 0, to = Math.min(d.total, d.page * d.size);
      const webLink = F.title ? `#web?q=${encodeURIComponent(F.title)}` : F.tech ? `#web?q=${encodeURIComponent(F.tech)}` : F.server ? `#web?q=${encodeURIComponent(F.server)}` : "#web";
      listEl.innerHTML = `<div class="px-5 py-3.5 border-b border-border flex flex-wrap items-center gap-2">
          <h3 class="text-[14px] font-semibold mr-1">${active.length ? "Matching web services" : "All web services"}</h3>
          <div class="ml-auto flex items-center gap-2"><div class="relative">${ph("magnifying-glass", "text-[14px] text-muted absolute left-2.5 top-1/2 -translate-y-1/2")}<input id="wx-q" value="${esc(F.q)}" placeholder="Search address, title, server…" class="h-8 w-[220px] rounded-[14px] border border-border bg-surface pl-8 pr-3 text-[12.5px] outline-none focus:border-borderStrong"/></div>
          <a href="${webLink}" class="btn btn-ghost h-8 px-3 text-[12.5px] inline-flex items-center gap-1.5">${ph("arrow-square-out", "text-[13px]")}Web apps</a></div></div>
        <div id="wx-filters" class="px-5 py-2.5 border-b border-border"></div>
        <div class="overflow-x-auto"><table data-native-filters="1" class="text-[13px] w-full min-w-[920px]" style="table-layout:fixed"><colgroup><col style="width:18%"><col style="width:21%"><col style="width:15%"><col style="width:18%"><col style="width:7%"><col style="width:10%"><col style="width:11%"></colgroup><thead><tr class="border-b border-border text-left text-[12px] text-fg2">
          <th class="pl-5 pr-2 py-2.5 whitespace-nowrap">Service${TU.funnel(`data-wxf="c_service"`, !!F.c_service, "Service")}</th><th class="px-2 py-2.5 whitespace-nowrap">Page${TU.funnel(`data-wxf="status"`, !!F.status, "Page")}</th><th class="px-2 py-2.5 whitespace-nowrap">Server${TU.funnel(`data-wxf="server"`, !!F.server, "Server")}</th><th class="px-2 py-2.5 whitespace-nowrap">Technologies${TU.funnel(`data-wxf="tech"`, !!F.tech, "Technologies")}</th><th class="px-2 py-2.5 whitespace-nowrap">TLS${TU.funnel(`data-wxf="grade"`, !!F.grade, "TLS")}</th><th class="px-2 py-2.5 whitespace-nowrap">Headers${TU.funnel(`data-wxf="header"`, !!F.header, "Missing headers")}</th><th class="pl-2 pr-5 py-2.5 whitespace-nowrap">Last seen${TU.funnel(`data-wxf="c_last"`, !!F.c_last, "Last seen")}</th></tr></thead>
          <tbody>${(d.rows || []).map((r) => { const tech = (r.tech || []).map(String), miss = (r.missing_headers || []).map(String); return `<tr class="border-b border-border/50 last:border-0 hover:bg-surface2/40">
            <td class="pl-5 pr-2 py-2.5"><span class="block truncate">${ipLink(r.ip)}<span class="text-muted">:${esc(r.port)}</span></span><span class="block truncate text-[11.5px] text-muted" title="${esc(r.hostname || "")}">${esc(String(r.scheme || "").toUpperCase())}${r.hostname ? ` · ${esc(r.hostname)}` : ""}</span></td>
            <td class="px-2 py-2.5"><span class="block truncate text-fg" title="${esc(r.title || "")}">${r.title ? esc(r.title) : `<span class="text-muted">No title</span>`}</span><span class="block truncate text-[11.5px]"><span class="tnum ${r.status >= 500 ? "text-crit" : r.status >= 400 ? "text-warn" : r.status >= 300 ? "text-info" : r.status ? "text-good" : "text-muted"}">${esc(r.status == null ? "No answer code" : r.status)}</span>${r.panel ? `<span class="text-crit font-medium"> · Login or admin</span>` : ""}</span></td>
            <td class="px-2 py-2.5">${r.server ? `<span class="flex items-center gap-2 min-w-0" title="${esc(r.server)}">${mark(r.server, 16, "hard-drives")}<span class="truncate text-fg2">${esc(r.server)}</span></span>` : `<span class="text-muted">—</span>`}</td>
            <td class="px-2 py-2.5">${tech.length ? `<span class="flex items-center gap-2 min-w-0" title="${esc(tech.join(", "))}">${mark(tech[0], 16)}<span class="truncate text-fg2">${esc(tech[0])}</span>${tech.slice(1, 4).map((t) => mark(t, 16)).join("")}${tech.length > 4 ? `<span class="shrink-0 text-[11.5px] text-muted">+${tech.length - 4}</span>` : ""}</span>` : `<span class="text-muted">—</span>`}</td>
            <td class="px-2 py-2.5">${r.tls_grade ? gradePill(String(r.tls_grade).toUpperCase()) : `<span class="text-muted">—</span>`}</td>
            <td class="px-2 py-2.5 whitespace-nowrap">${miss.length ? `<span class="text-warn" title="Missing: ${esc(miss.join(", "))}">${fmt(miss.length)} missing</span>` : `<span class="text-muted">—</span>`}</td>
            <td class="pl-2 pr-5 py-2.5 text-fg2 whitespace-nowrap">${dform(r.last_seen)}</td></tr>`; }).join("") || `<tr><td colspan="7" class="px-5 py-10 text-center text-muted">No web service matches these filters.</td></tr>`}</tbody></table></div>
        <div class="px-5 py-3 border-t border-border flex items-center justify-between gap-3 text-[12.5px] text-muted"><span class="tnum">${fmt(from)}–${fmt(to)} of ${fmt(d.total)}</span>
          <span class="flex items-center gap-2"><button data-wxpg="-1" ${d.page <= 1 ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Previous</button><span class="tnum">Page ${d.page} of ${pages}</span><button data-wxpg="1" ${d.page >= pages ? "disabled" : ""} class="btn btn-ghost h-8 px-3 disabled:opacity-40">Next</button></span></div>`;
      EX.facetBar($("#wx-filters", listEl), wOpts(d));
      listEl.querySelectorAll("[data-wxf]").forEach((b) => b.onclick = (e) => { e.stopPropagation(); EX.openFacet(b, b.dataset.wxf, wOpts(d)); });
      listEl.querySelectorAll("[data-wxpg]").forEach((b) => b.onclick = () => { page = Math.min(pages, Math.max(1, page + +b.dataset.wxpg)); loadList(); });
      let tm; const qi = $("#wx-q", listEl);
      qi.oninput = () => { clearTimeout(tm); tm = setTimeout(() => { F.q = qi.value.trim(); page = 1; syncHash(); loadList().then(() => { const n = $("#wx-q", listEl); if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } }); }, 280); };
    };
    // a filter change repaints the panels' selection and reloads the list only (the summary does not change)
    const apply = () => { page = 1; syncHash(); paintSel(); loadList(); };
    const paintSel = () => {
      v.querySelectorAll("[data-wx]").forEach((b) => b.setAttribute("aria-pressed", on(b.dataset.wx, b.dataset.val)));
    };
    v.querySelectorAll("[data-wx]").forEach((b) => b.onclick = () => { const k = b.dataset.wx, val = b.dataset.val; F[k] = on(k, val) ? "" : val; apply(); if (k !== "q") listEl.scrollIntoView({ behavior: "smooth", block: "start" }); });
    if (!empty) await loadList();
  }

  /* ------------------------------------------------------------------ register */
  VIEWS.certificates = certificatesView;
  VIEWS.webexposure = webExposureView;
  if (!NAV.some((n) => n[0] === "webexposure")) {
    const at = NAV.findIndex((n) => n[0] === "certificates");
    NAV.splice(at < 0 ? NAV.length : at + 1, 0,
      ["webexposure", "Web exposure", "Inventory", "browsers", "What your web services run, who hosts them and what to fix first."]);
  }
  // app.js may already have painted one of these routes with the old view (or "Page not found"): paint it again
  try { if (["certificates", "webexposure"].includes(state.route) && document.getElementById("view")) render(); } catch (e) { /* first paint only */ }
})();
