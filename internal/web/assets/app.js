/* Lockshift dashboard. No dependencies. The page is only ever built from DOM nodes and text,
   never from markup strings, because everything shown comes from scanned repositories. */
(function () {
  "use strict";

  const TEXT = window.LOCKSHIFT_TEXT;
  const VIEWS = ["overview", "map", "plan", "step", "vendors", "evidence", "knowledge", "settings"];
  const PAGE = 50;

  const state = {
    lang: "en", theme: "light", view: "overview", csrf: "", session: null, plan: null,
    stepId: null, patchTab: "forward", shakeSide: "after", shakeClient: "",
    showOptional: false, evType: "", kbQuery: "", kbCat: "glossary", picked: -1, seq: 0,
    filter: emptyFilter(), mapAll: false
  };

  function emptyFilter() {
    return { q: "", system: "", folder: "", group: "", status: "", classical: "", unknown: "", offset: 0 };
  }

  /* ───────────── words ───────────── */

  function fill(str, vars) {
    return str.replace(/\{(\w+)\}/g, (m, k) => (vars && vars[k] !== undefined ? String(vars[k]) : m));
  }
  function t(key, vars) {
    const s = TEXT[state.lang].ui[key] || TEXT.en.ui[key];
    return s === undefined ? key : fill(s, vars);
  }
  function word(section, key) {
    const s = TEXT[state.lang][section];
    return s && s[key] !== undefined ? s[key] : String(key === undefined || key === null ? "" : key);
  }
  function known(section, key) { return TEXT[state.lang][section][key] !== undefined; }
  function plural(n, one, many, vars) { return n === 1 ? t(one, vars) : t(many, Object.assign({ n: num(n) }, vars)); }
  function num(n) { return new Intl.NumberFormat(state.lang).format(n || 0); }
  function parseDate(s) { const d = new Date(/T/.test(s) ? s : s + "T00:00:00Z"); return isNaN(d) ? null : d; }
  function date(s, opts) {
    const d = s && parseDate(s);
    if (!d) return s || "";
    return new Intl.DateTimeFormat(state.lang, Object.assign({ day: "numeric", month: "short", year: "numeric", timeZone: /T/.test(s) ? undefined : "UTC" }, opts)).format(d);
  }
  function daysUntil(s, from) { return Math.round((parseDate(s) - parseDate(from)) / 86400000); }
  function span(years) {
    const y = Math.abs(years);
    if (y >= 0.96) {
      const r = Math.round(y * 10) / 10;
      return r === 1 ? t("yearsOne", { n: 1 }) : t("years", { n: num(r) });
    }
    const m = Math.round(y * 12);
    return m >= 1 ? t("months", { n: m }) : t("lessThanMonth");
  }
  function systemName(id) {
    const names = (state.plan && state.plan.system_names) || {};
    return names[id] || (id === "default" ? t("sysDefault") : id);
  }
  function systemsCount() { return new Set((state.plan ? state.plan.steps : []).map(s => s.system)).size; }

  function stepParts(st) {
    const system = st.system || String(st.title || "").split(":")[0];
    const recipe = st.recipe || "";
    let phase = "";
    let title;
    for (const sfx of ["schema-widen", "ca-swap", "verify", "sign"]) {
      if (st.id && st.id.endsWith("-" + sfx)) phase = sfx;
    }
    if (TEXT.en.recipeSpecial[phase]) {
      title = word("recipeSpecial", phase);
      return { title, name: title, system, phase: "" };
    }
    if (known("recipe", recipe)) {
      const pair = word("recipe", recipe);
      if (/-tls-/.test(recipe) && (phase === "sign" || phase === "verify")) {
        return { title: t(phase === "sign" ? "titleSign" : "titleVerify", { name: pair[0] }), name: pair[0], system, phase: "" };
      }
      return { title: pair[1], name: pair[0], system, phase: phase ? word("phase", phase) : "" };
    }
    title = String(st.title || st.id || "");
    if (system && title.startsWith(system + ": ")) title = title.slice(system.length + 2);
    return { title, name: title, system, phase: "" };
  }
  function subjectName(id) {
    const st = state.plan && state.plan.steps.find(s => s.id === id);
    if (st) return stepParts(st).title;
    return id === "workspace" ? t("navSettings") : id;
  }
  function placeOf(a) {
    if (a.file) return a.file + (a.line ? ":" + a.line : "");
    return a.host || a.symbol || a.canonical || a.id;
  }

  /* ───────────── building nodes ───────────── */

  function add(node, children) {
    for (const c of children) {
      if (c === undefined || c === null || c === false) continue;
      if (Array.isArray(c)) add(node, c);
      else node.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
    }
    return node;
  }
  function attrs(node, a) {
    for (const [k, v] of Object.entries(a || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "text") node.textContent = String(v);
      else if (k === "vars") for (const [p, x] of Object.entries(v)) node.style.setProperty("--" + p, x);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
      else node.setAttribute(k, v === true ? "" : String(v));
    }
    return node;
  }
  function el(tag, a, ...children) { return add(attrs(document.createElement(tag), a), children); }
  function svg(tag, a, ...children) { return add(attrs(document.createElementNS("http://www.w3.org/2000/svg", tag), a), children); }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }
  function byId(id) { return document.getElementById(id); }
  function safeHref(raw) {
    try {
      const u = new URL(String(raw || "").trim());
      return u.protocol === "https:" && u.hostname ? u.toString() : "";
    } catch (_e) { return ""; }
  }
  function sourceLink(url, label) {
    const href = safeHref(url);
    return href ? el("a", { href, target: "_blank", rel: "noopener noreferrer", text: label || t("source") }) : null;
  }
  function store(k, v) {
    try { if (v === undefined) return window.localStorage.getItem(k) || ""; window.localStorage.setItem(k, v); } catch (_e) { /* private mode */ }
    return "";
  }
  function calm() { return window.matchMedia("(prefers-reduced-motion: reduce)").matches; }

  function tag(kind, text) { return el("span", { class: "tag t-" + kind, text }); }
  function classicalTag(v) { return tag({ ok: "ok", warned: "warned", weak: "warned", broken: "broken" }[v] || "info", word("classical", v)); }
  function quantumTag(v) { return tag({ pqc: "hybrid", ok: "ok", broken: "classical", weakened: "warned", unknown: "unknown" }[v] || "info", word("quantum", v)); }

  function command(cmd) {
    const btn = el("button", { type: "button", "aria-label": t("copyCommand") + ": " + cmd, text: t("copy") });
    btn.addEventListener("click", async () => {
      if (!await copyText(cmd)) return;
      btn.textContent = t("copied");
      btn.classList.add("ok");
      window.setTimeout(() => { btn.textContent = t("copy"); btn.classList.remove("ok"); }, 1600);
    });
    return el("div", { class: "cmd" }, el("code", null, el("span", { class: "pr", "aria-hidden": "true", text: "$ " }), cmd.split(" ").map((w, i) => [i ? " " : "", el("span", { class: "w", text: w })])), btn);
  }
  async function copyText(str) {
    try { await navigator.clipboard.writeText(str); say(t("copied")); return true; } catch (_e) { toast(t("copyFailed")); return false; }
  }
  function say(msg) { // announced, not shown: the button itself already changed
    const n = el("span", { class: "sr", text: msg });
    byId("toast-region").appendChild(n);
    window.setTimeout(() => n.remove(), 1500);
  }
  function toast(msg) {
    const n = el("div", { class: "toast", text: msg });
    byId("toast-region").appendChild(n);
    window.setTimeout(() => n.remove(), 3200);
  }
  function lockArt(broken) {
    return svg("svg", { viewBox: "0 0 84 84", "aria-hidden": "true", focusable: "false" },
      svg("path", { d: "M28 38V27a14 14 0 0 1 28 0v" + (broken ? "4" : "11"), fill: "none", stroke: "var(--text)", "stroke-width": 7 }),
      svg("rect", { x: 14, y: 38, width: 48, height: 17, rx: 5, fill: "var(--text)" }),
      svg("rect", { x: broken ? 32 : 22, y: 59, width: 48, height: 17, rx: 5, fill: broken ? "var(--red-fill)" : "var(--teal-fill)" }));
  }
  function statePage(title, body, ...extra) {
    return el("div", { class: "state-page" }, lockArt(false), el("h1", { text: title }), el("p", { text: body }), extra);
  }
  function pageHead(title, sub, side) {
    return el("div", { class: "head" }, el("div", null, el("h1", { text: title }), sub ? el("p", { text: sub }) : null), side);
  }
  function field(label, control) {
    const id = "f" + (++fieldSeq);
    control.id = control.id || id;
    return el("div", { class: "field" }, el("label", { for: control.id, text: label }), control);
  }
  let fieldSeq = 0;
  function select(options, current, onChange, label) {
    const s = el("select", { class: "select", "aria-label": label, onChange: () => onChange && onChange(s.value) },
      options.map(([v, text]) => el("option", { value: v, text, selected: v === current })));
    return s;
  }

  /* ───────────── talking to the program ───────────── */

  async function request(method, path, body, version) {
    const headers = { Accept: "application/json" };
    if (body) {
      headers["Content-Type"] = "application/json";
      headers["X-Lockshift-CSRF"] = state.csrf;
      if (version !== undefined && version !== null) headers["If-Match"] = '"' + version + '"';
    }
    let res;
    try {
      res = await fetch(path, { method, credentials: "same-origin", headers, body: body ? JSON.stringify(body) : undefined });
    } catch (_e) {
      throw Object.assign(new Error(t("errOffline")), { friendly: true });
    }
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) throw Object.assign(new Error("expired"), { expired: true });
    return { ok: res.ok, status: res.status, data };
  }
  async function get(path) {
    const r = await request("GET", path);
    if (!r.ok) throw new Error(r.data.message || "HTTP " + r.status);
    return r.data;
  }
  async function getPlan() { state.plan = await get("/api/plan"); 
    state.plan.steps = state.plan.steps || [];
    // A step whose places are already fixed no longer carries its system: the title still does.
    for (const s of state.plan.steps) s.system = s.system || String(s.title || "").split(":")[0];
    return state.plan;
   }

  /* Saves, and turns "someone was faster" into a choice instead of an error. */
  async function save(slot, method, path, body, version, done) {
    clear(slot);
    let r;
    try {
      r = await request(method, path, Object.assign({}, body, { expected_version: version }), version);
    } catch (e) {
      if (e.expired) return showExpired();
      slot.appendChild(el("div", { class: "note bad", role: "alert", text: e.message }));
      return undefined;
    }
    if (r.ok) { toast(t("saved")); return done(r.data); }
    if (r.status === 409 && r.data.current_version !== undefined) {
      const now = r.data.current_version;
      slot.appendChild(el("div", { class: "note warn", role: "alert" },
        el("strong", { text: t("conflictTitle") }),
        el("p", { text: t("conflictBody", { a: r.data.your_version, b: now }) }),
        el("div", { class: "row" },
          el("button", { type: "button", class: "btn small", text: t("conflictReload"), onClick: () => show() }),
          el("button", { type: "button", class: "btn small main-btn", text: t("conflictForce"), onClick: () => save(slot, method, path, body, now, done) }))));
      return undefined;
    }
    if (r.status === 428) { toast(t("reloaded")); return show(); }
    slot.appendChild(el("div", { class: "note bad", role: "alert", text: t("errServer", { msg: r.data.message || "HTTP " + r.status }) }));
    return undefined;
  }

  /* ───────────── frame ───────────── */

  const ICONS = {
    overview: [["circle", { cx: 10, cy: 10, r: 7.2 }], ["path", { d: "M10 10l3.4-3.4M10 2.8v1.8M17.2 10h-1.800M2.8 10h1.8" }]],
    map: [["path", { d: "M3 3h5v5H3zM12 3h5v5h-5zM3 12h5v5H3zM12 12h5v5h-5z" }]],
    plan: [["path", { d: "M3 5h8M6 10h9M9 15h8" }]],
    step: [["path", { d: "M4 4v5a3 3 0 0 0 3 3h9M12.5 8.500L16 12l-3.5 3.5" }]],
    vendors: [["path", { d: "M3 17V6l7-3v14M10 8l7 2.500V17M2 17h16M6 8v0M6 11.500v0M13.5 12.500v0" }]],
    evidence: [["path", { d: "M8.5 11.500l3-3M7 9L4.8 11.200a2.8 2.8 0 0 0 4 4L11 13M13 11l2.2-2.200a2.8 2.8 0 0 0-4-4L9 7" }]],
    knowledge: [["path", { d: "M10 5.500C8 4 5.5 4 3 4.500V16c2.5-.5 5-.5 7 1 2-1.5 4.5-1.5 7-1V4.500C14.5 4 12 4 10 5.500zM10 5.500V17" }]],
    settings: [["path", { d: "M3 6h7M14 6h3M3 14h3M10 14h7" }], ["circle", { cx: 12, cy: 6, r: 2 }], ["circle", { cx: 8, cy: 14, r: 2 }]],
    more: [["path", { d: "M4 6h12M4 10h12M4 14h12" }]]
  };
  function icon(name) {
    return svg("svg", { viewBox: "0 0 20 20", "aria-hidden": "true", focusable: "false" }, ICONS[name].map(([k, a]) => svg(k, a)));
  }
  function viewLabel(v) { return t("nav" + v[0].toUpperCase() + v.slice(1)); }
  function visibleViews() {
    const solo = state.session && state.session.path === "solo" && !state.showOptional;
    return VIEWS.filter(v => !(solo && v === "vendors" && state.view !== "vendors"));
  }
  function navButton(v, onPick) {
    return el("button", { type: "button", class: "nav-btn", "aria-current": state.view === v ? "page" : null, onClick: () => { if (onPick) onPick(); go(v); } },
      icon(v), el("span", { text: viewLabel(v) }));
  }
  function renderFrame() {
    const s = state.session || {};
    document.documentElement.lang = state.lang;
    document.title = viewLabel(state.view) + " · Lockshift";
    byId("skip-link").textContent = t("skip");
    byId("side-nav").setAttribute("aria-label", t("navLabel"));
    byId("tabbar").setAttribute("aria-label", t("navLabel"));
    byId("lang-switch").setAttribute("aria-label", t("language"));
    byId("btn-lang-en").setAttribute("aria-pressed", String(state.lang === "en"));
    byId("btn-lang-tr").setAttribute("aria-pressed", String(state.lang === "tr"));
    byId("btn-help").setAttribute("aria-label", t("helpBtn"));
    byId("modal-close").setAttribute("aria-label", t("close"));
    byId("btn-open-onboarding").textContent = t("setup");
    applyTheme(state.theme);

    byId("ws-name").textContent = s.workspace_name || "";
    byId("ws-path").textContent = s.path ? t("path" + s.path[0].toUpperCase() + s.path.slice(1)) : "";
    const facts = byId("facts");
    facts.className = "facts" + (s.kb_stale ? " stale" : "");
    facts.textContent = !s.kb_date ? "" : s.kb_stale ? t("factsStale", { n: s.kb_age_days }) : t("factsFresh", { date: date(s.kb_date) });
    clear(byId("app-footer")).appendChild(el("p", { text: t("disclaimer") }));
    const banners = clear(byId("banner-stack"));
    if (s.kb_stale) banners.appendChild(el("div", { class: "note warn", role: "status", text: t("staleBanner", { n: s.kb_age_days }) }));

    add(clear(byId("nav-list")), visibleViews().map(v => el("li", null, navButton(v))));
    const main4 = VIEWS.slice(0, 4);
    const moreOn = !main4.includes(state.view);
    add(clear(byId("tabbar")), main4.map(v => navButton(v)).concat(
      el("button", { type: "button", class: "nav-btn", "aria-haspopup": "dialog", "aria-current": moreOn ? "page" : null, onClick: openMore }, icon("more"), el("span", { text: t("navMore") }))));
  }
  function openMore() {
    openModal(t("navMore"), body => body.appendChild(el("div", { class: "sheet" },
      visibleViews().filter(v => VIEWS.indexOf(v) > 3).map(v => navButton(v, closeModal)),
      el("button", { type: "button", class: "nav-btn", onClick: () => { closeModal(); openQuestions(); } }, icon("settings"), el("span", { text: t("setup") })))));
  }
  function applyTheme(theme) {
    state.theme = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", state.theme);
    byId("btn-theme").setAttribute("aria-label", state.theme === "dark" ? t("toLight") : t("toDark"));
  }
  function setLang(lang) { state.lang = lang; store("lockshift-lang", lang); renderFrame(); show(); }

  function go(view, opts) {
    const o = opts || {};
    if (o.stepId) { state.stepId = o.stepId; state.shakeClient = ""; state.shakeSide = "after"; }
    if (o.filter) state.filter = Object.assign(emptyFilter(), o.filter);
    state.view = view;
    state.picked = -1;
    const hash = "#" + view + (view === "step" && state.stepId ? "/" + state.stepId : "");
    if (window.location.hash !== hash) window.history.pushState(null, "", hash);
    renderFrame();
    return show({ enter: true, top: true });
  }
  function readHash() {
    const [view, id] = window.location.hash.replace(/^#/, "").split("/");
    if (VIEWS.includes(view)) state.view = view; else return false;
    if (view === "step" && id) state.stepId = id;
    return true;
  }

  function skeleton() {
    return el("div", { class: "sk", role: "status", "aria-label": t("loading") },
      el("i", { vars: { h: "46px", w: "58%" } }), el("i", { vars: { h: "18px", w: "40%" } }), el("i", { vars: { h: "210px" } }), el("i", { vars: { h: "130px" } }), el("i", { vars: { h: "130px" } }));
  }
  function showExpired() {
    clear(byId("view-root")).appendChild(statePage(t("expiredTitle"), t("expiredBody"), command("lockshift serve")));
  }
  async function show(opts) {
    const o = opts || {};
    const root = byId("view-root");
    const seq = ++state.seq;
    const slow = window.setTimeout(() => { if (seq === state.seq) clear(root).appendChild(skeleton()); }, o.first ? 0 : 160);
    root.setAttribute("aria-busy", "true");
    let node;
    try {
      node = await RENDER[state.view]();
    } catch (e) {
      window.clearTimeout(slow);
      if (seq !== state.seq) return;
      root.removeAttribute("aria-busy");
      if (e.expired) { showExpired(); return; }
      clear(root).appendChild(el("div", { role: "alert" }, statePage(t("errTitle"), e.friendly ? e.message : t("errServer", { msg: e.message }),
        el("button", { type: "button", class: "btn main-btn", text: t("retry"), onClick: () => show() }))));
      return;
    }
    window.clearTimeout(slow);
    if (seq !== state.seq) return;
    const swap = () => {
      root.className = o.enter ? "enter" : "";
      clear(root).appendChild(node);
      root.removeAttribute("aria-busy");
      if (o.top) window.scrollTo(0, 0);
      if (o.top && (document.activeElement === document.body || !document.activeElement)) byId("main-content").focus({ preventScroll: true });
      if (o.after) o.after();
    };
    if (o.enter && !o.first && document.startViewTransition && !calm()) document.startViewTransition(swap);
    else swap();
    if (o.enter) window.setTimeout(() => { if (seq === state.seq) root.classList.remove("enter"); }, 1800);
  }

  /* ───────────── 1 overview ───────────── */

  function headline(ov, next) {
    const cov = ov.coverage || {};
    const cd = ov.clock_details || {};
    const read = (cd.read_later || {}).open || 0;
    const forge = (cd.forge_later || {}).open || 0;
    const p = (ov.progress || { total: 0, states: {} });
    if (!cov.scan && !ov.total_assets) return { h: t("hNoScan"), sub: t("hNoScanSub"), empty: true };
    if (!ov.total_assets) return { h: t("hNothing", { n: num(cov.files_parsed) }), sub: t("hNothingSub") };
    const start = next ? t("startWith", { name: stepParts(next).name }) : "";
    if (ov.classical_broken) return { h: plural(ov.classical_broken, "hBrokenOne", "hBroken"), sub: t("hBrokenSub"), start };
    if (read) return { h: plural(read, "hReadOne", "hRead"), sub: t("hReadSub"), start };
    if (forge) return { h: t("hForge", { n: num(forge) }), sub: t("hForgeSub"), start };
    if (p.total && p.states.proved === p.total) return { h: t("hDone"), sub: t("hDoneSub") };
    return { h: t("hCalm"), sub: t("hCalmSub"), start };
  }

  const STATE_ORDER = ["proved", "applied", "patched", "rehearsed", "excepted", "todo", "blocked"];

  /* The dial: one arc per step, like the ring of a combination lock. The two halves of the lock
     body stand apart at first and line up as steps are proved. */
  function dial(progress) {
    const total = progress.total;
    const proved = progress.states.proved || 0;
    const R = 122, C = 2 * Math.PI * R;
    const arcs = [];
    const list = STATE_ORDER.map(s => [s, progress.states[s] || 0]).filter(x => x[1]);
    const single = total <= 36;
    let at = 0;
    for (const [s, n] of list) {
      const parts = single ? Array(n).fill(1) : [n];
      for (const w of parts) {
        const len = (w / total) * C;
        const gap = total === 1 ? 0 : 5;
        arcs.push(svg("path", { class: "seg s-" + s, d: arc(at / C, (at + Math.max(len - gap, 1)) / C, R), vars: { len: String(Math.max(len - gap, 1)), d: (0.15 + 0.5 * at / C).toFixed(2) + "s" } }));
        at += len;
      }
    }
    if (!total) arcs.push(svg("circle", { class: "seg", cx: 160, cy: 160, r: R }));
    const ticks = svg("g", { class: "ticks" });
    for (let i = 0; i < 60; i++) {
      const a = (i / 60) * 2 * Math.PI, r1 = i % 5 ? 148 : 144;
      ticks.appendChild(svg("line", { class: i % 5 ? null : "maj", x1: 160 + r1 * Math.sin(a), y1: 160 - r1 * Math.cos(a), x2: 160 + 154 * Math.sin(a), y2: 160 - 154 * Math.cos(a) }));
    }
    const shift = total ? 16 * (1 - proved / total) : 16;
    return el("div", { class: "dial" },
      svg("svg", { viewBox: "0 0 320 320", role: "img", "aria-label": total ? t("dialLabel", { done: proved, total }) : t("dialNone") },
        ticks, arcs,
        svg("path", { class: "lock-shackle", d: "M142 112V100a18 18 0 0 1 36 0v12" }),
        svg("rect", { class: "lock-top", x: 128, y: 112, width: 64, height: 20, rx: 6 }),
        svg("g", { transform: "translate(" + shift.toFixed(1) + " 0)" }, svg("rect", { class: "lock-low", x: 128, y: 137, width: 64, height: 20, rx: 6 })),
        svg("text", { class: "dial-num", x: 160, y: 202 }, total ? num(proved) : "0"),
        svg("text", { class: "dial-cap", x: 160, y: 224 }, total ? t("dialOf", { n: num(total) }) : t("dialNone"))),
      total ? el("div", { class: "dial-key" }, list.map(([s, n]) => el("span", { class: "tag k-" + s }, el("span", null, el("b", { text: num(n) }), " " + word("state", s).toLocaleLowerCase(state.lang))))) : null);
  }
  function arc(a, b, r) {
    const p = x => [160 + r * Math.sin(x * 2 * Math.PI), 160 - r * Math.cos(x * 2 * Math.PI)].map(v => v.toFixed(2)).join(" ");
    if (b - a > 0.999) return "M" + p(0) + "A" + r + " " + r + " 0 1 1 " + p(0.5) + "A" + r + " " + r + " 0 1 1 " + p(0);
    return "M" + p(a) + "A" + r + " " + r + " 0 " + (b - a > 0.5 ? 1 : 0) + " 1 " + p(b);
  }

  function stepCommand(st) {
    if (st.state === "applied") return "lockshift prove " + st.id + " --expect post";
    if (st.state === "patched" || st.state === "rehearsed") return "lockshift apply " + st.id + " --dry-run && lockshift apply " + st.id;
    return "lockshift fix " + st.id + " && lockshift rehearse " + st.id;
  }
  function whyText(st) {
    const lane = st.lane || (/tls|ssh-kex|vpn/.test(st.recipe || "") ? "read-later" : "");
    if (/read-later/.test(lane)) return t("nextWhyRead");
    if (/forge-later/.test(lane)) return t("nextWhyForge");
    if (/broken|weak/.test(lane)) return t("nextWhyBroken");
    if (/warned|operational/.test(lane)) return t("nextWhyWarned");
    return t("nextWhyOther");
  }

  async function renderOverview() {
    const [ov, plan] = await Promise.all([get("/api/overview"), getPlan()]);
    const open = plan.steps.filter(s => s.state !== "proved" && s.state !== "excepted");
    // Only rehearsed steps can carry a "stop"; look at the first few so the advice never skips over one.
    const near = await Promise.all(open.slice(0, 4).map(s => get("/api/steps/" + encodeURIComponent(s.id)).catch(() => null)));
    const stopped = new Set(near.filter(d => d && d.rehearsal && d.rehearsal.verdict === "stop").map(d => d.step.id));
    const next = open.find(s => !stopped.has(s.id) && s.state !== "blocked") || open[0];
    const h = headline(ov, next);
    const frag = el("div");

    frag.appendChild(el("section", { class: "hero" },
      el("div", null,
        el("h1", null, h.h, h.start ? [" ", el("span", { class: "go", text: h.start })] : null),
        el("p", { class: "hero-sub", text: h.sub }),
        el("p", { class: "hero-date", text: t("scanDate", { date: date(ov.as_of) }) })),
      dial(ov.progress || { total: 0, states: {} })));

    if (h.empty) {
      frag.appendChild(el("section", { class: "next" }, el("div", null,
        el("h2", { text: t("nextTitle") }), el("h3", { text: t("firstDo") }), el("p", { text: t("firstWhy") }), command("lockshift scan && lockshift plan"))));
      frag.appendChild(el("section", { class: "sect" }, el("h2", { text: t("howTitle") }),
        el("ol", { class: "how" }, [1, 2, 3, 4, 5].map(i => el("li", null, el("span", { class: "wave-no", "aria-hidden": "true", text: i }), el("h3", { text: t("how" + i) }), el("p", { text: t("how" + i + "d") }))))));
      return frag;
    }
    if (ov.coverage && ov.coverage.complete === false) {
      frag.appendChild(el("div", { class: "note warn sect", role: "status", text: t("incomplete") }));
    }
    if (next) frag.appendChild(nextPanel(next, stopped, open));

    frag.appendChild(el("section", { class: "sect" },
      el("h2", { text: t("clocksTitle") }),
      el("div", { class: "clocks" }, clock("read", ov.clock_details.read_later || {}, ov.as_of), clock("forge", ov.clock_details.forge_later || {}, ov.as_of))));
    frag.appendChild(dateRail(ov));
    frag.appendChild(foundAndNot(ov));
    return frag;
  }

  function nextPanel(st, stopped, open) {
    const p = stepParts(st);
    const isStop = stopped.has(st.id);
    const doText = isStop ? "doStopped" : { patched: "doPatched", rehearsed: "doPatched", applied: "doApplied", blocked: "doBlocked" }[st.state] || "doTodo";
    const rest = open.filter(s => s.id !== st.id).slice(0, 3);
    return el("section", { class: "next sect", "aria-labelledby": "next-h" },
      el("div", null,
        el("h2", { id: "next-h", text: t("nextTitle") }),
        el("h3", { text: p.title + (systemsCount() > 1 ? " (" + systemName(p.system) + ")" : "") }),
        el("p", { text: whyText(st) }),
        el("p", { class: isStop ? "stop" : null, text: t(doText) }),
        isStop || st.state === "blocked" ? null : command(stepCommand(st)),
        el("div", { class: "row" }, el("button", { type: "button", class: "link-btn", text: t("openStep"), onClick: () => go("step", { stepId: st.id }) }))),
      rest.length ? el("div", { class: "after" },
        el("h3", { text: t("afterThat") }),
        el("ul", null, rest.map(s => el("li", null, el("button", { type: "button", onClick: () => go("step", { stepId: s.id }) },
          el("span", { class: "nm", text: stepParts(s).title }),
          el("span", { text: (systemsCount() > 1 ? systemName(s.system) + " · " : "") + (stopped.has(s.id) ? t("stoppedNote") : word("state", s.state)) }))))),
        el("div", { class: "row" }, el("button", { type: "button", class: "link-btn", text: t("seePlan"), onClick: () => go("plan") }))) : null);
  }

  /* One clock as a timeline: today, the time the change takes, the time the data must hold,
     and the official planning date it has to end before. */
  function clock(kind, d, asOf) {
    const box = el("article", { class: "panel clock" },
      el("h3", { text: t(kind === "read" ? "clockRead" : "clockForge") }),
      el("p", { class: "what", text: t(kind === "read" ? "clockReadWhat" : "clockForgeWhat") }));
    if (d.slack_years === undefined || d.remaining_years === undefined) {
      box.appendChild(el("p", { class: "big room", text: t("clockNone") }));
      return box;
    }
    const M = d.migration_years || 0, S = d.retention_years || 0, Q = d.remaining_years, end = M + S;
    const late = d.slack_years < 0;
    const max = Math.max(end, Q) * 1.04 || 1;
    const pc = v => (100 * v / max).toFixed(2) + "%";
    const q = Math.min(Math.max(Q, 0), max);
    add(box, [
      el("p", { class: "big " + (late ? "late" : "room"), text: t(late ? "clockLate" : "clockRoom", { t: span(d.slack_years) }) }),
      el("p", { class: "say", text: t(late ? "clockLateSay" : "clockRoomSay", { t: span(d.slack_years) }) }),
      el("div", { class: "tl", role: "img", "aria-label": [t("clockMigrate", { t: span(M) }), t(kind === "read" ? "clockSecret" : "clockTrust", { t: span(S) }), date(d.planning_date)].join(", ") },
        el("span", { class: "axis" }),
        el("span", { class: "bar m", vars: { x: "0%", w: pc(M), d: "0.1s" } }),
        el("span", { class: "bar s", vars: { x: pc(M), w: pc(late ? Math.max(q - M, 0) : S), d: "0.3s" } }),
        late ? el("span", { class: "bar over", vars: { x: pc(Math.max(q, M)), w: pc(end - Math.max(q, M)), d: "0.5s" } })
          : el("span", { class: "bar gap", vars: { x: pc(end), w: pc(Math.max(Q - end, 0)), d: "0.5s" } }),
        el("span", { class: "pin first", vars: { x: "0%" } }, el("b", { text: t("clockToday") })),
        el("span", { class: "pin" + (q / max > 0.8 ? " last" : ""), vars: { x: pc(q) } }, el("b", { text: date(d.planning_date, { day: undefined }) }))),
      el("div", { class: "tl-key" }, el("span", { text: t("clockMigrate", { t: span(M) }) }), el("span", { class: "ks", text: t(kind === "read" ? "clockSecret" : "clockTrust", { t: span(S) }) })),
      el("p", { class: "src" }, t("clockSource", { date: date(d.planning_date), profile: profileName(d.profile) }), d.assumed ? " " + t("clockAssumed") : "")
    ]);
    return box;
  }
  function profileName(id) {
    const m = state.plan && (state.plan.profile_markers || []).find(p => p.id === id);
    return m ? m.name.replace(/\s*\(Baseline\)/, "") : id;
  }

  function dateRail(ov) {
    const groups = new Map();
    for (const d of ov.operational_lane || []) groups.set(d.date, (groups.get(d.date) || []).concat(d));
    const n = ov.p256_ca_assets || 0;
    return el("section", { class: "sect" },
      el("h2", { text: t("railTitle") }),
      el("p", { class: "lead" }, t("railWhat") + " ", el("strong", { text: n ? plural(n, "railYouOne", "railYou") : t("railNobody") })),
      el("ol", { class: "dates" }, [...groups.keys()].sort().map(day => {
        const left = daysUntil(day, ov.as_of);
        return el("li", { class: left <= 0 ? "past" : left < 100 ? "soon" : "" },
          el("time", { datetime: day, text: date(day) }),
          el("span", { class: "rel", text: left <= 0 ? t("railPast") : t("railIn", { n: num(left) }) }),
          el("ul", null, groups.get(day).map(d => el("li", null, el("b", { text: vendorShort(d.vendor) }), el("span", null, known("deadline", d.id) ? word("deadline", d.id) : d.action, ". ", sourceLink(d.source_url))))));
      })));
  }
  function vendorShort(v) { return String(v).replace(/ (Root Program|Trusted Root)$/, "").replace(/^(Google|Mozilla) /, ""); }

  function foundAndNot(ov) {
    const cov = ov.coverage || {};
    const cell = (n, key, filter) => el("li", { class: n ? "" : "z" }, el("button", { type: "button", onClick: () => go("map", { filter }) }, el("b", { text: num(n) }), el("span", { text: t(key) })));
    const skipped = cov.skipped || [];
    const never = (cov.not_looked_at || []).map(x => word("notLooked", x));
    const list = never.length ? new Intl.ListFormat(state.lang, { type: "conjunction" }).format(never) : "";
    return el("div", { class: "facts-split" },
      el("section", null, el("h2", { text: t("foundTitle") }),
        el("ul", { class: "nums" },
          cell(ov.total_assets, "foundTotal", {}), cell(ov.classical_broken, "foundBroken", { classical: "broken" }),
          cell(ov.classical_warned, "foundWarned", { classical: "warned" }), cell(ov.unknown_use_count, "foundAsk", { unknown: "1" }))),
      el("section", { class: "uncovered" }, el("h2", { text: t("uncoveredTitle") }),
        el("p", { text: t("uncoveredLead", { a: num(cov.files_parsed), b: num(cov.files_seen), c: num(cov.hosts_probed) }) }),
        list ? el("p", { text: t("uncoveredAlso", { list }) }) : null,
        skipped.length ? el("details", { class: "sect-gap" }, el("summary", { text: t("uncoveredFiles") + " (" + num(skipped.length) + ")" }),
          el("ul", { class: "skips" }, skipped.slice(0, 40).map(s => el("li", null, el("span", { class: "mono wrap-any", text: s.path }), el("span", { class: "muted", title: s.detail || null, text: word("skip", s.why) }))))) : null));
  }

  /* ───────────── 2 map ───────────── */

  const GROUPS = ["connections", "data", "tokens", "signatures", "certificates", "keys", "other"];
  const STATUSES = ["broken", "unknown", "warned", "classical", "moving", "hybrid", "proved", "info"];

  async function renderMap() {
    const data = await get("/api/assets?" + assetQuery());
    if (!state.plan) await getPlan();
    const frag = el("div");
    if (!data.total_assets) {
      frag.appendChild(statePage(t("emptyMap"), t("emptyMapBody"), command("lockshift scan")));
      return frag;
    }
    frag.appendChild(board(data));
    if ((data.unknown_queue || []).length) frag.appendChild(asks(data.unknown_queue, data.unknown_total));
    frag.appendChild(placeList(data));
    return frag;
  }
  function assetQuery() {
    const qs = new URLSearchParams({ limit: String(PAGE), offset: String(state.filter.offset) });
    for (const k of ["q", "system", "folder", "group", "status", "classical", "unknown"]) if (state.filter[k]) qs.set(k, state.filter[k]);
    return qs.toString();
  }

  /* Every square is one place (or a fixed number of places in huge repositories). */
  function board(data) {
    const bySystem = (data.systems || []).filter(s => data.groups.some(g => g.system === s)).length > 1;
    const key = bySystem ? "system" : "folder";
    const rows = new Map();
    for (const g of data.groups || []) {
      const r = rows.get(g[key]) || { id: g[key], total: 0, blocks: {} };
      r.total += g.count;
      const b = r.blocks[g.group] || (r.blocks[g.group] = {});
      b[g.status] = (b[g.status] || 0) + g.count;
      rows.set(g[key], r);
    }
    const all = [...rows.values()].sort((a, b) => (a.id === "*") - (b.id === "*") || b.total - a.total);
    const biggest = all.length ? all[0].total : 0;
    const per = [1, 5, 10, 25, 50, 100, 250, 1000].find(s => biggest / s <= 160 && data.total_assets / s <= 900) || 5000;
    const limit = 12;
    const shown = state.mapAll ? all : all.slice(0, limit);
    const used = new Set((data.groups || []).map(g => g.status));
    let k = 0;
    const place = r => {
      const label = bySystem ? systemName(r.id) : r.id === "." ? t("mapRoot") : r.id === "" ? t("mapNetwork") : r.id === "*" ? t("mapRest") : r.id + "/";
      const deps = bySystem ? (data.graph.edges || []).filter(e => e.from === r.id).map(e => systemName(e.to)) : [];
      return el("li", { class: "panel place", vars: { g: String(Math.round(10 * Math.sqrt(r.total))), b: Math.round(170 + (per > 1 || biggest > 24 ? 300 : 110) * Math.sqrt(r.total / Math.max(biggest, 1))) + "px" } },
        el("div", { class: "place-name" }, el("strong", { text: label }), el("span", { text: plural(r.total, "mapPlacesOne", "mapPlaces") }),
          deps.length ? el("span", { text: t("mapDepends", { list: deps.join(", ") }) }) : null),
        el("div", { class: "blocks" }, GROUPS.filter(g => r.blocks[g]).map(g => {
          const sum = Object.values(r.blocks[g]).reduce((a, b) => a + b, 0);
          return el("div", null,
            el("p", { class: "block-t" }, word("group", g) + " ", el("b", { text: num(sum) })),
            el("div", { class: "cells" + (per > 1 || biggest > 60 ? " dense" : "") }, STATUSES.filter(s => r.blocks[g][s]).map(s => {
              const n = r.blocks[g][s];
              const f = state.filter;
              const on = f.group === g && f.status === s && f[key] === r.id;
              const pickable = r.id !== "*" && r.id !== "";
              return el("button", {
                type: "button", class: "cellgroup", "aria-pressed": String(on), vars: { d: (0.03 * Math.min(k++, 24)).toFixed(2) + "s" },
                title: num(n) + " · " + word("status", s), "aria-label": t("mapBlock", { place: label, n: num(n), group: word("group", g), status: word("status", s) }),
                onClick: () => {
                  state.filter = Object.assign(emptyFilter(), on ? {} : Object.assign({ group: g, status: s }, pickable ? { [key]: r.id } : {}));
                  refreshList(true);
                }
              }, Array.from({ length: Math.max(1, Math.round(n / per)) }, () => el("span", { class: "cell c-" + s })));
            })));
        })));
    };
    return el("section", null,
      pageHead(t("mapTitle"), per > 1 ? t("mapSubMany", { n: num(per) }) : t("mapSub")),
      el("div", { class: "legend" }, STATUSES.filter(s => used.has(s)).map(s => el("span", { class: "tag t-" + s, text: word("status", s) }))),
      el("ul", { class: "board" + (per === 1 && biggest <= 24 ? " roomy" : ""), "aria-label": t(bySystem ? "mapBySystem" : "mapByFolder") }, shown.map(place)),
      all.length > shown.length ? el("div", { class: "row" }, el("button", { type: "button", class: "link-btn", text: t("mapShowAll", { n: num(all.length) }), onClick: () => { state.mapAll = true; show(); } })) : null);
  }

  function asks(queue, total) {
    const USES = ["transport-kex", "data-encryption", "transport-auth", "code-signing", "document-signing", "token", "none"];
    const first = queue.slice(0, 3);
    return el("section", { class: "sect" },
      el("h2", { text: t("askTitle") }), el("p", { class: "lead", text: t("askLead") }),
      el("div", { class: "asks" }, first.map(a => {
        const hint = el("p", { class: "hint", "aria-live": "polite", text: t("askUnsure") });
        const slot = el("div");
        const btn = el("button", { type: "button", class: "btn small main-btn", disabled: true, text: t("save") });
        const sel = select([["", t("askPick")]].concat(USES.map(u => [u, word("use", u)])), "", v => { btn.disabled = !v; hint.textContent = v ? word("useHelp", v) : t("askUnsure"); });
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          await save(slot, "PATCH", "/api/assets/" + encodeURIComponent(a.id) + "/use", { use: sel.value, reason: "Answered in the dashboard" }, a.version, () => show());
          btn.disabled = false;
        });
        return el("div", { class: "panel ask" },
          el("div", null, el("h3", { class: "wrap-any", text: a.algorithm_name }), el("p", { class: "where muted wrap-any", text: t("askAt", { where: placeOf(a) }) })),
          field(t("askQuestion"), sel), hint, el("div", null, btn), slot);
      })),
      total > 3 ? el("p", { class: "lead sect-gap", text: t("askMore", { n: num(total - 3) }) }) : null);
  }

  function placeList(data) {
    const f = state.filter;
    const search = el("input", { type: "search", class: "input wide", id: "map-search", value: f.q, placeholder: t("search"), "aria-label": t("search") });
    let timer;
    search.addEventListener("input", () => { window.clearTimeout(timer); timer = window.setTimeout(() => { f.q = search.value; f.offset = 0; refreshList(); }, 180); });
    const pick = (k, v) => { state.filter[k] = v; state.filter.offset = 0; refreshList(); };
    const any = [["", t("all")]];
    const manySystems = (data.systems || []).filter(s => s && data.groups.some(g => g.system === s)).length > 1;
    const extra = [];
    if (f.classical) extra.push(["classical", word("classical", f.classical)]);
    if (f.unknown) extra.push(["unknown", word("status", "unknown")]);
    if (f.folder) extra.push(["folder", f.folder === "." ? t("mapRoot") : f.folder + "/"]);
    const active = Object.keys(f).some(k => k !== "offset" && f[k]);
    return el("section", { class: "sect", id: "place-list" },
      el("div", { class: "sect-head" }, el("h2", { text: t("listTitle") }),
        el("p", { class: "muted", role: "status", text: data.total_filtered ? t("listCount", { a: num(data.offset + 1), b: num(data.offset + data.assets.length), n: num(data.total_filtered) }) : "" })),
      el("div", { class: "filters" }, search,
        select([["", t("filterStatus") + ": " + t("all")]].concat(STATUSES.map(s => [s, word("status", s)])), f.status, v => pick("status", v), t("filterStatus")),
        select([["", t("filterGroup") + ": " + t("all")]].concat(GROUPS.map(g => [g, word("group", g)])), f.group, v => pick("group", v), t("filterGroup")),
        manySystems ? select([["", t("filterSystem") + ": " + t("all")]].concat(data.systems.filter(s => s && data.groups.some(g => g.system === s)).map(s => [s, systemName(s)])), f.system, v => pick("system", v), t("filterSystem")) : null,
        active ? el("button", { type: "button", class: "btn", text: t("clear"), onClick: () => { state.filter = emptyFilter(); refreshList(); } }) : null),
      extra.length ? el("div", { class: "chips" }, extra.map(([k, v]) => el("button", { type: "button", class: "chip", "aria-pressed": "true", onClick: () => pick(k, "") }, v + "  ×"))) : null,
      data.assets.length ? el("div", { class: "panel flush sect-gap" },
        el("div", { class: "tablewrap" }, el("table", { class: "data-table" },
          el("caption", { class: "sr", text: t("listTitle") }),
          el("thead", null, el("tr", null, [["colPlace", "col-place"], ["colDoes"], ["colToday"], ["colQuantum"], ["colWhen"]].map(([c, cls]) => el("th", { scope: "col", class: cls, text: t(c) })))),
          el("tbody", null, data.assets.map(a => placeRow(a, manySystems))))),
        data.total_filtered > PAGE ? el("div", { class: "pager" },
          el("button", { type: "button", class: "btn small", disabled: data.offset <= 0, text: t("prev"), onClick: () => { f.offset = Math.max(0, f.offset - PAGE); refreshList(true); } }),
          el("span", { text: t("listCount", { a: num(data.offset + 1), b: num(data.offset + data.assets.length), n: num(data.total_filtered) }) }),
          el("button", { type: "button", class: "btn small", disabled: data.offset + data.assets.length >= data.total_filtered, text: t("next"), onClick: () => { f.offset += PAGE; refreshList(true); } })) : null)
        : el("div", { class: "note", text: t("listNone") }));
  }
  function placeRow(a, manySystems) {
    const row = el("tr", { class: "pick", "data-pick": true, onClick: e => { if (!e.target.closest("button") && !String(window.getSelection())) openPlace(a); } },
      el("td", null, el("button", { type: "button", class: "loc", "data-open": true, text: placeOf(a), onClick: () => openPlace(a) }),
        el("span", { class: "algo", text: (manySystems ? systemName(a.system) + " · " : "") + a.algorithm_name + (a.scope && a.scope !== "prod" ? " · " + word("scope", a.scope) : "") })),
      el("td", { "data-l": t("colDoes") }, el("span", { text: word("use", a.use) })),
      el("td", { "data-l": t("colToday") }, classicalTag(a.classical)),
      el("td", { "data-l": t("colQuantum") }, quantumTag(a.quantum)),
      el("td", { "data-l": t("colWhen") }, el("span", null, a.band ? word("band", a.band) : "", a.assumed && a.band !== "n/a" ? el("span", { class: "algo", text: t("assumedShort") }) : null)));
    return row;
  }
  function openPlace(a) {
    openModal(placeOf(a), body => {
      const line = (k, v) => v ? [el("dt", { text: k }), el("dd", null, v)] : null;
      body.appendChild(el("dl", { class: "dl" },
        line(t("filterStatus"), tag(a.status, word("status", a.status))),
        line(t("dAlgo"), el("span", { class: "mono", text: a.algorithm_name + (a.bits ? " · " + a.bits + " bit" : "") + (a.curve ? " · " + a.curve : "") })),
        line(t("colDoes"), word("use", a.use)),
        line(t("colToday"), classicalTag(a.classical)),
        line(t("colQuantum"), quantumTag(a.quantum)),
        line(t("colWhen"), a.band ? word("band", a.band) + (a.assumed && a.band !== "n/a" ? " (" + t("assumedShort") + ")" : "") : ""),
        line(t("dSystem"), systemName(a.system)),
        line(t("dSymbol"), a.symbol && a.symbol !== "<file>" ? el("span", { class: "mono", text: a.symbol }) : ""),
        line(t("dScope"), word("scope", a.scope)),
        line(t("dWhy"), state.lang === "tr" ? a.rationale_tr : a.rationale_en),
        line(t("dId"), el("span", { class: "mono", text: a.id }))));
    });
  }
  /* Filtering only redraws the list and the pressed state, so the search box keeps its focus. */
  async function refreshList(scroll) {
    const seq = ++state.seq;
    let data;
    try { data = await get("/api/assets?" + assetQuery()); } catch (e) { if (e.expired) showExpired(); else toast(e.message); return; }
    if (seq !== state.seq || state.view !== "map") return;
    const old = byId("place-list");
    if (!old) return;
    const active = document.activeElement;
    const inSearch = active && active.id === "map-search";
    const pos = inSearch ? active.selectionStart : 0;
    const label = active && active.getAttribute("aria-label");
    const fresh = placeList(data);
    old.replaceWith(fresh);
    const boardNow = document.querySelector(".board");
    if (boardNow) {
      const nextBoard = board(data).querySelector(".board");
      boardNow.replaceWith(nextBoard);
    }
    if (inSearch) { const s = byId("map-search"); s.focus({ preventScroll: true }); s.setSelectionRange(pos, pos); }
    else if (label) { const same = [...document.querySelectorAll("#view-root [aria-label]")].find(n => n.getAttribute("aria-label") === label); if (same) same.focus({ preventScroll: true }); }
    state.picked = -1;
    if (scroll) fresh.scrollIntoView({ block: "start", behavior: calm() ? "auto" : "smooth" });
  }

  /* ───────────── 3 plan ───────────── */

  async function renderPlan() {
    const plan = await getPlan();
    const frag = el("div");
    if (!plan.steps.length) {
      frag.appendChild(statePage(t("planEmpty"), t("planEmptyBody"), command("lockshift scan && lockshift plan")));
      return frag;
    }
    frag.appendChild(pageHead(t("planTitle"), t("planSub")));
    frag.appendChild(timeAxis(plan));
    const notes = planAlerts(plan);
    if (notes.length) {
      frag.appendChild(el("div", { class: "note warn sect" }, el("strong", { text: t("alerts") }), el("ul", null, notes.map(n => el("li", { text: n }))),
        (plan.vendor_alerts || []).length ? el("div", { class: "row" }, el("button", { type: "button", class: "btn small", text: t("openVendors"), onClick: () => go("vendors") })) : null));
    }
    const waves = [...new Set(plan.steps.map(s => s.wave || 0))].sort((a, b) => a - b);
    const many = systemsCount() > 1;
    for (const w of waves) {
      const steps = plan.steps.filter(s => (s.wave || 0) === w);
      frag.appendChild(el("section", { class: "wave" },
        el("div", { class: "wave-head" }, el("span", { class: "wave-no", "aria-hidden": "true", text: waves.indexOf(w) + 1 }),
          el("div", null, el("h2", { text: word("wave", w) }), el("p", { class: "n", text: [plural(steps.length, "stepsCountOne", "stepsCount"), word("waveWhen", w)].filter(Boolean).join(". ") }))),
        el("ul", { class: "lane" }, steps.map(s => stepCard(s, many)))));
    }
    return frag;
  }
  function planAlerts(plan) {
    const out = [];
    for (const v of plan.vendor_alerts || []) {
      if (v.overdue) out.push(t("alertVendorOverdue", { name: v.name, date: date(v.due) }));
      if (v.conflict) out.push(t("alertVendorConflict", { name: v.name }));
    }
    const selfDone = new Set();
    for (const e of plan.exception_alerts || []) {
      if (e.reopened) out.push(t("alertException", { id: e.exception_id, date: date(e.until) }));
      if (e.self_approved) { selfDone.add(e.exception_id); out.push(t("alertSelf", { id: e.exception_id })); }
    }
    for (const a of plan.approval_flags || []) if (!selfDone.has(a.subject)) out.push(t("alertSelf", { id: subjectName(a.subject) }));
    return out;
  }

  /* Time runs faster near today, because the browser dates are weeks away and the profile dates years. */
  function timeAxis(plan) {
    const marks = [];
    const byDay = new Map();
    for (const d of plan.deadlines || []) byDay.set(d.date, (byDay.get(d.date) || []).concat(vendorShort(d.vendor)));
    for (const [day, who] of byDay) if (daysUntil(day, plan.as_of) > 0) marks.push({ day, kind: "browser", text: [...new Set(who)].join(", "), weight: who.length });
    for (const p of plan.profile_markers || []) {
      if (p.planning_year_kex) marks.push({ day: p.planning_year_kex + "-12-31", kind: "profile", text: t("axisKex", { name: (known("profileShort", p.id) ? word("profileShort", p.id) : p.name) }), weight: 9 });
      if (p.planning_year_sig) marks.push({ day: p.planning_year_sig + "-12-31", kind: "profile", text: t("axisSig", { name: (known("profileShort", p.id) ? word("profileShort", p.id) : p.name) }), weight: 9 });
    }
    const dues = new Map();
    for (const s of plan.steps) if (s.due && parseDate(s.due)) dues.set(s.due, (dues.get(s.due) || []).concat(stepParts(s).name));
    for (const [day, names] of dues) marks.push({ day, kind: "due", text: names.length > 2 ? plural(names.length, "stepsCountOne", "stepsCount") : names.join(", "), weight: 7 });
    if (!marks.length) return el("div");
    const total = Math.max(...marks.map(m => daysUntil(m.day, plan.as_of)), 365);
    const pos = days => 100 * Math.sqrt(Math.max(days, 0) / total);
    marks.forEach(m => { m.x = pos(daysUntil(m.day, plan.as_of)); });
    // Heavier marks get their label first; a label needs about a sixth of the width on its level.
    const levels = [[], []];
    for (const m of marks.slice().sort((a, b) => b.weight - a.weight)) {
      const wide = Math.max(m.text.length, 12) * 0.82 + 1.5;
      const flip = m.x + wide > 101, from = flip ? m.x - wide : m.x, to = flip ? m.x : m.x + wide;
      m.flip = flip;
      m.level = from < 0 ? -1 : levels.findIndex(l => l.every(([a, b]) => to <= a || from >= b));
      if (m.level >= 0) levels[m.level].push([from, to]);
    }
    const y0 = parseDate(plan.as_of).getUTCFullYear();
    const y1 = y0 + Math.ceil(total / 365.25);
    const years = [];
    for (let y = y0 + 1; y <= y1; y++) { const x = pos(daysUntil(y + "-01-01", plan.as_of)); if (x < 95 && x > 9 && (!years.length || x - years[years.length - 1].x > 6)) years.push({ y, x }); }
    marks.sort((a, b) => a.x - b.x);
    return el("section", { class: "panel axis-box" },
      el("h2", { text: t("axisTitle") }),
      el("ol", { class: "taxis" },
        el("li", { class: "base", "aria-hidden": "true" }),
        el("li", { class: "yr first", "aria-hidden": "true", vars: { x: "0%" }, text: t("clockToday") }),
        years.map(v => el("li", { class: "yr", "aria-hidden": "true", vars: { x: v.x.toFixed(2) + "%" }, text: v.y })),
        marks.map((m, i) => el("li", { class: "mk " + m.kind + (m.flip ? " flip" : "") + (m.level < 0 ? " quiet" : ""), title: date(m.day) + ": " + m.text, vars: { x: m.x.toFixed(2) + "%", h: (m.level === 1 ? 50 : m.level === 0 ? 10 : 7) + "px", d: (0.1 + i * 0.06).toFixed(2) + "s" } },
          el("span", null, el("b", { text: date(m.day) }), m.text)))));
  }

  const TRACK = ["rehearsed", "patched", "applied", "proved"];
  function stepCard(st, many) {
    const p = stepParts(st);
    const reached = TRACK.indexOf(st.state) + 1;
    const owner = el("input", { type: "text", class: "input", value: st.owner || "", placeholder: t("ownerPh") });
    const due = el("input", { type: "text", class: "input", inputmode: "numeric", value: st.due || "", placeholder: t("duePh") });
    const notes = el("textarea", { class: "textarea" }, st.notes || "");
    const slot = el("div");
    const btn = el("button", { type: "button", class: "btn small main-btn", text: t("save"), onClick: async () => {
      const day = due.value.trim();
      if (day && !(/^\d{4}-\d{2}-\d{2}$/.test(day) && parseDate(day))) { clear(slot).appendChild(el("div", { class: "note bad", role: "alert", text: t("dueBad") })); due.focus(); return; }
      btn.disabled = true;
      await save(slot, "PATCH", "/api/steps/" + encodeURIComponent(st.id), { owner: owner.value, due: day, notes: notes.value }, st.version || 0, () => show());
      btn.disabled = false;
    } });
    return el("li", { class: "scard", "data-pick": true },
      el("div", { class: "body" },
        el("h3", null, el("button", { type: "button", "data-open": true, text: p.title, onClick: () => go("step", { stepId: st.id }) })),
        el("div", { class: "track", "aria-hidden": "true" }, TRACK.map((_, i) => el("i", { class: i < reached ? "on" : "" }))),
        el("div", { class: "row" }, tag(st.state === "proved" ? "proved" : st.state === "todo" ? "info" : st.state === "blocked" || st.state === "excepted" ? "warned" : "moving", word("state", st.state)),
          p.phase ? el("span", { class: "muted", text: p.phase }) : null),
        el("div", { class: "meta" }, many ? el("span", { text: systemName(p.system) }) : null, el("span", { text: st.owner || t("noOwner") }), el("span", { text: st.due ? t("vDue", { date: date(st.due) }) : t("noDue") })),
        st.notes ? el("p", { class: "muted wrap-any", text: st.notes }) : null),
      el("details", null, el("summary", { text: t("edit") }),
        el("div", { class: "edit" }, field(t("owner"), owner), field(t("due"), due), field(t("notes"), notes), el("div", null, btn), slot)));
  }

  /* ───────────── 4 step ───────────── */

  async function renderStep() {
    const plan = await getPlan();
    const frag = el("div");
    if (!plan.steps.length) {
      frag.appendChild(statePage(t("stepNone"), t("stepNoneBody"), command("lockshift scan && lockshift plan")));
      return frag;
    }
    let idx = plan.steps.findIndex(s => s.id === state.stepId);
    if (idx < 0) { idx = Math.max(0, plan.steps.findIndex(s => s.state !== "proved")); state.stepId = plan.steps[idx].id; }
    const st = plan.steps[idx];
    const d = await get("/api/steps/" + encodeURIComponent(st.id));
    const p = stepParts(st);
    const reh = d.rehearsal;
    const events = d.events || [];
    // "Held": the patch was not written because it would stop the server.
    const held = !d.forward_patch && /NOT PATCHED/.test(d.patch_readme || "");
    const has = { why: true, rehearse: !!reh, patch: ["applied", "proved"].includes(st.state), back: !held && !!(reh && reh.rollback_verified), prove: st.state === "proved" };
    const bad = { rehearse: reh && reh.verdict === "stop", patch: held };

    const move = (i, key) => el("button", { type: "button", class: "link-btn", text: t(key), onClick: () => go("step", { stepId: plan.steps[i].id }) });
    frag.appendChild(el("div", { class: "stepnav" },
      el("button", { type: "button", class: "link-btn", text: t("stepBack"), onClick: () => go("plan") }),
      el("div", { class: "row" }, idx > 0 ? move(idx - 1, "stepPrev") : null, idx < plan.steps.length - 1 ? move(idx + 1, "stepNext") : null)));
    frag.appendChild(el("div", { class: "head" }, el("div", null, el("h1", { text: p.title }),
      el("p", { text: [systemsCount() > 1 ? systemName(p.system) : "", word("state", st.state), p.phase, st.owner, st.due ? t("vDue", { date: date(st.due) }) : ""].filter(Boolean).join(" · ") }))));

    const legs = ["why", "rehearse", "patch", "back", "prove"];
    const names = { why: "pWhy", rehearse: "pRehearse", patch: "pPatch", back: "pBack", prove: "pProve" };
    const cur = legs.find(l => !has[l] || bad[l]);
    frag.appendChild(el("ol", { class: "path5" }, legs.map((l, i) => el("li", { class: bad[l] ? "bad" : has[l] ? "done" : l === cur ? "cur" : "" },
      el("a", { href: "#step/" + st.id, "aria-current": l === cur ? "step" : null, onClick: e => { e.preventDefault(); const x = byId("leg-" + l); x.scrollIntoView({ behavior: calm() ? "auto" : "smooth" }); x.focus({ preventScroll: true }); } },
        el("span", { class: "dot", text: bad[l] ? "!" : has[l] ? "✓" : i + 1 }), el("span", { class: "nm", text: t(names[l]) }))))));
    const leg = (id, ...body) => el("section", { class: "leg", id: "leg-" + id, tabindex: "-1", "aria-labelledby": "lh-" + id }, el("h2", { id: "lh-" + id, text: t(names[id]) }), el("div", { class: "leg-body" }, body));

    frag.appendChild(leg("why", whyLeg(st, d)));
    frag.appendChild(leg("rehearse", rehearseLeg(d)));
    frag.appendChild(leg("patch", patchLeg(st, d)));
    frag.appendChild(held ? leg("back", el("p", { text: t("backHeld") }))
      : leg("back", el("p", { text: t("backBody") }), has.back ? tag("proved", t("rehRollback")) : tag("info", t("rehRollbackNo")), command(d.cli_back)));
    const proof = events.filter(e => e.type === "proof").pop();
    frag.appendChild(leg("prove", el("p", { text: t("proveBody") }),
      st.state === "proved" && proof ? el("div", { class: "note good" }, el("strong", { text: t("proveDone", { date: date(proof.time) }) })) : el("p", { class: "muted", text: t("proveNot") }),
      command(d.cli_prove), history(events), approval(st)));
    return frag;
  }

  function whyLeg(st, d) {
    const assets = (d.assets || []).filter(a => a.file || a.host || a.symbol);
    const changed = [...new Set((d.forward_patch || "").split("\n").filter(l => l.startsWith("+++ ")).map(l => l.slice(4).replace(/^b\//, "")))];
    return [
      el("p", { class: "why-big", text: whyText(st) }),
      !assets.length && changed.length ? el("div", null, el("p", { class: "muted", text: t("placesGone") }), el("ul", { class: "places-l" }, changed.map(f => el("li", null, el("span", { class: "mono", text: f }))))) : null,
      !assets.length ? null : el("div", null, el("h3", { text: t("whyPlaces") }),
        el("ul", { class: "places-l" }, assets.slice(0, 8).map(a => el("li", null, el("span", { class: "mono", text: placeOf(a) }), quantumTag(a.quantum), el("span", { class: "algo", text: a.algorithm_name })))),
        assets.length > 8 ? el("p", { class: "muted", text: t("whyMore", { n: num(assets.length - 8) }) }) : null),
      el("details", null, el("summary", { text: t("dWhy") }), el("p", { class: "muted", text: (state.lang === "tr" ? d.meta.rationale_tr : d.meta.rationale_en) || "" }),
        el("p", { class: "muted mono", text: st.id }))
    ];
  }

  /* Size problems come with their numbers, so they can be said in plain words in both languages. */
  function reasons(r) {
    const raw = r.stop_reasons || [];
    const over = (r.size_budgets || []).filter(b => b.projected_bytes > b.limit_bytes);
    const isSize = x => /^size budget overflow/.test(x);
    if (!over.length || !raw.some(isSize)) return raw;
    return raw.filter(x => !isSize(x)).concat(over.map(b => ({ text: t("reasonSize", { surface: word("surface", b.surface), alg: b.algorithm, a: num(b.projected_bytes), b: num(b.limit_bytes) }) })));
  }

  function rehearseLeg(d) {
    const r = d.rehearsal;
    if (!r) return [el("div", { class: "note" }, el("strong", { text: t("rehNone") }), el("p", { text: t("rehNoneBody") })), command(d.cli_fix + " && " + d.cli_rehearse)];
    const kind = r.verdict === "go" ? "good" : r.verdict === "stop" ? "bad" : "warn";
    const lines = (title, arr) => (arr && arr.length ? el("div", null, el("h3", { text: title }), el("ul", null, arr.map(x => (typeof x === "string" ? el("li", { lang: "en", text: x }) : el("li", { text: x.text }))))) : null);
    return [
      el("div", { class: "note " + kind }, el("strong", { text: t({ good: "rehGo", bad: "rehStop", warn: "rehCond" }[kind]) }), el("p", { text: t({ good: "rehGoBody", bad: "rehStopBody", warn: "rehCondBody" }[kind]) }), lines(t("reasons"), reasons(r)), lines(t("conditions"), r.conditions)),
      handshake(r),
      matrix(r),
      sizes(r),
      r.split_hello ? tag(r.split_hello.all_passed ? "ok" : "broken", t(r.split_hello.all_passed ? "rehSplit" : "rehSplitNo")) : null,
      el("p", { class: "muted", text: t("unseen") })
    ];
  }

  const OFFER = { "modern-hybrid": "X25519MLKEM768", "modern-classical": "X25519", hrr: "X25519, X25519MLKEM768", "tls12-ecdhe": "X25519 (TLS 1.2)", "tls12-dhe": "DHE (TLS 1.2)", "tls12-rsa": "RSA (TLS 1.2)", "cnsa-hybrid": "SecP384r1MLKEM1024", "cnsa-pure": "MLKEM1024", "legacy-tls11": "TLS 1.1", "draft-kyber-neg": "X25519Kyber768Draft00", "mlkem512-neg": "MLKEM512" };
  const NEGATIVE = ["tls12-rsa", "legacy-tls11", "draft-kyber-neg", "mlkem512-neg"];
  function isHybrid(group) { return /MLKEM/.test(group || ""); }

  /* The recorded handshake: arrows are messages, the thick part shows how many bytes each one carried. */
  function handshake(r) {
    const after = r.planned_clients || [], before = r.baseline_clients || [];
    if (!after.length) return null;
    const host = el("div", { class: "shake" });
    if (!after.some(c => c.profile === state.shakeClient)) state.shakeClient = (after.find(c => c.hrr_triggered) || after[0]).profile;
    const draw = focusId => {
      clear(host);
      const list = state.shakeSide === "before" ? before : after;
      const c = list.find(x => x.profile === state.shakeClient) || {};
      const ok = c.result === "ok" || c.result === "unexpected-ok";
      const max = Math.max(...before.concat(after).map(x => Math.max(x.client_hello_bytes || 0, x.server_flight_bytes || 0)), 1);
      const msgs = [];
      const msg = (dir, tone, title, what, bytes) => msgs.push(el("div", { class: "msg " + dir + " " + tone, vars: { d: (0.15 + msgs.length * 0.42).toFixed(2) + "s" } },
        el("p", { class: "txt" }, el("b", { text: title }), what ? el("span", { class: "mono", text: what }) : null, bytes ? el("span", { class: "bytes", text: t("shakeWire", { n: num(bytes) }) }) : null),
        el("div", { class: "arrow", "aria-hidden": "true" }, bytes ? el("span", { class: "load", vars: { w: (100 * bytes / max * 0.72).toFixed(1) + "%" } }) : null)));
      msg("toS", isHybrid(OFFER[c.profile]) && c.profile !== "hrr" ? "teal" : "", t("shakeHello"), OFFER[c.profile] || c.profile, c.client_hello_bytes);
      if (c.hrr_triggered) {
        msg("toC", "teal", t("shakeRetry"), c.negotiated_group, 0);
        msg("toS", "teal", t("shakeHello2"), c.negotiated_group, c.client_hello2_bytes);
      }
      if (ok) msg("toC", isHybrid(c.negotiated_group) ? "teal" : "", t("shakeAnswer"), c.negotiated_group || c.negotiated_version, c.server_flight_bytes);
      else msg("toC", "amber", t("shakeRefused"), c.tls_alert && c.tls_alert.name ? c.tls_alert.name : "", 0);
      const side = (id, key) => el("button", { type: "button", class: "seg-btn", id: "shake-" + id, "aria-pressed": String(state.shakeSide === id), text: t(key), onClick: () => { state.shakeSide = id; draw("shake-" + id); } });
      const fig = el("figure", { class: "shake-fig" },
        el("div", { class: "lanes" }, el("span", { class: "lane-end", text: t("shakeClient") }), el("span", { class: "lane-end r", text: t("shakeYou") }), msgs),
        el("figcaption", { class: "shake-end", vars: { d: (0.2 + msgs.length * 0.42).toFixed(2) + "s" } },
          tag(!ok ? "warned" : isHybrid(c.negotiated_group) ? "hybrid" : "classical", t(!ok ? "shakeNoConn" : isHybrid(c.negotiated_group) ? "shakeHybrid" : "shakeClassical")),
          el("span", { class: "muted", text: ok ? plural(c.round_trips_measured || 0, "shakeTripsOne", "shakeTrips") : "" }),
          calm() ? null : el("button", { type: "button", class: "link-btn", id: "shake-play", text: t("shakePlay"), onClick: () => draw("shake-play") })));
      const pick = select(after.map(x => [x.profile, word("client", x.profile)]), state.shakeClient, v => { state.shakeClient = v; draw("shake-pick"); });
      pick.id = "shake-pick";
      add(host, [
        el("h3", { text: t("shakeTitle") }),
        el("div", { class: "shake-top" }, field(t("shakePick"), pick), before.length ? el("div", { class: "segmented", role: "group", "aria-label": t("shakeTitle") }, side("before", "shakeBefore"), side("after", "shakeAfter")) : null),
        fig]);
      if (focusId && byId(focusId)) byId(focusId).focus({ preventScroll: true });
      playWhenSeen(fig);
    };
    draw();
    return host;
  }
  function playWhenSeen(fig) {
    if (calm() || !window.IntersectionObserver) return;
    const io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) { fig.classList.add("playing"); io.disconnect(); } }, { threshold: 0.35 });
    io.observe(fig);
  }

  function matrix(r) {
    const base = Object.fromEntries((r.baseline_clients || []).map(c => [c.profile, c]));
    const sets = { breaks: [], wrong: [], works: [], refused: [], offered: [] };
    for (const c of r.planned_clients || []) {
      const ok = c.result === "ok";
      if (NEGATIVE.includes(c.profile)) (ok || c.result === "unexpected-ok" ? sets.wrong : sets.refused).push(c);
      else if (ok) sets.works.push(c);
      else if ((base[c.profile] || {}).result === "ok") sets.breaks.push(c);
      else sets.offered.push(c);
    }
    const label = { breaks: "cBreaks", wrong: "cWrong", works: "cWorks", refused: "cRefused", offered: "cOffered" };
    return el("div", { class: "matrix" }, Object.keys(sets).filter(k => sets[k].length).map(k => el("div", { class: "mgroup " + k },
      el("h4", { text: t(label[k]) + " (" + sets[k].length + ")" }), el("p", { text: t(label[k] + "Why") }),
      el("ul", null, sets[k].map(c => {
        const was = base[c.profile] || {};
        const show2 = c.result === "ok" || c.result === "unexpected-ok";
        return el("li", null, el("span", { text: word("client", c.profile) }),
          el("span", { class: "to mono" }, show2 ? [was.negotiated_group && was.negotiated_group !== c.negotiated_group ? was.negotiated_group + " → " : "", el("b", { text: c.negotiated_group || c.negotiated_version || "" })] : OFFER[c.profile] || ""),
          el("span", { class: "muted", text: c.client_hello_bytes ? t("shakeWire", { n: num(c.client_hello_bytes) }) : "" }));
      })))));
  }

  function sizes(r) {
    const list = r.size_budgets || [];
    if (!list.length) return null;
    const sorted = list.slice().sort((a, b) => (b.projected_bytes / b.limit_bytes || 0) - (a.projected_bytes / a.limit_bytes || 0));
    const one = b => {
      const over = b.projected_bytes > b.limit_bytes;
      const max = Math.max(b.projected_bytes, b.limit_bytes, 1);
      return el("div", { class: "size" },
        el("div", { class: "size-top" }, el("span", null, el("strong", { text: word("surface", b.surface) }), b.algorithm ? " · " + b.algorithm : ""), el("span", { class: over ? "t-warned" : "muted", text: t("sizeOf", { a: num(b.projected_bytes), b: num(b.limit_bytes) }) })),
        el("div", { class: "meter" + (over ? " over" : ""), "aria-hidden": "true" }, el("i", { vars: { w: (100 * b.projected_bytes / max).toFixed(1) + "%" } }), over ? el("b", { vars: { x: (100 * b.limit_bytes / max).toFixed(1) + "%" } }) : null),
        el("span", { class: "muted", text: b.limit_source === "config" ? t("sizeFound") : t("sizeDefault") }));
    };
    return el("div", { class: "sizes" }, el("h3", { text: t("sizeTitle") }), el("p", { class: "muted", text: t("sizeWhat") }), sorted.slice(0, 3).map(one),
      sorted.length > 3 ? el("details", null, el("summary", { text: t("showMore") }), el("div", { class: "sizes sect-gap" }, sorted.slice(3).map(one))) : null);
  }

  function patchLeg(st, d) {
    if (!d.forward_patch && !d.patch_readme) return [el("div", { class: "note" }, el("strong", { text: t("patchNone") }), el("p", { text: t("patchNoneBody") })), command(d.cli_fix)];
    const tabs = [["forward", "patchForward", d.forward_patch], ["back", "patchBackTab", d.back_patch], ["readme", "patchReadme", d.patch_readme]].filter(x => x[2]);
    if (!tabs.some(x => x[0] === state.patchTab)) state.patchTab = tabs[0][0];
    const bar = el("div", { class: "tabs", role: "tablist" });
    const pane = el("div", { class: "diff", role: "tabpanel", tabindex: "0", id: "patch-pane" });
    const pick = (id, focus) => {
      state.patchTab = id;
      for (const b of bar.children) { const on = b.dataset.tab === id; b.setAttribute("aria-selected", String(on)); b.tabIndex = on ? 0 : -1; if (on && focus) b.focus(); }
      const txt = tabs.find(x => x[0] === id)[2];
      add(clear(pane), id === "readme" ? [el("pre", { class: "plain", lang: "en", text: txt })] : diffNodes(txt));
    };
    tabs.forEach(([id, key], i) => bar.appendChild(el("button", {
      type: "button", class: "tab-btn", role: "tab", "data-tab": id, "aria-controls": "patch-pane", text: t(key), onClick: () => pick(id),
      onKeydown: e => { const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key]; if (step) { e.preventDefault(); pick(tabs[(i + step + tabs.length) % tabs.length][0], true); } }
    })));
    pick(state.patchTab);
    const named = re => [...new Set([...(d.patch_readme || "").matchAll(re)].map(m => m[1]))].join(", ");
    const held = d.forward_patch ? "" : named(/NOT PATCHED: ([^:]+):/g);
    if (held) return [el("div", { class: "note warn" }, el("strong", { text: t("patchHeld") }), el("p", { text: t("patchHeldBody", { a: held }) })), el("div", null, bar, pane), command(d.cli_fix)];
    const check = named(/CHECK BEFORE APPLYING: ([^:]+):/g);
    const lines = (d.forward_patch || "").split("\n");
    const count = re => lines.filter(l => re.test(l)).length;
    return [
      d.forward_patch ? el("p", { text: t("patchLines", { a: count(/^\+(?!\+\+ )/), b: count(/^-(?!-- )/), c: count(/^diff --git /) || count(/^\+\+\+ /) }) }) : null,
      check ? el("div", { class: "note warn" }, el("strong", { text: t("patchCheck") }), el("p", { text: t("patchCheckBody", { a: check }) })) : null,
      el("div", null, bar, pane), el("p", { class: "muted", text: t("patchRead") }),
      !d.forward_patch || ["applied", "proved"].includes(st.state) ? null : command(d.cli_apply)
    ];
  }
  function diffNodes(text) {
    const out = [];
    let list = null, a = 0, b = 0;
    const line = (cls, no, sign, code) => list.appendChild(el("li", { class: cls }, el("span", { class: "ln", "aria-hidden": "true", text: no }), el("span", { class: "sg", text: sign }), el("span", { class: "cd", text: code })));
    for (const l of text.replace(/\n$/, "").split("\n")) {
      if (l.startsWith("diff --git ") || l.startsWith("--- ") || l.startsWith("index ")) { if (l.startsWith("diff")) list = null; continue; }
      if (l.startsWith("+++ ")) { out.push(el("div", { class: "file", text: l.slice(4).replace(/^b\//, "") })); list = el("ol"); out.push(list); continue; }
      if (!list) { list = el("ol"); out.push(list); }
      const h = /^@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(l);
      if (h) { a = +h[1]; b = +h[2]; line("hunk", "", "", "⋯"); }
      else if (l[0] === "+") line("add", b++, "+", l.slice(1));
      else if (l[0] === "-") line("del", a++, "−", l.slice(1));
      else { line("", b, "", l.slice(1)); a++; b++; }
    }
    return out;
  }

  function history(events) {
    if (!events.length) return null;
    return el("details", null, el("summary", { text: t("history") }), el("ul", { class: "hist" }, events.slice().reverse().map(e => el("li", null, el("time", { datetime: e.time, class: "muted", text: date(e.time) }), el("span", null, el("strong", { text: word("evidence", e.type) }), " ", el("span", { class: "muted", text: word("actor", e.actor_kind) }))))));
  }
  function approval(st) {
    const who = el("input", { type: "text", class: "input", autocomplete: "name" });
    const why = el("input", { type: "text", class: "input" });
    const slot = el("div");
    return el("details", null, el("summary", { text: t("approvalTitle") }),
      el("div", { class: "leg-body" }, el("p", { class: "muted", text: t("approvalBody") }), el("div", { class: "form-grid" }, field(t("approver"), who), field(t("reason"), why)),
        el("div", null, el("button", { type: "button", class: "btn main-btn", text: t("approve"), onClick: () => save(slot, "POST", "/api/steps/" + encodeURIComponent(st.id) + "/approve", { actor: who.value, reason: why.value }, st.version || 0, () => show()) })), slot));
  }

  /* ───────────── 5 vendors ───────────── */

  async function renderVendors() {
    const data = await get("/api/vendors");
    const frag = el("div");
    const list = data.vendors || [];
    if (!list.length) {
      frag.appendChild(statePage(t("vendorsNone"), t("vendorsNoneBody"), command("lockshift vendor add --help")));
      return frag;
    }
    frag.appendChild(pageHead(t("vendorsTitle"), t("vendorsSub")));
    frag.appendChild(el("ul", { class: "vlist" }, list.map(item => {
      const v = item.vendor;
      const letter = state.lang === "tr" ? item.questionnaire_tr : item.questionnaire_en;
      const status = v.status || "planned";
      const st = select(["planned", "contacted", "replied", "ready", "refused", "eol"].filter(s => word("vendor", s) !== word("vendor", status) || s === status).concat(["planned", "contacted", "replied", "ready", "refused", "eol"].includes(status) ? [] : [status]).map(s => [s, word("vendor", s)]), status);
      const ans = el("textarea", { class: "textarea" }, v.answer || "");
      const doc = el("input", { type: "text", class: "input", value: v.evidence || "" });
      const slot = el("div");
      const late = item.overdue ? -daysUntil(v.due, data.as_of) : 0;
      return el("li", { class: "panel vendor" },
        el("div", null, el("h2", { text: v.name }), v.product ? el("p", { text: v.product }) : null,
          el("div", { class: "meta" },
            tag(/ready$/.test(status) ? "ok" : /^refus/.test(status) || status === "eol" || item.overdue ? "warned" : "info", word("vendor", status)),
            v.asked_at ? el("span", { text: t("vAsked", { date: date(v.asked_at) }) }) : null,
            v.due ? el("span", { text: t("vDue", { date: date(v.due) }) }) : null,
            late > 0 ? el("span", { class: "late", text: t("vOverdue", { n: num(late) }) }) : null,
            v.contact ? el("span", { class: "wrap-any", text: v.contact }) : null)),
        el("div", null, el("h3", { text: t("vAnswer") }), el("blockquote", { class: "wrap-any" + (v.answer ? "" : " muted"), text: v.answer || t("vNoAnswer") }),
          v.evidence ? el("p", { class: "muted wrap-any", text: t("vProof") + ": " + v.evidence }) : null,
          el("details", null, el("summary", { text: t("vLetter") }), el("div", { class: "letter", text: letter }), el("button", { type: "button", class: "btn small", text: t("copy"), onClick: async e => { const b = e.target; if (await copyText(letter)) { b.textContent = t("copied"); window.setTimeout(() => { b.textContent = t("copy"); }, 1600); } } })),
          el("details", null, el("summary", { text: t("vRecord") }), el("div", { class: "edit leg-body" }, field(t("vStatus"), st), field(t("vAnswer"), ans), field(t("vProof"), doc),
            el("div", null, el("button", { type: "button", class: "btn small main-btn", text: t("save"), onClick: () => save(slot, "PATCH", "/api/vendors/" + encodeURIComponent(v.id), { status: st.value, answer: ans.value, evidence: doc.value }, item.version, () => show()) })), slot))));
    })));
    return frag;
  }

  /* ───────────── 6 evidence ───────────── */

  async function renderEvidence() {
    const [data] = await Promise.all([get("/api/evidence" + (state.evType ? "?type=" + encodeURIComponent(state.evType) : "")), state.plan ? null : getPlan()]);
    const ver = data.verification || {};
    const frag = el("div");
    if (!data.total && ver.valid) {
      frag.appendChild(statePage(t("evNone"), t("evNoneBody"), command("lockshift scan")));
      return frag;
    }
    frag.appendChild(pageHead(t("evTitle"), t("evSub")));
    const loose = !!data.detached_sig_unverified;
    frag.appendChild(el("section", { class: "panel" + (ver.valid ? "" : " bad") },
      el("div", { class: "verdict" + (ver.valid ? "" : " bad"), role: ver.valid ? null : "alert" }, lockArt(!ver.valid),
        el("h2", { text: t(ver.valid ? "evValid" : "evBad") }),
        el("p", { text: ver.valid ? t("evValidBody", { n: num(data.total) }) : ver.failed_line ? t("evBadLine", { n: ver.failed_line, m: ver.failed_line - 1 }) : t("evBadBody") })),
      ver.fork_detected ? el("div", { class: "note bad sect-gap", role: "alert", text: t("evFork") }) : null,
      !ver.valid && ver.error ? el("p", { class: "mono muted wrap-any", lang: "en", text: ver.error }) : null,
      el("dl", { class: "dl ev-facts" },
        el("dt", { text: t("evHead") }), el("dd", { class: "mono", text: ver.head_hash || "–" }),
        el("dt", { text: loose ? t("evUnpinned") : ver.signed ? t("evSigned") : t("evUnsigned") }), el("dd", { text: loose ? t("evUnpinnedHow") : "" })),
      ver.limitation ? el("details", null, el("summary", { text: t("evLimits") }), el("p", { class: "muted", lang: "en", text: ver.limitation })) : null));

    const entries = data.entries || [];
    const types = Object.keys(TEXT.en.evidence);
    frag.appendChild(el("div", { class: "filters one sect" }, select([["", t("evFilter") + ": " + t("all")]].concat(types.map(x => [x, word("evidence", x)])), state.evType, v => { state.evType = v; show(); }, t("evFilter"))));
    if (!entries.length) { frag.appendChild(el("div", { class: "note", text: t("listNone") })); return frag; }
    const fail = ver.valid ? 0 : ver.failed_line || 0;
    frag.appendChild(el("ol", { class: "chain" + (state.evType ? " loose" : ""), reversed: true }, entries.map((e, i) => {
      const cls = !fail ? "" : e.seq === fail ? " fail cut" : e.seq === fail - 1 ? " fail" : e.seq > fail ? " doubt" : "";
      const bad = e.type === "proof" && e.facts && e.facts.passed === false;
      return el("li", { class: "link" + cls, vars: { d: (0.05 * Math.min(i, 14)).toFixed(2) + "s" } },
        el("div", { class: "ring", "aria-hidden": "true" }, el("b", { text: e.seq })),
        el("div", null, el("div", { class: "panel block" },
          el("div", { class: "block-h" }, el("h3", { class: bad ? "t-warned" : null, text: word("evidence", e.type) }), el("time", { datetime: e.time, text: date(e.time, { hour: "2-digit", minute: "2-digit" }) })),
          el("p", { class: "wrap-any", text: subjectName(e.subject || "") }),
          el("p", { class: "sub", text: word("actor", e.actor_kind) }),
          el("details", null, el("summary", { text: t("evFacts") }),
            el("p", { class: "hash mono", text: "↓ " + String(e.prev_hash || "").replace("sha256:", "") }),
            el("pre", { class: "factsbox", tabindex: "0", text: JSON.stringify(e.facts || {}, null, 2) }))),
        e.seq === fail ? el("p", { class: "cuttxt", text: t("evBreakHere") }) : null));
    })));
    if (entries.length < data.total && !state.evType) frag.appendChild(el("p", { class: "muted", text: t("evShown", { n: num(entries.length) }) }));
    return frag;
  }

  /* ───────────── 7 knowledge ───────────── */

  async function renderKnowledge() {
    const data = await get("/api/knowledge");
    const frag = el("div");
    const items = data.items || [];
    const list = el("div");
    const cats = ["glossary", "algorithm", "profile", "deadline"];
    const chips = el("div", { class: "chips", role: "group" });
    const low = s => String(s || "").toLocaleLowerCase(state.lang);
    const view = it => {
      const title = state.lang === "tr" ? it.title_tr : it.title_en;
      const summary = state.lang === "tr" ? it.summary_tr : it.summary_en;
      if (it.category === "algorithm") {
        const m = /^Family (.*) · Quantum: (.*) · Classical: (.*) · Standard: (.*)$/.exec(it.summary_en) || [];
        return { title, lines: m.length ? [t("colQuantum") + ": " + word("quantum", m[2]), t("colToday") + ": " + word("classical", m[3]), t("kStandard") + ": " + m[4]] : [summary] };
      }
      if (it.category === "profile") {
        const m = /· KEX year: (\S+) · Sig year: (\S+?)\. ?([\s\S]*)$/.exec(it.summary_en);
        const y = v => (v === "null" ? "–" : v);
        return { title: title.replace(" (" + it.id + ")", ""), lines: m ? [t("kYears", { a: y(m[1]), b: y(m[2]) })] : [], note: m ? m[3] : summary };
      }
      if (it.category === "deadline") {
        const parts = it.title_en.split(" — ");
        return { title: date(parts[0]) + ", " + vendorShort(String(parts[1] || "").replace(/ \([^)]*\)$/, "")), lines: [known("deadline", it.id) ? word("deadline", it.id) : summary] };
      }
      if (known("glossary", it.id)) return { title: word("glossary", it.id)[0], lines: [word("glossary", it.id)[1]] };
      return { title, lines: [summary] };
    };
    const src = it => el("p", { class: "kb-src" }, el("span", { text: word("confidence", it.confidence) }), it.status && it.category !== "deadline" ? el("span", { text: word("kbStatus", it.status) }) : null, el("span", { text: t("kChecked", { date: date(it.checked || data.kb_date) }) }), sourceLink(it.source_url));
    const card = it => {
      const v = view(it);
      return el("li", { "data-pick": true }, el("h3", { text: v.title }), v.lines.map(l => el("p", { text: l })), v.note ? el("p", { class: "muted", lang: "en", title: state.lang === "tr" ? t("kEnglishNote") : null, text: v.note }) : null, src(it));
    };
    const basic = it => { const v = view(it); return el("li", { "data-pick": true }, el("h3", { text: v.title }), el("div", null, v.lines.map(l => el("p", { text: l })), src(it))); };
    const draw = () => {
      const q = low(state.kbQuery.trim());
      for (const b of chips.children) b.setAttribute("aria-pressed", String(!q && b.dataset.cat === state.kbCat));
      const hit = items.filter(it => q ? low([it.id, it.title_en, it.title_tr, it.summary_en, it.summary_tr, view(it).title].concat(view(it).lines).join(" ")).includes(q) : it.category === state.kbCat);
      clear(list);
      if (!hit.length) { list.appendChild(el("div", { class: "note", role: "status", text: t("kNone", { q: state.kbQuery }) })); return; }
      const g = hit.filter(i => i.category === "glossary"), rest = hit.filter(i => i.category !== "glossary");
      if (g.length) list.appendChild(el("ul", { class: "kb-basic" }, g.map(basic)));
      if (rest.length) list.appendChild(el("ul", { class: "kb-grid" }, rest.map(card)));
    };
    cats.forEach(c => chips.appendChild(el("button", { type: "button", class: "chip", "data-cat": c, text: word("kbCat", c), onClick: () => { state.kbCat = c; state.kbQuery = ""; search.value = ""; draw(); } })));
    const search = el("input", { type: "search", class: "input", id: "kb-search", value: state.kbQuery, placeholder: t("kSearch"), "aria-label": t("kSearch"), onInput: () => { state.kbQuery = search.value; draw(); } });
    add(frag, [pageHead(t("kTitle"), t("kSub")), el("div", { class: "kb-tools" }, search, chips), list]);
    draw();
    return frag;
  }

  /* ───────────── 8 settings and the three questions ───────────── */

  async function renderSettings() {
    const data = await get("/api/settings");
    const ws = data.workspace || {};
    const name = el("input", { type: "text", class: "input", value: ws.name || "" });
    const path = select([["solo", t("oSolo")], ["community", t("oComm")], ["company", t("oComp")]], ws.path);
    const kind = p => (p.binding ? t("sBinding") : p.binding_status === "unverified-secondary" ? t("sSecondary") : t("sNotBinding"));
    const prof = select((data.available_profiles || []).map(p => [p.id, p.name + " (" + kind(p) + ")"]), (ws.profiles || [])[0]);
    const regions = el("input", { type: "text", class: "input", value: (ws.regions || []).join(", ") });
    const slot = el("div");
    return el("div", null,
      pageHead(t("sTitle"), t("sSub")),
      el("div", { class: "panel" },
        el("div", { class: "form-grid" }, field(t("sName"), name), field(t("sPath"), path), field(t("sProfile"), prof), field(t("sRegions"), regions)),
        ws.path === "solo" ? el("p", { class: "sect-gap" }, el("label", { class: "check" }, el("input", { type: "checkbox", checked: state.showOptional, onChange: e => { state.showOptional = e.target.checked; store("lockshift-optional", e.target.checked ? "1" : "0"); renderFrame(); } }), t("sSoloMore"))) : null,
        el("div", { class: "row sect-gap" },
          el("button", { type: "button", class: "btn main-btn", text: t("sSave"), onClick: () => save(slot, "PATCH", "/api/settings", {
            name: name.value, path: path.value, regions: regions.value.split(",").map(s => s.trim()).filter(Boolean),
            profiles: [prof.value].concat((ws.profiles || []).slice(1).filter(p => p !== prof.value))
          }, data.version, async () => { await loadSession(); return show(); }) }),
          el("button", { type: "button", class: "btn", text: t("sQuestions"), onClick: openQuestions })), slot));
  }

  function openQuestions() {
    const s = state.session || {};
    const answers = [s.has_workspace && s.path ? s.path : "", "", (s.profiles || [])[0] || ""];
    const Q = [
      { q: "oQ1", opts: [["solo", "oSolo", "oSoloSub"], ["community", "oComm", "oCommSub"], ["company", "oComp", "oCompSub"], ["unknown", "oIdk", "oIdk1"]] },
      { q: "oQ2", opts: [["1y", "oY1", "oY1s"], ["5y", "oY5", "oY5s"], ["10y", "oY10", "oY10s"], ["15y", "oY15", "oY15s"], ["unknown", "oIdk", "oIdk2"]] },
      { q: "oQ3", opts: [["baseline-nist", "oNist", "oNistSub"], ["eu-roadmap", "oEu", "oAdvice"], ["tr-advisory", "oTr", "oTrSub"], ["de-bsi", "oDe", "oAdvice"], ["fr-anssi", "oFr", "oAdvice"], ["uk-ncsc", "oUk", "oAdvice"], ["us-cnsa-2", "oUs", "oUsSub"], ["unknown", "oIdk", "oIdk3"]] }
    ];
    openModal(t("oTitle"), body => {
      let i = 0;
      const slot = el("div");
      const draw = first => {
        const cur = Q[i];
        const nextBtn = el("button", { type: "button", class: "btn main-btn", disabled: !answers[i], text: i === 2 ? t("oFinish") : t("oNext"), onClick: forward });
        const group = el("fieldset", { class: "choices" }, el("legend", { text: t(cur.q) }), cur.opts.map(([v, a, b]) => {
          const input = el("input", { type: "radio", name: "q" + i, value: v, checked: answers[i] === v, onChange: () => { answers[i] = v; nextBtn.disabled = false; } });
          return el("label", { class: "choice" }, input, el("span", null, el("b", { text: t(a) }), el("span", { text: t(b) })));
        }));
        add(clear(body), [
          el("p", { class: "muted", text: t("oStep", { a: i + 1 }) }),
          el("div", { class: "qprog", "aria-hidden": "true" }, [0, 1, 2].map(n => el("i", { class: n <= i ? "on" : "" }))),
          group, slot,
          el("div", { class: "q-foot" }, el("button", { type: "button", class: "btn", disabled: i === 0, text: t("oBack"), onClick: () => { i--; draw(); } }), nextBtn)]);
        const f = body.querySelector("input:checked") || body.querySelector("input");
        if (f) f.focus({ preventScroll: first });
      };
      const forward = async () => {
        if (i < 2) { i++; draw(); return; }
        const body2 = { path: answers[0], secret_years: answers[1], profiles: answers[2] === "tr-advisory" ? ["baseline-nist", "tr-advisory"] : [answers[2]] };
        await save(slot, "PATCH", "/api/settings", body2, (state.session || {}).workspace_version || 0, async () => { closeModal(); await loadSession(); return go("overview"); });
      };
      draw(true);
    });
  }

  /* ───────────── dialog, keys, start ───────────── */

  function openModal(title, build) {
    const m = byId("modal");
    byId("modal-title").textContent = title;
    clear(byId("modal-body"));
    if (!m.open) m.showModal();
    build(byId("modal-body"));
  }
  function closeModal() { const m = byId("modal"); if (m.open) m.close(); }

  function openHelp() {
    const row = (keys, key) => [el("span", { class: "row" }, keys.map(k => el("kbd", { text: k }))), el("span", { text: t(key) })];
    openModal(t("helpTitle"), body => body.appendChild(el("div", { class: "keys" },
      row(["1", "…", "8"], "kNums"), row(["/"], "kSlash"), row(["j", "k"], "kJk"), row(["Enter"], "kEnter"), row(["Tab"], "kTab"), row(["?"], "kQ"), row(["Esc"], "kEsc"))));
  }

  function onKey(e) {
    if (byId("modal").open || e.ctrlKey || e.metaKey || e.altKey) return;
    const el0 = document.activeElement;
    if (el0 && /^(INPUT|TEXTAREA|SELECT)$/.test(el0.tagName)) return;
    if (e.key === "?") { e.preventDefault(); openHelp(); return; }
    if (e.key === "/") { const s = byId("map-search") || byId("kb-search"); if (s) { e.preventDefault(); s.focus(); } return; }
    if (/^[1-8]$/.test(e.key)) { go(VIEWS[Number(e.key) - 1]); return; }
    const rows = [...document.querySelectorAll("[data-pick]")];
    if ((e.key === "j" || e.key === "k") && rows.length) {
      e.preventDefault();
      state.picked = Math.max(0, Math.min(rows.length - 1, state.picked + (e.key === "j" ? 1 : -1)));
      rows.forEach((r, i) => r.classList.toggle("selected-row", i === state.picked));
      rows[state.picked].scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && state.picked >= 0 && rows[state.picked] && (el0 === document.body || el0.id === "main-content")) {
      const open = rows[state.picked].querySelector("[data-open]");
      if (open) { e.preventDefault(); open.click(); }
    }
  }

  async function loadSession() {
    state.session = await get("/api/session");
    state.csrf = state.session.csrf_token || "";
    renderFrame();
  }

  const RENDER = { overview: renderOverview, map: renderMap, plan: renderPlan, step: renderStep, vendors: renderVendors, evidence: renderEvidence, knowledge: renderKnowledge, settings: renderSettings };

  async function start() {
    const savedTheme = store("lockshift-theme");
    const saved = store("lockshift-lang");
    if (saved === "tr" || saved === "en") state.lang = saved;
    state.showOptional = store("lockshift-optional") === "1";
    applyTheme(savedTheme || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));

    byId("btn-lang-en").addEventListener("click", () => setLang("en"));
    byId("btn-lang-tr").addEventListener("click", () => setLang("tr"));
    byId("btn-theme").addEventListener("click", () => { applyTheme(state.theme === "dark" ? "light" : "dark"); store("lockshift-theme", state.theme); });
    byId("btn-help").addEventListener("click", openHelp);
    byId("btn-open-onboarding").addEventListener("click", openQuestions);
    byId("modal-close").addEventListener("click", closeModal);
    byId("modal").addEventListener("click", e => { if (e.target === byId("modal")) closeModal(); });
    byId("brand").addEventListener("click", e => { e.preventDefault(); go("overview"); });
    document.addEventListener("keydown", onKey);
    window.addEventListener("popstate", () => { if (readHash()) { renderFrame(); show({ enter: true, top: true }); } });

    try {
      await loadSession();
    } catch (e) {
      if (e.expired) { showExpired(); return; }
      clear(byId("view-root")).appendChild(el("div", { role: "alert" }, statePage(t("errTitle"), e.friendly ? e.message : t("errServer", { msg: e.message }), el("button", { type: "button", class: "btn main-btn", text: t("retry"), onClick: () => window.location.reload() }))));
      return;
    }
    if (!saved) { state.lang = state.session.lang === "tr" ? "tr" : "en"; }
    if (!readHash()) state.view = "overview";
    renderFrame();
    await show({ enter: true, first: true });
    if (state.session.onboarding_needed) openQuestions();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
