// Application shell: sign-in flows, navigation rail, top bar, vitals strip,
// live updates and the router.
import { h, clear, icon, api, get, post, put, session, onApi, toast, errorToast, field, val, showErrors, sparkline, fmtNum, seg, ApiError, secretDialog } from "./core.js";
import { enrollTOTP } from "./account.js";
import { dashboardPage } from "./pages/dashboard.js";
import { logsPage } from "./pages/logs.js";
import { queuePage } from "./pages/queue.js";
import { clientsPage } from "./pages/clients.js";
import { upstreamsPage } from "./pages/upstreams.js";
import { protectionPage } from "./pages/protection.js";
import { securityPage } from "./pages/security.js";
import { systemPage } from "./pages/system.js";

const NAV = [
  { path: "/", label: "Dashboard", icon: "dashboard", page: dashboardPage },
  { path: "/logs", label: "Delivery Logs", icon: "logs", page: logsPage },
  { path: "/queue", label: "Mail Queue", icon: "queue", page: queuePage },
  { path: "/clients", label: "Relay Clients", icon: "clients", page: clientsPage },
  { path: "/upstreams", label: "Upstream & Routing", icon: "upstream", page: upstreamsPage },
  { path: "/protection", label: "Protection Rules", icon: "protection", page: protectionPage },
  { path: "/security", label: "Security & Audit", icon: "security", page: securityPage },
  { divider: true },
  { path: "/system", label: "System & Updates", icon: "system", page: systemPage },
];

const app = document.getElementById("app");
let shell = null;
let stream = null;
let pageCleanup = null;

// ------------------------------------------------------------------ theme

export function applyTheme(pref) {
  try { localStorage.setItem("rhenium.theme", pref); } catch { /* ignore */ }
  let t = pref;
  if (t === "system") t = matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t === "light" ? "light" : "dark");
}

// ------------------------------------------------------------------ boot

async function boot() {
  onApi("unauthenticated", () => { session.csrf = null; stopStream(); showLogin(); });
  onApi("actionRequired", () => loadSession().then(route));
  try {
    const setup = await get("/setup", { public: true });
    session.instance = setup.instance;
    if (setup.required) return showSetup(setup);
  } catch (e) {
    return fatal(e);
  }
  if (location.pathname === "/setup") history.replaceState(null, "", "/");
  try {
    await loadSession();
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return showLogin();
    return fatal(e);
  }
  route();
}

async function loadSession() {
  const s = await get("/auth/session");
  setSession(s);
  return s;
}

function setSession(s) {
  session.data = s;
  session.csrf = s.csrf_token;
  session.user = s.user;
  session.perms = s.permissions;
  session.instance = s.instance;
  applyTheme(s.user.theme);
}

function fatal(e) {
  clear(app).append(h("div", { class: "auth" }, h("div", { class: "card" },
    h("img", { src: "/assets/logo-" + (document.documentElement.dataset.theme === "light" ? "light" : "dark") + ".svg", alt: "Rhenium Mail Gateway" }),
    h("h1", { text: "The gateway is not reachable" }), h("p", { class: "lead", text: e.message || "Try again in a moment." }),
    h("button", { class: "btn primary", onclick: () => location.reload(), text: "Try again" }))));
}

function logo() {
  return h("img", { src: "/assets/logo-" + (document.documentElement.dataset.theme === "light" ? "light" : "dark") + ".svg", alt: "Rhenium Mail Gateway" });
}

function authCard(title, lead, form, foot) {
  shell = null;
  clear(app).append(h("main", { class: "auth", id: "content" }, h("div", { class: "card" }, logo(), h("h1", { text: title }),
    lead ? h("p", { class: "lead", text: lead }) : null, form, foot ? h("div", { class: "foot" }, foot) : null)));
  const f = form.querySelector("input");
  f && f.focus();
}

function instanceLine() {
  const i = session.instance || {};
  return `${i.name || ""}${i.environment ? " · " + i.environment : ""} · ${i.version || ""}`;
}

// ------------------------------------------------------------------ setup, sign-in, MFA

function showSetup(info) {
  if (location.pathname !== "/setup") history.replaceState(null, "", "/setup");
  const token = field("setup_token", "Setup token", { mono: true, placeholder: "ABCDEF-GHIJKL-MNOPQR-STUVWX",
    hint: "Create it on the server: sudo rhenium admin setup-token" });
  const user = field("username", "Administrator user name", { autocomplete: "username", value: "admin" });
  const pw = field("password", "Password", { type: "password", autocomplete: "new-password", hint: `At least ${info.password_min_length} characters; a passphrase works well.` });
  const pw2 = field("password2", "Repeat password", { type: "password", autocomplete: "new-password" });
  const err = h("div", { class: "banner error", hidden: true });
  const btn = h("button", { class: "btn primary", type: "submit", text: "Create administrator" });
  const form = h("form", null, err, token, user, pw, pw2, btn);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.hidden = true;
    if (val(pw) !== val(pw2)) { showErrors(form, { fields: [{ field: "password2", message: "The passwords do not match." }] }); return; }
    btn.disabled = true;
    try {
      const s = await post("/setup", { setup_token: val(token), username: val(user), password: pw.input.value }, { public: true });
      setSession(s);
      history.replaceState(null, "", "/");
      route();
    } catch (ex) {
      const rest = showErrors(form, ex);
      if (rest.length) { err.hidden = false; err.textContent = rest.join(" "); }
    } finally { btn.disabled = false; }
  });
  authCard("Set up Rhenium", "Create the first administrator account. You will enroll two-factor authentication next.", form, instanceLine());
}

function showLogin(message) {
  const user = field("username", "User name", { autocomplete: "username" });
  const pw = field("password", "Password", { type: "password", autocomplete: "current-password" });
  const err = h("div", { class: "banner error", hidden: !message, text: message || "" });
  const btn = h("button", { class: "btn primary", type: "submit", text: "Sign in" });
  const form = h("form", null, err, user, pw, btn);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    btn.disabled = true;
    err.hidden = true;
    try {
      const r = await post("/auth/login", { username: val(user), password: pw.input.value }, { public: true });
      if (r.mfa_required) return showMFA(r.challenge);
      setSession(r);
      route();
    } catch (ex) {
      err.hidden = false;
      err.textContent = ex.message;
      pw.input.value = "";
      pw.input.focus();
    } finally { btn.disabled = false; }
  });
  authCard("Sign in", null, form, instanceLine());
}

function showMFA(challenge) {
  const code = field("code", "Authenticator code", { mono: true, inputmode: "numeric", autocomplete: "one-time-code", placeholder: "123456",
    hint: "Enter the 6-digit code from your authenticator app, or one of your recovery codes." });
  const err = h("div", { class: "banner error", hidden: true });
  const btn = h("button", { class: "btn primary", type: "submit", text: "Verify" });
  const form = h("form", null, err, code, btn);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    btn.disabled = true;
    try {
      const s = await post("/auth/mfa", { challenge, code: val(code) }, { public: true });
      setSession(s);
      route();
    } catch (ex) {
      if (ex.status === 401 && ex.type !== "unauthenticated") { err.hidden = false; err.textContent = ex.message; }
      else { err.hidden = false; err.textContent = ex.message; }
      code.input.value = "";
      code.input.focus();
    } finally { btn.disabled = false; }
  });
  authCard("Two-factor authentication", null, form, h("a", { href: "/", text: "Back to sign-in", onclick: (e) => { e.preventDefault(); showLogin(); } }));
}

function showPasswordChange() {
  const cur = field("current_password", "Current or temporary password", { type: "password", autocomplete: "current-password" });
  const next = field("new_password", "New password", { type: "password", autocomplete: "new-password", hint: "At least 15 characters." });
  const btn = h("button", { class: "btn primary", type: "submit", text: "Change password" });
  const err = h("div", { class: "banner error", hidden: true });
  const form = h("form", null, err, cur, next, btn);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    btn.disabled = true;
    try {
      const s = await post("/auth/password", { current_password: cur.input.value, new_password: next.input.value });
      setSession(s);
      toast("Password changed.");
      route();
    } catch (ex) {
      const rest = showErrors(form, ex);
      if (rest.length) { err.hidden = false; err.textContent = rest.join(" "); }
    } finally { btn.disabled = false; }
  });
  authCard("Choose a new password", "Your password was set by an administrator. Choose your own before you continue.", form, signOutLink());
}

function signOutLink() {
  return h("a", { href: "/", text: "Sign out", onclick: async (e) => { e.preventDefault(); await post("/auth/logout").catch(() => {}); session.csrf = null; showLogin(); } });
}

function showEnrollment() {
  const box = h("div");
  authCard("Enroll two-factor authentication", "Two-factor authentication is required for administrators of this gateway.", box, signOutLink());
  enrollTOTP(box, async () => { await loadSession(); route(); });
}

// ------------------------------------------------------------------ shell

function buildShell() {
  const nav = h("nav", { "aria-label": "Main" });
  for (const item of NAV) {
    if (item.divider) { nav.append(h("hr")); continue; }
    const a = h("a", { href: item.path, "data-path": item.path }, icon(item.icon), h("span", { class: "label", text: item.label }));
    a.title = item.label;
    a.addEventListener("click", (e) => { if (e.metaKey || e.ctrlKey) return; e.preventDefault(); navigate(item.path); });
    nav.append(a);
  }
  let collapsed = false;
  try { collapsed = localStorage.getItem("rhenium.rail") === "collapsed"; } catch { /* ignore */ }
  const collapseBtn = h("button", { class: "collapse", type: "button" });
  const brand = h("div", { class: "brand" }, h("img", { class: "lockup", src: "/assets/logo-dark.svg", alt: "Rhenium Mail Gateway" }),
    h("img", { class: "mark", src: "/assets/logo-mark.svg", alt: "Rhenium" }));
  const rail = h("aside", { class: "rail" }, brand, nav, collapseBtn);
  const topbar = h("header", { class: "topbar" });
  const vitals = h("div", { class: "vitals", "aria-label": "Vitals", role: "region" });
  const content = h("main", { class: "content", id: "content", tabindex: "-1" });
  const root = h("div", { class: "shell" + (collapsed ? " collapsed" : "") }, rail, h("div", { class: "main" }, topbar, vitals, content));
  const setCollapse = () => {
    clear(collapseBtn).append(icon(collapsed ? "expand" : "collapse"), collapsed ? "" : h("span", { class: "label", text: "Collapse" }));
    collapseBtn.setAttribute("aria-label", collapsed ? "Expand navigation" : "Collapse navigation");
  };
  collapseBtn.addEventListener("click", () => {
    collapsed = !collapsed;
    root.classList.toggle("collapsed", collapsed);
    try { localStorage.setItem("rhenium.rail", collapsed ? "collapsed" : "expanded"); } catch { /* ignore */ }
    setCollapse();
  });
  setCollapse();
  clear(app).append(root);
  shell = { root, nav, topbar, vitals, content, brand };
  renderTopbar();
  initVitals();
  startStream();
}

function updateBrand() {
  if (!shell) return;
  const light = document.documentElement.dataset.theme === "light";
  shell.brand.querySelector(".lockup").src = "/assets/logo-" + (light ? "light" : "dark") + ".svg";
}

function renderTopbar() {
  const s = session.data;
  const u = s.user;
  const initials = (u.display_name || u.username).split(/[\s._@-]+/).filter(Boolean).slice(0, 2).map((x) => x[0].toUpperCase()).join("");
  const update = h("a", { class: "update", href: "/system", hidden: true, onclick: (e) => { e.preventDefault(); navigate("/system"); } });
  const menu = h("div", { class: "menu", hidden: true, role: "menu" });
  const themeSeg = seg([["dark", "Dark"], ["light", "Light"], ["system", "System"]], u.theme, async (t) => {
    applyTheme(t);
    updateBrand();
    try { await put("/auth/preferences", { theme: t }); session.user.theme = t; } catch (e) { errorToast(e); }
  });
  themeSeg.classList.add("seg");
  menu.append(h("div", { class: "small muted", style: { padding: "6px 10px 2px" }, text: "Theme" }), themeSeg, h("hr"),
    h("button", { role: "menuitem", onclick: () => { menu.hidden = true; navigate("/security/account"); } }, icon("user"), "Account and two-factor"),
    h("button", { role: "menuitem", onclick: async () => { await post("/auth/logout").catch(() => {}); session.csrf = null; stopStream(); showLogin(); } }, icon("logout"), "Sign out"));
  const btn = h("button", { type: "button", "aria-haspopup": "menu", "aria-expanded": "false" }, h("span", { class: "avatar", text: initials || "?" }),
    h("span", null, h("div", { text: u.display_name || u.username }), h("div", { class: "role", text: roleLabel(u.role) })));
  btn.addEventListener("click", (e) => { e.stopPropagation(); menu.hidden = !menu.hidden; btn.setAttribute("aria-expanded", String(!menu.hidden)); });
  document.addEventListener("click", (e) => { if (!menu.contains(e.target)) { menu.hidden = true; btn.setAttribute("aria-expanded", "false"); } });
  const inst = s.instance;
  clear(shell.topbar).append(h("span", { class: "instance", text: inst.name }), inst.environment ? h("span", { class: "env", text: inst.environment }) : null,
    h("span", { class: "spacer" }), update, h("div", { class: "usermenu" }, btn, menu));
  shell.update = update;
  get("/system/update").then((st) => showUpdate(st)).catch(() => {});
}

function showUpdate(st) {
  if (!shell || !st || !st.update_available) return;
  shell.update.hidden = false;
  shell.update.textContent = `Version ${st.latest_version} available`;
}

function roleLabel(r) { return { admin: "Administrator", operator: "Operator", auditor: "Auditor" }[r] || r; }

// ------------------------------------------------------------------ vitals strip

const hist = { thr: [], depth: [], err: [] };
let lastBreakers = 0;

async function initVitals() {
  renderVitals(null);
  try {
    const [thr, depth, sum] = await Promise.all([get("/dashboard/series?metric=throughput&range=1h"), get("/dashboard/series?metric=queue_depth&range=1h"), get("/dashboard/summary")]);
    hist.thr = thr.points.slice(-30).map((p) => p.v[0]);
    hist.depth = depth.points.slice(-30).map((p) => p.v.reduce((a, b) => a + b, 0));
    hist.err = [];
    lastBreakers = sum.breakers.length;
    renderVitals(sum);
  } catch (e) { /* the stream fills in */ }
}

function renderVitals(sum) {
  if (!shell) return;
  const q = sum ? sum.queue : null;
  const depth = q ? q.queued + q.delivering + q.deferred + q.quarantined + q.dlq : null;
  const er = sum ? sum.error_rate.value * 100 : null;
  const open = sum ? sum.breakers.filter((b) => b.state === "open").length : null;
  const half = sum ? sum.breakers.length - open : 0;
  const v = (label, value, unit, spark, href, cls) => h("a", { class: "vital" + (cls ? " " + cls : ""), href, onclick: (e) => { e.preventDefault(); navigate(href); } },
    h("div", null, h("div", { class: "k", text: label }), h("div", { class: "v" }, value === null ? "–" : value, h("small", { text: unit }))), spark);
  clear(shell.vitals).append(
    v("Throughput", sum ? fmtNum(sum.throughput.accepted_per_min, 1) : null, "msg/min", sparkline(hist.thr, "var(--rh-arc)"), "/"),
    v("Queue depth", depth === null ? null : fmtNum(depth), depth === 1 ? "message" : "messages", sparkline(hist.depth, "var(--rh-neutral)"), "/queue",
      q && q.dlq > 0 ? "warn" : ""),
    v("Error rate", er === null ? null : fmtNum(er, 1), "% · 1 h", sparkline(hist.err, "var(--rh-danger)"), "/logs", er > 5 ? "warn" : ""),
    v("Circuit breakers", open === null ? null : (open ? `${open} open` : "All closed"), half ? `${half} half-open` : "", breakerFigure(open), "/protection", open ? "alarm" : ""));
  const pc = shell.nav.querySelector('[data-path="/protection"]');
  pc.querySelector(".count")?.remove();
  if (open) pc.append(h("span", { class: "count", text: String(open), "aria-label": `${open} open circuit breakers` }));
}

function breakerFigure(open) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 112 32");
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  // a switch: closed is a straight line, open lifts the blade
  p.setAttribute("d", open ? "M8 22h30l24-16M72 22h32" : "M8 22h96");
  p.setAttribute("fill", "none");
  p.setAttribute("stroke", open ? "var(--rh-quarantine)" : "var(--rh-success)");
  p.setAttribute("stroke-width", "2");
  p.setAttribute("stroke-linecap", "square");
  s.append(p);
  return s;
}

function onTick(d) {
  hist.thr.push(d.throughput.accepted_per_min); if (hist.thr.length > 30) hist.thr.shift();
  const q = d.queue;
  hist.depth.push(q.queued + q.delivering + q.deferred + q.quarantined + q.dlq); if (hist.depth.length > 30) hist.depth.shift();
  hist.err.push(d.error_rate.value * 100); if (hist.err.length > 30) hist.err.shift();
  renderVitals(d);
  document.dispatchEvent(new CustomEvent("rhenium:tick", { detail: d }));
}

// ------------------------------------------------------------------ live stream

function startStream() {
  stopStream();
  stream = new EventSource("/api/v1/stream");
  stream.addEventListener("tick", (e) => onTick(JSON.parse(e.data)));
  stream.addEventListener("breaker", (e) => {
    const d = JSON.parse(e.data);
    toast(d.summary || `Circuit breaker ${d.state} for ${d.client_name}.`, d.state === "open" ? "error" : undefined);
    document.dispatchEvent(new CustomEvent("rhenium:breaker", { detail: d }));
  });
  stream.addEventListener("upstream", (e) => { const d = JSON.parse(e.data); toast(d.summary, d.state === "down" ? "error" : undefined); });
  stream.addEventListener("update", () => get("/system/update").then(showUpdate).catch(() => {}));
  stream.addEventListener("notice", (e) => { const d = JSON.parse(e.data); if (d.severity !== "info") toast(d.summary, d.severity === "critical" ? "error" : undefined); });
  stream.addEventListener("session", (e) => {
    const d = JSON.parse(e.data);
    if (d.state === "expiring") toast("Your session expires in about two minutes. Continue working to keep it active.");
    if (d.state === "revoked") { stopStream(); showLogin("Your session ended. Sign in again."); }
  });
}

function stopStream() { if (stream) { stream.close(); stream = null; } }

// ------------------------------------------------------------------ router

export function navigate(path, replace) {
  if (replace) history.replaceState(null, "", path); else history.pushState(null, "", path);
  route();
}

window.addEventListener("popstate", () => route());

async function route() {
  if (!session.csrf) return showLogin();
  const s = session.data;
  if (s.user.must_change_password) return showPasswordChange();
  if (s.mfa_enrollment_required) return showEnrollment();
  if (!shell) buildShell();
  updateBrand();
  const path = location.pathname;
  const item = NAV.filter((n) => !n.divider).sort((a, b) => b.path.length - a.path.length).find((n) => n.path === "/" ? path === "/" : path === n.path || path.startsWith(n.path + "/"));
  shell.nav.querySelectorAll("a").forEach((a) => a.removeAttribute("aria-current"));
  if (!item) { renderNotFound(); return; }
  shell.nav.querySelector(`[data-path="${item.path}"]`).setAttribute("aria-current", "page");
  document.title = `${item.label} · ${session.instance.name} · Rhenium`;
  if (pageCleanup) { try { pageCleanup(); } catch { /* ignore */ } pageCleanup = null; }
  clear(shell.content);
  try {
    pageCleanup = (await item.page(shell.content, { path, params: new URLSearchParams(location.search), navigate })) || null;
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 401)) {
      shell.content.append(h("div", { class: "banner error" }, h("strong", { text: "This page could not be loaded." }), e.message));
    }
  }
}

function renderNotFound() {
  clear(shell.content).append(h("div", { class: "empty" }, h("h1", { text: "Page not found" }), h("p", { text: "The address does not match a page of the gateway." }),
    h("button", { class: "btn primary", onclick: () => navigate("/"), text: "Open the dashboard" })));
}

boot();
