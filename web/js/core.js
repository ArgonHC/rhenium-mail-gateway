// Core helpers: DOM construction, icons, API client, overlays, formatting.
// No third-party code; all text is inserted as text nodes.

export const SVGNS = "http://www.w3.org/2000/svg";

/** h builds an element. attrs: class, text, on<event>, style (object), data/aria via plain names. */
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) applyAttrs(el, attrs);
  append(el, children);
  return el;
}

function applyAttrs(el, attrs) {
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k === "style") for (const [p, x] of Object.entries(v)) el.style.setProperty(p, x);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = !!v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
}

export function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === undefined || c === null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function svg(tag, attrs, ...children) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null) continue;
    if (k === "class") el.setAttribute("class", v);
    else if (k === "text") el.textContent = v;
    else el.setAttribute(k, String(v));
  }
  for (const c of children.flat(Infinity)) if (c) el.append(c);
  return el;
}

export function clear(el) { while (el.firstChild) el.firstChild.remove(); return el; }

// ------------------------------------------------------------------ icons (20 px grid, 1.5 px stroke, square caps)

const ICONS = {
  dashboard: "M3 3h6v8H3zM11 3h6v5h-6zM11 10h6v7h-6zM3 13h6v4H3z",
  logs: "M4 4h12M4 8h12M4 12h8M4 16h10",
  queue: "M3 5h14v4H3zM3 11h14v4H3zM6 7h.01M6 13h.01",
  clients: "M3 4h6v5H3zM11 4h6v5h-6zM3 12h6v5H3zM11 12h6v5h-6z",
  upstream: "M3 10h9M9 6l4 4-4 4M15 3v14",
  protection: "M10 2.5l6.5 3.75v7.5L10 17.5l-6.5-3.75v-7.5zM10 7.5v3M10 13v.01",
  security: "M5 9V6.5a5 5 0 0110 0V9M4 9h12v8H4zM10 12v2",
  system: "M10 7a3 3 0 100 6 3 3 0 000-6zM10 2v2.5M10 15.5V18M2 10h2.5M15.5 10H18M4.3 4.3l1.8 1.8M13.9 13.9l1.8 1.8M4.3 15.7l1.8-1.8M13.9 6.1l1.8-1.8",
  close: "M5 5l10 10M15 5L5 15",
  copy: "M7 7h9v10H7zM4 13V3h9",
  collapse: "M12 5l-5 5 5 5",
  expand: "M8 5l5 5-5 5",
  plus: "M10 4v12M4 10h12",
  download: "M10 3v10M6 9l4 4 4-4M4 17h12",
  refresh: "M16 10a6 6 0 11-1.8-4.3M16 3v4h-4",
  logout: "M8 4H4v12h4M12 6l4 4-4 4M16 10H8",
  user: "M10 10a3.5 3.5 0 100-7 3.5 3.5 0 000 7zM3.5 17a6.5 6.5 0 0113 0",
};

export function icon(name, label) {
  const s = svg("svg", { viewBox: "0 0 20 20", fill: "none", stroke: "currentColor", "stroke-width": "1.5", "stroke-linecap": "square",
    "stroke-linejoin": "miter", "aria-hidden": label ? null : "true", role: label ? "img" : null, "aria-label": label || null },
    svg("path", { d: ICONS[name] || "" }));
  return s;
}

// Status glyphs (§3.3): never color alone.
const GLYPHS = {
  success: () => svg("circle", { cx: 5, cy: 5, r: 4.5, fill: "currentColor" }),
  warning: () => [svg("circle", { cx: 5, cy: 5, r: 4, fill: "none", stroke: "currentColor", "stroke-width": 1.2 }), svg("path", { d: "M5 1a4 4 0 010 8z", fill: "currentColor" })],
  danger: () => svg("path", { d: "M1.5 1.5l7 7M8.5 1.5l-7 7", stroke: "currentColor", "stroke-width": 1.8 }),
  quarantine: () => svg("path", { d: "M5 0.5l4 2.25v4.5L5 9.5 1 7.25v-4.5z", fill: "currentColor" }),
  neutral: () => svg("circle", { cx: 5, cy: 5, r: 3.8, fill: "none", stroke: "currentColor", "stroke-width": 1.3 }),
  info: () => svg("circle", { cx: 5, cy: 5, r: 4.5, fill: "currentColor" }),
};

const STATUS = {
  delivered: "success", up: "success", active: "success", success: "success", sent: "success", closed: "success", valid: "success", ok: "success", pass: "success", signed: "success",
  deferred: "warning", half_open: "warning", degraded: "warning", staged: "warning", rate_limited: "warning", expiring: "warning", denied: "warning", pending: "warning",
  failed: "danger", rejected: "danger", dlq: "danger", down: "danger", failure: "danger", invalid: "danger", fail: "danger", error: "danger",
  open: "quarantine", quarantined: "quarantine", suppressed: "quarantine",
  queued: "neutral", delivering: "neutral", sandboxed: "neutral", unknown: "neutral", retired: "neutral", disabled: "neutral", accepted: "neutral",
  purged: "neutral", released: "neutral", expired: "danger", unsigned: "neutral", skipped: "neutral", dry_run: "neutral",
};

const LABELS = { half_open: "Half-open", dlq: "Dead letter", dry_run: "Dry run", rate_limited: "Rate limited" };

export function statusKind(state) { return STATUS[state] || "neutral"; }

export function pill(state, label) {
  const kind = statusKind(state);
  return h("span", { class: "pill s-" + kind }, svg("svg", { viewBox: "0 0 10 10", "aria-hidden": "true" }, GLYPHS[kind]()),
    label || LABELS[state] || sentence(state));
}

export function sentence(s) {
  if (!s) return "";
  s = String(s).replaceAll("_", " ");
  return s.charAt(0).toUpperCase() + s.slice(1);
}

export function codeChip(code, text) {
  if (code === null || code === undefined) return h("span", { class: "muted", text: "–" });
  const c = Number(code);
  const kind = c >= 500 ? "danger" : c >= 400 ? "warning" : "success";
  return h("span", { class: "chip", style: { "--c": `var(--rh-${kind})` }, title: text || null, text: String(code) });
}

// ------------------------------------------------------------------ formatting

const dtf = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const tf = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const nf = new Intl.NumberFormat();

export function fmtTime(ts) { if (!ts) return "–"; const d = new Date(ts); return isNaN(d) ? "–" : dtf.format(d); }
export function fmtClock(ts) { return ts ? tf.format(new Date(ts)) : "–"; }
export function fmtNum(n, digits) {
  if (n === null || n === undefined) return "–";
  return digits !== undefined ? new Intl.NumberFormat(undefined, { maximumFractionDigits: digits, minimumFractionDigits: digits }).format(n) : nf.format(n);
}
export function fmtBytes(n) {
  if (n === null || n === undefined) return "–";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${fmtNum(n, i === 0 ? 0 : 1)} ${u[i]}`;
}
export function fmtAgo(ts) {
  if (!ts) return "–";
  const s = Math.round((Date.now() - new Date(ts)) / 1000);
  if (s < 0) return "in " + fmtDur(-s);
  if (s < 45) return "just now";
  return fmtDur(s) + " ago";
}
export function fmtDur(s) {
  if (s < 90) return `${s} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86400)} d`;
}
export function mono(text, title) { return h("span", { class: "mono", title: title || null, text: text ?? "–" }); }

// ------------------------------------------------------------------ API client

export class ApiError extends Error {
  constructor(status, problem) {
    super(problem?.detail || problem?.title || `HTTP ${status}`);
    this.status = status;
    this.problem = problem || {};
  }
  get fields() { return this.problem.errors || []; }
  get type() { return (this.problem.type || "").replace("urn:rhenium:problem:", ""); }
}

export const session = { csrf: null, user: null, perms: {}, instance: {}, data: null };
const listeners = { unauthenticated: [], actionRequired: [] };
export function onApi(evt, fn) { listeners[evt].push(fn); }

export async function api(method, path, body, opts = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && session.csrf) headers["X-CSRF-Token"] = session.csrf;
  if (opts.ifMatch) headers["If-Match"] = `"${opts.ifMatch}"`;
  const res = await fetch("/api/v1" + path, { method, headers, credentials: "same-origin", cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body) });
  if (res.status === 204) return null;
  const ct = res.headers.get("Content-Type") || "";
  const data = ct.includes("json") ? await res.json().catch(() => null) : await res.text();
  if (res.ok) return data;
  const err = new ApiError(res.status, typeof data === "object" ? data : { detail: String(data || res.statusText) });
  if (res.status === 401 && err.type === "unauthenticated" && !opts.public) {
    listeners.unauthenticated.forEach((f) => f());
  }
  if (res.status === 403 && err.type === "step-up-required" && !opts.noStepUp) {
    const ok = await stepUpDialog();
    if (ok) return api(method, path, body, { ...opts, noStepUp: true });
  }
  if (res.status === 403 && err.type === "action-required") listeners.actionRequired.forEach((f) => f());
  throw err;
}

export const get = (p, o) => api("GET", p, undefined, o);
export const post = (p, b, o) => api("POST", p, b ?? {}, o);
export const patch = (p, b, o) => api("PATCH", p, b, o);
export const put = (p, b, o) => api("PUT", p, b, o);
export const del = (p, o) => api("DELETE", p, undefined, o);

export function qs(params) {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => u.append(k, x)); else u.set(k, v);
  }
  const s = u.toString();
  return s ? "?" + s : "";
}

// Downloads a file from an authenticated GET (exports, message bodies).
export async function download(path, fallbackName) {
  const res = await fetch("/api/v1" + path, { credentials: "same-origin", cache: "no-store" });
  if (!res.ok) {
    const p = await res.json().catch(() => ({}));
    const err = new ApiError(res.status, p);
    if (res.status === 403 && err.type === "step-up-required" && await stepUpDialog()) return download(path, fallbackName);
    throw err;
  }
  const blob = await res.blob();
  const cd = res.headers.get("Content-Disposition") || "";
  const m = /filename="([^"]+)"/.exec(cd);
  const a = h("a", { href: URL.createObjectURL(blob), download: m ? m[1] : fallbackName });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

// ------------------------------------------------------------------ toasts

export function toast(message, kind) {
  const box = document.getElementById("toasts");
  const close = h("button", { class: "iconbtn", "aria-label": "Dismiss", onclick: () => t.remove() }, icon("close"));
  const t = h("div", { class: "toast" + (kind === "error" ? " error" : "") }, h("span", { text: message }), close);
  box.append(t);
  if (kind !== "error") setTimeout(() => t.remove(), 6000);
}

export function errorToast(e) {
  if (e instanceof ApiError && e.status === 401) return;
  toast(e instanceof ApiError ? e.message : "The request failed. Check the connection to the gateway.", "error");
}

// ------------------------------------------------------------------ overlays

let overlayStack = [];

function trapFocus(container, e) {
  if (e.key !== "Tab") return;
  const f = [...container.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')].filter((x) => !x.disabled && x.offsetParent !== null);
  if (!f.length) return;
  const first = f[0], last = f[f.length - 1];
  if (e.shiftKey && document.activeElement === first) { last.focus(); e.preventDefault(); }
  else if (!e.shiftKey && document.activeElement === last) { first.focus(); e.preventDefault(); }
}

function openOverlay(panel, onClose) {
  const prev = document.activeElement;
  const scrim = h("div", { class: "scrim" });
  const close = () => {
    scrim.remove(); panel.remove();
    overlayStack = overlayStack.filter((o) => o.panel !== panel);
    document.removeEventListener("keydown", onKey, true);
    if (prev && prev.focus) prev.focus();
    onClose && onClose();
  };
  const onKey = (e) => {
    if (overlayStack[overlayStack.length - 1]?.panel !== panel) return;
    if (e.key === "Escape") { e.preventDefault(); close(); }
    trapFocus(panel, e);
  };
  scrim.addEventListener("click", close);
  document.addEventListener("keydown", onKey, true);
  document.body.append(scrim, panel);
  overlayStack.push({ panel, close });
  requestAnimationFrame(() => {
    const f = panel.querySelector("[autofocus], input, select, textarea, button.primary, .body button, button");
    f && f.focus();
  });
  return close;
}

/** drawer opens the 480 px inspector. Returns { body, footer, close, setTitle }. */
export function drawer(title, opts = {}) {
  const titleEl = h("h2", { text: title });
  const body = h("div", { class: "body" });
  const footer = h("footer");
  const panel = h("aside", { class: "drawer" + (opts.wide ? " wide" : ""), role: "dialog", "aria-modal": "true", "aria-label": title },
    h("header", null, titleEl, h("button", { class: "iconbtn", "aria-label": "Close", onclick: () => close() }, icon("close"))), body, footer);
  const close = openOverlay(panel, opts.onClose);
  return { body, footer, close, setTitle: (t) => { titleEl.textContent = t; } };
}

/** dialog opens a modal. buttons: [{label, kind, action(close) -> bool|Promise}] */
export function dialog(title, content, buttons) {
  const footer = h("footer");
  const body = h("div", { class: "body" }, content);
  const panel = h("div", { class: "dialog", role: "dialog", "aria-modal": "true", "aria-label": title }, h("header", null, h("h2", { text: title })), body, footer);
  const close = openOverlay(panel);
  for (const b of buttons || [{ label: "Close" }]) {
    const btn = h("button", { class: "btn " + (b.kind || ""), type: "button", text: b.label });
    btn.addEventListener("click", async () => {
      if (!b.action) return close();
      btn.disabled = true;
      try { if ((await b.action(close)) !== false) close(); } catch (e) { errorToast(e); } finally { btn.disabled = false; }
    });
    footer.append(btn);
  }
  return { close, body };
}

/** confirm repeats the exact action on the button ("Purge 37 messages"). */
export function confirmAction(title, text, actionLabel, danger = true) {
  return new Promise((resolve) => {
    let done = false;
    const d = dialog(title, h("p", { text }), [
      { label: "Cancel", action: () => { done = true; resolve(false); } },
      { label: actionLabel, kind: danger ? "danger" : "primary", action: () => { done = true; resolve(true); } },
    ]);
    const obs = new MutationObserver(() => { if (!document.body.contains(d.body)) { obs.disconnect(); if (!done) resolve(false); } });
    obs.observe(document.body, { childList: true });
  });
}

/** secretDialog shows a generated value once with an explicit confirmation. */
export function secretDialog(title, intro, value, extra) {
  const copy = h("button", { class: "iconbtn", "aria-label": "Copy", onclick: () => copyText(value) }, icon("copy"));
  const ack = h("input", { type: "checkbox", id: "secret-ack" });
  const content = h("div", null, h("p", { text: intro }), h("div", { class: "secret" }, h("span", { text: value }), copy), extra || null,
    h("label", { class: "check", for: "secret-ack", style: { "margin-top": "14px" } }, ack, "I have stored this value. It will not be shown again."));
  return new Promise((resolve) => {
    dialog(title, content, [{ label: "Done", kind: "primary", action: () => { if (!ack.checked) { toast("Confirm that you stored the value first."); return false; } resolve(); } }]);
  });
}

export async function copyText(v) {
  try { await navigator.clipboard.writeText(v); toast("Copied to the clipboard."); }
  catch { toast("Copying is not available in this browser context; select the text instead.", "error"); }
}

/** stepUpDialog asks for the password (and TOTP) to open a 10-minute window. */
export function stepUpDialog() {
  return new Promise((resolve) => {
    const pw = h("input", { type: "password", id: "su-pw", autocomplete: "current-password", autofocus: true });
    const code = h("input", { type: "text", id: "su-code", inputmode: "numeric", autocomplete: "one-time-code", class: "mono", placeholder: "123456" });
    const err = h("div", { class: "error" });
    const mfa = !!session.user?.mfa_enabled;
    let settled = false;
    const content = h("form", { onsubmit: (e) => e.preventDefault() },
      h("p", { class: "secondary", text: "This action needs a recent confirmation. Enter your password" + (mfa ? " and the current code from your authenticator app." : ".") }),
      h("div", { class: "field" }, h("label", { for: "su-pw", text: "Password" }), pw),
      mfa ? h("div", { class: "field" }, h("label", { for: "su-code", text: "Authenticator code" }), code) : null, err);
    const d = dialog("Confirm it is you", content, [
      { label: "Cancel", action: () => { settled = true; resolve(false); } },
      { label: "Confirm", kind: "primary", action: async () => {
        try {
          const r = await api("POST", "/auth/step-up", { password: pw.value, code: code.value }, { noStepUp: true });
          if (session.data) session.data.step_up_until = r.step_up_until;
          settled = true; resolve(true); return true;
        } catch (e) { err.textContent = e.message; return false; }
      } },
    ]);
    const obs = new MutationObserver(() => { if (!document.body.contains(d.body)) { obs.disconnect(); if (!settled) resolve(false); } });
    obs.observe(document.body, { childList: true });
  });
}

// ------------------------------------------------------------------ forms

/** field builds a labelled input. opts: type, value, hint, options [[value,label]], placeholder, mono, required. */
export function field(name, label, opts = {}) {
  const id = "f-" + name.replace(/[^a-z0-9]/gi, "-") + "-" + Math.random().toString(36).slice(2, 7);
  let input;
  if (opts.options) {
    input = h("select", { id, name });
    for (const [v, l] of opts.options) input.append(h("option", { value: v, text: l }));
    input.value = opts.value ?? "";
  } else if (opts.type === "textarea") {
    input = h("textarea", { id, name, placeholder: opts.placeholder, rows: opts.rows || 5, spellcheck: "false" });
    input.value = opts.value ?? "";
  } else if (opts.type === "checkbox") {
    input = h("input", { type: "checkbox", id, name, checked: !!opts.value });
    const wrap = h("div", { class: "field", "data-field": name }, h("label", { class: "check", for: id }, input, h("span", null, label, opts.hint ? h("div", { class: "hint", text: opts.hint }) : null)),
      h("div", { class: "error", hidden: true }));
    wrap.input = input;
    return wrap;
  } else {
    input = h("input", { type: opts.type || "text", id, name, placeholder: opts.placeholder, autocomplete: opts.autocomplete || "off",
      class: opts.mono ? "mono" : null, inputmode: opts.inputmode, min: opts.min, max: opts.max, spellcheck: "false" });
    input.value = opts.value ?? "";
  }
  const wrap = h("div", { class: "field", "data-field": name }, h("label", { for: id, text: label }), input,
    opts.hint ? h("div", { class: "hint", text: opts.hint }) : null, h("div", { class: "error", hidden: true }));
  wrap.input = input;
  return wrap;
}

/** showErrors maps API validation errors onto [data-field] wrappers. Returns unmatched messages. */
export function showErrors(form, e) {
  form.querySelectorAll(".field .error").forEach((x) => { x.hidden = true; x.textContent = ""; });
  form.querySelectorAll("[aria-invalid]").forEach((x) => x.removeAttribute("aria-invalid"));
  const rest = [];
  for (const fe of (e && e.fields) || []) {
    const base = fe.field.replace(/\[\d+\].*$/, "").replace(/\..*$/, "");
    const w = form.querySelector(`[data-field="${CSS.escape(fe.field)}"]`) || form.querySelector(`[data-field="${CSS.escape(base)}"]`);
    if (w) {
      const er = w.querySelector(".error");
      er.hidden = false;
      er.textContent = (er.textContent ? er.textContent + " " : "") + fe.message;
      const inp = w.querySelector("input, select, textarea");
      inp && inp.setAttribute("aria-invalid", "true");
    } else rest.push(`${fe.field}: ${fe.message}`);
  }
  if (e && !(e.fields || []).length) rest.push(e.message);
  return rest;
}

export function val(w) {
  const i = w.input;
  if (i.type === "checkbox") return i.checked;
  return i.value.trim();
}
export function intOrNull(w) { const v = val(w); return v === "" ? null : Number(v); }

// ------------------------------------------------------------------ tables

/** table renders rows. cols: [{label, cell(row) -> node|string, num, class}] */
export function table(cols, rows, opts = {}) {
  if (!rows.length) return h("div", { class: "empty" }, h("p", { text: opts.empty || "Nothing to show." }), opts.emptyAction || null);
  const thead = h("thead", null, h("tr", null, cols.map((c) => h("th", { class: c.num ? "num" : null, scope: "col" }, c.label))));
  const tbody = h("tbody");
  for (const r of rows) {
    const tr = h("tr", { class: opts.onRow ? "clickable" : null, tabindex: opts.onRow ? 0 : null });
    for (const c of cols) {
      const v = c.cell(r);
      tr.append(h("td", { class: [c.num ? "num" : "", c.class || ""].join(" ").trim() || null }, v instanceof Node ? v : String(v ?? "–")));
    }
    if (opts.onRow) {
      tr.addEventListener("click", (e) => { if (e.target.closest("button, a, input")) return; opts.onRow(r, tr); });
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") opts.onRow(r, tr); });
    }
    tbody.append(tr);
  }
  return h("div", { class: "tablewrap" }, h("table", { class: "data" }, thead, tbody));
}

export function panel(title, body, opts = {}) {
  return h("section", { class: "panel", "aria-label": typeof title === "string" ? title : null },
    title ? h("header", null, typeof title === "string" ? h("h2", { text: title }) : title, opts.actions || null, opts.meta ? h("span", { class: "meta", text: opts.meta }) : null) : null,
    h("div", { class: "body" + (opts.flush ? " flush" : "") }, body), opts.footer ? h("footer", null, opts.footer) : null);
}

export function kv(pairs) {
  const dl = h("dl", { class: "kv" });
  for (const [k, v] of pairs) if (v !== undefined) dl.append(h("dt", { text: k }), h("dd", null, v instanceof Node ? v : String(v ?? "–")));
  return dl;
}

export function seg(options, value, onChange) {
  const wrap = h("div", { class: "seg", role: "group" });
  for (const [v, l] of options) {
    const b = h("button", { type: "button", "aria-pressed": String(v === value), text: l });
    b.addEventListener("click", () => {
      wrap.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", "false"));
      b.setAttribute("aria-pressed", "true");
      onChange(v);
    });
    wrap.append(b);
  }
  return wrap;
}

export function button(label, onclick, kind, iconName) {
  return h("button", { type: "button", class: "btn " + (kind || ""), onclick }, iconName ? icon(iconName) : null, label);
}

/** busy disables a button while an async action runs. */
export async function busy(btn, fn) {
  btn.disabled = true;
  try { return await fn(); } finally { btn.disabled = false; }
}

// ------------------------------------------------------------------ charts (first-party SVG)

/** lineChart draws series over time. series: [{name, color (css var), values, area}] points: timestamps */
export function lineChart(times, series, opts = {}) {
  const W = 800, H = opts.height || 220, L = 44, R = 12, T = 10, B = 24;
  const s = svg("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img", "aria-label": opts.label || "Chart" });
  if (opts.height) s.style.height = opts.height + "px";
  const n = times.length;
  let max = 0;
  if (opts.stacked) for (let i = 0; i < n; i++) max = Math.max(max, series.reduce((a, x) => a + (x.values[i] || 0), 0));
  else for (const x of series) for (const v of x.values) max = Math.max(max, v || 0);
  max = niceMax(max);
  const x = (i) => L + (n <= 1 ? 0 : (i * (W - L - R)) / (n - 1));
  const y = (v) => T + (H - T - B) * (1 - v / max);
  const grid = svg("g", { class: "grid" });
  const axis = svg("g", { class: "axis" });
  for (let k = 0; k <= 4; k++) {
    const v = (max * k) / 4, yy = y(v);
    grid.append(svg("line", { x1: L, x2: W - R, y1: yy, y2: yy }));
    axis.append(svg("text", { x: L - 8, y: yy + 4, "text-anchor": "end", text: compact(v) }));
  }
  const ticks = Math.min(6, n);
  for (let k = 0; k < ticks; k++) {
    const i = Math.round((k * (n - 1)) / Math.max(1, ticks - 1));
    if (times[i]) axis.append(svg("text", { x: x(i), y: H - 6, "text-anchor": k === 0 ? "start" : k === ticks - 1 ? "end" : "middle", text: tickLabel(times[i], opts.range) }));
  }
  s.append(grid, axis);
  const base = new Array(n).fill(0);
  for (const sr of series) {
    const vals = sr.values.map((v, i) => (opts.stacked ? base[i] + (v || 0) : v || 0));
    const pts = vals.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`);
    if (sr.area || opts.stacked) {
      const lower = opts.stacked ? base.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).reverse() : [`${x(n - 1)},${y(0)}`, `${x(0)},${y(0)}`];
      s.append(svg("polygon", { points: [...pts, ...lower].join(" "), fill: sr.color, "fill-opacity": opts.stacked ? 0.35 : 0.1 }));
    }
    s.append(svg("polyline", { points: pts.join(" "), fill: "none", stroke: sr.color, "stroke-width": 1.75, "vector-effect": "non-scaling-stroke", "stroke-linejoin": "round" }));
    if (opts.stacked) vals.forEach((v, i) => (base[i] = v));
  }
  return s;
}

export function sparkline(values, color) {
  const W = 112, H = 32;
  const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true" });
  if (!values.length) return s;
  const max = Math.max(1, ...values);
  const pts = values.map((v, i) => `${((i * W) / Math.max(1, values.length - 1)).toFixed(1)},${(H - 2 - ((H - 4) * v) / max).toFixed(1)}`);
  s.append(svg("polygon", { points: [...pts, `${W},${H}`, `0,${H}`].join(" "), fill: color, "fill-opacity": 0.1 }),
    svg("polyline", { points: pts.join(" "), fill: "none", stroke: color, "stroke-width": 1.5, "vector-effect": "non-scaling-stroke" }));
  return s;
}

function niceMax(v) {
  if (v <= 4) return 4;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return v;
}
function compact(v) { return v >= 1000 ? `${+(v / 1000).toFixed(1)}k` : String(+v.toFixed(1)); }
function tickLabel(t, range) {
  const d = new Date(t);
  if (range === "7d") return d.toLocaleDateString(undefined, { weekday: "short", day: "numeric" });
  return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

export function legend(items) {
  return h("div", { class: "legend" }, items.map(([label, color]) => h("span", null, h("i", { style: { "--c": color } }), label)));
}
