import { h, clear, get, post, put, patch, del, panel, table, pill, mono, fmtTime, fmtAgo, kv, drawer, button, errorToast, toast, confirmAction, field, val,
  showErrors, session, sentence, secretDialog, qs } from "../core.js";

const TABS = [["", "Circuit breakers"], ["defaults", "Default limits"], ["alerts", "Alert channels"], ["events", "Events"]];

export async function protectionPage(root, ctx) {
  const sub = ctx.path.split("/")[2] || "";
  const tabs = h("div", { class: "tabs", role: "tablist" }, TABS.map(([k, l]) => {
    const a = h("a", { href: "/protection" + (k ? "/" + k : ""), role: "tab", "aria-selected": String(k === sub), text: l });
    a.addEventListener("click", (e) => { e.preventDefault(); ctx.navigate(a.getAttribute("href")); });
    return a;
  }));
  const actions = h("div", { class: "toolbar" });
  const body = h("div", { class: "grid" });
  root.append(h("div", { class: "pagehead" }, h("h1", { text: "Protection Rules" }), h("span", { class: "spacer" }), actions,
    h("p", { text: "Rate limits, duplicate-storm suppression and circuit breakers keep a misbehaving system from flooding your upstream." })), tabs, body);
  if (sub === "defaults") return defaultsTab(body);
  if (sub === "alerts") return alertsTab(body, actions);
  if (sub === "events") return eventsTab(body, ctx);
  return breakersTab(body, ctx);
}

async function breakersTab(body, ctx) {
  const list = h("div");
  const quiet = h("div");
  body.append(panel("Open and half-open breakers", list, { flush: true }), panel("How circuit breakers work", quiet));
  quiet.append(h("p", { class: "secondary", text: "A breaker opens when a client exceeds its rate limits by the configured multiple, produces a duplicate storm, or causes many permanent rejections at the upstream. While open, new mail from the client is quarantined, deferred or rejected (per client setting). After the cool-down the breaker is half-open: a small number of messages pass as probes, and a clean probe window closes it. Repeated trips double the cool-down, up to six hours." }),
    h("p", { class: "secondary", text: "Resetting a breaker does not release quarantined mail; review it in the Mail Queue first." }));
  async function reload() {
    const r = await get("/protection/breakers");
    clear(list).append(table([
      { label: "Client", cell: (b) => b.client_name },
      { label: "State", cell: (b) => pill(b.state) },
      { label: "Reason", cell: (b) => sentence(b.reason) },
      { label: "Opened", cell: (b) => fmtTime(b.opened_at) },
      { label: "Half-open", cell: (b) => b.reopen_at ? fmtAgo(b.reopen_at) : b.reason === "manual" ? "When reset" : "–" },
      { label: "Trips", cell: (b) => b.trip_count, num: true },
      { label: "", cell: (b) => h("div", { class: "toolbar" }, session.perms.operate ? button("Reset", async () => {
        if (!(await confirmAction("Reset circuit breaker", `${b.client_name} can relay mail again immediately. Quarantined messages stay in quarantine until you release them.`, "Reset breaker", false))) return;
        try { const x = await post(`/protection/breakers/${b.client_id}/reset`); toast("Breaker reset." + (x.quarantined_messages_remain ? " Quarantined messages remain." : "")); reload(); } catch (e) { errorToast(e); }
      }, "small") : null, button("Quarantined mail", () => ctx.navigate(`/queue?state=quarantined`), "small ghost")) },
    ], r.items, { empty: "All circuit breakers are closed." }));
  }
  const onBreaker = () => reload().catch(() => {});
  document.addEventListener("rhenium:breaker", onBreaker);
  await reload();
  return () => document.removeEventListener("rhenium:breaker", onBreaker);
}

async function defaultsTab(body) {
  const p = await get("/protection/defaults");
  const edit = session.perms.configure;
  const n = (k, label, hint, min = 0) => field(k, label, { type: "number", min, value: p[k], hint });
  const f = {
    per_minute: n("per_minute", "Messages per minute", "0 = unlimited"), per_hour: n("per_hour", "Messages per hour", "0 = unlimited"), per_day: n("per_day", "Messages per day", "0 = unlimited"),
    max_message_bytes: n("max_message_bytes", "Maximum message size (bytes)", null, 1), max_recipients: n("max_recipients", "Maximum recipients per message", null, 1),
    dup_window: field("dup_window", "Duplicate window", { value: p.dup_window, hint: "Duration, for example 10m" }), dup_threshold: n("dup_threshold", "Identical messages allowed in the window", null, 1),
    dup_action: field("dup_action", "Beyond the threshold", { options: [["suppress", "Suppress (accept with 250 and drop)"], ["defer", "Defer (451)"], ["reject", "Reject (550)"]], value: p.dup_action }),
    breaker_action: field("breaker_action", "While a breaker is open", { options: [["quarantine", "Quarantine new mail"], ["defer", "Defer new mail (451)"], ["reject", "Reject new mail (554)"]], value: p.breaker_action }),
    breaker_cooldown: field("breaker_cooldown", "Cool-down before half-open", { value: p.breaker_cooldown }),
    trip_rate_multiple: n("trip_rate_multiple", "Trip when rate-limit rejections in 5 min exceed this multiple of the per-minute limit", null, 1),
    trip_duplicates: n("trip_duplicates", "Trip after this many suppressed duplicates in 5 min", null, 1),
    trip_reject_ratio: field("trip_reject_ratio", "Trip when this share of deliveries is permanently rejected", { type: "number", value: p.trip_reject_ratio, hint: "0.2 = 20 %" }),
    trip_reject_minimum: n("trip_reject_minimum", "…after at least this many deliveries", null, 1),
    half_open_per_minute: n("half_open_per_minute", "Probe messages per minute while half-open", null, 1),
    half_open_probe_window: field("half_open_probe_window", "Clean probe period before closing", { value: p.half_open_probe_window }),
  };
  const form = h("form", { class: "form" },
    h("fieldset", null, h("legend", { text: "Rate limits" }), h("div", { class: "row" }, f.per_minute, f.per_hour, f.per_day), h("div", { class: "row" }, f.max_message_bytes, f.max_recipients)),
    h("fieldset", null, h("legend", { text: "Duplicate storms" }), h("p", { class: "small muted", text: "Messages count as duplicates when client, normalized subject and recipients match." }),
      h("div", { class: "row" }, f.dup_window, f.dup_threshold), f.dup_action),
    h("fieldset", null, h("legend", { text: "Circuit breaker" }), f.breaker_action, f.breaker_cooldown, f.trip_rate_multiple, f.trip_duplicates, h("div", { class: "row" }, f.trip_reject_ratio, f.trip_reject_minimum),
      h("div", { class: "row" }, f.half_open_per_minute, f.half_open_probe_window)));
  if (!edit) form.querySelectorAll("input, select").forEach((i) => (i.disabled = true));
  const save = edit ? button("Save defaults", async () => {
    const b = {};
    for (const [k, w] of Object.entries(f)) b[k] = w.input.type === "number" ? Number(val(w)) : val(w);
    try { await put("/protection/defaults", b); toast("Defaults saved. Clients without their own limits use them immediately."); } catch (e) { showErrors(form, e); errorToast(e); }
  }, "primary") : null;
  body.append(panel("Defaults for all relay clients", form, { footer: save, meta: "Clients can override each value" }));
}

const EVENT_LABELS = { "circuit_breaker.opened": "Circuit breaker opened", "circuit_breaker.closed": "Circuit breaker closed", "upstream.down": "Upstream unreachable",
  "upstream.recovered": "Upstream recovered", "queue.saturation": "Queue saturated", "queue.recovered": "Queue recovered", "message.dead_lettered": "Message dead-lettered",
  "tls.certificate_expiring": "Certificate expiring", "security.admin_lockout": "Administrator locked out", "update.available": "Update available" };
const KINDS = [["email", "E-mail"], ["webhook_json", "Webhook (signed JSON)"], ["webhook_slack", "Slack-compatible webhook"], ["webhook_teams", "Teams-compatible webhook"]];

async function alertsTab(body, actions) {
  const edit = session.perms.configure;
  const [upstreams] = await Promise.all([get("/upstreams").then((r) => r.items).catch(() => [])]);
  let types = [];
  if (edit) actions.append(button("Add alert channel", () => editChannel(null), "primary", "plus"));
  const list = h("div");
  body.append(panel(null, list, { flush: true }));
  async function reload() {
    const r = await get("/alert-channels");
    types = r.event_types;
    clear(list).append(table([
      { label: "Name", cell: (c) => c.name },
      { label: "Kind", cell: (c) => KINDS.find((k) => k[0] === c.kind)[1] },
      { label: "Destination", cell: (c) => c.kind === "email" ? mono(c.email_recipients.join(", ")) : mono(c.url_display || "–") },
      { label: "Events", cell: (c) => c.events.includes("*") ? "All" : `${c.events.length} of ${types.length}` },
      { label: "At most every", cell: (c) => `${Math.round(c.min_interval_seconds / 60)} min` },
      { label: "Status", cell: (c) => pill(c.enabled ? "active" : "disabled", c.enabled ? "Enabled" : "Disabled") },
    ], r.items, { empty: "No alert channels. Add one so administrators hear about circuit breakers, unreachable upstreams and expiring certificates.",
      emptyAction: edit ? button("Add alert channel", () => editChannel(null), "primary") : null, onRow: (c) => inspect(c) }));
  }
  async function inspect(c) {
    const d = drawer(c.name);
    const dels = await get(`/alert-channels/${c.id}/deliveries?limit=20`).catch(() => ({ items: [] }));
    d.body.append(h("section", null, kv([["Kind", KINDS.find((k) => k[0] === c.kind)[1]], ["Destination", c.kind === "email" ? mono(c.email_recipients.join(", ")) : mono(c.url_display)],
      ["Signing", c.kind === "webhook_json" ? (c.signing_key_configured ? "HMAC-SHA256 (X-Rhenium-Signature)" : "None") : undefined],
      ["Bypass upstream", c.kind === "email" ? (upstreams.find((u) => u.id === c.email_upstream_id)?.name || "Normal routing") : undefined],
      ["Events", h("div", null, (c.events.includes("*") ? ["All event types"] : c.events.map((e) => EVENT_LABELS[e] || e)).map((e) => h("div", { text: e })))],
      ["Coalescing", `At most one notification per ${Math.round(c.min_interval_seconds / 60)} min for the same event and subject`]])),
    h("section", null, h("h3", { text: "Recent deliveries" }), table([{ label: "Time", cell: (x) => fmtTime(x.ts) }, { label: "Event", cell: (x) => EVENT_LABELS[x.event_type] || x.event_type },
      { label: "Result", cell: (x) => pill(x.status) }, { label: "Detail", cell: (x) => x.error || (x.http_status ? `HTTP ${x.http_status}` : "–"), class: "trunc" }], dels.items, { empty: "Nothing sent yet." })));
    if (!edit) return;
    const testBtn = button("Send test notification", async () => {
      testBtn.disabled = true;
      try {
        const r = await post(`/alert-channels/${c.id}/test`);
        toast(r.status === "sent" ? (c.kind === "email" ? "Test e-mail queued for delivery." : `Delivered (HTTP ${r.http_status}).`) : `Not delivered: ${r.error}`, r.status === "sent" ? undefined : "error");
      } catch (e) { errorToast(e); } finally { testBtn.disabled = false; }
    }, "primary");
    d.footer.append(testBtn, button("Edit", () => { d.close(); editChannel(c); }), button("Delete", async () => {
      if (!(await confirmAction("Delete alert channel", `${c.name} stops receiving notifications.`, `Delete ${c.name}`))) return;
      try { await del("/alert-channels/" + c.id); toast("Alert channel deleted."); d.close(); reload(); } catch (e) { errorToast(e); }
    }, "danger"));
  }
  function editChannel(c) {
    const isNew = !c;
    c = c || { kind: "email", email_recipients: [], events: ["circuit_breaker.opened", "upstream.down", "queue.saturation", "tls.certificate_expiring", "security.admin_lockout"], min_interval_seconds: 900, enabled: true };
    const d = drawer(isNew ? "Add alert channel" : `Edit ${c.name}`);
    const f = {
      name: field("name", "Name", { value: c.name, placeholder: "IT operations" }),
      kind: field("kind", "Kind", { options: KINDS, value: c.kind }),
      rcpts: field("email_recipients", "Recipients", { value: c.email_recipients.join(", "), mono: true, placeholder: "it-operations@example.com", hint: "Separate several addresses with commas." }),
      upstream: field("email_upstream_id", "Send through", { options: [["", "Normal routing"], ...upstreams.map((u) => [String(u.id), `${u.name} only (bypass)`])],
        value: c.email_upstream_id ? String(c.email_upstream_id) : "", hint: "A dedicated upstream keeps alerts flowing when the main route is the problem." }),
      url: field("url", isNew ? "Webhook URL" : "Replace webhook URL", { mono: true, placeholder: "https://hooks.example.com/…", hint: isNew ? "Stored encrypted; only the host is shown afterwards." : `Current: ${c.url_display || "–"}. Leave empty to keep it.` }),
      interval: field("min_interval_seconds", "At most one notification per", { options: [["300", "5 minutes"], ["900", "15 minutes"], ["1800", "30 minutes"], ["3600", "1 hour"], ["14400", "4 hours"]], value: String(c.min_interval_seconds) }),
      enabled: field("enabled", "Enabled", { type: "checkbox", value: c.enabled }),
    };
    if (!isNew) f.kind.input.disabled = true;
    const evs = h("div", { class: "field", "data-field": "events" }, h("label", { text: "Events" }),
      ...types.map((t) => { const cb = h("input", { type: "checkbox", value: t, checked: c.events.includes(t) || c.events.includes("*") }); return h("label", { class: "check" }, cb, EVENT_LABELS[t] || t); }),
      h("div", { class: "error", hidden: true }));
    const deps = () => { const email = f.kind.input.value === "email"; f.rcpts.hidden = f.upstream.hidden = !email; f.url.hidden = email; };
    f.kind.input.addEventListener("change", deps);
    deps();
    const form = h("form", { class: "form" }, f.name, f.kind, f.rcpts, f.upstream, f.url, evs, f.interval, f.enabled);
    d.body.append(form);
    d.footer.append(button(isNew ? "Add alert channel" : "Save changes", async () => {
      const b = { name: val(f.name), kind: val(f.kind), events: [...evs.querySelectorAll("input:checked")].map((x) => x.value), min_interval_seconds: Number(val(f.interval)), enabled: val(f.enabled) };
      if (b.kind === "email") { b.email_recipients = val(f.rcpts).split(/[\s,;]+/).filter(Boolean); b.email_upstream_id = val(f.upstream) ? Number(val(f.upstream)) : null; }
      else if (val(f.url)) b.url = val(f.url);
      try {
        const r = isNew ? await post("/alert-channels", b) : await patch("/alert-channels/" + c.id, b, { ifMatch: c.updated_at });
        d.close();
        if (r.signing_key) await secretDialog("Webhook signing key", "The receiver verifies X-Rhenium-Signature with this key (HMAC-SHA256 over timestamp and body).", r.signing_key);
        toast(isNew ? "Alert channel added." : "Changes saved."); reload();
      } catch (e) { const rest = showErrors(form, e); if (rest.length) errorToast(e); }
    }, "primary"), button("Cancel", () => d.close(), "ghost"));
  }
  await reload();
}

const PKINDS = [["", "All kinds"], ["rate_limited", "Rate limited"], ["duplicate_storm", "Duplicate storm"], ["breaker_opened", "Breaker opened"], ["breaker_half_open", "Breaker half-open"],
  ["breaker_closed", "Breaker closed"], ["size_exceeded", "Size exceeded"], ["sender_denied", "Sender denied"], ["recipient_denied", "Recipient denied"], ["loop_detected", "Loop detected"],
  ["auth_failed", "Authentication failed"], ["plaintext_session", "Plaintext session"], ["disk_guard", "Disk guard"]];

async function eventsTab(body) {
  const clients = await get("/clients").then((r) => r.items).catch(() => []);
  const kind = h("select", { "aria-label": "Kind" }, PKINDS.map(([v, l]) => h("option", { value: v, text: l })));
  const cl = h("select", { "aria-label": "Client" }, h("option", { value: "", text: "All clients" }), clients.map((c) => h("option", { value: c.id, text: c.name })));
  const list = h("div");
  const load = async () => {
    const r = await get("/protection/events" + qs({ kind: kind.value, client_id: cl.value, limit: 200 }));
    clear(list).append(table([{ label: "Time", cell: (e) => fmtTime(e.ts) }, { label: "Client", cell: (e) => e.client ? e.client.name : "–" },
      { label: "Kind", cell: (e) => sentence(e.kind) }, { label: "Count", cell: (e) => e.count, num: true },
      { label: "Detail", cell: (e) => mono(Object.entries(e.detail || {}).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`).join(" ")), class: "trunc" }],
    r.items, { empty: "No protection events in the last 7 days." }));
  };
  kind.addEventListener("change", () => load().catch(errorToast));
  cl.addEventListener("change", () => load().catch(errorToast));
  body.append(h("div", { class: "filters" }, kind, cl), panel(null, list, { flush: true }));
  await load();
}
