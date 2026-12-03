import { h, clear, get, qs, panel, table, pill, codeChip, mono, fmtTime, fmtBytes, kv, drawer, button, download, errorToast, seg, session } from "../core.js";

const EVENTS = [["", "All events"], ["accepted", "Accepted"], ["delivered", "Delivered"], ["deferred", "Deferred"], ["failed", "Failed"],
  ["rejected", "Rejected at SMTP"], ["suppressed", "Suppressed"], ["quarantined", "Quarantined"], ["sandboxed", "Sandboxed"], ["expired", "Expired"],
  ["released", "Released"], ["purged", "Purged"]];

export async function logsPage(root, ctx) {
  const p = ctx.params;
  const state = { q: p.get("q") || "", event: p.get("event") || "", client: p.get("client_id") || "", code: p.get("smtp_code") || "", range: p.get("range") || "24h",
    message: p.get("message_id") || "", cursor: null, pages: [] };
  const clients = await get("/clients").then((r) => r.items).catch(() => []);
  const search = h("input", { type: "search", placeholder: "Search sender, recipient, subject, message ID or response", value: state.q, "aria-label": "Search" });
  const ev = h("select", { "aria-label": "Event" }, EVENTS.map(([v, l]) => h("option", { value: v, text: l })));
  ev.value = state.event;
  const cl = h("select", { "aria-label": "Client" }, h("option", { value: "", text: "All clients" }), clients.map((c) => h("option", { value: c.id, text: c.name })));
  cl.value = state.client;
  const code = h("input", { type: "text", placeholder: "SMTP code or class (5xx)", value: state.code, "aria-label": "SMTP code", class: "mono", style: { "min-width": "180px" } });
  const rangeSeg = seg([["1h", "1 h"], ["24h", "24 h"], ["7d", "7 d"], ["30d", "30 d"]], state.range, (r) => { state.range = r; reload(); });
  const body = h("div");
  const pager = h("div", { class: "pager" });
  const exportBtns = session.perms.operate ? h("div", { class: "toolbar" },
    button("Export CSV", () => exp("csv"), "small", "download"), button("Export NDJSON", () => exp("ndjson"), "small", "download")) : null;
  const form = h("form", { class: "filters", onsubmit: (e) => { e.preventDefault(); reload(); } }, search, ev, cl, code, rangeSeg, h("button", { class: "btn", type: "submit", text: "Search" }));
  root.append(h("div", { class: "pagehead" }, h("h1", { text: "Delivery Logs" }), h("span", { class: "spacer" }), exportBtns,
    h("p", { text: "Every SMTP decision and delivery attempt, searchable for the configured retention period." })),
  form, panel(null, h("div", null, body, pager), { flush: true }));

  function params(extra) {
    const hours = { "1h": 1, "24h": 24, "7d": 168, "30d": 720 }[state.range];
    return { q: state.q.length >= 3 ? state.q : "", event: state.event, client_id: state.client, smtp_code: state.code, message_id: state.message,
      from: new Date(Date.now() - hours * 3600e3).toISOString(), ...extra };
  }

  async function load() {
    const r = await get("/delivery-logs" + qs(params({ cursor: state.cursor, limit: 100 })));
    clear(body).append(table([
      { label: "Time", cell: (e) => h("span", { class: "nowrap", text: fmtTime(e.ts) }) },
      { label: "Event", cell: (e) => pill(e.event) },
      { label: "Client", cell: (e) => e.client ? e.client.name : "–" },
      { label: "Sender", cell: (e) => mono(e.sender || "<>"), class: "trunc" },
      { label: "Recipient", cell: (e) => mono(e.recipient || "–"), class: "trunc" },
      { label: "Subject", cell: (e) => e.subject || "–", class: "trunc" },
      { label: "Upstream", cell: (e) => e.upstream ? e.upstream.name : "–" },
      { label: "Reply", cell: (e) => codeChip(e.smtp_code, e.response) },
    ], r.items, { empty: state.q || state.event || state.client || state.code ? "No events match these filters." : "No delivery events in this period yet.", onRow: inspect }));
    clear(pager).append(h("span", { text: `${r.items.length} events${state.pages.length ? ` · page ${state.pages.length + 1}` : ""}` }),
      h("div", { class: "toolbar" },
        state.pages.length ? button("Newer", () => { state.cursor = state.pages.pop(); load().catch(errorToast); }, "small") : null,
        r.next_cursor ? button("Older", () => { state.pages.push(state.cursor); state.cursor = r.next_cursor; load().catch(errorToast); }, "small") : null));
  }

  function reload() {
    state.q = search.value.trim(); state.event = ev.value; state.client = cl.value; state.code = code.value.trim(); state.cursor = null; state.pages = [];
    const u = new URLSearchParams();
    for (const [k, v] of Object.entries({ q: state.q, event: state.event, client_id: state.client, smtp_code: state.code, range: state.range === "24h" ? "" : state.range, message_id: state.message }))
      if (v) u.set(k, v);
    history.replaceState(null, "", "/logs" + (u.toString() ? "?" + u : ""));
    load().catch(errorToast);
  }

  async function exp(format) {
    try { await download("/delivery-logs/export" + qs(params({ format })), "delivery-log." + format); } catch (e) { errorToast(e); }
  }

  async function inspect(e) {
    const d = drawer("Delivery event");
    const full = await get("/delivery-logs/" + e.id).catch(errorToast);
    if (!full) return;
    d.body.append(h("section", null, kv([
      ["Time", fmtTime(full.ts)], ["Event", pill(full.event)], ["Message ID", full.message_id ? mono(full.message_id) : "–"],
      ["Client", full.client ? full.client.name : "–"], ["Remote IP", mono(full.remote_ip)], ["Sender", mono(full.sender || "<>")],
      ["Original sender", full.original_sender && full.original_sender !== full.sender ? mono(full.original_sender) : undefined],
      ["Recipient", mono(full.recipient)], ["Subject", full.subject], ["Size", full.size_bytes ? fmtBytes(full.size_bytes) : "–"],
      ["Upstream", full.upstream ? full.upstream.name : "–"], ["Attempt", full.attempt], ["SMTP reply", full.smtp_code ? h("span", null, codeChip(full.smtp_code), " ", mono(full.enhanced_code || "")) : "–"],
      ["Response", full.response ? h("pre", { class: "raw", text: full.response }) : "–"], ["Latency", full.latency_ms ? `${full.latency_ms} ms` : "–"], ["TLS", mono(full.tls_version || "none")]])));
    if (full.related && full.related.length > 1) {
      d.body.append(h("section", null, h("h3", { text: "All events of this message" }), table([
        { label: "Time", cell: (x) => fmtTime(x.ts) }, { label: "Event", cell: (x) => pill(x.event) }, { label: "Recipient", cell: (x) => mono(x.recipient || "–") },
        { label: "Reply", cell: (x) => codeChip(x.smtp_code, x.response) }], full.related)));
    }
    if (full.message_id) d.footer.append(button("Open in Mail Queue", () => { d.close(); ctx.navigate("/queue?message=" + encodeURIComponent(full.message_id)); }));
  }

  await load();
}
