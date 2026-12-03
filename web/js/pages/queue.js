import { h, clear, get, post, del, qs, panel, table, pill, codeChip, mono, fmtTime, fmtAgo, fmtBytes, fmtNum, kv, drawer, button, download, errorToast, toast,
  confirmAction, session, sentence } from "../core.js";

const STATES = [["active", "Active"], ["deferred", "Deferred"], ["quarantined", "Quarantined"], ["dlq", "Dead letter"], ["sandboxed", "Sandbox"], ["failed", "Failed"], ["delivered", "Delivered"]];
const STATE_FILTER = { active: ["queued", "delivering", "deferred"], deferred: ["deferred"], quarantined: ["quarantined"], dlq: ["dlq"], sandboxed: ["sandboxed"], failed: ["failed"], delivered: ["delivered"] };

export async function queuePage(root, ctx) {
  const st = { tab: ctx.params.get("state") || "active", q: "", client: "", cursor: null, pages: [], selected: new Set(), items: [] };
  if (!STATE_FILTER[st.tab]) st.tab = "active";
  const canOperate = session.perms.operate;
  const tabs = h("div", { class: "tabs", role: "tablist" });
  const counts = {};
  const statsLine = h("span", { class: "muted small" });
  const search = h("input", { type: "search", placeholder: "Search sender, subject or message ID", "aria-label": "Search" });
  const clients = await get("/clients").then((r) => r.items).catch(() => []);
  const cl = h("select", { "aria-label": "Client" }, h("option", { value: "", text: "All clients" }), clients.map((c) => h("option", { value: c.id, text: c.name })));
  const bulkBar = h("div", { class: "toolbar" });
  const body = h("div");
  const pager = h("div", { class: "pager" });
  root.append(h("div", { class: "pagehead" }, h("h1", { text: "Mail Queue" }), h("span", { class: "spacer" }), statsLine,
    h("p", { text: "Messages waiting for delivery, held in quarantine or the sandbox, and the dead-letter queue." })),
  tabs, h("form", { class: "filters", onsubmit: (e) => { e.preventDefault(); st.q = search.value.trim(); st.client = cl.value; reset(); } }, search, cl, h("button", { class: "btn", type: "submit", text: "Search" }), h("span", { class: "spacer", style: { flex: "1" } }), bulkBar),
  panel(null, h("div", null, body, pager), { flush: true }));

  function renderTabs() {
    clear(tabs);
    for (const [k, l] of STATES) {
      const n = STATE_FILTER[k].reduce((a, s) => a + (counts[s] || 0), 0);
      const a = h("a", { href: "/queue?state=" + k, role: "tab", "aria-selected": String(k === st.tab) }, l, k !== "delivered" && k !== "sandboxed" && n ? ` (${fmtNum(n)})` : "");
      a.addEventListener("click", (e) => { e.preventDefault(); st.tab = k; history.replaceState(null, "", "/queue?state=" + k); renderTabs(); reset(); });
      tabs.append(a);
    }
  }

  async function loadStats() {
    const s = await get("/queue/stats");
    Object.assign(counts, s.states);
    statsLine.textContent = `Spool ${fmtBytes(s.spool_bytes)} · ${fmtNum(s.spool_free_ratio * 100, 0)} % free · ${s.inflight} in delivery` +
      (s.oldest_received_at ? ` · oldest pending ${fmtAgo(s.oldest_received_at)}` : "");
    renderTabs();
  }

  function reset() { st.cursor = null; st.pages = []; st.selected.clear(); load().catch(errorToast); }

  function renderBulk() {
    clear(bulkBar);
    if (!canOperate || !st.selected.size) return;
    const n = st.selected.size;
    const label = `${n} selected`;
    bulkBar.append(h("span", { class: "muted small", text: label }));
    const can = (pred) => st.items.filter((m) => st.selected.has(m.id)).some(pred);
    if (can((m) => ["deferred", "failed", "dlq"].includes(m.state))) bulkBar.append(button(`Retry ${n} now`, () => bulk("retry", n), "small"));
    if (can((m) => m.state === "quarantined")) bulkBar.append(button(`Release ${n} from quarantine`, () => bulk("release", n), "small"));
    bulkBar.append(button(`Purge ${n}`, () => bulk("purge", n), "small danger"));
  }

  async function bulk(action, n) {
    if (action === "purge" && !(await confirmAction("Purge messages", `The selected messages are removed from the queue and their content is deleted. This cannot be undone.`, `Purge ${n} messages`))) return;
    try {
      const r = await post("/queue/bulk", { action, ids: [...st.selected] });
      toast(`${sentence(action === "retry" ? "retried" : action === "release" ? "released" : "purged")}: ${r.done} of ${r.requested}${r.skipped ? `, ${r.skipped} skipped (state changed)` : ""}.`);
      reset(); loadStats().catch(() => {});
    } catch (e) { errorToast(e); }
  }

  async function load() {
    const r = await get("/queue" + qs({ state: STATE_FILTER[st.tab], q: st.q, client_id: st.client, cursor: st.cursor, limit: 100 }));
    st.items = r.items;
    const cols = [];
    if (canOperate) {
      const all = h("input", { type: "checkbox", "aria-label": "Select all on this page" });
      all.addEventListener("change", () => { r.items.forEach((m) => (all.checked ? st.selected.add(m.id) : st.selected.delete(m.id))); load().catch(errorToast); });
      all.checked = r.items.length > 0 && r.items.every((m) => st.selected.has(m.id));
      cols.push({ label: all, cell: (m) => {
        const c = h("input", { type: "checkbox", "aria-label": "Select message " + m.id, checked: st.selected.has(m.id) });
        c.addEventListener("change", () => { c.checked ? st.selected.add(m.id) : st.selected.delete(m.id); renderBulk(); });
        return c;
      } });
    }
    cols.push(
      { label: "Received", cell: (m) => h("span", { class: "nowrap", text: fmtTime(m.received_at) }) },
      { label: "State", cell: (m) => pill(m.state) },
      { label: "Client", cell: (m) => m.client.name || "–" },
      { label: "Sender", cell: (m) => mono(m.envelope_from || "<>"), class: "trunc" },
      { label: "Subject", cell: (m) => m.subject || "–", class: "trunc" },
      { label: "Recipients", cell: (m) => fmtNum(m.recipients_total), num: true },
      { label: "Attempts", cell: (m) => fmtNum(m.attempts), num: true },
      { label: "Next attempt", cell: (m) => m.next_attempt_at ? fmtAgo(m.next_attempt_at) : "–" },
      { label: "Last reply", cell: (m) => m.last_error ? codeChip(m.last_error.smtp_code, m.last_error.response) : h("span", { class: "muted", text: "–" }) });
    const empty = { active: "The queue is empty: all accepted mail has been delivered.", quarantined: "No quarantined messages.", dlq: "The dead-letter queue is empty.",
      sandboxed: "No sandboxed messages. Clients in sandbox mode keep their mail here instead of relaying it.", deferred: "No deferred messages.", failed: "No failed messages.", delivered: "No delivered messages in the retention period." }[st.tab];
    clear(body).append(table(cols, r.items, { empty, onRow: (m) => inspect(m.id) }));
    clear(pager).append(h("span", { text: `${r.items.length} messages` }), h("div", { class: "toolbar" },
      st.pages.length ? button("Newer", () => { st.cursor = st.pages.pop(); load().catch(errorToast); }, "small") : null,
      r.next_cursor ? button("Older", () => { st.pages.push(st.cursor); st.cursor = r.next_cursor; load().catch(errorToast); }, "small") : null));
    renderBulk();
  }

  async function inspect(id) {
    const d = drawer("Message");
    let m;
    try { m = await get("/queue/" + id); } catch (e) { d.close(); return errorToast(e); }
    d.setTitle(m.subject || "(no subject)");
    d.body.append(
      h("section", null, kv([["State", pill(m.state)], ["Message ID", mono(m.id)], ["Client", m.client.name], ["Received", fmtTime(m.received_at)],
        ["From IP", mono(m.remote_ip)], ["TLS", mono(m.tls_version || "none")], ["Envelope sender", mono(m.envelope_from || "<>")],
        ["Original sender", m.original_envelope_from !== m.envelope_from ? mono(m.original_envelope_from) : undefined], ["Header From", mono(m.header_from || "–")],
        ["Size", fmtBytes(m.size_bytes)], ["Attempts", fmtNum(m.attempts)], ["Next attempt", m.next_attempt_at ? fmtTime(m.next_attempt_at) : "–"],
        ["Expires", fmtTime(m.expires_at)], ["Last error", m.last_error ? h("div", null, codeChip(m.last_error.smtp_code), " ", m.last_error.upstream || "", h("pre", { class: "raw", style: { "margin-top": "6px" }, text: m.last_error.response || "" })) : undefined]])),
      h("section", null, h("h3", { text: "Recipients" }), table([
        { label: "Address", cell: (r) => mono(r.address) }, { label: "State", cell: (r) => pill(r.state) }, { label: "Attempts", cell: (r) => r.attempts, num: true },
        { label: "Reply", cell: (r) => codeChip(r.last_smtp_code, r.last_response) }], m.recipients)),
      h("section", null, h("h3", { text: "Attempt history" }), table([
        { label: "#", cell: (a) => a.attempt, num: true }, { label: "Started", cell: (a) => fmtTime(a.started_at) }, { label: "Upstream", cell: (a) => a.upstream || "–" },
        { label: "Outcome", cell: (a) => a.outcome ? pill(a.outcome === "partial" ? "deferred" : a.outcome, a.outcome === "error" ? "Connection error" : sentence(a.outcome)) : "–" },
        { label: "Reply", cell: (a) => codeChip(a.smtp_code, a.response) }, { label: "Latency", cell: (a) => a.latency_ms ? `${a.latency_ms} ms` : "–", num: true }],
      m.attempt_history, { empty: "No delivery attempt yet." })));
    if (canOperate && m.body_available) {
      const hdrs = h("div");
      d.body.append(h("section", null, h("h3", { text: "Headers" }), hdrs));
      get(`/queue/${id}/headers`).then((r) => hdrs.append(h("pre", { class: "raw", text: r.headers.map((x) => `${x.name}: ${x.value}`).join("\n") }))).catch(() => hdrs.append(h("p", { class: "muted", text: "Headers are not available." })));
    }
    if (!canOperate) return;
    const act = (label, action, kind) => button(label, async () => {
      if (action === "purge" && !(await confirmAction("Purge message", "The message is removed from the queue and its content is deleted. This cannot be undone.", "Purge message"))) return;
      try {
        if (action === "purge") await del("/queue/" + id); else await post(`/queue/${id}/${action}`);
        toast({ retry: "Retry scheduled.", release: "Released from quarantine.", purge: "Message purged." }[action]);
        d.close(); load().catch(errorToast); loadStats().catch(() => {});
      } catch (e) { errorToast(e); }
    }, kind);
    if (["deferred", "failed", "dlq"].includes(m.state)) d.footer.append(act("Retry now", "retry", "primary"));
    if (m.state === "quarantined") d.footer.append(act("Release from quarantine", "release", "primary"));
    if (["sandboxed", "quarantined", "dlq"].includes(m.state) && m.body_available)
      d.footer.append(button("Download message", () => download(`/queue/${id}/body`, id + ".eml").catch(errorToast), "", "download"));
    if (!["delivering"].includes(m.state)) d.footer.append(act("Purge", "purge", "danger"));
  }

  await Promise.all([loadStats(), load()]);
  const focus = ctx.params.get("message");
  if (focus) inspect(focus);
  const onTick = () => loadStats().catch(() => {});
  document.addEventListener("rhenium:tick", onTick);
  return () => document.removeEventListener("rhenium:tick", onTick);
}
