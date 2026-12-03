import { h, clear, get, post, put, panel, table, pill, mono, fmtTime, fmtAgo, fmtBytes, fmtNum, kv, button, errorToast, toast, field, val, showErrors, session, sentence, copyText, icon } from "../core.js";

const TABS = [["", "Overview"], ["update", "Updates"], ["settings", "Queue and retention"], ["test", "Send test e-mail"]];

export async function systemPage(root, ctx) {
  const sub = ctx.path.split("/")[2] || "";
  const tabs = h("div", { class: "tabs", role: "tablist" }, TABS.filter(([k]) => k !== "test" || session.perms.operate).map(([k, l]) => {
    const a = h("a", { href: "/system" + (k ? "/" + k : ""), role: "tab", "aria-selected": String(k === sub), text: l });
    a.addEventListener("click", (e) => { e.preventDefault(); ctx.navigate(a.getAttribute("href")); });
    return a;
  }));
  const body = h("div", { class: "grid" });
  root.append(h("div", { class: "pagehead" }, h("h1", { text: "System & Updates" })), tabs, body);
  if (sub === "update") return updateTab(body);
  if (sub === "settings") return settingsTab(body);
  if (sub === "test") return testTab(body);
  return overviewTab(body);
}

async function overviewTab(body) {
  const i = await get("/system/info");
  if (i.warnings.length) body.append(h("div", { class: "banner hazard", style: { "--c": "var(--rh-warning)" } }, h("strong", { text: "Configuration findings" }),
    h("ul", { style: { margin: "4px 0 0", "padding-left": "18px" } }, i.warnings.map((w) => h("li", { text: w })))));
  body.append(h("div", { class: "grid cols-2" },
    panel("Instance", kv([["Name", i.instance.name], ["Host name", mono(i.instance.hostname)], ["Environment", i.instance.environment || "–"], ["Instance ID", mono(i.instance.id)],
      ["Web address", mono(i.base_url)], ["Configuration", mono(i.config_path)], ["Master key ID", mono(i.master_key_id)]])),
    panel("Build", kv([["Version", mono(i.version)], ["Commit", mono(i.commit)], ["Built", i.build_date], ["Go", mono(i.go_version)], ["Platform", mono(i.os_arch)],
      ["Started", fmtTime(i.started_at)], ["Uptime", fmtAgo(Date.now() - i.uptime_seconds * 1000).replace(" ago", "")]]))),
  h("div", { class: "grid cols-2" },
    panel("Listeners", table([{ label: "Name", cell: (l) => l.name }, { label: "Address", cell: (l) => mono(l.address) }, { label: "Protocol", cell: (l) => l.protocol.toUpperCase() },
      { label: "TLS", cell: (l) => l.tls === "none" ? "None" : sentence(l.tls) }], i.listeners), { flush: true, meta: "Defined in rhenium.yaml" }),
    panel("Storage", kv([["Database", h("span", null, mono(i.database.path), h("span", { class: "muted", text: ` · ${fmtBytes(i.database.size_bytes)} · schema ${i.database.schema_version}` }))],
      ["Spool", h("span", null, mono(i.spool.path), h("span", { class: "muted", text: ` · ${fmtBytes(i.spool.size_bytes)} · ${fmtNum(i.spool.free_ratio * 100, 0)} % free` }))],
      ["Permitted SMTP networks", h("div", null, i.permitted_networks.map((n) => h("div", null, mono(n))))]]))));
}

async function updateTab(body) {
  const st = await get("/system/update");
  const out = h("div");
  const render = (s) => {
    clear(out).append(
      s.update_available ? h("div", { class: "banner info", style: { "margin-bottom": "16px" } }, h("strong", { text: `Rhenium ${s.latest_version} is available.` }),
        "Released ", fmtTime(s.published_at), ". ", h("a", { href: s.release_url, target: "_blank", rel: "noopener noreferrer", text: "Release notes on GitHub" })) : null,
      kv([["Installed version", mono(s.current_version)], ["Latest release", s.latest_version ? mono(s.latest_version) : "Unknown"],
        ["Release check", s.enabled ? `Enabled for ${s.repository}` : "Disabled (update_check.enabled in rhenium.yaml)"], ["Last check", s.checked_at ? fmtTime(s.checked_at) : "Never"],
        ["Last error", s.last_error || "None"]]),
      h("h3", { text: "Update procedure", style: { "margin-top": "20px" } }),
      h("p", { class: "secondary", text: "The update script downloads the release, verifies its SHA-256 checksum and signature, backs up the database, installs the new binary, runs migrations and checks /healthz; on failure it rolls back automatically." }),
      h("div", { class: "secret" }, h("span", { text: s.update_command }), h("button", { class: "iconbtn", "aria-label": "Copy command", onclick: () => copyText(s.update_command) }, icon("copy"))),
      h("p", { class: "small muted", style: { "margin-top": "8px" }, text: "Run it on the server. The gateway never updates itself and sends nothing to GitHub except the release query." }));
  };
  render(st);
  const check = session.perms.admin && st.enabled ? button("Check now", async () => {
    check.disabled = true;
    try { render(await post("/system/update/check")); toast("Release information updated."); } catch (e) { errorToast(e); } finally { check.disabled = false; }
  }) : null;
  body.append(panel("Updates", out, { footer: check }));
}

async function settingsTab(body) {
  const s = await get("/system/settings");
  const edit = session.perms.admin;
  const f = {
    ttl: field("queue.ttl", "Give up after", { value: s.queue.ttl, hint: "Messages still undelivered after this time move to the dead-letter queue." }),
    bi: field("queue.backoff_initial", "First retry after", { value: s.queue.backoff_initial }),
    bf: field("queue.backoff_factor", "Backoff factor", { type: "number", value: s.queue.backoff_factor }),
    bm: field("queue.backoff_max", "Longest retry interval", { value: s.queue.backoff_max }),
    workers: field("queue.workers", "Delivery workers", { type: "number", value: s.queue.workers }),
    dlq: field("queue.dlq_retention", "Keep dead-letter messages for", { value: s.queue.dlq_retention }),
    sd: field("queue.saturation_depth", "Saturation: pending messages", { type: "number", value: s.queue.saturation_depth }),
    so: field("queue.saturation_oldest", "Saturation: oldest pending message", { value: s.queue.saturation_oldest }),
    sf: field("queue.spool_free_percent", "Refuse new mail below this free disk space (%)", { type: "number", value: s.queue.spool_free_percent }),
    rl: field("retention.delivery_log", "Delivery log", { value: s.retention.delivery_log }),
    rs: field("retention.sandbox", "Sandbox messages", { value: s.retention.sandbox }),
    rp: field("retention.protection_events", "Protection events", { value: s.retention.protection_events }),
    rd: field("retention.delivered_metadata", "Delivered message metadata", { value: s.retention.delivered_metadata }),
    subj: field("privacy.log_subjects", "Record message subjects in logs", { type: "checkbox", value: s.privacy.log_subjects }),
    recv: field("privacy.received_header", "Received header", { options: [["minimal", "Minimal (gateway only)"], ["full", "Full (client address and host name)"], ["none", "None"]], value: s.privacy.received_header }),
    from: field("alerts.from", "Alert e-mail sender", { value: s.alerts.from, mono: true, placeholder: "rhenium@example.com", hint: "Defaults to rhenium@ and the instance host name." }),
    mph: field("alerts.max_per_hour", "Alert e-mails per hour (all channels)", { type: "number", value: s.alerts.max_per_hour }),
    warn: field("alerts.tls_warn_days", "Warn before certificate expiry (days)", { type: "number", value: s.alerts.tls_warn_days }),
  };
  const form = h("form", { class: "form" },
    h("fieldset", null, h("legend", { text: "Queue" }), h("div", { class: "row" }, f.ttl, f.bi, f.bf, f.bm), h("div", { class: "row" }, f.workers, f.dlq), h("div", { class: "row" }, f.sd, f.so, f.sf)),
    h("fieldset", null, h("legend", { text: "Retention" }), h("div", { class: "row" }, f.rl, f.rs, f.rp, f.rd)),
    h("fieldset", null, h("legend", { text: "Privacy" }), f.subj, f.recv),
    h("fieldset", null, h("legend", { text: "Alert e-mail" }), f.from, h("div", { class: "row" }, f.mph, f.warn)));
  if (!edit) form.querySelectorAll("input, select").forEach((i) => (i.disabled = true));
  body.append(panel("Operational settings", form, { meta: "Durations accept s, m, h and d", footer: edit ? button("Save settings", async () => {
    const n = (w) => Number(val(w));
    const b = { queue: { ...s.queue, ttl: val(f.ttl), backoff_initial: val(f.bi), backoff_factor: n(f.bf), backoff_max: val(f.bm), workers: n(f.workers), dlq_retention: val(f.dlq),
      saturation_depth: n(f.sd), saturation_oldest: val(f.so), spool_free_percent: n(f.sf) },
    retention: { delivery_log: val(f.rl), sandbox: val(f.rs), protection_events: val(f.rp), delivered_metadata: val(f.rd) },
    privacy: { log_subjects: val(f.subj), received_header: val(f.recv) }, alerts: { from: val(f.from), max_per_hour: n(f.mph), tls_warn_days: n(f.warn) } };
    try { await put("/system/settings", b); toast("Settings saved."); } catch (e) { showErrors(form, e).length && errorToast(e); }
  }, "primary") : null }));
}

async function testTab(body) {
  const [clients, ups] = await Promise.all([get("/clients").then((r) => r.items), get("/upstreams").then((r) => r.items).catch(() => [])]);
  const f = {
    client: field("client_id", "Send as relay client", { options: clients.map((c) => [String(c.id), c.name]) }),
    from: field("from", "Sender", { mono: true, placeholder: "storage-alerts@example.com" }),
    to: field("to", "Recipient", { mono: true, placeholder: "infra-ops@example.com" }),
    subject: field("subject", "Subject", { value: "Rhenium diagnostic message" }),
    upstream: field("upstream_id", "Upstream", { options: [["", "Use routing"], ...ups.map((u) => [String(u.id), u.name])] }),
    dry: field("dry_run", "Dry run: check policy, rewriting, DKIM and routing without sending", { type: "checkbox" }),
  };
  const out = h("div");
  const form = h("form", { class: "form" }, f.client, h("div", { class: "row" }, f.from, f.to), f.subject, f.upstream, f.dry);
  const send = button("Send test e-mail", async () => {
    send.disabled = true;
    clear(out).append(h("p", { class: "muted", text: "Running the pipeline…" }));
    try {
      const r = await post("/system/test-email", { client_id: Number(val(f.client)), from: val(f.from), to: val(f.to), subject: val(f.subject),
        upstream_id: val(f.upstream) ? Number(val(f.upstream)) : null, dry_run: val(f.dry) });
      clear(out).append(h("p", null, pill(r.outcome === "dry_run" ? "dry_run" : r.outcome), r.message_id ? h("span", { class: "muted" }, " Message ", mono(r.message_id)) : null),
        h("ul", { class: "transcript" }, r.steps.map((s) => h("li", null, h("span", { class: "s-" + (/fail|rejected/.test(s.result) ? "danger" : "success"), style: { color: "var(--c)" }, text: "●" }),
          h("span", { text: sentence(s.step) }), h("span", null, h("span", { class: "mono", text: s.result }), s.detail ? h("div", { class: "small muted", text: s.detail }) : null,
            s.upstream ? h("div", { class: "small muted", text: `${s.upstream}${s.tls ? " · " + s.tls : ""}${s.latency_ms ? " · " + s.latency_ms + " ms" : ""}` }) : null)))));
    } catch (e) { clear(out); showErrors(form, e).length && errorToast(e); } finally { send.disabled = false; }
  }, "primary");
  body.append(h("div", { class: "grid cols-2" }, panel("Send a diagnostic message", form, { footer: send }), panel("Result", out)));
  if (!clients.length) body.prepend(h("div", { class: "banner info" }, "Add a relay client first; the test message runs through that client's policy."));
}
