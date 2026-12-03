import { h, clear, get, post, patch, del, panel, table, pill, mono, fmtNum, fmtTime, kv, drawer, button, errorToast, toast, confirmAction, secretDialog,
  field, val, intOrNull, showErrors, session, sentence, dialog } from "../core.js";

const AUTH = [["credentials", "SMTP credentials"], ["network", "Source network only"], ["both", "Credentials and source network"]];

export async function clientsPage(root, ctx) {
  const canEdit = session.perms.configure;
  const body = h("div");
  const banners = h("div", { class: "grid" });
  root.append(h("div", { class: "pagehead" }, h("h1", { text: "Relay Clients" }), h("span", { class: "spacer" }),
    canEdit ? button("Add relay client", () => edit(null), "primary", "plus") : null,
    h("p", { text: "Internal systems allowed to submit mail, how they authenticate, what they may send and how fast." })), banners, panel(null, body, { flush: true }));
  let data, defaults, routes;

  async function load() {
    [data, defaults, routes] = await Promise.all([get("/clients"), get("/protection/defaults"), get("/routes").then((r) => r.items).catch(() => [])]);
    clear(banners);
    const plain = data.items.filter((c) => c.tls_policy === "plaintext_allowed");
    if (plain.length) banners.append(h("div", { class: "banner hazard", style: { "--c": "var(--rh-warning)" } },
      h("strong", { text: "Security exception: plaintext SMTP allowed" }),
      `${plain.map((c) => c.name).join(", ")} may submit mail without TLS from ${plain.length === 1 ? "its" : "their"} own networks. Credentials and message content cross the network unencrypted.`));
    clear(body).append(table([
      { label: "Name", cell: (c) => h("div", null, h("div", { text: c.name }), c.description ? h("div", { class: "small muted", text: c.description }) : null) },
      { label: "Status", cell: (c) => !c.enabled ? pill("disabled") : c.breaker.state !== "closed" ? pill(c.breaker.state, c.breaker.state === "open" ? "Quarantined" : "Half-open") : c.delivery_mode === "sandbox" ? pill("sandboxed", "Sandbox") : pill("active") },
      { label: "Authentication", cell: (c) => h("div", null, h("div", { text: AUTH.find((a) => a[0] === c.auth_mode)[1] }),
        h("div", { class: "small muted mono", text: [c.smtp_username, ...c.networks.map((n) => n.cidr)].filter(Boolean).join(" · ") })) },
      { label: "TLS", cell: (c) => c.tls_policy === "plaintext_allowed" ? pill("deferred", "Plaintext allowed") : h("span", { class: "secondary", text: "Required" }) },
      { label: "Accepted 24 h", cell: (c) => fmtNum(c.last_24h.accepted), num: true },
      { label: "Rejected 24 h", cell: (c) => fmtNum(c.last_24h.rejected), num: true },
      { label: "Rate now", cell: (c) => `${fmtNum(c.usage.minute, 0)} / ${c.effective_limits.per_minute || "∞"} per min`, num: true },
    ], data.items, { empty: "No relay clients yet. Add a relay client to let an internal system submit mail.", emptyAction: canEdit ? button("Add relay client", () => edit(null), "primary") : null,
      onRow: (c) => inspect(c.id) }));
  }

  async function inspect(id) {
    const c = await get("/clients/" + id).catch(errorToast);
    if (!c) return;
    const d = drawer(c.name);
    const l = c.effective_limits;
    const inh = (v) => (v === null ? h("span", { class: "muted", text: " (default)" }) : "");
    d.body.append(
      h("section", null, kv([
        ["Status", c.enabled ? pill("active", "Enabled") : pill("disabled")], ["Circuit breaker", pill(c.breaker.state)],
        ["Authentication", AUTH.find((a) => a[0] === c.auth_mode)[1]], ["SMTP user name", c.smtp_username ? mono(c.smtp_username) : undefined],
        ["Password", c.auth_mode !== "network" ? (c.password_configured ? `Configured${c.credentials_rotated_at ? ", rotated " + fmtTime(c.credentials_rotated_at) : ""}` : "Not set") : undefined],
        ["Networks", c.networks.length ? h("div", null, c.networks.map((n) => h("div", null, mono(n.cidr), n.note ? h("span", { class: "muted", text: " " + n.note }) : null))) : "–"],
        ["TLS", c.tls_policy === "plaintext_allowed" ? pill("deferred", "Plaintext allowed") : "Required"], ["Delivery mode", c.delivery_mode === "sandbox" ? pill("sandboxed", "Sandbox") : "Relay"],
        ["Allowed senders", c.allowed_senders.length ? h("div", null, c.allowed_senders.map((p) => h("div", null, mono(p.pattern), h("span", { class: "muted", text: " " + p.kind })))) : h("span", { class: "muted", text: "Rewrite targets only" })],
        ["Allowed recipients", c.allowed_recipients.length ? h("div", null, c.allowed_recipients.map((p) => h("div", null, mono(p.pattern), h("span", { class: "muted", text: " " + p.kind })))) : "Any recipient"],
        ["Envelope rewrite", c.rewrite.envelope_mode === "off" ? "Off" : h("span", null, sentence(c.rewrite.envelope_mode), " → ", mono(c.rewrite.envelope_from))],
        ["Header From rewrite", c.rewrite.header_mode === "off" ? "Off" : h("span", null, sentence(c.rewrite.header_mode), " → ", mono(c.rewrite.header_from), c.rewrite.display_name ? ` "${c.rewrite.display_name}"` : "")],
      ])),
      h("section", null, h("h3", { text: "Effective limits" }), kv([
        ["Per minute", h("span", null, l.per_minute ? fmtNum(l.per_minute) : "Unlimited", inh(c.limits.per_minute))],
        ["Per hour", h("span", null, l.per_hour ? fmtNum(l.per_hour) : "Unlimited", inh(c.limits.per_hour))],
        ["Per day", h("span", null, l.per_day ? fmtNum(l.per_day) : "Unlimited", inh(c.limits.per_day))],
        ["Maximum size", h("span", null, `${fmtNum(l.max_message_bytes / 1048576, 1)} MB`, inh(c.limits.max_message_bytes))],
        ["Maximum recipients", h("span", null, fmtNum(l.max_recipients), inh(c.limits.max_recipients))],
        ["Duplicate storms", `${l.dup_threshold} copies in ${l.dup_window}: ${l.dup_action}`], ["Breaker action", sentence(l.breaker_action)]])),
      h("section", null, h("h3", { text: "Last 24 hours" }), kv(Object.entries(c.last_24h || {}).filter(([k]) => k !== "bytes_in").map(([k, v]) => [sentence(k), fmtNum(v)]))));
    if (!canEdit) return;
    d.footer.append(button("Edit", () => { d.close(); edit(c); }, "primary"));
    if (c.auth_mode !== "network") {
      d.footer.append(button("Rotate credentials", async () => {
        if (!(await confirmAction("Rotate credentials", `A new password is generated for ${c.smtp_username}. The current password stops working immediately; update the system that uses it.`, "Rotate credentials", false))) return;
        try {
          const r = await post(`/clients/${c.id}/credentials/rotate`);
          await secretDialog("New SMTP password", `User name: ${c.smtp_username}. Configure this password on the client system.`, r.generated_password);
          toast("Credentials rotated.");
        } catch (e) { errorToast(e); }
      }));
      d.footer.append(button("Test password", () => testAuth(c)));
    }
    if (session.perms.operate && c.breaker.state === "closed") d.footer.append(button("Quarantine", async () => {
      if (!(await confirmAction("Quarantine client", `New mail from ${c.name} is accepted but held in quarantine until you reset the circuit breaker.`, "Quarantine client", true))) return;
      try { await post(`/protection/breakers/${c.id}/open`); toast(`${c.name} quarantined.`); d.close(); load(); } catch (e) { errorToast(e); }
    }));
    d.footer.append(button("Delete", async () => {
      if (!(await confirmAction("Delete relay client", `${c.name} can no longer submit mail. Its log entries are kept. Disabling the client is the reversible alternative.`, `Delete ${c.name}`))) return;
      try { await del("/clients/" + c.id, { ifMatch: c.updated_at }); toast("Relay client deleted."); d.close(); load(); } catch (e) { errorToast(e); }
    }, "danger"));
  }

  function testAuth(c) {
    const pw = field("password", "Password", { type: "password" });
    const res = h("div");
    dialog("Test SMTP password", h("div", null, h("p", { class: "secondary", text: `Checks a password for ${c.smtp_username} without opening an SMTP session.` }), pw, res), [
      { label: "Close" },
      { label: "Check", kind: "primary", action: async () => {
        const r = await post(`/clients/${c.id}/test-auth`, { password: pw.input.value });
        clear(res).append(r.valid ? pill("valid", "The password is correct.") : pill("invalid", "The password is not correct."));
        return false;
      } }]);
  }

  // ---------------------------------------------------------------- editor

  function listEditor(title, items, kinds, hint) {
    const wrap = h("div", { class: "field", "data-field": title.key });
    const list = h("div", { class: "list-edit" });
    const add = (it) => {
      const kind = h("select", { "aria-label": "Kind" }, kinds.map(([v, l]) => h("option", { value: v, text: l })));
      kind.value = it.kind || kinds[0][0];
      const inp = h("input", { type: "text", class: "mono", value: it.pattern || it.cidr || "", "aria-label": title.label, placeholder: title.placeholder });
      const note = kinds.length ? null : h("input", { type: "text", value: it.note || "", placeholder: "Note (optional)", "aria-label": "Note" });
      const row = h("div", { class: "item" + (kinds.length ? "" : " two") }, kinds.length ? kind : inp, kinds.length ? inp : note,
        h("button", { type: "button", class: "btn ghost small", text: "Remove", onclick: () => row.remove() }));
      row.get = () => (kinds.length ? { kind: kind.value, pattern: inp.value.trim() } : { cidr: inp.value.trim(), note: note.value.trim() });
      list.append(row);
    };
    items.forEach(add);
    wrap.append(h("label", { text: title.label }), list, h("button", { type: "button", class: "btn small", onclick: () => add({}) }, "Add"),
      hint ? h("div", { class: "hint", text: hint }) : null, h("div", { class: "error", hidden: true }));
    wrap.values = () => [...list.children].map((r) => r.get()).filter((x) => x.pattern || x.cidr);
    return wrap;
  }

  function edit(c) {
    const isNew = !c;
    c = c || { enabled: true, auth_mode: "credentials", tls_policy: "required", delivery_mode: "relay", networks: [], allowed_senders: [], allowed_recipients: [],
      rewrite: { envelope_mode: "off", header_mode: "off", preserve_reply_to: true }, limits: {}, duplicates: {} };
    const d = drawer(isNew ? "Add relay client" : `Edit ${c.name}`, { wide: true });
    const D = defaults;
    const f = {
      name: field("name", "Name", { value: c.name, placeholder: "Storage Array" }),
      description: field("description", "Description", { value: c.description, placeholder: "Primary storage cluster, data center 1" }),
      enabled: field("enabled", "Enabled", { type: "checkbox", value: c.enabled }),
      auth_mode: field("auth_mode", "Authentication", { options: AUTH, value: c.auth_mode }),
      smtp_username: field("smtp_username", "SMTP user name", { value: c.smtp_username, mono: true, placeholder: "storage-array" }),
      password: field("password", isNew ? "Password" : "New password", { type: "password", autocomplete: "new-password",
        hint: isNew ? "Leave empty to generate a strong password (shown once)." : "Leave empty to keep the current password." }),
      tls_policy: field("tls_policy", "Transport security", { options: [["required", "TLS required (STARTTLS or SMTPS)"], ["plaintext_allowed", "Allow plaintext from this client's networks (security exception)"]], value: c.tls_policy,
        hint: data.allow_plaintext_exceptions ? "Plaintext is only accepted from the client's own networks and is flagged in the UI." : "Plaintext exceptions are disabled in rhenium.yaml (smtp.allow_plaintext_exceptions)." }),
      delivery_mode: field("delivery_mode", "Delivery mode", { options: [["relay", "Relay to upstreams"], ["sandbox", "Sandbox: accept and keep, never relay"]], value: c.delivery_mode }),
      env_mode: field("rewrite.envelope_mode", "Envelope sender rewrite", { options: [["off", "Off"], ["invalid_only", "Only invalid or unauthorized senders"], ["always", "Always"]], value: c.rewrite.envelope_mode }),
      env_from: field("rewrite.envelope_from", "Rewrite envelope sender to", { value: c.rewrite.envelope_from, mono: true, placeholder: "storage-alerts@example.com" }),
      hdr_mode: field("rewrite.header_mode", "Header From rewrite", { options: [["off", "Off"], ["invalid_only", "Only invalid or unauthorized addresses"], ["always", "Always"]], value: c.rewrite.header_mode }),
      hdr_from: field("rewrite.header_from", "Rewrite From to", { value: c.rewrite.header_from, mono: true, placeholder: "storage-alerts@example.com" }),
      display: field("rewrite.display_name", "Display name", { value: c.rewrite.display_name, placeholder: "Storage Array (DC1)" }),
      reply: field("rewrite.preserve_reply_to", "Keep the original address as Reply-To", { type: "checkbox", value: c.rewrite.preserve_reply_to }),
      per_minute: field("limits.per_minute", "Per minute", { type: "number", min: 0, value: c.limits.per_minute, placeholder: `Default ${D.per_minute || "unlimited"}` }),
      per_hour: field("limits.per_hour", "Per hour", { type: "number", min: 0, value: c.limits.per_hour, placeholder: `Default ${D.per_hour || "unlimited"}` }),
      per_day: field("limits.per_day", "Per day", { type: "number", min: 0, value: c.limits.per_day, placeholder: `Default ${D.per_day || "unlimited"}` }),
      max_size: field("limits.max_message_bytes", "Maximum size (bytes)", { type: "number", min: 1, value: c.limits.max_message_bytes, placeholder: `Default ${D.max_message_bytes}` }),
      max_rcpt: field("limits.max_recipients", "Maximum recipients", { type: "number", min: 1, value: c.limits.max_recipients, placeholder: `Default ${D.max_recipients}` }),
      dup_window: field("duplicates.window", "Duplicate window", { value: c.duplicates.window, placeholder: `Default ${D.dup_window}` }),
      dup_threshold: field("duplicates.threshold", "Copies allowed", { type: "number", min: 1, value: c.duplicates.threshold, placeholder: `Default ${D.dup_threshold}` }),
      dup_action: field("duplicates.action", "Then", { options: [["", `Default (${D.dup_action})`], ["suppress", "Suppress (accept and drop)"], ["defer", "Defer (451)"], ["reject", "Reject (550)"]], value: c.duplicates.action || "" }),
      breaker: field("breaker_action", "When the circuit breaker opens", { options: [["", `Default (${D.breaker_action})`], ["quarantine", "Quarantine new mail"], ["defer", "Defer new mail (451)"], ["reject", "Reject new mail (554)"]], value: c.breaker_action || "" }),
      route: field("route_id", "Route", { options: [["", "Use routing rules"], ...routes.map((r) => [String(r.id), `Always use ${r.name}`])], value: c.route_id ? String(c.route_id) : "" }),
    };
    const nets = listEditor({ key: "networks", label: "Source networks", placeholder: "10.20.0.0/24" }, c.networks, [], "CIDR notation; IPv4 and IPv6. The most specific network decides which client a session belongs to.");
    const senders = listEditor({ key: "allowed_senders", label: "Allowed senders", placeholder: "storage-alerts@example.com" }, c.allowed_senders,
      [["address", "Address"], ["domain", "Domain"], ["subdomains", "Subdomains"]], "Required unless sender rewriting is configured: the client may only send as these senders. Rewrite targets are always allowed.");
    const rcpts = listEditor({ key: "allowed_recipients", label: "Allowed recipients", placeholder: "example.com" }, c.allowed_recipients,
      [["domain", "Domain"], ["address", "Address"], ["subdomains", "Subdomains"]], "Empty allows any recipient.");
    const err = h("div", { class: "banner error", hidden: true });
    const authDeps = () => {
      const m = f.auth_mode.input.value;
      f.smtp_username.hidden = f.password.hidden = m === "network";
      nets.hidden = false;
    };
    f.auth_mode.input.addEventListener("change", authDeps);
    authDeps();
    const form = h("form", { class: "form" }, err,
      h("fieldset", null, h("legend", { text: "Identity" }), f.name, f.description, f.enabled),
      h("fieldset", null, h("legend", { text: "Authentication" }), f.auth_mode, h("div", { class: "row" }, f.smtp_username, f.password), nets),
      h("fieldset", null, h("legend", { text: "Transport and delivery" }), f.tls_policy, f.delivery_mode, f.route),
      h("fieldset", null, h("legend", { text: "Senders and recipients" }), senders, rcpts),
      h("fieldset", null, h("legend", { text: "Rewriting" }), h("div", { class: "row" }, f.env_mode, f.env_from), h("div", { class: "row" }, f.hdr_mode, f.hdr_from), f.display, f.reply),
      h("fieldset", null, h("legend", { text: "Limits" }), h("p", { class: "small muted", text: "Empty fields inherit the global defaults under Protection Rules. 0 means unlimited for rate limits." }),
        h("div", { class: "row" }, f.per_minute, f.per_hour, f.per_day), h("div", { class: "row" }, f.max_size, f.max_rcpt)),
      h("fieldset", null, h("legend", { text: "Duplicate storms and circuit breaker" }), h("div", { class: "row" }, f.dup_window, f.dup_threshold, f.dup_action), f.breaker));
    d.body.append(form);
    const save = h("button", { class: "btn primary", type: "button", text: isNew ? "Add relay client" : "Save changes" });
    d.footer.append(save, button("Cancel", () => d.close(), "ghost"));
    save.addEventListener("click", async () => {
      const body = {
        name: val(f.name), description: val(f.description), enabled: val(f.enabled), auth_mode: val(f.auth_mode),
        smtp_username: val(f.auth_mode) === "network" ? null : val(f.smtp_username), networks: nets.values(), tls_policy: val(f.tls_policy), delivery_mode: val(f.delivery_mode),
        allowed_senders: senders.values(), allowed_recipients: rcpts.values(),
        rewrite: { envelope_mode: val(f.env_mode), envelope_from: val(f.env_from) || null, header_mode: val(f.hdr_mode), header_from: val(f.hdr_from) || null,
          display_name: val(f.display) || null, preserve_reply_to: val(f.reply) },
        limits: { per_minute: intOrNull(f.per_minute), per_hour: intOrNull(f.per_hour), per_day: intOrNull(f.per_day), max_message_bytes: intOrNull(f.max_size), max_recipients: intOrNull(f.max_rcpt) },
        duplicates: { window: val(f.dup_window) || null, threshold: intOrNull(f.dup_threshold), action: val(f.dup_action) || null },
        breaker_action: val(f.breaker) || null, route_id: val(f.route) ? Number(val(f.route)) : null,
      };
      if (f.password.input.value) body.password = f.password.input.value;
      save.disabled = true;
      err.hidden = true;
      try {
        const r = isNew ? await post("/clients", body) : await patch("/clients/" + c.id, body, { ifMatch: c.updated_at });
        d.close();
        if (r.generated_password) await secretDialog("SMTP password", `User name: ${r.smtp_username}. Configure this password on the client system.`, r.generated_password);
        toast(isNew ? "Relay client added." : "Changes saved.");
        load();
      } catch (e) {
        const rest = showErrors(form, e);
        if (rest.length) { err.hidden = false; err.textContent = rest.join(" "); }
        form.querySelector("[aria-invalid]")?.scrollIntoView({ block: "center" });
      } finally { save.disabled = false; }
    });
  }

  await load();
}
