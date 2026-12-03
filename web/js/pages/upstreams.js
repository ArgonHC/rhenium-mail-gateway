import { h, clear, get, post, patch, del, panel, table, pill, mono, fmtTime, fmtAgo, kv, drawer, button, errorToast, toast, confirmAction, field, val, intOrNull,
  showErrors, session, sentence, copyText, icon, svg } from "../core.js";

const TABS = [["", "Upstreams"], ["routes", "Routes"], ["dkim", "DKIM keys"]];

export async function upstreamsPage(root, ctx) {
  const sub = ctx.path.split("/")[2] || "";
  const tabs = h("div", { class: "tabs", role: "tablist" }, TABS.map(([k, l]) => {
    const a = h("a", { href: "/upstreams" + (k ? "/" + k : ""), role: "tab", "aria-selected": String(k === sub), text: l });
    a.addEventListener("click", (e) => { e.preventDefault(); ctx.navigate(a.getAttribute("href")); });
    return a;
  }));
  const body = h("div", { class: "grid" });
  const actions = h("div", { class: "toolbar" });
  root.append(h("div", { class: "pagehead" }, h("h1", { text: "Upstream & Routing" }), h("span", { class: "spacer" }), actions,
    h("p", { text: "Smart hosts that carry mail out, the rules that choose between them, and DKIM signing keys." })), tabs, body);
  if (sub === "routes") return routesTab(body, actions);
  if (sub === "dkim") return dkimTab(body, actions);
  return upstreamsTab(body, actions);
}

const canEdit = () => session.perms.configure;

// ------------------------------------------------------------------ upstreams

async function upstreamsTab(body, actions) {
  if (canEdit()) actions.append(button("Add upstream", () => editUpstream(null, reload), "primary", "plus"));
  const list = h("div");
  body.append(h("div", { id: "up-banners", class: "grid" }), panel(null, list, { flush: true }));
  async function reload() {
    const r = await get("/upstreams");
    const banners = body.querySelector("#up-banners");
    clear(banners);
    const unverified = r.items.filter((u) => u.tls_mode !== "none" && !u.tls_verify);
    const plain = r.items.filter((u) => u.tls_mode === "none");
    if (unverified.length) banners.append(h("div", { class: "banner hazard", style: { "--c": "var(--rh-warning)" } }, h("strong", { text: "Security exception: certificate verification disabled" }),
      `${unverified.map((u) => u.name).join(", ")} accept${unverified.length === 1 ? "s" : ""} any TLS certificate. Use a private CA bundle or a public-key pin instead.`));
    if (plain.length) banners.append(h("div", { class: "banner hazard", style: { "--c": "var(--rh-warning)" } }, h("strong", { text: "Security exception: unencrypted upstream" }),
      `${plain.map((u) => u.name).join(", ")} receive${plain.length === 1 ? "s" : ""} mail without TLS.`));
    clear(list).append(table([
      { label: "Name", cell: (u) => u.name },
      { label: "Endpoint", cell: (u) => mono(`${u.host}:${u.port}`) },
      { label: "TLS", cell: (u) => u.tls_mode === "none" ? pill("deferred", "None") : h("span", null, sentence(u.tls_mode), !u.tls_verify ? h("span", { class: "muted", text: " · unverified" }) : "") },
      { label: "Authentication", cell: (u) => u.auth_mechanism === "none" ? "None" : h("span", null, u.auth_mechanism.toUpperCase(), " ", mono(u.auth_username)) },
      { label: "Health", cell: (u) => u.enabled ? pill(u.health.state) : pill("disabled") },
      { label: "Last success", cell: (u) => fmtAgo(u.health.last_success_at) },
      { label: "Routes", cell: (u) => (u.routes || []).join(", ") || h("span", { class: "muted", text: "Not used" }) },
    ], r.items, { empty: "No upstream yet. Add the smart host that delivers your mail, for example your provider's relay or an internal mail transfer agent.",
      emptyAction: canEdit() ? button("Add upstream", () => editUpstream(null, reload), "primary") : null, onRow: (u) => inspectUpstream(u, reload) }));
  }
  await reload();
}

function inspectUpstream(u, reload) {
  const d = drawer(u.name);
  d.body.append(h("section", null, kv([
    ["Endpoint", mono(`${u.host}:${u.port}`)], ["TLS", `${sentence(u.tls_mode)}${u.tls_mode !== "none" ? (u.tls_verify ? ", certificate verified" : ", not verified") : ""}`],
    ["Server name", u.tls_server_name ? mono(u.tls_server_name) : undefined], ["Private CA", u.tls_ca_pem ? "Configured" : undefined], ["Key pin", u.tls_pin_sha256 ? mono(u.tls_pin_sha256) : undefined],
    ["Authentication", u.auth_mechanism === "none" ? "None" : `${u.auth_mechanism.toUpperCase()} as ${u.auth_username}, password ${u.password_configured ? "configured" : "missing"}`],
    ["HELO name", u.helo_name ? mono(u.helo_name) : "Instance host name"], ["Connections", u.max_connections],
    ["Rate limits", [u.rate_per_minute ? `${u.rate_per_minute}/min` : "", u.rate_per_hour ? `${u.rate_per_hour}/h` : ""].filter(Boolean).join(", ") || "None"],
    ["Health", pill(u.health.state)], ["Last success", fmtTime(u.health.last_success_at)], ["Last failure", fmtTime(u.health.last_failure_at)],
    ["Last error", u.health.last_error ? h("pre", { class: "raw", text: u.health.last_error }) : "–"]])));
  const result = h("section");
  d.body.append(result);
  if (!canEdit()) return;
  const test = button("Test connection", async () => {
    test.disabled = true;
    clear(result).append(h("p", { class: "muted", text: "Connecting…" }));
    try { renderProbe(result, await post(`/upstreams/${u.id}/test`)); } catch (e) { errorToast(e); clear(result); } finally { test.disabled = false; }
  }, "primary");
  d.footer.append(test, button("Edit", () => { d.close(); editUpstream(u, reload); }),
    button("Delete", async () => {
      if (!(await confirmAction("Delete upstream", `${u.name} is removed. Routes must not use it any more.`, `Delete ${u.name}`))) return;
      try { await del("/upstreams/" + u.id); toast("Upstream deleted."); d.close(); reload(); } catch (e) { errorToast(e); }
    }, "danger"));
}

function renderProbe(el, r) {
  clear(el).append(h("h3", { text: r.ok ? "Connection test passed" : "Connection test failed" }),
    h("ul", { class: "transcript" }, r.steps.map((s) => h("li", null, svgStatus(s.result !== "fail"), h("span", { text: sentence(s.step) }),
      h("span", null, h("span", { class: "mono", text: s.detail || s.result || "" }), s.elapsed_ms ? h("span", { class: "muted small", text: ` ${s.elapsed_ms} ms` }) : null)))));
  if (r.certificate) el.append(h("h3", { text: "Server certificate", style: { "margin-top": "16px" } }), kv([["Subject", r.certificate.subject], ["Issuer", r.certificate.issuer],
    ["Names", mono((r.certificate.dns_names || []).join(", "))], ["Expires", fmtTime(r.certificate.not_after)], ["Key pin (SHA-256)", h("span", null, mono(r.certificate.spki_sha256), " ",
      h("button", { class: "iconbtn", "aria-label": "Copy pin", onclick: () => copyText(r.certificate.spki_sha256) }, icon("copy")))], ["TLS", mono(`${r.tls_version || ""} ${r.tls_cipher || ""}`)]]));
}

function svgStatus(ok) {
  return h("span", { class: "s-" + (ok ? "success" : "danger"), style: { color: "var(--c)" } },
    svg("svg", { viewBox: "0 0 10 10", width: 10, height: 10, "aria-label": ok ? "passed" : "failed", role: "img" },
      ok ? svg("circle", { cx: 5, cy: 5, r: 4.5, fill: "currentColor" }) : svg("path", { d: "M1.5 1.5l7 7M8.5 1.5l-7 7", stroke: "currentColor", "stroke-width": 1.8 })));
}

function editUpstream(u, reload) {
  const isNew = !u;
  u = u || { port: 587, tls_mode: "starttls", tls_verify: true, auth_mechanism: "plain", max_connections: 4, connect_timeout_ms: 15000, command_timeout_ms: 60000, enabled: true };
  const d = drawer(isNew ? "Add upstream" : `Edit ${u.name}`, { wide: true });
  const f = {
    name: field("name", "Name", { value: u.name, placeholder: "Primary relay" }),
    host: field("host", "Host", { value: u.host, mono: true, placeholder: "smtp-relay.example.com" }),
    port: field("port", "Port", { type: "number", value: u.port, min: 1, max: 65535 }),
    tls_mode: field("tls_mode", "TLS", { options: [["starttls", "STARTTLS (port 587 or 25)"], ["implicit", "Implicit TLS (port 465)"], ["none", "None (security exception)"]], value: u.tls_mode }),
    tls_verify: field("tls_verify", "Verify the server certificate", { type: "checkbox", value: u.tls_verify, hint: "Turn off only for a test system; prefer a private CA bundle or a pin." }),
    tls_server_name: field("tls_server_name", "Certificate name", { value: u.tls_server_name, mono: true, hint: "If the certificate names a different host than the address above." }),
    tls_ca_pem: field("tls_ca_pem", "Private CA bundle (PEM)", { type: "textarea", value: u.tls_ca_pem, placeholder: "-----BEGIN CERTIFICATE-----", hint: "For upstreams with certificates from an internal PKI." }),
    tls_pin: field("tls_pin_sha256", "Public-key pin (SHA-256, base64)", { value: u.tls_pin_sha256, mono: true, hint: "Optional. The connection test shows the server's pin." }),
    auth: field("auth_mechanism", "Authentication", { options: [["plain", "PLAIN"], ["login", "LOGIN"], ["none", "None"]], value: u.auth_mechanism }),
    user: field("auth_username", "User name", { value: u.auth_username, mono: true }),
    pw: field("auth_password", u.password_configured ? "Replace password" : "Password", { type: "password", autocomplete: "new-password", hint: u.password_configured ? "Configured. Leave empty to keep it." : "" }),
    helo: field("helo_name", "HELO name", { value: u.helo_name, mono: true, hint: "Defaults to the instance host name." }),
    max_conn: field("max_connections", "Parallel connections", { type: "number", min: 1, max: 64, value: u.max_connections }),
    rpm: field("rate_per_minute", "Messages per minute", { type: "number", min: 1, value: u.rate_per_minute, placeholder: "No limit" }),
    rph: field("rate_per_hour", "Messages per hour", { type: "number", min: 1, value: u.rate_per_hour, placeholder: "No limit" }),
    cto: field("connect_timeout_ms", "Connect timeout (ms)", { type: "number", value: u.connect_timeout_ms }),
    cmd: field("command_timeout_ms", "Command timeout (ms)", { type: "number", value: u.command_timeout_ms }),
    enabled: field("enabled", "Enabled", { type: "checkbox", value: u.enabled }),
  };
  const deps = () => { const none = f.auth.input.value === "none"; f.user.hidden = f.pw.hidden = none; };
  f.auth.input.addEventListener("change", deps);
  deps();
  const err = h("div", { class: "banner error", hidden: true });
  const form = h("form", { class: "form" }, err,
    h("fieldset", null, h("legend", { text: "Connection" }), f.name, h("div", { class: "row" }, f.host, f.port), f.enabled),
    h("fieldset", null, h("legend", { text: "TLS" }), f.tls_mode, f.tls_verify, f.tls_server_name, f.tls_ca_pem, f.tls_pin),
    h("fieldset", null, h("legend", { text: "Authentication" }), f.auth, h("div", { class: "row" }, f.user, f.pw)),
    h("fieldset", null, h("legend", { text: "Limits and timeouts" }), f.helo, h("div", { class: "row" }, f.max_conn, f.rpm, f.rph), h("div", { class: "row" }, f.cto, f.cmd)));
  d.body.append(form);
  const save = h("button", { class: "btn primary", type: "button", text: isNew ? "Add upstream" : "Save changes" });
  d.footer.append(save, button("Cancel", () => d.close(), "ghost"));
  save.addEventListener("click", async () => {
    const b = { name: val(f.name), host: val(f.host), port: Number(val(f.port)), tls_mode: val(f.tls_mode), tls_verify: val(f.tls_verify),
      tls_server_name: val(f.tls_server_name) || null, tls_ca_pem: val(f.tls_ca_pem) || null, tls_pin_sha256: val(f.tls_pin) || null,
      auth_mechanism: val(f.auth), auth_username: val(f.auth) === "none" ? null : val(f.user) || null, helo_name: val(f.helo) || null,
      max_connections: Number(val(f.max_conn)), rate_per_minute: intOrNull(f.rpm), rate_per_hour: intOrNull(f.rph),
      connect_timeout_ms: Number(val(f.cto)), command_timeout_ms: Number(val(f.cmd)), enabled: val(f.enabled) };
    if (f.pw.input.value) b.auth_password = f.pw.input.value;
    save.disabled = true;
    try {
      if (isNew) await post("/upstreams", b); else await patch("/upstreams/" + u.id, b, { ifMatch: u.updated_at });
      toast(isNew ? "Upstream added." : "Changes saved.");
      d.close(); reload();
    } catch (e) {
      const rest = showErrors(form, e);
      err.hidden = !rest.length; err.textContent = rest.join(" ");
    } finally { save.disabled = false; }
  });
}

// ------------------------------------------------------------------ routes

async function routesTab(body, actions) {
  const [ups, clients] = await Promise.all([get("/upstreams").then((r) => r.items), get("/clients").then((r) => r.items).catch(() => [])]);
  if (canEdit()) actions.append(button("Add route", () => editRoute(null), "primary", "plus"));
  const list = h("div");
  const resolver = h("div");
  body.append(panel("Routes", list, { flush: true, meta: "Evaluated in order: pinned client route, then by priority, then the default route" }), panel("Test routing", resolver));
  async function reload() {
    const r = await get("/routes");
    clear(list).append(table([
      { label: "Priority", cell: (x) => x.match_type === "default" ? "Last" : x.priority, num: true },
      { label: "Name", cell: (x) => x.name },
      { label: "Matches", cell: (x) => x.match_type === "default" ? h("span", { class: "secondary", text: "Everything else" }) : h("span", null, sentence(x.match_type), " ", mono(x.match_value)) },
      { label: "Targets", cell: (x) => h("div", null, x.targets.map((t, i) => h("div", null, h("span", { class: "muted", text: i === 0 ? "Primary " : `Fallback ${i} ` }), t.name, " ", pill(t.health)))) },
      { label: "Failover on 5xx", cell: (x) => (x.failover_on_permanent ? "Yes" : "No") },
      { label: "Status", cell: (x) => pill(x.enabled ? "active" : "disabled", x.enabled ? "Enabled" : "Disabled") },
    ], r.items, { empty: "No routes yet. Create the default route so accepted mail has an upstream.", emptyAction: canEdit() ? button("Add default route", () => editRoute(null, true), "primary") : null,
      onRow: canEdit() ? (x) => editRoute(x) : null }));
  }
  function editRoute(r, makeDefault) {
    const isNew = !r;
    r = r || { match_type: makeDefault ? "default" : "recipient_domain", priority: 100, targets: [], enabled: true };
    const d = drawer(isNew ? "Add route" : `Edit ${r.name}`);
    const f = {
      name: field("name", "Name", { value: r.name || (makeDefault ? "Default" : ""), placeholder: "Partner domains" }),
      match_type: field("match_type", "Match", { options: r.match_type === "default" ? [["default", "Everything else (default route)"]] :
        [["recipient_domain", "Recipient domain"], ["sender_domain", "Sender domain"], ["client", "Relay client"], ...(isNew ? [["default", "Everything else (default route)"]] : [])], value: r.match_type }),
      match_value: field("match_value", "Value", { value: r.match_value, mono: true, placeholder: "example.com or *.example.com", hint: "For relay clients, enter the client name." }),
      priority: field("priority", "Priority", { type: "number", value: r.priority, hint: "Lower numbers are evaluated first." }),
      failover: field("failover_on_permanent", "Also fail over on permanent (5xx) replies", { type: "checkbox", value: r.failover_on_permanent }),
      enabled: field("enabled", "Enabled", { type: "checkbox", value: r.enabled }),
    };
    const targets = h("div", { class: "field", "data-field": "targets" }, h("label", { text: "Upstreams, in order" }));
    const tl = h("div", { class: "list-edit" });
    const addT = (id) => {
      const s = h("select", { "aria-label": "Upstream" }, ups.map((u) => h("option", { value: u.id, text: u.name })));
      if (id) s.value = id;
      const row = h("div", { class: "item two" }, s, h("span"), h("button", { type: "button", class: "btn ghost small", text: "Remove", onclick: () => row.remove() }));
      row.get = () => Number(s.value);
      tl.append(row);
    };
    (r.targets.length ? r.targets.map((t) => t.upstream_id) : [ups[0]?.id]).forEach((id) => id && addT(id));
    targets.append(tl, h("button", { type: "button", class: "btn small", onclick: () => addT(), text: "Add fallback" }), h("div", { class: "error", hidden: true }));
    const deps = () => { f.match_value.hidden = f.priority.hidden = f.match_type.input.value === "default"; };
    f.match_type.input.addEventListener("change", deps);
    deps();
    const form = h("form", { class: "form" }, f.name, f.match_type, f.match_value, f.priority, targets, f.failover, f.enabled);
    d.body.append(form);
    if (!ups.length) d.body.prepend(h("div", { class: "banner info" }, "Add an upstream first."));
    d.footer.append(button(isNew ? "Add route" : "Save changes", async () => {
      const b = { name: val(f.name), match_type: val(f.match_type), match_value: val(f.match_type) === "default" ? null : val(f.match_value),
        priority: Number(val(f.priority) || 100), targets: [...tl.children].map((x) => x.get()), failover_on_permanent: val(f.failover), enabled: val(f.enabled) };
      try {
        if (isNew) await post("/routes", b); else await patch("/routes/" + r.id, b, { ifMatch: r.updated_at });
        toast(isNew ? "Route added." : "Changes saved."); d.close(); reload();
      } catch (e) { const rest = showErrors(form, e); if (rest.length) errorToast(e); }
    }, "primary"), button("Cancel", () => d.close(), "ghost"));
    if (!isNew && r.match_type !== "default") d.footer.append(button("Delete", async () => {
      if (!(await confirmAction("Delete route", `Mail that matched ${r.name} uses the next matching route.`, `Delete ${r.name}`))) return;
      try { await del("/routes/" + r.id); toast("Route deleted."); d.close(); reload(); } catch (e) { errorToast(e); }
    }, "danger"));
  }
  const cl = field("client_id", "Relay client", { options: [["", "Any client"], ...clients.map((c) => [String(c.id), c.name])] });
  const sender = field("sender", "Sender", { mono: true, placeholder: "alerts@example.com" });
  const rcpt = field("recipient", "Recipient", { mono: true, placeholder: "infra-ops@example.com" });
  const out = h("div");
  const form = h("form", { class: "form", onsubmit: async (e) => {
    e.preventDefault();
    try {
      const r = await post("/routes/resolve", { client_id: val(cl) ? Number(val(cl)) : 0, sender: val(sender), recipient: val(rcpt) });
      clear(out).append(r.route ? kv([["Route", r.route.name], ["Reason", r.reason], ["Targets", h("div", null, r.route.targets.map((t) => h("div", null, t.name, " ", pill(t.health))))]])
        : h("div", { class: "banner error" }, r.reason));
    } catch (ex) { showErrors(form, ex); }
  } }, h("div", { class: "row" }, cl, sender, rcpt), h("button", { class: "btn", type: "submit", text: "Resolve" }), out);
  resolver.append(form);
  await reload();
}

// ------------------------------------------------------------------ DKIM

async function dkimTab(body, actions) {
  if (canEdit()) actions.append(button("Generate DKIM key", () => createKey(), "primary", "plus"), button("Import key", () => importKey()));
  const list = h("div");
  body.append(panel(null, list, { flush: true }));
  async function reload() {
    const r = await get("/dkim-keys");
    clear(list).append(table([
      { label: "Domain", cell: (k) => mono(k.domain) },
      { label: "Selector", cell: (k) => mono(k.selector) },
      { label: "Algorithm", cell: (k) => k.algorithm === "ed25519" ? "Ed25519" : "RSA 2048" },
      { label: "Status", cell: (k) => pill(k.status) },
      { label: "DNS", cell: (k) => k.dns_verified_at ? pill("valid", "Verified") : pill("pending", "Not verified") },
      { label: "Created", cell: (k) => fmtTime(k.created_at) },
    ], r.items, { empty: "No DKIM keys. Generate a key per sending domain so receivers can verify your mail.", onRow: (k) => inspectKey(k) }));
  }
  function inspectKey(k) {
    const d = drawer(`${k.selector}._domainkey.${k.domain}`);
    const rec = k.dns_record;
    const line = (label, v) => h("div", null, h("div", { style: { flex: "1" } }, h("div", { class: "small muted", text: label }), h("code", { text: v })),
      h("button", { class: "iconbtn", "aria-label": "Copy " + label, onclick: () => copyText(v) }, icon("copy")));
    const dnsState = h("div");
    d.body.append(h("section", null, kv([["Domain", mono(k.domain)], ["Selector", mono(k.selector)], ["Algorithm", k.algorithm], ["Status", pill(k.status)],
      ["DNS verified", k.dns_verified_at ? fmtTime(k.dns_verified_at) : "Not yet"], ["Activated", fmtTime(k.activated_at)]])),
    h("section", null, h("h3", { text: "DNS record" }), h("p", { class: "small secondary", text: "Publish this TXT record in the DNS zone of the domain, then verify it before activating the key." }),
      h("div", { class: "dns" }, line("Name", rec.name), line("Value", rec.value), line("Zone-file line", rec.zone_line)), dnsState));
    if (!canEdit()) return;
    d.footer.append(button("Verify DNS", async () => {
      try {
        const r = await post(`/dkim-keys/${k.id}/verify-dns`);
        clear(dnsState).append(h("div", { class: "banner " + (r.match ? "info" : "error"), style: { "margin-top": "12px" } },
          r.match ? "The published record matches this key." : (r.error || `No matching record found at ${r.name}.`) + (r.found.length ? ` Found: ${r.found.join(" | ")}` : "")));
        if (r.match) reload();
      } catch (e) { errorToast(e); }
    }));
    if (k.status === "staged") d.footer.append(button("Activate", async () => {
      try { const r = await post(`/dkim-keys/${k.id}/activate`); toast(r.warning || "Key activated. New mail is signed with it."); d.close(); reload(); } catch (e) { errorToast(e); }
    }, "primary"));
    if (k.status === "active") d.footer.append(button("Retire", async () => {
      if (!(await confirmAction("Retire DKIM key", "Mail is no longer signed with this key. Keep the DNS record for a few days so receivers can still verify recent mail.", "Retire key", false))) return;
      try { await post(`/dkim-keys/${k.id}/retire`); toast("Key retired."); d.close(); reload(); } catch (e) { errorToast(e); }
    }));
    if (k.status !== "active") d.footer.append(button("Delete", async () => {
      if (!(await confirmAction("Delete DKIM key", "The private key is destroyed.", "Delete key"))) return;
      try { await del("/dkim-keys/" + k.id); toast("Key deleted."); d.close(); reload(); } catch (e) { errorToast(e); }
    }, "danger"));
  }
  function createKey() {
    const d = drawer("Generate DKIM key");
    const year = new Date().getFullYear();
    const f = { domain: field("domain", "Domain", { mono: true, placeholder: "example.com" }), selector: field("selector", "Selector", { mono: true, value: `rh${year}a` }),
      algorithm: field("algorithm", "Algorithm", { options: [["rsa-2048", "RSA 2048 (widest receiver support)"], ["ed25519", "Ed25519 (RFC 8463, sign in addition to RSA)"]] }) };
    const form = h("form", { class: "form" }, f.domain, f.selector, f.algorithm);
    d.body.append(form);
    d.footer.append(button("Generate key", async () => {
      try { const k = await post("/dkim-keys", { domain: val(f.domain), selector: val(f.selector), algorithm: val(f.algorithm) }); d.close(); toast("Key generated. Publish the DNS record next."); await reload(); inspectKey(k); }
      catch (e) { showErrors(form, e).length && errorToast(e); }
    }, "primary"), button("Cancel", () => d.close(), "ghost"));
  }
  function importKey() {
    const d = drawer("Import DKIM key");
    const f = { domain: field("domain", "Domain", { mono: true, placeholder: "example.com" }), selector: field("selector", "Selector", { mono: true }),
      pem: field("private_key_pem", "Private key (PKCS#8 PEM)", { type: "textarea", placeholder: "-----BEGIN PRIVATE KEY-----", rows: 8 }) };
    const form = h("form", { class: "form" }, f.domain, f.selector, f.pem);
    d.body.append(form);
    d.footer.append(button("Import key", async () => {
      try { const k = await post("/dkim-keys/import", { domain: val(f.domain), selector: val(f.selector), private_key_pem: f.pem.input.value }); d.close(); toast("Key imported."); await reload(); inspectKey(k); }
      catch (e) { showErrors(form, e).length && errorToast(e); }
    }, "primary"), button("Cancel", () => d.close(), "ghost"));
  }
  await reload();
}
