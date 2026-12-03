import { h, clear, get, post, put, patch, del, qs, panel, table, pill, mono, fmtTime, fmtAgo, kv, drawer, button, errorToast, toast, confirmAction, field, val,
  showErrors, session, sentence, secretDialog, download, dialog } from "../core.js";
import { enrollTOTP } from "../account.js";

export async function securityPage(root, ctx) {
  const sub = ctx.path.split("/")[2] || "";
  const p = session.perms;
  const all = [["", "Audit log", p.audit], ["users", "Users", p.admin], ["tokens", "API tokens", p.admin], ["tls", "TLS certificates", true],
    ["settings", "Sign-in policy", p.admin], ["account", "My account", true]];
  const visible = all.filter((t) => t[2]);
  let current = visible.find((t) => t[0] === sub) ? sub : visible[0][0];
  const tabs = h("div", { class: "tabs", role: "tablist" }, visible.map(([k, l]) => {
    const a = h("a", { href: "/security" + (k ? "/" + k : ""), role: "tab", "aria-selected": String(k === current), text: l });
    a.addEventListener("click", (e) => { e.preventDefault(); ctx.navigate(a.getAttribute("href")); });
    return a;
  }));
  const actions = h("div", { class: "toolbar" });
  const body = h("div", { class: "grid" });
  root.append(h("div", { class: "pagehead" }, h("h1", { text: "Security & Audit" }), h("span", { class: "spacer" }), actions,
    h("p", { text: "Administrators, API tokens, certificates, sign-in policy and the tamper-evident audit log." })), tabs, body);
  switch (current) {
    case "users": return usersTab(body, actions);
    case "tokens": return tokensTab(body, actions);
    case "tls": return tlsTab(body, actions);
    case "settings": return settingsTab(body);
    case "account": return accountTab(body);
    default: return auditTab(body, actions);
  }
}

// ------------------------------------------------------------------ audit

async function auditTab(body, actions) {
  const verifyOut = h("div");
  actions.append(button("Verify chain", async () => {
    try {
      const r = await get("/audit/verify");
      clear(verifyOut).append(r.valid ? h("div", { class: "banner info" }, h("strong", { text: "The audit chain is intact." }), `${r.entries} entries, head ${r.head_id}. Head MAC: `, mono(r.head_mac))
        : h("div", { class: "banner hazard", style: { "--c": "var(--rh-danger)" } }, h("strong", { text: `The audit chain is broken at entry ${r.broken_at}.` }), r.reason));
    } catch (e) { errorToast(e); }
  }), button("Export (NDJSON)", () => download("/audit/export", "audit.ndjson").catch(errorToast), "", "download"));
  const action = h("input", { type: "search", placeholder: "Action, for example client.update", "aria-label": "Action" });
  const actor = h("input", { type: "search", placeholder: "Actor", "aria-label": "Actor" });
  const outcome = h("select", { "aria-label": "Outcome" }, [["", "All outcomes"], ["success", "Success"], ["failure", "Failure"], ["denied", "Denied"]].map(([v, l]) => h("option", { value: v, text: l })));
  const list = h("div");
  const pager = h("div", { class: "pager" });
  const st = { cursor: null, pages: [] };
  async function load() {
    const r = await get("/audit" + qs({ action: action.value.trim(), actor: actor.value.trim(), outcome: outcome.value, cursor: st.cursor, limit: 100 }));
    clear(list).append(table([
      { label: "Time", cell: (e) => h("span", { class: "nowrap", text: fmtTime(e.ts) }) },
      { label: "Actor", cell: (e) => h("span", null, e.actor_name, h("span", { class: "muted small", text: e.actor_type === "token" ? " (token)" : e.actor_type === "system" ? " (system)" : "" })) },
      { label: "From", cell: (e) => mono(e.remote_ip || "–") },
      { label: "Action", cell: (e) => mono(e.action) },
      { label: "Target", cell: (e) => e.target_type ? mono(`${e.target_type}:${e.target_id}`) : "–" },
      { label: "Outcome", cell: (e) => pill(e.outcome) },
    ], r.items, { empty: "No audit entries match.", onRow: (e) => {
      const d = drawer(e.action);
      d.body.append(kv([["Entry", e.id], ["Time", fmtTime(e.ts)], ["Actor", `${e.actor_name} (${e.actor_type})`], ["From", mono(e.remote_ip || "–")], ["Outcome", pill(e.outcome)],
        ["Target", e.target_type ? mono(`${e.target_type}:${e.target_id}`) : "–"], ["Detail", h("pre", { class: "raw", text: JSON.stringify(e.detail, null, 2) })]]));
    } }));
    clear(pager).append(h("span", { text: `${r.items.length} entries` }), h("div", { class: "toolbar" },
      st.pages.length ? button("Newer", () => { st.cursor = st.pages.pop(); load().catch(errorToast); }, "small") : null,
      r.next_cursor ? button("Older", () => { st.pages.push(st.cursor); st.cursor = r.next_cursor; load().catch(errorToast); }, "small") : null));
  }
  body.append(verifyOut, h("form", { class: "filters", onsubmit: (e) => { e.preventDefault(); st.cursor = null; st.pages = []; load().catch(errorToast); } },
    action, actor, outcome, h("button", { class: "btn", type: "submit", text: "Filter" })), panel(null, h("div", null, list, pager), { flush: true }));
  await load();
}

// ------------------------------------------------------------------ users

const ROLES = [["admin", "Administrator"], ["operator", "Operator"], ["auditor", "Auditor"]];
const roleName = (r) => ROLES.find((x) => x[0] === r)?.[1] || r;

async function usersTab(body, actions) {
  actions.append(button("Add user", () => addUser(), "primary", "plus"));
  const list = h("div");
  body.append(panel(null, list, { flush: true }), panel("Roles", kv([["Administrator", "Everything, including users, tokens, certificates and settings."],
    ["Operator", "Views everything except the audit log; retries, releases and purges mail; resets circuit breakers; sends test e-mail."],
    ["Auditor", "Read-only access to configuration and logs; reads, verifies and exports the audit log."]])));
  async function reload() {
    const r = await get("/users");
    clear(list).append(table([
      { label: "User", cell: (u) => h("div", null, h("div", { text: u.display_name }), h("div", { class: "small muted mono", text: u.username })) },
      { label: "Role", cell: (u) => roleName(u.role) },
      { label: "Two-factor", cell: (u) => u.mfa_enabled ? pill("active", "Enabled") : pill("pending", "Not enrolled") },
      { label: "Status", cell: (u) => u.disabled ? pill("disabled") : u.locked_until && new Date(u.locked_until) > new Date() ? pill("open", "Locked") : u.must_change_password ? pill("pending", "Password change due") : pill("active") },
      { label: "Last sign-in", cell: (u) => u.last_login_at ? h("span", null, fmtAgo(u.last_login_at), " ", mono(u.last_login_ip || "")) : "Never" },
    ], r.items, { onRow: (u) => inspect(u) }));
  }
  function inspect(u) {
    const d = drawer(u.display_name);
    const self = u.id === session.user.id;
    const name = field("display_name", "Display name", { value: u.display_name });
    const role = field("role", "Role", { options: ROLES, value: u.role });
    if (self) role.input.disabled = true;
    const form = h("form", { class: "form" }, kv([["User name", mono(u.username)], ["Created", fmtTime(u.created_at)], ["Password changed", fmtTime(u.password_changed_at)]]), h("br"), name, role);
    d.body.append(form);
    d.footer.append(button("Save changes", async () => {
      try { await patch("/users/" + u.id, { display_name: val(name), role: self ? undefined : val(role) }); toast("Changes saved."); d.close(); reload(); } catch (e) { showErrors(form, e).length && errorToast(e); }
    }, "primary"));
    if (!self) {
      d.footer.append(button("Reset password", async () => {
        if (!(await confirmAction("Reset password", `${u.username} gets a temporary password and must change it at the next sign-in. Open sessions end.`, "Reset password", false))) return;
        try { const r = await post(`/users/${u.id}/reset-password`); await secretDialog("Temporary password", `Give this password to ${u.username} through a trusted channel.`, r.initial_password); reload(); } catch (e) { errorToast(e); }
      }));
      if (u.mfa_enabled) d.footer.append(button("Reset two-factor", async () => {
        if (!(await confirmAction("Reset two-factor authentication", `${u.username} must enroll an authenticator app again.`, "Reset two-factor", false))) return;
        try { await post(`/users/${u.id}/reset-mfa`); toast("Two-factor enrollment removed."); d.close(); reload(); } catch (e) { errorToast(e); }
      }));
      d.footer.append(button(u.disabled ? "Enable account" : "Disable account", async () => {
        try { await patch("/users/" + u.id, { disabled: !u.disabled }); toast(u.disabled ? "Account enabled." : "Account disabled."); d.close(); reload(); } catch (e) { errorToast(e); }
      }), button("Delete", async () => {
        if (!(await confirmAction("Delete user", `${u.username} is removed. Audit entries keep the name.`, `Delete ${u.username}`))) return;
        try { await del("/users/" + u.id); toast("User deleted."); d.close(); reload(); } catch (e) { errorToast(e); }
      }, "danger"));
    }
  }
  function addUser() {
    const d = drawer("Add user");
    const f = { username: field("username", "User name", { mono: true, placeholder: "j.kowalski" }), display_name: field("display_name", "Display name", { placeholder: "Jana Kowalski" }),
      role: field("role", "Role", { options: ROLES, value: "operator" }) };
    const form = h("form", { class: "form" }, f.username, f.display_name, f.role, h("p", { class: "small muted", text: "A temporary password is generated. The user changes it and enrolls two-factor authentication at the first sign-in when required." }));
    d.body.append(form);
    d.footer.append(button("Add user", async () => {
      try {
        const r = await post("/users", { username: val(f.username), display_name: val(f.display_name), role: val(f.role) });
        d.close();
        await secretDialog("Temporary password", `Give this password to ${r.username} through a trusted channel.`, r.initial_password);
        reload();
      } catch (e) { showErrors(form, e).length && errorToast(e); }
    }, "primary"), button("Cancel", () => d.close(), "ghost"));
  }
  await reload();
}

// ------------------------------------------------------------------ tokens

const SCOPES = [["metrics:read", "Prometheus metrics only"], ["read", "Read configuration, logs and queue"], ["operate", "Read, plus queue actions, breaker resets and test e-mail"],
  ["configure", "Operate, plus manage clients, upstreams, routes, DKIM, limits and alerts"]];

async function tokensTab(body, actions) {
  actions.append(button("Create token", () => create(), "primary", "plus"));
  const list = h("div");
  body.append(panel(null, list, { flush: true }), h("p", { class: "small muted", text: "Tokens authenticate with Authorization: Bearer rhn_… . No token can manage users, tokens, certificates or security settings." }));
  async function reload() {
    const r = await get("/tokens");
    clear(list).append(table([
      { label: "Name", cell: (t) => t.name },
      { label: "Token", cell: (t) => mono(t.prefix + "…") },
      { label: "Scopes", cell: (t) => t.scopes.join(", ") },
      { label: "Created", cell: (t) => h("span", null, fmtTime(t.created_at), t.created_by ? h("span", { class: "muted", text: " by " + t.created_by }) : null) },
      { label: "Expires", cell: (t) => t.expires_at ? fmtTime(t.expires_at) : "Never" },
      { label: "Last used", cell: (t) => t.last_used_at ? h("span", null, fmtAgo(t.last_used_at), " ", mono(t.last_used_ip || "")) : "Never" },
      { label: "Status", cell: (t) => t.revoked_at ? pill("disabled", "Revoked") : t.expires_at && new Date(t.expires_at) < new Date() ? pill("expired") : pill("active") },
      { label: "", cell: (t) => t.revoked_at ? "" : button("Revoke", async () => {
        if (!(await confirmAction("Revoke token", `Automation using ${t.name} stops working immediately.`, "Revoke token"))) return;
        try { await del("/tokens/" + t.id); toast("Token revoked."); reload(); } catch (e) { errorToast(e); }
      }, "small danger") },
    ], r.items, { empty: "No API tokens. Create one for monitoring or automation." }));
  }
  function create() {
    const d = drawer("Create API token");
    const name = field("name", "Name", { placeholder: "Monitoring Engine scrape" });
    const exp = field("expires_at", "Expires", { type: "datetime-local", hint: "Optional." });
    const scopes = h("div", { class: "field", "data-field": "scopes" }, h("label", { text: "Scopes" }),
      SCOPES.map(([v, l]) => h("label", { class: "check" }, h("input", { type: "checkbox", value: v, checked: v === "metrics:read" }), h("span", null, mono(v), h("div", { class: "hint", text: l })))),
      h("div", { class: "error", hidden: true }));
    const form = h("form", { class: "form" }, name, scopes, exp);
    d.body.append(form);
    d.footer.append(button("Create token", async () => {
      try {
        const e = val(exp);
        const r = await post("/tokens", { name: val(name), scopes: [...scopes.querySelectorAll("input:checked")].map((x) => x.value), expires_at: e ? new Date(e).toISOString() : null });
        d.close();
        await secretDialog("API token", "Use it as a bearer token. Store it in your secret manager.", r.token);
        reload();
      } catch (e) { showErrors(form, e).length && errorToast(e); }
    }, "primary"), button("Cancel", () => d.close(), "ghost"));
  }
  await reload();
}

// ------------------------------------------------------------------ TLS

async function tlsTab(body, actions) {
  const admin = session.perms.admin;
  if (admin) actions.append(button("Upload certificate", () => upload(), "primary", "plus"));
  const use = h("div");
  const list = h("div");
  const acme = h("div");
  body.append(h("div", { class: "grid cols-2" }, panel("In use", use), panel("Automatic certificates (ACME)", acme)), panel("Stored certificates", list, { flush: true }));
  async function reload() {
    const [r, a] = await Promise.all([get("/tls/certificates"), get("/tls/acme")]);
    const row = (label, i, mode) => [label, i ? h("div", null, h("div", null, i.subject, " ", pill(i.source === "self-signed" ? "pending" : "active", sentence(i.source))),
      h("div", { class: "small muted", text: `${i.sans.join(", ")} · expires ${fmtTime(i.not_after)} (${fmtAgo(i.not_after)})` }),
      mode === "file" ? h("div", { class: "small muted mono", text: i.cert_file }) : null) : "–"];
    clear(use).append(kv([row("Web UI", r.in_use.web, r.modes.web), row("SMTP listeners", r.in_use.smtp, r.modes.smtp)]),
      r.in_use.web && r.in_use.web.source === "self-signed" ? h("p", { class: "small muted", style: { "margin-top": "12px" }, text: "The self-signed certificate is generated at the first start so the web UI is always served over HTTPS. Upload a certificate or enable ACME in rhenium.yaml." }) : null);
    clear(acme).append(a.enabled ? kv([["Directory", mono(a.directory_url)], ["Domains", mono(a.domains.join(", "))], ["Account", a.account_url ? mono(a.account_url) : "Not registered yet"],
      ["Last attempt", fmtTime(a.last_attempt)], ["Last success", fmtTime(a.last_success)], ["Next renewal", a.next_renewal ? fmtTime(a.next_renewal) : "–"],
      ["Last error", a.last_error ? h("span", { class: "s-danger", style: { color: "var(--c)" }, text: a.last_error }) : "None"]])
      : h("p", { class: "secondary", text: "ACME is disabled. Enable it in rhenium.yaml (acme.enabled, acme.domains, acme.email) to obtain and renew certificates automatically through HTTP-01 on port 80." }));
    if (a.enabled && admin) acme.append(h("div", { style: { "margin-top": "12px" } }, button("Renew now", async (e) => {
      e.target.disabled = true;
      try { await post("/tls/acme/renew"); toast("Certificate issued."); reload(); } catch (x) { errorToast(x); } finally { e.target.disabled = false; }
    })));
    clear(list).append(table([
      { label: "Name", cell: (c) => c.name }, { label: "Source", cell: (c) => sentence(c.source) }, { label: "Names", cell: (c) => mono(c.sans.join(", ")), class: "trunc" },
      { label: "Key", cell: (c) => c.key_type }, { label: "Expires", cell: (c) => h("span", { class: "nowrap", text: fmtTime(c.not_after) }) },
      { label: "Bound to", cell: (c) => [c.bind_web ? "Web UI" : "", c.bind_smtp ? "SMTP" : ""].filter(Boolean).join(", ") || h("span", { class: "muted", text: "Not bound" }) },
    ], r.items, { onRow: admin ? (c) => inspect(c, r.modes) : null }));
  }
  function inspect(c, modes) {
    const d = drawer(c.name);
    const web = field("bind_web", "Use for the web UI", { type: "checkbox", value: c.bind_web, hint: modes.web === "file" ? "The web UI uses certificate files (rhenium.yaml); this binding takes effect when it uses managed certificates." : "" });
    const smtp = field("bind_smtp", "Use for the SMTP listeners", { type: "checkbox", value: c.bind_smtp, hint: modes.smtp === "file" ? "SMTP uses certificate files (rhenium.yaml)." : "" });
    d.body.append(kv([["Subject", c.subject], ["Issuer", c.issuer], ["Names", mono(c.sans.join(", "))], ["Valid", `${fmtTime(c.not_before)} – ${fmtTime(c.not_after)}`],
      ["Key", c.key_type], ["SHA-256 fingerprint", mono(c.fingerprint_sha256)]]), h("br"), web, smtp);
    d.footer.append(button("Save bindings", async () => {
      try { await patch("/tls/certificates/" + c.id, { bind_web: val(web), bind_smtp: val(smtp) }); toast("Bindings saved. New connections use the selected certificate."); d.close(); reload(); } catch (e) { errorToast(e); }
    }, "primary"), button("Delete", async () => {
      if (!(await confirmAction("Delete certificate", "The certificate and its private key are removed.", "Delete certificate"))) return;
      try { await del("/tls/certificates/" + c.id); toast("Certificate deleted."); d.close(); reload(); } catch (e) { errorToast(e); }
    }, "danger"));
  }
  function upload() {
    const d = drawer("Upload certificate", { wide: true });
    const f = { name: field("name", "Name", { placeholder: "relay-01.corp.example.com (2027)", hint: "Optional." }),
      cert: field("certificate_pem", "Certificate chain (PEM)", { type: "textarea", rows: 8, placeholder: "-----BEGIN CERTIFICATE-----\nServer certificate first, then intermediates" }),
      key: field("private_key_pem", "Private key (PEM)", { type: "textarea", rows: 6, placeholder: "-----BEGIN PRIVATE KEY-----" }),
      web: field("bind_web", "Use for the web UI", { type: "checkbox", value: true }), smtp: field("bind_smtp", "Use for the SMTP listeners", { type: "checkbox", value: true }) };
    const form = h("form", { class: "form" }, f.name, f.cert, f.key, f.web, f.smtp);
    d.body.append(form);
    d.footer.append(button("Upload certificate", async () => {
      try {
        await post("/tls/certificates", { name: val(f.name), certificate_pem: f.cert.input.value, private_key_pem: f.key.input.value, bind_web: val(f.web), bind_smtp: val(f.smtp) });
        toast("Certificate uploaded."); d.close(); reload();
      } catch (e) { showErrors(form, e).length && errorToast(e); }
    }, "primary"), button("Cancel", () => d.close(), "ghost"));
  }
  await reload();
}

// ------------------------------------------------------------------ sign-in policy

async function settingsTab(body) {
  const s = await get("/security/settings");
  const f = { idle: field("session_idle", "Sign out after inactivity", { value: s.session_idle, hint: "Duration, for example 30m" }),
    abs: field("session_absolute", "Maximum session length", { value: s.session_absolute, hint: "For example 12h" }),
    mfa: field("require_mfa", "Require two-factor authentication for every administrator", { type: "checkbox", value: s.require_mfa,
      hint: "Users without an authenticator enroll at their next sign-in before they can do anything else." }) };
  const form = h("form", { class: "form" }, f.idle, f.abs, f.mfa);
  const banner = s.require_mfa ? null : h("div", { class: "banner hazard", style: { "--c": "var(--rh-warning)" } }, h("strong", { text: "Security exception: two-factor authentication is optional" }),
    "Administrators can sign in with a password alone. Enable the requirement below once your own account is enrolled.");
  body.append(banner || "", panel("Sign-in policy", form, { footer: button("Save policy", async () => {
    try { await put("/security/settings", { session_idle: val(f.idle), session_absolute: val(f.abs), require_mfa: val(f.mfa) }); toast("Policy saved."); }
    catch (e) { showErrors(form, e).length && errorToast(e); }
  }, "primary") }), panel("Built-in protections", kv([["Password hashing", "Argon2id (64 MiB, 3 passes, 4 lanes)"], ["Login throttling", "10 failures per address in 15 minutes block that address; 10 failures for an account lock it for 15 minutes"],
    ["Session cookie", "__Host- prefix, Secure, HttpOnly, SameSite=Strict"], ["Sensitive actions", "Password re-entry (and code) valid for 10 minutes"]])));
}

// ------------------------------------------------------------------ my account

async function accountTab(body) {
  const me = await get("/auth/session");
  const cur = field("current_password", "Current password", { type: "password", autocomplete: "current-password" });
  const next = field("new_password", "New password", { type: "password", autocomplete: "new-password", hint: "At least 15 characters." });
  const pwForm = h("form", { class: "form" }, cur, next);
  const mfaBox = h("div");
  const sessions = h("div");
  const renderMFA = () => {
    clear(mfaBox);
    if (me.user.mfa_enabled) {
      mfaBox.append(h("p", null, pill("active", "Enabled"), " ", h("span", { class: "secondary", text: `${me.user.recovery_codes_left} recovery codes left.` })),
        me.require_mfa ? h("p", { class: "small muted", text: "Two-factor authentication is required on this gateway and cannot be turned off." }) :
          button("Turn off two-factor authentication", async () => {
            if (!(await confirmAction("Turn off two-factor authentication", "Signing in will need only your password.", "Turn off", true))) return;
            try { await del("/auth/totp"); toast("Two-factor authentication turned off."); me.user.mfa_enabled = false; session.user.mfa_enabled = false; renderMFA(); } catch (e) { errorToast(e); }
          }, "danger"));
    } else {
      mfaBox.append(h("p", { class: "secondary", text: "Protect your account with an authenticator app (TOTP)." }), button("Set up two-factor authentication", () => {
        enrollTOTP(mfaBox, async () => { toast("Two-factor authentication enabled."); const s = await get("/auth/session"); me.user = s.user; session.user = s.user; renderMFA(); });
      }, "primary"));
    }
  };
  renderMFA();
  const loadSessions = async () => {
    const r = await get("/auth/sessions");
    clear(sessions).append(table([{ label: "Signed in", cell: (s) => fmtTime(s.created_at) }, { label: "Last activity", cell: (s) => fmtAgo(s.last_seen_at) },
      { label: "From", cell: (s) => mono(s.remote_ip) }, { label: "Browser", cell: (s) => s.user_agent, class: "trunc" },
      { label: "", cell: (s) => s.current ? h("span", { class: "muted", text: "This session" }) : button("Sign out", async () => { await del("/auth/sessions/" + s.id).catch(errorToast); loadSessions(); }, "small") }], r.items));
  };
  body.append(h("div", { class: "grid cols-2" },
    panel("Profile", kv([["User name", mono(me.user.username)], ["Display name", me.user.display_name], ["Role", roleName(me.user.role)], ["Last sign-in", me.user.last_login_at ? `${fmtTime(me.user.last_login_at)} from ${me.user.last_login_ip}` : "–"]])),
    panel("Two-factor authentication", mfaBox)),
  panel("Change password", pwForm, { footer: button("Change password", async () => {
    try { const s = await post("/auth/password", { current_password: cur.input.value, new_password: next.input.value }); session.csrf = s.csrf_token; toast("Password changed. Other sessions were signed out."); cur.input.value = next.input.value = ""; loadSessions(); }
    catch (e) { showErrors(pwForm, e).length && errorToast(e); }
  }, "primary") }), panel("Active sessions", sessions, { flush: true }));
  await loadSessions();
}
