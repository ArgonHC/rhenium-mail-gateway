# Rhenium Mail Gateway: REST API Specification

**Status:** Phase 1 design, proposed for review
**Version:** `v1` (base path `/api/v1`)
**Related:** [architecture.md](architecture.md) · [security-model.md](security-model.md)

The Web UI is a client of this API and uses nothing else, so everything visible in the UI is scriptable with the same semantics. An OpenAPI 3.1 document generated from the handler definitions will be served at `/api/v1/openapi.json` (Phase 3).

---

## 1. Conventions

| Topic | Rule |
|---|---|
| Transport | HTTPS only. HTTP/1.1 and HTTP/2. |
| Media type | `application/json; charset=utf-8` for requests and responses. Exports stream `text/csv` or `application/x-ndjson`. |
| Field names | `snake_case`. |
| Timestamps | RFC 3339 in UTC with millisecond precision, e.g. `2026-12-01T21:36:00.000Z`. |
| Durations | Go duration strings (`"90s"`, `"15m"`, `"48h"`); days as `"14d"`. |
| Identifiers | Integers for configuration entities (clients, upstreams, routes, users); ULID strings for messages and events. |
| Partial updates | `PATCH` with a JSON object; omitted fields are unchanged; `null` resets an inheritable field to the global default. |
| Concurrency control | Every configuration entity carries `updated_at`; `PATCH` and `DELETE` accept `If-Match: "<updated_at>"` and return `412` on mismatch, so two administrators cannot silently overwrite each other. |
| Pagination | Cursor based: `?limit=50&cursor=<opaque>`; responses include `"next_cursor"` (absent on the last page). `limit` ≤ 500. |
| Sorting | `?sort=-ts` (prefix `-` for descending) where documented. |
| Secrets | Write-only. Responses show `"password_configured": true` and timestamps, never values. Generated secrets are returned exactly once in the creating response. |
| Auditing | Every non-`GET` request produces an audit entry, including rejected ones (`outcome: "denied"` / `"failure"`). |
| Rate limits | Authentication endpoints are throttled (security-model §5.3). All endpoints return `429` with `Retry-After` when limited. |

### 1.1 Errors (RFC 9457 problem details)

```http
HTTP/1.1 422 Unprocessable Content
Content-Type: application/problem+json

{
  "type": "urn:rhenium:problem:validation",
  "title": "Validation failed",
  "status": 422,
  "detail": "2 fields are invalid.",
  "instance": "/api/v1/clients",
  "request_id": "01JF3W5K2M7Q",
  "errors": [
    { "field": "networks[0]", "code": "invalid_cidr", "message": "Enter a network in CIDR notation, for example 10.20.0.0/24." },
    { "field": "allowed_senders[1].pattern", "code": "invalid_domain", "message": "Enter a domain such as example.com." }
  ]
}
```

`type` values are stable URNs of the form `urn:rhenium:problem:<suffix>`.

| Status | `type` suffix | When |
|---|---|---|
| 400 | `bad-request` | Malformed JSON or query. |
| 401 | `unauthenticated` | No valid session or token. |
| 403 | `forbidden` | Role or scope does not permit the action. |
| 403 | `csrf` | Missing or invalid CSRF token or origin. |
| 403 | `step-up-required` | Recent re-authentication required (§2.4). |
| 404 | `not-found` | Unknown resource. |
| 409 | `conflict` | Uniqueness or state conflict (e.g. deleting a client with queued mail). |
| 412 | `precondition-failed` | `If-Match` mismatch. |
| 422 | `validation` | Field-level validation errors. |
| 429 | `rate-limited` | Throttled. |
| 503 | `not-ready` | Service starting or shutting down. |

---

## 2. Authentication and authorization

### 2.1 Methods

| Method | Used by | Details |
|---|---|---|
| Session cookie | Web UI | `__Host-rhenium_session`; every state-changing request must send `X-CSRF-Token` and a matching `Origin`. |
| Bearer token | Automation, Prometheus | `Authorization: Bearer rhn_…`. When this header is present cookies are ignored and CSRF does not apply. |

### 2.2 Token scopes

| Scope | Grants |
|---|---|
| `metrics:read` | `GET /metrics` only. |
| `read` | All `GET` endpoints except audit export and message bodies. |
| `operate` | `read` plus queue actions (retry, release, purge), breaker reset, test email. |
| `configure` | `operate` plus create/update/delete of clients, upstreams, routes, DKIM keys, protection rules and alert channels. |

No token scope can manage users, API tokens, TLS keys or security settings. Those require an interactive administrator session.

### 2.3 Roles

| Capability | `admin` | `operator` | `auditor` |
|---|:-:|:-:|:-:|
| View dashboard, logs, queue metadata, configuration | ✓ | ✓ | ✓ |
| Retry, release and purge queued mail; reset breakers; send test email | ✓ | ✓ | |
| View sandbox and DLQ message bodies (step-up) | ✓ | ✓ | |
| Manage relay clients, upstreams, routes, DKIM, protection rules, alert channels | ✓ | | |
| Manage users, API tokens, TLS certificates, security and system settings | ✓ | | |
| View and verify the audit log | ✓ | | ✓ |
| Export the audit log (step-up) | ✓ | | ✓ |

### 2.4 Step-up

Sensitive endpoints (marked **SU** below) require `POST /api/v1/auth/step-up` within the last 10 minutes. Without it they return `403` with type `step-up-required`; the UI prompts for the password (and TOTP) and retries.

---

## 3. Endpoint reference

Legend: role column shows the minimum role; **SU** = step-up required.

### 3.1 Setup and session

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/setup` | public | `{"required": true}` while no administrator exists. |
| `POST` | `/api/v1/setup` | public + setup token | Create the first administrator. Body: `setup_token`, `username`, `password`. Starts a session. |
| `POST` | `/api/v1/auth/login` | public | Body: `username`, `password`. Returns the session, or `{"mfa_required": true, "challenge": "…"}`. |
| `POST` | `/api/v1/auth/mfa` | public + challenge | Body: `challenge`, `code` (TOTP or recovery code). |
| `POST` | `/api/v1/auth/logout` | any | Ends the current session. |
| `GET` | `/api/v1/auth/session` | any | Current user, role, CSRF token, expiries, MFA state, theme preference. |
| `POST` | `/api/v1/auth/step-up` | any | Body: `password`, `code`. Opens a 10-minute step-up window. |
| `POST` | `/api/v1/auth/password` | any | Body: `current_password`, `new_password`. Rotates the session. |
| `POST` | `/api/v1/auth/totp/enroll` | any, SU | Returns `secret`, `otpauth_uri`, `qr_svg`. |
| `POST` | `/api/v1/auth/totp/confirm` | any | Body: `code`. Enables TOTP; returns 10 `recovery_codes` once. |
| `DELETE` | `/api/v1/auth/totp` | any, SU | Disables TOTP (refused when `security.require_mfa` is on). |
| `GET` | `/api/v1/auth/sessions` | any | Own active sessions. |
| `DELETE` | `/api/v1/auth/sessions/{id}` | any | Revoke one of own sessions. |
| `PUT` | `/api/v1/auth/preferences` | any | Body: `theme` (`dark` \| `light` \| `system`), `timezone_display`. |

### 3.2 Dashboard and live stream

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/dashboard/summary` | auditor | Current throughput, queue depth by state, error rate, active breakers, upstream health, update notice. |
| `GET` | `/api/v1/dashboard/series` | auditor | `?metric=throughput\|errors\|queue_depth&range=1h\|6h\|24h\|7d`. Bucketed series from `stats_minute`, `stats_hour`, `queue_samples`. |
| `GET` | `/api/v1/stream` | auditor | Server-Sent Events (§6). |

```json
{
  "generated_at": "2026-12-01T21:36:00.000Z",
  "throughput": { "accepted_per_min": 412, "delivered_per_min": 405, "window": "5m" },
  "queue": { "queued": 12, "delivering": 4, "deferred": 21, "quarantined": 37, "dlq": 2, "oldest_age_seconds": 840 },
  "error_rate": { "value": 0.004, "window": "1h", "failed": 3, "deferred": 41, "attempted": 10872 },
  "breakers": [
    { "client_id": 7, "client_name": "Monitoring Engine", "state": "open", "reason": "duplicate_storm",
      "opened_at": "2026-12-01T21:29:12.000Z", "reopen_at": "2026-12-01T21:44:12.000Z" }
  ],
  "upstreams": [
    { "id": 1, "name": "Primary relay", "state": "up" },
    { "id": 2, "name": "Fallback relay", "state": "up" }
  ],
  "update": { "available": true, "latest_version": "1.3.0", "release_url": "https://github.com/<owner>/rhenium/releases/tag/v1.3.0" }
}
```

### 3.3 Delivery logs

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/delivery-logs` | auditor | Search and filter (below). Sorted by `ts` descending. |
| `GET` | `/api/v1/delivery-logs/{id}` | auditor | One event, with links to the message's other events. |
| `GET` | `/api/v1/delivery-logs/export` | operator | Same filters; `?format=csv\|ndjson`; streamed; capped at 1 000 000 rows. |

Query parameters: `from`, `to` (RFC 3339; default last 24 h), `q` (substring across sender, recipient, subject, message ID and response; minimum 3 characters), `event` (repeatable), `client_id` (repeatable), `upstream_id`, `sender`, `recipient`, `smtp_code` (exact or class such as `4xx`), `message_id`, `limit`, `cursor`.

```json
{
  "items": [
    {
      "id": 884213,
      "ts": "2026-12-01T21:35:58.214Z",
      "event": "delivered",
      "message_id": "01JF3W2Q8Z4B6N0C9D5E7F1G2H",
      "client": { "id": 3, "name": "Storage Array" },
      "remote_ip": "10.20.0.15",
      "sender": "storage-alerts@example.com",
      "original_sender": "root@node01.local",
      "recipient": "infra-ops@example.com",
      "subject": "Pool A degraded",
      "size_bytes": 4821,
      "upstream": { "id": 1, "name": "Primary relay" },
      "attempt": 1,
      "smtp_code": 250,
      "enhanced_code": "2.0.0",
      "response": "250 2.0.0 OK",
      "latency_ms": 412,
      "tls_version": "TLS1.3"
    }
  ],
  "next_cursor": "eyJ0cyI6MTc2NDYyNDk1ODIxNCwiaWQiOjg4NDIxM30"
}
```

### 3.4 Mail queue

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/queue` | auditor | `?state=queued\|delivering\|deferred\|quarantined\|dlq\|failed\|sandboxed` (repeatable), `client_id`, `q`, `limit`, `cursor`. |
| `GET` | `/api/v1/queue/stats` | auditor | Counts by state and client; oldest age; spool usage. |
| `GET` | `/api/v1/queue/{id}` | auditor | Metadata, recipients with per-recipient status, attempt history, last SMTP error. |
| `GET` | `/api/v1/queue/{id}/headers` | operator | Parsed header block (values as text). |
| `GET` | `/api/v1/queue/{id}/body` | operator, SU | Raw message (`message/rfc822`) for sandbox, quarantine and DLQ only. |
| `POST` | `/api/v1/queue/{id}/retry` | operator | Schedule immediately (`deferred`, `failed`, `dlq`). |
| `POST` | `/api/v1/queue/{id}/release` | operator | Re-queue a quarantined message. |
| `DELETE` | `/api/v1/queue/{id}` | operator | Purge: remove from queue and spool; writes a `purged` event. |
| `POST` | `/api/v1/queue/bulk` | operator | Body: `action` (`retry`\|`release`\|`purge`) and either `ids` (≤ 1 000) or a `filter` object identical to the list query. Returns a job summary. |

```json
{
  "id": "01JF3W2Q8Z4B6N0C9D5E7F1G2H",
  "state": "deferred",
  "client": { "id": 3, "name": "Storage Array" },
  "received_at": "2026-12-01T20:58:03.511Z",
  "envelope_from": "storage-alerts@example.com",
  "original_envelope_from": "root@node01.local",
  "subject": "Pool A degraded",
  "size_bytes": 4821,
  "attempts": 4,
  "next_attempt_at": "2026-12-01T21:46:20.000Z",
  "expires_at": "2026-12-03T20:58:03.511Z",
  "last_error": { "upstream": "Primary relay", "smtp_code": 451, "enhanced_code": "4.7.1", "response": "451 4.7.1 Try again later" },
  "recipients": [
    { "address": "infra-ops@example.com", "state": "deferred", "attempts": 4, "last_smtp_code": 451 },
    { "address": "storage-team@example.com", "state": "delivered", "attempts": 1, "last_smtp_code": 250 }
  ],
  "attempt_history": [
    { "attempt": 4, "started_at": "2026-12-01T21:14:20.002Z", "upstream": "Primary relay", "outcome": "partial",
      "smtp_code": 451, "enhanced_code": "4.7.1", "latency_ms": 932, "tls_version": "TLS1.3" }
  ]
}
```

### 3.5 Relay clients

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/clients` | auditor | List with breaker state and 24 h counters. |
| `POST` | `/api/v1/clients` | admin | Create. If `auth_mode` uses credentials and no password is supplied, one is generated and returned once. |
| `GET` | `/api/v1/clients/{id}` | auditor | Full profile, effective limits (with inheritance shown), breaker state. |
| `PATCH` | `/api/v1/clients/{id}` | admin | Partial update. |
| `DELETE` | `/api/v1/clients/{id}` | admin | `409` while the client has messages in the queue; disabling is the normal path. |
| `POST` | `/api/v1/clients/{id}/credentials/rotate` | admin, SU | Generates a new password; returned once. Old password is invalid immediately. |
| `POST` | `/api/v1/clients/{id}/test-auth` | admin | Body: `password`. Verifies without opening an SMTP session. |
| `GET` | `/api/v1/clients/{id}/stats` | auditor | `?range=24h\|7d` per-client series. |

Create request:

```json
{
  "name": "Storage Array",
  "description": "Primary storage cluster, data center 1",
  "enabled": true,
  "auth_mode": "both",
  "smtp_username": "storage-array",
  "networks": [ { "cidr": "10.20.0.0/24", "note": "Storage management VLAN" } ],
  "tls_policy": "required",
  "delivery_mode": "relay",
  "allowed_senders": [ { "kind": "address", "pattern": "storage-alerts@example.com" } ],
  "allowed_recipients": [ { "kind": "domain", "pattern": "example.com" } ],
  "rewrite": {
    "envelope_mode": "invalid_only",
    "envelope_from": "storage-alerts@example.com",
    "header_mode": "invalid_only",
    "header_from": "storage-alerts@example.com",
    "display_name": "Storage Array (DC1)",
    "preserve_reply_to": true
  },
  "limits": {
    "max_message_bytes": null,
    "max_recipients": 20,
    "per_minute": 30,
    "per_hour": 300,
    "per_day": null
  },
  "duplicates": { "window": "10m", "threshold": 5, "action": "suppress" },
  "breaker_action": "quarantine",
  "route_id": null
}
```

Response `201 Created` (excerpt):

```json
{
  "id": 3,
  "name": "Storage Array",
  "smtp_username": "storage-array",
  "generated_password": "c8Vq2LmT9xR4pN7wK1zA6bY3fH5dJ0sE",
  "password_configured": true,
  "effective_limits": { "max_message_bytes": 26214400, "max_recipients": 20, "per_minute": 30, "per_hour": 300, "per_day": 5000 },
  "breaker": { "state": "closed" },
  "updated_at": "2026-12-01T21:40:11.208Z"
}
```

Validation highlights: `tls_policy: "plaintext_allowed"` is rejected with `422` unless `smtp.allow_plaintext_exceptions` is enabled in `rhenium.yaml` and the client has at least one network; two `network`-mode clients cannot claim the same most-specific network.

### 3.6 Upstreams, routes and DKIM

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/upstreams` | auditor | List with health state. |
| `POST` | `/api/v1/upstreams` | admin | Create. `auth_password` is write-only. |
| `GET` / `PATCH` / `DELETE` | `/api/v1/upstreams/{id}` | auditor / admin, SU for credential changes / admin | `DELETE` returns `409` while referenced by a route. |
| `POST` | `/api/v1/upstreams/{id}/test` | admin | Connect, `EHLO`, `STARTTLS`, `AUTH`, `QUIT`. Returns a step-by-step transcript with timings and certificate details; never sends `MAIL`. |
| `GET` | `/api/v1/routes` | auditor | Ordered by evaluation order. |
| `POST` | `/api/v1/routes` | admin | Body: `name`, `priority`, `match_type`, `match_value`, `targets` (ordered upstream IDs), `failover_on_permanent`, `enabled`. |
| `GET` / `PATCH` / `DELETE` | `/api/v1/routes/{id}` | auditor / admin / admin | The default route cannot be deleted. |
| `POST` | `/api/v1/routes/resolve` | auditor | Dry run. Body: `client_id`, `sender`, `recipient`. Returns the matched route, ordered targets with health, and the reason. |
| `GET` | `/api/v1/dkim-keys` | auditor | List with status and DNS verification state. |
| `POST` | `/api/v1/dkim-keys` | admin, SU | Generate. Body: `domain`, `selector`, `algorithm` (`rsa-2048` \| `ed25519`). |
| `POST` | `/api/v1/dkim-keys/import` | admin, SU | Import a PEM private key (PKCS#8). |
| `GET` | `/api/v1/dkim-keys/{id}` | auditor | Includes `dns_record` (zone-file form and single-string form). |
| `POST` | `/api/v1/dkim-keys/{id}/verify-dns` | admin | Looks up the TXT record and compares it. |
| `POST` | `/api/v1/dkim-keys/{id}/activate` · `/retire` | admin | Lifecycle transitions. |
| `DELETE` | `/api/v1/dkim-keys/{id}` | admin, SU | Only `retired` or never-activated keys. |

```json
{
  "id": 4,
  "domain": "example.com",
  "selector": "rh2026a",
  "algorithm": "ed25519",
  "status": "active",
  "dns_verified_at": "2026-12-01T19:02:44.000Z",
  "dns_record": {
    "name": "rh2026a._domainkey.example.com",
    "type": "TXT",
    "value": "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
    "zone_line": "rh2026a._domainkey.example.com. 3600 IN TXT \"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\""
  }
}
```

### 3.7 Protection rules

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` / `PUT` | `/api/v1/protection/defaults` | auditor / admin | Global defaults (`protection.defaults`). |
| `GET` | `/api/v1/protection/breakers` | auditor | All non-closed breakers. |
| `POST` | `/api/v1/protection/breakers/{client_id}/reset` | operator | Close a breaker. Quarantined messages stay quarantined until released. |
| `POST` | `/api/v1/protection/breakers/{client_id}/open` | operator | Manually quarantine a client (`reason: manual`). |
| `GET` | `/api/v1/protection/events` | auditor | `?client_id&kind&from&to&limit&cursor`. |

### 3.8 Alerts

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/alert-channels` | auditor | URLs shown as `url_display` only. |
| `POST` | `/api/v1/alert-channels` | admin | Body: `name`, `kind`, `email_recipients` or `url`, `events`, `min_interval_seconds`, `email_upstream_id`. A signing key for `webhook_json` is generated and returned once. |
| `PATCH` / `DELETE` | `/api/v1/alert-channels/{id}` | admin | |
| `POST` | `/api/v1/alert-channels/{id}/test` | admin | Sends an `alert.test` event and returns the receiver's status. |
| `GET` | `/api/v1/alert-channels/{id}/deliveries` | auditor | Recent delivery outcomes. |

### 3.9 Security and audit

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` / `POST` | `/api/v1/users` | admin | List / create (initial password returned once, `must_change_password` set). |
| `GET` / `PATCH` / `DELETE` | `/api/v1/users/{id}` | admin, SU for writes | Role, display name, disable. An administrator cannot remove their own `admin` role or delete the last administrator. |
| `POST` | `/api/v1/users/{id}/reset-mfa` | admin, SU | Clears TOTP enrollment. |
| `POST` | `/api/v1/users/{id}/revoke-sessions` | admin | |
| `GET` / `POST` | `/api/v1/tokens` | admin / admin, SU | Create returns the token once. Body: `name`, `scopes`, `expires_at`. |
| `DELETE` | `/api/v1/tokens/{id}` | admin | Revoke. |
| `GET` / `PUT` | `/api/v1/security/settings` | admin / admin, SU | Session lifetimes, `require_mfa`, login throttling. |
| `GET` | `/api/v1/audit` | auditor | `?from&to&actor&action&target_type&target_id&outcome&limit&cursor`. |
| `GET` | `/api/v1/audit/verify` | auditor | `{"valid": true, "entries": 18233, "head_id": 18233, "head_mac": "…"}` or the first broken link. |
| `GET` | `/api/v1/audit/export` | auditor, SU | NDJSON including MACs, so the chain can be verified offline. |
| `GET` | `/api/v1/tls/certificates` | auditor | Configured certificates with expiry, source and bindings. |
| `POST` | `/api/v1/tls/certificates` | admin, SU | Upload PEM chain and private key. |
| `PATCH` / `DELETE` | `/api/v1/tls/certificates/{id}` | admin | Bind to `web` / `smtp`. |
| `GET` | `/api/v1/tls/acme` | auditor | ACME status: account, domains, last renewal, next renewal. |

### 3.10 System and updates

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/system/info` | auditor | Version, commit, build date, Go version, uptime, instance name, database size, spool usage, listeners, configuration warnings. |
| `GET` / `PUT` | `/api/v1/system/settings` | auditor / admin | Runtime settings (`queue.*`, `retention.*`, `privacy.*`). |
| `GET` | `/api/v1/system/update` | auditor | `current_version`, `latest_version`, `update_available`, `release_url`, `published_at`, `checked_at`, `enabled`. |
| `POST` | `/api/v1/system/update/check` | admin | Check now (no-op when disabled). |
| `POST` | `/api/v1/system/test-email` | operator | Send a diagnostic message (§4). |

---

## 4. Send Test Email

`POST /api/v1/system/test-email` runs the real pipeline (policy, rewriting, DKIM, routing, delivery) as the selected client, synchronously, with a 60-second timeout, and returns a transcript. The message is marked `is_system` and logged like any other.

```json
{
  "client_id": 3,
  "from": "storage-alerts@example.com",
  "to": "infra-ops@example.com",
  "subject": "Rhenium diagnostic message",
  "upstream_id": null,
  "dry_run": false
}
```

```json
{
  "outcome": "delivered",
  "message_id": "01JF3X0B2C3D4E5F6G7H8J9K0M",
  "steps": [
    { "step": "policy", "result": "pass", "detail": "Client 'Storage Array' may send as storage-alerts@example.com" },
    { "step": "rewrite", "result": "unchanged" },
    { "step": "dkim", "result": "signed", "detail": "d=example.com s=rh2026a a=ed25519-sha256; d=example.com s=rh2026r a=rsa-sha256" },
    { "step": "route", "result": "Default → Primary relay (up), Fallback relay (up)" },
    { "step": "deliver", "result": "250 2.0.0 OK", "upstream": "Primary relay", "tls": "TLS1.3 TLS_AES_128_GCM_SHA256", "latency_ms": 388 }
  ]
}
```

With `dry_run: true` every step except delivery is executed.

---

## 5. Health endpoints

| Path | Auth | Response |
|---|---|---|
| `GET /livez` | none | `200 {"status":"ok"}` while the process serves HTTP. |
| `GET /healthz` | none | `200 {"status":"ready","version":"1.2.0"}` when the database and spool are writable, migrations are current and listeners are bound; otherwise `503 {"status":"not_ready","checks":{"database":"ok","spool":"ok","smtp_listeners":"starting"}}`. Check names only, no internal detail. |

---

## 6. Server-Sent Events

`GET /api/v1/stream` (`text/event-stream`). Heartbeat comment every 15 s. Reconnect with `Last-Event-ID` replays up to 60 s of buffered events.

| Event | Data |
|---|---|
| `tick` | Every 5 s: the `throughput`, `queue` and `error_rate` blocks of the dashboard summary. |
| `breaker` | Breaker state change: `client_id`, `client_name`, `state`, `reason`. |
| `upstream` | Upstream health change: `id`, `name`, `state`. |
| `update` | New release detected. |
| `session` | `expiring` (2 minutes before idle timeout) or `revoked`. |

---

## 7. Validation rules (selected)

| Field | Rule |
|---|---|
| `name` (clients, upstreams, routes, channels) | 1–64 characters, unique (case-insensitive). |
| CIDR | IPv4 or IPv6; host bits must be zero; normalized on save. |
| Sender/recipient pattern | `address`: valid RFC 5321 mailbox; `domain` / `subdomains`: valid domain (IDN converted to A-labels). |
| `rewrite.*_from` | Single valid address; no CR/LF; warning (not error) if no active DKIM key covers the domain. |
| `limits.*` | Integers ≥ 0 or `null` (inherit); `0` blocks the client for that window. |
| Upstream `host` | Hostname or IP literal; `port` 1–65535; `auth_mechanism ≠ none` requires `tls_mode ≠ none`. |
| DKIM `selector` | `[a-z0-9-]{1,63}` (dot-separated labels allowed). |
| Webhook `url` | `https://` required for chat webhooks; `http://` allowed only for private addresses and flagged. |

---

## 8. Alert webhooks

### 8.1 Generic JSON (`webhook_json`)

```http
POST /hooks/rhenium HTTP/1.1
Content-Type: application/json
User-Agent: Rhenium-Mail-Gateway/1.2.0
X-Rhenium-Event: circuit_breaker.opened
X-Rhenium-Delivery: evt_01JF3W9V4T6R8P0N2M4K6J8H0G
X-Rhenium-Signature: t=1764624552,v1=5f1c…e9

{
  "id": "evt_01JF3W9V4T6R8P0N2M4K6J8H0G",
  "type": "circuit_breaker.opened",
  "severity": "critical",
  "occurred_at": "2026-12-01T21:29:12.000Z",
  "instance": { "name": "relay-01", "id": "5b0d7c1e-3f9a-4d2b-9c61-0e8f4a7b2d13", "version": "1.2.0" },
  "summary": "Circuit breaker opened for Monitoring Engine: duplicate storm (212 copies in 10 minutes).",
  "data": {
    "client": { "id": 7, "name": "Monitoring Engine" },
    "reason": "duplicate_storm",
    "action": "quarantine",
    "reopen_at": "2026-12-01T21:44:12.000Z",
    "window": { "duration": "10m", "suppressed": 212 }
  },
  "links": { "ui": "https://relay-01.corp.example.com:8443/protection?client=7" }
}
```

Event types: `circuit_breaker.opened`, `circuit_breaker.closed`, `upstream.down`, `upstream.recovered`, `queue.saturation`, `queue.recovered`, `message.dead_lettered`, `tls.certificate_expiring`, `security.admin_lockout`, `update.available`, `alert.test`. Severities: `info`, `warning`, `critical`.

Receivers verify the signature like this:

```python
import hmac, hashlib, time

def verify(raw_body: bytes, header: str, key: bytes, tolerance: int = 300) -> bool:
    parts = dict(item.split("=", 1) for item in header.split(","))
    ts = int(parts["t"])
    if abs(time.time() - ts) > tolerance:
        return False
    expected = hmac.new(key, f"{ts}.".encode() + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts["v1"])
```

### 8.2 Slack-compatible (`webhook_slack`)

Incoming-webhook payload with a `text` fallback and Block Kit sections (header, summary, context with instance and time, button linking to the UI).

### 8.3 Teams-compatible (`webhook_teams`)

Workflow-webhook payload carrying an Adaptive Card (`application/vnd.microsoft.card.adaptive`) with the same fields: title, summary, a fact set (client, reason, action, instance) and an `Action.OpenUrl` to the UI.

### 8.4 Delivery semantics

At most one notification per channel per `min_interval_seconds` for the same event type and subject (client or upstream); suppressed notifications are counted and reported in the next one ("and 4 similar events"). Failed deliveries retry 3 times with backoff (10 s, 60 s, 300 s) and are recorded in `alert_deliveries`.

---

## 9. Prometheus metrics

`GET /metrics` with `Authorization: Bearer rhn_…` (`metrics:read`). Text exposition format 0.0.4. Label values are bounded: client and upstream *names* only, never addresses or subjects.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `rhenium_build_info` | gauge | `version`, `commit`, `goversion` | Always 1. |
| `rhenium_smtp_connections_total` | counter | `listener`, `result` (`accepted`, `refused_network`, `refused_limit`, `refused_disk`) | Inbound connections. |
| `rhenium_smtp_sessions_active` | gauge | `listener` | Open sessions. |
| `rhenium_smtp_auth_total` | counter | `result` (`success`, `failure`, `throttled`) | AUTH attempts. |
| `rhenium_smtp_plaintext_sessions_total` | counter | `client` | Sessions under a plaintext exception. |
| `rhenium_messages_accepted_total` | counter | `client` | Messages committed to the queue. |
| `rhenium_messages_rejected_total` | counter | `client`, `reason` | SMTP-time rejections (`client` = `unknown` before resolution). |
| `rhenium_messages_suppressed_total` | counter | `client` | Duplicate-storm suppressions. |
| `rhenium_message_size_bytes` | histogram | `client` | Accepted message size. |
| `rhenium_rate_limited_total` | counter | `client`, `window` | Rate-limit rejections. |
| `rhenium_circuit_breaker_state` | gauge | `client` | 0 closed, 1 half-open, 2 open. |
| `rhenium_circuit_breaker_trips_total` | counter | `client`, `reason` | Trips. |
| `rhenium_queue_messages` | gauge | `state` | Queue depth. |
| `rhenium_queue_oldest_message_age_seconds` | gauge | | Age of the oldest pending message. |
| `rhenium_spool_bytes` | gauge | | Spool size on disk. |
| `rhenium_spool_free_ratio` | gauge | | Free space on the spool file system. |
| `rhenium_deliveries_total` | counter | `upstream`, `result` (`delivered`, `deferred`, `failed`, `error`) | Per-recipient delivery outcomes. |
| `rhenium_delivery_duration_seconds` | histogram | `upstream` | SMTP transaction duration. |
| `rhenium_upstream_up` | gauge | `upstream` | 1 up, 0.5 degraded, 0 down. |
| `rhenium_upstream_failovers_total` | counter | `route`, `from`, `to` | Failovers between targets. |
| `rhenium_dkim_signatures_total` | counter | `domain`, `algorithm` | Signatures applied. |
| `rhenium_alerts_sent_total` | counter | `channel`, `result` | Alert deliveries. |
| `rhenium_tls_certificate_expiry_timestamp_seconds` | gauge | `name`, `binding` | Certificate `notAfter`. |
| `rhenium_admin_logins_total` | counter | `result` | Web UI logins. |
| `rhenium_update_available` | gauge | | 1 when a newer release is known. |
| Go runtime and process metrics | | | `go_*` and `process_*` families. |
