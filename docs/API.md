# REST API

Everything the web UI does goes through this API; nothing in the UI uses a
private interface. This document covers authentication, conventions, the
endpoints, the live event stream, alert webhooks and the Prometheus metrics.

Base URL: `https://<gateway>:8443/api/v1` (the address of `http.address` in
`rhenium.yaml`, or `http.public_url` behind a reverse proxy).

## Contents

1. [Authentication](#1-authentication)
2. [Conventions](#2-conventions)
3. [Endpoints](#3-endpoints)
4. [Examples](#4-examples)
5. [Event stream](#5-event-stream)
6. [Alert webhooks](#alert-webhooks)
7. [Prometheus metrics](#prometheus-metrics)

## 1. Authentication

### API tokens (automation)

Create tokens under **Security & Audit › API tokens**. A token is shown once;
Rhenium stores only its SHA-256 hash. Send it as a bearer token:

```bash
curl -fsS -H "Authorization: Bearer rhn_…" https://relay-01.corp.example.com:8443/api/v1/queue/stats
```

Tokens start with `rhn_` (secret scanners can recognise them), may expire, and
carry **scopes**:

| Scope | Grants |
|---|---|
| `metrics:read` | `/metrics` only |
| `read` | All read endpoints except users, tokens, security settings and the audit log |
| `operate` | `read` plus queue actions (retry, release, purge), message headers, circuit-breaker reset and quarantine, test e-mail, log export |
| `configure` | `operate` plus relay clients, upstreams, routes, DKIM, protection defaults and alert channels |

No scope can manage administrators, tokens, TLS certificates or the sign-in
policy, read the audit log, or view message bodies: those need an interactive
administrator session.

### Sessions (web UI)

`POST /auth/login` (and `POST /auth/mfa` with the TOTP or recovery code) sets
the cookie `__Host-rhenium_session` (`Secure`, `HttpOnly`, `SameSite=Strict`).
Requests that change state additionally need:

- the header `X-CSRF-Token` with the `csrf_token` from `GET /auth/session`, and
- an `Origin` header of the gateway itself.

Sessions expire after `session_idle` (default 30 minutes without activity) and
`session_absolute` (default 12 hours).

**Step-up:** sensitive actions (creating users and tokens, uploading
certificates, creating or importing DKIM keys, rotating client credentials,
changing upstream credentials, viewing message bodies, exporting the audit log)
need a password confirmation within the last 10 minutes:
`POST /auth/step-up {"password": "…", "code": "123456"}`. Without it the API
answers `403` with type `step-up-required`.

### Roles

| Permission | admin | operator | auditor |
|---|:-:|:-:|:-:|
| View dashboard, logs, queue metadata, configuration | ✓ | ✓ | ✓ |
| Queue actions, breaker reset and quarantine, test e-mail, message headers | ✓ | ✓ | |
| Relay clients, upstreams, routes, DKIM, protection, alert channels | ✓ | | |
| Users, tokens, TLS, sign-in policy, system settings | ✓ | | |
| Audit log (read, verify, export) | ✓ | | ✓ |
| `/metrics` | ✓ | ✓ | ✓ |

## 2. Conventions

**JSON.** Requests and responses use `application/json`. Unknown request fields
are rejected. Timestamps are RFC 3339 in UTC with milliseconds
(`2026-12-01T21:29:12.000Z`). Durations are strings such as `"90s"`, `"15m"`,
`"48h"` or `"14d"`.

**Errors** use RFC 9457 `application/problem+json`:

```json
{
  "status": 422,
  "type": "urn:rhenium:problem:validation",
  "title": "Validation failed",
  "detail": "2 fields are invalid.",
  "instance": "/api/v1/clients",
  "request_id": "R7M2K4H8QX",
  "errors": [
    { "field": "smtp_username", "code": "invalid", "message": "Enter 2 to 64 characters: letters, digits and . _ @ + -" },
    { "field": "allowed_senders[0].pattern", "code": "invalid_pattern", "message": "enter a domain such as example.com" }
  ]
}
```

| Status | Type | Meaning |
|---|---|---|
| 400 | `bad-request` | Malformed JSON, unknown field |
| 401 | `unauthenticated` | No or invalid session or token |
| 403 | `forbidden`, `csrf`, `step-up-required`, `action-required` | Not permitted; CSRF or Origin check failed; password confirmation needed; MFA enrollment or password change pending |
| 404 | `not-found` | Unknown resource |
| 409 | `conflict` | Duplicate name, resource in use, action not possible in the current state |
| 412 | `precondition-failed` | `If-Match` does not match (changed by someone else) |
| 422 | `validation` | Field errors in `errors` |
| 429 | `rate-limited` | Too many attempts; see `Retry-After` |
| 503 | `not-ready` | Starting or shutting down |

**Pagination.** Lists that can grow (delivery log, queue, audit log, protection
events) return `{"items": [...], "next_cursor": "…"}`. Pass `cursor=` to get the
next page and `limit=` (default 50, maximum 500) to change the page size.

**Updates.** `PATCH` takes a JSON merge patch (RFC 7386): omitted fields stay
unchanged, `null` resets an inheritable field (for example a client's
`limits.per_minute`) to the default. Send `If-Match: "<updated_at>"` to fail
with `412` instead of overwriting a concurrent change.

**Secrets are write-only.** Passwords, webhook URLs and private keys are never
returned; responses carry `password_configured`, `url_display` or a key's
public part instead. Generated secrets (client passwords, token values,
webhook signing keys, recovery codes) appear exactly once in the response that
creates them.

**Audit.** Every request that changes something writes an audit entry,
including rejected attempts.

## 3. Endpoints

Permission column: **V** view, **O** operate, **C** configure, **A** admin
(interactive session), **Au** audit.

### Setup and session

| Method and path | Perm. | Purpose |
|---|---|---|
| `GET /setup` | public | `{"required": bool, "instance": …}` |
| `POST /setup` | public | `{"setup_token", "username", "password"}` creates the first administrator |
| `POST /auth/login` | public | `{"username", "password"}` → session, or `{"mfa_required": true, "challenge"}` |
| `POST /auth/mfa` | public | `{"challenge", "code"}` (TOTP or recovery code) → session |
| `GET /auth/session` | session | User, permissions, CSRF token, expiry |
| `POST /auth/logout` | session | End the session |
| `POST /auth/step-up` | session | `{"password", "code"}` opens a 10-minute window |
| `POST /auth/password` | session | `{"current_password", "new_password"}` |
| `POST /auth/totp/enroll` · `POST /auth/totp/confirm` · `DELETE /auth/totp` | session | TOTP enrollment (returns `otpauth_uri` and an SVG QR code), confirmation (returns 10 recovery codes), removal |
| `GET /auth/sessions` · `DELETE /auth/sessions/{id}` | session | Own sessions |
| `PUT /auth/preferences` | session | `{"theme": "dark"\|"light"\|"system"}` |

### Dashboard, logs and queue

| Method and path | Perm. | Purpose |
|---|---|---|
| `GET /dashboard/summary` | V | Throughput, queue, error rate, breakers, upstream health, update |
| `GET /dashboard/series?metric=&range=` | V | `metric`: `throughput`, `errors`, `queue_depth`; `range`: `1h`, `6h`, `24h`, `7d` |
| `GET /stream` | V | Server-sent events (§5) |
| `GET /delivery-logs` | V | Filters: `from`, `to`, `q` (full text, ≥ 3 characters), `event`, `client_id`, `upstream_id`, `sender`, `recipient`, `message_id`, `smtp_code` (`550` or `5xx`) |
| `GET /delivery-logs/{id}` | V | One event with all events of the same message |
| `GET /delivery-logs/export?format=csv\|ndjson` | O | Same filters, streamed (formula-safe CSV) |
| `GET /queue` | V | Filters: `state` (repeatable: `queued`, `delivering`, `deferred`, `quarantined`, `dlq`, `failed`, `sandboxed`, `delivered`), `client_id`, `q` |
| `GET /queue/stats` | V | Counts per state and client, oldest message, spool usage |
| `GET /queue/{id}` | V | Message with recipients and attempt history |
| `GET /queue/{id}/headers` | O | Parsed headers of a stored message |
| `GET /queue/{id}/body` | O + step-up | `message/rfc822` download; sandbox, quarantine and dead-letter messages only |
| `POST /queue/{id}/retry` · `/release` · `DELETE /queue/{id}` | O | Retry (deferred, DLQ, failed), release (quarantine), purge |
| `POST /queue/bulk` | O | `{"action": "retry"\|"release"\|"purge", "ids": [...]}` or `{"action", "filter": {"state": [...], "client_id", "q"}}`, up to 1000 messages |

### Relay clients

| Method and path | Perm. | Purpose |
|---|---|---|
| `GET /clients` · `GET /clients/{id}` | V | Profiles with effective limits, breaker state, current usage and 24-hour totals |
| `POST /clients` | C | Create; returns `generated_password` once if no password was given |
| `PATCH /clients/{id}` · `DELETE /clients/{id}` | C | Update (merge patch) or delete (refused while messages are queued) |
| `POST /clients/{id}/credentials/rotate` | C + step-up | New generated password, returned once |
| `POST /clients/{id}/test-auth` | C | `{"password"}` → `{"valid": bool}` |
| `GET /clients/{id}/stats?range=` | V | Time series for one client |

### Upstreams, routes and DKIM

| Method and path | Perm. | Purpose |
|---|---|---|
| `GET /upstreams` · `GET /upstreams/{id}` | V | With health and the routes that use them |
| `POST /upstreams` · `PATCH` · `DELETE /upstreams/{id}` | C | Changing `auth_username` or `auth_password` needs step-up |
| `POST /upstreams/{id}/test` | C | Connection test: steps, TLS version and cipher, certificate, extensions, authentication |
| `GET /routes` · `POST /routes` · `GET`/`PATCH`/`DELETE /routes/{id}` | V / C | Routing rules with ordered failover targets |
| `POST /routes/resolve` | V | `{"client_id", "sender", "recipient"}` → route and the reason it matched |
| `GET /dkim-keys` · `GET /dkim-keys/{id}` | V | Keys with the DNS record to publish |
| `POST /dkim-keys` | C + step-up | `{"domain", "selector", "algorithm": "rsa-2048"\|"ed25519"}` |
| `POST /dkim-keys/import` | C + step-up | `{"domain", "selector", "private_key_pem"}` (PKCS#8) |
| `POST /dkim-keys/{id}/verify-dns` | C | Looks up the TXT record and compares the public key |
| `POST /dkim-keys/{id}/activate` · `/retire` · `DELETE /dkim-keys/{id}` | C | Lifecycle (delete needs step-up and a non-active key) |

### Protection and alerts

| Method and path | Perm. | Purpose |
|---|---|---|
| `GET /protection/defaults` · `PUT /protection/defaults` | V / C | Default limits, duplicate and breaker settings (`0` = unlimited for rate limits) |
| `GET /protection/breakers` | V | Breakers that are not closed |
| `POST /protection/breakers/{client_id}/reset` | O | Close; quarantined mail stays for review |
| `POST /protection/breakers/{client_id}/open` | O | Quarantine a client manually (`{"reason"}`) |
| `GET /protection/events` | V | Rate limiting, duplicate storms, breaker transitions, plaintext sessions |
| `GET /alert-channels` · `POST` · `PATCH`/`DELETE /alert-channels/{id}` | V / C | Channels: `email`, `webhook_json`, `webhook_slack`, `webhook_teams` |
| `POST /alert-channels/{id}/test` | C | Sends `alert.test` and returns the receiver's answer |
| `GET /alert-channels/{id}/deliveries` | V | Recent notifications and their results |

### Security, audit and system

| Method and path | Perm. | Purpose |
|---|---|---|
| `GET /users` · `POST /users` · `GET`/`PATCH`/`DELETE /users/{id}` | A (+ step-up for changes) | Administrators; a new user gets a one-time initial password |
| `POST /users/{id}/reset-mfa` · `/reset-password` · `/revoke-sessions` | A + step-up | Account recovery |
| `GET /tokens` · `POST /tokens` · `DELETE /tokens/{id}` | A (+ step-up to create) | API tokens: `{"name", "scopes", "expires_at"}` |
| `GET /security/settings` · `PUT /security/settings` | A | `session_idle`, `session_absolute`, `require_mfa` |
| `GET /audit` | Au | Filters: `from`, `to`, `actor`, `action`, `target_type`, `target_id`, `outcome` |
| `GET /audit/verify` | Au | Verifies the whole hash chain |
| `GET /audit/export` | Au + step-up | NDJSON with MACs for offline verification |
| `GET /tls/certificates` | V | Stored certificates and those in use for web and SMTP |
| `POST /tls/certificates` | A + step-up | `{"name", "certificate_pem", "private_key_pem", "bind_web", "bind_smtp"}` |
| `PATCH /tls/certificates/{id}` · `DELETE` | A | Bind (`bind_web`, `bind_smtp`) or delete an unused certificate |
| `GET /tls/acme` · `POST /tls/acme/renew` | V / A | ACME status, renew now |
| `GET /system/info` | V | Version, uptime, listeners, database, spool, configuration findings |
| `GET /system/settings` · `PUT /system/settings` | V / A | Queue, retention, privacy and alert e-mail settings |
| `GET /system/update` · `POST /system/update/check` | V / A | Release check |
| `POST /system/test-email` | O | Diagnostic message through the real pipeline (§4) |

### Health and metrics (outside `/api/v1`)

| Path | Authentication | Purpose |
|---|---|---|
| `GET /livez` | none | `200` while the process responds |
| `GET /healthz` | none | `200 {"status": "ready"}` or `503` with failing checks |
| `GET /metrics` | bearer token (`metrics:read`) or session | Prometheus text format |

## 4. Examples

**Create a relay client** that authenticates with credentials from its own
network and rewrites unusable senders:

```bash
curl -fsS -X POST -H "Authorization: Bearer $RHENIUM_TOKEN" -H "Content-Type: application/json" \
  https://relay-01.corp.example.com:8443/api/v1/clients -d '{
  "name": "Storage Array",
  "auth_mode": "both",
  "smtp_username": "storage-array",
  "networks": [{"cidr": "10.20.30.0/24", "note": "storage management"}],
  "allowed_senders": [{"kind": "address", "pattern": "storage-alerts@example.com"}],
  "rewrite": {"envelope_mode": "invalid_only", "envelope_from": "storage-alerts@example.com",
              "header_mode": "invalid_only", "header_from": "storage-alerts@example.com",
              "display_name": "Storage Array (DC1)"},
  "limits": {"per_minute": 30, "per_day": 2000}
}'
```

The response contains `"generated_password"` once. Pattern kinds are `address`,
`domain` (exactly that domain) and `subdomains` (any subdomain, not the domain
itself).

**Test e-mail** through the real pipeline as a client (`"dry_run": true` stops
before delivery):

```bash
curl -fsS -X POST -H "Authorization: Bearer $RHENIUM_TOKEN" -H "Content-Type: application/json" \
  https://relay-01.corp.example.com:8443/api/v1/system/test-email \
  -d '{"client_id": 3, "from": "root@array01.local", "to": "it-operations@example.com"}'
```

```json
{
  "outcome": "delivered",
  "message_id": "01M8Y991SAR9DSRYKMHEA13Q63",
  "steps": [
    { "step": "policy",  "result": "pass", "detail": "Client 'Storage Array' may send as storage-alerts@example.com to it-operations@example.com" },
    { "step": "rewrite", "result": "rewritten", "detail": "envelope sender root@array01.local → storage-alerts@example.com; header From → storage-alerts@example.com" },
    { "step": "dkim",    "result": "signed", "detail": "d=example.com s=rh2026a a=ed25519-sha256" },
    { "step": "route",   "result": "Default → Primary Smart Host (up), Secondary Smart Host (up)" },
    { "step": "deliver", "result": "250 2.0.0 OK queued", "upstream": "Primary Smart Host", "tls": "TLS 1.3 TLS_AES_128_GCM_SHA256", "latency_ms": 184 }
  ]
}
```

**Dead-letter messages of the last day as NDJSON** and a retry of everything
in the DLQ:

```bash
curl -fsS -H "Authorization: Bearer $RHENIUM_TOKEN" \
  "https://relay-01.corp.example.com:8443/api/v1/delivery-logs/export?format=ndjson&event=expired" > expired.ndjson
curl -fsS -X POST -H "Authorization: Bearer $RHENIUM_TOKEN" -H "Content-Type: application/json" \
  https://relay-01.corp.example.com:8443/api/v1/queue/bulk -d '{"action": "retry", "filter": {"state": ["dlq"]}}'
```

Use `--cacert` with the gateway's certificate (or its CA) instead of `-k`
while the self-signed bootstrap certificate is in use.

## 5. Event stream

`GET /api/v1/stream` is a `text/event-stream` (server-sent events). It sends a
comment every 15 seconds, honours `Last-Event-ID` for 60 seconds of replay,
and ends when the session is revoked.

| Event | Data |
|---|---|
| `tick` | Every 5 s: `throughput`, `queue`, `error_rate`, `breakers`, `upstreams` (as in `/dashboard/summary`) |
| `breaker` | `client_id`, `client_name`, `state`, `reason`, `summary` |
| `upstream` | `id`, `name`, `state` (`down`, `up`), `summary` |
| `update` | `latest_version`, `release_url`, … |
| `notice` | Other operational events: `type`, `severity`, `summary` |
| `session` | `{"state": "expiring", "expires_at"}` or `{"state": "revoked"}` |

## Alert webhooks

Channels of kind `webhook_json` receive a `POST` with this body:

```http
POST /hooks/rhenium HTTP/1.1
Content-Type: application/json
User-Agent: Rhenium-Mail-Gateway/v0.1.0
X-Rhenium-Event: circuit_breaker.opened
X-Rhenium-Delivery: evt_01JF3W9V4T6R8P0N2M4K6J8H0G
X-Rhenium-Signature: t=1764624552,v1=5f1c…e9

{
  "id": "evt_01JF3W9V4T6R8P0N2M4K6J8H0G",
  "type": "circuit_breaker.opened",
  "severity": "critical",
  "occurred_at": "2026-12-01T21:29:12.000Z",
  "instance": { "name": "relay-01", "id": "5b0d7c1e-3f9a-4d2b-9c61-0e8f4a7b2d13", "version": "v0.1.0" },
  "summary": "Circuit breaker opened for Monitoring Engine: duplicate storm (54 suppressed in 5 min).",
  "similar_suppressed": 0,
  "data": { "client": { "id": 7, "name": "Monitoring Engine" }, "reason": "duplicate_storm", "opened_by": "auto", "reopen_at": "2026-12-01T21:44:12.000Z" },
  "links": { "ui": "https://relay-01.corp.example.com:8443/protection?client=7" }
}
```

| Event type | Severity | Sent when |
|---|---|---|
| `circuit_breaker.opened` / `.closed` | critical / info | A client is isolated or back to normal |
| `upstream.down` / `.recovered` | critical / info | Three consecutive failures / first success |
| `queue.saturation` / `.recovered` | warning / info | Depth, age or spool space beyond thresholds |
| `message.dead_lettered` | warning | A message reaches the DLQ (coalesced) |
| `tls.certificate_expiring` | warning, critical below 7 days | Daily from `alerts.tls_warn_days` (default 21) days before expiry |
| `security.admin_lockout` | warning | An administrator account was locked after failed logins |
| `update.available` | info | Once per new release |
| `alert.test` | info | Test button |

Repeated events with the same type and subject within the channel's minimum
interval (default 15 minutes) are coalesced; the next notification reports
how many were suppressed (`similar_suppressed`). Failed deliveries are retried
after 10 s, 1 min and 5 min.

**Signature.** `v1` is HMAC-SHA256 with the channel's signing key (shown once
when the channel is created) over `"<t>.<raw body>"`. Reject requests whose `t`
is more than five minutes old:

```python
import hashlib, hmac, time

def verify(raw_body: bytes, header: str, key: bytes, tolerance=300) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    t = int(parts["t"])
    if abs(time.time() - t) > tolerance:
        return False
    mac = hmac.new(key, f"{t}.".encode() + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, parts["v1"])
```

`webhook_slack` sends Block Kit messages (incoming webhook URL), and
`webhook_teams` sends an Adaptive Card 1.4 in the format of Teams workflow
webhooks. Webhook URLs must use `https`; `webhook_json` also accepts `http` to
a private IP address and marks the channel as unencrypted. URLs are stored
encrypted and shown only as `https://host/…`. Requests to loopback,
link-local and cloud metadata addresses are refused.

**E-mail channels** send plain-text messages through the queue's system lane,
optionally only through one upstream ("bypass"), so an alert about a client
or a route is not stuck behind the problem it reports. Alert e-mail is capped
at `alerts.max_per_hour` (default 20) in total.

## Prometheus metrics

```yaml
scrape_configs:
  - job_name: rhenium
    scheme: https
    tls_config:
      ca_file: /etc/prometheus/rhenium-ca.pem     # the gateway's certificate or its CA
    authorization:
      credentials_file: /etc/prometheus/rhenium.token   # token with scope metrics:read
    static_configs:
      - targets: ["relay-01.corp.example.com:8443"]
```

| Metric | Type | Labels |
|---|---|---|
| `rhenium_smtp_connections_total` | counter | `listener`, `result` |
| `rhenium_smtp_sessions_active` | gauge | `listener` |
| `rhenium_smtp_auth_total` | counter | `result` |
| `rhenium_smtp_plaintext_sessions_total` | counter | `client` |
| `rhenium_messages_accepted_total` | counter | `client` |
| `rhenium_messages_rejected_total` | counter | `client`, `reason` |
| `rhenium_messages_suppressed_total` | counter | `client` |
| `rhenium_message_size_bytes` | histogram | `client` |
| `rhenium_rate_limited_total` | counter | `client`, `window` |
| `rhenium_circuit_breaker_trips_total` | counter | `client`, `reason` |
| `rhenium_circuit_breaker_state` | gauge | `client` (0 closed, 1 half-open, 2 open) |
| `rhenium_deliveries_total` | counter | `upstream`, `result` |
| `rhenium_delivery_duration_seconds` | histogram | `upstream` |
| `rhenium_upstream_failovers_total` | counter | `route`, `from`, `to` |
| `rhenium_upstream_up` | gauge | `upstream` (1 up, 0.5 degraded, 0 down) |
| `rhenium_dkim_signatures_total` | counter | `domain`, `algorithm` |
| `rhenium_queue_messages` | gauge | `state` |
| `rhenium_queue_oldest_message_age_seconds` | gauge | |
| `rhenium_spool_bytes`, `rhenium_spool_free_ratio`, `rhenium_database_bytes` | gauge | |
| `rhenium_alerts_sent_total` | counter | `channel`, `result` |
| `rhenium_admin_logins_total` | counter | `result` |
| `rhenium_delivery_log_dropped_total` | counter | |
| `rhenium_tls_certificate_expiry_timestamp_seconds` | gauge | `name`, `binding` |
| `rhenium_update_available`, `rhenium_build_info`, `rhenium_uptime_seconds` | gauge | `version`, `commit`, `goversion` on `build_info` |

Go runtime and process metrics (`go_*`, `process_*`) are included.

Example alerting rules:

```yaml
groups:
  - name: rhenium
    rules:
      - alert: RheniumCircuitBreakerOpen
        expr: rhenium_circuit_breaker_state == 2
        for: 1m
        annotations: { summary: "Relay client {{ $labels.client }} is isolated by its circuit breaker" }
      - alert: RheniumUpstreamDown
        expr: rhenium_upstream_up == 0
        for: 5m
      - alert: RheniumQueueBacklog
        expr: rhenium_queue_oldest_message_age_seconds > 1800
        for: 10m
      - alert: RheniumDeadLetters
        expr: rhenium_queue_messages{state="dlq"} > 0
        for: 15m
      - alert: RheniumCertificateExpiry
        expr: rhenium_tls_certificate_expiry_timestamp_seconds - time() < 14 * 86400
```
