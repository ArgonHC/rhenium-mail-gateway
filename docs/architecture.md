# Rhenium Mail Gateway: Architecture

**Status:** as built in v0.1.0
**Companion documents:** [security-model.md](security-model.md) · [API.md](API.md) · [design-system.md](design-system.md) · schema in [`internal/store/migrations/0001_initial.sql`](../internal/store/migrations/0001_initial.sql)

Rhenium Mail Gateway is a centralized outbound SMTP relay ("smart host") for internal infrastructure. Hypervisor clusters, storage arrays, edge firewalls, monitoring engines and ERP applications submit mail to Rhenium; Rhenium authenticates each system, enforces its sender policy, protects the organization's sending reputation from malfunctioning sources, and relays mail to one or more upstream smart hosts with DKIM signatures, retries and full telemetry.

---

## 1. Goals and non-goals

**Goals**

| # | Goal | Consequence for the design |
|---|------|----------------------------|
| G1 | No open relay under any configuration | Default-deny at every SMTP stage; a session must resolve to a known relay client before `MAIL FROM` is accepted, and a client may only send as the senders it is authorized for. |
| G2 | One artifact, every supported distribution | Single static Go binary (`CGO_ENABLED=0`), pure-Go SQLite, UI embedded with `go:embed`, no runtime packages. |
| G3 | No mail is lost once `250` is sent | The message body is fsynced to the spool and indexed in SQLite (WAL, `synchronous=FULL`) before the acceptance reply. |
| G4 | A malfunctioning appliance cannot damage sender reputation | Per-client rate limits, duplicate-storm suppression and an automatic circuit breaker sit in the ingress path, before queueing. |
| G5 | Every decision is explainable | Each accept/reject/defer/deliver produces a delivery-log row with the SMTP code and reason; every administrative change produces an audit entry. |
| G6 | Secure by default, explicit exceptions | TLS 1.2+ everywhere; plaintext is a per-client exception that also requires an opt-in in the root-owned configuration file. |

**Non-goals (v0.x)**

- Accepting inbound mail from the internet. Rhenium is not an MX and must not be exposed on public interfaces.
- Content filtering (antivirus, spam scoring, DLP). Rhenium enforces *transport and sender* policy, not content policy.
- Multi-node clustering. One instance is one node; high availability is achieved with two independent instances and client-side failover (most appliances accept a secondary relay).
- OAuth 2.0 (XOAUTH2) upstream authentication. The upstream model leaves room for it.

---

## 2. System context

```mermaid
flowchart LR
  subgraph Internal["Internal networks"]
    HV[Hypervisor Cluster]
    SA[Storage Array]
    FW[Edge Firewall]
    ME[Monitoring Engine]
    ERP[ERP Application]
  end

  subgraph RH["Rhenium Mail Gateway (single binary)"]
    SMTPD[SMTP ingress<br/>25 · 465 · 587]
    PROT[Policy · rewrite · protection]
    Q[(Spool + SQLite queue)]
    DEL[Delivery engine<br/>routing · DKIM · failover]
    WEB[HTTPS UI + REST API<br/>8443]
  end

  HV & SA & FW & ME & ERP -->|SMTP, STARTTLS or SMTPS| SMTPD
  SMTPD --> PROT --> Q --> DEL
  DEL -->|SMTP + TLS + AUTH| UP1[Primary smart host]
  DEL -.->|failover| UP2[Fallback smart host]
  ADMIN[Administrators] -->|HTTPS| WEB
  PROM[Prometheus] -->|Bearer token| WEB
  RH -->|Alert e-mail and webhooks| HOOK[Chat and incident tooling]
  RH -.->|Release check, optional| GH[GitHub Releases API]
```

Trust boundaries are described in [security-model.md §2](security-model.md#2-assets-actors-and-trust-boundaries).

---

## 3. Repository layout

```text
rhenium-mail-gateway/
├── .github/workflows/
│   ├── ci.yml                 # gofmt, vet, tests (+race), shellcheck, static builds, packaging,
│   │                          # install/update/rollback/uninstall on systemd, installer self-tests on 10 distributions
│   └── release.yml            # on v* tags or published releases: archives, signed SHA256SUMS, SBOM, provenance
├── cmd/rhenium/main.go        # entry point → internal/cli
├── internal/
│   ├── alert/                 # alert dispatcher: e-mail (system lane), signed JSON, Slack and Teams webhooks
│   ├── app/                   # composition root: wiring, startup order, graceful shutdown, scrape-time gauges
│   ├── audit/                 # append-only audit log as an HMAC-SHA256 chain, verification, hourly anchor
│   ├── auth/                  # setup token, login, TOTP, recovery codes, sessions, CSRF, step-up, API tokens, roles
│   ├── buildinfo/             # version, commit and build date (ldflags)
│   ├── cli/                   # serve, version, config, migrate, healthcheck, admin, audit, backup, keygen, key rotate
│   ├── config/                # rhenium.yaml (strict), runtime settings with defaults and validation
│   ├── delivery/              # routing, DKIM at send time, upstream transactions, failover, health and probes
│   ├── dkim/                  # key generation, relaxed/relaxed signing, verification, DNS record rendering
│   ├── events/                # typed operational events and an in-process bus
│   ├── housekeeping/          # breaker evaluation, retention, spool GC, roll-ups, session expiry, queue samples
│   ├── ingress/               # SMTP session backend: client resolution, policy, protection, rewrite, spool commit
│   ├── mailfmt/               # RFC 5321/5322 addresses, domains, patterns, header parsing and folding
│   ├── netx/                  # CIDR sets, SSRF guard for outbound HTTP
│   ├── passwd/                # Argon2id (PHC), bounded concurrency, verification cache, password policy
│   ├── policy/                # immutable policy snapshot: clients, limits, sender/recipient checks, routes
│   ├── protect/               # sliding-window rate limits, duplicate fingerprints, circuit breakers
│   ├── qr/                    # QR encoder for TOTP enrollment (SVG)
│   ├── queue/                 # message state machine, scheduler with system lane, leases, backoff, TTL, DLQ
│   ├── rewrite/               # envelope and header rewriting, Message-ID/Date repair, trace and loop detection
│   ├── secrets/               # sealed secrets and data keys on top of the vault
│   ├── smtpc/                 # SMTP client (STARTTLS, implicit TLS, AUTH, SPKI pinning)
│   ├── smtpd/                 # SMTP server (listeners, sessions, STARTTLS, AUTH, strict DATA reader)
│   ├── spool/                 # crash-safe message files (write, fsync, rename, dir fsync), reconciliation
│   ├── store/                 # SQLite (one writer, read pool), migrations, repositories
│   │   ├── devsqlite/         # test-only cgo driver for offline development (build tag rhenium_devsqlite)
│   │   └── migrations/0001_initial.sql
│   ├── telemetry/             # slog setup, rotating log file, delivery-log writer, statistics, Prometheus text format
│   ├── tlsmgr/                # certificates: files, uploads, self-signed bootstrap, ACME (RFC 8555, HTTP-01)
│   ├── ulid/                  # sortable message IDs
│   ├── updatecheck/           # GitHub Releases poller with ETag and semantic version comparison
│   ├── vault/                 # master key, HKDF subkeys, AES-256-GCM seal/open
│   ├── web/                   # HTTPS server, REST API, SSE, /healthz, /metrics, security headers, embedded UI
│   ├── xcrypto/               # vendored golang.org/x/crypto argon2 and blake2b (BSD-3-Clause)
│   └── yamlx/                 # strict YAML subset parser for rhenium.yaml
├── web/                       # embedded UI: index.html, app.css, js/ (ES modules), assets/, fonts/ (Fira Sans, OFL)
├── deploy/
│   ├── config/rhenium.example.yaml
│   ├── systemd/rhenium.service, 10-privileged-ports.conf
│   ├── firewalld/rhenium.xml · ufw/rhenium · apparmor/rhenium.apparmor
│   └── release-signing-key.pub
├── scripts/install.sh · update.sh · uninstall.sh
├── docs/                      # INSTALL, HARDENING, API, RELEASING, architecture, security model, design system
├── Makefile · go.mod · go.sum
└── README.md · SECURITY.md · CONTRIBUTING.md · CHANGELOG.md · LICENSE · NOTICE
```

---

## 4. Go package boundaries

### 4.1 Layering

Imports point downward only. The composition root (`app`) is the only package that knows every component; engines receive their collaborators as interfaces or function values (`Settings func() config.Runtime`, `Snapshot func() *policy.Snapshot`), which keeps them testable in isolation and allows configuration changes to take effect without restarts.

```mermaid
flowchart TB
  L5["entry · cmd/rhenium · cli · app"]
  L4["interface · web"]
  L3["engines · ingress · queue · delivery · alert · auth · tlsmgr · updatecheck · housekeeping"]
  L2["domain · policy · rewrite · protect · dkim · spool · audit · secrets · smtpd · smtpc"]
  L1["infrastructure · config · store · telemetry · events"]
  L0["foundation · buildinfo · netx · mailfmt · passwd · vault · ulid · yamlx · qr · xcrypto"]
  L5 --> L4 --> L3 --> L2 --> L1 --> L0
```

| Package | Responsibility |
|---|---|
| `vault` | Master key file (`rhenium-master-key:v1:<base64url>`), permission check, HKDF-SHA256 key-encryption key, AES-256-GCM seal/open with additional data `rhenium/v1/secret/<id>/<purpose>`. Honours systemd credentials (`$CREDENTIALS_DIRECTORY/master.key`). |
| `secrets` | Sealed secrets in the `secrets` table (upstream passwords, DKIM keys, TOTP seeds, webhook URLs and signing keys, TLS keys, ACME account key); a canary detects a wrong master key at start; data keys (audit MAC key, recovery-code HMAC key); re-encryption for key rotation. |
| `passwd` | Argon2id (m = 64 MiB, t = 3, p = 4) in PHC format, rehash detection, a semaphore that bounds concurrent hashes, a 10-minute cache of successful verifications (HMAC of the presented secret), a dummy verification for unknown users, password policy. |
| `yamlx`, `config` | Strict parser for a documented YAML subset (no anchors, tags or multi-line scalars; unknown keys are errors with a suggestion). Runtime settings with defaults and validation. |
| `store` | SQLite through `database/sql`: one writer connection (`BEGIN IMMEDIATE`) and a read-only pool; pragmas `journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=10000`; embedded migrations (refusing a database from a newer release); repositories; `VACUUM INTO` backups. Stores ciphertext only. |
| `smtpd` | SMTP server: implicit TLS and STARTTLS, `AUTH PLAIN`/`LOGIN` only over TLS, per-IP and global connection caps, command and data timeouts, pipelining-safe STARTTLS, a DATA reader that accepts only `CRLF.CRLF` and rejects bare CR or LF. |
| `ingress` | The session backend: client resolution, TLS policy, circuit breaker, rate limits, size and recipient limits, sender rewriting and authorization, recipient policy, routing check, header processing, duplicate detection, spool commit and queue insert. |
| `policy` | An immutable snapshot of clients, routes, upstreams and protection defaults, swapped atomically after every configuration change. |
| `rewrite` | Envelope and `From:` rewriting, `Reply-To`/`Sender` handling, `Message-ID` and `Date` repair, `Received` line per privacy setting, `X-Rhenium-Trace` loop marker. |
| `protect` | Sliding-window counters (minute, hour, day), duplicate fingerprints, breaker state machine with persistence and events. |
| `queue` | Scheduler with a normal lane and a system lane, leases, exponential backoff with jitter, TTL, DLQ, quarantine release, retry, purge, crash recovery, saturation events. |
| `delivery` | Per-recipient routing, DKIM signing once per message, one SMTP transaction per route group, failover, per-upstream concurrency and throttles, reply classification, upstream health and probes. |
| `smtpc` | SMTP client with TLS 1.2+, private CA bundles, SPKI pinning, `AUTH` refused without TLS. |
| `dkim` | RSA-2048 and Ed25519 keys, relaxed/relaxed canonicalization, oversigned `From`, verification (used by tests, including the RFC 8463 example), DNS TXT rendering with 255-byte strings. |
| `audit` | Append-only log; each entry's MAC covers the previous MAC and the canonical entry; verification; hourly chain-head anchor in the system journal. |
| `auth` | Setup token, login with throttling and lockout, TOTP (RFC 6238) with replay protection, recovery codes, sessions, CSRF tokens, step-up, API tokens, roles and token scopes. |
| `alert` | Event routing to channels, coalescing, retries, signed webhooks, e-mail via the system lane. |
| `tlsmgr` | Certificates for the web UI and SMTP: files (reloaded when changed), uploads, a self-signed bootstrap certificate, an ACME client (RFC 8555, HTTP-01, ES256 account key), renewal, expiry warnings. |
| `web` | HTTPS server, `/api/v1`, server-sent events, `/livez`, `/healthz`, `/metrics`, security headers, embedded UI. |
| `app`, `cli` | Composition and process lifecycle; command line. |

### 4.2 Dependency policy

Rhenium has **one** third-party Go module: `modernc.org/sqlite` (BSD-3-Clause), a cgo-free SQLite, required by the static-binary goal. Everything else is the Go standard library or in-house code:

| Need | Implementation | Reason |
|---|---|---|
| SMTP server and client | `internal/smtpd`, `internal/smtpc` | Full control over the DATA reader (SMTP smuggling defense), TLS policy, AUTH rules and limits; small, tested state machines. |
| DKIM | `internal/dkim` | Signing must cover exactly the folded header that is transmitted; verified against the RFC 8463 test vector and a verifier. |
| YAML | `internal/yamlx` | The configuration uses a small, documented subset; strictness and precise error messages matter more than generality. Cross-checked against PyYAML. |
| Argon2id | `internal/xcrypto` | Vendored `golang.org/x/crypto/argon2` and `blake2b` from the Go project (BSD-3-Clause, see `internal/xcrypto/README.md`), unmodified apart from import paths. |
| Prometheus format | `internal/telemetry` | The text exposition format is a few hundred lines; `client_golang` would add a large dependency tree. |
| ACME | `internal/tlsmgr` | HTTP-01 with an ES256 account key is a compact protocol; tested against an in-process ACME server that verifies every JWS. |
| Web UI | Vanilla ES modules | No third-party JavaScript at all; no build step; strict CSP without exceptions. |

**Toolchain:** `go.mod` declares Go 1.26. Releases build with `CGO_ENABLED=0 -trimpath -ldflags "-s -w -X …/buildinfo.*"`.

---

## 5. Runtime model

### 5.1 Command-line interface

| Command | Purpose |
|---|---|
| `rhenium serve` | Run the gateway (systemd `ExecStart`, `Type=notify`). |
| `rhenium version` | Version, commit, build date, Go version. |
| `rhenium config validate` | Validate `rhenium.yaml` and print the effective listeners. |
| `rhenium config ports` | TCP ports of all listeners, one per line (used by the installer). |
| `rhenium migrate` | Apply pending migrations (also done at start). |
| `rhenium healthcheck [--url URL]` | Query `/healthz`; exit code for scripts. |
| `rhenium admin setup-token` | Issue a single-use onboarding token (24 h) while no administrator exists. |
| `rhenium admin reset-password USER` · `reset-mfa USER` · `unlock USER` | Break-glass account recovery from the host shell; each action is audited. |
| `rhenium audit verify` | Verify the audit chain end to end. |
| `rhenium backup FILE` | Online, consistent database snapshot (`VACUUM INTO`). |
| `rhenium keygen --out FILE` | Create a master key file (`0600`); never overwrites. |
| `rhenium key rotate --new FILE` | Re-encrypt all secrets under a new master key (service stopped). |

Maintenance commands started as root re-execute themselves as the `rhenium` user (`runuser`), so files they create keep the right owner; `serve` refuses to run as root.

### 5.2 Startup sequence (fail closed)

1. Load and validate `rhenium.yaml`. Unknown keys are errors.
2. Load the master key and check that the file is not readable by others; derive the key-encryption key.
3. Open SQLite, apply pragmas, run pending migrations (refusing a schema from a newer release).
4. Open the vault canary. A wrong master key stops the start with an explicit error instead of producing unreadable secrets later.
5. Load runtime settings and build the policy snapshot; rebuild protection counters from `stats_minute`/`stats_hour` so a restart cannot reset a daily limit.
6. Load TLS material; without a configured certificate, generate a self-signed ECDSA P-256 certificate and log its fingerprint.
7. Recover the queue: release expired leases, delete `tmp/` files, reconcile spool and index (§10.4).
8. Bind all SMTP listeners (a bind failure stops the start), start the web server and background services, then the SMTP sessions; notify systemd (`READY=1`).

### 5.3 Concurrency

| Component | Goroutines | Notes |
|---|---|---|
| SMTP listeners | 1 per listener + 1 per session | Global and per-IP connection caps; deadlines on every read. |
| Argon2id | bounded semaphore (default 4) | Prevents memory exhaustion by AUTH floods; successful verifications are cached for 10 minutes. |
| Queue scheduler | 1 + workers | Claims due messages in batches; `queue.workers` (default 16) concurrent deliveries; one slot is always kept for the system lane. |
| Delivery | per message | Per-upstream semaphore (`max_connections`) and fixed-window throttles (`rate_per_minute`, `rate_per_hour`); one connection per transaction. |
| Delivery-log writer | 1 | Batches rejection events written outside a message transaction. |
| Statistics | 1 | Flushes per-minute counters every 10 s. |
| Housekeeping | 1 | Breaker evaluation every 10 s, samples every minute, retention every 10 minutes, roll-ups hourly. |
| Alert dispatcher | 1 + deliveries | Coalesces per channel, retries webhooks with backoff. |
| Update checker | 1 | Not started with `update_check.enabled: false`. |

### 5.4 Shutdown and reload

- `SIGTERM`: listeners close; idle sessions receive `421 4.3.2`; sessions inside a transaction get up to 30 s to finish; workers finish or release their leases; statistics flush; the audit chain head is anchored; exit.
- `SIGHUP`: logged. Certificate files are reloaded automatically when they change; changes to `rhenium.yaml` need a restart.
- Policy changes made in the UI apply immediately: the API writes to SQLite, then publishes a new immutable snapshot. Sessions already past `MAIL FROM` finish under the snapshot they started with.

---

## 6. Configuration model

Two sources with a strict split:

| Source | Owner | Contains | Changed by |
|---|---|---|---|
| `/etc/rhenium/rhenium.yaml` | `root:rhenium 0640` | Bootstrap and security-boundary settings: listeners, permitted networks, plaintext capability, message size bound, certificates, ACME, paths, logging, update check. | An administrator with shell access or configuration management; restart. |
| SQLite (`settings` and policy tables) | service | Operational policy: relay clients, upstreams, routes, DKIM, protection defaults, queue, retention, privacy, sign-in policy, alert channels. | Web UI or REST API; every change audited. |

The service cannot write to `/etc` (`ProtectSystem=strict`), so nothing done in the web UI can widen a boundary that root has set in the file. The full reference of both is in [INSTALL.md §6](INSTALL.md#6-configuration-reference).

---

## 7. SMTP ingress pipeline

Every check happens at the earliest stage that has enough information, so unauthorized clients never reach `DATA`.

```mermaid
sequenceDiagram
  autonumber
  participant C as Internal system
  participant S as smtpd / ingress
  participant P as policy / protect
  participant Q as spool + queue
  C->>S: TCP connect
  S->>P: source in permitted_networks? caps? disk space?
  S-->>C: 220 relay-01 ESMTP
  C->>S: EHLO
  S-->>C: 250 STARTTLS, SIZE, 8BITMIME, ENHANCEDSTATUSCODES, PIPELINING (AUTH only over TLS)
  C->>S: STARTTLS (TLS 1.2+)
  C->>S: AUTH PLAIN …
  S->>P: Argon2id (bounded), bind client, check source network if auth_mode = both
  C->>S: MAIL FROM:<root@node01.local> SIZE=…
  S->>P: client? enabled? TLS policy? breaker? rate windows? size? rewrite → sender allowed?
  C->>S: RCPT TO:<ops@example.com>
  S->>P: recipient policy, max recipients, a route exists
  C->>S: DATA
  S->>Q: strict reader → header processing → duplicate check → spool (fsync) → index (transaction)
  S-->>C: 250 2.0.0 Ok: queued as 01JF…
```

| Stage | Checks | Failure reply |
|---|---|---|
| Connect | Source IP within `smtp.permitted_networks` (others are closed without a banner); global and per-IP connection caps; disk guard. | close · `421 4.7.0` · `421 4.3.1 Insufficient system storage` |
| `EHLO` | Syntax. `AUTH` is advertised only once TLS is active (or for a plaintext exception). | `501 5.5.4` |
| `STARTTLS` | TLS 1.2 minimum; TLS 1.2 limited to ECDHE with AES-GCM or ChaCha20-Poly1305; pipelined input after `STARTTLS` is discarded. | handshake failure |
| `AUTH` | `PLAIN` and `LOGIN`, only over TLS. 10 failures in 15 minutes block the address and the user name for 15 minutes; 3 failures end the session. | `538 5.7.11` · `535 5.7.8` · `454 4.7.0` |
| `MAIL FROM` | Session resolved to an enabled client (§7.1); TLS policy; breaker action; rate windows; `SIZE` within limit; effective sender (after rewriting) authorized. | `530 5.7.0` · `550 5.7.1` · `451 4.7.1` · `552 5.3.4` |
| `RCPT TO` | Syntax; recipient restrictions; maximum recipients; a route resolves. | `550 5.7.1` · `452 4.5.3` · `550 5.4.4` |
| `DATA` | Strict reader: only `CRLF.CRLF` ends the data, bare CR or LF rejects the message (SMTP smuggling defense); hard size cap; header limits (64 KiB, 998-byte lines); more than 30 `Received` lines or our own trace header ⇒ loop; one `From:` header; header `From:` authorized; duplicate fingerprint. | `552 5.3.4` · `554 5.6.0` · `554 5.4.6` · `550 5.7.1` · per `dup_action` |
| Commit | `fsync(file)` → `rename` → `fsync(dir)` → message, recipients and delivery-log rows in one transaction → reply. | `451 4.3.0` (spool file removed) |

Sandbox clients run the identical pipeline; the commit stores the message as `sandboxed`, which the scheduler never picks up. Administrators can inspect such messages (headers and, after re-authentication, the full message) until `retention.sandbox` expires; they are never delivered.

### 7.1 Client resolution

```text
if AUTH succeeded as client X:
    if X.auth_mode == "both" and source IP not in X.networks → reject (535)
    session.client = X
else:
    the network-mode client whose networks contain the source IP with the
    longest prefix; none → 530 at MAIL FROM
    (two network-mode clients with the same network are rejected by the API)
```

### 7.2 Plaintext exceptions

A session without TLS may send only when **all** of the following are true: `smtp.allow_plaintext_exceptions: true` in the root-owned configuration file; the client's `tls_policy` is `plaintext_allowed`; the source IP is inside one of that client's networks. Credentials are never accepted without TLS. The web UI marks such clients with a persistent warning, and `rhenium_smtp_plaintext_sessions_total` counts the sessions.

---

## 8. Sender and header rewriting

Appliances frequently emit senders such as `root@node01.local`, `admin@localhost` or `<>`, which fail SPF and DMARC upstream. Each client profile can rewrite them:

| Mode | Envelope (`MAIL FROM`) | Header (`From:`) |
|---|---|---|
| `off` | Unchanged; must be an allowed sender. | Unchanged; must be an allowed sender. |
| `invalid_only` | Rewritten when the domain is not a public FQDN (single label, `.local`, `.lan`, `.internal`, `.corp`, `.home.arpa`, IP literal …) or not an allowed sender. | Same rule for the `From:` address. |
| `always` | Always replaced by the configured address. | Always replaced by the configured address. |

- When `From:` is rewritten, the display name becomes the configured one (for example `Storage Array (DC1)`); with `preserve_reply_to`, the original address is kept in `Reply-To:` only when it is a routable address and no `Reply-To:` exists. Internal host names are never copied into outbound headers.
- `Sender:` and `Return-Path:` headers are removed; foreign trace headers are dropped.
- A missing or invalid `Message-ID` is regenerated as `<ULID@instance-hostname>`; a missing `Date` is added.
- Rhenium prepends one `Received:` line according to `privacy.received_header` (`full` includes the client address, `minimal` only the instance, `none` adds none) and `X-Rhenium-Trace: <instance-id>` for loop detection.
- Rewriting operates on the header block only. Bodies are never modified, so DKIM signatures applied later cover exactly what was accepted.
- Sender authorization is default-deny: a client without allowed senders can only send as its rewrite targets; the API refuses a client that has neither.

---

## 9. Protection engine

### 9.1 Rate limiting

Sliding-window counters per client for minute, hour and day, evaluated at `MAIL FROM`:

```text
estimate = count(current fixed window) + count(previous window) × (1 − elapsed fraction of the current window)
allow if estimate < limit                       (a limit of 0 means unlimited)
```

Two counters per window, O(1) memory per client, accurate to a few percent of a true sliding log. Counters are rebuilt at start from `stats_minute` and `stats_hour`. Exceeding a limit returns `451 4.7.1`, which well-behaved clients retry later; sustained violation trips the circuit breaker. Suppressed duplicates do not count toward rate limits.

Upstreams can carry `rate_per_minute` and `rate_per_hour` to honour provider throttles; when exhausted, the delivery engine fails over or defers.

### 9.2 Duplicate-storm suppression

A failing appliance often sends the same alert in a tight loop. For each message:

```text
subject_norm = lowercase(subject) → digit runs to "#" → hex/UUID-like tokens to "~" → collapsed whitespace
fingerprint  = SHA-256(client_id ‖ subject_norm ‖ sorted(lowercase(recipients)))
```

When a fingerprint exceeds `dup_threshold` (default 5) within `dup_window` (default 10 min), further copies trigger the client's `dup_action`:

| Action | SMTP reply | Effect |
|---|---|---|
| `suppress` (default) | `250 2.0.0 Ok: suppressed duplicate` | Body discarded, `suppressed` delivery-log event. The appliance stops retrying. |
| `defer` | `451 4.7.1` | The appliance retries later. |
| `reject` | `550 5.7.1` | Permanent failure. |

When a storm ends, one protection event records how many copies were suppressed.

### 9.3 Circuit breaker

```mermaid
stateDiagram-v2
  [*] --> Closed
  Closed --> Open: trip condition met
  Open --> HalfOpen: cool-down elapsed
  HalfOpen --> Closed: probe window passes without new violations
  HalfOpen --> Open: violation during probe (cool-down doubles, capped at 6 h)
  Open --> Closed: administrator reset
  Closed --> Open: administrator quarantine (no automatic reopening)
```

Trip conditions (any, per client, over the last 5 minutes): rate-limit rejections ≥ `trip_rate_multiple` × the per-minute limit (default 3); suppressed duplicates ≥ `trip_duplicates` (default 50); upstream permanent rejections ≥ `trip_reject_ratio` (default 20 %) of at least `trip_reject_minimum` (default 20) attempts.

While **open**, the client's breaker action applies at `MAIL FROM`: `quarantine` (default; accept and hold for review, nothing reaches the upstream), `defer` (`451 4.7.0`) or `reject` (`554 5.7.0`). In **half-open**, the client may send `half_open_per_minute` messages (default 10); a clean `half_open_probe_window` (default 5 min) closes the breaker. Every transition writes a protection event and emits one alert.

### 9.4 Global safeguards

- **Disk guard:** below `queue.spool_free_percent` free space, new connections receive `421 4.3.1`.
- **Queue saturation:** depth or oldest-message age above thresholds emits `queue.saturation` (and `queue.recovered`).
- **Alert isolation:** alert e-mail is never subject to client limits or breakers, uses the system lane and is capped at `alerts.max_per_hour` (default 20).

---

## 10. Queue and delivery engine

### 10.1 Spool layout

```text
/var/lib/rhenium/queue/
├── tmp/          # in-flight DATA streams; deleted at start
├── msg/7f/01JF3W2Q8Z4B6N0C9D5E7F1G2H.eml    # shard = first byte of SHA-256(message ID)
└── orphans/      # files without an index row, never delivered automatically
```

Files are `0600`, directories `0700`, owned by `rhenium`. The message row stores the relative path and the body's SHA-256, verified before every delivery attempt; a mismatch moves the message to the DLQ.

### 10.2 State machine

```mermaid
stateDiagram-v2
  [*] --> queued: accepted
  [*] --> sandboxed: sandbox client
  [*] --> quarantined: breaker open (quarantine)
  queued --> delivering: lease acquired
  deferred --> delivering: next attempt due
  delivering --> delivered: all recipients 2xx
  delivering --> deferred: 4xx or connection error, TTL not reached
  delivering --> failed: remaining recipients 5xx
  delivering --> dlq: TTL exceeded or spool integrity error
  deferred --> dlq: TTL exceeded
  quarantined --> queued: release
  dlq --> queued: retry
  failed --> queued: retry
  quarantined --> [*]: purge
  dlq --> [*]: purge or retention
  delivered --> [*]: retention (body removed at delivery)
  sandboxed --> [*]: retention
```

`CHECK` constraints enforce the invariants: `next_attempt_at` is set exactly when the state is `queued` or `deferred`; a lease owner and expiry exist exactly when the state is `delivering`. Delivered messages drop their spool body immediately and keep metadata for `retention.delivered_metadata`.

### 10.3 Retry schedule

`delay(n) = min(initial × factorⁿ⁻¹, max) × (1 ± jitter)`. With the defaults (1 min, ×2, cap 1 h, ±20 %) attempts land at roughly 1, 2, 4, 8, 16, 32, 60, 60 … minutes until `queue.ttl` (48 h) expires; then the message moves to the DLQ. Per-recipient results are tracked, so a retry only targets pending recipients.

### 10.4 Leases and crash recovery

A worker claims a message with a conditional `UPDATE` (state `queued`/`deferred` → `delivering`, lease owner, lease expiry in 5 minutes) and renews the lease while the transaction runs. At start and every 30 s, expired leases revert to `deferred`. At start the spool is reconciled with the index:

| Found | Action |
|---|---|
| File in `tmp/` | Delete: the client never received `250`. |
| Row without a file | DLQ with reason `spool file missing`, alert. |
| File without a row | Move to `orphans/` and log. |

Delivery is at-least-once: a crash after the upstream's `250` but before the commit can cause one duplicate, the accepted trade-off of every store-and-forward MTA.

### 10.5 Routing and failover

1. Per recipient: client-pinned route → enabled matching routes by ascending priority (`recipient_domain`, `sender_domain`, `client`; `*.example.com` matches subdomains) → default route. Alert e-mail with a bypass upstream skips routing.
2. Group recipients by route; DKIM-sign once; one transaction per group.
3. Try the route's targets in order, skipping upstreams that are `down`.
4. Connection errors, timeouts, TLS failures and `4xx` fail over to the next target in the same attempt; `5xx` is permanent for that recipient unless the route sets `failover_on_permanent`.
5. If every target fails transiently, the message is deferred.

Upstream connections use TLS 1.2+, verify certificates against the system roots plus an optional private CA bundle, honour an optional SPKI pin, and never send `AUTH` without TLS (also a schema `CHECK`).

**Upstream health:** passive (consecutive failures of real deliveries; three mark an upstream `down` and emit `upstream.down`) plus an active probe every minute while degraded or down (connect, `EHLO`, `STARTTLS`, `NOOP`, `QUIT`; never `MAIL`). The first success emits `upstream.recovered`.

---

## 11. DKIM

- **Generation:** RSA-2048 or Ed25519 key pairs in-process; the private key is sealed immediately. Existing PKCS#8 keys can be imported.
- **Selection at send time:** active keys whose domain equals the `From:` domain or its closest parent. With an RSA and an Ed25519 key active, the message is dual-signed (RFC 8463).
- **Parameters:** `c=relaxed/relaxed`, `a=rsa-sha256` or `a=ed25519-sha256`, signed headers `from` (oversigned), `reply-to`, `subject`, `date`, `message-id`, `to`, `cc`, `mime-version`, `content-type`, `content-transfer-encoding`, `in-reply-to`, `references`; `t=` timestamp; no `l=`.
- **DNS record:** rendered as a zone line with RSA values split into 255-byte strings; **Verify DNS** compares the published `p=` value.
- **Rotation:** new key `staged` with a new selector → publish → verify → activate → retire the old key after receivers have seen the new signatures. Each step is audited.

---

## 12. Observability

- **Logs:** `log/slog` JSON (or text) on stdout, captured by journald, and optionally `/var/log/rhenium/rhenium.log` with size rotation. SMTP-derived values are sanitized of control characters. Session and message IDs correlate related lines.
- **Delivery log:** one row per event (`accepted`, `rejected`, `delivered`, `deferred`, `failed`, `expired`, `sandboxed`, `quarantined`, `released`, `suppressed`, `purged`), searchable through a trigram FTS5 index over sender, recipient, subject, message ID and response.
- **Metrics:** Prometheus text format at `/metrics` (bearer token with `metrics:read`); catalogue in [API.md](API.md#prometheus-metrics).
- **Health:** `/livez` (process responsive), `/healthz` (ready: database and spool writable, listeners bound).
- **Dashboard:** throughput, problems, queue depth and breakers from `stats_minute`, `stats_hour`, `queue_samples` and a live event stream.
- **Alerts:** `circuit_breaker.opened|closed|half_open`, `upstream.down|recovered`, `queue.saturation|recovered`, `message.dead_lettered`, `tls.certificate_expiring`, `security.admin_lockout`, `update.available`; formats in [API.md](API.md#alert-webhooks).

---

## 13. Update awareness

`updatecheck` calls `GET https://api.github.com/repos/<repository>/releases/latest` (or the release list when pre-releases are included) at `update_check.interval` (default 24 h) with `If-None-Match`, a 20 s timeout and the standard proxy variables. The result is stored and shown as a quiet indicator in the top bar and under **System & Updates**; a new version emits one `update.available` event. Nothing else is transmitted; there is no telemetry. With `enabled: false` no request is made. Updates themselves are applied on the host with `update.sh`, never by the service.

---

## 14. Frontend architecture

- **Vanilla ES modules, no third-party JavaScript, no build step.** `index.html` loads `/js/main.js`; each navigation section is a module under `web/js/pages/`. `core.js` contains DOM construction (text nodes only, no HTML sinks), the API client, overlays, forms, tables and first-party SVG charts.
- **The API is the only interface.** The UI uses exactly the endpoints automation uses; session cookies plus a CSRF header; `problem+json` errors are mapped onto form fields.
- **Strict CSP:** `default-src 'none'; script-src 'self'; style-src 'self'` without exceptions; the theme is applied before first paint by an external script.
- **Live updates:** one `EventSource` on `/api/v1/stream` feeds the vitals strip (throughput, queue depth, error rate, circuit breakers), breaker and upstream notices, update notices and session expiry warnings.
- **Theme:** dark by default, light optional, stored per user on the server and mirrored in `localStorage`.
- **Navigation:** `Dashboard` · `Delivery Logs` · `Mail Queue` · `Relay Clients` · `Upstream & Routing` · `Protection Rules` · `Security & Audit` · `System & Updates`. Visual language in [design-system.md](design-system.md).

---

## 15. Filesystem layout and permissions

| Path | Owner : group | Mode | Contents |
|---|---|---|---|
| `/usr/local/bin/rhenium` | `root:root` | link | → `/usr/local/lib/rhenium/current/rhenium` |
| `/usr/local/lib/rhenium/releases/<version>/rhenium` | `root:root` | `0755` | Installed releases (current, previous and one more) |
| `/usr/local/lib/rhenium/{update,uninstall}.sh` | `root:root` | `0755` | Maintenance scripts |
| `/etc/rhenium/` | `root:rhenium` | `0750` | Configuration directory |
| `/etc/rhenium/rhenium.yaml` | `root:rhenium` | `0640` | Bootstrap configuration |
| `/etc/rhenium/master.key` | `rhenium:rhenium` | `0600` | 256-bit master key |
| `/var/lib/rhenium/` | `rhenium:rhenium` | `0750` | Database (`rhenium.db`, WAL) and spool (`queue/`, `0700`) |
| `/var/log/rhenium/` | `rhenium:rhenium` | `0750` | Optional JSON log file |
| `/var/backups/rhenium/` | `rhenium:rhenium` | `0700` | Pre-update database backups written by `update.sh` |
| `/etc/systemd/system/rhenium.service` | `root:root` | `0644` | Hardened unit; local changes in `rhenium.service.d/` |

---

## 16. Design decisions

1. **Plaintext needs two keys:** a per-client policy in the UI *and* `smtp.allow_plaintext_exceptions: true` in the root-owned configuration file; credentials never travel without TLS.
2. **Sender authorization is default-deny.** A client sends only as its allowed senders or rewrite targets.
3. **Duplicate storms default to `suppress`** (accept with `250`, drop, count) rather than defer, because deferring makes malfunctioning appliances retry and amplifies the storm.
4. **The circuit breaker defaults to `quarantine`** so nothing is lost while a client is isolated.
5. **Three administrator roles** (`admin`, `operator`, `auditor`); API tokens carry scopes and can never administer users, tokens or TLS.
6. **MFA is required by default** for administrators (TOTP with recovery codes); the requirement can be relaxed only by an administrator who has MFA enabled.
7. **Spool encryption at rest is not included.** Message files are `0600` under `ProtectSystem=strict`; delivered messages lose their body immediately.
8. **Message subjects are logged by default** for operational usefulness; deployments with stricter privacy requirements turn this off under System & Updates.
9. **No upstream connection pooling.** One connection per transaction keeps failure handling simple and predictable at the volumes of internal infrastructure mail; per-upstream concurrency limits protect the provider.
