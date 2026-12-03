# Rhenium Mail Gateway: Architecture

**Status:** Phase 1 design, proposed for review
**Companion documents:** [security-model.md](security-model.md) · [api.md](api.md) · [design-system.md](design-system.md) · schema in [`internal/store/migrations/0001_initial.sql`](../internal/store/migrations/0001_initial.sql)

Rhenium Mail Gateway is a centralized outbound SMTP relay ("smart host") for internal infrastructure. Hypervisor clusters, storage arrays, edge firewalls, monitoring engines and ERP applications submit mail to Rhenium; Rhenium authenticates each system, enforces its sender policy, protects the organization's sending reputation from malfunctioning sources, and relays mail to one or more upstream smart hosts with DKIM signatures, retries and full telemetry.

---

## 1. Goals and non-goals

**Goals**

| # | Goal | Consequence for the design |
|---|------|----------------------------|
| G1 | No open relay under any configuration | Default-deny at every SMTP stage; a session must resolve to a known relay client before `MAIL FROM` is accepted. |
| G2 | One artifact, every supported distribution | Single static Go binary (`CGO_ENABLED=0`), pure-Go SQLite, UI embedded with `go:embed`, no runtime packages. |
| G3 | No mail is lost once `250` is sent | Message body is fsynced to the spool and indexed in SQLite (WAL, `synchronous=FULL`) before the acceptance reply. |
| G4 | A malfunctioning appliance cannot damage sender reputation | Per-client rate limits, duplicate-storm suppression and an automatic circuit breaker sit in the ingress path, before queueing. |
| G5 | Every decision is explainable | Each accept/reject/defer/deliver produces a delivery-log row with the SMTP code and reason; every administrative change produces an audit entry. |
| G6 | Secure by default, explicit exceptions | TLS 1.2+ everywhere; plaintext is a per-client exception that also requires an opt-in in the root-owned config file. |

**Non-goals (v1)**

- Accepting inbound mail from the internet. Rhenium is not an MX and must not be exposed on public interfaces.
- Content filtering (antivirus, spam scoring, DLP). Rhenium enforces *transport and sender* policy, not content policy.
- Multi-node clustering. v1 is a single node; high availability is achieved with two independent instances behind client-side failover (most appliances accept a secondary relay). Shared-state clustering is a roadmap item.
- OAuth 2.0 (XOAUTH2) upstream authentication. Planned after v1; the upstream model leaves room for it.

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
  RH -->|Alert webhooks| HOOK[Chat / incident tooling]
  RH -.->|Release check, optional| GH[GitHub Releases API]
```

Trust boundaries are described in [security-model.md §2](security-model.md#2-assets-actors-and-trust-boundaries).

---

## 3. Repository layout

```text
rhenium/
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                     # vet, staticcheck, tests (+race), govulncheck, archtest, shellcheck
│   │   └── release.yml                # on v* tags: linux/amd64 + linux/arm64 build, checksums.txt, GitHub Release
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.yml
│   │   └── feature_request.yml
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── dependabot.yml                 # gomod + github-actions
├── cmd/
│   └── rhenium/
│       └── main.go                    # thin entry point → internal/cli
├── internal/
│   ├── app/                           # composition root: wiring, startup order, graceful shutdown
│   ├── alert/                         # event bus, admin email bypass channel, webhooks (JSON/Slack/Teams), signing
│   ├── archtest/                      # test-only: enforces the package layering in §4
│   ├── audit/                         # append-only writer, HMAC chain, verification, journald anchoring
│   ├── auth/                          # sessions, CSRF, login throttling, TOTP, recovery codes, API tokens, RBAC, setup token
│   ├── cli/                           # subcommands: serve, version, keygen, migrate, admin, audit, backup, healthcheck
│   ├── config/                        # rhenium.yaml loading/validation, runtime settings snapshot (atomic swap)
│   ├── delivery/                      # router, upstream connection pools, response classification, health probes
│   ├── dkim/                          # key generation, signing (RSA-2048, Ed25519), DNS TXT rendering
│   ├── housekeeping/                  # retention pruning, spool GC, session expiry, stats rollups
│   ├── mailfmt/                       # RFC 5321/5322 address, domain and header utilities
│   ├── netx/                          # CIDR sets, IP normalization, SSRF guard for outbound HTTP
│   ├── passwd/                        # Argon2id (PHC), bounded-concurrency verifier, verified-credential cache
│   ├── policy/                        # client resolution, TLS policy, sender/recipient authorization, limits
│   ├── protect/                       # sliding-window rate limiter, duplicate-storm detector, circuit breaker
│   ├── queue/                         # message state machine, scheduler, leases, backoff, TTL, DLQ, quarantine
│   ├── rewrite/                       # envelope/header rewriting, Message-ID/Date repair, trace header
│   ├── smtpd/                         # listeners (STARTTLS/implicit TLS), sessions, ingress pipeline
│   ├── spool/                         # crash-safe on-disk message files (write-fsync-rename), orphan recovery
│   ├── store/                         # SQLite open/pragmas, migration runner, repositories
│   │   └── migrations/
│   │       └── 0001_initial.sql
│   ├── telemetry/                     # slog setup, delivery-log writer, stats aggregator, Prometheus exposition
│   ├── tlsmgr/                        # certificates (file, upload, ACME, self-signed), hot reload, TLS profiles
│   ├── updatecheck/                   # GitHub Releases poller, semantic version comparison
│   ├── httpapi/                       # router, middleware (auth, CSRF, CSP, rate limit), handlers, SSE, static UI
│   ├── vault/                         # master key, HKDF subkeys, AES-256-GCM seal/open, key rotation
│   └── version/                       # build metadata injected via -ldflags
├── web/                               # embedded UI (package web, go:embed)
│   ├── embed.go
│   ├── index.html
│   ├── assets/
│   │   ├── logo-mark.svg
│   │   ├── logo-dark.svg
│   │   ├── logo-light.svg
│   │   └── icons.svg                  # first-party icon sprite
│   ├── css/
│   │   ├── tokens.css                 # design tokens (dark default, light override)
│   │   ├── base.css
│   │   ├── components.css
│   │   └── views.css
│   ├── fonts/                         # Fira Sans + Fira Mono (woff2, OFL 1.1) and OFL.txt
│   ├── js/
│   │   ├── main.js                    # bootstrap, router, session, theme
│   │   ├── api.js                     # fetch wrapper: CSRF header, problem+json errors, SSE
│   │   ├── trusted-types.js           # the single Trusted Types policy
│   │   ├── charts.js                  # first-party SVG time-series and sparkline renderer
│   │   ├── components/                # shared UI components (table, status pill, dialog, toast…)
│   │   └── views/                     # one module per navigation section
│   └── vendor/                        # preact + htm ESM builds, pinned, with VENDOR.md (version, source, SHA-256)
├── deploy/
│   ├── systemd/rhenium.service
│   ├── config/rhenium.example.yaml
│   ├── firewalld/rhenium.xml          # firewalld service definition
│   ├── ufw/rhenium                    # ufw application profile
│   └── apparmor/usr.local.bin.rhenium # optional profile (ships in complain mode)
├── scripts/
│   ├── install.sh
│   └── update.sh
├── docs/
│   ├── assets/banner-github.svg
│   ├── architecture.md
│   ├── security-model.md
│   ├── api.md
│   ├── design-system.md
│   ├── configuration.md               # Phase 2: full rhenium.yaml reference
│   └── operations/                    # Phase 4: install, upgrade, backup/restore, firewall, SELinux/AppArmor, monitoring
├── test/
│   ├── integration/                   # end-to-end: real listeners, fake upstream, queue crash recovery
│   └── testdata/                      # certificates, sample appliance messages, DKIM vectors
├── .editorconfig
├── .gitignore
├── .golangci.yml
├── go.mod
├── go.sum
├── Makefile                           # build, test, lint, release-local, checksums
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE                            # Apache-2.0
├── README.md
└── SECURITY.md
```

---

## 4. Go package boundaries

### 4.1 Layering

Imports point **downward only**. A package may import any package in a lower layer and none in its own or a higher layer, except where a same-layer edge is listed explicitly. `internal/archtest` parses `go list -deps -json` in CI and fails the build on any violation, so the boundaries cannot erode silently.

```mermaid
flowchart TB
  L5["L5 · entry: cmd/rhenium · cli · app"]
  L4["L4 · interface: httpapi"]
  L3["L3 · engines: smtpd · queue · delivery · alert · auth · updatecheck · housekeeping"]
  L2["L2 · domain: policy · rewrite · protect · dkim · spool · audit · tlsmgr"]
  L1["L1 · infrastructure: config · store · telemetry"]
  L0["L0 · foundation: version · netx · mailfmt · passwd · vault"]
  L5 --> L4 --> L3 --> L2 --> L1 --> L0
```

| Package | Layer | Responsibility | Notable allowed imports |
|---|---|---|---|
| `version` | L0 | Version, commit, build date (ldflags). | stdlib |
| `netx` | L0 | CIDR sets (prefix trie), IP canonicalization, outbound-HTTP SSRF guard (deny loopback, link-local, metadata ranges unless allowlisted). | stdlib |
| `mailfmt` | L0 | Address parsing (RFC 5321 path, RFC 5322 mailbox), IDNA/SMTPUTF8 handling, domain validity (`.local`, single-label, IP literal detection), header folding. | stdlib, `golang.org/x/net/idna` |
| `passwd` | L0 | Argon2id hash/verify in PHC format, rehash detection, concurrency-bounded verifier, short-lived verified-credential cache. | `x/crypto/argon2` |
| `vault` | L0 | Master key load and permission check, HKDF-SHA256 subkeys, AES-256-GCM seal/open with AAD, key rotation. | stdlib |
| `config` | L1 | Parse and validate `rhenium.yaml`; build the immutable runtime snapshot from YAML + DB settings; atomic snapshot swap on change. | `go.yaml.in/yaml/v3`, `netx` |
| `store` | L1 | Connection pool (1 writer, N readers), pragmas, embedded migrations, repositories per aggregate. Stores ciphertext, never decrypts. | `modernc.org/sqlite` |
| `telemetry` | L1 | `log/slog` JSON handler (stdout → journald, optional rotating file), delivery-log batch writer, per-minute stats aggregator, Prometheus text exposition. | `store` |
| `policy` | L2 | Resolve a session to a relay client (network, credentials, both); TLS policy; sender and recipient authorization; size/recipient limits. Pure decisions, no I/O beyond injected lookups. | `config`, `netx`, `mailfmt` |
| `rewrite` | L2 | Envelope sender rewriting; `From`/`Sender`/`Reply-To` rewriting; `Message-ID`/`Date` repair; `Received` and trace header; loop detection. Streaming, bounded header buffer. | `mailfmt` |
| `protect` | L2 | Sliding-window counters (minute/hour/day), duplicate fingerprints, circuit-breaker state machine and persistence. | `store`, `config` |
| `dkim` | L2 | Key generation, signing (relaxed/relaxed, oversigned `From`), DNS TXT record rendering and DNS verification. | `emersion/go-msgauth`, `vault` |
| `spool` | L2 | Message files: `tmp/` write → fsync → rename into `msg/<shard>/` → fsync dir; read, delete; orphan detection. | stdlib |
| `audit` | L2 | Append entries with HMAC chain; verify chain; hourly chain-head anchor to journald. | `store`, `vault` |
| `tlsmgr` | L2 | Certificate sources (file, UI upload, ACME via `autocert` with vault-backed cache, generated self-signed); hot reload; TLS 1.2+ profiles. | `x/crypto/acme/autocert`, `store`, `vault` |
| `queue` | L3 | Enqueue transactionally with the spool, scheduler, leases, backoff with jitter, TTL, DLQ, quarantine/release, retry/purge. | `store`, `spool`, `telemetry` |
| `delivery` | L3 | Route resolution, recipient grouping, per-upstream connection pools and throttles, DKIM at send time, reply classification, failover, upstream health. | `queue`, `dkim`, `tlsmgr`, `emersion/go-smtp` |
| `smtpd` | L3 | Listeners on 25/465/587, `go-smtp` backend, session state, ingress pipeline (policy → protect → rewrite → spool/queue). | `policy`, `protect`, `rewrite`, `queue`, `spool`, `tlsmgr`, `passwd` |
| `alert` | L3 | Typed events, per-channel rate limiting and coalescing, webhook delivery with HMAC signatures, email channel that enqueues *system* messages on a dedicated lane. | `queue`, `store`, `vault`, `netx` |
| `auth` | L3 | Login flow, sessions, CSRF tokens, TOTP (RFC 6238), recovery codes, API tokens, roles, step-up re-authentication, setup token. | `passwd`, `vault`, `store`, `audit` |
| `updatecheck` | L3 | Periodic release check with ETag, semantic version comparison, status persistence. | `x/mod/semver`, `store`, `netx` |
| `housekeeping` | L3 | Scheduled maintenance: retention pruning in bounded batches, spool GC, expired sessions, stats rollups, WAL checkpoints. | `store`, `spool`, `queue` |
| `httpapi` | L4 | HTTP server, security headers, authentication middleware, JSON handlers, SSE stream, static UI with fingerprinted asset paths. | all L0–L3, `web` |
| `app` | L5 | Constructs everything in dependency order and owns process lifecycle. | all |
| `cli` | L5 | Command-line interface. | `app` and lower |

Same-layer edges allowed: `delivery → queue` (delivery consumes the queue API) and `alert → queue` (system messages). No other same-layer imports.

### 4.2 Third-party dependency budget

Every dependency must be pure Go, permissively licensed, and justified against the standard library.

| Module | Used for | License | Why not stdlib / in-house |
|---|---|---|---|
| `modernc.org/sqlite` | SQLite without cgo | BSD-3-Clause | Mandated by the static-binary requirement. |
| `github.com/emersion/go-smtp` | SMTP server and client protocol engine | MIT | Mature ESMTP implementation (STARTTLS, AUTH via `AuthSession`, PIPELINING, SIZE, enhanced status codes). Reimplementing the protocol state machine adds risk, not value. |
| `github.com/emersion/go-sasl` | SASL PLAIN / LOGIN | MIT | Required by go-smtp. |
| `github.com/emersion/go-msgauth` | DKIM signing (RSA, Ed25519) | MIT | Canonicalization is subtle; a widely used implementation with test vectors is safer. |
| `golang.org/x/crypto` | `argon2`, `acme`, `acme/autocert` | BSD-3-Clause | Argon2id and ACME are not in the standard library. |
| `golang.org/x/mod` | `semver` | BSD-3-Clause | Correct pre-release ordering for update checks. |
| `golang.org/x/net` | `idna` | BSD-3-Clause | Internationalized domain names in addresses and routes. |
| `go.yaml.in/yaml/v3` | `rhenium.yaml` | MIT / Apache-2.0 | The YAML organization's maintained continuation of the archived `gopkg.in/yaml.v3`. |
| `rsc.io/qr` | TOTP enrollment QR code (rendered as SVG) | BSD-3-Clause | Small, dependency-free encoder. |

Deliberately **not** used: Prometheus `client_golang` (the text exposition format is written in-house in ~300 lines and avoids a large transitive tree), web frameworks (stdlib `net/http` routing with method and path patterns is sufficient), ORMs, and logging libraries (`log/slog`).

**Toolchain:** `go.mod` declares `go 1.26`; CI and releases build with the latest Go 1.27.x patch release. Builds use `CGO_ENABLED=0 -trimpath -buildvcs=true -ldflags "-s -w -X …/version.*"` for reproducible output.

---

## 5. Runtime model

### 5.1 Command-line interface

| Command | Purpose |
|---|---|
| `rhenium serve [--config PATH]` | Run the gateway (systemd `ExecStart`). |
| `rhenium version [--json]` | Print version, commit, build date, Go version (used by `update.sh`). |
| `rhenium config validate [--config PATH]` | Validate configuration and file permissions without starting. |
| `rhenium keygen --out PATH` | Generate a 256-bit master key (`0600`); refuses to overwrite an existing file. |
| `rhenium migrate [--dry-run]` | Apply pending migrations (also done automatically by `serve`). |
| `rhenium admin setup-token` | Issue a new single-use onboarding token while no administrator exists. |
| `rhenium admin reset-password USER` · `reset-mfa USER` · `unlock USER` | Break-glass account recovery from the host shell. Each action is audited. |
| `rhenium audit verify` | Verify the audit HMAC chain end to end. |
| `rhenium backup --out DIR` | Online, consistent database snapshot (`VACUUM INTO`) plus config; master key copied only with `--include-key`. |
| `rhenium healthcheck [--url URL]` | Probe `/healthz`; exit code for scripts. |
| `rhenium key rotate` | Re-seal every secret under a new master key (service stopped). |

### 5.2 Startup sequence (fail closed)

1. Load and validate `rhenium.yaml`. Unknown keys are errors.
2. Check ownership and modes of `/etc/rhenium/master.key` (`0600` or `0400`, owned by the service user) and of the data directory (`0750`). Refuse to start if either is too permissive.
3. Load the master key; derive subkeys (HKDF-SHA256 with distinct `info` labels).
4. Open SQLite; apply pragmas; run pending migrations inside a transaction.
5. Open the `vault.canary` secret. A wrong master key stops startup with an explicit error instead of producing unreadable secrets later.
6. Load TLS material. If no certificate is configured for the Web UI, generate a self-signed ECDSA P-256 certificate, store it, and log its SHA-256 fingerprint.
7. Recover the queue: release expired leases, re-index spool files, quarantine orphans (see §10.4).
8. Rebuild protection counters from `stats_minute` / `stats_hour` so a restart cannot reset a daily rate limit.
9. Start the HTTPS listener, then the SMTP listeners, then the delivery workers.
10. Mark `/healthz` ready.

### 5.3 Concurrency

| Component | Goroutines | Notes |
|---|---|---|
| SMTP listeners | 1 per listener + 1 per session | Global and per-IP connection caps; deadlines on every read. |
| Argon2id verifier | bounded semaphore (default 4) | Prevents memory exhaustion by AUTH floods; successful verifications are cached for 10 minutes as an HMAC of the presented secret. |
| Queue scheduler | 1 | Polls `ix_messages_due` and the system-lane index; hands work to upstream pools. |
| Delivery workers | per upstream, `max_connections` each | Connection reuse with `RSET`; per-upstream throttles. |
| Telemetry aggregator | 1 | Batches delivery-log inserts (≤ 250 ms or 500 rows) and flushes per-minute counters. |
| Housekeeping | 1 | Cron-style tasks; deletes in batches of 5 000 rows to keep write locks short. |
| Alert dispatcher | 1 | Serialized per channel; exponential backoff; signs payloads. |
| Update checker | 1 | Disabled entirely when `update_check.enabled: false`. |

The database uses one writer connection (`SetMaxOpenConns(1)` on the write pool, `BEGIN IMMEDIATE`) and a separate read pool, which avoids `SQLITE_BUSY` lock upgrades under WAL.

### 5.4 Shutdown and reload

- `SIGTERM`: listeners stop accepting; new connection attempts get `421 4.3.2 Service shutting down`; open sessions get up to 30 s to finish `DATA`; workers finish or release their leases; counters flush; WAL checkpoint; exit.
- `SIGHUP`: reload certificates and the reloadable subset of `rhenium.yaml` (logging level, retention, update check). Listener addresses require a restart.
- Policy changes made in the UI apply immediately: the API writes to SQLite, then publishes a new immutable policy snapshot via `atomic.Pointer`. Sessions already past `MAIL FROM` finish under the snapshot they started with.

---

## 6. Configuration model

Two sources with a strict split:

| Source | Owner | Contains | Changed by |
|---|---|---|---|
| `/etc/rhenium/rhenium.yaml` | root (`0640 root:rhenium`) | Bootstrap and security-boundary settings: listener addresses, file paths, TLS files, ACME, permitted networks, plaintext capability, logging, update check. | Configuration management or an administrator with shell access; service restart or `SIGHUP`. |
| SQLite (`settings` table and policy tables) | service | Operational policy: relay clients, upstreams, routes, DKIM, protection defaults, retention, alert channels. | Web UI / REST API; every change audited. |

The service cannot write to `/etc` (`ProtectSystem=strict`), so nothing done in the Web UI can widen a boundary that root has set in the file. Example:

```yaml
# /etc/rhenium/rhenium.yaml
instance:
  name: relay-01                                  # shown in the UI header and in alerts
  hostname: relay-01.corp.example.com             # EHLO name and Received header

paths:
  data_dir: /var/lib/rhenium
  log_dir: /var/log/rhenium
  master_key: /etc/rhenium/master.key

smtp:
  listeners:
    - { name: submission, address: "0.0.0.0:587", tls: starttls }
    - { name: smtps,      address: "0.0.0.0:465", tls: implicit }
    - { name: relay,      address: "10.0.0.10:25", tls: starttls }   # internal interface only
  permitted_networks:                             # connections from elsewhere are dropped at accept
    - 10.0.0.0/8
    - 172.16.0.0/12
    - 192.168.0.0/16
    - fc00::/7
  allow_plaintext_exceptions: false               # must be true before any client can use plaintext
  max_connections: 512
  max_connections_per_ip: 32
  certificate: managed                            # 'managed' (UI upload / ACME) or 'file'
  # cert_file: /etc/rhenium/tls/relay.crt
  # key_file:  /etc/rhenium/tls/relay.key

http:
  address: "0.0.0.0:8443"
  certificate: managed
  trusted_proxies: []                             # CIDRs allowed to set X-Forwarded-For

acme:
  enabled: false
  directory_url: https://acme-v02.api.letsencrypt.org/directory   # or an internal ACME CA
  email: pki@example.com
  domains: [relay-01.corp.example.com]
  challenge: http-01                              # http-01 (binds :80) or tls-alpn-01 (UI on :443)

logging:
  level: info
  file: { enabled: true, max_size_mb: 100, max_files: 5 }

update_check:
  enabled: true                                   # false for air-gapped networks
  interval: 24h
  repository: <GITHUB_OWNER>/rhenium
```

Runtime settings keys (JSON values in `settings`), with defaults:

| Key | Default | Meaning |
|---|---|---|
| `queue.ttl` | `"48h"` | Time from acceptance until an undeliverable message moves to the DLQ. |
| `queue.backoff` | `{"initial":"1m","factor":2,"max":"1h","jitter":0.2}` | Retry schedule. |
| `queue.dlq_retention` | `"14d"` | How long DLQ bodies are kept for inspection. |
| `queue.saturation` | `{"depth":10000,"oldest":"30m","spool_free_pct":10}` | Thresholds for the `queue.saturation` alert and the disk guard. |
| `protection.defaults` | `{"max_message_bytes":26214400,"max_recipients":100,"per_minute":60,"per_hour":600,"per_day":5000,"dup_window":"10m","dup_threshold":5,"dup_action":"suppress","breaker_action":"quarantine","breaker_cooldown":"15m"}` | Global defaults inherited by clients. |
| `retention.delivery_log` | `"30d"` | Delivery-log pruning age. |
| `retention.sandbox` | `"7d"` | Sandbox message retention. |
| `privacy.log_subjects` | `true` | Store message subjects in logs and queue metadata. |
| `privacy.received_header` | `"minimal"` | `full` includes the client IP; `minimal` records only the instance; `none` omits Rhenium's `Received` line. |
| `security.session` | `{"idle":"30m","absolute":"12h"}` | Admin session lifetimes. |
| `security.require_mfa` | `false` | Require TOTP enrollment for all administrators. |

---

## 7. SMTP ingress pipeline

Every check happens at the earliest stage that has enough information, so unauthorized clients never reach `DATA`.

```mermaid
sequenceDiagram
  autonumber
  participant C as Internal system
  participant S as smtpd
  participant P as policy / protect
  participant Q as spool + queue
  C->>S: TCP connect
  S->>P: source IP in permitted_networks?
  P-->>S: no → close (554 5.7.1)
  S-->>C: 220 relay-01 ESMTP
  C->>S: EHLO
  S-->>C: 250 STARTTLS, SIZE, 8BITMIME, ENHANCEDSTATUSCODES, PIPELINING (+AUTH only once TLS is up or a plaintext exception applies)
  C->>S: STARTTLS (TLS 1.2+)
  C->>S: AUTH PLAIN …
  S->>P: verify Argon2id (bounded), bind client, check source CIDR if auth_mode = both
  C->>S: MAIL FROM:<root@node01.local> SIZE=…
  S->>P: client resolved? enabled? breaker? rate window? size? rewrite → sender allowed?
  C->>S: RCPT TO:<ops@example.com>
  S->>P: recipient policy, max recipients, route exists
  C->>S: DATA
  S->>Q: stream to spool (size cap, bare CR/LF reject, header limits, loop check, duplicate fingerprint, header rewrite)
  Q-->>S: fsync + rename + commit
  S-->>C: 250 2.0.0 Ok: queued as 01JF…
```

| Stage | Checks | Failure reply |
|---|---|---|
| Connect | Source IP within `smtp.permitted_networks`; global and per-IP connection caps; disk guard. | Drop / `421 4.7.0 Too many connections` / `421 4.3.1 Insufficient system storage` |
| `EHLO` | Syntax. Extensions advertised depend on TLS state; `AUTH` is not advertised on a plaintext session unless the source IP belongs to a client with a plaintext exception. | `501 5.5.4` |
| `STARTTLS` | TLS 1.2 minimum; TLS 1.2 limited to ECDHE with AES-GCM or ChaCha20-Poly1305; TLS 1.3 suites per Go defaults. | Handshake failure |
| `AUTH` | `PLAIN` and `LOGIN` only, only over TLS (or a plaintext exception). Failures counted per IP and per username with progressive delay; lockout after repeated failures. | `538 5.7.11 Encryption required` · `535 5.7.8 Authentication credentials invalid` · `454 4.7.0 Temporary authentication failure` |
| `MAIL FROM` | Session resolved to an enabled client (see §7.1); TLS policy satisfied; circuit breaker not open with `reject`/`defer`; rate windows not exhausted; `SIZE` ≤ limit; effective sender (after rewriting) matches the client's allowed senders. | `530 5.7.0 Authentication required` · `550 5.7.1 Sender not permitted for this client` · `451 4.7.1 Rate limit exceeded, retry later` · `552 5.3.4 Message size exceeds limit` |
| `RCPT TO` | Address syntax; client recipient restrictions; `max_recipients`; a route resolves for the recipient domain. | `550 5.7.1 Recipient not permitted` · `452 4.5.3 Too many recipients` · `550 5.4.4 No route to destination` |
| `DATA` | Streamed to `spool/tmp` with a hard size cap; bare CR or bare LF rejects the message (SMTP smuggling defense, RFC 5321 §2.3.8); header block ≤ 64 KiB; > 30 `Received` lines or our own trace header ⇒ loop; duplicate fingerprint evaluated after headers; header rewriting applied while streaming. | `552 5.3.4` · `554 5.6.0 Message contains bare CR or LF` · `554 5.4.6 Routing loop detected` · per `dup_action` |
| Commit | `fsync(file)` → `rename` → `fsync(dir)` → `INSERT` message + recipients + delivery-log row in one transaction → reply. | `451 4.3.0 Queue write failed` (spool file removed) |

Sandbox clients run the identical pipeline; the commit stores the message in state `sandboxed`, which the scheduler never picks up. The Web UI shows its headers and body for inspection until `retention.sandbox` expires.

The bare CR/LF check must see raw bytes before dot-decoding. Phase 2 verifies the pinned `go-smtp` version's DATA reader against this requirement; if it normalizes line endings first, `smtpd` installs its own validating reader.

### 7.1 Client resolution

```text
candidates := clients whose networks contain the source IP (longest prefix wins)
if AUTH succeeded as client X:
    if X.auth_mode == "both" and source IP not in X.networks → reject (535)
    session.client = X
else:
    pick the single candidate with auth_mode == "network"; if none → 530 at MAIL FROM
    (two network-mode clients on the same most-specific prefix is a configuration error,
     rejected by the API when the second one is saved)
```

### 7.2 Plaintext exceptions

A plaintext session is accepted only when **all** of the following are true: `smtp.allow_plaintext_exceptions: true` in the root-owned config file; the client's `tls_policy` is `plaintext_allowed`; the source IP is inside one of that client's networks. Every plaintext session emits a `plaintext_session` protection event and increments `rhenium_smtp_plaintext_sessions_total{client}`. The UI marks such clients with a persistent warning banner.

---

## 8. Sender and header rewriting

Appliances frequently emit senders such as `root@node01.local`, `admin@localhost` or `<>`, which fail SPF/DMARC upstream. Each client profile can rewrite them:

| Mode | Envelope (`MAIL FROM`) | Header (`From:`) |
|---|---|---|
| `off` | Unchanged; must match allowed senders. | Unchanged. |
| `invalid_only` | Rewritten when the domain is not a valid public FQDN (single label, `.local`, `.localdomain`, `.lan`, `.internal`, IP literal) or is not covered by the client's allowed senders. | Same rule applied to the `From:` address. |
| `always` | Always replaced by `rewrite_envelope_from`. | Always replaced by `rewrite_header_from`. |

Rules:

- When `From:` is rewritten, the display name becomes `rewrite_display_name` (for example `Storage Array (DC1)`) and, if `preserve_reply_to` is set and no `Reply-To:` exists, the original address is kept in `Reply-To:` only when it is a valid routable address. Internal hostnames are never copied into outbound headers.
- `Sender:` headers that contradict the rewritten `From:` are removed.
- A missing or invalid `Message-ID` (no `@`, local-only domain) is regenerated as `<ULID@instance-hostname>`; a missing `Date` is added.
- Rhenium prepends one `Received:` header according to `privacy.received_header` and adds `X-Rhenium-Trace: <instance_id>` for loop detection. The trace header carries no hostnames or IPs.
- Rewriting operates on the header block only. Bodies are never modified, so DKIM signatures applied later cover exactly what was accepted.
- Configured rewrite values are validated when saved (single address, no CR/LF, domain covered by an active DKIM key or flagged in the UI if not).

---

## 9. Protection engine

### 9.1 Rate limiting

Sliding-window counters per client and per window (minute, hour, day), evaluated at `MAIL FROM`:

```text
estimate = count(current fixed window) + count(previous window) × (1 − elapsed_fraction(current window))
allow if estimate < limit
```

This uses two counters per window, is accurate to within a few percent of a true sliding log, and costs O(1) memory per client. Counters live in memory and are reconstructed at startup from `stats_minute` (minute and hour windows) and `stats_hour` (day window). Exceeding a limit returns `451 4.7.1`, which well-behaved clients retry later; sustained violation is a circuit-breaker trigger.

Upstreams can carry their own `rate_per_minute` / `rate_per_hour` to honour provider throttles; the delivery engine applies these as token buckets and simply defers when exhausted.

### 9.2 Duplicate-storm suppression

A failing appliance often sends the same alert in a tight loop. For each accepted message:

```text
subject_norm = lowercase(subject)
               → replace runs of digits with "#"
               → replace hex/UUID-like tokens with "~"
               → collapse whitespace
fingerprint  = SHA-256(client_id ‖ subject_norm ‖ sorted(lowercase(recipients)))
```

Fingerprints are counted in a sliding window (`dup_window`, default 10 min). When a fingerprint exceeds `dup_threshold` (default 5), further copies trigger the client's `dup_action`:

| Action | SMTP reply | Effect |
|---|---|---|
| `suppress` (default) | `250 2.0.0 Ok: suppressed duplicate` | Body discarded, `suppressed` delivery-log event, counter incremented. The appliance stops retrying. |
| `defer` | `451 4.7.1 Duplicate message rate exceeded` | Appliance retries later. |
| `reject` | `550 5.7.1 Duplicate message rejected` | Permanent failure. |

When the window closes, one summary entry records how many copies were suppressed, so information is not lost.

### 9.3 Circuit breaker

```mermaid
stateDiagram-v2
  [*] --> Closed
  Closed --> Open: trip condition met
  Open --> HalfOpen: cooldown elapsed
  HalfOpen --> Closed: probe budget passes without new violations
  HalfOpen --> Open: violation during probe (cooldown doubles, capped at 6 h)
  Open --> Closed: administrator reset
  Closed --> Open: administrator quarantine
```

Trip conditions (any, per client, evaluated over the last 5 minutes): rate-limit rejections ≥ 3× the per-minute limit; a duplicate storm suppressing ≥ 50 messages; upstream permanent rejections for this client's mail ≥ 20 % of ≥ 20 attempts (a strong signal that the client is damaging reputation).

While **open**, the client's `breaker_action` applies at `MAIL FROM`:

| Action | Behaviour |
|---|---|
| `quarantine` (default) | Accept and hold messages in state `quarantined`. An administrator can release (re-queue) or purge them. Nothing reaches the upstream. |
| `defer` | `451 4.7.0 Temporarily throttled` |
| `reject` | `554 5.7.0 Client suspended by policy` |

In **half-open**, the client may send up to 10 messages per minute under normal rules. Each transition writes a `protection_events` row and updates `circuit_breakers`; opening emits exactly one `circuit_breaker.opened` alert per trip, subject to each channel's `min_interval_seconds`.

### 9.4 Global safeguards

- **Disk guard:** if free space on the spool filesystem falls below `queue.saturation.spool_free_pct`, new connections receive `421 4.3.1` until space recovers.
- **Queue saturation:** depth or oldest-message age above thresholds emits `queue.saturation` (and `queue.recovered` on return).
- **Alert isolation:** system messages are never subject to client rate limits or breakers and have their own scheduler lane. They are capped at 20 per hour in total so that the alerting path cannot itself become a flood source.

---

## 10. Queue and delivery engine

### 10.1 Spool layout

```text
/var/lib/rhenium/queue/
├── tmp/                    # in-flight DATA streams; anything here at startup is deleted
└── msg/
    └── 7f/                 # shard = first byte of SHA-256(message id), hex
        └── 01JF3W2Q8Z4B6N0C9D5E7F1G2H.eml
```

Files are `0600`, directories `0700`, owned by `rhenium`. The SQLite `messages` row stores the relative path and the body's SHA-256, verified before every delivery attempt. A mismatch moves the message to the DLQ with reason `spool integrity`.

### 10.2 State machine

```mermaid
stateDiagram-v2
  [*] --> queued: accepted
  [*] --> sandboxed: sandbox client
  [*] --> quarantined: breaker open (quarantine)
  queued --> delivering: lease acquired
  deferred --> delivering: next_attempt_at reached
  delivering --> delivered: all recipients 2xx
  delivering --> deferred: any 4xx / connection error, TTL not reached
  delivering --> failed: all remaining recipients 5xx
  delivering --> dlq: TTL exceeded or spool integrity error
  deferred --> dlq: TTL exceeded
  quarantined --> queued: administrator release
  dlq --> queued: administrator retry
  failed --> queued: administrator retry
  quarantined --> [*]: purge
  dlq --> [*]: purge / retention
  delivered --> [*]: spool deleted
  sandboxed --> [*]: retention
```

Invariants enforced by `CHECK` constraints in the schema: `next_attempt_at` is set exactly when the state is `queued` or `deferred`; a lease owner and expiry exist exactly when the state is `delivering`.

### 10.3 Retry schedule

`delay(n) = min(initial × factorⁿ⁻¹, max) × (1 ± jitter)`. With defaults (1 min, ×2, cap 1 h, ±20 %) the attempts land at roughly 1, 2, 4, 8, 16, 32, 60, 60 … minutes until `queue.ttl` (48 h) expires, after which the message moves to the DLQ and a delivery-log `expired` event is written. Per-recipient results are tracked, so a retry only targets recipients that are still pending.

### 10.4 Leases and crash recovery

A worker claims a message with one `UPDATE … SET state='delivering', lease_owner=?, lease_until=now+5m WHERE id=? AND state IN ('queued','deferred')` and renews the lease while the SMTP transaction runs. On startup and every minute, expired leases revert to `deferred` with `next_attempt_at = now`. At startup the spool is reconciled with the index:

| Found | Action |
|---|---|
| File in `tmp/` | Delete: the client never received `250`. |
| Row without a file | Move to DLQ with reason `spool missing`, alert. |
| File without a row | Move to `quarantine/orphans/` and log; never delivered automatically. |

Delivery is at-least-once: a crash after the upstream's `250` but before the commit can cause one duplicate. That is the accepted trade-off of every store-and-forward MTA.

### 10.5 Routing and failover

1. Resolve the route per recipient: client-pinned route → enabled matching routes by ascending `priority` (`recipient_domain`, then `sender_domain`, then `client`; `*.example.com` matches subdomains) → default route.
2. Group recipients by route and send one transaction per group.
3. Try the route's targets in `position` order, skipping upstreams whose health is `down`.
4. Connection errors, timeouts, TLS failures and `4xx` replies fail over to the next target in the same attempt. `5xx` is permanent for that recipient unless the route sets `failover_on_permanent`.
5. If every target fails transiently, the message is `deferred`.

Upstream connections enforce TLS 1.2+, verify certificates against the system roots plus the upstream's optional private CA bundle, honour an optional SPKI pin, and never send `AUTH` over an unencrypted connection (also enforced by a schema `CHECK`).

**Upstream health:** passive (consecutive failures from real deliveries) plus an active probe every 60 s while degraded or down (connect, `EHLO`, `STARTTLS`, `NOOP`, `QUIT`; never `MAIL`). Three consecutive failures mark an upstream `down` and emit `upstream.down`; the first success emits `upstream.recovered`.

---

## 11. DKIM

- **Generation:** RSA-2048 or Ed25519 key pairs generated in-process; the private key is sealed into `secrets` immediately and never leaves the vault in clear. The public key is stored for DNS rendering.
- **Selection at send time:** active keys whose `domain` equals the `From:` domain, or its closest parent. If both an RSA and an Ed25519 key are active, the message is dual-signed (RFC 8463 recommends this because some verifiers do not support Ed25519 yet).
- **Signature parameters:** `c=relaxed/relaxed`, `a=rsa-sha256` or `a=ed25519-sha256`, signed headers `from:from:reply-to:subject:date:message-id:to:cc:mime-version:content-type:content-transfer-encoding` (the repeated `from` oversigns against header injection), `t=` timestamp, no `l=` body length tag.
- **DNS record:** rendered in the UI as a copy-ready zone line, with RSA values split into 255-byte strings:
  `rh2026a._domainkey.example.com. IN TXT ( "v=DKIM1; k=rsa; " "p=MIIBIjANBgkq…" )`
  A **Verify DNS** action queries TXT records and sets `dns_verified_at` when they match.
- **Rotation:** generate a new key as `staged` with a new selector → publish DNS → verify → activate (old key keeps signing until then) → retire the old key after 7 days. Each step is audited.

---

## 12. Observability

- **Logs:** `log/slog` JSON to stdout (captured by journald) and, optionally, to `/var/log/rhenium/rhenium.log` with built-in size rotation. Every SMTP-derived field is sanitized of control characters before logging. Session and message IDs appear on every related line for correlation.
- **Delivery log:** one row per event (`accepted`, `rejected`, `delivered`, `deferred`, `failed`, `expired`, `sandboxed`, `quarantined`, `released`, `suppressed`, `purged`), searchable through a trigram FTS5 index over sender, recipient, subject, message ID and response. Pruned daily to `retention.delivery_log`.
- **Metrics:** Prometheus text format at `/metrics` (bearer token with `metrics:read`). Catalogue in [api.md §9](api.md#9-prometheus-metrics).
- **Health:** `/livez` reports that the process is responsive; `/healthz` reports readiness (database writable, spool writable, listeners bound, migrations current). `update.sh` uses `/healthz`.
- **Dashboard:** throughput, queue depth, error rate and active circuit breakers, fed by `stats_minute` / `queue_samples` and live Server-Sent Events.
- **Alerts:** events `circuit_breaker.opened`, `circuit_breaker.closed`, `upstream.down`, `upstream.recovered`, `queue.saturation`, `queue.recovered`, `message.dead_lettered` (coalesced), `tls.certificate_expiring` (21 and 7 days), `security.admin_lockout`, `update.available`. Payload formats in [api.md §8](api.md#8-alert-webhooks).

---

## 13. Update awareness

`updatecheck` calls `GET https://api.github.com/repos/<owner>/rhenium/releases/latest` at `update_check.interval` (default 24 h, minimum 1 h), with a conditional `If-None-Match` ETag request, a 10 s timeout and the standard `HTTPS_PROXY` environment honoured. Draft and pre-release tags are ignored unless `update_check.include_prereleases` is set. The result is stored in `update_status`; the UI shows a quiet indicator in the top bar and a release-notes link under **System & Updates**. Release notes are displayed as plain text, never rendered as HTML. Nothing else is transmitted; no telemetry exists. With `enabled: false` no outbound request is ever made.

---

## 14. Frontend architecture

### 14.1 Recommendation: no-build ES modules with Preact + htm

| Option | Build toolchain | CSP compatibility | Fit |
|---|---|---|---|
| **Preact + htm, native ES modules (recommended)** | None. `go build` alone produces the full product. | Clean: no `eval`, no inline script or style; works with Trusted Types. | Component model and efficient DOM updates for live tables and charts; ~5 KB of vendored, pinned code. |
| Server-rendered templates + htmx | None | Needs care (`hx-on` handlers, eval-based features must be disabled). | Two rendering paths (HTML fragments and the JSON API) to keep consistent. |
| React or Vue SPA with Vite | Node.js + npm in CI | Fine once built. | Adds a second toolchain and a large npm supply chain to a security product. |
| Vanilla Web Components | None | Clean | No reconciliation; long-term maintenance cost for data-heavy views. |

**Why:** the REST API is the single interface (the UI dogfoods exactly what automation uses), contributors need only Go and a browser, and the vendored JavaScript is small enough to review line by line. `web/vendor/VENDOR.md` records each file's upstream version, URL and SHA-256; CI recomputes the hashes.

### 14.2 Structure and conventions

- `index.html` loads one module (`/assets/<build-id>/js/main.js`). At startup the server hashes the embedded file system into a `build-id` and serves assets under that prefix with `Cache-Control: public, max-age=31536000, immutable`. `index.html` itself is `no-store`. Upgrades therefore never serve stale assets, without a bundler.
- Views are lazy-loaded with dynamic `import()` per navigation section.
- All DOM writes go through Preact; the only `innerHTML` sink is wrapped by a single Trusted Types policy that refuses anything not produced by the escaping template helper.
- State: a small store per view plus a session store; polling is replaced by an SSE stream (`/api/v1/stream`) for dashboard ticks, breaker transitions and update notices, with exponential-backoff reconnect.
- Charts are first-party SVG (time series, stacked area for queue states, sparklines), about 400 lines, honouring `prefers-reduced-motion` and exposing an accessible data table alternative.
- Theme: `data-theme="dark|light"` on `<html>`, stored per user in `localStorage` (wrapped in `try/catch`) and mirrored to the user's server-side preference so it follows them across browsers.

### 14.3 Navigation

`Dashboard` · `Delivery Logs` · `Mail Queue` · `Relay Clients` · `Upstream & Routing` · `Protection Rules` · `Security & Audit` · `System & Updates`. Page anatomy and visual language are defined in [design-system.md](design-system.md).

---

## 15. Filesystem layout and permissions

| Path | Owner : group | Mode | Contents |
|---|---|---|---|
| `/usr/local/bin/rhenium` | `root:root` | `0755` | Binary |
| `/etc/rhenium/` | `root:rhenium` | `0750` | Configuration directory |
| `/etc/rhenium/rhenium.yaml` | `root:rhenium` | `0640` | Bootstrap configuration |
| `/etc/rhenium/master.key` | `rhenium:rhenium` | `0600` | 256-bit master key (base64 with version prefix) |
| `/var/lib/rhenium/` | `rhenium:rhenium` | `0750` | State |
| `/var/lib/rhenium/rhenium.db` (+ `-wal`, `-shm`) | `rhenium:rhenium` | `0600` | SQLite database |
| `/var/lib/rhenium/queue/` | `rhenium:rhenium` | `0700` | Spool |
| `/var/lib/rhenium/backups/` | `root:root` | `0700` | Pre-update backups written by `update.sh` |
| `/var/log/rhenium/` | `rhenium:rhenium` | `0750` | Optional JSON log file |
| `/etc/systemd/system/rhenium.service` | `root:root` | `0644` | Hardened unit (Phase 4) |

---

## 16. Decisions for review

1. **Plaintext needs two keys:** a per-client flag in the UI *and* `smtp.allow_plaintext_exceptions: true` in the root-owned config file. Recommended; stricter than the brief.
2. **Duplicate storms default to `suppress`** (accept with `250`, drop, count) rather than defer, because deferring makes malfunctioning appliances retry and amplifies the storm.
3. **Circuit breaker defaults to `quarantine`** so nothing is lost while the client is isolated.
4. **Three admin roles** (`admin`, `operator`, `auditor`) instead of a single administrator account type. Permissions matrix in [api.md §2.3](api.md#23-roles).
5. **Spool encryption at rest is not in v1.** Message files are `0600` under `ProtectSystem=strict`; chunked AEAD spool encryption is a candidate for v1.1.
6. **Frontend:** Preact + htm with no build step, plus self-hosted Fira Sans / Fira Mono fonts (OFL 1.1) embedded in the binary.
7. **Message subjects are logged by default** (`privacy.log_subjects: true`) for operational usefulness; deployments with stricter privacy requirements can turn this off.
