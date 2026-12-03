<p align="center">
  <img src="docs/assets/banner-github.svg" alt="Rhenium Mail Gateway: hardened, observable outbound SMTP relay for enterprise infrastructure" width="880">
</p>

<p align="center">
  <strong>Self-hosted outbound SMTP relay for internal infrastructure.</strong><br>
  Per-system authentication and sender policy, DKIM, protection against mail storms, a crash-safe queue with failover — one static binary, secure by default.
</p>

<p align="center">
  <a href="docs/INSTALL.md">Installation</a> ·
  <a href="docs/HARDENING.md">Hardening</a> ·
  <a href="docs/API.md">API</a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

Hypervisor clusters, storage arrays, edge firewalls, monitoring engines and
ERP applications all need to send mail, and most of them do it badly: as
`root@localhost`, without TLS, with one shared password, and in a loop when
something breaks. Rhenium Mail Gateway is the single relay they submit to. It
authenticates every system, decides what it may send, repairs unusable sender
addresses, signs with DKIM, keeps a malfunctioning system from flooding your
mail provider, and delivers through one or more upstream smart hosts with
retries and failover. Every decision is visible in the web UI and the
delivery log.

It runs as a single Go binary with a hardened systemd unit on Debian, Ubuntu,
Red Hat Enterprise Linux, Rocky Linux, AlmaLinux, CentOS Stream, openSUSE Leap
and SLES — no container runtime, no database server, no interpreter.

> **Status:** 0.1 — feature-complete for its scope and covered by unit,
> integration and end-to-end tests (including install, update and rollback on
> a systemd host in CI), but not independently audited yet. Read
> [SECURITY.md](SECURITY.md) before relying on it.

```mermaid
flowchart LR
  subgraph Internal["Internal networks"]
    HV[Hypervisor Cluster]
    SA[Storage Array]
    FW[Edge Firewall]
    ME[Monitoring Engine]
    ERP[ERP Application]
  end
  subgraph RH["Rhenium Mail Gateway"]
    IN["SMTP 587 · 465<br/>TLS 1.2+, AUTH"]
    POL["Policy · rewrite<br/>rate limits · breaker"]
    Q[("Queue<br/>spool + SQLite")]
    OUT["Delivery<br/>DKIM · routing · failover"]
  end
  HV & SA & FW & ME & ERP --> IN --> POL --> Q --> OUT
  OUT -->|TLS + AUTH| P[Primary smart host]
  OUT -.->|failover| S[Secondary smart host]
  ADM[Administrators] -->|HTTPS 8443| RH
  PROM[Prometheus] -->|/metrics| RH
```

<p align="center">
  <img src="docs/assets/screenshot-dashboard-dark.png" alt="Dashboard in the dark theme: throughput, delivery problems, queue, circuit breakers and upstream health" width="880">
</p>

## Features

**Relay clients**
- One profile per internal system: SMTP credentials (Argon2id, generated and
  shown once), source networks, or both.
- **Default-deny sender policy:** each client sends only as its allowed
  addresses or domains — envelope *and* header `From:`.
- **Sender rewriting** for appliances that send as `root@node01.local`:
  envelope and `From:` rewritten to a valid address with a display name, the
  original kept as `Reply-To:` when routable. The default `Received:` header
  does not disclose client host names or addresses.
- Recipient restrictions, per-client message size and recipient limits,
  **sandbox mode** for onboarding new systems, pinned routes.

**Protection**
- Rate limits per client and minute, hour and day (sliding windows that
  survive restarts).
- **Duplicate-storm suppression:** the same alert in a loop is accepted and
  dropped after a threshold, so the appliance stops retrying.
- **Circuit breaker** per client: trips on rate-limit abuse, duplicate storms
  or upstream rejections; quarantines (or defers, or rejects) new mail until
  an administrator reviews it, with half-open probing and growing cool-downs.
- Disk guard, queue saturation alerts, mail-loop detection, SMTP smuggling
  defense (bare CR/LF rejected).

**Delivery**
- Crash-safe queue (fsync before `250`), exponential backoff with jitter, TTL,
  **dead-letter queue**, retry, release and purge in the **Queue Inspector**.
- Multiple upstreams with **routing** by recipient domain, sender domain or
  client, ordered **failover**, health checks and per-upstream connection and
  rate limits.
- **DKIM** with RSA-2048 and Ed25519 (dual signing), DNS record output and
  verification, staged rotation.
- Upstream TLS verification with private CA bundles and SPKI pinning; never
  `AUTH` without TLS.

**Visibility**
- Live dashboard: throughput, problems, queue depth, circuit breakers,
  upstream health.
- **Delivery log** with full-text search, filters and CSV/NDJSON export;
  every accept, reject, defer and delivery with its SMTP reply.
- **Send test e-mail:** runs a message through the real pipeline as a given
  client and shows policy, rewriting, DKIM, route and the upstream's answer.
- Authenticated Prometheus `/metrics`, `/healthz` and `/livez`.
- **Alerts** by e-mail (with an upstream bypass), signed JSON webhooks,
  Slack and Microsoft Teams, coalesced and rate-limited.

**Security and operations**
- TLS 1.2+ on every listener (STARTTLS on 587, SMTPS on 465, optional 25);
  plaintext only as an explicit two-key exception.
- Certificates from files, upload or **ACME** (RFC 8555), self-signed until
  then; expiry warnings.
- Secrets (upstream passwords, DKIM keys, TOTP seeds, webhook URLs, TLS keys)
  encrypted with AES-256-GCM under `/etc/rhenium/master.key`.
- Mandatory onboarding with a host-issued setup token; **TOTP** and recovery
  codes; roles (administrator, operator, auditor); step-up for sensitive
  actions; scoped API tokens; CSRF and Origin checks; strict CSP; login
  throttling.
- **Tamper-evident audit log** (HMAC hash chain with hourly anchors in the
  journal).
- Hardened systemd unit (no capabilities unless a port below 1024 is
  configured), SELinux labelling, AppArmor profile, firewalld and ufw
  integration.
- `install.sh` and `update.sh` with signed releases, backup, migration,
  health check and **automatic rollback**; update notification in the UI.
- Dark and light theme, no third-party JavaScript, no external assets.

<p align="center">
  <img src="docs/assets/screenshot-delivery-logs-dark.png" alt="Delivery log: a monitoring engine's duplicate alerts are suppressed, the circuit breaker quarantines further mail and the gateway reports opening, half-open and closing by e-mail" width="880">
</p>

## System requirements

| | |
|---|---|
| Operating system | Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL / Rocky Linux / AlmaLinux / CentOS Stream 9/10, openSUSE Leap / SLES 15 SP6+ |
| Architecture | amd64 or arm64 — physical server, VM or LXC container |
| CPU / RAM | 1 core / 512 MB minimum; 2 cores / 1 GB recommended |
| Disk | 2 GB free (5 GB recommended for the queue, delivery log and backups) |
| Software | systemd 247+, OpenSSL 3 for release verification (installed automatically) |
| Network | a DNS name for the gateway, an upstream smart host, NTP-synchronised clock |
| Ports | 587/tcp and 465/tcp SMTP (25/tcp optional), 8443/tcp web UI and API, 80/tcp only for ACME |
| Clients | current Firefox, Chrome, Edge or Safari |

`bash install.sh --check-only` checks a machine before installation.

## Quick start

With a DNS name for the gateway (here `relay-01.corp.example.com`):

```bash
curl -fLO https://raw.githubusercontent.com/ArgonHC/rhenium-mail-gateway/main/scripts/install.sh
less install.sh                                     # read it first
sudo bash install.sh --hostname relay-01.corp.example.com
```

The installer detects the distribution, downloads the latest release,
verifies its signature and checksum, creates the `rhenium` user and the master
key, installs the hardened service, starts it and prints a **setup token**.
Open `https://relay-01.corp.example.com:8443`, enter the token, create the
first administrator and enroll two-factor authentication. Then add an
upstream, a default route, a DKIM key and your first relay client.

**The complete guide — planning, certificates, upstreams, SPF/DKIM/DMARC,
relay clients, protection, monitoring, backup and restore, updates and
troubleshooting — is in [docs/INSTALL.md](docs/INSTALL.md).**

<p align="center">
  <img src="docs/assets/screenshot-clients-light.png" alt="Relay clients in the light theme with the profile of a storage array: authentication, networks, allowed senders, rewriting and effective limits" width="880">
</p>

## Documentation

| Document | Content |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | Installation and operations guide |
| [docs/HARDENING.md](docs/HARDENING.md) | Network placement, firewall, SELinux/AppArmor, systemd sandbox, TLS, access and relay policy |
| [docs/API.md](docs/API.md) | REST API, tokens, event stream, webhook signatures, Prometheus metrics and alerting rules |
| [docs/architecture.md](docs/architecture.md) | Components, SMTP pipeline, protection engine, queue and delivery, design decisions |
| [docs/security-model.md](docs/security-model.md) | Threat model and cryptographic design |
| [docs/design-system.md](docs/design-system.md) | Visual identity, colour tokens, typography and components |
| [docs/RELEASING.md](docs/RELEASING.md) | Publishing releases |
| [SECURITY.md](SECURITY.md) | Reporting vulnerabilities, verifying releases |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup and guidelines |

## Building from source

```bash
git clone https://github.com/ArgonHC/rhenium-mail-gateway.git && cd rhenium-mail-gateway
make check     # gofmt, vet, tests (Go 1.26+)
make build     # ./rhenium, static (CGO_ENABLED=0), runs on every supported distribution
make release   # dist/rhenium-<version>-linux-{amd64,arm64}.tar.gz + SHA256SUMS
```

Rhenium has **one third-party Go module**, `modernc.org/sqlite` (a cgo-free
SQLite). The SMTP server and client, DKIM, the YAML parser, the ACME client
and the Prometheus exposition are implemented in this repository; Argon2id
comes from a vendored copy of `golang.org/x/crypto`. See
[docs/architecture.md](docs/architecture.md#42-dependency-policy).

## Not (yet) included

Inbound mail (Rhenium is not an MX), content filtering (antivirus, spam
scoring, DLP), clustering with shared state (run two independent instances
instead), OAuth 2.0 (XOAUTH2) upstream authentication, encryption of the
mail spool at rest, LDAP/SSO for administrators, and a German-language UI.

## License

[Apache License 2.0](LICENSE). Fira Sans is licensed under the SIL Open Font
License 1.1; the vendored `golang.org/x/crypto` packages under a BSD-style
license. See [NOTICE](NOTICE).
