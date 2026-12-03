# Rhenium Mail Gateway: Security Model

**Status:** as built in v0.1.0
**Related:** [architecture.md](architecture.md) · [API.md](API.md) · [HARDENING.md](HARDENING.md) · [SECURITY.md](../SECURITY.md) (vulnerability reporting)

This document defines what Rhenium protects, from whom, and how. Each control listed here is implemented; the behaviour-relevant ones are covered by unit, integration and end-to-end tests.

---

## 1. Security objectives

| ID | Objective |
|----|-----------|
| O1 | Only explicitly configured internal systems can relay mail, and only as the senders they are authorized to use. |
| O2 | A compromised or malfunctioning internal system cannot damage the organization's sender reputation or exhaust upstream quotas. |
| O3 | Credentials, private keys and webhook secrets remain confidential at rest, in transit and in the UI. |
| O4 | Administrative access is strongly authenticated, least-privilege and fully attributable. |
| O5 | Records of administrative activity cannot be altered or removed without detection. |
| O6 | The service runs with the minimum operating-system privilege required and fails closed on misconfiguration. |
| O7 | Operators can verify the integrity of what they install and update. |

---

## 2. Assets, actors and trust boundaries

**Assets**

| Asset | Where it lives | Protection |
|---|---|---|
| Master key | `/etc/rhenium/master.key` | File mode `0600`, owned by `rhenium`; never logged, never exposed by the API, never included in `rhenium backup`. |
| Upstream relay credentials | `secrets` (sealed) | AES-256-GCM, row-bound AAD, write-only through the API. |
| DKIM private keys | `secrets` (sealed) | As above; signing happens in-process. |
| Admin and SMTP client credentials | `admin_users`, `relay_clients` | Argon2id hashes only. |
| TOTP seeds, recovery-code key, audit key | `secrets` (sealed) | As above. |
| Webhook URLs and signing keys | `secrets` (sealed) | Webhook URLs often embed bearer tokens, so they are treated as secrets and displayed only as `scheme://host/…`. |
| Sender reputation of the organization's domains | External | Sender authorization, protection engine, DKIM. |
| Message content in transit and in the spool | `/var/lib/rhenium/queue` | TLS in transit; `0600` files in a `0700` directory under systemd sandboxing. |
| Audit trail | `audit_log` | Append-only triggers, keyed hash chain, external anchors. |

**Actors**

| Actor | Trust |
|---|---|
| Relay client (internal system) | Authenticated, constrained to its profile. Assumed fallible: misconfigured, malfunctioning or compromised. |
| Administrator / operator / auditor | Authenticated with password and TOTP (required by default); constrained by role. |
| Automation (API token holder) | Scoped token; can never manage users or tokens. |
| Host root user | Fully trusted. Out of scope as an adversary. |
| Network adversary on internal segments | Untrusted: may sniff, spoof source addresses on poorly segmented networks, attempt man-in-the-middle. |
| Upstream smart host and webhook receivers | Semi-trusted: authenticated by TLS certificate; their responses are treated as untrusted input. |

**Trust boundaries**

```mermaid
flowchart LR
  subgraph B1["B1 · SMTP ingress"]
    C[Relay clients]
  end
  subgraph B2["B2 · Admin HTTPS + API"]
    A[Administrators · automation · Prometheus]
  end
  subgraph Core["Rhenium process (user rhenium, systemd sandbox)"]
    R[Gateway]
  end
  subgraph B5["B5 · Host storage"]
    K[(master.key)]
    D[(rhenium.db · spool)]
  end
  subgraph B3["B3 · Upstream egress"]
    U[Smart hosts]
  end
  subgraph B4["B4 · Outbound HTTP"]
    W[Webhook receivers]
    G[GitHub Releases API]
  end
  B6["B6 · Supply chain: build, release, install, update"]
  C --> R
  A --> R
  R --> U
  R --> W
  R -.-> G
  R --- K
  R --- D
  B6 -.-> Core
```

---

## 3. Threat model

STRIDE categories: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege.

### B1 · SMTP ingress

| ID | STRIDE | Threat | Mitigation | Residual risk |
|----|--------|--------|------------|---------------|
| T1 | E | Open relay abuse by any host that can reach the listener. | `permitted_networks` check at accept; session must resolve to an enabled client before `MAIL FROM`; no implicit "trusted networks". Integration tests assert that every unauthenticated, non-allowlisted path is rejected before `DATA`. | None identified. |
| T2 | S | Internal system spoofs executive or finance senders. | Per-client allowed senders checked against the effective (post-rewrite) envelope *and* header `From:`; `always` rewrite mode removes sender choice entirely. | A client authorized for `example.com` can still send as any address in that domain unless restricted to addresses. |
| T3 | S | Source-IP spoofing to impersonate a network-authenticated client. | TCP handshake prevents blind spoofing; `auth_mode: both` binds credentials to networks; documentation recommends `both` wherever the appliance supports AUTH. | On a flat layer-2 segment an attacker can take over an IP. Mitigated only by network design or credentials. |
| T4 | S/I | Credential theft by sniffing. | `AUTH` only after TLS; plaintext only under the two-key exception (config file + client flag) and only from the client's own networks; UI warning and per-session metric. | Plaintext exceptions expose that client's traffic by definition. |
| T5 | S | Online guessing of SMTP credentials. | Machine-generated 32-character credentials (~190 bits); 10 failures in 15 minutes block the source address and the user name for 15 minutes; a session ends after 3 failures; failures are logged and counted in `rhenium_smtp_auth_total`. | None material given credential entropy. |
| T6 | D | AUTH flood exhausts memory through Argon2id (64 MiB per verification). | Verification semaphore (default 4 concurrent); successful verifications cached for 10 minutes as an HMAC of the presented secret under a per-process random key; per-IP connection caps. | A flood degrades AUTH latency, never memory. |
| T7 | T | SMTP smuggling: crafted end-of-data sequences cause the upstream to see a second, forged message. | Messages containing bare CR or bare LF are rejected (RFC 5321 §2.3.8); outbound data is re-emitted with canonical CRLF and dot-stuffing. | None identified. The in-house DATA reader accepts only `CRLF.CRLF` as terminator; unit and end-to-end tests cover the known smuggling sequences. |
| T8 | T | Header injection through configured rewrite values or appliance headers. | Rewrite targets validated as single addresses with no CR/LF; headers parsed with strict limits (64 KiB block, 998-byte lines); folding regenerated on output. | — |
| T9 | D | Mail loops between Rhenium and an upstream or another relay. | `X-Rhenium-Trace` with the instance ID; > 30 `Received` lines rejected with `554 5.4.6`. | — |
| T10 | D | Malfunctioning appliance floods, damaging reputation and quotas. | Sliding-window rate limits, duplicate-storm suppression, circuit breaker with quarantine, upstream throttles, single rate-limited alert. | Mail within limits from a compromised client is still relayed; limits should be sized per client. |
| T11 | D | Resource exhaustion: slowloris sessions, huge messages, many recipients, full disk. | Read deadlines on every command, size cap enforced while streaming, recipient cap, connection caps, disk guard (`421 4.3.1`). | — |
| T12 | I | Internal topology leaks to external recipients through `Received` headers or appliance hostnames in `From:`. | `privacy.received_header: minimal` by default; rewriting never copies internal hostnames into outbound headers. | Appliance-generated body content is not modified. |

### B2 · Administrative HTTPS and API

| ID | STRIDE | Threat | Mitigation | Residual risk |
|----|--------|--------|------------|---------------|
| T13 | E | First-run hijack: someone reaches the UI before the administrator and claims it. | Onboarding requires a single-use setup token generated on the host (`rhenium admin setup-token`), stored only as a SHA-256 hash, expiring after 24 h, throttled per address. Without it setup is refused. | — |
| T14 | S | Password guessing against admin accounts. | Argon2id; minimum 15 characters with no composition rules and a check against an embedded list of common passwords; per-IP and per-username throttling; soft lockout; timing-equalized responses for unknown users; TOTP required by default. | — |
| T15 | S | Session theft and fixation. | 256-bit tokens in a `__Host-` cookie (`Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`); only the SHA-256 is stored; new token at login and at password change; 30-minute idle and 12-hour absolute expiry; sessions revocable from the UI. | Malware on the administrator's workstation. |
| T16 | T | Cross-site request forgery. | `SameSite=Strict`, plus a synchronizer token in `X-CSRF-Token` on every state-changing request, plus `Origin` / `Sec-Fetch-Site` validation. Bearer-token requests ignore cookies entirely. | — |
| T17 | T/I | Cross-site scripting through data originating from SMTP (subjects, addresses, responses). | The UI builds the DOM from text nodes only (no HTML sinks; the server-generated QR code is parsed as SVG/XML); strict CSP with no inline script or style; JSON responses with `nosniff`; no third-party JavaScript. | — |
| T18 | — | Clickjacking. | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. | — |
| T19 | E | Operator or auditor escalates privileges; token holder persists access. | Server-side role checks on every route (deny by default); API tokens cannot create tokens, manage users or change security settings; step-up re-authentication for sensitive actions. | — |
| T20 | I | Secrets disclosed through the API, UI, logs or exports. | Secrets are write-only (`"configured": true` plus timestamps); redaction in logs and audit diffs; generated credentials shown once. | Administrators can always replace a secret; they cannot read it back. |
| T21 | R | Administrator denies having made a change. | Every mutating request, login, lockout and break-glass CLI action is audited with actor, IP, target and a field-level diff. | — |
| T22 | I | Metrics endpoint leaks operational data. | Bearer token with `metrics:read`; labels limited to client and upstream names (never addresses or subjects). | — |
| T23 | T | TOTP code replay. | Last accepted time step stored per user; a code is valid once. | — |

### B3 · Upstream egress

| ID | STRIDE | Threat | Mitigation | Residual risk |
|----|--------|--------|------------|---------------|
| T24 | S/I | Man-in-the-middle on the upstream connection captures relay credentials or mail. | TLS 1.2+ with full certificate verification by default; optional private CA and SPKI pin; `AUTH` over plaintext impossible (schema `CHECK` plus code); STARTTLS stripping detected because `starttls` mode is mandatory, not opportunistic. | `tls_verify: false` is possible for legacy internal relays; it is flagged in the UI and audited. |
| T25 | T | Upstream replies with crafted text that is later displayed. | Replies truncated (1 KiB), stored and rendered as text only. | — |

### B4 · Outbound HTTP (webhooks, update check)

| ID | STRIDE | Threat | Mitigation | Residual risk |
|----|--------|--------|------------|---------------|
| T26 | I | Server-side request forgery through webhook URLs (cloud metadata, loopback services). | Admin-only configuration; `netx` guard resolves and blocks loopback, link-local (including `169.254.169.254`), and unspecified addresses at connect time (defeating DNS rebinding); redirects not followed; 15 s timeout. Private ranges are allowed because internal receivers are the norm. | An administrator can target internal services by design. |
| T27 | S | Forged alerts sent to receivers. | `webhook_json` payloads carry `X-Rhenium-Signature` (HMAC-SHA256 over timestamp and body); receivers reject timestamps older than 5 minutes. | Chat webhooks (Slack/Teams formats) rely on the secrecy of their URLs. |
| T28 | I | Update check leaks inventory. | Only an unauthenticated `GET` for the latest release; no identifiers sent; fully disableable. | GitHub sees the source IP of the request. |

### B5 · Host and storage

| ID | STRIDE | Threat | Mitigation | Residual risk |
|----|--------|--------|------------|---------------|
| T29 | I | Database or backup theft exposes secrets. | All secrets sealed with a key-encryption key derived from the master key, which is stored outside the data directory; `rhenium backup` never includes the key. | Theft of database *and* key (for example, a full disk image) exposes secrets. |
| T30 | T | Ciphertext swapping between rows (for example, moving one upstream's password to another). | AAD binds each ciphertext to its row ID and purpose; decryption fails on mismatch. | — |
| T31 | T/R | Audit tampering by someone with database write access. | `BEFORE UPDATE/DELETE` triggers; HMAC chain under a key sealed in the vault; hourly chain-head anchor written to journald; `rhenium audit verify`. | An adversary holding both the database and the master key can rewrite history; anchors in journald (or a forwarded log pipeline) make this detectable. |
| T32 | E | Exploitation of the service leads to host compromise. | Unprivileged user; systemd sandbox (§7); no shell-outs in the service; pure Go with bounds-checked memory; `govulncheck` in CI. | Kernel vulnerabilities. |
| T33 | D | Startup with a wrong or corrupted master key silently breaks secret access. | Vault canary checked at startup; the service refuses to start and names the problem. | — |

### B6 · Supply chain and lifecycle

| ID | STRIDE | Threat | Mitigation | Residual risk |
|----|--------|--------|------------|---------------|
| T34 | T | Tampered download during install or update. | `SHA256SUMS` is signed with Ed25519; `install.sh` and `update.sh` carry the public key and verify signature and checksum before anything is replaced; unsigned releases are refused. | A compromised signing key (see T35). |
| T35 | T | Compromised build or release process. | The signing key exists only as a repository secret and is checked against the committed public key before every release; `-trimpath` builds; least-privilege workflow `permissions:`; tests run in the release job; SPDX SBOM and build provenance attestations. | Depends on GitHub account security of maintainers. |
| T36 | D | Failed update leaves the gateway down. | `update.sh` validates the configuration with the new release, backs up the database, installs the release next to the previous one, migrates, checks `/healthz`, and restores release and database automatically on failure; `--rollback` returns to the previous release. | — |
| T37 | T | Vulnerable dependency. | One third-party module (architecture §4.2); Dependabot; `govulncheck` on every push and pull request. | — |

---

## 4. Cryptographic design

All randomness comes from `crypto/rand`. No custom primitives are implemented; only constructions from the Go standard library and `golang.org/x/crypto` are used.

### 4.1 Master key and vault

| Item | Specification |
|---|---|
| Master key | 32 bytes from `crypto/rand`, generated by `rhenium keygen` during installation. |
| File format | One line: `rhenium-master-key:v1:<base64url, no padding>`. The version prefix allows future format changes and catches truncated or wrong files. |
| File checks | Must be a regular file that group and others cannot access; otherwise the start fails. Optionally loaded through systemd `LoadCredential=` so the file can stay root-owned ([HARDENING.md §7](HARDENING.md#7-the-systemd-sandbox)). |
| Key derivation | HKDF-SHA256 (RFC 5869), no salt (the input key is uniformly random), distinct `info` labels: `rhenium/v1/kek` (key-encryption key) and `rhenium/v1/key-id` (8-byte fingerprint shown as `key_id`). |
| Sealing | AES-256-GCM with the KEK, a fresh 96-bit random nonce per seal, and AAD `rhenium/v1/secret/<secret id>/<purpose>`. Stored as `nonce` + `ciphertext‖tag`. At the expected volume (thousands of seals over a key's life) random-nonce collision risk is negligible. |
| Data keys | The audit MAC key and recovery-code HMAC key are random 256-bit keys stored *as sealed secrets*, not derived from the master key. Rotating the master key therefore re-seals them without breaking verification of existing audit entries. |
| Canary | A `vault.canary` secret with known plaintext is opened at startup to detect a wrong key. |
| Rotation | `rhenium keygen --out master.key.new`, then `rhenium key rotate --new master.key.new` (service stopped) re-seals every secret in one transaction; the operator then replaces the key file ([INSTALL.md §14](INSTALL.md#rotate-the-master-key)). |
| Memory hygiene | Keys are held in byte slices and never placed in logs or error messages; core dumps are disabled by the unit (`LimitCORE=0`). |

### 4.2 Password and credential hashing

| Item | Specification |
|---|---|
| Algorithm | Argon2id, version 19. |
| Parameters | m = 64 MiB, t = 3, p = 4, 16-byte salt, 32-byte tag (the second recommended option of RFC 9106 §4). |
| Encoding | PHC string, e.g. `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`. Parameters are read from the hash, so they can be raised later; hashes are upgraded transparently at the next successful login. |
| Comparison | Constant-time (`crypto/subtle`). |
| Admin password policy | 15–256 characters, any characters, no composition rules or periodic expiry; rejected if found in an embedded list of commonly used passwords; administrators can be flagged `must_change_password`. |
| SMTP client credentials | Generated by Rhenium: 32 characters from a 62-symbol alphabet (~190 bits), displayed once. Custom values (for appliances with length limits) require at least 16 characters and pass the same policy checks as administrator passwords. |
| Concurrency | At most 4 simultaneous verifications (configurable), bounding peak hashing memory to ~256 MiB. |

### 4.3 Tokens

| Token | Format | Storage | Lifetime |
|---|---|---|---|
| Session | 32 random bytes, base64url, cookie `__Host-rhenium_session` | SHA-256 in `sessions.id_hash` | 30 min idle, 12 h absolute |
| CSRF | Derived from the session token (SHA-256 with a domain separator), returned by `GET /api/v1/auth/session`, compared in constant time | SHA-256 in `sessions.csrf_hash` | Session lifetime |
| API token | `rhn_` + 43 base62 characters (256 bits); the `rhn_` prefix enables secret-scanning rules | SHA-256 in `api_tokens.token_hash`; 12-character prefix stored for identification | Optional expiry; revocable |
| Setup token | 15 random bytes as grouped base32 (`XXXXXX-XXXXXX-XXXXXX-XXXXXX`) | SHA-256 in `settings` | Single use, 24 h |
| Step-up | Flag on the session | `sessions.step_up_until` | 10 min after password (and TOTP) re-entry |

### 4.4 TOTP (RFC 6238)

- HMAC-SHA1, 6 digits, 30-second step; these parameters are what authenticator applications support universally.
- Accepts the current step ±1; the last accepted step is stored and anything at or before it is rejected (replay protection).
- 160-bit seed, sealed in `secrets`; shown once at enrollment as base32 and as a QR code rendered server-side to inline SVG.
- Enrollment is confirmed by a valid code before activation; 10 recovery codes (10 characters from an unambiguous 31-symbol alphabet, about 50 bits each) are issued once and stored as HMAC-SHA256 under the recovery-code data key; each is valid once.
- Disabling TOTP requires step-up re-authentication and is audited. The sign-in policy `require_mfa` (default on) forces enrollment at the next sign-in; it can only be switched on by an administrator who has TOTP enabled.

### 4.5 Audit chain

```text
mac_n = HMAC-SHA256(audit_key, mac_{n-1} ‖ canonical_json(entry_n without mac))
mac_0 input = 32 zero bytes
```

The canonical form is JSON with a fixed field order and a `detail` object with sorted keys; secret-looking detail fields are redacted before writing. `GET /api/v1/audit/verify` and `rhenium audit verify` recompute the chain. Once an hour and at shutdown the current head is logged (`audit chain anchor` with `audit_head_id` and `audit_head_mac`), so log forwarding preserves an external anchor.

### 4.6 Webhook signatures

```text
X-Rhenium-Event:     circuit_breaker.opened
X-Rhenium-Delivery:  evt_01JF3W2Q8Z4B6N0C9D5E7F1G2H
X-Rhenium-Signature: t=1764623400,v1=<hex HMAC-SHA256(signing_key, "1764623400." + raw_body)>
```

The signing key (40 random base62 characters, about 238 bits) is generated per channel, sealed, and displayed once.

### 4.7 TLS profiles

| Profile | Minimum | TLS 1.2 cipher suites | Notes |
|---|---|---|---|
| SMTP listeners | TLS 1.2 | ECDHE-ECDSA / ECDHE-RSA with AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | TLS 1.3 suites per Go defaults; key exchange preferences per Go defaults, including the hybrid post-quantum group. |
| Web UI and API | TLS 1.2 | Same | HTTP/2 enabled; HSTS. |
| Upstream client | TLS 1.2 | Same | Verification on by default; SNI from `tls_server_name` or host; optional CA bundle and SPKI pin. |

Certificates come from files (reloaded on change), UI upload (private key sealed in the vault), ACME (`HTTP-01`, any RFC 8555 directory including an internal CA; ES256 account key sealed in the vault), or an automatically generated self-signed certificate for first start. Expiry within 21 days (configurable) raises `tls.certificate_expiring`.

### 4.8 DKIM

RSA-2048 (`rsa-sha256`) and Ed25519 (`ed25519-sha256`, RFC 8463) keys are generated in-process and sealed immediately. Private keys can be generated or imported but never exported through the API. See [architecture.md §11](architecture.md#11-dkim).

---

## 5. Web UI and API hardening

### 5.1 Response headers

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` |
| `Strict-Transport-Security` | `max-age=63072000` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `X-Frame-Options` | `DENY` |
| `Cache-Control` (API) | `no-store` |

There is no inline JavaScript and no inline `<style>` in served HTML; the theme is applied before first paint by an external script, and dynamic styling uses CSSOM, which CSP permits.

### 5.2 Authentication flow

1. `POST /api/v1/auth/login` with username and password. Unknown users run a dummy Argon2id verification so timing does not reveal account existence.
2. If TOTP is enrolled, the response is `{"mfa_required": true, "challenge": "<opaque>"}`; the challenge is held in memory for 5 minutes and bound to the client IP.
3. `POST /api/v1/auth/mfa` with the challenge and a TOTP or recovery code.
4. On success a new session is created (any pre-existing token is discarded), the cookie is set, and an audit entry is written.

### 5.3 Throttling and lockout

| Scope | Rule |
|---|---|
| Per source IP | 10 failures in 15 min → 15 min block (HTTP 429 with `Retry-After`). |
| Per username | Progressive delay after 5 failures (1 s doubling to 8 s); lock for 15 min after 10 failures; `security.admin_lockout` alert. |
| Break-glass | `rhenium admin unlock USER` from the host. |

Per-username locks are soft and time-boxed so that an attacker cannot lock administrators out permanently.

### 5.4 Roles

Enforced on the server for every route; the UI only hides what the server would refuse. Matrix in [API.md](API.md#roles).

### 5.5 Step-up re-authentication

Required (re-enter password, plus TOTP if enrolled; valid 10 minutes) for: user and role management, API token creation, credential rotation, upstream credential changes, DKIM key generation/import/deletion, TLS key upload, security settings, disabling TOTP, audit export, and viewing sandbox message bodies.

---

## 6. SMTP hardening summary

Covered in detail in [architecture.md §7–9](architecture.md#7-smtp-ingress-pipeline): default-deny client resolution, TLS 1.2+, `AUTH` only over TLS, two-key plaintext exceptions, sender and recipient authorization, smuggling defense, strict limits and timeouts, loop detection, rate limits, duplicate-storm suppression, circuit breaker, disk guard.

---

## 7. Operating-system hardening

### 7.1 systemd unit

| Directive | Value | Purpose |
|---|---|---|
| `User` / `Group` | `rhenium` | Dedicated system account, no login shell, no home directory. |
| `ProtectSystem` | `strict` | Entire file system read-only except listed paths. |
| `ReadWritePaths` | `/var/lib/rhenium /var/log/rhenium` | State and logs only. |
| `ProtectHome` | `true` | No access to home directories. |
| `PrivateTmp` | `true` | Private `/tmp`. |
| `PrivateDevices` | `true` | No physical devices. |
| `NoNewPrivileges` | `true` | No privilege gain through exec. |
| `RestrictSUIDSGID` | `true` | Cannot create set-ID files. |
| `LockPersonality` | `true` | Fixed execution domain. |
| `CapabilityBoundingSet` / `AmbientCapabilities` | empty | No capabilities. `install.sh` adds `CAP_NET_BIND_SERVICE` through the drop-in `10-privileged-ports.conf` **only** if a configured listener uses a port below 1024. |
| `ProtectKernelTunables` / `ProtectKernelModules` / `ProtectKernelLogs` / `ProtectControlGroups` / `ProtectClock` / `ProtectHostname` | `true` | Kernel and system state read-only or hidden. |
| `ProtectProc` / `ProcSubset` | `invisible` / `pid` | Hide other processes. |
| `RestrictNamespaces` / `RestrictRealtime` / `RemoveIPC` | `true` | Reduce kernel attack surface. |
| `MemoryDenyWriteExecute` | `true` | No writable-executable memory (compatible with Go). |
| `RestrictAddressFamilies` | `AF_UNIX AF_INET AF_INET6` | Network families actually used (confirmed by the systemd install test in CI). |
| `SystemCallArchitectures` | `native` | Block foreign-ABI syscalls. |
| `SystemCallFilter` | `@system-service` and `~@privileged @resources` | Allow-list of system calls. |
| `UMask` | `0027` | New files not readable by others. |
| `LimitCORE` | `0` | No core dumps containing message content or keys. |
| `LimitNOFILE` | `65536` | Headroom for connections. |
| `LoadCredential` (optional) | `master.key:/etc/rhenium/master.key` | Lets the key file stay root-owned; the service reads it from `$CREDENTIALS_DIRECTORY`. |

### 7.2 Host firewall

`install.sh` detects the active firewall and opens ports only when asked (`--open-firewall` or an interactive confirmation); otherwise it prints the commands.

- **firewalld:** a service definition generated from the configured ports (`/etc/firewalld/services/rhenium.xml`). Recommended: zones restricted to sending and administrator subnets ([HARDENING.md §3](HARDENING.md#3-firewall)).
- **ufw:** application profiles, recommended as `ufw allow from <subnet> to any app "Rhenium SMTP"`.

### 7.3 Mandatory access control

- **SELinux (enforcing):** started by systemd from a `bin_t` binary, Rhenium runs in `unconfined_service_t`, which can bind its ports and use its directories without a custom module. `install.sh` installs files with `install(1)` (never `mv` from a temporary directory, which would carry a `user_tmp_t` label) and runs `restorecon` on all paths. A confined `rhenium_t` policy module is on the roadmap.
- **AppArmor:** an optional profile restricting the binary to its configuration, state and log paths and its network families. It ships in complain mode; operators switch it to enforce after observing a clean log.

### 7.4 Administrative CLI and file ownership

CLI commands that open the database re-execute themselves as the service user (`runuser -u rhenium`) when started as root, and `serve` refuses to run as root. This prevents root-owned `-wal` / `-shm` files that the service could no longer open.

---

## 8. Release integrity

| Control | Implementation |
|---|---|
| Signed checksums | `SHA256SUMS` with an Ed25519 signature (`SHA256SUMS.sig`) on every release; verified by `install.sh` and `update.sh`, which refuse unsigned releases |
| Signing key protection | Private key only as the repository secret `RELEASE_SIGNING_KEY`; the release workflow verifies it against `deploy/release-signing-key.pub` before building |
| Build | Static (`CGO_ENABLED=0`), `-trimpath`, version from the tag; tests run before packaging |
| Provenance and SBOM | `actions/attest-build-provenance` (verifiable with `gh attestation verify`) and an SPDX SBOM per release |
| Workflow permissions | `contents: read` by default; `contents: write`, `id-token: write` and `attestations: write` only for the release job |
| Vulnerability scanning | `govulncheck` in CI on every push and pull request; Dependabot for Go modules and GitHub Actions |

---

## 9. Out of scope and residual risks

- A root-level compromise of the host defeats every control here.
- Message bodies in the spool are protected by file permissions and sandboxing, not encryption (spool encryption is a candidate for a later release); delivered messages lose their body immediately.
- Content of messages from authorized clients is not inspected.
- Network-authenticated clients are only as strong as the network segmentation around them; `auth_mode: both` is recommended wherever the appliance supports AUTH.
