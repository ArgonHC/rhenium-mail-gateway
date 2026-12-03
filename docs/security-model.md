# Rhenium Mail Gateway: Security Model

**Status:** Phase 1 design, proposed for review
**Related:** [architecture.md](architecture.md) · [api.md](api.md) · `SECURITY.md` (vulnerability reporting, Phase 4)

This document defines what Rhenium protects, from whom, and how. Each control listed here maps to a component that Phase 2–4 will implement and test.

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
| Master key | `/etc/rhenium/master.key` | File mode `0600`, owned by `rhenium`; never logged, never exposed by the API; excluded from backups unless requested. |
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
| Administrator / operator / auditor | Authenticated with password and optional (or enforced) TOTP; constrained by role. |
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
| T5 | S | Online guessing of SMTP credentials. | Machine-generated 32-character credentials (~190 bits); progressive delay and temporary blocks per IP and per username; failures recorded as `auth_failed` protection events. | None material given credential entropy. |
| T6 | D | AUTH flood exhausts memory through Argon2id (64 MiB per verification). | Verification semaphore (default 4 concurrent); successful verifications cached for 10 minutes as an HMAC of the presented secret under a per-process random key; per-IP connection caps. | A flood degrades AUTH latency, never memory. |
| T7 | T | SMTP smuggling: crafted end-of-data sequences cause the upstream to see a second, forged message. | Messages containing bare CR or bare LF are rejected (RFC 5321 §2.3.8); outbound data is re-emitted with canonical CRLF and dot-stuffing. | None identified once verified against the pinned SMTP library (Phase 2 test vectors). |
| T8 | T | Header injection through configured rewrite values or appliance headers. | Rewrite targets validated as single addresses with no CR/LF; headers parsed with strict limits (64 KiB block, 998-byte lines); folding regenerated on output. | — |
| T9 | D | Mail loops between Rhenium and an upstream or another relay. | `X-Rhenium-Trace` with the instance ID; > 30 `Received` lines rejected with `554 5.4.6`. | — |
| T10 | D | Malfunctioning appliance floods, damaging reputation and quotas. | Sliding-window rate limits, duplicate-storm suppression, circuit breaker with quarantine, upstream throttles, single rate-limited alert. | Mail within limits from a compromised client is still relayed; limits should be sized per client. |
| T11 | D | Resource exhaustion: slowloris sessions, huge messages, many recipients, full disk. | Read deadlines on every command, size cap enforced while streaming, recipient cap, connection caps, disk guard (`421 4.3.1`). | — |
| T12 | I | Internal topology leaks to external recipients through `Received` headers or appliance hostnames in `From:`. | `privacy.received_header: minimal` by default; rewriting never copies internal hostnames into outbound headers. | Appliance-generated body content is not modified. |

### B2 · Administrative HTTPS and API

| ID | STRIDE | Threat | Mitigation | Residual risk |
|----|--------|--------|------------|---------------|
| T13 | E | First-run hijack: someone reaches the UI before the administrator and claims it. | Onboarding requires a single-use setup token generated on the host (`rhenium admin setup-token`), stored only as a SHA-256 hash, expiring after 24 h. Without it the setup endpoint returns 403. | — |
| T14 | S | Password guessing against admin accounts. | Argon2id; minimum 15 characters with no composition rules and a check against an embedded list of common passwords; per-IP and per-username throttling; soft lockout; timing-equalized responses for unknown users; optional or enforced TOTP. | — |
| T15 | S | Session theft and fixation. | 256-bit tokens in a `__Host-` cookie (`Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`); only the SHA-256 is stored; token rotated at login and at privilege change; 30-minute idle and 12-hour absolute expiry; sessions revocable from the UI. | Malware on the administrator's workstation. |
| T16 | T | Cross-site request forgery. | `SameSite=Strict`, plus a synchronizer token in `X-CSRF-Token` on every state-changing request, plus `Origin` / `Sec-Fetch-Site` validation. Bearer-token requests ignore cookies entirely. | — |
| T17 | T/I | Cross-site scripting through data originating from SMTP (subjects, addresses, responses). | Preact text rendering (no HTML sinks); strict CSP with no inline script or style; Trusted Types enforced; JSON responses with `nosniff`; release notes shown as plain text. | — |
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
| T26 | I | Server-side request forgery through webhook URLs (cloud metadata, loopback services). | Admin-only configuration; `netx` guard resolves and blocks loopback, link-local (including `169.254.169.254`), and unspecified addresses at connect time (defeating DNS rebinding); redirects not followed; 10 s timeout. Private ranges are allowed because internal receivers are the norm. | An administrator can target internal services by design. |
| T27 | S | Forged alerts sent to receivers. | `webhook_json` payloads carry `X-Rhenium-Signature` (HMAC-SHA256 over timestamp and body); receivers reject timestamps older than 5 minutes. | Chat webhooks (Slack/Teams formats) rely on the secrecy of their URLs. |
| T28 | I | Update check leaks inventory. | Only an unauthenticated `GET` for the latest release; no identifiers sent; fully disableable. | GitHub sees the source IP of the request. |

### B5 · Host and storage

| ID | STRIDE | Threat | Mitigation | Residual risk |
|----|--------|--------|------------|---------------|
| T29 | I | Database or backup theft exposes secrets. | All secrets sealed with a key-encryption key derived from the master key, which is stored outside the data directory; backups exclude the key by default. | Theft of database *and* key (for example, a full disk image) exposes secrets. |
| T30 | T | Ciphertext swapping between rows (for example, moving one upstream's password to another). | AAD binds each ciphertext to its row ID and purpose; decryption fails on mismatch. | — |
| T31 | T/R | Audit tampering by someone with database write access. | `BEFORE UPDATE/DELETE` triggers; HMAC chain under a key sealed in the vault; hourly chain-head anchor written to journald; `rhenium audit verify`. | An adversary holding both the database and the master key can rewrite history; anchors in journald (or a forwarded log pipeline) make this detectable. |
| T32 | E | Exploitation of the service leads to host compromise. | Unprivileged user; systemd sandbox (§7); no shell-outs; pure Go with bounds-checked memory; `govulncheck` in CI. | Kernel vulnerabilities. |
| T33 | D | Startup with a wrong or corrupted master key silently breaks secret access. | Vault canary checked at startup; the service refuses to start and names the problem. | — |

### B6 · Supply chain and lifecycle

| ID | STRIDE | Threat | Mitigation | Residual risk |
|----|--------|--------|------------|---------------|
| T34 | T | Tampered download during install or update. | HTTPS download; SHA-256 verified against `checksums.txt` before anything is replaced. | Checksums from the same release do not protect against a compromised release itself (see T35). |
| T35 | T | Compromised build or release process. | Reproducible builds (`-trimpath`, pinned toolchain); GitHub Actions pinned by commit SHA with least-privilege `permissions:`; build provenance attestations (proposed, §8). | Depends on GitHub account security of maintainers. |
| T36 | D | Failed update leaves the gateway down. | `update.sh` backs up the database and configuration, swaps the binary atomically, checks `/healthz`, and rolls back binary and database automatically on failure. | — |
| T37 | T | Vulnerable dependency. | Minimal dependency set (architecture §4.2); Dependabot; `govulncheck` gate on every pull request and release. | — |

---

## 4. Cryptographic design

All randomness comes from `crypto/rand`. No custom primitives are implemented; only constructions from the Go standard library and `golang.org/x/crypto` are used.

### 4.1 Master key and vault

| Item | Specification |
|---|---|
| Master key | 32 bytes from `crypto/rand`, generated by `rhenium keygen` during installation. |
| File format | One line: `rhenium-master-key:v1:<base64url, no padding>`. The version prefix allows future format changes and catches truncated or wrong files. |
| File checks | Must be a regular file, mode `0600` or `0400`, owned by the service user; otherwise startup fails. Optionally loaded through systemd `LoadCredential=` so the file can stay root-owned (see §7). |
| Key derivation | HKDF-SHA256 (RFC 5869), no salt (the input key is uniformly random), distinct `info` labels: `rhenium/v1/kek` (key-encryption key) and `rhenium/v1/key-id` (8-byte fingerprint shown as `key_id`). |
| Sealing | AES-256-GCM with the KEK, a fresh 96-bit random nonce per seal, and AAD `rhenium/v1/secret/<secret id>/<purpose>`. Stored as `nonce` + `ciphertext‖tag`. At the expected volume (thousands of seals over a key's life) random-nonce collision risk is negligible. |
| Data keys | The audit MAC key and recovery-code HMAC key are random 256-bit keys stored *as sealed secrets*, not derived from the master key. Rotating the master key therefore re-seals them without breaking verification of existing audit entries. |
| Canary | A `vault.canary` secret with known plaintext is opened at startup to detect a wrong key. |
| Rotation | `rhenium key rotate` (service stopped): generate a new key, re-seal every row in one transaction, write the new key file atomically (`master.key.new` → fsync → rename), keep `master.key.previous` (`0600`) until the operator deletes it. |
| Memory hygiene | Keys are held in dedicated byte slices and zeroed on shutdown where the runtime permits; they are never placed in strings, logs or error messages. |

### 4.2 Password and credential hashing

| Item | Specification |
|---|---|
| Algorithm | Argon2id, version 19. |
| Parameters | m = 64 MiB, t = 3, p = 4, 16-byte salt, 32-byte tag (the second recommended option of RFC 9106 §4). |
| Encoding | PHC string, e.g. `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`. Parameters are read from the hash, so they can be raised later; hashes are upgraded transparently at the next successful login. |
| Comparison | Constant-time (`crypto/subtle`). |
| Admin password policy | 15–256 characters, any characters, no composition rules or periodic expiry; rejected if found in an embedded list of commonly used passwords; administrators can be flagged `must_change_password`. |
| SMTP client credentials | Generated by Rhenium: 32 characters from a 62-symbol alphabet (~190 bits), displayed once. Custom values (for appliances with length limits) require at least 16 characters and are flagged in the UI. |
| Concurrency | At most 4 simultaneous verifications (configurable), bounding peak hashing memory to ~256 MiB. |

### 4.3 Tokens

| Token | Format | Storage | Lifetime |
|---|---|---|---|
| Session | 32 random bytes, base64url, cookie `__Host-rhenium_session` | SHA-256 in `sessions.id_hash` | 30 min idle, 12 h absolute |
| CSRF | 32 random bytes per session, returned by `GET /api/v1/auth/session` | SHA-256 in `sessions.csrf_hash` | Session lifetime |
| API token | `rhn_` + 43 base62 characters (256 bits); the `rhn_` prefix enables secret-scanning rules | SHA-256 in `api_tokens.token_hash`; 12-character prefix stored for identification | Optional expiry; revocable |
| Setup token | 20 random bytes as grouped base32 (`XXXX-XXXX-…`) | SHA-256 in `settings` | Single use, 24 h |
| Step-up | Flag on the session | `sessions.step_up_until` | 10 min after password (and TOTP) re-entry |

### 4.4 TOTP (RFC 6238)

- HMAC-SHA1, 6 digits, 30-second step; these parameters are what authenticator applications support universally.
- Accepts the current step ±1; the last accepted step is stored and anything at or before it is rejected (replay protection).
- 160-bit seed, sealed in `secrets`; shown once at enrollment as base32 and as a QR code rendered server-side to inline SVG.
- Enrollment is confirmed by a valid code before activation; 10 recovery codes (10 base32 characters each) are issued once and stored as HMAC-SHA256 under the recovery-code data key.
- Disabling TOTP requires step-up re-authentication and is audited. `security.require_mfa: true` forces enrollment at next login.

### 4.5 Audit chain

```text
mac_n = HMAC-SHA256(audit_key, mac_{n-1} ‖ canonical_json(entry_n without mac))
mac_0 input = 32 zero bytes
```

Canonical JSON uses sorted keys and no insignificant whitespace. `GET /api/v1/audit/verify` and `rhenium audit verify` recompute the chain. Once an hour the current head (`id`, `mac`) is written to journald with a dedicated message ID so that log forwarding preserves an external anchor.

### 4.6 Webhook signatures

```text
X-Rhenium-Event:     circuit_breaker.opened
X-Rhenium-Delivery:  evt_01JF3W2Q8Z4B6N0C9D5E7F1G2H
X-Rhenium-Signature: t=1764623400,v1=<hex HMAC-SHA256(signing_key, "1764623400." + raw_body)>
```

The signing key is 32 random bytes generated per channel and displayed once.

### 4.7 TLS profiles

| Profile | Minimum | TLS 1.2 cipher suites | Notes |
|---|---|---|---|
| SMTP listeners | TLS 1.2 | ECDHE-ECDSA / ECDHE-RSA with AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | TLS 1.3 suites per Go defaults; key exchange preferences per Go defaults, including the hybrid post-quantum group. |
| Web UI and API | TLS 1.2 | Same | HTTP/2 enabled; HSTS. |
| Upstream client | TLS 1.2 | Same | Verification on by default; SNI from `tls_server_name` or host; optional CA bundle and SPKI pin. |

Certificates come from files, UI upload (private key sealed in the vault), ACME (`HTTP-01` or `TLS-ALPN-01`, any RFC 8555 directory including an internal CA; cache sealed in the vault), or an automatically generated self-signed certificate for first start. Expiry within 21 days raises `tls.certificate_expiring`.

### 4.8 DKIM

RSA-2048 (`rsa-sha256`) and Ed25519 (`ed25519-sha256`, RFC 8463) keys are generated in-process and sealed immediately. Private keys can be generated or imported but never exported through the API. See [architecture.md §11](architecture.md#11-dkim).

---

## 5. Web UI and API hardening

### 5.1 Response headers

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types rhenium` |
| `Strict-Transport-Security` | `max-age=31536000` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `X-Frame-Options` | `DENY` |
| `Cache-Control` (API) | `no-store` |

There is no inline JavaScript, no inline `<style>`, no `style=""` attributes in served HTML, and no `data:` URIs. Dynamic styling uses CSSOM, which CSP permits.

### 5.2 Authentication flow

1. `POST /api/v1/auth/login` with username and password. Unknown users run a dummy Argon2id verification so timing does not reveal account existence.
2. If TOTP is enrolled, the response is `{"mfa_required": true, "challenge": "<opaque>"}`; the challenge is held in memory for 5 minutes and bound to the client IP.
3. `POST /api/v1/auth/mfa` with the challenge and a TOTP or recovery code.
4. On success a new session is created (any pre-existing token is discarded), the cookie is set, and an audit entry is written.

### 5.3 Throttling and lockout

| Scope | Rule |
|---|---|
| Per source IP | 10 failures in 15 min → 15 min block (HTTP 429 with `Retry-After`). |
| Per username | Progressive delay after 5 failures (1 s doubling to 30 s); soft lock for 15 min after 10 failures in 15 min; `security.admin_lockout` alert. |
| Break-glass | `rhenium admin unlock USER` from the host. |

Per-username locks are soft and time-boxed so that an attacker cannot lock administrators out permanently.

### 5.4 Roles

Enforced on the server for every route; the UI only hides what the server would refuse. Matrix in [api.md §2.3](api.md#23-roles).

### 5.5 Step-up re-authentication

Required (re-enter password, plus TOTP if enrolled; valid 10 minutes) for: user and role management, API token creation, credential rotation, upstream credential changes, DKIM key generation/import/deletion, TLS key upload, security settings, disabling TOTP, audit export, and viewing sandbox message bodies.

---

## 6. SMTP hardening summary

Covered in detail in [architecture.md §7–9](architecture.md#7-smtp-ingress-pipeline): default-deny client resolution, TLS 1.2+, `AUTH` only over TLS, two-key plaintext exceptions, sender and recipient authorization, smuggling defense, strict limits and timeouts, loop detection, rate limits, duplicate-storm suppression, circuit breaker, disk guard.

---

## 7. Operating-system hardening

### 7.1 systemd unit (delivered in Phase 4)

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
| `CapabilityBoundingSet` | `CAP_NET_BIND_SERVICE` | Upper bound of capabilities. |
| `AmbientCapabilities` | `CAP_NET_BIND_SERVICE` | Added by `install.sh` through a drop-in **only** if a configured listener uses a port below 1024. |
| `ProtectKernelTunables` / `ProtectKernelModules` / `ProtectKernelLogs` / `ProtectControlGroups` / `ProtectClock` / `ProtectHostname` | `true` | Kernel and system state read-only or hidden. |
| `ProtectProc` / `ProcSubset` | `invisible` / `pid` | Hide other processes. |
| `RestrictNamespaces` / `RestrictRealtime` / `RemoveIPC` | `true` | Reduce kernel attack surface. |
| `MemoryDenyWriteExecute` | `true` | No writable-executable memory (compatible with Go). |
| `RestrictAddressFamilies` | `AF_UNIX AF_INET AF_INET6` | Network families actually used (to be confirmed in Phase 4 integration tests). |
| `SystemCallArchitectures` | `native` | Block foreign-ABI syscalls. |
| `SystemCallFilter` | `@system-service` and `~@privileged @resources` | Allow-list of system calls. |
| `UMask` | `0077` | New files private by default. |
| `LimitNOFILE` | `65536` | Headroom for connections. |
| `LoadCredential` (optional) | `master.key:/etc/rhenium/master.key` | Lets the key file stay root-owned; the service reads it from `$CREDENTIALS_DIRECTORY`. |

### 7.2 Host firewall

`install.sh` detects the active firewall and prints commands rather than changing rules silently.

- **firewalld:** a service definition (`rhenium.xml`: 25, 465, 587, 8443/tcp). Recommended: bind it to an internal zone or rich rules restricted to management and server subnets.
- **ufw:** an application profile (`rhenium`), recommended as `ufw allow from <subnet> to any app rhenium`.

### 7.3 Mandatory access control

- **SELinux (enforcing):** started by systemd from a `bin_t` binary, Rhenium runs in `unconfined_service_t`, which can bind its ports and use its directories without a custom module. `install.sh` installs files with `install(1)` (never `mv` from a temporary directory, which would carry a `user_tmp_t` label) and runs `restorecon` on all paths. A confined `rhenium_t` policy module is on the roadmap.
- **AppArmor:** an optional profile restricting the binary to its configuration, state and log paths and its network families. It ships in complain mode; operators switch it to enforce after observing a clean log.

### 7.4 Administrative CLI and file ownership

CLI commands that open the database refuse to run as root and must run as the service user (`runuser -u rhenium -- rhenium …`). This prevents root-owned `-wal` / `-shm` files that the service could no longer open. `install.sh` and `update.sh` follow this rule.

---

## 8. Release integrity

| Control | Status |
|---|---|
| SHA-256 `checksums.txt` published with every release and verified by `install.sh` / `update.sh` | Phase 4 |
| Reproducible build flags and pinned toolchain | Phase 4 |
| GitHub Actions pinned by commit SHA; `permissions: contents: read` by default, `contents: write` only for the release job | Phase 4 |
| Build provenance attestations (`actions/attest-build-provenance`), verifiable with `gh attestation verify` | **Proposed** for Phase 4; independent of the checksum file, so it covers T35 |
| `govulncheck` and tests as a release gate | Phase 4 |

---

## 9. Out of scope and residual risks

- A root-level compromise of the host defeats every control here.
- Message bodies in the spool are protected by file permissions and sandboxing, not encryption (spool encryption is a v1.1 candidate).
- Content of messages from authorized clients is not inspected.
- Network-authenticated clients are only as strong as the network segmentation around them; `auth_mode: both` is recommended wherever the appliance supports AUTH.
