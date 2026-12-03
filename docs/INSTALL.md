# Installation and operations guide

This guide takes you from an empty server to a production relay: planning,
installation, the first sign-in, certificates, upstreams, sender domains,
relay clients, protection, monitoring, backups, updates and troubleshooting.
Every step can be repeated safely; nothing in this guide deletes data unless
it says so explicitly.

Examples use these names; replace them with your own:

| Example | Meaning |
|---|---|
| `relay-01.corp.example.com` | Host name of the gateway |
| `10.0.0.0/8` | Internal networks whose systems submit mail |
| `example.com` | Sender domain of your organization |
| `smtp.mailprovider.example` | Smart host of your mail provider or your central mail platform |
| Hypervisor Cluster, Storage Array, Edge Firewall, Monitoring Engine, ERP Application | Internal systems that send mail through Rhenium |

## Contents

1. [Before you start](#1-before-you-start)
2. [Prepare the server](#2-prepare-the-server)
3. [Install Rhenium](#3-install-rhenium)
4. [First sign-in](#4-first-sign-in)
5. [TLS certificates](#5-tls-certificates)
6. [Configuration reference](#6-configuration-reference)
7. [Upstreams and routing](#7-upstreams-and-routing)
8. [Sender domains: SPF, DKIM and DMARC](#8-sender-domains-spf-dkim-and-dmarc)
9. [Relay clients](#9-relay-clients)
10. [Protection rules](#10-protection-rules)
11. [Delivery logs and the mail queue](#11-delivery-logs-and-the-mail-queue)
12. [Alerts and monitoring](#12-alerts-and-monitoring)
13. [Administrators and API tokens](#13-administrators-and-api-tokens)
14. [Backup and restore](#14-backup-and-restore)
15. [Updating](#15-updating)
16. [High availability](#16-high-availability)
17. [Troubleshooting](#17-troubleshooting)
18. [Reference](#18-reference)
19. [Uninstalling](#19-uninstalling)

---

## 1. Before you start

### System requirements

| | Minimum | Recommended |
|---|---|---|
| CPU | 1 core | 2 cores |
| Memory | 512 MB | 1 GB (each concurrent password check uses 64 MiB) |
| Disk | 2 GB free in `/var/lib` | 5 GB or more: queue, delivery log (30 days by default) and backups |
| Architecture | amd64 or arm64; physical server, VM or LXC container | |
| Software | systemd 247 or newer; OpenSSL 3 to verify releases (installed automatically) | |
| Time | NTP-synchronised clock | TOTP codes, TLS certificates and DKIM signatures depend on it |

### Supported operating systems

| Distribution | Versions | Notes |
|---|---|---|
| Debian | 12, 13 | |
| Ubuntu LTS | 22.04, 24.04 | AppArmor profile available |
| Red Hat Enterprise Linux | 9, 10 | SELinux enforcing supported; the binary is labelled `bin_t` |
| Rocky Linux, AlmaLinux, CentOS Stream | 9, 10 | as RHEL |
| openSUSE Leap, SLES | 15 SP6 and newer | |

Other distributions with systemd usually work (`--force`); the binary is
static and has no runtime dependencies. Run `bash install.sh --check-only` on
the target machine: it checks the operating system, architecture, systemd,
memory, disk space, clock, the ports and the firewall without changing
anything.

### Decisions to make first

**Host name.** The gateway's fully qualified name (for example
`relay-01.corp.example.com`) is its EHLO name toward upstreams, appears in
`Received:` and `Message-ID` headers, and is the name in its TLS certificate.
Create a DNS `A`/`AAAA` record for it before you install. Upstreams may reject
EHLO names that are not fully qualified.

**Network placement.** Rhenium belongs in an internal network or a management
segment that every sending system can reach. It is not an MX: never expose
its SMTP ports to the internet. `smtp.permitted_networks` in `rhenium.yaml`
lists the networks that may open SMTP sessions at all; everything else is
closed before the greeting.

**Ports.** The defaults are submission with STARTTLS on **587**, SMTPS
(implicit TLS) on **465** and the web UI and API on **8443**. Many appliances
can only send to port **25**; add a listener for it if you have such systems
(see [§6](#6-configuration-reference)). Ports below 1024 need the
`CAP_NET_BIND_SERVICE` capability, which the installer grants through a
systemd drop-in only when such a port is configured.

**Upstream.** Rhenium delivers through one or more smart hosts: the
submission service of your mail provider, a central mail platform or another
internal relay. You need its host name, port, TLS mode and, usually, a user
name and password (an application password or a dedicated relay account).

**Sender domains.** Decide which addresses internal systems may send from.
A common pattern is one address per system category
(`storage-alerts@example.com`, `monitoring@example.com`) under a domain or
subdomain whose SPF, DKIM and DMARC records you control ([§8](#8-sender-domains-spf-dkim-and-dmarc)).

**Certificates.** Until you change it, Rhenium uses a self-signed certificate
for the web UI and SMTP. For production, upload a certificate from your
internal CA, point Rhenium at certificate files that another process renews,
or let Rhenium obtain one through ACME ([§5](#5-tls-certificates)).

---

## 2. Prepare the server

1. **Update the system** and enable automatic security updates (see
   [HARDENING.md](HARDENING.md#4-automatic-security-updates)).
2. **Time:** check `timedatectl`; `System clock synchronized: yes` is
   required.
3. **DNS:** `getent hosts relay-01.corp.example.com` must return the server's
   address; `hostname -f` should print the same name.
4. **No other mail server on the SMTP ports.** Some distributions install a
   local MTA. Check with `sudo ss -ltnp '( sport = :25 or sport = :465 or sport = :587 )'`
   and remove or reconfigure the other service.
5. **Firewall:** decide which networks may reach 587/465 (and 25) and which
   administrator networks may reach 8443. The installer can open the ports;
   restricting the sources is described in
   [HARDENING.md §3](HARDENING.md#3-firewall).

---

## 3. Install Rhenium

### Option A: release archive (recommended)

Download the archive for your architecture, `SHA256SUMS` and
`SHA256SUMS.sig` from the
[releases page](https://github.com/ArgonHC/rhenium-mail-gateway/releases), then
verify and install:

```bash
VERSION=v0.1.0
ARCH=amd64          # or arm64
base=https://github.com/ArgonHC/rhenium-mail-gateway/releases/download/$VERSION
curl -fLO "$base/rhenium-$VERSION-linux-$ARCH.tar.gz" -fLO "$base/SHA256SUMS" -fLO "$base/SHA256SUMS.sig"
curl -fLo release-signing-key.pub https://raw.githubusercontent.com/ArgonHC/rhenium-mail-gateway/main/deploy/release-signing-key.pub

openssl pkeyutl -verify -pubin -inkey release-signing-key.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --ignore-missing -c SHA256SUMS

tar -xzf "rhenium-$VERSION-linux-$ARCH.tar.gz"
cd "rhenium-$VERSION-linux-$ARCH"
sudo ./install.sh --hostname relay-01.corp.example.com
```

`openssl pkeyutl -verify` must print `Signature Verified Successfully`, and
`sha256sum` must print `OK` for the archive. Compare the public key with the
one in the repository you trust; it is the same key that signs every release.

### Option B: let the installer download the release

```bash
curl -fLO https://raw.githubusercontent.com/ArgonHC/rhenium-mail-gateway/main/scripts/install.sh
less install.sh                                     # read it first
sudo bash install.sh --hostname relay-01.corp.example.com
```

The installer finds the latest release, verifies the Ed25519 signature of
`SHA256SUMS` with the key built into the script and the SHA-256 checksum of
the archive, and refuses to continue if either check fails. `--version v0.1.0`
installs a specific release. To install from a fork or a mirror of the
repository, set `GITHUB_REPO=owner/name`.

### Option C: build from source

```bash
git clone https://github.com/ArgonHC/rhenium-mail-gateway.git && cd rhenium-mail-gateway
make check && make build          # Go 1.26 or newer
sudo ./scripts/install.sh --binary ./rhenium --hostname relay-01.corp.example.com
```

### Installer options

| Option | Effect |
|---|---|
| `--hostname FQDN` | Host name written to `rhenium.yaml` (default: `hostname -f`; asked interactively) |
| `--version vX.Y.Z` | Download this release instead of the latest |
| `--binary FILE` | Install a binary you built yourself |
| `--non-interactive` | Ask no questions (also when standard input is not a terminal) |
| `--no-start` | Do not enable or start the service |
| `--open-firewall` | Open the configured ports in an active firewalld or ufw |
| `--apparmor` | Install the AppArmor profile in complain mode |
| `--force` | Continue on an untested distribution |
| `--check-only` | Print the requirement check and exit |
| `--self-test` | Install download prerequisites and test signature verification |

### What the installer does

1. Checks the platform and obtains and verifies the binary.
2. Creates the system user `rhenium` (no login shell, home `/var/lib/rhenium`).
3. Installs the binary to `/usr/local/lib/rhenium/releases/<version>/` and links
   `/usr/local/bin/rhenium`; installs `update.sh` and `uninstall.sh` to
   `/usr/local/lib/rhenium/`.
4. On SELinux systems, labels the binary `bin_t` (persistent with `semanage`).
5. Generates the **master key** `/etc/rhenium/master.key` (`0600`,
   `rhenium:rhenium`) if it does not exist. It encrypts every stored secret:
   upstream passwords, DKIM keys, TOTP seeds, webhook URLs, TLS keys.
6. Writes `/etc/rhenium/rhenium.yaml` from the example if it does not exist.
   An existing file is never touched.
7. Installs the hardened systemd unit and, only if a port below 1024 is
   configured, the drop-in that grants `CAP_NET_BIND_SERVICE`. In LXC
   containers without nesting it relaxes the sandbox and tells you how to
   restore it.
8. Initialises the database, optionally opens the firewall, starts the service,
   waits for `/healthz` and prints a **setup token** for the first
   administrator.

> **Back up the master key now**, offline and separate from database backups
> (`sudo cat /etc/rhenium/master.key` and store the line in your password
> vault). Without it, stored secrets and backups cannot be decrypted.

### LXC containers

Rhenium runs in unprivileged containers. If the container cannot create mount
namespaces, the installer writes
`/etc/systemd/system/rhenium.service.d/lxc.conf` with a relaxed sandbox.
Enable nesting for the container on the host, restart the container and
delete that file to get the full sandbox back.

---

## 4. First sign-in

1. Open `https://relay-01.corp.example.com:8443`. The browser warns about the
   self-signed certificate until you install your own (§5); compare the
   fingerprint with the one in `journalctl -u rhenium | grep self-signed` if
   you want to be sure.
2. Enter the **setup token** printed by the installer. If it expired (24 hours)
   or got lost, create a new one: `sudo rhenium admin setup-token`.
3. Choose the administrator's user name and a password of at least 15
   characters (a passphrase works well). Common and repetitive passwords are
   refused.
4. **Enroll two-factor authentication:** scan the QR code with an
   authenticator app (any TOTP app), enter the six-digit code, and store the
   ten **recovery codes** in your password manager. Each recovery code signs
   you in once if you lose the authenticator.

The setup page is available only while no administrator exists. Every step is
recorded in the audit log.

Further administrators are created under **Security & Audit › Users**
([§13](#13-administrators-and-api-tokens)).

---

## 5. TLS certificates

Rhenium needs a certificate for the web UI and one for the SMTP listeners
(often the same). `http.certificate` and `smtp.certificate` in
`rhenium.yaml` choose the source:

| Mode | Source | Renewal |
|---|---|---|
| `managed` (default) | Uploaded in the web UI, or obtained through ACME; a self-signed bootstrap certificate until one of those is bound | ACME renews automatically; uploads are replaced by uploading the successor |
| `file` | `cert_file` and `key_file` on disk (PEM) | Rhenium reloads the files within five minutes after they change |

### Upload a certificate

**Security & Audit › TLS certificates › Upload**: paste the certificate chain
(server certificate first, then intermediates) and the private key (PKCS#1,
PKCS#8 or SEC1 PEM; RSA with at least 2048 bits, ECDSA or Ed25519), and choose
whether it serves the web UI, SMTP or both. The key is stored encrypted.
Include every name clients use, for example `relay-01.corp.example.com` and an
alias such as `smtp-relay.corp.example.com`.

### ACME

To obtain certificates from a public or internal ACME CA with the HTTP-01
challenge:

```yaml
acme:
  enabled: true
  directory_url: https://acme.corp.example.com/acme/directory   # your internal ACME CA
  email: it-operations@example.com
  domains: [relay-01.corp.example.com]
  http_address: "0.0.0.0:80"
  ca_bundle: /etc/rhenium/internal-root-ca.pem                  # only for an internal CA
```

The CA must reach `http://relay-01.corp.example.com/.well-known/acme-challenge/`
on port 80; Rhenium answers challenges there and redirects everything else to
the web UI. The first certificate replaces the self-signed one automatically;
renewals happen when a third of the lifetime remains (at the latest 30 days
before expiry). The status and a **Renew now** button are on the TLS page.

### Certificate files

```yaml
smtp:
  certificate: file
  cert_file: /etc/rhenium/tls/relay.crt
  key_file: /etc/rhenium/tls/relay.key
```

The files must be readable by the `rhenium` user (for example
`root:rhenium 0640`). Another process (configuration management, a separate
ACME client) can replace them; Rhenium reloads them automatically and keeps
the old certificate if the new files are invalid.

### Clients and certificate verification

Systems that verify the relay's certificate need to trust its issuer. With a
certificate from your internal CA, that is usually already the case. Older
appliances that cannot verify certificates still benefit from encryption with
the self-signed certificate. Expiry warnings are sent 21 days before a bound
certificate expires (configurable) and daily below seven days.

---

## 6. Configuration reference

### `/etc/rhenium/rhenium.yaml`

Owned by `root:rhenium` with mode `0640`; the service can read but not change
it. Changes need `sudo systemctl restart rhenium`. Check a file before
restarting with `sudo rhenium config validate`; unknown keys are errors (with a
suggestion for typing mistakes).

| Key | Default | Meaning |
|---|---|---|
| `instance.name` | short host name | Shown in the UI header and in alerts |
| `instance.hostname` | `hostname -f` | EHLO name, `Received:` and `Message-ID` domain, certificate name |
| `instance.environment` | empty | `production`, `staging`, `test` or empty; shown in the UI |
| `paths.data_dir` | `/var/lib/rhenium` | Database and mail spool |
| `paths.log_dir` | `/var/log/rhenium` | Optional log file |
| `paths.master_key` | `/etc/rhenium/master.key` | Master key file |
| `smtp.listeners` | 587 STARTTLS, 465 implicit TLS | List of `{name, address, tls}`; `tls` is `starttls` or `implicit` |
| `smtp.permitted_networks` | loopback, RFC 1918, `fc00::/7` | Source networks that may open SMTP sessions |
| `smtp.allow_plaintext_exceptions` | `false` | Must be `true` before any client may send without TLS |
| `smtp.max_connections` | 512 | Concurrent SMTP sessions |
| `smtp.max_connections_per_ip` | 32 | Concurrent sessions per source address |
| `smtp.max_message_bytes` | 52428800 (50 MiB) | Hard upper bound; per-client limits are set in the UI |
| `smtp.certificate`, `cert_file`, `key_file` | `managed` | See §5 |
| `http.address` | `0.0.0.0:8443` | Web UI, API, `/healthz`, `/metrics` |
| `http.certificate`, `cert_file`, `key_file` | `managed` | See §5 |
| `http.public_url` | `https://<hostname>:<port>` | Base URL used in alert links |
| `http.trusted_proxies` | empty | Reverse proxies whose `X-Forwarded-For` is trusted |
| `acme.*` | disabled | See §5 |
| `logging.level` | `info` | `debug`, `info`, `warn`, `error` |
| `logging.format` | `json` | `json` or `text` on stdout (journald) |
| `logging.file.enabled`, `max_size_mb`, `max_files` | `true`, 100, 5 | JSON log file with size rotation |
| `update_check.enabled` | `true` | `false` makes no outbound request (air-gapped networks) |
| `update_check.interval` | `24h` | |
| `update_check.repository` | `ArgonHC/rhenium-mail-gateway` | Repository whose releases are checked |
| `update_check.include_prereleases` | `false` | |
| `security.argon2_concurrency` | 4 | Concurrent password hashes (64 MiB each) |

Example with an additional port-25 listener on one internal interface:

```yaml
smtp:
  listeners:
    - { name: submission, address: "0.0.0.0:587",   tls: starttls }
    - { name: smtps,      address: "0.0.0.0:465",   tls: implicit }
    - { name: relay,      address: "10.0.0.10:25",  tls: starttls }
  permitted_networks: [10.0.0.0/8]
```

After adding a port below 1024, run the installer again (it adds the
capability drop-in and opens the firewall if asked) or create
`/etc/systemd/system/rhenium.service.d/10-privileged-ports.conf` from
`deploy/systemd/` yourself.

### Settings in the web UI

These are stored in the database, changed by administrators, take effect
immediately and are recorded in the audit log.

| Area | Where | Defaults |
|---|---|---|
| Default limits | Protection Rules › Default limits | 25 MiB, 100 recipients, 60/min, 600/h, 5000/day (`0` = unlimited); duplicates: 5 copies in 10 min, then suppress; breaker: quarantine, 15 min cool-down |
| Queue | System & Updates › Settings | TTL 48 h; retries after 1 min doubling to 1 h, ±20 % jitter; 16 workers; DLQ kept 14 days; saturation at 10 000 messages, 30 min age or 10 % free disk |
| Retention | System & Updates › Settings | Delivery log 30 d; sandbox 7 d; protection events 90 d; delivered message metadata 7 d |
| Privacy | System & Updates › Settings | Subjects logged; `Received:` header `minimal` (`full` adds the client address, `none` adds no line) |
| Alert e-mail | System & Updates › Settings | Sender `rhenium@<hostname>`; at most 20 alert messages per hour; certificate warnings 21 days ahead |
| Sign-in policy | Security & Audit › Sign-in policy | 30 min idle, 12 h absolute; two-factor authentication required |

---

## 7. Upstreams and routing

### Add an upstream

**Upstream & Routing › Upstreams › Add upstream**:

| Field | Typical value |
|---|---|
| Host, port | `smtp.mailprovider.example`, `587` |
| TLS | `starttls` for 587 or 25, `implicit` for 465. `none` only for a trusted internal relay without TLS (credentials are then impossible) |
| Verify certificate | On. Add your internal CA under *CA bundle* if the upstream uses one; optionally pin the public key (SPKI SHA-256) |
| Authentication | `plain` or `login` with the relay account; the password is stored encrypted |
| EHLO name | Empty uses `instance.hostname` |
| Concurrent connections | 4; lower it if the provider limits parallel sessions |
| Rate per minute / hour | Empty, or the provider's sending limit |

**Test connection** connects, negotiates TLS, authenticates and quits without
sending mail. It shows each step, the TLS version and cipher, the certificate
and the server's extensions, which makes provider issues visible before real
mail is affected.

### Routes

A route decides which upstreams carry a message. Every installation needs a
**default route**:

1. **Upstream & Routing › Routes › Add route**, type *Default*, targets: the
   primary upstream, then a fallback.
2. Optional specific routes, matched before the default route in ascending
   priority:
   - *Recipient domain*: `partner.example` or `*.partner.example` (subdomains),
     for example to deliver internal recipients through an internal relay.
   - *Sender domain*: mail from a given domain through a dedicated upstream.
   - *Client*: everything from one relay client; a client can also be pinned to
     a route in its profile.

Targets are tried in order. Connection errors, timeouts, TLS failures and
temporary (`4xx`) replies fail over to the next target in the same attempt.
Permanent (`5xx`) replies are final for that recipient unless the route has
*Fail over on permanent errors*. Upstreams that are down are skipped until a
probe succeeds. **Resolve** on the routes page shows which route a given
client, sender and recipient would use, and why.

---

## 8. Sender domains: SPF, DKIM and DMARC

Receivers judge mail from internal systems like any other mail. Publish these
records for each sender domain (here `example.com`):

**SPF** authorizes the upstream's sending infrastructure, not Rhenium (Rhenium
never sends directly to the internet):

```dns
example.com.  IN TXT  "v=spf1 include:_spf.mailprovider.example -all"
```

Use the value your provider documents, merged into your existing SPF record.

**DKIM** proves that the message comes from your domain and was not modified:

1. **Upstream & Routing › DKIM keys › Generate key**: domain `example.com`,
   selector `rh2026a` (any label; include a date so rotations stay readable),
   algorithm RSA-2048 (understood by every receiver) or Ed25519 (shorter; add
   it alongside an RSA key).
2. Publish the TXT record shown, for example
   `rh2026a._domainkey.example.com. IN TXT ( "v=DKIM1; k=rsa; " "p=MIIBIjAN…" )`.
3. **Verify DNS** checks that the published key matches.
4. **Activate**. Rhenium signs every message whose `From:` domain is
   `example.com` or a subdomain without its own active key. With an RSA and an
   Ed25519 key active, messages are signed with both.

Rotate keys once or twice a year: generate a key with a new selector, publish,
verify, activate, then retire the old key after a few days.

**DMARC** tells receivers what to do with mail that fails both checks. Start
with monitoring, then tighten:

```dns
_dmarc.example.com.  IN TXT  "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com"
```

Sender rewriting ([§9](#rewriting)) ensures that appliances which insist on
`root@localhost` still send with an aligned `From:` address.

---

## 9. Relay clients

A relay client is one internal system, or a group of systems with the same
role, that may submit mail. Every session must resolve to exactly one enabled
client before `MAIL FROM` is accepted; everything else is rejected.

### Authentication modes

| Mode | Use when | Behaviour |
|---|---|---|
| Credentials | The system supports SMTP authentication (most do) | `AUTH PLAIN` or `LOGIN` over TLS with the client's user name and password, from any permitted network |
| Source network | The system cannot authenticate (some appliances) | Sessions from the client's networks are attributed to it; the most specific network wins; two network-mode clients cannot claim the same network |
| Both | Authentication is supported and the source is fixed | Credentials *and* a source address inside the client's networks |

Rhenium generates a 32-character password when you create a client that uses
credentials, shows it once, and stores only an Argon2id hash. **Rotate
credentials** generates a new one; the old password stops working immediately.

### Configure the sending system

Every system that sends mail asks for the same values; the names differ:

| Setting | Value |
|---|---|
| SMTP server / smart host / relay host | `relay-01.corp.example.com` |
| Port | `587` with STARTTLS (or `465` with SSL/TLS, or `25` if configured) |
| Encryption | STARTTLS / TLS; "required" where the system offers it |
| Authentication | On, method PLAIN or LOGIN, user name and password of the relay client |
| Sender address | An allowed sender of the client, for example `storage-alerts@example.com` |

Typical profiles:

| System | Suggested profile |
|---|---|
| Hypervisor Cluster | Credentials; allowed sender `virtualization@example.com`; rewrite `invalid_only`, because host-level tools often send as `root@<node>` |
| Storage Array | Both (credentials from the storage management network); allowed sender `storage-alerts@example.com` |
| Edge Firewall | Credentials if supported, otherwise source network with its management address as `/32`; tight per-minute limit |
| Monitoring Engine | Credentials; higher hourly limit; duplicate suppression on (alert loops are common); breaker action quarantine |
| ERP Application | Credentials; allowed senders the application's addresses; start in **sandbox mode** until the output is verified |

Before you switch a system over, use **System & Updates › Test e-mail** to run
a message through the real pipeline as that client: it shows the policy
decision, rewriting, DKIM, the route and the upstream's reply.

### Sender and recipient restrictions

*Allowed senders* is required (unless sender rewriting is configured): the
client may only use these addresses for both the envelope sender and the
`From:` header. Patterns are an exact `address`, a `domain` (exactly that
domain) or `subdomains` (any subdomain, not the domain itself). *Allowed
recipients* is optional; empty means any recipient. Restrict it for systems
that should only mail internal teams.

### Rewriting

| Mode | Effect |
|---|---|
| Off | Addresses are used as sent and must be allowed |
| Rewrite unusable addresses (`invalid_only`) | Addresses with non-public domains (`localhost`, single labels, `.local`, `.lan`, `.internal`, IP literals …) or not allowed for the client are replaced |
| Always rewrite | Every message uses the configured address |

Envelope and header `From:` are configured separately. The display name (for
example `Storage Array (DC1)`) identifies the system in mail clients. With
*Keep original as Reply-To*, a valid original address is preserved as
`Reply-To:`; internal host names are never copied into outbound headers.

### Sandbox mode

A sandbox client goes through the complete pipeline, but messages stop in the
queue in state *Sandbox* instead of being delivered. Inspect them under **Mail
Queue › Sandbox** (headers; the full message after re-authentication) to
verify what a new system sends. Sandbox messages are deleted after the sandbox
retention (7 days).

### Plaintext exceptions

Some appliances cannot use TLS at all. Allowing them requires two steps, on
purpose:

1. In `rhenium.yaml`: `smtp.allow_plaintext_exceptions: true`, then restart.
2. In the client profile: TLS policy *Plaintext allowed* and at least one
   source network.

Plaintext is accepted only from the client's own networks and never with
authentication: such a client should use source-network authentication. The UI
shows a permanent warning for every such client, and System & Updates lists
the exception. Put these systems in a dedicated management network.

### Limits per client

Each client inherits the default limits ([§10](#10-protection-rules)) and can
override them: maximum message size and recipients, messages per minute, hour
and day, duplicate handling and the circuit-breaker action. Empty fields
inherit; `0` for a rate limit means unlimited. The client page shows the
effective values and the current usage.

---

## 10. Protection rules

**Rate limits** stop a single system from exhausting the upstream's quota.
Exceeding one answers `451 4.7.1`; well-behaved systems retry later.

**Duplicate storms:** a failing appliance often sends the same alert in a
loop. Messages with the same normalized subject and recipients count as
copies; after *copies allowed* (default 5) within the window (default 10
minutes), further copies are *suppressed* (accepted and dropped, so the
appliance stops retrying), *deferred* or *rejected*. A summary of each storm is
kept under Protection Rules › Events.

**Circuit breaker:** isolates a client when it misbehaves for five minutes:
rate-limit rejections of three times its per-minute limit, 50 suppressed
duplicates, or 20 % permanent rejections by the upstream (of at least 20
attempts). While the breaker is **open**, new mail from that client is
quarantined (default), deferred or rejected. After the cool-down (15 minutes,
doubling on repeated trips up to 6 hours) the breaker is **half-open**: a few
messages per minute pass as probes, and a clean probe window closes it.

What to do when a breaker opens (you receive an alert if a channel is
configured):

1. **Protection Rules › Circuit breakers** shows the client and the reason.
2. Fix the cause on the sending system (a loop, a misconfigured job).
3. Review **Mail Queue › Quarantined**: release legitimate messages, purge the
   rest.
4. **Reset** the breaker. Resetting does not release quarantined mail.

**Quarantine** a client manually from its page to stop it immediately (for
example during an incident); a manual quarantine never reopens by itself.

---

## 11. Delivery logs and the mail queue

**Delivery Logs** contains one entry per decision and attempt: accepted,
rejected (with the SMTP reply sent to the client), suppressed, quarantined,
sandboxed, delivered, deferred, failed, expired. Search covers sender,
recipient, subject, message ID and responses; filters narrow by time, event,
client, upstream and reply code (`550` or `5xx`). Selecting an entry shows
every event of the same message. Operators can export the current filter as
CSV or NDJSON. Entries are kept for 30 days by default.

**Mail Queue** shows messages by state:

| State | Meaning | Actions |
|---|---|---|
| Active (queued, delivering) | Waiting for or in delivery | |
| Deferred | Temporary failure; next attempt scheduled | Retry now, purge |
| Quarantined | Held by a circuit breaker | Release, purge |
| Dead letter | Undeliverable until the TTL (48 h) expired, or the spool file was damaged | Retry, purge; kept 14 days |
| Failed | Permanently rejected by the upstream | Retry (after fixing the cause), purge |
| Sandbox | From a sandbox client | Purge |
| Delivered | Metadata of delivered messages (bodies are deleted at delivery) | |

Each message shows its recipients, every attempt with upstream, reply, TLS
version and latency, and its headers. Bulk actions apply to a selection or to
all messages matching a filter (up to 1000 at a time).

---

## 12. Alerts and monitoring

### Alert channels

**Protection Rules › Alert channels** sends operational events to
administrators:

| Kind | Notes |
|---|---|
| E-mail | Through the queue's system lane; choose an upstream under *Send through* to bypass routing, so an alert about a route problem does not depend on that route |
| Generic webhook (JSON) | Signed with HMAC-SHA256 (`X-Rhenium-Signature`); payload and verification in [API.md](API.md#alert-webhooks) |
| Slack, Microsoft Teams | Incoming webhook / workflow webhook URLs |

Choose the events per channel (breaker opened and closed, upstream down and
recovered, queue saturation, dead letters, certificate expiry, administrator
lockouts, available updates) and a minimum interval; repeated events within
it are coalesced into one notification that states how many were suppressed.
**Send test** shows the receiver's answer.

### Prometheus and health checks

- Create an API token with the scope `metrics:read` and scrape
  `https://relay-01.corp.example.com:8443/metrics`; configuration, metric list
  and alerting rules are in [API.md](API.md#prometheus-metrics).
- `GET /healthz` returns `200` when the database and the spool are writable
  and the listeners are bound, otherwise `503` with the failing check; `GET
  /livez` returns `200` while the process responds. Both need no
  authentication. `sudo rhenium healthcheck` queries the local instance; it
  reads the listen address from the configuration, so monitoring agents that
  run as their own user pass it with `--url https://127.0.0.1:8443/healthz`.

### Logs

```bash
journalctl -u rhenium -f                                  # live
journalctl -u rhenium --since -1h -o cat | jq 'select(.level == "WARN" or .level == "ERROR")'
journalctl -u rhenium -o cat | jq 'select(.msg == "SMTP rejection")'
```

The audit-chain head is written to the journal every hour (`audit chain
anchor`); forwarding the journal to a central log platform makes later
manipulation of the audit log detectable even by someone with database
access.

---

## 13. Administrators and API tokens

### Roles

| Role | Can |
|---|---|
| Administrator | Everything |
| Operator | View everything except the audit log; queue actions, breaker reset and quarantine, test e-mail |
| Auditor | View everything; read, verify and export the audit log |

Create users under **Security & Audit › Users**. A new user receives a
one-time initial password (shown once), must choose an own password at the
first sign-in and enroll two-factor authentication. Sensitive actions ask for
the password again (valid for 10 minutes).

### API tokens

Tokens are for automation (monitoring, configuration management). Each token
has scopes (`metrics:read`, `read`, `operate`, `configure`), an optional expiry,
and shows when and from where it was last used. Tokens cannot manage users,
tokens, TLS or the sign-in policy, and cannot read the audit log.

### Account recovery from the shell

If an administrator lost the password or the authenticator and no other
administrator can help:

```bash
sudo rhenium admin reset-password admin     # prints a temporary password; change it at sign-in
sudo rhenium admin reset-mfa admin          # removes the TOTP enrollment; enroll again at sign-in
sudo rhenium admin unlock admin             # clears a lockout after failed sign-ins
```

These commands need root on the server, act directly on the database and are
recorded in the audit log.

### Audit log

**Security & Audit › Audit log** lists every change with actor, address,
target and outcome, including rejected attempts. Entries form a keyed hash
chain; **Verify chain** (or `sudo rhenium audit verify`) detects modified,
removed or reordered entries. Auditors can export the log with its MACs.

---

## 14. Backup and restore

### What to back up

| Item | Where | How often |
|---|---|---|
| Master key | `/etc/rhenium/master.key` | Once, offline (password vault, safe). Without it nothing else can be decrypted. |
| Configuration | `/etc/rhenium/rhenium.yaml` (and certificate files if `file` mode is used) | After changes |
| Database | `/var/lib/rhenium/rhenium.db` | Daily, with `rhenium backup` |

The database contains the whole configuration, secrets (encrypted), the audit
log, the delivery log and the queue index. The spool (`/var/lib/rhenium/queue/`)
holds messages in transit; back it up only if you must not lose queued mail
in a total loss of the server.

### Create backups

```bash
sudo install -d -m 0700 -o rhenium -g rhenium /var/backups/rhenium
sudo rhenium backup /var/backups/rhenium/rhenium-$(date +%F).db
```

`rhenium backup` takes a consistent snapshot while the service runs
(`VACUUM INTO`). A daily systemd timer:

```ini
# /etc/systemd/system/rhenium-backup.service
[Unit]
Description=Rhenium Mail Gateway database backup
[Service]
Type=oneshot
ExecStart=/bin/sh -c '/usr/local/bin/rhenium backup /var/backups/rhenium/rhenium-$(date +%%F).db && find /var/backups/rhenium -name "rhenium-20*.db" -mtime +14 -delete'
```

```ini
# /etc/systemd/system/rhenium-backup.timer
[Unit]
Description=Daily Rhenium Mail Gateway backup
[Timer]
OnCalendar=*-*-* 02:30
RandomizedDelaySec=15m
Persistent=true
[Install]
WantedBy=timers.target
```

`sudo systemctl daemon-reload && sudo systemctl enable --now rhenium-backup.timer`.
Copy the backups to another system with your usual backup tooling.

### Restore on the same machine

```bash
sudo systemctl stop rhenium
sudo rm -f /var/lib/rhenium/rhenium.db-wal /var/lib/rhenium/rhenium.db-shm
sudo install -m 0640 -o rhenium -g rhenium /var/backups/rhenium/rhenium-2026-12-01.db /var/lib/rhenium/rhenium.db
sudo systemctl start rhenium
sudo rhenium audit verify
```

At start, Rhenium reconciles the spool with the restored index: messages that
are in the spool but unknown to the backup are moved to
`/var/lib/rhenium/queue/orphans/` (never delivered automatically); messages
the backup knows but whose files are gone move to the dead-letter queue.

### Restore on a new machine

1. Install the same (or a newer) release with `install.sh --no-start`.
2. Replace `/etc/rhenium/master.key` with the original key
   (`rhenium:rhenium 0600`) and `/etc/rhenium/rhenium.yaml` with the backed-up
   file.
3. Restore the database as above and start the service. A wrong master key
   stops the start with *the master key does not match this database*.
4. Update DNS (or move the address) so the systems reach the new server.

### Rotate the master key

```bash
sudo systemctl stop rhenium
sudo rhenium backup /var/backups/rhenium/before-key-rotation.db
sudo rhenium keygen --out /etc/rhenium/master.key.new
sudo rhenium key rotate --new /etc/rhenium/master.key.new
sudo mv /etc/rhenium/master.key.new /etc/rhenium/master.key
sudo chown rhenium:rhenium /etc/rhenium/master.key && sudo chmod 0600 /etc/rhenium/master.key
sudo systemctl start rhenium
```

Back up the new key; backups made before the rotation still need the old key.

---

## 15. Updating

The top bar and **System & Updates** show when a new release is available
(the gateway checks GitHub's release list once a day; set
`update_check.enabled: false` to disable it). Updates are applied on the
server:

```bash
sudo /usr/local/lib/rhenium/update.sh --check     # exit code 10: an update is available
sudo /usr/local/lib/rhenium/update.sh             # latest release
sudo /usr/local/lib/rhenium/update.sh --version v0.2.0
```

`update.sh` verifies the signature and checksum, validates `rhenium.yaml`
with the new version, stops the service (SMTP clients receive `421` and retry
within seconds), writes a database backup to `/var/backups/rhenium/`, installs
the release next to the previous one, applies migrations, starts the service
and waits for `/healthz`. If anything fails, it restores the previous release
and database automatically.

**Rollback** to the previous release at any time:

```bash
sudo /usr/local/lib/rhenium/update.sh --rollback
```

If the newer release migrated the database, the rollback offers to restore
the pre-update backup (changes made since the update are lost; queued mail
stays in the spool).

**Air-gapped networks:** download the archive and signature files on a
connected machine, verify them (§3, option A), copy the extracted directory to
the server and run `sudo ./update.sh --binary ./rhenium` from it.

---

## 16. High availability

Rhenium is a single-node service. For redundancy, run two independent
instances (for example `relay-01` and `relay-02`) with the same relay clients
and upstreams, and configure the sending systems with a primary and a
secondary relay, or publish both addresses under one DNS name. Each instance
queues and retries independently; nothing is shared. Keep the configuration in
sync through the API ([API.md](API.md)) from your configuration management.

---

## 17. Troubleshooting

### SMTP replies

| Reply | Meaning | What to do |
|---|---|---|
| Connection closed before the greeting | Source address not in `smtp.permitted_networks` | Add the network in `rhenium.yaml` and restart |
| `421 4.3.1 Insufficient system storage` | Spool file system below the free-space threshold | Free disk space; check the queue for backlogs |
| `421 4.7.0` / `454 4.7.0 Too many authentication failures` | Wrong password repeated; the address and user are blocked for 15 minutes | Correct the password on the system; wait |
| `530 5.7.0 Must issue a STARTTLS command first` | The client's TLS policy requires TLS | Enable STARTTLS/TLS on the system |
| `530 5.7.0 Authentication required` | No authentication and no network-mode client for this address | Configure credentials, or add the address to a network-mode client |
| `535 5.7.8 Authentication credentials invalid` | Wrong user name or password, a disabled client, or (mode *both*) a source address outside the client's networks | Compare with the client profile; **Test authentication** on the client page |
| `538 5.7.11 Encryption required` | Authentication attempted without TLS | Enable STARTTLS |
| `550 5.7.1 Sender <…> is not permitted for this client` | Envelope sender not allowed after rewriting | Add the sender, or enable rewriting |
| `550 5.7.1 From header address <…> is not permitted` | Header `From:` not allowed | Same as above, for the header |
| `550 5.7.1 Recipient <…> is not permitted` | Recipient restrictions of the client | Extend *Allowed recipients* |
| `550 5.4.4 No route to destination` | No route matches and no default route exists | Create a default route |
| `451 4.7.1 Rate limit exceeded (per minute)` | Client limit reached | The system retries; raise the limit if legitimate |
| `451 4.7.0 Temporarily throttled` / `554 5.7.0 Client suspended by policy` | Circuit breaker open with action defer / reject | §10 |
| `250 2.0.0 Ok: suppressed duplicate` | Duplicate storm suppression | Expected during alert loops; see Protection Rules › Events |
| `552 5.3.4 Message size exceeds …` | Larger than the client or global limit | Raise the limit or reduce attachments |
| `554 5.6.0 Message contains a bare CR or LF` | The system sends lines ending in LF only, which SMTP does not allow (and which smuggling attacks exploit) | Fix the sending software (most have a CRLF option) |
| `554 5.4.6 Routing loop detected` | The message already passed this gateway, or has more than 30 `Received:` lines | Check upstream and routing configuration |

### Common problems

**The web UI does not load.** `systemctl status rhenium`, then
`journalctl -u rhenium -n 50`. *the master key does not match this database*
means a wrong `master.key`; *permission* errors on the key mean it is not
`0600 rhenium:rhenium`. Check the firewall for port 8443.

**Mail stays deferred.** Open the message in the Mail Queue: the last attempt
shows the upstream's reply. Typical causes: wrong upstream credentials
(`535`), the provider's sending limit (`421`/`451`), TLS verification
failures (add the CA bundle; check the upstream's certificate name with
*Test connection*).

**Mail is rejected by receivers (DMARC).** The `From:` domain needs aligned
SPF or DKIM: activate a DKIM key for the domain (§8), and use rewriting so
appliances do not send as `root@localhost`.

**An appliance only supports TLS 1.0/1.1.** Rhenium requires TLS 1.2. Update
the appliance's firmware; as a last resort, use a plaintext exception in an
isolated management network (§9).

**`226/NAMESPACE` in `systemctl status`.** The container cannot create the
sandbox's namespaces; run the installer again (it detects this) or see §3,
LXC containers.

**Two systems behind one NAT address.** Network authentication cannot tell
them apart; use credentials.

### Diagnostics

```bash
rhenium version
sudo rhenium config validate
sudo rhenium healthcheck
sudo rhenium audit verify
journalctl -u rhenium -n 200 --no-pager
openssl s_client -starttls smtp -connect relay-01.corp.example.com:587 -crlf     # EHLO, then QUIT
```

---

## 18. Reference

### Files and directories

| Path | Owner, mode | Contents |
|---|---|---|
| `/usr/local/bin/rhenium` | link | Current release |
| `/usr/local/lib/rhenium/releases/<version>/` | `root`, `0755` | Installed releases (current, previous and one more) |
| `/usr/local/lib/rhenium/update.sh`, `uninstall.sh` | `root`, `0755` | Maintenance scripts |
| `/etc/rhenium/rhenium.yaml` | `root:rhenium`, `0640` | Configuration |
| `/etc/rhenium/master.key` | `rhenium:rhenium`, `0600` | Master key |
| `/var/lib/rhenium/rhenium.db` | `rhenium` | Database (with `-wal`, `-shm`) |
| `/var/lib/rhenium/queue/` | `rhenium`, `0700` | Spool: `msg/`, `tmp/`, `orphans/` |
| `/var/log/rhenium/rhenium.log` | `rhenium` | Optional JSON log |
| `/var/backups/rhenium/` | `rhenium`, `0700` | Pre-update backups |
| `/etc/systemd/system/rhenium.service` | `root`, `0644` | Unit; local changes in `rhenium.service.d/*.conf` |

### Network

| Direction | Port | Purpose |
|---|---|---|
| Inbound | 587/tcp, 465/tcp (25/tcp if configured) | SMTP from internal systems |
| Inbound | 8443/tcp | Web UI, API, metrics, health |
| Inbound | 80/tcp (only with ACME) | HTTP-01 challenges |
| Outbound | upstream ports (587, 465, 25) | Delivery |
| Outbound | 443/tcp to `api.github.com` | Release check (optional) |
| Outbound | 443/tcp | Webhooks, ACME CA (if configured) |
| Outbound | 53 | DNS (DKIM record verification, upstream names) |

### Command line

```text
rhenium [--config FILE] serve | version
rhenium config validate | config ports
rhenium migrate
rhenium healthcheck [--url URL] [--timeout 10s]
rhenium admin setup-token | reset-password USER | reset-mfa USER | unlock USER
rhenium audit verify
rhenium backup FILE
rhenium keygen --out FILE
rhenium key rotate --new FILE
```

The configuration file defaults to `/etc/rhenium/rhenium.yaml`
(`RHENIUM_CONFIG` overrides it). It is readable only by root and the
`rhenium` group, so run the commands that read it with `sudo`; commands that
open the database switch to the `rhenium` user when started as root.

---

## 19. Uninstalling

```bash
sudo /usr/local/lib/rhenium/uninstall.sh            # removes service and binaries; keeps data, configuration, key and backups
sudo /usr/local/lib/rhenium/uninstall.sh --purge    # also deletes data, configuration and the master key (asks first)
```

Firewall rules are left in place; the script prints the commands to remove
them.
