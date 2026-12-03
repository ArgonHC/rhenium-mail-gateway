# Hardening guide

Rhenium Mail Gateway is secure by default: TLS 1.2 or newer everywhere,
default-deny relay policy, encrypted secrets, mandatory two-factor
authentication for administrators and a sandboxed systemd service. This guide
covers what the host and its surroundings should add, and which product
settings to review before production.

## Contents

1. [Checklist](#1-checklist)
2. [Network placement](#2-network-placement)
3. [Firewall](#3-firewall)
4. [Automatic security updates](#4-automatic-security-updates)
5. [Time synchronisation](#5-time-synchronisation)
6. [SELinux and AppArmor](#6-selinux-and-apparmor)
7. [The systemd sandbox](#7-the-systemd-sandbox)
8. [TLS](#8-tls)
9. [Administrator access](#9-administrator-access)
10. [Master key and backups](#10-master-key-and-backups)
11. [Relay policy](#11-relay-policy)
12. [Logging, privacy and audit](#12-logging-privacy-and-audit)
13. [Host access](#13-host-access)

---

## 1. Checklist

| | Item | Section |
|---|---|---|
| ☐ | SMTP ports reachable only from internal sending networks; never from the internet | 2, 3 |
| ☐ | Port 8443 reachable only from administrator networks (or a jump host) | 3 |
| ☐ | `smtp.permitted_networks` lists only networks that contain sending systems | 2 |
| ☐ | Automatic security updates enabled | 4 |
| ☐ | Clock synchronised | 5 |
| ☐ | SELinux enforcing (RHEL family) or the AppArmor profile in enforce mode (Debian, Ubuntu, SUSE) | 6 |
| ☐ | A certificate from your CA (or ACME) instead of the self-signed bootstrap certificate | 8 |
| ☐ | Upstream certificate verification on; private CA bundle or SPKI pin for internal upstreams | 8 |
| ☐ | Every administrator has an own account with two-factor authentication; recovery codes stored | 9 |
| ☐ | Least-privilege roles (operators and auditors) and scoped, expiring API tokens | 9 |
| ☐ | Master key backed up offline, separate from database backups | 10 |
| ☐ | `smtp.allow_plaintext_exceptions: false`, or exceptions limited to an isolated management network | 11 |
| ☐ | Narrow allowed senders per client; recipient restrictions where possible | 11 |
| ☐ | Journal forwarded to a central log platform (audit-chain anchors) | 12 |
| ☐ | SSH with keys only; no password logins | 13 |

---

## 2. Network placement

- **Internal only.** Rhenium is an outbound relay. Place it in a server or
  management network that the sending systems can reach, never in a DMZ that
  accepts mail from the internet, and never publish its SMTP ports.
- **`smtp.permitted_networks`** is the first gate: connections from other
  addresses are closed before the SMTP greeting, without revealing anything.
  The default lists loopback and all private ranges; reduce it to the
  networks that actually contain sending systems:

  ```yaml
  smtp:
    permitted_networks:
      - 127.0.0.0/8       # tools on the gateway host
      - 10.20.0.0/16      # server networks
      - 10.30.1.0/24      # network management
  ```

- **Bind addresses.** On hosts with several interfaces, bind the listeners to
  the internal interface (`address: "10.0.0.10:587"`) rather than `0.0.0.0`.
  Bind the web UI to a management interface if one exists.
- **Outbound.** The gateway needs only the upstream ports, DNS, and optionally
  HTTPS to `api.github.com` (release check), webhook receivers and the ACME CA.
  An egress filter that allows exactly these is a strong additional control:
  a compromised host then cannot send mail around the upstream.

---

## 3. Firewall

Open the SMTP ports to the sending networks and the web UI to administrator
networks only.

**firewalld** (RHEL family, SUSE): `install.sh --open-firewall` creates the
service `rhenium` with the configured ports in the default zone. To restrict
sources, use a dedicated zone instead:

```bash
sudo firewall-cmd --permanent --remove-service=rhenium
sudo firewall-cmd --permanent --new-zone=mail-senders
sudo firewall-cmd --permanent --zone=mail-senders --add-source=10.20.0.0/16
sudo firewall-cmd --permanent --zone=mail-senders --add-port=587/tcp --add-port=465/tcp
sudo firewall-cmd --permanent --new-zone=rhenium-admin
sudo firewall-cmd --permanent --zone=rhenium-admin --add-source=10.99.0.0/24
sudo firewall-cmd --permanent --zone=rhenium-admin --add-port=8443/tcp
sudo firewall-cmd --reload
```

**ufw** (Debian, Ubuntu):

```bash
sudo ufw allow from 10.20.0.0/16 to any port 587,465 proto tcp comment 'Rhenium SMTP'
sudo ufw allow from 10.99.0.0/24 to any port 8443 proto tcp comment 'Rhenium web UI'
sudo ufw enable
```

The application profiles in `/etc/ufw/applications.d/rhenium` (installed by
`install.sh --open-firewall`) can be used instead of port numbers:
`ufw allow from 10.20.0.0/16 to any app "Rhenium SMTP"`.

**nftables** (any distribution):

```nft
table inet rhenium {
  chain input {
    type filter hook input priority 0; policy accept;
    tcp dport { 465, 587 } ip saddr != 10.20.0.0/16 drop
    tcp dport 8443 ip saddr != 10.99.0.0/24 drop
  }
}
```

Network firewalls in front of the host should mirror these rules.

---

## 4. Automatic security updates

| Distribution | Setup |
|---|---|
| Debian, Ubuntu | `sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades` |
| RHEL, Rocky, Alma, CentOS Stream | `sudo dnf install dnf-automatic`, set `apply_updates = yes` and `upgrade_type = security` in `/etc/dnf/automatic.conf`, then `sudo systemctl enable --now dnf-automatic.timer` |
| openSUSE Leap, SLES | `sudo zypper install yast2-online-update-configuration` and enable automatic online updates for security patches |

Rhenium itself is a static binary and is updated with `update.sh`
([INSTALL.md §15](INSTALL.md#15-updating)); the web UI shows when a release is
available.

---

## 5. Time synchronisation

TOTP codes, TLS certificate validation, DKIM signature timestamps and log
correlation depend on correct time. Use `systemd-timesyncd` or `chrony`
against your internal time servers and check with
`timedatectl show -p NTPSynchronized`.

---

## 6. SELinux and AppArmor

**SELinux** (RHEL family) can stay enforcing. The installer labels the binaries
under `/usr/local/lib/rhenium/releases/` as `bin_t` with a persistent
`semanage fcontext` rule (install `policycoreutils-python-utils` for it). The
service runs in the `unconfined_service_t` domain and is confined by the
systemd sandbox (§7). Check with:

```bash
ls -Z /usr/local/lib/rhenium/releases/*/rhenium     # …:bin_t:…
ps -eZ | grep rhenium
sudo ausearch -m AVC -ts recent | grep rhenium      # should be empty
```

**AppArmor** (Debian, Ubuntu, SUSE): `install.sh --apparmor` installs
`/etc/apparmor.d/rhenium` in **complain** mode: violations are logged but not
blocked. After a period of normal operation, including an update and a
backup, check the log and enforce the profile:

```bash
sudo journalctl -k | grep 'apparmor="ALLOWED".*profile="rhenium"'   # should be empty
sudo aa-enforce /etc/apparmor.d/rhenium
sudo aa-status | grep rhenium
```

The profile allows reading `/etc/rhenium`, writing `/var/lib/rhenium`,
`/var/log/rhenium` and `/var/backups/rhenium`, TCP and UDP networking, and
nothing else. `update.sh` keeps an enforced profile enforced. If you write
backups to another directory, add it to the profile.

---

## 7. The systemd sandbox

The unit `/etc/systemd/system/rhenium.service` runs the gateway as the
unprivileged user `rhenium` with:

| Setting | Effect |
|---|---|
| `NoNewPrivileges`, empty `CapabilityBoundingSet` | No privilege escalation, no capabilities; only `CAP_NET_BIND_SERVICE` is added by `10-privileged-ports.conf` when a port below 1024 is configured |
| `ProtectSystem=strict`, `ReadWritePaths=/var/lib/rhenium /var/log/rhenium` | The whole file system is read-only except the data and log directories; the service cannot change its configuration, master key or binary |
| `ProtectHome`, `PrivateTmp`, `PrivateDevices` | No access to home directories, a private `/tmp`, no device nodes |
| `ProtectKernel*`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `ProcSubset=pid` | Kernel, cgroup, clock and other processes are out of reach |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute` | Only IP and Unix sockets; no namespaces, realtime scheduling, set-id files or writable executable memory |
| `SystemCallFilter=@system-service ~@privileged @resources`, `SystemCallArchitectures=native` | A system call allow list |
| `UMask=0027`, `LimitCORE=0` | Files are not world-readable; no core dumps with message content or keys |

`systemd-analyze security rhenium` rates the unit. Local changes belong in
drop-ins (`sudo systemctl edit rhenium`), never in the unit file, which
`update.sh` replaces.

The master key can also be supplied as a systemd credential instead of a
file readable by the service user: move it to a root-only location and add a
drop-in with `LoadCredential=master.key:/etc/rhenium/credentials/master.key`
(or `LoadCredentialEncrypted=` with a TPM2-bound credential created by
`systemd-creds encrypt`). Rhenium reads `$CREDENTIALS_DIRECTORY/master.key`
when it exists. Maintenance commands (`rhenium admin …`, `backup`, `migrate`)
then need the key path in `paths.master_key` to stay readable for them, or
must be run with the same credential through `systemd-run -p
LoadCredential=…`.

---

## 8. TLS

**Listeners.** The web UI and the SMTP listeners accept TLS 1.2 and 1.3 only;
TLS 1.2 is limited to ECDHE key exchange with AES-GCM or ChaCha20-Poly1305.
There is no setting to lower this. `AUTH` is offered only after TLS is
established.

**Certificates.** Replace the self-signed bootstrap certificate with one from
your internal CA or through ACME ([INSTALL.md §5](INSTALL.md#5-tls-certificates))
so that sending systems and browsers can verify the gateway. Monitor the
expiry (`rhenium_tls_certificate_expiry_timestamp_seconds`, or the
`tls.certificate_expiring` alert).

**Upstreams.** Keep *Verify certificate* on. For upstreams with internal
certificates, paste the issuing CA into the upstream's *CA bundle* rather than
disabling verification; for an additional guarantee, pin the upstream's
public key (SPKI SHA-256, shown by *Test connection*). Credentials are never
sent without TLS; the database enforces this as well.

**Reverse proxy.** The web UI does not need one. If you put one in front of
it, terminate TLS there with an equally strict configuration, forward to
`https://`, add the proxy's address to `http.trusted_proxies` (so the audit log
records real client addresses) and set `http.public_url`. Do not expose the
UI to the internet through the proxy.

---

## 9. Administrator access

- **Personal accounts.** Create one account per person; never share the
  first administrator account. Disable accounts of people who leave
  (Security & Audit › Users), which also ends their sessions.
- **Two-factor authentication** is required by default (Sign-in policy). Keep
  it on. Recovery codes belong in each person's password manager.
- **Roles.** Use *Operator* for staff who handle the queue and incidents, and
  *Auditor* for review; reserve *Administrator* for the few who change policy.
- **API tokens** get the narrowest scope (`metrics:read` for Prometheus), an
  expiry date, and one token per consumer, so a leaked token can be revoked
  without side effects. The token list shows the last use and address.
- **Sessions** end after 30 minutes of inactivity and 12 hours in total by
  default. Sensitive actions ask for the password again.
- **Login protection.** Ten failed sign-ins from one address block it for 15
  minutes; ten failed sign-ins of one account lock it for 15 minutes and send
  a `security.admin_lockout` alert. Configure an alert channel for it.
- **Break-glass.** `sudo rhenium admin reset-password|reset-mfa|unlock`
  works only with root on the host and is audited; protect root access
  accordingly.

---

## 10. Master key and backups

- `/etc/rhenium/master.key` decrypts every stored secret. Keep one copy
  **offline** (password vault, safe), separately from database backups; a
  database backup without the key reveals no secrets, and the key without the
  database is useless.
- Restrict who can read backups: they contain the configuration, the audit
  log, delivery-log metadata (addresses and, unless disabled, subjects) and
  encrypted secrets.
- **VM snapshots and image backups** contain the master key and the database
  together. Treat them with the same protection as the key itself.
- Rotate the master key when someone who had access to it leaves
  ([INSTALL.md §14](INSTALL.md#rotate-the-master-key)); also rotate the
  upstream passwords and relay-client credentials they could have read.

---

## 11. Relay policy

- **No plaintext.** Leave `smtp.allow_plaintext_exceptions: false`. If an
  appliance cannot use TLS, put it in an isolated management network, give it
  a network-mode client restricted to its own `/32`, and plan its replacement.
- **Narrow senders.** Prefer exact addresses (`storage-alerts@example.com`)
  over whole domains. With `domain` or `subdomains` patterns, a client can send
  as any address in that domain, including executives' addresses; header
  `From:` is checked too, but only against the same list.
- **Rewriting** with a fixed address (*Always rewrite*) removes the sender
  choice from the client entirely; that is the strongest option for systems
  that only send notifications.
- **Recipients.** Restrict systems that should only notify internal teams to
  internal domains; a compromised system then cannot mail external parties.
- **Limits.** Set per-client limits close to the real volume. The defaults
  (60 per minute, 600 per hour, 5000 per day) are generous for appliances.
- **Sandbox first.** Onboard new systems in sandbox mode and review what they
  send before enabling delivery.
- **Credentials.** Generated passwords (32 characters) are better than chosen
  ones. Rotate a client's credentials when the system is replaced or its
  configuration was exposed.

---

## 12. Logging, privacy and audit

- **Subjects** are logged by default; turn *Log subjects* off under System &
  Updates if subjects may contain personal or confidential data.
- **`Received:` header:** `minimal` (default) records only the gateway; `full`
  adds the client's address, which helps upstream troubleshooting but reveals
  internal addressing to recipients; `none` adds no line.
- **Retention:** keep the delivery log only as long as you need it (default 30
  days).
- **Audit log.** Every administrative action and every failed attempt is
  recorded in a keyed hash chain. Forward the journal to a central log
  platform: the hourly `audit chain anchor` lines then allow detecting a
  rewritten chain even by someone with full access to this host. Run
  `sudo rhenium audit verify` regularly, for example from monitoring.

---

## 13. Host access

- SSH with keys only (`PasswordAuthentication no`, `PermitRootLogin no`), from
  administrator networks, ideally through a jump host.
- Few people with sudo; every sudo user can read the master key.
- Do not run other network services on the gateway host. A dedicated small VM
  or container keeps the attack surface and the blast radius small.
