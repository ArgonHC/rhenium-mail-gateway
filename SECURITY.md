# Security policy

Rhenium Mail Gateway sits between internal systems and the outside world and
holds upstream credentials, DKIM keys and the content of every message it
relays. Security reports are handled with priority.

## Supported versions

| Version | Supported |
|---|---|
| Latest 0.x release | Yes |
| Older releases | No — update with `sudo /usr/local/lib/rhenium/update.sh` |

Until 1.0, fixes are released only for the latest minor version.

## Reporting a vulnerability

**Do not open a public issue for security problems.**

Report privately through GitHub:
[Security → Report a vulnerability](https://github.com/ArgonHC/rhenium-mail-gateway/security/advisories/new).

Please include:

- the affected version (`rhenium version`) and distribution;
- the component (SMTP listener, delivery, web UI, API, installer, …);
- steps to reproduce, or a proof of concept;
- the impact as you understand it (for example: unauthenticated relaying,
  privilege escalation from operator to administrator, secret disclosure).

What to expect:

| Step | Target |
|---|---|
| Acknowledgement | within 3 working days |
| Initial assessment and severity | within 10 working days |
| Fix for critical and high severity | as fast as possible, normally within 30 days |
| Public advisory | when the fix is released, crediting the reporter unless they prefer otherwise |

Please give us a reasonable chance to release a fix before disclosing details
publicly. Good-faith research that respects this policy, avoids privacy
violations and service disruption, and does not access data beyond what is
needed to demonstrate the issue will not be pursued.

## Scope

In scope: everything in this repository — the `rhenium` binary, the web UI
and API, the SMTP server and client, the installer, update and uninstall
scripts, the systemd unit, firewall and MAC profiles, and the release
workflow.

Particularly relevant:

- any way to relay mail without authorization (open relay), to send as a
  sender a client is not allowed to use, or to bypass rate limits, duplicate
  suppression or the circuit breaker;
- authentication or authorization bypass, CSRF, XSS, session fixation, MFA
  bypass in the web UI or API;
- disclosure of secrets (upstream passwords, DKIM keys, TOTP seeds, master
  key) to an unprivileged user or through logs, exports or backups;
- SMTP smuggling, header injection or parser issues that change how a
  message is interpreted downstream;
- tampering with the audit log without detection;
- weaknesses in release signing, download verification or the update and
  rollback process.

Out of scope: attacks that require root on the gateway host, denial of
service by volume alone, findings in third-party software (report those
upstream; tell us if Rhenium is affected), missing hardening that is
documented as a residual risk in
[docs/security-model.md](docs/security-model.md#9-out-of-scope-and-residual-risks).

## Verifying a release

Every release publishes `SHA256SUMS`, an Ed25519 signature `SHA256SUMS.sig`,
build provenance and an SBOM. `install.sh` and `update.sh` verify the
signature and checksum before installing and refuse unsigned releases. To
verify manually:

```bash
curl -fsSLO https://raw.githubusercontent.com/ArgonHC/rhenium-mail-gateway/main/deploy/release-signing-key.pub
openssl pkeyutl -verify -pubin -inkey release-signing-key.pub \
  -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig        # OpenSSL 3
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify rhenium-vX.Y.Z-linux-amd64.tar.gz --repo ArgonHC/rhenium-mail-gateway
```

The public key is:

```
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAaTVy1j95dRBamfEpIgGC/+mgFEYwilI7uui8LKZnoTY=
-----END PUBLIC KEY-----
```

## Security design

The threat model, cryptographic design and residual risks are described in
[docs/security-model.md](docs/security-model.md); deployment hardening in
[docs/HARDENING.md](docs/HARDENING.md).
