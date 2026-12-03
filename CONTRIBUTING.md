# Contributing to Rhenium Mail Gateway

Thank you for helping. Rhenium relays mail for systems that operators depend
on, so changes are held to a high bar for correctness, security and clarity.
This guide explains how to build, test and submit changes.

- Bugs and feature requests: [GitHub issues](https://github.com/ArgonHC/rhenium-mail-gateway/issues).
- Security problems: **not** as an issue — see [SECURITY.md](SECURITY.md).
- Larger changes (new subsystems, configuration keys, database schema, API
  endpoints): open an issue first to agree on the approach.

## Development setup

Requirements: Go 1.26 or newer, `make`, Node.js 20+ (syntax check of the web
UI only), ShellCheck (installer scripts).

```bash
git clone https://github.com/ArgonHC/rhenium-mail-gateway.git
cd rhenium-mail-gateway
make check        # gofmt, go vet, all tests
make race         # tests with the race detector (needs cgo)
make jscheck      # web UI modules
make build        # ./rhenium
```

### Running a development instance

Rhenium runs unprivileged on high ports with a configuration in a scratch
directory. `.devtmp/` is ignored by Git:

```bash
mkdir -p .devtmp/data .devtmp/log
./rhenium keygen --out .devtmp/master.key
cat > .devtmp/rhenium.yaml <<EOF
instance:
  name: relay-dev
  hostname: localhost
  environment: development
paths:
  data_dir: $PWD/.devtmp/data
  log_dir: $PWD/.devtmp/log
  master_key: $PWD/.devtmp/master.key
smtp:
  listeners:
    - { name: submission, address: "127.0.0.1:2587", tls: starttls }
    - { name: smtps,      address: "127.0.0.1:2465", tls: implicit }
  permitted_networks: [127.0.0.0/8]
http:
  address: "127.0.0.1:8443"
  public_url: https://localhost:8443
logging:
  format: text
  file: { enabled: false }
update_check:
  enabled: false
EOF
./rhenium --config .devtmp/rhenium.yaml admin setup-token
./rhenium --config .devtmp/rhenium.yaml serve
```

Open `https://localhost:8443` (self-signed certificate) and complete the
onboarding with the printed token. For delivery tests, point an upstream at
any local SMTP sink on `127.0.0.1:2525` with TLS set to `none` — the UI marks
this as an exception, which is expected for a development instance.

Run the development instance as your own user. As root, `serve` refuses to
start and administrative commands switch to the `rhenium` service account
(so that files in the data directory keep the right owner); where a root
shell cannot be avoided, for example in a container, set
`RHENIUM_ALLOW_ROOT=1`.

### Offline development

Release builds use `modernc.org/sqlite`, the only third-party module. Where
the Go module proxy is unreachable, the test suite can run against the system
SQLite library through a small cgo driver in `internal/store/devsqlite`,
selected by the build tag `rhenium_devsqlite`:

```bash
# needs a C compiler and libsqlite3 development headers
make dev-test
```

If the Go toolchain in the `go` directive is not available either, use a
copy of `go.mod` that lowers the directive to your local version and pass it
with `-modfile`, for example
`GOTOOLCHAIN=local GOFLAGS=-modfile=/tmp/dev.mod make dev-test`. Do not
commit such changes; CI always tests with `modernc.org/sqlite` and the
toolchain from `go.mod`.

## Repository layout

| Path | Content |
|---|---|
| `cmd/rhenium` | entry point |
| `internal/cli` | command line, administrative commands |
| `internal/app` | wiring of all subsystems, lifecycle, metrics |
| `internal/smtpd`, `internal/ingress` | SMTP server and the submission pipeline |
| `internal/policy`, `internal/rewrite`, `internal/protect` | sender/recipient policy, rewriting, rate limits, duplicate suppression, circuit breaker |
| `internal/queue`, `internal/spool`, `internal/delivery`, `internal/smtpc` | queue, message spool, routing/failover, SMTP client |
| `internal/dkim`, `internal/mailfmt` | DKIM signing and verification, message parsing |
| `internal/store` | SQLite access, migrations (`migrations/*.sql`) |
| `internal/auth`, `internal/passwd`, `internal/vault`, `internal/secrets` | administrators, sessions, TOTP, API tokens, Argon2id, encrypted secrets |
| `internal/audit` | hash-chained audit log |
| `internal/tlsmgr` | certificates, ACME client |
| `internal/alert`, `internal/updatecheck`, `internal/housekeeping` | notifications, release check, retention |
| `internal/web`, `web/` | HTTP server, REST API, embedded web UI |
| `internal/xcrypto` | vendored `golang.org/x/crypto` packages (see its README) |
| `deploy/`, `scripts/` | systemd unit, firewall and MAC profiles, installer |
| `docs/` | documentation |

The architecture is described in [docs/architecture.md](docs/architecture.md).

## Guidelines

**Dependencies.** Rhenium deliberately has one third-party Go module. New
modules need a strong reason (a security-critical primitive that should not
be reimplemented) and an issue discussing it first. The web UI uses no
third-party JavaScript, CSS or fonts loaded from elsewhere.

**Security first.**
- Default to deny. A new option must not weaken a fresh installation; an
  insecure setting must be explicit, visible in the UI and audited.
- Secrets never appear in logs, API responses, exports, audit entries or
  error messages. Store them through `internal/vault`.
- Every state-changing API endpoint checks a permission, writes an audit
  entry and is covered by CSRF/Origin checks (already done by the router —
  do not bypass it).
- Treat everything received over SMTP as hostile: bounded reads, no bare
  CR/LF, no header injection when rewriting.

**Configuration and schema.** New configuration keys need a default, a
validation rule, an entry in `deploy/config/rhenium.example.yaml` and in
[docs/INSTALL.md](docs/INSTALL.md#6-configuration-reference). Schema changes
are new numbered migrations; existing migrations are never edited. A newer
schema is refused by older releases, so a migration must not break rollback
of the binary beyond what the pre-update backup restores.

**Tests.** Every bug fix comes with a test that fails without it. New
features need unit tests and, where they touch the SMTP path, an end-to-end
test in the style of `internal/ingress/e2e_test.go` (real listener, real
upstream sink).
Tests must not depend on the network, wall-clock sleeps longer than a few
milliseconds or test order.

**Web UI.** Follow [docs/design-system.md](docs/design-system.md): existing
tokens and components, both themes, keyboard access, visible focus. Texts
are short, specific and in sentence case; buttons name the action.

**Wording.** Documentation, UI defaults and examples use neutral enterprise
examples — *Hypervisor Cluster*, *Storage Array*, *Edge Firewall*,
*Monitoring Engine*, *ERP Application* — and the reserved domains
`example.com`, `example.net` and `corp.example.com`. Do not name specific
vendor products in examples.

**Code style.** `gofmt`, `go vet` clean; errors wrapped with context; no
panics on input. Exported identifiers and non-obvious code are commented.
Shell scripts pass `shellcheck -S warning` and run under `set -euo pipefail`.

## Pull requests

1. Fork, create a branch from `main`, keep the change focused.
2. Run `make check` (and `make race` for concurrency changes).
3. Update documentation and add a line to the *Unreleased* section of
   [CHANGELOG.md](CHANGELOG.md).
4. Write a commit message that explains *why*, not only *what*.
5. Open the pull request and describe how you tested it. CI must be green.

By contributing you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE).
