#!/usr/bin/env bash
# Rhenium Mail Gateway installer. Safe to run again: existing configuration,
# the master key and data are never overwritten.
#
# Supported: Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL, Rocky Linux,
# AlmaLinux and CentOS Stream 9/10, openSUSE Leap and SLES 15.6+ (amd64, arm64).
#
#   sudo ./install.sh                        # from an extracted release archive
#   sudo ./install.sh --version v0.1.0       # download a release from GitHub
#   sudo ./install.sh --binary ./rhenium     # use a binary you built yourself
#   ./install.sh --check-only                # only check the system requirements
#
# Options:
#   --hostname FQDN     host name of this gateway: EHLO name, Received header,
#                       certificate name (default: hostname -f)
#   --non-interactive   do not ask questions
#   --no-start          do not enable/start the service
#   --open-firewall     open Rhenium's ports in an active firewalld or ufw
#   --apparmor          install the AppArmor profile (complain mode)
#   --force             continue on an untested distribution (or replace an
#                       installed version without update.sh)
#   --check-only        print the requirement check and exit
#   --self-test         install download prerequisites and test signature checking
#
# Environment:
#   GITHUB_REPO         repository to download releases from
#                       (default: ArgonHC/rhenium-mail-gateway)
set -euo pipefail

GITHUB_REPO="${GITHUB_REPO:-ArgonHC/rhenium-mail-gateway}"
PREFIX=/usr/local/lib/rhenium
BIN_LINK=/usr/local/bin/rhenium
ETC=/etc/rhenium
CONFIG=$ETC/rhenium.yaml
MASTER_KEY=$ETC/master.key
DATA=/var/lib/rhenium
LOGS=/var/log/rhenium
BACKUPS=/var/backups/rhenium
UNIT=/etc/systemd/system/rhenium.service
DROPIN_DIR=/etc/systemd/system/rhenium.service.d
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

VERSION="" BINARY="" GW_HOST="" INTERACTIVE=1 START=1 FORCE=0 OPEN_FW=0 APPARMOR=0 CHECK_ONLY=0 SELF_TEST=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --hostname) GW_HOST="$2"; shift 2 ;;
    --non-interactive) INTERACTIVE=0; shift ;;
    --no-start) START=0; shift ;;
    --open-firewall) OPEN_FW=1; shift ;;
    --apparmor) APPARMOR=1; shift ;;
    --force) FORCE=1; shift ;;
    --check-only) CHECK_ONLY=1; shift ;;
    --self-test) SELF_TEST=1; shift ;;
    -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ -t 0 ]] || INTERACTIVE=0

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# Release signing key (Ed25519). SHA256SUMS.sig must verify against it.
RELEASE_PUBKEY="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAaTVy1j95dRBamfEpIgGC/+mgFEYwilI7uui8LKZnoTY=
-----END PUBLIC KEY-----"
# Throwaway key and signature for --self-test (signs "rhenium installer self-test\n").
SELFTEST_PUBKEY="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAXTk5JiAqCvLfK7roM0eXvkfGdm2yzaxVTzU3xQbdlag=
-----END PUBLIC KEY-----"
SELFTEST_SIG="PuE5P6G9HAw/hWIWP8JTj8o8y17oTkMA1DVUK9wD8lfCa6tpUui8CqWQNACH+MdKMDdm+TsmchQlqjU2sN96Cg=="

# --- platform detection --------------------------------------------------------------
# Read os-release in subshells: it defines VERSION, which would clash with ours.
OS_ID="$(. /etc/os-release 2>/dev/null && printf '%s' "${ID:-}")"
OS_LIKE="$(. /etc/os-release 2>/dev/null && printf '%s' "${ID_LIKE:-}")"
OS_VER="$(. /etc/os-release 2>/dev/null && printf '%s' "${VERSION_ID:-}")"
OS_NAME="$(. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-unknown}")"
case " $OS_ID $OS_LIKE " in
  *" debian "*|*" ubuntu "*) FAMILY=debian PKG=apt ;;
  *" rhel "*|*" fedora "*|*" centos "*) FAMILY=rhel PKG=dnf ;;
  *" suse "*|*opensuse*|*" sles "*) FAMILY=suse PKG=zypper ;;
  *) FAMILY=other PKG="" ;;
esac
case "$OS_ID" in
  debian) MIN_VER=12 ;;
  ubuntu) MIN_VER=22.04 ;;
  rhel|rocky|almalinux|centos) MIN_VER=9 ;;
  opensuse-leap|sles) MIN_VER=15.6 ;;
  *) MIN_VER="" ;;
esac

ver_ge() {   # $1 >= $2 for dotted numbers
  local -a a b; local i x y
  IFS=. read -ra a <<<"$1"; IFS=. read -ra b <<<"$2"
  for ((i = 0; i < ${#b[@]}; i++)); do
    x="${a[i]:-0}"; y="${b[i]:-0}"; x="${x%%[!0-9]*}"; y="${y%%[!0-9]*}"
    ((10#${x:-0} > 10#${y:-0})) && return 0
    ((10#${x:-0} < 10#${y:-0})) && return 1
  done
  return 0
}
SUPPORTED=0
[[ -n "$MIN_VER" && -n "$OS_VER" ]] && ver_ge "$OS_VER" "$MIN_VER" && SUPPORTED=1
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) ARCH="" ;;
esac
SYSTEMD_VER=0
if command -v systemctl >/dev/null; then
  read -r _ SYSTEMD_VER _ < <(systemctl --version 2>/dev/null | head -n1) || true
  SYSTEMD_VER="${SYSTEMD_VER%%[!0-9]*}"; SYSTEMD_VER="${SYSTEMD_VER:-0}"
fi

pkg_install() {
  say "installing $* ($PKG)"
  case "$PKG" in
    apt) export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq --no-install-recommends "$@" ;;
    dnf) dnf install -y -q "$@" ;;
    zypper) zypper --non-interactive --quiet install --no-recommends "$@" ;;
    *) die "please install these packages yourself: $*" ;;
  esac
}

find_openssl3() {
  local o
  for o in openssl openssl-3 openssl3; do
    command -v "$o" >/dev/null && "$o" version 2>/dev/null | grep -q '^OpenSSL [3-9]' && { printf '%s' "$o"; return 0; }
  done
  return 1
}

# Tools needed to download and verify a release.
OPENSSL=""
ensure_download_tools() {
  local need=()
  command -v curl >/dev/null || need+=(curl)
  command -v tar >/dev/null || need+=(tar)
  command -v gzip >/dev/null || need+=(gzip)
  [[ "$PKG" == apt && ! -e /etc/ssl/certs/ca-certificates.crt ]] && need+=(ca-certificates)
  if ! find_openssl3 >/dev/null; then
    # SUSE 15 ships OpenSSL 1.1 as "openssl"; OpenSSL 3 comes as openssl-3.
    if [[ "$FAMILY" == suse ]]; then need+=(openssl-3); else need+=(openssl); fi
  fi
  if ((${#need[@]})); then pkg_install "${need[@]}"; fi
  OPENSSL="$(find_openssl3)" || die "OpenSSL 3 is required to verify release signatures (Ed25519)"
}

verify_sig() {   # pubkey-file data-file sig-file
  "$OPENSSL" pkeyutl -verify -pubin -inkey "$1" -rawin -in "$2" -sigfile "$3" >/dev/null 2>&1
}

same_file() { [[ -f "$1" && -f "$2" ]] && [[ "$(sha256sum <"$1")" == "$(sha256sum <"$2")" ]]; }

latest_release() {
  local json tag
  json="$(curl -fsSL "https://api.github.com/repos/$GITHUB_REPO/releases/latest" 2>/dev/null)" || true
  tag="$(printf '%s' "$json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  [[ -n "$tag" ]] || die "no published release found at https://github.com/$GITHUB_REPO/releases
       (a tag alone is not enough: the release workflow must have finished successfully).
       Check https://github.com/$GITHUB_REPO/actions, or install from source / with --binary."
  printf '%s' "$tag"
}

fetch_release() {   # $1 = version, $2 = target dir; prints the extracted binary path
  local ver="$1" dir="$2" archive="rhenium-$1-linux-$ARCH.tar.gz" base="https://github.com/$GITHUB_REPO/releases/download/$1" f
  say "downloading $archive" >&2
  curl -fsSL -o "$dir/$archive" "$base/$archive" || die "download failed: $base/$archive
       Does release $ver exist with assets? See https://github.com/$GITHUB_REPO/releases"
  curl -fsSL -o "$dir/SHA256SUMS" "$base/SHA256SUMS" || die "SHA256SUMS missing in release $ver"
  curl -fsSL -o "$dir/SHA256SUMS.sig" "$base/SHA256SUMS.sig" || die "release $ver has no SHA256SUMS.sig; refusing to install an unsigned release"
  printf '%s\n' "$RELEASE_PUBKEY" > "$dir/release.pub"
  verify_sig "$dir/release.pub" "$dir/SHA256SUMS" "$dir/SHA256SUMS.sig" \
    || die "the signature of SHA256SUMS is INVALID - do not install this release"
  say "release signature verified" >&2
  (cd "$dir" && grep " $archive\$" SHA256SUMS | sha256sum -c --quiet -) || die "checksum mismatch for $archive"
  say "SHA-256 checksum of $archive verified" >&2
  tar -xzf "$dir/$archive" -C "$dir"
  for f in "$dir"/*/rhenium "$dir"/rhenium; do
    [[ -f "$f" && -x "$f" ]] && { printf '%s' "$f"; return 0; }
  done
  die "no rhenium binary in $archive"
}

# Ports of the configured listeners (defaults if there is no configuration yet).
listen_ports() {
  if [[ -f "$CONFIG" && -x "$BIN_LINK" ]] && "$BIN_LINK" --config "$CONFIG" config ports >/dev/null 2>&1; then
    "$BIN_LINK" --config "$CONFIG" config ports | tr '\n' ' '
  elif [[ -f "$CONFIG" && -n "${REL:-}" && -x "${REL:-}/rhenium" ]]; then
    "$REL/rhenium" --config "$CONFIG" config ports | tr '\n' ' '
  else
    echo "587 465 8443"
  fi
}

active_firewall() {
  if systemctl is-active --quiet firewalld 2>/dev/null; then echo firewalld
  elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then echo ufw
  fi
}

firewalld_service() {   # ports -> /etc/firewalld/services/rhenium.xml
  local p
  {
    echo '<?xml version="1.0" encoding="utf-8"?>'
    echo '<!-- Written by install.sh from the listeners in /etc/rhenium/rhenium.yaml. -->'
    echo '<service>'
    echo '  <short>Rhenium Mail Gateway</short>'
    echo '  <description>Outbound SMTP relay: SMTP listeners and the HTTPS web UI and API.</description>'
    for p in "$@"; do echo "  <port protocol=\"tcp\" port=\"$p\"/>"; done
    echo '</service>'
  } > /etc/firewalld/services/rhenium.xml
}

ufw_profile() {   # ports -> /etc/ufw/applications.d/rhenium
  local IFS=,
  install -d -m 0755 /etc/ufw/applications.d
  printf '[Rhenium]\ntitle=Rhenium Mail Gateway\ndescription=SMTP listeners and the HTTPS web UI and API\nports=%s/tcp\n' "$*" > /etc/ufw/applications.d/rhenium
}

open_firewall() {   # $1 = firewall, rest = ports
  local fw="$1"; shift
  case "$fw" in
    firewalld) firewalld_service "$@"; firewall-cmd --quiet --reload; firewall-cmd --quiet --permanent --add-service=rhenium; firewall-cmd --quiet --reload ;;
    ufw) ufw_profile "$@"; ufw app update Rhenium >/dev/null 2>&1 || true; ufw allow Rhenium >/dev/null ;;
  esac
}

firewall_cmds() {   # $1 = firewall, rest = ports
  local fw="$1" p; shift
  case "$fw" in
    firewalld) for p in "$@"; do echo "firewall-cmd --permanent --add-port=$p/tcp"; done; echo "firewall-cmd --reload" ;;
    ufw) for p in "$@"; do echo "ufw allow from 10.0.0.0/8 to any port $p proto tcp"; done ;;
  esac
}

sandbox_test() {   # 0 if systemd can set up the namespaces of the hardened unit
  systemd-run --quiet --wait --collect -p PrivateTmp=yes -p ProtectSystem=strict -p ProtectHome=yes \
    -p PrivateDevices=yes -p ProtectKernelTunables=yes /bin/true >/dev/null 2>&1
}

apparmor_enabled() { [[ -r /sys/module/apparmor/parameters/enabled ]] && [[ "$(cat /sys/module/apparmor/parameters/enabled)" == Y ]]; }

port_user() { ss -Htlnp "sport = :$1" 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -n1; }

# --- --check-only ------------------------------------------------------------------------------
if [[ $CHECK_ONLY -eq 1 ]]; then
  PROBLEMS=0
  row() {   # status text
    local mark
    case "$1" in ok) mark='\033[1;32m ok \033[0m' ;; warn) mark='\033[1;33mWARN\033[0m' ;; fail) mark='\033[1;31mFAIL\033[0m'; PROBLEMS=$((PROBLEMS + 1)) ;; *) mark='\033[1;34mnote\033[0m' ;; esac
    printf "[$mark] %s\n" "$2"
  }
  echo "Rhenium Mail Gateway system requirements"
  if [[ $SUPPORTED -eq 1 ]]; then row ok "operating system: $OS_NAME"
  elif [[ "$FAMILY" != other ]]; then row warn "operating system: $OS_NAME is not tested (use --force; supported: Debian 12+, Ubuntu 22.04+, RHEL/Rocky/Alma/CentOS Stream 9+, openSUSE Leap/SLES 15.6+)"
  else row fail "operating system: $OS_NAME is not supported (use --force to try anyway)"; fi
  [[ -n "$ARCH" ]] && row ok "architecture: $(uname -m)" || row fail "architecture $(uname -m) is not supported (amd64 and arm64 only)"
  if [[ -d /run/systemd/system ]]; then
    if ((SYSTEMD_VER >= 247)); then row ok "systemd $SYSTEMD_VER"
    else row fail "systemd $SYSTEMD_VER is too old (247 or newer required)"; fi
  else
    row fail "systemd is not running as init system"
  fi
  MEM_KB="$(sed -n 's/^MemTotal: *\([0-9]*\).*/\1/p' /proc/meminfo 2>/dev/null)"
  if ((${MEM_KB:-0} >= 900000)); then row ok "memory: $((MEM_KB / 1024)) MB"
  elif ((${MEM_KB:-0} >= 450000)); then row warn "memory: $((MEM_KB / 1024)) MB (works; 1 GB recommended)"
  else row fail "memory: $((${MEM_KB:-0} / 1024)) MB (at least 512 MB required)"; fi
  FREE_KB=0; read -r _ _ _ FREE_KB _ < <(df -Pk "$(dirname "$DATA")" 2>/dev/null | tail -n1) || true
  if ((${FREE_KB:-0} >= 5000000)); then row ok "disk: $((FREE_KB / 1024)) MB free in $(dirname "$DATA")"
  else row warn "disk: $((${FREE_KB:-0} / 1024)) MB free in $(dirname "$DATA") (5 GB recommended: the mail queue, delivery log and backups)"; fi
  if O="$(find_openssl3)"; then row ok "$("$O" version | cut -d' ' -f1-2) for release signature checks"
  else row note "OpenSSL 3 missing - the installer installs it when downloading a release"; fi
  command -v curl >/dev/null && row ok "curl" || row note "curl missing - the installer installs it when downloading a release"
  if command -v getenforce >/dev/null && [[ "$(getenforce 2>/dev/null)" == Enforcing ]]; then
    command -v semanage >/dev/null && row ok "SELinux enforcing; the binary is labelled bin_t" \
      || row warn "SELinux enforcing but semanage is missing: install policycoreutils-python-utils for a persistent label (chcon is used otherwise)"
  fi
  apparmor_enabled && row note "AppArmor is enabled: install.sh --apparmor installs a profile (complain mode, see docs/HARDENING.md)"
  if command -v timedatectl >/dev/null && [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == yes ]]; then row ok "clock synchronised"
  else row warn "clock not (yet) synchronised: TLS certificates, TOTP codes and DKIM signatures depend on correct time"; fi
  read -ra PORTS <<<"$(listen_ports)"
  if command -v ss >/dev/null; then
    for p in "${PORTS[@]}"; do
      if [[ -n "$(ss -Htln "sport = :$p" 2>/dev/null)" ]]; then
        u="$(port_user "$p")"
        if [[ "$u" == rhenium ]]; then row note "port $p is in use by Rhenium"
        else row warn "port $p is in use by another service${u:+: $u} (a local MTA on 25/465/587 must be reconfigured or removed)"; fi
      else row ok "port $p/tcp free"; fi
    done
  fi
  FW="$(active_firewall)"
  [[ -n "$FW" ]] && row note "$FW is active: ports ${PORTS[*]} must be opened for internal networks (install.sh --open-firewall does it)"
  CT="$(systemd-detect-virt --container 2>/dev/null || true)"
  if [[ -n "$CT" && "$CT" != none ]]; then
    if [[ $EUID -eq 0 ]] && command -v systemd-run >/dev/null; then
      sandbox_test && row ok "$CT container: systemd sandboxing works" \
        || row warn "$CT container without nesting: the installer relaxes the sandbox (better: enable nesting for the container)"
    else
      row note "$CT container (run as root to test systemd sandboxing)"
    fi
  fi
  echo
  if [[ $PROBLEMS -gt 0 ]]; then echo "$PROBLEMS requirement(s) not met."; exit 1; fi
  echo "This system can run Rhenium Mail Gateway."
  exit 0
fi

[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# --- --self-test -------------------------------------------------------------------------------
if [[ $SELF_TEST -eq 1 ]]; then
  [[ "$FAMILY" != other ]] || die "unknown distribution $OS_NAME"
  ensure_download_tools
  printf '%s\n' "$SELFTEST_PUBKEY" > "$TMP/t.pub"
  printf 'rhenium installer self-test\n' > "$TMP/t.msg"
  printf '%s' "$SELFTEST_SIG" | base64 -d > "$TMP/t.sig"
  verify_sig "$TMP/t.pub" "$TMP/t.msg" "$TMP/t.sig" || die "signature verification fails with $("$OPENSSL" version)"
  printf 'tampered\n' > "$TMP/t.msg"
  if verify_sig "$TMP/t.pub" "$TMP/t.msg" "$TMP/t.sig"; then die "signature verification accepted a modified file"; fi
  say "self-test passed on $OS_NAME (family $FAMILY, $PKG, supported: $SUPPORTED, $("$OPENSSL" version | cut -d' ' -f1-2))"
  exit 0
fi

# --- 1. platform checks --------------------------------------------------------------------------
[[ -n "$ARCH" ]] || die "unsupported architecture $(uname -m) (amd64 and arm64 only)"
[[ -d /run/systemd/system ]] || die "systemd must be the init system (Rhenium runs as a systemd service)"
((SYSTEMD_VER >= 247)) || die "systemd $SYSTEMD_VER is too old (247 or newer required)"
if [[ $SUPPORTED -eq 0 ]]; then
  [[ $FORCE -eq 1 ]] || die "$OS_NAME is not a tested distribution (Debian 12+, Ubuntu 22.04+, RHEL/Rocky/Alma/CentOS Stream 9+,
       openSUSE Leap/SLES 15.6+). Run with --check-only for details or --force to continue anyway."
  warn "untested distribution $OS_NAME, continuing because of --force"
fi
say "platform: $OS_NAME ($FAMILY), systemd $SYSTEMD_VER, $ARCH"

# --- 2. obtain the binary --------------------------------------------------------------------------
if [[ -z "$BINARY" && -z "$VERSION" && -x "$SELF_DIR/rhenium" && -f "$SELF_DIR/rhenium.service" ]]; then
  BINARY="$SELF_DIR/rhenium"                       # extracted release archive
elif [[ -z "$BINARY" && -z "$VERSION" && -x "$SELF_DIR/../rhenium" && -f "$SELF_DIR/../go.mod" ]]; then
  BINARY="$SELF_DIR/../rhenium"                    # repository checkout after 'make build'
fi
if [[ -z "$BINARY" ]]; then
  ensure_download_tools
  [[ -n "$VERSION" ]] || VERSION="$(latest_release)"
  BINARY="$(fetch_release "$VERSION" "$TMP")"
  SELF_DIR="$(dirname "$BINARY")"
fi
[[ -x "$BINARY" ]] || die "binary $BINARY not found or not executable"
"$BINARY" version >/dev/null || die "$BINARY does not run on this machine"
NEW_VERSION="$("$BINARY" version | awk '{print $4}')"
[[ "$NEW_VERSION" == v* ]] || die "cannot read the version of $BINARY"

# Files shipped next to the installer (release archive) or in the repository.
asset() {
  local d
  for d in "$SELF_DIR" "$SELF_DIR/deploy/$2" "$SELF_DIR/../deploy/$2" "$SELF_DIR/scripts" "$SELF_DIR/../scripts"; do
    [[ -f "$d/$1" ]] && { printf '%s' "$d/$1"; return 0; }
  done
  return 1
}

# --- 3. user and directories -------------------------------------------------------------------------
if ! id rhenium >/dev/null 2>&1; then
  say "creating system user rhenium"
  NOLOGIN="$(command -v nologin || echo /usr/sbin/nologin)"
  getent group rhenium >/dev/null || groupadd --system rhenium
  useradd --system --gid rhenium --home-dir "$DATA" --no-create-home --shell "$NOLOGIN" --comment "Rhenium Mail Gateway" rhenium
fi
install -d -m 0755 -o root -g root "$PREFIX" "$PREFIX/releases"
install -d -m 0750 -o root -g rhenium "$ETC"
install -d -m 0750 -o rhenium -g rhenium "$DATA" "$LOGS"
install -d -m 0700 -o rhenium -g rhenium "$BACKUPS"

# --- 4. install the release ----------------------------------------------------------------------------
if [[ -L "$PREFIX/current" ]]; then
  CUR_VERSION="$(basename "$(readlink -f "$PREFIX/current")")"
  if [[ "$CUR_VERSION" != "$NEW_VERSION" && $FORCE -eq 0 ]]; then
    die "rhenium $CUR_VERSION is installed; use $PREFIX/update.sh to change versions (backup, migration and rollback included)"
  fi
fi
REL="$PREFIX/releases/$NEW_VERSION"
if ! same_file "$BINARY" "$REL/rhenium"; then
  say "installing rhenium $NEW_VERSION to $REL"
  install -d -m 0755 "$REL"
  install -m 0755 "$BINARY" "$REL/rhenium"
fi
ln -sfn "$REL" "$PREFIX/current"
ln -sfn "$PREFIX/current/rhenium" "$BIN_LINK"
for s in update.sh uninstall.sh; do
  if f="$(asset "$s" .)"; then install -m 0755 "$f" "$PREFIX/$s"; fi
done

# SELinux (RHEL family): label the binary bin_t so systemd may execute it.
if command -v selinuxenabled >/dev/null && selinuxenabled; then
  if command -v semanage >/dev/null; then
    semanage fcontext -a -t bin_t "$PREFIX/releases/[^/]+/rhenium" 2>/dev/null \
      || semanage fcontext -m -t bin_t "$PREFIX/releases/[^/]+/rhenium" 2>/dev/null || true
    restorecon -R "$PREFIX"
  else
    chcon -t bin_t "$REL/rhenium"
    warn "semanage not found: SELinux label set with chcon (lost on a full relabel)."
    warn "Install policycoreutils-python-utils and run install.sh again for a permanent rule."
  fi
  restorecon -R "$ETC" "$DATA" "$LOGS" "$BACKUPS" 2>/dev/null || true
  say "SELinux: labelled $REL/rhenium as bin_t"
fi

# --- 5. master key (never overwritten) -----------------------------------------------------------------
if [[ ! -f "$MASTER_KEY" ]]; then
  "$REL/rhenium" keygen --out "$MASTER_KEY" >/dev/null
  say "generated the master key $MASTER_KEY"
  warn "back up $MASTER_KEY now (offline): without it, stored secrets and backups cannot be decrypted"
else
  say "keeping the existing master key"
fi
chown rhenium:rhenium "$MASTER_KEY"
chmod 0600 "$MASTER_KEY"

# --- 6. configuration (never overwritten) ---------------------------------------------------------------
if [[ ! -f "$CONFIG" ]]; then
  if [[ -z "$GW_HOST" ]]; then
    GW_HOST="$(hostname -f 2>/dev/null || hostname 2>/dev/null || cat /proc/sys/kernel/hostname)"
    if [[ $INTERACTIVE -eq 1 ]]; then
      read -r -p "Fully qualified host name of this gateway (EHLO name, certificate) [$GW_HOST]: " ans
      GW_HOST="${ans:-$GW_HOST}"
    fi
  fi
  [[ "$GW_HOST" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || die "invalid --hostname '$GW_HOST'"
  [[ "$GW_HOST" == *.* ]] || warn "'$GW_HOST' is not fully qualified; upstreams may reject the EHLO name (set instance.hostname in $CONFIG)"
  TEMPLATE="$(asset rhenium.example.yaml config)" || die "rhenium.example.yaml not found next to the installer"
  SHORT="${GW_HOST%%.*}"
  say "writing $CONFIG (hostname $GW_HOST)"
  sed -e "s/^\(  name: \)relay-01\b/\1$SHORT/" \
      -e "s/^\(  hostname: \)relay-01\.corp\.example\.com/\1$GW_HOST/" \
      -e "s/^\(  domains: \)\[relay-01\.corp\.example\.com\]/\1[$GW_HOST]/" "$TEMPLATE" > "$TMP/rhenium.yaml"
  install -m 0640 -o root -g rhenium "$TMP/rhenium.yaml" "$CONFIG"
else
  say "keeping existing $CONFIG"
fi
"$REL/rhenium" --config "$CONFIG" config validate >/dev/null || die "$CONFIG is not valid; fix it and run install.sh again"

# --- 7. systemd unit ------------------------------------------------------------------------------------------
UNIT_SRC="$(asset rhenium.service systemd)" || die "rhenium.service not found next to the installer"
if ! same_file "$UNIT_SRC" "$UNIT"; then
  say "installing $UNIT (local changes belong in $DROPIN_DIR/*.conf)"
  install -m 0644 "$UNIT_SRC" "$UNIT"
fi
read -ra PORTS <<<"$(listen_ports)"
LOW=0
for p in "${PORTS[@]}"; do ((p < 1024)) && LOW=1; done
if [[ $LOW -eq 1 ]]; then
  CAP_SRC="$(asset 10-privileged-ports.conf systemd)" || die "10-privileged-ports.conf not found next to the installer"
  install -d -m 0755 "$DROPIN_DIR"
  install -m 0644 "$CAP_SRC" "$DROPIN_DIR/10-privileged-ports.conf"
  say "ports below 1024 configured: the service gets CAP_NET_BIND_SERVICE (and no other capability)"
elif [[ -f "$DROPIN_DIR/10-privileged-ports.conf" ]]; then
  rm -f "$DROPIN_DIR/10-privileged-ports.conf"
  say "no port below 1024 configured: removed CAP_NET_BIND_SERVICE"
fi
systemctl daemon-reload

# Containers without nesting cannot create the mount namespaces of the
# hardened unit ("226/NAMESPACE"). Test it and relax the sandbox if needed.
CONTAINER="$(systemd-detect-virt --container 2>/dev/null || true)"
if command -v systemd-run >/dev/null && [[ -n "$CONTAINER" && "$CONTAINER" != "none" ]]; then
  if ! sandbox_test; then
    warn "systemd sandboxing is not available in this $CONTAINER container (nesting disabled?)."
    warn "Installing $DROPIN_DIR/lxc.conf with a relaxed sandbox. Better: enable nesting for the container,"
    warn "restart it and delete lxc.conf."
    install -d -m 0755 "$DROPIN_DIR"
    cat > "$DROPIN_DIR/lxc.conf" <<'EOF2'
# Written by install.sh: this container cannot set up mount namespaces.
# Remove this file after enabling nesting for the container.
[Service]
ProtectSystem=no
ProtectHome=no
PrivateTmp=no
PrivateDevices=no
ProtectKernelTunables=no
ProtectKernelModules=no
ProtectKernelLogs=no
ProtectControlGroups=no
ProtectClock=no
ProtectHostname=no
ProtectProc=default
ProcSubset=all
ReadWritePaths=
ReadOnlyPaths=
EOF2
    systemctl daemon-reload
  elif [[ -f "$DROPIN_DIR/lxc.conf" ]]; then
    say "systemd sandboxing works now; you can delete $DROPIN_DIR/lxc.conf"
  fi
fi

# --- 8. AppArmor (optional) -----------------------------------------------------------------------------------
if [[ $APPARMOR -eq 1 ]]; then
  if apparmor_enabled && command -v apparmor_parser >/dev/null; then
    AA_SRC="$(asset rhenium.apparmor apparmor)" || die "AppArmor profile not found next to the installer"
    install -m 0644 "$AA_SRC" /etc/apparmor.d/rhenium
    apparmor_parser -r /etc/apparmor.d/rhenium
    say "AppArmor profile installed in complain mode; enforce it after a test period: sudo aa-enforce /etc/apparmor.d/rhenium"
  else
    warn "--apparmor: AppArmor is not enabled on this host (or apparmor_parser is missing); skipped"
  fi
fi

# --- 9. database ----------------------------------------------------------------------------------------------
say "initialising the database"
WAS_ACTIVE=0
systemctl is-active --quiet rhenium && WAS_ACTIVE=1
"$REL/rhenium" --config "$CONFIG" migrate >/dev/null || die "database initialisation failed"

# --- 10. firewall ---------------------------------------------------------------------------------------------
FW="$(active_firewall)"
if [[ -n "$FW" ]]; then
  if [[ $OPEN_FW -eq 0 && $INTERACTIVE -eq 1 ]]; then
    read -r -p "$FW is active. Open TCP ports ${PORTS[*]} for Rhenium? [Y/n] " ans
    [[ "${ans:-y}" =~ ^[Yy]$ ]] && OPEN_FW=1
  fi
  if [[ $OPEN_FW -eq 1 ]]; then
    open_firewall "$FW" "${PORTS[@]}"
    say "$FW: opened ${PORTS[*]/%//tcp}; restrict the sources to your internal networks (docs/HARDENING.md)"
  else
    warn "$FW is active and Rhenium's ports are probably blocked. Open them for your internal networks, for example:"
    firewall_cmds "$FW" "${PORTS[@]}" | sed 's/^/    sudo /' >&2
  fi
fi

# --- 11. start ------------------------------------------------------------------------------------------------
if [[ $START -eq 1 ]]; then
  systemctl enable --quiet rhenium
  systemctl restart rhenium
  for _ in {1..30}; do "$BIN_LINK" --config "$CONFIG" healthcheck >/dev/null 2>&1 && break; sleep 1; done
  if ! "$BIN_LINK" --config "$CONFIG" healthcheck >/dev/null 2>&1; then
    journalctl -u rhenium -n 30 --no-pager || true
    die "the service did not become ready; see journalctl -u rhenium"
  fi
  say "service started"
elif [[ $WAS_ACTIVE -eq 1 ]]; then
  systemctl restart rhenium
fi

# --- 12. first administrator --------------------------------------------------------------------------------------
TOKEN_OUT=""
if TOKEN_OUT="$("$BIN_LINK" --config "$CONFIG" admin setup-token 2>/dev/null)"; then :; else TOKEN_OUT=""; fi
WEB_ADDR="$(sed -n 's/^  address: *"\{0,1\}\([^" #]*\)"\{0,1\}.*/\1/p' "$CONFIG" | tail -n1)"
WEB_HOST="$(sed -n 's/^  hostname: *\([^ #]*\).*/\1/p' "$CONFIG" | head -n1)"
WEB_URL="$(sed -n 's/^  public_url: *"\{0,1\}\([^" #]*\)"\{0,1\}.*/\1/p' "$CONFIG" | head -n1)"
[[ -n "$WEB_URL" ]] || WEB_URL="https://$WEB_HOST:${WEB_ADDR##*:}"

cat <<EOF

Rhenium Mail Gateway $NEW_VERSION is installed on $OS_NAME.
  Web UI:        $WEB_URL
  Ports:         ${PORTS[*]/%//tcp}
  Configuration: $CONFIG
  Master key:    $MASTER_KEY   (back it up offline; it decrypts stored secrets and backups)
  Data:          $DATA   Backups: $BACKUPS
  Logs:          journalctl -u rhenium -f
  Health:        sudo rhenium healthcheck
  Updates:       sudo $PREFIX/update.sh   (System & Updates shows when a release is available)
EOF
if [[ -n "$TOKEN_OUT" ]]; then
  echo
  printf '%s\n' "$TOKEN_OUT" | sed 's/^/  /'
  echo "  Two-factor authentication is set up right after the first sign-in."
fi
echo
echo "The gateway uses a self-signed certificate until you upload one or enable ACME (Security & Audit)."
