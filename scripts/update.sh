#!/usr/bin/env bash
# Rhenium Mail Gateway updater: verify -> backup -> install -> migrate ->
# restart -> health check, with automatic rollback if the new version does
# not come up.
#
#   sudo /usr/local/lib/rhenium/update.sh                     # latest GitHub release
#   sudo /usr/local/lib/rhenium/update.sh --version v0.2.0
#   sudo /usr/local/lib/rhenium/update.sh --binary ./rhenium  # self-built binary
#   sudo /usr/local/lib/rhenium/update.sh --check             # only report whether an update exists
#   sudo /usr/local/lib/rhenium/update.sh --rollback          # go back to the previous release
#
# Options: -y/--yes (no questions). Environment: GITHUB_REPO (default
# ArgonHC/rhenium-mail-gateway). Works on every distribution install.sh supports.
set -euo pipefail

GITHUB_REPO="${GITHUB_REPO:-ArgonHC/rhenium-mail-gateway}"
PREFIX=/usr/local/lib/rhenium
BIN_LINK=/usr/local/bin/rhenium
ETC=/etc/rhenium
CONFIG=$ETC/rhenium.yaml
DATA=/var/lib/rhenium
BACKUPS=/var/backups/rhenium
UNIT=/etc/systemd/system/rhenium.service
DROPIN_DIR=/etc/systemd/system/rhenium.service.d
KEEP_RELEASES=3
KEEP_BACKUPS=5

VERSION="" BINARY="" ROLLBACK=0 CHECK=0 YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --rollback) ROLLBACK=1; shift ;;
    --check) CHECK=1; shift ;;
    -y|--yes) YES=1; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ -t 0 ]] || YES=1

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root"

# Release signing key (Ed25519). SHA256SUMS.sig must verify against it.
RELEASE_PUBKEY="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAaTVy1j95dRBamfEpIgGC/+mgFEYwilI7uui8LKZnoTY=
-----END PUBLIC KEY-----"

OS_ID="$(. /etc/os-release 2>/dev/null && printf '%s' "${ID:-}")"
OS_LIKE="$(. /etc/os-release 2>/dev/null && printf '%s' "${ID_LIKE:-}")"
case " $OS_ID $OS_LIKE " in
  *" debian "*|*" ubuntu "*) PKG=apt ;;
  *" rhel "*|*" fedora "*|*" centos "*) PKG=dnf ;;
  *" suse "*|*opensuse*|*" sles "*) PKG=zypper ;;
  *) PKG="" ;;
esac

find_openssl3() {
  local o
  for o in openssl openssl-3 openssl3; do
    command -v "$o" >/dev/null && "$o" version 2>/dev/null | grep -q '^OpenSSL [3-9]' && { printf '%s' "$o"; return 0; }
  done
  return 1
}
OPENSSL=""
ensure_openssl() {
  OPENSSL="$(find_openssl3)" && return 0
  say "installing OpenSSL 3 to verify the release signature"
  case "$PKG" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssl ;;
    dnf) dnf install -y -q openssl ;;
    zypper) zypper --non-interactive --quiet install --no-recommends openssl-3 ;;
  esac
  OPENSSL="$(find_openssl3)" || die "OpenSSL 3 is required to verify release signatures"
}

same_file() { [[ -f "$1" && -f "$2" ]] && [[ "$(sha256sum <"$1")" == "$(sha256sum <"$2")" ]]; }
version_of() { "$1" version | awk '{print $4}'; }

selinux_label() {
  command -v selinuxenabled >/dev/null && selinuxenabled || return 0
  if command -v semanage >/dev/null; then
    semanage fcontext -a -t bin_t "$PREFIX/releases/[^/]+/rhenium" 2>/dev/null \
      || semanage fcontext -m -t bin_t "$PREFIX/releases/[^/]+/rhenium" 2>/dev/null || true
    restorecon -R "$PREFIX"
  else
    chcon -t bin_t "$1"
  fi
}

latest_release() {
  local json tag
  json="$(curl -fsSL "https://api.github.com/repos/$GITHUB_REPO/releases/latest" 2>/dev/null)" || true
  tag="$(printf '%s' "$json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  [[ -n "$tag" ]] || die "no published release found at https://github.com/$GITHUB_REPO/releases
       Check https://github.com/$GITHUB_REPO/actions, or update with --binary."
  printf '%s' "$tag"
}

fetch_release() {   # $1 = version, $2 = target dir; prints the extracted binary path
  local ver="$1" dir="$2" archive="rhenium-$1-linux-$ARCH.tar.gz" base="https://github.com/$GITHUB_REPO/releases/download/$1" f
  say "downloading $archive" >&2
  curl -fsSL -o "$dir/$archive" "$base/$archive" || die "download failed: $base/$archive"
  curl -fsSL -o "$dir/SHA256SUMS" "$base/SHA256SUMS" || die "SHA256SUMS missing in release $ver"
  curl -fsSL -o "$dir/SHA256SUMS.sig" "$base/SHA256SUMS.sig" || die "release $ver has no SHA256SUMS.sig; refusing to install an unsigned release"
  printf '%s\n' "$RELEASE_PUBKEY" > "$dir/release.pub"
  ensure_openssl
  "$OPENSSL" pkeyutl -verify -pubin -inkey "$dir/release.pub" -rawin -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null 2>&1 \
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

health() {   # waits up to 60 s for /healthz
  for _ in {1..60}; do
    if systemctl is-active --quiet rhenium && "$BIN_LINK" --config "$CONFIG" healthcheck --timeout 3s >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}

restore_db() {   # $1 = backup file
  rm -f "$DATA/rhenium.db-wal" "$DATA/rhenium.db-shm"
  install -m 0640 -o rhenium -g rhenium "$1" "$DATA/rhenium.db"
}

[[ -L "$PREFIX/current" ]] || die "no installation found in $PREFIX (run install.sh first)"
OLD_REL="$(readlink -f "$PREFIX/current")"
OLD_VERSION="$(basename "$OLD_REL")"
case "$(uname -m)" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; *) die "unsupported architecture" ;; esac

# --- --check -----------------------------------------------------------------------------
if [[ $CHECK -eq 1 ]]; then
  command -v curl >/dev/null || die "curl is required"
  LATEST="$(latest_release)"
  if [[ "$LATEST" == "$OLD_VERSION" ]]; then say "rhenium $OLD_VERSION is the latest release"; exit 0; fi
  say "installed: $OLD_VERSION, latest release: $LATEST (https://github.com/$GITHUB_REPO/releases/tag/$LATEST)"
  exit 10
fi

# --- --rollback ----------------------------------------------------------------------------
if [[ $ROLLBACK -eq 1 ]]; then
  PREV="$(readlink -f "$PREFIX/previous" 2>/dev/null || true)"
  [[ -n "$PREV" && -x "$PREV/rhenium" && "$PREV" != "$OLD_REL" ]] || die "no previous release recorded in $PREFIX/previous"
  say "rolling back $OLD_VERSION -> $(basename "$PREV")"
  systemctl stop rhenium
  ln -sfn "$PREV" "$PREFIX/current"
  # Keep the current data if the old release can open it; restore the
  # pre-update backup only when the schema was migrated forward.
  ERR="$(mktemp)"; trap 'rm -f "$ERR"' EXIT
  if ! "$PREV/rhenium" --config "$CONFIG" migrate >/dev/null 2>"$ERR"; then
    grep -q "schema" "$ERR" || { cat "$ERR" >&2; ln -sfn "$OLD_REL" "$PREFIX/current"; systemctl start rhenium; die "rollback failed"; }
    BACKUP="$(ls -1t "$BACKUPS"/rhenium-*-pre-update.db 2>/dev/null | head -n1 || true)"
    [[ -n "$BACKUP" ]] || { ln -sfn "$OLD_REL" "$PREFIX/current"; systemctl start rhenium; die "the data needs $OLD_VERSION and no pre-update backup exists"; }
    warn "the database was migrated by $OLD_VERSION; restoring $BACKUP"
    warn "configuration changes and delivery-log entries made since then are lost; queued mail stays in the spool"
    if [[ $YES -eq 0 ]]; then
      read -r -p "Restore the backup? [y/N] " a
      [[ "$a" =~ ^[Yy]$ ]] || { ln -sfn "$OLD_REL" "$PREFIX/current"; systemctl start rhenium; die "rollback aborted"; }
    fi
    restore_db "$BACKUP"
  fi
  ln -sfn "$OLD_REL" "$PREFIX/previous"
  systemctl start rhenium
  health && say "rolled back to $(basename "$PREV")" || die "service unhealthy after rollback; see journalctl -u rhenium"
  exit 0
fi

# --- 1. get the new release -------------------------------------------------------
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
SRC_DIR=""
if [[ -z "$BINARY" ]]; then
  command -v curl >/dev/null || die "curl is required"
  [[ -n "$VERSION" ]] || VERSION="$(latest_release)"
  if [[ "$VERSION" == "$OLD_VERSION" ]]; then say "rhenium $OLD_VERSION is already installed"; exit 0; fi
  BINARY="$(fetch_release "$VERSION" "$TMP")"
  SRC_DIR="$(dirname "$BINARY")"
fi
[[ -x "$BINARY" ]] || die "$BINARY is not executable"
# An extracted release archive also carries the scripts and unit files.
[[ -z "$SRC_DIR" && -f "$(dirname "$BINARY")/rhenium.service" ]] && SRC_DIR="$(cd "$(dirname "$BINARY")" && pwd)"
NEW_VERSION="$(version_of "$BINARY")"
[[ "$NEW_VERSION" == v* ]] || die "cannot read the version of $BINARY"
if [[ "$NEW_VERSION" == "$OLD_VERSION" ]] && same_file "$BINARY" "$OLD_REL/rhenium"; then
  say "rhenium $OLD_VERSION is already installed"; exit 0
fi
"$BINARY" --config "$CONFIG" config validate >/dev/null || die "$CONFIG is not valid for $NEW_VERSION (see the release notes); nothing was changed"
say "updating $OLD_VERSION -> $NEW_VERSION"
if [[ $YES -eq 0 ]]; then
  read -r -p "Continue? SMTP clients receive 421 (try again later) for a few seconds. [Y/n] " a
  [[ "${a:-y}" =~ ^[Yy]$ ]] || exit 1
fi

# --- 2. stop + backup (consistent, with the old binary) -----------------------------
WAS_ACTIVE=0; systemctl is-active --quiet rhenium && WAS_ACTIVE=1
systemctl stop rhenium || true
install -d -m 0700 -o rhenium -g rhenium "$BACKUPS"
BACKUP="$BACKUPS/rhenium-$OLD_VERSION-$(date +%Y%m%d-%H%M%S)-pre-update.db"
say "creating pre-update backup"
"$OLD_REL/rhenium" --config "$CONFIG" backup "$BACKUP" >/dev/null || { [[ $WAS_ACTIVE -eq 1 ]] && systemctl start rhenium; die "backup failed; nothing was changed"; }
say "backup: $BACKUP"

# --- 3. install + migrate ----------------------------------------------------------------
NEW_REL="$PREFIX/releases/$NEW_VERSION"
install -d -m 0755 "$NEW_REL"
install -m 0755 "$BINARY" "$NEW_REL/rhenium"
selinux_label "$NEW_REL/rhenium"
ln -sfn "$NEW_REL" "$PREFIX/current"
ln -sfn "$PREFIX/current/rhenium" "$BIN_LINK"
if [[ -n "$SRC_DIR" ]]; then
  for s in update.sh uninstall.sh install.sh; do [[ -f "$SRC_DIR/$s" ]] && install -m 0755 "$SRC_DIR/$s" "$PREFIX/$s"; done
  if [[ -f "$SRC_DIR/rhenium.service" ]] && ! same_file "$SRC_DIR/rhenium.service" "$UNIT"; then
    say "updating the systemd unit"
    install -m 0644 "$SRC_DIR/rhenium.service" "$UNIT"
  fi
  if [[ -f "$DROPIN_DIR/10-privileged-ports.conf" && -f "$SRC_DIR/10-privileged-ports.conf" ]]; then
    install -m 0644 "$SRC_DIR/10-privileged-ports.conf" "$DROPIN_DIR/10-privileged-ports.conf"
  fi
  if [[ -f /etc/apparmor.d/rhenium && -f "$SRC_DIR/rhenium.apparmor" ]] && command -v apparmor_parser >/dev/null; then
    if grep -q 'flags=(complain' /etc/apparmor.d/rhenium; then
      install -m 0644 "$SRC_DIR/rhenium.apparmor" /etc/apparmor.d/rhenium
    else
      sed 's/flags=(complain,/flags=(/' "$SRC_DIR/rhenium.apparmor" > /etc/apparmor.d/rhenium   # keep enforce mode
    fi
    apparmor_parser -r /etc/apparmor.d/rhenium || warn "reloading the AppArmor profile failed"
  fi
fi
systemctl daemon-reload

rollback() {
  warn "$1 - rolling back to $OLD_VERSION"
  systemctl stop rhenium || true
  ln -sfn "$OLD_REL" "$PREFIX/current"
  restore_db "$BACKUP" || warn "restoring the database failed; the backup is $BACKUP"
  [[ "$NEW_REL" != "$OLD_REL" ]] && rm -rf -- "$NEW_REL"
  systemctl daemon-reload
  [[ $WAS_ACTIVE -eq 1 ]] && systemctl start rhenium || true
  die "update failed; $OLD_VERSION restored (backup: $BACKUP)"
}

say "applying migrations"
"$NEW_REL/rhenium" --config "$CONFIG" migrate >/dev/null || rollback "migration failed"

# --- 4. start + health check -----------------------------------------------------------------
if [[ $WAS_ACTIVE -eq 1 ]]; then
  systemctl start rhenium || rollback "service did not start"
  health || rollback "health check failed"
fi

[[ "$NEW_REL" != "$OLD_REL" ]] && ln -sfn "$OLD_REL" "$PREFIX/previous"

# --- 5. prune old releases and backups (never the current or previous one) --------------------------
ls -1dt "$PREFIX"/releases/*/ | sed 's#/$##' | tail -n +$((KEEP_RELEASES + 1)) | while read -r old; do
  [[ "$old" == "$NEW_REL" || "$old" == "$OLD_REL" ]] || rm -rf -- "$old"
done
ls -1t "$BACKUPS"/rhenium-*-pre-update.db 2>/dev/null | tail -n +$((KEEP_BACKUPS + 1)) | xargs -r rm -f --

say "rhenium $NEW_VERSION is running"
say "previous release kept; roll back with: sudo $PREFIX/update.sh --rollback"
