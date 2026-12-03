#!/usr/bin/env bash
# Removes the Rhenium Mail Gateway service and binaries. Data, configuration,
# the master key and backups are kept unless --purge is given.
#
#   sudo /usr/local/lib/rhenium/uninstall.sh            # keep data, config, key and backups
#   sudo /usr/local/lib/rhenium/uninstall.sh --purge    # also delete data, config and key (asks first)
set -euo pipefail

PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

systemctl disable --now rhenium 2>/dev/null || true
rm -f /etc/systemd/system/rhenium.service
rm -rf /etc/systemd/system/rhenium.service.d
systemctl daemon-reload
if command -v semanage >/dev/null && semanage fcontext -l -C 2>/dev/null | grep -q '^/usr/local/lib/rhenium/releases'; then
  semanage fcontext -d '/usr/local/lib/rhenium/releases/[^/]+/rhenium' 2>/dev/null || true
fi
if [[ -f /etc/apparmor.d/rhenium ]]; then
  command -v apparmor_parser >/dev/null && apparmor_parser -R /etc/apparmor.d/rhenium 2>/dev/null || true
  rm -f /etc/apparmor.d/rhenium
fi
rm -f /usr/local/bin/rhenium
rm -rf /usr/local/lib/rhenium
echo "service and binaries removed"

if [[ $PURGE -eq 1 ]]; then
  echo "This deletes /var/lib/rhenium (database and queued mail), /var/log/rhenium and /etc/rhenium (configuration and master key)."
  echo "Backups in /var/backups/rhenium are kept; without the master key they cannot be decrypted."
  read -r -p "Type 'delete rhenium data' to continue: " a
  [[ "$a" == "delete rhenium data" ]] || { echo "aborted; data kept"; exit 1; }
  rm -rf /var/lib/rhenium /var/log/rhenium /etc/rhenium
  userdel rhenium 2>/dev/null || true
  echo "data and configuration deleted"
else
  echo "kept: /etc/rhenium, /var/lib/rhenium, /var/log/rhenium, /var/backups/rhenium (reinstall with install.sh to continue)"
fi
[[ -f /etc/firewalld/services/rhenium.xml ]] && echo "firewalld: remove the service with: firewall-cmd --permanent --remove-service=rhenium && rm /etc/firewalld/services/rhenium.xml && firewall-cmd --reload"
[[ -f /etc/ufw/applications.d/rhenium ]] && echo "ufw: remove the rule with: ufw delete allow Rhenium && rm /etc/ufw/applications.d/rhenium"
exit 0
