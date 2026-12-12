#!/bin/bash
# Remove the Nexus DNS pilot host seam. The live Unbound fragment, the resolver
# and the driver result store are left untouched: they are the driver's own
# state and an operator must decide what the resolver keeps serving. Pass
# --with-driver to remove the driver binary and its boot oneshot as well.
set -euo pipefail

ACCOUNT=nexus-dns-pilot
ACCOUNT_HOME=/var/lib/nexus-dns-pilot
HELPER=/usr/local/sbin/nexus-dns-v1
CONF_DIR=/etc/nexus-dns-v1
STATE_DIR=/var/lib/nexus-dns-v1
DRIVER=/usr/local/sbin/nexus-dns-v3
BOOT_UNIT=/etc/systemd/system/nexus-dns-boot.service
with_driver=0
[ "${1:-}" = "--with-driver" ] && with_driver=1
[ "$(id -u)" = 0 ] || { echo "uninstall: run as root" >&2; exit 1; }

rm -f /etc/sudoers.d/nexus-dns-pilot
if [ -e /etc/sudoers.d/nexus-dns-pilot ]; then echo "uninstall: sudoers file survived" >&2; exit 1; fi

rm -f /etc/ssh/sshd_config.d/nexus-dns-pilot.conf
if sshd -t; then systemctl reload ssh; else echo "uninstall: sshd config invalid; SSH not reloaded" >&2; fi

rm -f "$HELPER"
rm -rf "$CONF_DIR" "$STATE_DIR" "$ACCOUNT_HOME"
if id -u "$ACCOUNT" >/dev/null 2>&1; then userdel "$ACCOUNT" || true; fi

if [ "$with_driver" = 1 ]; then
  systemctl disable --now nexus-dns-boot.service 2>/dev/null || true
  rm -f "$BOOT_UNIT" "$DRIVER"
  systemctl daemon-reload
  echo "driver binary and boot oneshot removed; /var/lib/nexus-dns-v3 and"
  echo "/etc/unbound/unbound.conf.d/nexus-poc.conf were left in place."
fi
echo "uninstalled; unbound is unchanged and still serving the last fragment."
