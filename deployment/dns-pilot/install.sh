#!/bin/bash
# Install the Nexus DNS pilot host seam on a stock Ubuntu host with native
# Unbound. Files installed: the restricted helper, its root-owned enrollment,
# the enrolled SSH account and its single allowed key, the sudo grant, the SSH
# boundary, and the host driver + its boot oneshot. Idempotent except for the
# enrollment token, which is only regenerated when asked.
#
# Usage (as root):
#   install.sh --helper ./nexus-dns-v1 --driver ./nexus-dns-v3 \
#              --boot-unit ./nexus-dns-boot.service --public-key ./panel.pub
#   install.sh ... --rotate-token     # new incarnation and token
set -euo pipefail
umask 077

ACCOUNT=nexus-dns-pilot
ACCOUNT_HOME=/var/lib/nexus-dns-pilot
HELPER=/usr/local/sbin/nexus-dns-v1
CONF_DIR=/etc/nexus-dns-v1
STATE_DIR=/var/lib/nexus-dns-v1
DRIVER=/usr/local/sbin/nexus-dns-v3
DRIVER_STORE=/var/lib/nexus-dns-v3
BOOT_UNIT=/etc/systemd/system/nexus-dns-boot.service
SELF_DIR=$(cd "$(dirname "$0")" && pwd)

helper_src="" driver_src="" boot_src="" public_key="" rotate=0
die() { echo "install: $*" >&2; exit 1; }
need() { [ -n "$1" ] || die "missing $2"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --helper) need "${2:-}" --helper; helper_src=$2; shift 2 ;;
    --driver) need "${2:-}" --driver; driver_src=$2; shift 2 ;;
    --boot-unit) need "${2:-}" --boot-unit; boot_src=$2; shift 2 ;;
    --public-key) need "${2:-}" --public-key; public_key=$2; shift 2 ;;
    --rotate-token) rotate=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "run as root"
for file in "$helper_src" "$driver_src" "$boot_src" "$public_key"; do
  [ -f "$file" ] || die "missing file: $file"
done
[ "$(grep -c '^[[:space:]]*include-toplevel:' /etc/unbound/unbound.conf 2>/dev/null)" = 1 ] ||
  die "unsupported Unbound layout: expected one include-toplevel in /etc/unbound/unbound.conf"

hex32() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }

install -d -m 0755 "$CONF_DIR"
if ! id -u "$ACCOUNT" >/dev/null 2>&1; then
  useradd --system --home-dir "$ACCOUNT_HOME" --shell /bin/sh --user-group "$ACCOUNT"
else
  usermod --home "$ACCOUNT_HOME" --shell /bin/sh "$ACCOUNT"
fi
account_uid=$(id -u "$ACCOUNT")
install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$ACCOUNT_HOME" "$ACCOUNT_HOME/.ssh"
install -d -m 0700 -o root -g root "$STATE_DIR"
install -d -m 0700 -o root -g root "$DRIVER_STORE"

# The helper and the driver are root-owned fixed paths.
install -o root -g root -m 0755 "$helper_src" "$HELPER"
install -o root -g root -m 0755 "$driver_src" "$DRIVER"
install -o root -g root -m 0644 "$boot_src" "$BOOT_UNIT"

# Enrollment: the authority for the incarnation and the v1 base token.
if [ "$rotate" = 1 ] || [ ! -s "$CONF_DIR/config" ]; then
  incarnation=$(hex32)
  token=$(hex32)
  printf 'incarnation=%s\ntoken=%s\ngrant_user=%s\ngrant_uid=%s\n' \
    "$incarnation" "$token" "$ACCOUNT" "$account_uid" >"$CONF_DIR/config.tmp"
  install -o root -g root -m 0600 "$CONF_DIR/config.tmp" "$CONF_DIR/config"
  rm -f "$CONF_DIR/config.tmp"
fi

# One key, one forced command, no other authority for this account.
printf 'restrict,command="/usr/bin/sudo -n -- %s" %s\n' \
  "$HELPER" "$(tr -d '\n' <"$public_key")" >"$ACCOUNT_HOME/.ssh/authorized_keys"
chown "$ACCOUNT:$ACCOUNT" "$ACCOUNT_HOME/.ssh/authorized_keys"
chmod 0600 "$ACCOUNT_HOME/.ssh/authorized_keys"

install -o root -g root -m 0440 "$SELF_DIR/nexus-dns-pilot.sudoers" /etc/sudoers.d/nexus-dns-pilot
visudo -cqf /etc/sudoers.d/nexus-dns-pilot
# A superseded drop-in for the same account would win on first match; move it
# aside rather than leaving two definitions of this account's boundary.
for legacy in /etc/ssh/sshd_config.d/*.conf; do
  [ -e "$legacy" ] || continue
  [ "$legacy" = /etc/ssh/sshd_config.d/nexus-dns-pilot.conf ] && continue
  if grep -q "nexus-dns-pilot" "$legacy"; then
    install -d -m 0700 "$CONF_DIR/superseded-sshd"
    mv "$legacy" "$CONF_DIR/superseded-sshd/"
    echo "moved superseded drop-in aside: $legacy"
  fi
done
install -o root -g root -m 0644 "$SELF_DIR/nexus-dns-pilot.sshd.conf" /etc/ssh/sshd_config.d/nexus-dns-pilot.conf
sshd -t
systemctl reload ssh

systemctl daemon-reload
systemctl enable nexus-dns-boot.service >/dev/null

echo "installed helper:  $HELPER ($(sha256sum "$HELPER" | cut -d' ' -f1))"
echo "installed driver:  $DRIVER ($(sha256sum "$DRIVER" | cut -d' ' -f1))"
echo "account:           $ACCOUNT (uid $account_uid)"
echo "incarnation:       $(sed -n 's/^incarnation=//p' "$CONF_DIR/config")"
echo "base token:        $(sed -n 's/^token=//p' "$CONF_DIR/config")"
echo "next: give the panel enrollment this account, its key fingerprint, the host key pin,"
echo "      the incarnation above, and this base token as the editor handle."
