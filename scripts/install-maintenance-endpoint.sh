#!/usr/bin/env bash
# Install the narrow Linux maintenance endpoint used by `securitai set_admin_path`.
#
# Run as root on the protected host. It installs a locked SSH account whose
# forced command accepts only status, check and upgrade. It does not modify
# Securitai, does not enable SSH forwarding and does not open a listening port.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "error: run this installer as root on the maintenance host" >&2
  exit 1
fi

USER_NAME="securitai-maint"
PUBKEY_FILE="${1:-}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ -z "$PUBKEY_FILE" ] || [ ! -s "$PUBKEY_FILE" ]; then
  echo "usage: $0 <authorized-public-key-file>" >&2
  echo "  The public key is installed only for the locked $USER_NAME account." >&2
  exit 64
fi

key_line="$(head -n 1 "$PUBKEY_FILE" | tr -d '\r')"
case "$key_line" in
  ssh-*|ecdsa-*|sk-ssh-*|sk-ecdsa-*) ;;
  *)
    echo "error: $PUBKEY_FILE does not start with an OpenSSH public key" >&2
    exit 65
    ;;
esac

install -D -m 0755 \
  "$REPO_ROOT/scripts/maintenance/securitai-maint-dispatch.sh" \
  /usr/local/bin/securitai-maint-dispatch
install -D -m 0755 \
  "$REPO_ROOT/scripts/maintenance/securitai-maint-run.sh" \
  /usr/local/libexec/securitai-maint-run

if ! id -u "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --user-group \
    --home-dir /var/lib/securitai-maint \
    --create-home \
    --shell /bin/sh \
    "$USER_NAME"
fi
passwd -l "$USER_NAME" >/dev/null 2>&1 || true

install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" /var/lib/securitai-maint/.ssh
printf 'restrict,command="/usr/local/bin/securitai-maint-dispatch" %s\n' "$key_line" \
  > /var/lib/securitai-maint/.ssh/authorized_keys
chown "$USER_NAME:$USER_NAME" /var/lib/securitai-maint/.ssh/authorized_keys
chmod 0600 /var/lib/securitai-maint/.ssh/authorized_keys

cat > /etc/sudoers.d/securitai-maint <<'EOF'
# Securitai maintenance endpoint: only the fixed root runner and three operations.
Defaults:securitai-maint !requiretty
securitai-maint ALL=(root) NOPASSWD: /usr/local/libexec/securitai-maint-run status, /usr/local/libexec/securitai-maint-run check, /usr/local/libexec/securitai-maint-run upgrade
EOF
chown root:root /etc/sudoers.d/securitai-maint
chmod 0440 /etc/sudoers.d/securitai-maint
visudo -cf /etc/sudoers.d/securitai-maint

cat > /etc/ssh/sshd_config.d/20-securitai-maint.conf <<'EOF'
# Securitai maintenance endpoint: locked account, fixed command, no forwarding.
Match User securitai-maint
    AllowGroups securitai-maint
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PasswordAuthentication no
    PubkeyAuthentication yes
    ForceCommand /usr/local/bin/securitai-maint-dispatch
EOF
chmod 0644 /etc/ssh/sshd_config.d/20-securitai-maint.conf

sshd -t
systemctl reload ssh

echo "installed maintenance endpoint"
echo "  account    $USER_NAME (locked, forced command)"
echo "  operations status, check, upgrade"
echo "  runner     /usr/local/libexec/securitai-maint-run"
echo "  login      ssh -i <key> -p 22 $USER_NAME@<host> status"
echo "note: no listener, tunnel, forwarding rule or Securitai change was added"
