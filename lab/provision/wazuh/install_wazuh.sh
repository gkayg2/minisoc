#!/usr/bin/env bash
# Phase 1: Wazuh all-in-one (manager + indexer + dashboard) on Ubuntu 24.04.
# Uses the official installation assistant from packages.wazuh.com.
# Verified 2026-12-12: Wazuh 4.14.11 is current, and -a means all-in-one.
# Safe to re-run: it skips the install if Wazuh is already present.
set -euo pipefail

WAZUH_MAJOR="4.14"
SECRETS_DIR="/vagrant/.secrets"          # = lab/.secrets on the host (git-ignored)
WORK_DIR="/root/wazuh-install"

# The Ubuntu installer only gives / half of the disk. Wazuh needs the space:
# its vulnerability database is ~10 GB, plus a temporary copy of similar size on first sync.
if vgs --noheadings -o vg_free --units g ubuntu-vg 2>/dev/null | awk '{exit !($1+0 > 1)}'; then
  echo "[wazuh] Growing / to use the whole disk..."
  lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
fi

mkdir -p "$WORK_DIR" "$SECRETS_DIR"
cd "$WORK_DIR"

if dpkg -s wazuh-manager >/dev/null 2>&1; then
  echo "[wazuh] Already installed, skipping install."
else
  echo "[wazuh] Downloading the official installation assistant (${WAZUH_MAJOR})..."
  curl -sSfO "https://packages.wazuh.com/${WAZUH_MAJOR}/wazuh-install.sh"
  echo "[wazuh] Running the all-in-one install (this takes 10-25 minutes)..."
  bash ./wazuh-install.sh -a
fi

# Save every generated password where the owner can find it on the host.
if [ -f "$WORK_DIR/wazuh-install-files.tar" ]; then
  tar -O -xf "$WORK_DIR/wazuh-install-files.tar" wazuh-install-files/wazuh-passwords.txt \
    > "$SECRETS_DIR/wazuh-passwords.txt"
  chmod 600 "$SECRETS_DIR/wazuh-passwords.txt" || true
  echo "[wazuh] Passwords saved to lab/.secrets/wazuh-passwords.txt on the host."
fi

# Stop unattended apt runs from upgrading Wazuh mid-lab (Wazuh docs recommend this).
if [ -f /etc/apt/sources.list.d/wazuh.list ]; then
  sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
fi

echo "[wazuh] Service status:"
for s in wazuh-manager wazuh-indexer wazuh-dashboard; do
  printf '  %-16s %s\n' "$s" "$(systemctl is-active "$s" || true)"
done
echo "[wazuh] Dashboard: https://192.168.60.10  (user: admin)"
