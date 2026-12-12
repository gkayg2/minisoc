#!/usr/bin/env bash
# Phase 5: prepare the attacker VM. Ensures the tools the scenarios use are present
# and marks the attack scripts executable. The Kali box ships most of these; this
# just fills gaps and is safe to re-run.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

echo "[kali] Checking attack tooling..."
need=()
for bin in nmap nikto gobuster hydra sqlmap; do command -v "$bin" >/dev/null || need+=("$bin"); done
command -v netexec >/dev/null || command -v nxc >/dev/null || need+=("netexec")
[ -d /usr/share/wordlists/dirb ] || need+=("dirb")
[ -d /usr/share/seclists ] || need+=("seclists")

if [ ${#need[@]} -gt 0 ]; then
  echo "[kali] Installing: ${need[*]}"
  apt-get update -q || true
  apt-get install -y -q "${need[@]}" || echo "[kali] Some packages may already be present under another name."
fi

# Make the shared attack scripts runnable (the /vagrant mount can drop the +x bit)
chmod +x /vagrant/attacks/*.sh 2>/dev/null || true

echo "[kali] Tool versions:"
for b in nmap nikto gobuster hydra sqlmap; do printf '  %-9s %s\n' "$b" "$(command -v "$b" || echo MISSING)"; done
printf '  %-9s %s\n' netexec "$(command -v netexec || command -v nxc || echo MISSING)"

echo "[kali] Attacks live in /vagrant/attacks. Isolation check: /vagrant/attacks/check_isolation.sh <router-ip>"
