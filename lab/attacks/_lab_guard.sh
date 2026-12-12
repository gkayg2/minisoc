#!/usr/bin/env bash
# Sourced by every attack script. Hard safety rail: nothing in this lab may touch
# anything except the isolated lab network 192.168.60.0/24. Edit this file and you
# are on your own; the whole point is that attacks cannot escape the lab.
set -euo pipefail

LAB_CIDR_PREFIX="192.168.60."          # the only network any attack may target
WAZUH=192.168.60.10
DC01=192.168.60.20
WS01=192.168.60.30
WEB01=192.168.60.40
KALI=192.168.60.50

# require_lab_target <ip>: abort unless <ip> is in 192.168.60.0/24
require_lab_target() {
  local ip="${1:-}"
  if [[ ! "$ip" =~ ^192\.168\.60\.([0-9]{1,3})$ ]] || (( ${BASH_REMATCH[1]} > 255 )); then
    echo "REFUSING: '$ip' is not on the lab network ${LAB_CIDR_PREFIX}0/24." >&2
    echo "These scripts only ever target lab VMs. Aborting." >&2
    exit 2
  fi
}

# Confirm we are actually the kali lab VM, not someone's real machine.
assert_on_kali() {
  if ! ip -4 addr show 2>/dev/null | grep -q "inet ${KALI}/"; then
    echo "REFUSING: this host is not the lab attacker (${KALI})." >&2
    echo "Run these only on the kali lab VM. Aborting." >&2
    exit 2
  fi
}

banner() { echo; echo "=== $* ==="; echo "    $(date '+%F %T')"; }
