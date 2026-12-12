#!/usr/bin/env bash
# Kali uses NetworkManager, so Vagrant's ifupdown-style private_network config never
# applies: eth1 sits trying DHCP on a host-only net with no DHCP server. Pin the lab
# NIC to a static 192.168.60.50 with no default route. Idempotent.
set -euo pipefail
LAB_IP=192.168.60.50
DEV=eth1

# The NAT NIC (eth0) must stay the default route for package installs.
nmcli -t -f NAME,DEVICE connection show | awk -F: -v d="$DEV" '$2==d{print $1}' | while read -r c; do
  [ -n "$c" ] && nmcli connection delete "$c" || true
done

nmcli connection add type ethernet ifname "$DEV" con-name lab-net \
  ipv4.method manual ipv4.addresses "${LAB_IP}/24" ipv4.never-default yes \
  ipv6.method link-local connection.autoconnect yes
nmcli connection up lab-net

ip -4 addr show "$DEV" | grep -q "$LAB_IP" \
  && echo "[kali] lab NIC $DEV = $LAB_IP" \
  || { echo "[kali] FAILED to set $LAB_IP on $DEV" >&2; exit 1; }
