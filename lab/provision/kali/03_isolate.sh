#!/usr/bin/env bash
# Egress lockdown for the attacker VM. Kali keeps a NAT adapter so `vagrant ssh`
# works, but NAT can also reach your home network and the internet. This blocks
# all outbound traffic EXCEPT:
#   - the lab network      192.168.60.0/24  (the only attack target)
#   - the management subnet 192.168.58.0/24 (VMware NAT, so vagrant ssh keeps working)
#   - replies to connections started from outside (so vagrant ssh replies flow)
# Everything else - your home router, the wider internet - is dropped.
#
# A systemd unit re-applies it on every boot, so isolation is the default.
# Toggle:  sudo /vagrant/provision/kali/03_isolate.sh off   (e.g. to apt install more tools)
#          sudo /vagrant/provision/kali/03_isolate.sh on
set -euo pipefail
MODE="${1:-on}"
IPT=iptables

apply_off() { $IPT -D OUTPUT -j LABLOCK 2>/dev/null || true; echo "[kali] egress lockdown OFF (NAT/internet reachable again)"; }

apply_on() {
  $IPT -F LABLOCK 2>/dev/null || $IPT -N LABLOCK
  $IPT -A LABLOCK -o lo -j RETURN
  $IPT -A LABLOCK -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  $IPT -A LABLOCK -d 192.168.60.0/24 -j RETURN   # lab
  $IPT -A LABLOCK -d 192.168.58.0/24 -j RETURN   # VMware NAT subnet (vagrant ssh)
  $IPT -A LABLOCK -j DROP                         # home LAN, internet: blocked
  $IPT -C OUTPUT -j LABLOCK 2>/dev/null || $IPT -I OUTPUT 1 -j LABLOCK
  echo "[kali] egress lockdown ON (only 192.168.60.0/24 + mgmt reachable)"
}

case "$MODE" in
  on)  apply_on ;;
  off) apply_off ;;
  *)   echo "usage: $0 on|off"; exit 1 ;;
esac

# Persist across reboots via a oneshot unit (only when turning on)
if [ "$MODE" = on ]; then
  cat > /etc/systemd/system/lab-isolate.service <<EOF
[Unit]
Description=MiniSOC lab: block attacker egress except the lab network
After=NetworkManager.service
[Service]
Type=oneshot
ExecStart=/vagrant/provision/kali/03_isolate.sh on
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable lab-isolate.service >/dev/null 2>&1 || true
fi
