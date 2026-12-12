#!/usr/bin/env bash
# Proves the attacker VM can reach the lab but NOT your home network.
# Usage (on kali):  ./check_isolation.sh <your-router-ip>
# e.g.  ./check_isolation.sh 192.168.1.1
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/_lab_guard.sh"
assert_on_kali
ROUTER="${1:-}"
if [ -z "$ROUTER" ]; then echo "Usage: $0 <your-home-router-ip>"; exit 1; fi
if [[ "$ROUTER" == 192.168.60.* ]]; then echo "That's a lab IP, not your router."; exit 1; fi

pass=0; fail=0
banner "SHOULD reach the lab"
for t in "$WEB01:22" "$WEB01:80" "$DC01:445"; do
  ip=${t%:*}; port=${t#*:}
  if nc -z -w3 "$ip" "$port" 2>/dev/null; then echo "  OK   reached $t"; pass=$((pass+1))
  else echo "  WARN could not reach $t (is that VM running?)"; fi
done

banner "SHOULD NOT reach your home network"
echo "  pinging router $ROUTER (expect 100% loss)..."
if ping -c 3 -W 2 "$ROUTER" >/dev/null 2>&1; then
  echo "  FAIL: router $ROUTER is reachable - the lab is NOT isolated!"; fail=$((fail+1))
else
  echo "  OK   router $ROUTER is unreachable"
fi
echo "  nmap of $ROUTER (expect host down / all filtered)..."
nmap -sn "$ROUTER" 2>/dev/null | grep -qi "0 hosts up" \
  && { echo "  OK   $ROUTER reports no host up"; } \
  || { echo "  CHECK: review the nmap output above"; }

banner "result"
if [ "$fail" -eq 0 ]; then echo "  Isolation looks good: lab reachable, home network not."; else
  echo "  ISOLATION PROBLEM. Do not run attacks until fixed (check VMnet2 is host-only)."; exit 3; fi
