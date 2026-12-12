#!/usr/bin/env bash
# Scenario 01 - Web reconnaissance against web01.
# ATT&CK: T1595 (Active Scanning). Should fire MiniSOC MS-001 (many 404s) and
# MS-002 (offensive-tool User-Agent). This is noisy scanning of a lab web server.
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/_lab_guard.sh"
assert_on_kali
TARGET="${1:-$WEB01}"; require_lab_target "$TARGET"

banner "nmap service scan of $TARGET"
# -sV identifies as nmap in the UA when it probes HTTP (feeds MS-002)
nmap -Pn -sV -p 22,80,445 "$TARGET" || true

banner "nikto web scan (tool UA + many 404s)"
nikto -host "http://$TARGET" -maxtime 120s || true

banner "gobuster directory brute force (drives MS-001 past 20 x 404)"
WL=/usr/share/wordlists/dirb/common.txt
[ -f "$WL" ] || WL=/usr/share/seclists/Discovery/Web-Content/common.txt
gobuster dir -u "http://$TARGET" -w "$WL" -q -t 20 \
  -a "gobuster/lab" -s 200,204,301,302,307,401,403 -b "" 2>/dev/null | head -40 || true

banner "done - check Wazuh and run_minisoc for MS-001 / MS-002"
