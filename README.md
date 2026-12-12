# MiniSOC: a detection engineering pipeline built from scratch

MiniSOC is a small SIEM-style detection engine written in Python. It does the same core job as Splunk, Elastic Security or Wazuh, without the platform around it:

1. **Collects** logs from four very different sources (Linux auth, Windows Security/Sysmon, web server, firewall)
2. **Normalizes** them into one common event schema
3. **Detects** threats with 14 YAML rules (Sigma-style), each mapped to MITRE ATT&CK
4. **Correlates** related events across time (brute force *then* success, account created *then* made admin)
5. **Reports** alerts as an analyst-friendly HTML report plus JSON for other tools

![MiniSOC report](docs/report_screenshot.png)

It ships with an **attack simulator**. The simulator writes 24 hours of realistic logs for a fictional company, with a full intrusion hidden inside: recon, initial access, execution, C2, discovery, persistence and log clearing. It also comes with a **test suite** that proves two things: every attack is caught, and a normal day produces no false positives.

```
$ python -m minisoc analyze --logs data/
Parsed 6,961 events, ran 14 rules in 0.26s -> 15 alerts

  02:10:03  MEDIUM    MS-001  Web Directory Brute Force / Scanning           src_ip=185.220.101.47
  02:16:30  HIGH      MS-003  SQL Injection Attempt                          src_ip=185.220.101.47
  02:40:01  CRITICAL  MS-005  SSH Brute Force Followed by Successful Login   src_ip=203.0.113.66, host=web01
  09:12:05  HIGH      MS-006  Windows Password Spraying                      src_ip=198.51.100.23
  09:20:41  HIGH      MS-008  Office Application Spawned a Shell             host=ws-03
  09:21:05  HIGH      MS-014  Possible C2 Beaconing                          src_ip=10.0.1.13, dst_ip=192.0.2.150, dst_port=443
  10:05:12  CRITICAL  MS-012  Newly Created Account Granted Admin Rights     target_user=svc_backup2
  10:30:02  HIGH      MS-013  Security Audit Log Cleared                     host=dc01
  ...
```

---

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m minisoc generate --out data          # simulate a day of logs (with an attack)
python -m minisoc analyze  --logs data         # detect -> output/report.html + output/alerts.json
python -m minisoc rules                        # list rules and ATT&CK mappings
python -m pytest -v                            # run the tests
```

Open `output/report.html` in a browser. It has a severity summary, an alert timeline, ATT&CK tactic coverage, and every alert with its raw evidence log lines.

Try `python -m minisoc generate --out benign --no-attacks` and analyze that folder too. Measuring false positives on known-clean data is half of detection engineering.

---

## Architecture

```mermaid
flowchart LR
    A[auth.log<br/>Linux sshd/sudo] --> P
    B[windows.jsonl<br/>Security + Sysmon] --> P
    C[access.log<br/>Apache combined] --> P
    D[conn.csv<br/>firewall / Zeek-style] --> P
    P[parsers.py<br/>normalize to Event] --> E[engine.py<br/>match · threshold · sequence · beacon]
    R[rules/*.yml<br/>ATT&CK-mapped] --> E
    E --> AL[Alerts]
    AS[assets.json<br/>enrichment] --> RP
    AL --> RP[report.py]
    RP --> H[report.html]
    RP --> J[alerts.json / alerts.jsonl]
```

| File | What it does | Concepts to know |
|---|---|---|
| `minisoc/event.py` | The common event schema | Normalization, ECS / CIM |
| `minisoc/parsers.py` | Regex/JSON/CSV parsers for 4 log types | Syslog formats, Windows Event IDs, Sysmon, URL decoding |
| `minisoc/engine.py` | Rule loader and the 4 detection types | Sliding windows, correlation, alert suppression, beaconing statistics |
| `rules/*.yml` | 14 detection rules | Sigma-style rules, MITRE ATT&CK, tuning and allowlists |
| `minisoc/simulate.py` | Benign traffic plus a planted attack chain | Adversary emulation, test data design |
| `minisoc/report.py` | HTML/JSON output | Triage, enrichment, analyst UX |
| `tests/` | 23 unit and end-to-end tests | Detection testing, false-positive regression |

### The four rule types

| Type | Question it answers | Example |
|---|---|---|
| `match` | Is this single event suspicious? | Word spawning PowerShell |
| `threshold` | Too many events (or too many *distinct* values) in a window? | 10+ different usernames failing from one IP = password spray |
| `sequence` | Did A happen (n times) and *then* B, by the same entity? | 10 SSH failures then a success from the same IP |
| `beacon` | Is a host calling out on a clockwork schedule? | Connections every 60s ±3s to one external IP for hours |

### Detection coverage

| ID | Rule | Type | ATT&CK |
|---|---|---|---|
| MS-001 | Web directory brute force / scanning | threshold | T1595.003 |
| MS-002 | Known offensive tool user-agent | match | T1595.002 |
| MS-003 | SQL injection attempt (URL-decoded) | match | T1190 |
| MS-004 | SSH brute force | threshold | T1110.001 |
| MS-005 | SSH brute force followed by success | sequence | T1110.001 → T1078 |
| MS-006 | Windows password spraying | threshold (distinct) | T1110.003 |
| MS-007 | Encoded / obfuscated PowerShell | match | T1059.001 |
| MS-008 | Office application spawned a shell | match | T1566.001 |
| MS-009 | Burst of discovery commands | threshold (distinct) | T1087.002 |
| MS-010 | User account created | match | T1136.002 |
| MS-011 | Member added to privileged group | match | T1098 |
| MS-012 | New account granted admin rights | sequence | T1136.002 → T1098 |
| MS-013 | Security audit log cleared | match | T1070.001 |
| MS-014 | Possible C2 beaconing | beacon | T1071.001 |

---

## Writing a rule

```yaml
id: MS-100
title: Certutil Used to Download a File
type: match
severity: high
description: certutil.exe is a signed Windows binary attackers abuse to download payloads (a "LOLBin").
mitre: {tactic: Command and Control, technique: T1105, name: Ingress Tool Transfer}
filter:
  action: process_create
  process: certutil.exe
  command_line|contains_all: ["-urlcache", "http"]
group_by: [host]
```

Filter modifiers: `equals` (default), `contains`, `contains_any`, `contains_all`, `startswith`, `endswith`, `regex`, `cidr`, `gte`, `lte`, `exists`, and `not_` in front of any of them (e.g. `user|not_equals`). A list value means "any of these". Use `exclude:` with a list of filters to allowlist known-good activity.

---

## Using it with a real home lab

See **[docs/HOME_LAB.md](docs/HOME_LAB.md)** for a full build guide. In short:

| Source | How to get it into MiniSOC |
|---|---|
| Ubuntu VM | Copy `/var/log/auth.log` (classic and RFC3339 timestamps both work) |
| Windows VM | Run `scripts/export_windows_events.ps1` as admin → `windows.jsonl` (Security + Sysmon, including Sysmon Event ID 3 network connections, which feed the beacon rule) |
| Apache/Nginx | Copy `access.log` (combined format) |
| Firewall / Zeek | Export to CSV with `ts,src_ip,src_port,dst_ip,dst_port,proto,bytes_out,bytes_in` |

Put the files in one folder and run `python -m minisoc analyze --logs that_folder`. Then attack your own lab VMs (e.g. with Atomic Red Team) and check which rules fire and which don't.

---

## Extension ideas (good next steps and interview talking points)

1. **Close the gap the simulator leaves open.** After the SSH compromise, the attacker runs `sudo wget ... -O /tmp/.x.sh`. No rule catches it. Write one.
2. **Convert rules to real Sigma** and test them with `sigma-cli` against Splunk or Elastic backends.
3. **Add a parser** for Zeek `conn.log` / `dns.log` and detect DNS tunneling (long, high-entropy subdomains).
4. **Threat-intel enrichment:** flag alerts where an IP appears in a blocklist file.
5. **Risk-based alerting:** sum scores per entity across alerts, and escalate when a host crosses a threshold.
6. **Ship alerts** to Slack/Discord via webhook, or ingest `alerts.jsonl` into Splunk Free.

---

## Resume bullets (edit to match what you actually did)

- Built **MiniSOC**, a Python detection pipeline that parses Linux, Windows Security/Sysmon, web and firewall logs into a normalized schema and evaluates **14 YAML detection rules mapped to MITRE ATT&CK** across 9 tactics
- Implemented **four detection types**: single-event, sliding-window threshold (incl. distinct-count for password spraying), multi-step **correlation**, and statistical **C2 beacon detection** (inter-arrival jitter analysis)
- Developed an **adversary-emulation log generator** modeling a full intrusion chain (recon → SQLi → SSH brute force → spray → macro execution → C2 → persistence → log clearing). Detection tests catch 100% of planted techniques with **zero high-severity false positives** across randomized benign datasets
- Reduced alert fatigue with **suppression and allowlist tuning** (e.g., excluding NTP and internal monitoring heartbeats from beacon detection) and URL-decoding to defeat encoded SQLi evasion
- Deployed in a **home SOC lab** (Wazuh, Sysmon, Windows/Ubuntu VMs) and validated rules against Atomic Red Team simulations *(once you've done it)*

---

*All IPs in the simulator are documentation/test ranges or fictional. The "malicious" PowerShell is an inert string in a log file. Only run attack tools against machines you own, inside an isolated lab network.*
