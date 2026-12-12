# Incident Report: <short title>

| | |
|---|---|
| **Report ID** | IR-YYYY-NN |
| **Analyst** | <your name> |
| **Date of investigation** | YYYY-MM-DD |
| **Scenario** | <e.g. 03 SSH brute force + success> |
| **Severity** | Low / Medium / High / Critical |
| **Status** | Open / Contained / Closed |

## 1. Summary
Two or three sentences a manager can read: what happened, which host and account,
whether the attacker succeeded, and what you did about it.

## 2. Timeline (UTC)
| Time | Source | Event | Detail |
|---|---|---|---|
| 00:00:00 | web01 access.log | First scan request | 192.168.60.50, User-Agent `nikto` |
| | | | |

Build this from the logs: Wazuh (dashboard), MiniSOC (`output/report.html`), or the
raw files in `lab_logs/<timestamp>/`.

## 3. Indicators of Compromise (IOCs)
- **Source IP(s):** 192.168.60.50
- **Accounts:** <e.g. labuser, jlee, svc_backup>
- **Processes / commands:** <e.g. encoded powershell.exe, net localgroup>
- **URLs / payloads:** <e.g. `?id=1' UNION SELECT ...`>

## 4. ATT&CK mapping
| Tactic | Technique | ID | Evidence |
|---|---|---|---|
| Credential Access | Brute Force: Password Guessing | T1110.001 | 40+ failed SSH logins then one success |

## 5. Detection: MiniSOC vs Wazuh
| | Fired? | Rule / alert | Notes |
|---|---|---|---|
| **MiniSOC** | Yes/No | MS-0NN | |
| **Wazuh** | Yes/No | rule id + description | |

If one caught it and the other didn't, say why (missing audit policy, log format,
rule logic, threshold). This section is the point of the whole lab.

## 6. Detection gaps / tuning
- What was missed, and the change that would catch it next time.

## 7. Response & recovery
- Containment: <e.g. disable account, kill sessions, isolate host>
- Eradication / recovery: <e.g. restore ws01 from the clean snapshot>
- Follow-up: <e.g. add a Wazuh rule, fix a MiniSOC parser gap>
