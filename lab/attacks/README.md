# Attack scenarios

Every script here targets **only** the isolated lab network `192.168.60.0/24`.
Each sources `_lab_guard.sh`, which refuses any other target and refuses to run
anywhere but the `kali` VM. These are safe, repeatable exercises against lab VMs
you own — the point is to generate telemetry and then catch it.

## Safety
- No real malware. Built-in tools, standard pentest tools, and Atomic Red Team only.
- Run the Linux scripts on `kali`; run `05_endpoint.ps1` on `ws01` (elevated).
- Snapshot victims clean first; restore them after each round:
  `vagrant snapshot restore ws01 clean`

## How to run a round
```powershell
# host: start only the VMs the scenario needs (see table), then:
vagrant ssh kali
# in kali:
cd /vagrant/attacks
sudo ./01_web_recon.sh          # or 02 / 03 / 04
```
Then from the host:
```powershell
.\run_minisoc.ps1               # collect logs + run MiniSOC + open the report
```
and compare with the Wazuh dashboard at https://192.168.60.10.

## Scenarios

| # | Script | Run on | VMs needed | ATT&CK | MiniSOC |
|---|---|---|---|---|---|
| 01 | `01_web_recon.sh` | kali | wazuh web01 kali | T1595 | MS-001, MS-002 |
| 02 | `02_sqli.sh` | kali | wazuh web01 kali | T1190 | MS-003 (+MS-002) |
| 03 | `03_ssh_bruteforce.sh` | kali | wazuh web01 kali | T1110.001 / T1078 | MS-004, MS-005 |
| 04 | `04_password_spray.sh` | kali | wazuh dc01 kali | T1110.003 | MS-006 |
| 05 | `05_endpoint.ps1` | ws01 | wazuh dc01 ws01 | T1059.001, T1087.002, T1136.002, T1098, T1070.001 | MS-007, MS-009, MS-010, MS-011, MS-012, MS-013 |

## Results (fill in with ACTUAL results after running, not expected)

| Scenario | ATT&CK | MiniSOC rule(s) expected | Fired? | Wazuh rule(s) that fired |
|---|---|---|---|---|
| Web recon | T1595 | MS-001, MS-002 | | |
| SQL injection | T1190 | MS-003 | | |
| SSH brute force + success | T1110.001 / T1078 | MS-004, MS-005 | | |
| Password spray | T1110.003 | MS-006 | | |
| Encoded PowerShell | T1059.001 | MS-007 | | |
| Discovery burst | T1087.002 | MS-009 | | |
| New account → admin | T1136.002 / T1098 | MS-010, MS-011, MS-012 | | |
| Security log cleared | T1070.001 | MS-013 | | |

> MS-008 (Office spawns a shell) and MS-014 (C2 beacon) aren't in the main scenarios.
> MS-014 can be exercised with the optional beacon helper (see lab/README.md).
