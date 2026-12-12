# Building a Home SOC Lab

The goal: a small, **isolated** network you own, where you generate attacks, collect the logs, and practice detecting and investigating them, the same loop a SOC analyst runs every day.

```
          ┌────────────────────── isolated lab network (host-only / internal) ──────────────────────┐
          │                                                                                          │
 attacker │  Kali Linux  ──attacks──►  Windows 10/11 VM        Ubuntu Server VM                       │
          │                            (Sysmon + agent)        (SSH, Apache, agent)                   │
          │                                   │                       │                               │
          │                                   └──── logs ────┬────────┘                               │
          │                                                  ▼                                        │
          │                                        SIEM VM (Wazuh or Splunk Free)  ◄── you, analyzing │
          └──────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 1. Pick a tier that fits your hardware

| Tier | Hardware | What you run |
|---|---|---|
| **0: Free, any laptop** | Whatever you have | MiniSOC with simulated data, plus browser-based blue-team labs (TryHackMe SOC paths, LetsDefend, Blue Team Labs Online, CyberDefenders). |
| **1: Core lab** (recommended start) | 16 GB RAM, ~250 GB free disk, 4+ cores | Wazuh server + 1 Windows VM + 1 Ubuntu VM + Kali (power VMs on as needed) |
| **2: Realistic enterprise** | 32–64 GB RAM, or a used mini-PC / old workstation running **Proxmox** | Add a Windows Server **domain controller** (Active Directory), a pfSense/OPNsense firewall, and Security Onion for network monitoring |

**Apple Silicon (M-series) Mac?** Security Onion only supports x86-64, and Windows/Kali need ARM builds. Tier 1 still works with UTM or VMware Fusion using ARM images. A cheap used x86 mini-PC running Proxmox is often the easier path.

**Hypervisor:** VirtualBox (free), VMware Workstation Pro (free for personal use), or Proxmox (free, bare-metal, the best long-term option for a dedicated box).

---

## 2. Network isolation (do this first)

- Put lab VMs on a **host-only** or **internal** network, never bridged to your home Wi-Fi.
- Give the SIEM a second NIC with NAT only if it needs internet for updates. Leave the victim VMs without internet unless a test requires it.
- **Snapshot every VM** once it's set up cleanly. After an attack exercise, roll back.
- Only attack machines you own. Never run real malware samples outside a properly isolated setup.

---

## 3. Build the Tier 1 lab, step by step

### a. SIEM: Wazuh (free, open source)
Wazuh combines a SIEM with endpoint agents, a dashboard, and built-in rules mapped to ATT&CK, so it's the best fit for a first lab.
- VM: Ubuntu Server 24.04, **4 vCPU, 8 GB RAM minimum**, 50+ GB disk. (The all-in-one minimum is tight. Give it more RAM and disk if you can.)
- Install with the official **Wazuh Quickstart** (one install script): https://documentation.wazuh.com/current/quickstart.html
- Log in to the dashboard at `https://<wazuh-ip>`.

*Alternative:* **Splunk Free**. It's great for learning SPL, which shows up in many SOC job postings. It's limited to 500 MB/day of indexing, has no alerting, and runs as a single instance. Install the Universal Forwarder on your VMs.

### b. Windows victim: Windows 10/11 (free evaluation ISO from Microsoft)
- 2 vCPU, 4 GB RAM.
- Install **Sysmon** with a community config (SwiftOnSecurity's `sysmon-config` or Olaf Hartong's `sysmon-modular`):
  `sysmon64.exe -accepteula -i sysmonconfig.xml`
- Turn on auditing for logons and account changes:
  ```
  auditpol /set /subcategory:"Logon" /success:enable /failure:enable
  auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
  auditpol /set /subcategory:"Security Group Management" /success:enable
  ```
- Install the **Wazuh agent**. In its `ossec.conf`, add the Sysmon channel as a `localfile` with `<location>Microsoft-Windows-Sysmon/Operational</location>` and `<log_format>eventchannel</log_format>`.

### c. Linux victim: Ubuntu Server
- 1–2 vCPU, 2 GB RAM. `sudo apt install openssh-server apache2`
- Install the Wazuh agent (it reads `auth.log` / journald and Apache logs).
- Optional: enable password SSH auth on a throwaway user, so brute-force practice has something to find.

### d. Attacker: Kali Linux
- 2 vCPU, 2–4 GB RAM. Tools you'll use: `nmap`, `hydra`, `nikto`, `gobuster`, `sqlmap`, `crackmapexec`/`netexec`.
- Even better for detection practice: **Atomic Red Team** (Red Canary). Small, safe tests mapped to ATT&CK technique IDs, run on the Windows VM with `Invoke-AtomicTest`.

---

## 4. The practice loop (this is the actual skill)

1. **Attack.** Run one technique, e.g. `hydra -l testuser -P wordlist.txt ssh://<ubuntu-ip>` or an Atomic test for T1059.001.
2. **Detect.** Did Wazuh alert? Did MiniSOC? Which rule, and with what evidence?
3. **Investigate.** Build the timeline: what happened before and after, and which user, host and IP were involved.
4. **Tune or write a rule.** If nothing fired, write a detection. If something noisy fired, tune it.
5. **Document.** Write a short incident report (what, when, how detected, impact, response). Put the best ones on GitHub or a blog. Hiring managers love these.

### Exercises that line up with MiniSOC's rules

| Technique | Do this in the lab | Expect |
|---|---|---|
| T1110.001 SSH brute force | `hydra` from Kali against Ubuntu | MS-004, and MS-005 if you include the right password |
| T1595 Web scanning | `nikto -h http://<ubuntu-ip>` and `gobuster dir` | MS-001, MS-002 |
| T1190 SQLi | Install DVWA on Ubuntu, run `sqlmap` against it | MS-003 |
| T1059.001 Encoded PowerShell | `powershell -enc <base64 of "whoami">` | MS-007 |
| T1087 Discovery | `whoami /all`, `net user`, `net localgroup administrators`, `systeminfo` | MS-009 |
| T1136/T1098 Backdoor admin | `net user labtest P@ssw0rd! /add` then `net localgroup administrators labtest /add` | MS-010, MS-011, MS-012 |
| T1070.001 Log clearing | `wevtutil cl Security` (snapshot first!) | MS-013 |

Then export the logs (`scripts/export_windows_events.ps1`, plus copying `auth.log` and `access.log`) and run MiniSOC over them. Compare what Wazuh caught with what your own rules caught. That comparison makes a great interview story.

---

## 5. Tier 2 upgrades
- **Active Directory:** Windows Server eval as a domain controller, with your Windows 10/11 VM joined to it. Most real-world attacks (Kerberoasting, password spraying, DCSync) are AD attacks.
- **Firewall:** pfSense or OPNsense between the "LAN" and "attacker" networks, with logs forwarded to the SIEM.
- **Network security monitoring:** Security Onion (Zeek + Suricata + full packet capture). It's heavy: the Eval mode minimum is 4 cores, 8 GB RAM, 200 GB disk and 2 NICs, and it's x86-64 only.
- **Vulnerable targets:** Metasploitable 2, DVWA, or HackTheBox/VulnHub images, inside the isolated network only.
