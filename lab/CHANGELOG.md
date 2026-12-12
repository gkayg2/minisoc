# Lab changelog

What was built, and every deviation from `HOME_SOC_LAB_SPEC.md`.

## 2026-12-12: Phase 0 (preflight)

### Host
- Windows 11 Home (build 26300), i5-12450H (8 cores / 12 threads), 31.7 GB RAM.
- The Windows hypervisor is running (WSL2 + Virtualization-Based Security). **Decision:** leave it on and accept slower VMs. WSL2 keeps working.
- VMs live on C: (269 GB free at preflight). D: has only 39 GB free, so it isn't used.

### Installed
- Vagrant 2.4.9 (official MSI, SHA256 + Authenticode verified)
- Vagrant VMware Utility 1.0.24 (official MSI, verified). Runs as the `VagrantVMware` service.
- Vagrant plugin `vagrant-vmware-desktop` 3.0.5
- Python: `pyyaml`, `pytest` (user install). MiniSOC test suite: 23 passed.

### Deviations from the spec
| Spec | Actual | Why |
|---|---|---|
| VirtualBox + Vagrant | **VMware Workstation Pro 17.6.4** + Vagrant (`vmware_desktop` provider) | Owner's choice |
| Network `192.168.56.0/24` | **`192.168.60.0/24` on VMnet2** (host-only, no DHCP, no NAT). The host is `192.168.60.1`. | `192.168.56.0/24` is already used by the VirtualBox host-only adapter on this host. |
| IPs .56.10/.20/.30/.40/.50 | wazuh .60.10, dc01 .60.20, ws01 .60.30, web01 .60.40, kali .60.50 | Same last octets, new subnet |
| Attack scripts locked to `192.168.56.0/24` | Locked to `192.168.60.0/24` | Follows the subnet change |
| Repo was a plain folder | `git init` (branch `main`) | So every lab change and parser fix is a reviewable diff |
| — | `.gitignore` also covers `lab/.env`, `lab/**/*.secret`, `.vagrant/` | Keeps credentials and Vagrant state out of git |

## 2026-12-12: Phase 1 (Wazuh)

### Built
- `Vagrantfile` defines all 5 VMs (box versions pinned). Only `wazuh` autostarts.
- `provision/wazuh/install_wazuh.sh`: official installation assistant, Wazuh **4.14.11** all-in-one (`-a`).
- The admin password and all generated passwords go to `lab/.secrets/wazuh-passwords.txt` (git-ignored).
- The Wazuh apt repo is disabled after install, so it can't upgrade mid-lab.
- `.gitattributes` forces LF line endings on `*.sh` so scripts run in the Linux VMs.

### Verified
- `https://192.168.60.10` returns HTTP 200 from the host. The saved admin password logs in, and cluster health is green.

### Problems hit and fixed
| Problem | Cause | Fix |
|---|---|---|
| `/` was 93% full right after install | The bento/Ubuntu installer only gives the root LV half the 64 GB disk (31 GB), and Wazuh's vulnerability database is ~10 GB plus a ~11 GB temp copy | The provision script now runs `lvextend -r -l +100%FREE` first, so `/` is 61 GB |
| The vulnerability scanner failed: "No space left on device" | The same full disk, during its first database unpack | Stopped the manager, removed the half-written `queue/vd` and `tmp/vd_*`, restarted, and let it re-sync |
| A re-run tried to reinstall Wazuh | The "already installed" check used `systemctl … \| grep -q` under `set -o pipefail` (SIGPIPE makes the pipeline fail) | It now checks with `dpkg -s wazuh-manager` |
| `wazuh-install-files.tar` is gone | The installer deleted it when it refused the accidental reinstall | Not needed for a single-node lab. The passwords were already saved. |

### Deviations
- Vagrant's VMware provider needs each VM's NAT adapter (VMnet8) to SSH/WinRM into it, so NAT stays connected instead of being disabled after install. That's harmless for wazuh; Kali's isolation is handled in Phase 5.
- The provisioners are named `step1`, `step2`, … per VM (`vagrant provision dc01 --provision-with step2`).

## 2026-12-12: Laptop-friendly resize (the owner asked: less disk, no freezing)

### Why
- The Wazuh VM had grown to **58 GB** on the host: 48 GB of disk files with only 8–17 GB in use inside, plus an 8 GB `.vmem` file. The laptop froze while running Wazuh and Claude Code together.

### Changes
| Change | Effect |
|---|---|
| VM resources lowered: wazuh 8→**4 GB / 4→2 vCPU**; dc01 4→3 GB; web01 2→1 GB; kali 3→2 GB; ws01 stays 4 GB (Windows 11 minimum) | All 5 at once = 14 GB / 9 vCPU instead of 21 GB / 11 |
| Wazuh indexer Java heap capped at **1 GB** (`/etc/wazuh-indexer/jvm.options`) | Fits in 4 GB of RAM |
| Wazuh **vulnerability detection disabled** (`<vulnerability-detection><enabled>no`) | Stops a ~10 GB feed that keeps refreshing. No lab scenario uses it; log-based alerting is unaffected. |
| `mainMem.useNamedFile = "FALSE"` for every VM | No `.vmem` file the size of the VM's RAM on C: |
| Wazuh disk: zero-filled free space, then `vmware-vdiskmanager -r disk-cl1.vmdk -t 0 wazuh-disk.vmdk` | **48 GB → 5.9 GB.** The VM is no longer a linked clone of the bento box (the guest disk has no TRIM support, so a linked clone can't be compacted). |
| Snapshot `clean` taken after verification | `vagrant snapshot restore wazuh clean` |

### Verified after the resize
- All Wazuh services are active; RAM 4 GB, 2 vCPU; cluster green; no index write blocks; the dashboard returns HTTP 200 from the host.

### Tried and dropped
- A Vagrant trigger to set `vmware-vmx.exe` to below-normal CPU priority. Windows denies it ("Access is denied"), because VMware starts VM processes through its elevated service. It's removed rather than left half-working.

## 2026-12-12: Phases 4-5 built; first attack round (web scenarios)

### Built and verified
- **web01** (Ubuntu): SSH (password login for `labuser` only), Apache, DVWA, rsyslog, Wazuh agent with Apache log collection. Active in Wazuh as 192.168.60.40. `clean` snapshot taken.
- **kali** (attacker): all tools present (nmap, nikto, gobuster, hydra, sqlmap, netexec). `clean` snapshot taken.
- All attack + collection + runner scripts, the report template, and `attacks/README.md`.

### Kali networking + isolation (real fixes)
- Kali uses **NetworkManager**, so Vagrant's `private_network` never configured eth1 (it sat doing DHCP on a host-only net with no DHCP server). `provision/kali/02_lab_nic.sh` pins eth1 to 192.168.60.50 statically via nmcli.
- `provision/kali/03_isolate.sh`: an iptables egress lock (systemd-persisted) that allows only the lab (192.168.60.0/24) and the NAT management subnet (for `vagrant ssh`), blocking the home network and the internet. **Verified:** from kali, web01:80 and wazuh:443 reachable; 8.8.8.8 and ping 1.1.1.1 blocked; `vagrant ssh` still works. The explicit router-IP proof is `attacks/check_isolation.sh`.

### First attack round: scenarios 01-03 (wazuh + web01 + kali)
- Web recon, SQL injection, SSH brute-force-then-success all ran from kali and were caught by **both** MiniSOC and Wazuh. Results table in `attacks/README.md`.
- MiniSOC fired MS-001, MS-002, MS-003, MS-004 and **MS-005 (critical)** — 5 alerts over 11,986 parsed events.

### MiniSOC fix (real lab log exposed it)
- The collector wrote `assets.json` as `{ip: "hostname"}`, but MiniSOC's report expects `{ip: {hostname, role}}` (see `minisoc/simulate.py`). The report step crashed with `TypeError: string indices must be integers`. Fixed the collector to emit the documented format; MiniSOC core unchanged. Added a regression test (`tests/test_report_assets.py`).

### Box version fixes
- The pinned `gusztavvargadr/windows-server-2022-standard` 2607.0.0 and `gusztavvargadr/windows-11` boxes had **no downloadable vmware_desktop file (404)**. Switched to Server **2601.0.0** and **`gusztavvargadr/windows-11-22h2-enterprise` 2511.0.0**, both verified downloadable. (Enterprise also matches the spec's "Windows 10 or 11 Enterprise eval".)

### Still to run
- dc01 (building), ws01, then scenarios 04 (spray) and 05 (endpoint).

## Phase 2 prep (domain controller)
- `new_env.ps1` generates `lab/.env` (git-ignored) with every lab password: 15 users with unique weak passwords; `jlee` = the spray password.
- `provision/dc01/01_promote_dc.ps1` → reboot → `02_configure_domain.ps1` (DNS on the lab NIC only, users, Helpdesk group, "MiniSOC Audit Policy" GPO) → `provision/common/install_wazuh_agent.ps1`.

### Notes
- The spec says MiniSOC has 24 tests. This copy has 23, and all of them pass. To look into later.
- The existing VirtualBox VMs (kali-linux-2025.2, Metatwo, Metasploitable3) are untouched and not part of this lab.

## 2026-12-12: Phase 2 + 3 (domain controller, workstation, AD/endpoint attacks)

### dc01 (domain controller) — the hard part, now reproducible
- Promoting a box to a DC **destroys the local `vagrant` account Vagrant logs in with**, and
  the reboot promotion needs drops Vagrant's WinRM mid-run — and a disconnect during `vagrant up`
  makes the VMware provider **delete the half-built VM**. So promotion is kept OUT of `vagrant up`.
- New flow: `vagrant up dc01` only sets the NIC and **stages a boot-time SYSTEM scheduled task**
  (`01_promote_dc.ps1` → `dc_setup.ps1`). That task, as SYSTEM with no host→DC auth, runs a small
  state machine: not-a-DC → install AD DS + create forest `lab.local` → reboot; is-a-DC → configure
  domain + install Wazuh agent → write a ready marker → remove itself. A plain `vagrant up dc01`
  now builds a fully configured DC unattended (~10-15 min); progress shows in `lab\.collect\`.
- `02_configure_domain.ps1` made idempotent (AD's `-Filter` index lags right after promotion, so
  "create and tolerate already-exists" instead of "check then create"). 15 users + Helpdesk group +
  "MiniSOC Audit Policy" GPO (Logon success+failure, Process Creation, Account Management,
  ScriptBlockLogging). Verified: dc01 Active in Wazuh; audit policy effective.

### ws01 (workstation)
- Domain-joins `lab.local` (keeps its local account, so the standard Vagrant reboot/reconnect works),
  Sysmon (olafhartong balanced config), Wazuh agent with the Sysmon channel. Active in Wazuh.
- **Disabled guest sleep** (`02_sysmon_audit.ps1`): an idle Windows 11 guest sleeps and shows as
  "suspended" to VMware, which was breaking log collection and attack runs.

### Windows log collection (dc01 + ws01)
- Can't go through Vagrant: a DC has no local account for it, and the NAT-forwarded WinRM port
  breaks after a VM suspend/resume. `collect_logs.ps1` now runs the exporter over WinRM **straight
  to each host's lab IP** (dc01 = domain account, ws01 = local). Needs the lab IPs in the host's
  WinRM TrustedHosts — one-time `lab\setup_dc_access.ps1` (self-elevating, reversible).
- Fixed a BOM bug: PowerShell 5.1 `-Encoding utf8` writes a BOM that crashes Python's `json.loads`
  on `assets.json` and the log parsers. Collector now writes UTF-8 **without** BOM.

### Attacks 04-05 — both engines caught everything (table in attacks/README.md)
- **04 Password spray** (kali → dc01): 14 fails + 1 success (jlee). MiniSOC MS-006; Wazuh 60204
  "Multiple Windows Logon Failures" (lvl10).
- **05 Endpoint** (ws01): discovery, encoded PowerShell, backdoor local admin, Security-log wipe.
  Run in two phases (activity → collect → clear → collect) so MiniSOC sees the account events
  before the wipe destroys them locally — the lab's argument for real-time forwarding.
  MiniSOC MS-007/009/010/011/012/013; Wazuh 92057 (base64 PS), 92031/92039 (discovery),
  60109 + 60154 (account→admin), 63103 (audit log cleared).

### MiniSOC fix: MS-012 correlate backdoor admin by SID (real telemetry exposed it)
- Real Windows 4732 "added to Administrators" on a workstation records the member as a **SID**
  (`MemberName` = `-`), not a name, so MS-012's create→admin correlation missed the backdoor.
  Fixed: the parser sets an `account_key` (4720 `TargetSid` ↔ 4732 `MemberSid`, falling back to
  the name for domain-DN/simulated events) and MS-012 correlates on it. Regression test added;
  28 tests pass.
