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

## Phase 2 prep (domain controller), not yet run
- `new_env.ps1` generates `lab/.env` (git-ignored) with every lab password: 15 users with unique weak passwords; `jlee` = the spray password.
- `provision/dc01/01_promote_dc.ps1` → reboot → `02_configure_domain.ps1` (DNS on the lab NIC only, users, Helpdesk group, "MiniSOC Audit Policy" GPO) → `provision/common/install_wazuh_agent.ps1`.

### Notes
- The spec says MiniSOC has 24 tests. This copy has 23, and all of them pass. To look into later.
- The existing VirtualBox VMs (kali-linux-2025.2, Metatwo, Metasploitable3) are untouched and not part of this lab.
