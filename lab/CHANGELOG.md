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

### Notes
- The spec says MiniSOC has 24 tests. This copy has 23, and all of them pass. To look into later.
- The existing VirtualBox VMs (kali-linux-2025.2, Metatwo, Metasploitable3) are untouched and not part of this lab.
