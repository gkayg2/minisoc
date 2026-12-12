# MiniSOC home SOC lab

An isolated virtual lab that generates real attack telemetry. You investigate it in **Wazuh** (a real SIEM) and in **MiniSOC** (this repo's detection engine), then compare the two.

> Built with **VMware Workstation Pro 17** + **Vagrant** (`vagrant-vmware-desktop` provider).
> Deviations from the original spec are listed in [CHANGELOG.md](CHANGELOG.md).

## Machines

| VM | Hostname | IP | OS | RAM / vCPU | Role | Status |
|---|---|---|---|---|---|---|
| SIEM | `wazuh` | 192.168.60.10 | Ubuntu 24.04 | 4 GB / 2 | Wazuh all-in-one | ✅ built |
| Domain controller | `dc01` | 192.168.60.20 | Windows Server 2022 eval | 3 GB / 2 | AD `lab.local`, DNS | Phase 2 |
| Workstation | `ws01` | 192.168.60.30 | Windows 11 Enterprise eval | 4 GB / 2 | Victim, Sysmon | Phase 3 |
| Linux server | `web01` | 192.168.60.40 | Ubuntu 24.04 | 1 GB / 1 | SSH, Apache, DVWA | Phase 4 |
| Attacker | `kali` | 192.168.60.50 | Kali rolling | 2 GB / 2 | Attack tools | Phase 5 |

Resources are deliberately small so the laptop stays usable. **Only start the VMs a scenario needs.** For example, the web attacks need just `wazuh web01 kali` (7 GB).

| Scenario set | Start | RAM |
|---|---|---|
| Web recon / SQLi / SSH brute force | `vagrant up wazuh web01 kali` | 7 GB |
| Password spray | `vagrant up wazuh dc01 kali` | 9 GB |
| Endpoint (PowerShell, new admin, log clear) | `vagrant up wazuh dc01 ws01` | 11 GB |

## Network isolation

- **Lab network:** VMware **VMnet2**, host-only, `192.168.60.0/24`, no DHCP. Only your laptop (`192.168.60.1`) and the lab VMs are on it.
- **NAT adapter:** Vagrant gives every VM a NAT adapter (VMnet8). Vagrant uses it to SSH/WinRM into the VM, and the VM uses it to download packages. Attacker isolation (Kali must not reach your home LAN) is handled in Phase 5.
- **Attack scripts** hard-code `192.168.60.0/24` and refuse any other target.

## Prerequisites (already installed on this laptop)

- VMware Workstation Pro 17.6+
- Vagrant 2.4.9, the Vagrant VMware Utility 1.0.24 and `vagrant plugin install vagrant-vmware-desktop`
- Python 3 with `pip install -r ../requirements.txt`

## Everyday commands

Run these from the `lab/` folder.

```powershell
vagrant status                  # what exists and what's running
vagrant up wazuh                # start (the first run builds + provisions it)
vagrant halt                    # stop every VM (frees RAM)
vagrant halt dc01               # stop one VM
vagrant ssh wazuh               # shell on a Linux VM
vagrant provision wazuh         # re-run that VM's setup script
vagrant destroy web01           # delete a VM completely (rebuild with vagrant up)
```

## Snapshots and rollback

After a VM is verified clean, it gets a snapshot called `clean`:

```powershell
vagrant snapshot save wazuh clean      # take a snapshot
vagrant snapshot list wazuh
vagrant snapshot restore wazuh clean   # roll back to the clean state (e.g. after attacks)
```

Roll back the victims (`dc01`, `ws01`, `web01`) after each attack round, so every scenario starts from known-good logs.

**Before shutting Windows down, run `vagrant halt`.** Powering off with VMs running is like pulling their plug. It already corrupted Wazuh's database download once.

If `vagrant` isn't recognized, reboot once after installing it, or use `& "C:\Program Files\Vagrant\bin\vagrant.exe"`.

## Wazuh

- Dashboard: **https://192.168.60.10**. Your browser warns about the self-signed certificate the first time; that's expected. After `vagrant up wazuh`, give it 2–3 minutes before the page loads.
- Vulnerability detection is **off** to save ~10 GB of disk (no scenario uses it). To turn it on, set `<enabled>yes</enabled>` in the `<vulnerability-detection>` block of `/var/ossec/etc/ossec.conf`, then `sudo systemctl restart wazuh-manager`.
- Username: `admin`. All generated passwords are in **`lab/.secrets/wazuh-passwords.txt`**. That folder is git-ignored; never commit it.

## Optional future additions

- **Security Onion:** network IDS + full packet capture. Too heavy to run alongside everything else on 32 GB.
- **pfSense:** a virtual firewall/router between lab segments.
