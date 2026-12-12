# Phase 2, step 2 (runs under Vagrant/WinRM as the still-local 'vagrant' account):
# stage the config scripts locally and register a boot-time SYSTEM state machine.
# We deliberately do NOT promote here. Promotion destabilises the WinRM shell and
# the reboot it needs would make `vagrant up` fail -> the VMware provider then
# DELETES the freshly-created VM. So all of promote/reboot/configure happens in
# dc_setup.ps1 as SYSTEM, after `vagrant up` has cleanly returned.
$ErrorActionPreference = 'Stop'

if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) {
  Write-Host "[dc01] Already a domain controller; nothing to schedule."; exit 0
}

New-Item -ItemType Directory -Force C:\lab | Out-Null

# Remember the NAT adapter's DNS server; it becomes the DC's internet forwarder.
$labIf = (Get-NetIPAddress -IPAddress '192.168.60.20' -ErrorAction Stop).InterfaceIndex
$natDns = Get-DnsClientServerAddress -AddressFamily IPv4 |
  Where-Object { $_.InterfaceIndex -ne $labIf -and $_.ServerAddresses } |
  Select-Object -First 1 -ExpandProperty ServerAddresses
if ($natDns) { $natDns | Set-Content C:\lab\nat_dns.txt }
Write-Host "[dc01] Lab NIC ifIndex=$labIf, NAT DNS=$($natDns -join ',')"

# Stage .env + the whole provision tree locally so the SYSTEM task never depends on
# the shared folder being mounted early at boot.
Copy-Item C:\vagrant\.env      C:\lab\.env -Force
Copy-Item C:\vagrant\provision C:\lab\provision -Recurse -Force

# Boot-time state machine: promote -> reboot -> configure -> agent. Fires once ~120s
# from now (kicks off on the already-running VM, after `vagrant up` returns) and again
# at every startup (to continue across the promotion reboot).
$sys      = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
              -ExecutionTimeLimit (New-TimeSpan -Hours 2) -StartWhenAvailable
$action   = New-ScheduledTaskAction -Execute 'powershell.exe' `
              -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\lab\provision\dc01\dc_setup.ps1'
$tStart = New-ScheduledTaskTrigger -AtStartup
$tKick  = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(120)
$triggers = @($tStart, $tKick)
Register-ScheduledTask -TaskName 'MiniSOC-DCSetup' -Principal $sys -Settings $settings `
  -Action $action -Trigger $triggers -Force | Out-Null

Write-Host "[dc01] Staged. SYSTEM task 'MiniSOC-DCSetup' will promote + configure dc01"
Write-Host "[dc01] shortly (it reboots itself once). Host-side progress:"
Write-Host "[dc01]   lab\.collect\dc01_setup.log   and   lab\.collect\dc01_ready.txt"
exit 0
