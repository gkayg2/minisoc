# Phase 2, step 1: promote dc01 to the first domain controller of lab.local.
# Vagrant reboots the VM after this script (reboot: true in the Vagrantfile).
$ErrorActionPreference = 'Stop'
. C:\vagrant\provision\common\Read-LabEnv.ps1

if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) {
  Write-Host "[dc01] Already a domain controller, skipping promotion."; exit 0
}

# Remember the NAT adapter's DNS server; it becomes the DC's forwarder for internet names.
New-Item -ItemType Directory -Force C:\lab | Out-Null
$labIf = (Get-NetIPAddress -IPAddress '192.168.60.20' -ErrorAction Stop).InterfaceIndex
$natDns = Get-DnsClientServerAddress -AddressFamily IPv4 |
  Where-Object { $_.InterfaceIndex -ne $labIf -and $_.ServerAddresses } |
  Select-Object -First 1 -ExpandProperty ServerAddresses
if ($natDns) { $natDns | Set-Content C:\lab\nat_dns.txt }
Write-Host "[dc01] Lab NIC ifIndex=$labIf, NAT DNS=$($natDns -join ',')"

Write-Host "[dc01] Installing AD DS role..."
Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null

Write-Host "[dc01] Creating forest $($LabEnv.LAB_DOMAIN) (this takes a few minutes)..."
$dsrm = ConvertTo-SecureString $LabEnv.DSRM_PASSWORD -AsPlainText -Force
Install-ADDSForest -DomainName $LabEnv.LAB_DOMAIN -DomainNetbiosName $LabEnv.LAB_NETBIOS `
  -InstallDns -SafeModeAdministratorPassword $dsrm -NoRebootOnCompletion -Force | Out-Null
Write-Host "[dc01] Promotion done; Vagrant will reboot the VM now."
