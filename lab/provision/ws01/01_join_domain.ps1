# Phase 3, step 1: point DNS at dc01 and join lab.local. Vagrant reboots afterwards.
# dc01 must be up first: vagrant up dc01
$ErrorActionPreference = 'Stop'
. C:\vagrant\provision\common\Read-LabEnv.ps1

if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
  Write-Host "[ws01] Already joined to $((Get-CimInstance Win32_ComputerSystem).Domain)."; exit 0
}

$labIf = (Get-NetIPAddress -IPAddress '192.168.60.30' -ErrorAction Stop).InterfaceIndex
Set-DnsClientServerAddress -InterfaceIndex $labIf -ServerAddresses '192.168.60.20'
# Keep the NAT adapter from answering lab.local lookups
Get-NetAdapter | Where-Object ifIndex -ne $labIf | ForEach-Object {
  Set-DnsClient -InterfaceIndex $_.ifIndex -RegisterThisConnectionsAddress $false
}

for ($i = 0; $i -lt 30; $i++) {
  if (Resolve-DnsName "_ldap._tcp.dc._msdcs.$($LabEnv.LAB_DOMAIN)" -Type SRV -Server 192.168.60.20 -ErrorAction SilentlyContinue) { break }
  Start-Sleep 10
}

# LAB\vagrant is the box's admin account, carried into the domain when dc01 was promoted.
$cred = New-Object PSCredential ("$($LabEnv.LAB_NETBIOS)\vagrant", (ConvertTo-SecureString 'vagrant' -AsPlainText -Force))
Add-Computer -DomainName $LabEnv.LAB_DOMAIN -Credential $cred -Force
Write-Host "[ws01] Joined $($LabEnv.LAB_DOMAIN); Vagrant will reboot the VM now."
