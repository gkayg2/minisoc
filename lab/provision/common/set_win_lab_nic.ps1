<#
  Pins the lab NIC of a Windows VM to a static IP on 192.168.60.0/24.
  Vagrant's private_network leaves the second adapter on DHCP, but VMnet2 has no
  DHCP server, so it lands on a 169.254.x.x link-local address. Runs first, before
  the role scripts. Idempotent.
    args:  <lab-ip>   e.g. 192.168.60.20
#>
param([Parameter(Mandatory = $true)][string]$LabIp)
$ErrorActionPreference = 'Stop'

# Already set?
if (Get-NetIPAddress -IPAddress $LabIp -ErrorAction SilentlyContinue) {
  Write-Host "[net] $LabIp already present."; exit 0
}

# The lab NIC is the IPv4 adapter that is NOT the Vagrant NAT (192.168.58.x) and not loopback.
$nat = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
       Where-Object { $_.IPAddress -like '192.168.58.*' }
$lab = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
       Where-Object { $_.IPAddress -notlike '192.168.58.*' -and $_.IPAddress -ne '127.0.0.1' } |
       Select-Object -First 1
if (-not $lab) { throw "Could not find the lab NIC (only NAT present?)." }
$idx = $lab.InterfaceIndex
Write-Host "[net] lab NIC ifIndex=$idx currently $($lab.IPAddress); setting $LabIp/24"

# Drop the stale (link-local or wrong) address, remove any gateway, set static.
Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Remove-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceIndex $idx -IPAddress $LabIp -PrefixLength 24 | Out-Null

if (Get-NetIPAddress -IPAddress $LabIp -ErrorAction SilentlyContinue) {
  Write-Host "[net] lab NIC = $LabIp"
} else { throw "Failed to set $LabIp" }
