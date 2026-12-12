<#
  One-time host setup so collect_logs.ps1 can pull the Windows hosts' logs.

  collect_logs.ps1 runs the event exporter over WinRM straight to each Windows VM's
  lab IP, instead of through Vagrant. Vagrant can't log in to a promoted domain
  controller (no local account), and its NAT-forwarded WinRM port breaks after a VM
  suspend/resume. Direct WinRM to the lab IP avoids both, but needs those IPs in this
  host's WinRM TrustedHosts. This adds them (appending, not replacing); needs admin once.

  Undo later with:
    Set-Item WSMan:\localhost\Client\TrustedHosts -Value '' -Force      # clears it, or
    # edit the value to remove just the lab IPs if you have other trusted hosts
#>
$ips = '192.168.60.20', '192.168.60.30'   # dc01, ws01
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
if (-not $isAdmin) {
  Write-Host "Elevating to edit WinRM TrustedHosts..."
  Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$PSCommandPath`"" -Wait
  exit $LASTEXITCODE
}
Start-Service WinRM -ErrorAction SilentlyContinue
$cur = ''
try { $cur = (Get-Item WSMan:\localhost\Client\TrustedHosts).Value } catch {}
foreach ($ip in $ips) {
  if ($cur -like "*$ip*") { Write-Host "TrustedHosts already contains $ip." }
  elseif ([string]::IsNullOrEmpty($cur)) { Set-Item WSMan:\localhost\Client\TrustedHosts -Value $ip -Force; Write-Host "Added $ip." }
  else { Set-Item WSMan:\localhost\Client\TrustedHosts -Value $ip -Concatenate -Force; Write-Host "Appended $ip." }
  $cur = (Get-Item WSMan:\localhost\Client\TrustedHosts).Value
}
Write-Host "TrustedHosts = '$cur'"
