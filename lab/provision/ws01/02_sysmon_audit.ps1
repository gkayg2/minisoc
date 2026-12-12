# Phase 3, step 2: Sysmon (sysmon-modular "balanced" config) + apply the domain audit GPO.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$dir = 'C:\lab\sysmon'
New-Item -ItemType Directory -Force $dir | Out-Null

# Stop the VM from going to sleep when idle. A sleeping guest looks "suspended" to
# VMware, which breaks log collection and attack runs against this host.
powercfg /change standby-timeout-ac 0 | Out-Null
powercfg /change standby-timeout-dc 0 | Out-Null
powercfg /change hibernate-timeout-ac 0 | Out-Null
powercfg /change monitor-timeout-ac 0 | Out-Null

if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
  Write-Host "[ws01] Downloading Sysmon (download.sysinternals.com)..."
  Invoke-WebRequest 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile "$dir\Sysmon.zip"
  Expand-Archive "$dir\Sysmon.zip" -DestinationPath $dir -Force
  $sig = Get-AuthenticodeSignature "$dir\Sysmon64.exe"
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') {
    throw "Sysmon64.exe signature check failed: $($sig.Status) $($sig.SignerCertificate.Subject)"
  }

  Write-Host "[ws01] Downloading sysmon-modular balanced config..."
  Invoke-WebRequest 'https://github.com/olafhartong/sysmon-modular/releases/latest/download/sysmonconfig.xml' -OutFile "$dir\sysmonconfig.xml"
  [xml](Get-Content "$dir\sysmonconfig.xml" -Raw) | Out-Null   # fail early if not valid XML
  "sysmonconfig.xml SHA256 $((Get-FileHash "$dir\sysmonconfig.xml").Hash)  downloaded $(Get-Date -Format s)" |
    Set-Content "$dir\config-provenance.txt"

  & "$dir\Sysmon64.exe" -accepteula -i "$dir\sysmonconfig.xml" | Out-Null
}
Write-Host "[ws01] Sysmon: $((Get-Service Sysmon64).Status)"

# Pull the MiniSOC audit GPO from dc01 and show what's in effect
gpupdate /force | Out-Null
Write-Host "[ws01] Effective audit policy:"
auditpol /get /category:"Logon/Logoff","Account Management","Detailed Tracking"
$cmd = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue
Write-Host "[ws01] Command line in 4688: $([bool]$cmd.ProcessCreationIncludeCmdLine_Enabled)"
