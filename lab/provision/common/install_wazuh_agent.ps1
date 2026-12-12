# Installs the Wazuh agent on a Windows VM and registers it with the manager.
# Verified 2026-12-12 against documentation.wazuh.com (4.14.11).
param(
  [string]$Manager = '192.168.60.10',
  [string]$Version = '4.14.11',
  [switch]$Sysmon            # also collect Microsoft-Windows-Sysmon/Operational
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'

if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
  $msi = "$env:TEMP\wazuh-agent-$Version-1.msi"
  Write-Host "[agent] Downloading Wazuh agent $Version..."
  Invoke-WebRequest "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version-1.msi" -OutFile $msi
  Write-Host "[agent] Installing (manager $Manager, name $env:COMPUTERNAME)..."
  $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"$Manager`" WAZUH_AGENT_NAME=`"$env:COMPUTERNAME`""
  if ($p.ExitCode -ne 0) { throw "Wazuh agent MSI failed with exit code $($p.ExitCode)" }
} else { Write-Host "[agent] Already installed." }

if ($Sysmon) {
  $xml = Get-Content $conf -Raw
  if ($xml -notmatch 'Microsoft-Windows-Sysmon/Operational') {
    $block = @"

  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
"@
    # Insert after the last </localfile> in the main config
    $idx = $xml.LastIndexOf('</localfile>')
    $xml = $xml.Insert($idx + '</localfile>'.Length, $block)
    Set-Content -Path $conf -Value $xml -Encoding ASCII
    Write-Host "[agent] Added Sysmon channel to ossec.conf."
  }
}

Restart-Service WazuhSvc -ErrorAction SilentlyContinue
if ((Get-Service WazuhSvc).Status -ne 'Running') { Start-Service WazuhSvc }
Write-Host "[agent] WazuhSvc: $((Get-Service WazuhSvc).Status)"
