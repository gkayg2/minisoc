<#
  Scenario 05 - Endpoint activity, run ON ws01 (the victim workstation), elevated.
  Simulates what an attacker does after landing on a host. Each block maps to a rule:
    - Discovery burst            T1087.002  -> MS-009 (>=3 distinct discovery tools)
    - Encoded PowerShell         T1059.001  -> MS-007 (Base64 after -enc)
    - New account -> admin       T1136.002 / T1098 -> MS-010, MS-011, MS-012
    - Clear the Security log     T1070.001  -> MS-013

  Uses only built-in Windows tools and a throwaway local account. Nothing leaves ws01.
  It REFUSES to run anywhere but the ws01 lab VM.
#>
param([switch]$ClearLog)   # -ClearLog = run ONLY the Security-log wipe (MS-013)
$ErrorActionPreference = 'Continue'
if (-not (Get-NetIPAddress -IPAddress '192.168.60.30' -ErrorAction SilentlyContinue)) {
  Write-Error "REFUSING: this is not the ws01 lab VM (192.168.60.30)."; exit 2
}
function Banner($t) { Write-Host "`n=== $t ===  $(Get-Date -Format 'u')" }

# The log wipe is a SEPARATE phase on purpose: collect logs after the activity below
# (so MiniSOC sees the 4720/4732 account events) BEFORE clearing. Wazuh already has
# them via real-time forwarding, so the clear is what the 1102 detection (MS-013) needs.
if ($ClearLog) {
  Banner "Clear the Security event log (MS-013, T1070.001)"
  wevtutil cl Security      # logs 1102 as the first event of the freshly-emptied log
  Write-Host "  Security log cleared. Collect again to show MiniSOC the 1102 (MS-013)."
  exit 0
}

Banner "Discovery burst (MS-009)"
whoami /all | Out-Null
net user | Out-Null
net group "Domain Admins" /domain 2>$null | Out-Null
nltest /dclist:lab.local 2>$null | Out-Null
systeminfo | Out-Null
quser 2>$null | Out-Null

Banner "Encoded PowerShell (MS-007)"
# Encode a real command, so there are >=20 Base64 chars after -enc (what MS-007 needs)
$cmd = 'Get-Date; whoami; Get-Process | Select-Object -First 3'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -NoProfile -EncodedCommand $enc | Out-Null

Banner "Backdoor local admin (MS-010 create, MS-011 add-to-admins, MS-012 both)"
$u = 'svc_backup'
$p = ('Lab' + (Get-Random -Minimum 1000 -Maximum 9999) + '!x')
net user $u $p /add        # 4720 account created
net localgroup Administrators $u /add   # 4732 added to local Administrators
Write-Host "  created $u and added to local Administrators"

Write-Host "`nActivity done (discovery, encoded PS, backdoor admin)."
Write-Host "Next: collect logs + run MiniSOC, THEN run again with -ClearLog for MS-013."
Write-Host "Reset ws01 afterwards: vagrant snapshot restore ws01 clean"
