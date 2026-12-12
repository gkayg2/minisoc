<#
  Pulls real logs off the running lab VMs into lab_logs\<timestamp>\ at the repo root
  (git-ignored: these hold real usernames and IPs). That folder is what you hand to
  MiniSOC:  python -m minisoc analyze --logs lab_logs\<timestamp>

  Collects whatever is currently running:
    web01  -> web01_auth.log, web01_access.log   (scp-free, via vagrant ssh)
    dc01   -> windows_dc01.jsonl                  (Security + Sysmon)
    ws01   -> windows_ws01.jsonl
  Also writes assets.json so the MiniSOC report labels IPs with hostnames.

  Run from the lab\ folder:  .\collect\collect_logs.ps1
#>
param([int]$Hours = 24)
$ErrorActionPreference = 'Stop'
$vagrant = if (Get-Command vagrant -ErrorAction SilentlyContinue) { 'vagrant' } else { 'C:\Program Files\Vagrant\bin\vagrant.exe' }
$labDir  = Split-Path $PSScriptRoot -Parent               # ...\lab
$repoRoot = Split-Path $labDir -Parent                    # ...\minisoc
$stamp   = Get-Date -Format 'yyyyMMdd-HHmmss'
$dest    = Join-Path $repoRoot "lab_logs\$stamp"
New-Item -ItemType Directory -Force $dest | Out-Null
Push-Location $labDir

function Is-Running($vm) {
  (& $vagrant status $vm 2>$null | Select-String "^$vm\s").ToString() -match 'running'
}

# --- web01 (Linux): copy auth.log and apache access.log via sudo cat over ssh ---
if (Is-Running 'web01') {
  Write-Host "[collect] web01 auth.log + access.log"
  & $vagrant ssh web01 -c "sudo cat /var/log/auth.log" 2>$null |
    Set-Content (Join-Path $dest 'web01_auth.log') -Encoding utf8
  & $vagrant ssh web01 -c "sudo cat /var/log/apache2/access.log" 2>$null |
    Set-Content (Join-Path $dest 'web01_access.log') -Encoding utf8
}

# --- dc01 / ws01 (Windows): run the collect provisioner, which writes to lab\.collect ---
$collectDir = Join-Path $labDir '.collect'
Remove-Item "$collectDir\*.jsonl" -ErrorAction SilentlyContinue
foreach ($vm in 'dc01','ws01') {
  if (Is-Running $vm) {
    Write-Host "[collect] $vm Security + Sysmon events"
    & $vagrant provision $vm --provision-with collect 2>&1 |
      Where-Object { $_ -match '\[collect\]' } | ForEach-Object { "  $_" }
  }
}
Get-ChildItem "$collectDir\*.jsonl" -ErrorAction SilentlyContinue |
  Move-Item -Destination $dest -Force

# --- assets.json: IP -> {hostname, role} so the MiniSOC report labels IPs ---
# (format must match minisoc/simulate.py: a dict of objects, not plain strings)
@{
  '192.168.60.10' = @{ hostname = 'wazuh'; role = 'SIEM (Wazuh)' }
  '192.168.60.20' = @{ hostname = 'dc01';  role = 'Domain controller' }
  '192.168.60.30' = @{ hostname = 'ws01';  role = 'Workstation' }
  '192.168.60.40' = @{ hostname = 'web01'; role = 'Web server (Ubuntu)' }
  '192.168.60.50' = @{ hostname = 'kali';  role = 'Attacker' }
} | ConvertTo-Json | Set-Content (Join-Path $dest 'assets.json') -Encoding utf8

Pop-Location
Write-Host "`nCollected into $dest"
Get-ChildItem $dest | ForEach-Object { "  {0,-22} {1,8:N0} bytes" -f $_.Name, $_.Length }
Write-Host "`nAnalyze with:  python -m minisoc analyze --logs `"$dest`""
