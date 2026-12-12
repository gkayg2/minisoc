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

# PowerShell 5.1's "-Encoding utf8" writes a BOM, which makes Python's json.loads and
# the log parsers choke on the first byte. Always write these files as UTF-8 *without* BOM.
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
function Write-TextNoBom($path, $text) { [System.IO.File]::WriteAllText($path, ($text -join "`n"), $Utf8NoBom) }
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
  Write-TextNoBom (Join-Path $dest 'web01_auth.log')   (& $vagrant ssh web01 -c "sudo cat /var/log/auth.log" 2>$null)
  Write-TextNoBom (Join-Path $dest 'web01_access.log') (& $vagrant ssh web01 -c "sudo cat /var/log/apache2/access.log" 2>$null)
}

# --- Windows event collection -> lab\.collect\windows_<host>.jsonl ---
# We run the exporter over WinRM straight to each host's lab IP, NOT through Vagrant.
# Vagrant can't log in to a promoted domain controller (no local account), and its
# NAT-forwarded WinRM port breaks after a VM suspend/resume; direct WinRM to the lab
# IP sidesteps both. This needs the lab IPs in the host's WinRM TrustedHosts (one-time:
# run lab\setup_dc_access.ps1). dc01 uses the domain account; ws01 the local one.
$collectDir = Join-Path $labDir '.collect'
New-Item -ItemType Directory -Force $collectDir | Out-Null
Remove-Item "$collectDir\*.jsonl" -ErrorAction SilentlyContinue
$exporter = Join-Path $labDir 'provision\common\collect_windows.ps1'
$secPw    = ConvertTo-SecureString 'vagrant' -AsPlainText -Force
$winHosts = @(
  @{ name = 'dc01'; ip = '192.168.60.20'; user = 'lab.local\vagrant' }
  @{ name = 'ws01'; ip = '192.168.60.30'; user = '.\vagrant' }
)
foreach ($h in $winHosts) {
  Write-Host "[collect] $($h.name) Security + Sysmon events"
  $cred = New-Object PSCredential($h.user, $secPw)
  try {
    Invoke-Command -ComputerName $h.ip -Authentication Negotiate -Credential $cred `
      -FilePath $exporter -ArgumentList $Hours -ErrorAction Stop |
      Where-Object { $_ -match '\[collect\]' } | ForEach-Object { "  $_" }
  } catch {
    Write-Warning "$($h.name) WinRM failed ($($_.Exception.Message.Split([Environment]::NewLine)[0])). Is it running? Did you run lab\setup_dc_access.ps1 once?"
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
} | ConvertTo-Json | ForEach-Object { Write-TextNoBom (Join-Path $dest 'assets.json') $_ }

Pop-Location
Write-Host "`nCollected into $dest"
Get-ChildItem $dest | ForEach-Object { "  {0,-22} {1,8:N0} bytes" -f $_.Name, $_.Length }
Write-Host "`nAnalyze with:  python -m minisoc analyze --logs `"$dest`""
