<#
  One command for the whole MiniSOC side of the lab:
    1. collect logs from the running VMs into lab_logs\<timestamp>
    2. run the MiniSOC engine over them
    3. open the HTML report

  From the lab\ folder:  .\run_minisoc.ps1
  Skip collection and reuse the newest capture:  .\run_minisoc.ps1 -NoCollect
#>
param([switch]$NoCollect, [int]$Hours = 24)
$ErrorActionPreference = 'Stop'
$labDir   = $PSScriptRoot
$repoRoot = Split-Path $labDir -Parent
$py = if (Get-Command py -ErrorAction SilentlyContinue) { 'py' } else { 'python' }

if (-not $NoCollect) { & (Join-Path $labDir 'collect\collect_logs.ps1') -Hours $Hours }

$latest = Get-ChildItem (Join-Path $repoRoot 'lab_logs') -Directory -ErrorAction SilentlyContinue |
          Sort-Object Name | Select-Object -Last 1
if (-not $latest) { Write-Error "No captures in lab_logs. Run without -NoCollect first."; exit 1 }
Write-Host "`n[minisoc] analyzing $($latest.Name)"

Push-Location $repoRoot
& $py -m minisoc analyze --logs $latest.FullName --out (Join-Path $repoRoot 'output')
$code = $LASTEXITCODE
Pop-Location

$report = Join-Path $repoRoot 'output\report.html'
if (Test-Path $report) { Write-Host "`n[minisoc] opening $report"; Start-Process $report }
# analyze exits 2 when something critical/high fired - that's a successful detection, not an error
exit 0
