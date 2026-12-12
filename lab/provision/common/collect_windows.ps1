<#
  Runs INSIDE a Windows lab VM as a "collect" provisioner (vagrant provision <vm>
  --provision-with collect). Exports Security + Sysmon events to the shared lab
  folder as .collect\windows_<hostname>.jsonl, in the exact JSON-lines format
  MiniSOC's parser reads (TimeCreated, EventID, Channel, Computer, EventData).
  Mirrors scripts/export_windows_events.ps1 but writes to the shared folder.
#>
param([int]$Hours = 24)
$ErrorActionPreference = 'Stop'
$dir = 'C:\vagrant\.collect'
New-Item -ItemType Directory -Force $dir | Out-Null
$out = Join-Path $dir ("windows_{0}.jsonl" -f $env:COMPUTERNAME.ToLower())

$start = (Get-Date).AddHours(-$Hours)
$queries = @(
  @{ LogName = 'Security'; Id = 4624,4625,4688,4720,4728,4732,1102; StartTime = $start },
  @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1,3; StartTime = $start }
)
$count = 0
$writer = New-Object System.IO.StreamWriter($out, $false, (New-Object System.Text.UTF8Encoding($false)))
try {
  foreach ($q in $queries) {
    Get-WinEvent -FilterHashtable $q -ErrorAction SilentlyContinue | ForEach-Object {
      $xml = [xml]$_.ToXml(); $data = @{}
      foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
      $rec = [ordered]@{
        TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("o")
        EventID = $_.Id; Channel = $_.LogName; Computer = $_.MachineName; EventData = $data
      }
      $writer.WriteLine(($rec | ConvertTo-Json -Compress -Depth 4)); $count++
    }
  }
} finally { $writer.Close() }
Write-Host "[collect] $env:COMPUTERNAME: $count events -> $out"
