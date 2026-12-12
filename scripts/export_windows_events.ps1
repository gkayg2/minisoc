<#
.SYNOPSIS
  Export Windows Security + Sysmon events to the JSON-lines format MiniSOC reads.

.DESCRIPTION
  Run in an ELEVATED PowerShell (reading the Security log needs admin):
      Set-ExecutionPolicy -Scope Process Bypass
      .\export_windows_events.ps1 -Hours 24 -OutFile C:\temp\windows.jsonl

  Then copy windows.jsonl into the folder you pass to:  python -m minisoc analyze --logs <folder>

  Prerequisites on the lab VM:
    * Sysmon installed with a config, e.g.  sysmon64.exe -accepteula -i sysmonconfig.xml
    * Auditing on for logons and account changes:
        auditpol /set /subcategory:"Logon" /success:enable /failure:enable
        auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
        auditpol /set /subcategory:"Security Group Management" /success:enable
#>
param(
    [int]$Hours = 24,
    [string]$OutFile = "windows.jsonl"
)

$start = (Get-Date).AddHours(-$Hours)
$queries = @(
    @{ LogName = 'Security'; Id = 4624, 4625, 4688, 4720, 4728, 4732, 1102; StartTime = $start },
    @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1, 3; StartTime = $start }
)

$count = 0
$writer = New-Object System.IO.StreamWriter($OutFile, $false, (New-Object System.Text.UTF8Encoding($false)))
try {
    foreach ($q in $queries) {
        Get-WinEvent -FilterHashtable $q -ErrorAction SilentlyContinue | ForEach-Object {
            $xml = [xml]$_.ToXml()
            $data = @{}
            foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
            $record = [ordered]@{
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("o")
                EventID     = $_.Id
                Channel     = $_.LogName
                Computer    = $_.MachineName
                EventData   = $data
            }
            $writer.WriteLine(($record | ConvertTo-Json -Compress -Depth 4))
            $count++
        }
    }
}
finally {
    $writer.Close()
}
Write-Host "Exported $count events to $OutFile"
