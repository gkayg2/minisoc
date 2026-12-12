# Phase 2, step 2: DNS clean-up, test users, and the audit-policy GPO.
# Safe to re-run: existing users, OUs and GPOs are left as they are.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\common\Read-LabEnv.ps1"   # works from C:\vagrant or the staged C:\lab copy
Import-Module ActiveDirectory, GroupPolicy, DnsServer

# --- Wait for AD Web Services after the reboot ---
for ($i = 0; $i -lt 60; $i++) {
  try { $dom = Get-ADDomain -ErrorAction Stop; break } catch { Start-Sleep 10 }
}
if (-not $dom) { throw "AD did not come up within 10 minutes." }
$dn = $dom.DistinguishedName
Write-Host "[dc01] Domain $($dom.DNSRoot) is up."

# --- DNS: serve only on the lab network; never register the NAT address ---
$labIf = (Get-NetIPAddress -IPAddress '192.168.60.20').InterfaceIndex
Get-NetAdapter | Where-Object ifIndex -ne $labIf | ForEach-Object {
  Set-DnsClient -InterfaceIndex $_.ifIndex -RegisterThisConnectionsAddress $false
}
Set-DnsClientServerAddress -InterfaceIndex $labIf -ServerAddresses '127.0.0.1'
dnscmd /ResetListenAddresses 192.168.60.20 | Out-Null
if (Test-Path C:\lab\nat_dns.txt) {
  $fwd = Get-Content C:\lab\nat_dns.txt
  if (-not (Get-DnsServerForwarder).IPAddress) { Add-DnsServerForwarder -IPAddress $fwd }
}
# Drop any A record for dc01 that points somewhere other than the lab IP
Get-DnsServerResourceRecord -ZoneName $dom.DNSRoot -RRType A -ErrorAction SilentlyContinue |
  Where-Object { $_.HostName -in @('dc01', '@') -and $_.RecordData.IPv4Address.IPAddressToString -ne '192.168.60.20' } |
  Remove-DnsServerResourceRecord -ZoneName $dom.DNSRoot -Force
ipconfig /registerdns | Out-Null

# --- Users ---
# Right after promotion the AD -Filter index lags, so "exists" checks can miss objects
# that are really there. We create unconditionally and treat an "already exists" error
# as success, which is both correct and idempotent on re-runs.
function Test-AlreadyExists($err) {
  $m = "$($err.Exception.Message)"
  return ($m -match 'already (exists|in use)' -or $m -match 'specified (account|group) already')
}
$ou = "OU=LabUsers,$dn"
try { New-ADOrganizationalUnit -Name LabUsers -Path $dn -ProtectedFromAccidentalDeletion $false -ErrorAction Stop }
catch { if (-not (Test-AlreadyExists $_)) { throw } }

function New-LabUser($sam, $pw, $desc) {
  try {
    New-ADUser -Name $sam -SamAccountName $sam -UserPrincipalName "$sam@$($dom.DNSRoot)" `
      -Path $ou -Description $desc -Enabled $true -PasswordNeverExpires $true `
      -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -ErrorAction Stop
    Write-Host "[dc01] Created user $sam"
  } catch {
    if (Test-AlreadyExists $_) { Write-Host "[dc01] User $sam already present" }
    else { throw }
  }
}
$LabEnv.Keys | Where-Object { $_ -like 'USER_*' } | Sort-Object | ForEach-Object {
  New-LabUser ($_ -replace '^USER_') $LabEnv[$_] 'Lab test user'
}
try { New-ADGroup -Name Helpdesk -GroupScope Global -Path $ou -ErrorAction Stop }
catch { if (-not (Test-AlreadyExists $_)) { throw } }
New-LabUser 'helpdesk' $LabEnv.HELPDESK_PASSWORD 'Helpdesk support account'
Add-ADGroupMember Helpdesk -Members helpdesk -ErrorAction SilentlyContinue

# --- Audit policy GPO (advanced audit policy + command-line logging) ---
$gpoName = 'MiniSOC Audit Policy'
$gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO -Name $gpoName -Comment 'Audit settings for the MiniSOC lab' }
foreach ($target in @($dn, "OU=Domain Controllers,$dn")) {
  $linked = @((Get-GPInheritance -Target $target).GpoLinks | ForEach-Object DisplayName)
  if ($linked -notcontains $gpoName) {
    New-GPLink -Guid $gpo.Id -Target $target -LinkEnabled Yes -Enforced Yes | Out-Null
  }
}

# Registry-based settings
Set-GPRegistryValue -Guid $gpo.Id -Key 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
  -ValueName ProcessCreationIncludeCmdLine_Enabled -Type DWord -Value 1 | Out-Null
Set-GPRegistryValue -Guid $gpo.Id -Key 'HKLM\System\CurrentControlSet\Control\Lsa' `
  -ValueName SCENoApplyLegacyAuditPolicy -Type DWord -Value 1 | Out-Null   # advanced policy wins
Set-GPRegistryValue -Guid $gpo.Id -Key 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' `
  -ValueName EnableScriptBlockLogging -Type DWord -Value 1 | Out-Null       # Event 4104

# Advanced audit policy lives in audit.csv inside the GPO's SYSVOL folder.
# Setting value: 1 = Success, 2 = Failure, 3 = Success and Failure
$subcats = @(
  @('Audit Logon',                          '{0CCE9215-69AE-11D9-BED3-505054503030}', 3),
  @('Audit Logoff',                         '{0CCE9216-69AE-11D9-BED3-505054503030}', 1),
  @('Audit Special Logon',                  '{0CCE921B-69AE-11D9-BED3-505054503030}', 1),
  @('Audit Credential Validation',          '{0CCE923F-69AE-11D9-BED3-505054503030}', 3),
  @('Audit Kerberos Authentication Service','{0CCE9242-69AE-11D9-BED3-505054503030}', 3),
  @('Audit User Account Management',        '{0CCE9235-69AE-11D9-BED3-505054503030}', 3),
  @('Audit Security Group Management',      '{0CCE9237-69AE-11D9-BED3-505054503030}', 3),
  @('Audit Process Creation',               '{0CCE922B-69AE-11D9-BED3-505054503030}', 1),
  @('Audit Audit Policy Change',            '{0CCE922F-69AE-11D9-BED3-505054503030}', 3)
)
$names = @{1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure'}
$csv = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')
$csv += $subcats | ForEach-Object { ",System,$($_[0]),$($_[1]),$($names[$_[2]]),,$($_[2])" }
$gpoPath = "C:\Windows\SYSVOL\domain\Policies\{$($gpo.Id)}"
$auditDir = "$gpoPath\Machine\Microsoft\Windows NT\Audit"
New-Item -ItemType Directory -Force $auditDir | Out-Null
Set-Content "$auditDir\audit.csv" $csv -Encoding Unicode

# Tell clients the GPO contains Registry + Advanced Audit settings, then bump its version.
$adGpo = "CN={$($gpo.Id)},CN=Policies,CN=System,$dn"
$ext = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]' +
       '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'
$ver = (Get-ADObject $adGpo -Properties versionNumber).versionNumber + 1
Set-ADObject $adGpo -Replace @{ gPCMachineExtensionNames = $ext; versionNumber = $ver }
(Get-Content "$gpoPath\GPT.INI") -replace '^Version=.*', "Version=$ver" | Set-Content "$gpoPath\GPT.INI" -Encoding ASCII

# Apply now on the DC (and as a belt-and-braces fallback, set it locally too)
foreach ($s in $subcats) {
  $flags = switch ($s[2]) { 1 { '/success:enable' } 2 { '/failure:enable' } 3 { '/success:enable', '/failure:enable' } }
  auditpol /set /subcategory:"$($s[1])" @flags | Out-Null
}
gpupdate /force | Out-Null
Write-Host "[dc01] Effective audit policy:"
auditpol /get /category:"Logon/Logoff","Account Management","Detailed Tracking","Account Logon"
