<#
  Runs ON dc01 as SYSTEM (scheduled by 01_promote_dc.ps1). A small state machine
  driven by the machine's current role, so it survives the promotion reboot without
  any host->DC authentication:

    not-a-DC  -> install AD DS, create forest lab.local, reboot (re-runs at startup)
    is-a-DC   -> configure domain (DNS, users, audit GPO) + install Wazuh agent,
                 write ready-marker, remove itself.
#>
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force C:\lab | Out-Null

# Prefer the shared folder for logs/markers so the host can watch; fall back locally.
$collect = if (Test-Path 'C:\vagrant\.collect') { 'C:\vagrant\.collect' }
           elseif (Test-Path 'C:\vagrant')      { New-Item -ItemType Directory -Force 'C:\vagrant\.collect' | Out-Null; 'C:\vagrant\.collect' }
           else                                 { 'C:\lab' }
Start-Transcript -Path (Join-Path $collect 'dc01_setup.log') -Append | Out-Null

# Refresh the staged scripts from the shared folder if it is mounted, so host-side
# fixes take effect on the next run without rebuilding the VM.
if (Test-Path 'C:\vagrant\provision') {
  try { Copy-Item 'C:\vagrant\provision' 'C:\lab\provision' -Recurse -Force -ErrorAction Stop; Write-Host "[dc_setup] refreshed staged scripts" } catch {}
  if (Test-Path 'C:\vagrant\.env') { Copy-Item 'C:\vagrant\.env' 'C:\lab\.env' -Force -ErrorAction SilentlyContinue }
}

$role = (Get-CimInstance Win32_ComputerSystem).DomainRole
Write-Host "[dc_setup] $(Get-Date -Format u) role=$role"

try {
  if ($role -lt 4) {
    # ---- PROMOTE phase ----
    . C:\lab\provision\common\Read-LabEnv.ps1
    Write-Host "[dc_setup] Installing AD DS + DNS role..."
    Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
    Write-Host "[dc_setup] Creating forest $($LabEnv.LAB_DOMAIN) (several minutes)..."
    $dsrm = ConvertTo-SecureString $LabEnv.DSRM_PASSWORD -AsPlainText -Force
    Install-ADDSForest -DomainName $LabEnv.LAB_DOMAIN -DomainNetbiosName $LabEnv.LAB_NETBIOS `
      -InstallDns -SafeModeAdministratorPassword $dsrm -NoRebootOnCompletion -Force | Out-Null
    Write-Host "[dc_setup] Promotion done; rebooting. Setup resumes at next startup."
    Stop-Transcript | Out-Null
    shutdown /r /t 10 /c "MiniSOC dc01 post-promotion reboot"
    exit 0
  }

  # ---- CONFIGURE phase (already a DC) ----
  if (Test-Path 'C:\lab\dc01_ready.txt') { Write-Host "[dc_setup] Already configured."; return }
  & C:\lab\provision\dc01\02_configure_domain.ps1
  & C:\lab\provision\common\install_wazuh_agent.ps1 -Manager 192.168.60.10
  $stamp = "ready $(Get-Date -Format u)"
  $stamp | Set-Content (Join-Path $collect 'dc01_ready.txt')
  $stamp | Set-Content 'C:\lab\dc01_ready.txt'
  Write-Host "[dc_setup] dc01 fully configured."
  Unregister-ScheduledTask -TaskName 'MiniSOC-DCSetup' -Confirm:$false -ErrorAction SilentlyContinue
}
catch {
  Write-Host "[dc_setup] ERROR: $($_.Exception.Message)"
  "error $(Get-Date -Format u): $($_.Exception.Message)" | Set-Content (Join-Path $collect 'dc01_error.txt')
}
finally {
  try { Stop-Transcript | Out-Null } catch {}
}
