# Dot-source inside a Windows VM: . C:\vagrant\provision\common\Read-LabEnv.ps1
# Loads the lab .env into $LabEnv. Prefers the shared folder (C:\vagrant\.env) but
# falls back to a staged local copy (C:\lab\.env) for the dc01 boot-time config task,
# which runs as SYSTEM before the shared folder is guaranteed to be mounted.
$envPath = @('C:\vagrant\.env', 'C:\lab\.env') | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $envPath) { throw "Missing .env (looked in C:\vagrant and C:\lab). Run lab\new_env.ps1 on the host first." }
$LabEnv = @{}
Get-Content $envPath | Where-Object { $_ -match '^\s*[A-Za-z_][A-Za-z0-9_]*=' } | ForEach-Object {
  $k, $v = $_ -split '=', 2
  $LabEnv[$k.Trim()] = $v.Trim()
}
