# Dot-source inside a Windows VM: . C:\vagrant\provision\common\Read-LabEnv.ps1
# Loads C:\vagrant\.env (lab/.env on the host) into the $LabEnv hashtable.
$envPath = 'C:\vagrant\.env'
if (-not (Test-Path $envPath)) { throw "Missing $envPath. Run lab\new_env.ps1 on the host first." }
$LabEnv = @{}
Get-Content $envPath | Where-Object { $_ -match '^\s*[A-Za-z_][A-Za-z0-9_]*=' } | ForEach-Object {
  $k, $v = $_ -split '=', 2
  $LabEnv[$k.Trim()] = $v.Trim()
}
