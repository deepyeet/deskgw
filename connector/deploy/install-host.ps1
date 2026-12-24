# B3 host installer: lrcrelay on juju-pc. YIYANG runs elevated. Script-only from agent.
# Verifies exe SHA256, decodes pairing code (pubkey+relay bearer hash, no secret),
# firewall Pi-only, logon task, excluded-port check. -DryRun prints steps.
param(
  [string]$RelayExe = ".\lrcrelay.exe",
  [Parameter(Mandatory=$true)][string]$Sha256,
  [Parameter(Mandatory=$true)][string]$PiIp,
  [Parameter(Mandatory=$true)][string]$PairingCode,
  [string]$TestCatalog = "C:\LrTest\Test.lrcat",
  [string]$RealCatalog = "",
  [string]$LightroomExe = "C:\Program Files\Adobe\Adobe Lightroom Classic\Lightroom.exe",
  [string]$ExportDir = "C:\LrTest\export",
  [string]$TokenFile = "$env:USERPROFILE\.config\lightroom-mcp\token",
  [switch]$DryRun
)
$ErrorActionPreference = "Stop"
function Step($m){ if($DryRun){ Write-Host "DRY: $m" } else { Write-Host $m } }
if($Sha256 -notmatch '^[0-9a-f]{64}$'){ throw "Sha256 must be 64 lowercase hex" }
if($PiIp -notmatch '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.'){ throw "PiIp must be tailnet 100.64.0.0/10" }
# Pairing decode + validate (no secret inside)
$b64 = $PairingCode.Replace('-','+').Replace('_','/')
while($b64.Length % 4){ $b64 += "=" }
$pair = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) | ConvertFrom-Json
if($pair.v -ne 1 -or $pair.grant_pubkey -notmatch '^[0-9a-f]{64}$' -or $pair.relay_bearer_sha256 -notmatch '^[0-9a-f]{64}$'){ throw "bad pairing code" }
if(Test-Path $RelayExe){
  $actual = (Get-FileHash $RelayExe -Algorithm SHA256).Hash.ToLower()
  if($actual -ne $Sha256){ throw "FAIL checksum: got $actual want $Sha256" }
  Write-Host "checksum OK $Sha256"
} elseif(-not $DryRun){ throw "relay exe not found: $RelayExe" }
if(-not $DryRun){
  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if(-not $admin){ throw "run elevated" }
  # Plugin ports must not be in Windows excluded ranges
  $excluded = netsh interface ipv4 show excludedportrange protocol=tcp
  foreach($p in 58763,58764,58790){ if($excluded -match "(?m)^\s*\d+\s+\d+.*$p"){ Write-Warning "check excluded ranges for $p manually" } }
}
$dest = "C:\Program Files\lrcrelay"
Step "install $RelayExe -> $dest\lrcrelay.exe (hash verified)"
Step "write $dest\config.ps1 (env: listen tailnet:58790, bearer hash, grant pubkey, catalogs, exe, export, token file)"
Step "firewall inbound TCP 58790 allow only $PiIp"
Step "logon scheduled task lrcrelay (current user, no elevation)"
Step "create export dir $ExportDir; test catalog dir (catalog itself created in Lightroom by Yiyang)"
if(-not $DryRun){
  New-Item -ItemType Directory -Force $dest, $ExportDir, (Split-Path $TestCatalog) | Out-Null
  Copy-Item $RelayExe "$dest\lrcrelay.exe" -Force
  $tailIp = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -match '^100\.' } | Select-Object -First 1).IPAddress
  if(-not $tailIp){ throw "no tailnet IPv4 found" }
  $cfg = @"
`$env:LRCRELAY_LISTEN = "$tailIp`:58790"
`$env:LRCRELAY_BEARER_SHA256 = "$($pair.relay_bearer_sha256)"
`$env:LRCRELAY_GRANT_PUBKEY = "$($pair.grant_pubkey)"
`$env:LRCRELAY_TEST_CATALOGS = "$TestCatalog"
`$env:LRCRELAY_REAL_CATALOGS = "$RealCatalog"
`$env:LRCRELAY_TEST_CATALOG = "$TestCatalog"
`$env:LRCRELAY_LIGHTROOM_EXE = "$LightroomExe"
`$env:LRCRELAY_EXPORT_DIR = "$ExportDir"
`$env:LRCRELAY_TOKEN_FILE = "$TokenFile"
& "$dest\lrcrelay.exe"
"@
  Set-Content "$dest\run.ps1" $cfg -Encoding UTF8
  if(Get-NetFirewallRule -DisplayName "lrcrelay" -ErrorAction SilentlyContinue){ Remove-NetFirewallRule -DisplayName "lrcrelay" }
  New-NetFirewallRule -DisplayName "lrcrelay" -Direction Inbound -Protocol TCP -LocalPort 58790 -RemoteAddress $PiIp -Action Allow | Out-Null
  $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -File `"$dest\run.ps1`""
  $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
  Register-ScheduledTask -TaskName "lrcrelay" -Action $action -Trigger $trigger -Force | Out-Null
  Write-Host "Done. Install pinned Lightroom plugin v0.32.0, create test catalog, start task: Start-ScheduledTask lrcrelay"
}
