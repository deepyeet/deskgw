# HISTORICAL ONLY (U13 deleted the VM-direct client; tag
# vm-direct-last; legacy Pi installers superseded by the Ansible
# role): retained for reference, do not run.
<#
.SYNOPSIS A2: create muse-owned Hyper-V dev VM (DESIGN3 Track A, dev spec).
Run elevated on juju-pc by Yiyang only. -DryRun prints plan, changes nothing.
Spec: 8 vCPU, dynamic RAM 8-20GB, 200GB dynamic VHDX, nested virt, auto-start,
no shared folders/clipboard (enhanced session + guest file copy off), Default Switch NAT.
Checkpoints: Production type, automatic checkpoints OFF (manual baseline after
seed removal; Disabled would make baseline snapshot impossible).
Ubuntu cloud image SHA256-verified against official SHA256SUMS (or -UbuntuSha256 pin)
+ cloud-init NoCloud seed VHD (CIDATA). Prompts one-time tailnet key.
Failure cleanup: dismount seed, remove VM/VHDXs/image created by this run.
#>
[CmdletBinding()]
param(
  [string]$VMName = "muse-vm",
  [string]$VMPath = "C:\Hyper-V\muse-vm",
  [string]$SshPubKey = "__SSH_PUBKEY_PLACEHOLDER__",
  [string]$UbuntuImgUrl = "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
  [string]$UbuntuSha256 = "",
  [switch]$DryRun
)
$ErrorActionPreference = "Stop"
function Step($m){ Write-Host "== $m" }
if ($DryRun) {
  Step "DRY RUN: would create $VMName at $VMPath"
  Write-Host "Prechecks: qemu-img, Hyper-V cmdlets, Default Switch, >=30GB free, VM absent, ssh key set"
  Write-Host "8 vCPU, dynamic 8-20GB, 200GB VHDX, nested virt, auto-start, no shares/clipboard, Production checkpoints (auto off)"
  Write-Host "Download $UbuntuImgUrl + SHA256SUMS verify, convert (qemu-img), CIDATA seed, prompt tailnet key, start VM; failure cleanup removes created VM/files"
  return
}
# --- Prechecks before any change/prompt ---
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole("Administrator")) { throw "Run elevated" }
if ($SshPubKey -like "*PLACEHOLDER*") { throw "Pass -SshPubKey '<muse ssh public key>'" }
if (-not (Get-Command qemu-img -ErrorAction SilentlyContinue)) { throw "qemu-img not in PATH (install qemu first)" }
foreach ($c in "New-VM","New-VHD","Mount-VHD","Get-VMSwitch") {
  if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { throw "Hyper-V cmdlet $c missing (enable Hyper-V)" } }
if (-not (Get-VMSwitch -Name "Default Switch" -ErrorAction SilentlyContinue)) { throw "Default Switch missing" }
if (Get-VM -Name $VMName -ErrorAction SilentlyContinue) { throw "VM $VMName exists" }
$driveRoot = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($VMPath))
$freeGB = [math]::Round((Get-PSDrive ($driveRoot.TrimEnd(':\'))).Free / 1GB, 1)
if ($freeGB -lt 30) { throw "Only ${freeGB}GB free on $driveRoot (need >=30GB headroom)" }

$key = $null; $keyPlain = $null; $bstr = [IntPtr]::Zero
$created = @(); $seedMounted = $false; $vmCreated = $false
$img = Join-Path $VMPath "ubuntu.img"; $vhdx = Join-Path $VMPath "disk.vhdx"; $seed = Join-Path $VMPath "seed.vhdx"
try {
  $key = Read-Host "One-time tailnet auth key" -AsSecureString
  $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($key)
  $keyPlain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
  New-Item -ItemType Directory -Force $VMPath | Out-Null
  Step "Download Ubuntu cloud image"; Invoke-WebRequest $UbuntuImgUrl -OutFile $img; $created += $img
  Step "Verify SHA256"
  $expected = $UbuntuSha256.ToLower()
  if (-not $expected) {
    $sumsUrl = ($UbuntuImgUrl -replace '/[^/]+$','/SHA256SUMS')
    $sums = (Invoke-WebRequest $sumsUrl -UseBasicParsing).Content
    $imgName = [IO.Path]::GetFileName($UbuntuImgUrl)
    $line = ($sums -split "`n" | Where-Object { $_ -match [regex]::Escape($imgName) } | Select-Object -First 1)
    if (-not $line) { throw "No SHA256SUMS entry for $imgName" }
    $expected = ($line -split '\s+')[0].ToLower()
  }
  $actual = (Get-FileHash $img -Algorithm SHA256).Hash.ToLower()
  if ($actual -ne $expected) { throw "Ubuntu image SHA256 mismatch: got $actual want $expected" }
  Write-Host "SHA256 ok: $actual"
  Step "Convert to 200GB dynamic VHDX"
  & qemu-img convert -f qcow2 -O vhdx -o subformat=dynamic $img $vhdx; $created += $vhdx
  if ($LASTEXITCODE -ne 0) { throw "qemu-img convert failed rc=$LASTEXITCODE" }
  & qemu-img resize $vhdx 200G
  if ($LASTEXITCODE -ne 0) { throw "qemu-img resize failed rc=$LASTEXITCODE" }
  Step "Build cloud-init seed (contains tailnet key: delete seed after first boot)"
  $userData = (Get-Content "$PSScriptRoot\cloud-init\user-data.yaml" -Raw).Replace("__SSH_PUBKEY__",$SshPubKey).Replace("__TAILNET_KEY__",$keyPlain)
  New-VHD -Path $seed -SizeBytes 64MB -Dynamic | Out-Null; $created += $seed
  $disk = Mount-VHD -Path $seed -Passthru | Get-Disk; $seedMounted = $true
  Initialize-Disk -Number $disk.Number -PartitionStyle MBR | Out-Null
  $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
  Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel CIDATA -Confirm:$false | Out-Null
  $drive = "$($part.DriveLetter):"
  Set-Content "$drive\user-data" $userData -NoNewline
  Copy-Item "$PSScriptRoot\cloud-init\meta-data.yaml" "$drive\meta-data"
  Dismount-VHD -Path $seed; $seedMounted = $false
  Step "Create VM"
  New-VM -Name $VMName -Generation 2 -MemoryStartupBytes 8GB -VHDPath $vhdx -SwitchName "Default Switch" -Path $VMPath | Out-Null
  $vmCreated = $true
  Set-VMProcessor -VMName $VMName -Count 8 -ExposeVirtualizationExtensions $true
  Set-VMMemory -VMName $VMName -DynamicMemoryEnabled $true -MinimumBytes 8GB -MaximumBytes 20GB -StartupBytes 8GB
  # Production checkpoints, automatic OFF: manual baseline after seed removal.
  Set-VM -VMName $VMName -AutomaticStartAction Start -AutomaticStartDelay 30 -AutomaticStopAction Save -CheckpointType Production -AutomaticCheckpointsEnabled $false
  Set-VMFirmware -VMName $VMName -EnableSecureBoot Off
  Add-VMHardDiskDrive -VMName $VMName -Path $seed
  Disable-VMIntegrationService -VMName $VMName -Name "Guest Service Interface" -ErrorAction SilentlyContinue
  Step "Start VM"; Start-VM -Name $VMName
  Write-Host "Started. After cloud-init: ssh muse@muse-vm via tailnet, retrieve RDP password file, then remove seed drive + delete seed.vhdx (tailnet key inside), manual baseline checkpoint."
} catch {
  Write-Warning "Failed: $($_.Exception.Message) -- cleaning up created VM/files"
  if ($seedMounted) { Dismount-VHD -Path $seed -ErrorAction SilentlyContinue }
  if ($vmCreated) {
    Stop-VM -Name $VMName -TurnOff -Force -ErrorAction SilentlyContinue
    Remove-VM -Name $VMName -Force -ErrorAction SilentlyContinue
  }
  foreach ($f in $created) { Remove-Item $f -Force -ErrorAction SilentlyContinue }
  throw
} finally {
  if ($bstr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
  $keyPlain = $null; $userData = $null
  if ($key) { $key.Dispose() }
}
