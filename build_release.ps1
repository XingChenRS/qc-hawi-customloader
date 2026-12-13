<#
.SYNOPSIS
    Minimal release build for SM8975/Qcom EFI Loader (unsigned, empty qmcs FAT12).

.DESCRIPTION
    1. Compiles release/loader -> release/out/BootMenu.efi
       - Normal boot: loads resident \efisp\MemPatchDrv.efi and returns EFI_WARN_STALE_DATA.
       - Vol-Down: enters minimal Superfastboot ("FASTBOOTMODE" + single "Exit" option).
    2. Compiles release/driver -> release/out/MemPatchDrv.efi
    3. Packs a clean 30 MiB 4K-sector FAT12 image -> release/out/qmcs-release.img
       containing only EFI/Boot/BootMenu.efi and efisp/MemPatchDrv.efi.
#>
[CmdletBinding()]
param(
    [string]$ProductName = "sm8975",
    [switch]$SkipLoader,
    [switch]$SkipDriver
)

$ErrorActionPreference = "Stop"

$ReleaseRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutDir      = Join-Path $ReleaseRoot "out"
$StageDir    = Join-Path $OutDir "qmcs_stage"
$BootMenuOut = Join-Path $OutDir "BootMenu.efi"
$DriverOut   = Join-Path $OutDir "MemPatchDrv.efi"
$QmcsImgOut  = Join-Path $OutDir "qmcs-release.img"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

if (-not $SkipLoader) {
    Write-Host "[1/3] Building minimal release BootMenu.efi (product=$ProductName)..." -ForegroundColor Cyan
    $bat = Join-Path $ReleaseRoot "tools\build_release_loader.bat"
    & cmd /c "`"$bat`" `"$ProductName`" `"$BootMenuOut`""
    if ($LASTEXITCODE -ne 0) {
        throw "EDK2 release loader build failed (exit $LASTEXITCODE)"
    }
}

if (-not $SkipDriver) {
    Write-Host "[2/3] Building Rust resident driver MemPatchDrv.efi..." -ForegroundColor Cyan
    $driverDir = Join-Path $ReleaseRoot "driver"
    Push-Location $driverDir
    try {
        & cargo build --release --target aarch64-unknown-uefi --offline --bin mempatch
        if ($LASTEXITCODE -ne 0) {
            throw "Cargo driver build failed (exit $LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }
    $builtDrv = Join-Path $driverDir "target\aarch64-unknown-uefi\release\mempatch.efi"
    Copy-Item -Path $builtDrv -Destination $DriverOut -Force
    Write-Host "[OK] Driver copied to $DriverOut" -ForegroundColor Green
}

if (-not (Test-Path $BootMenuOut)) { throw "Missing $BootMenuOut" }
if (-not (Test-Path $DriverOut))   { throw "Missing $DriverOut" }

Write-Host "[3/3] Packing empty 30 MiB 4K-sector FAT12 image -> $QmcsImgOut..." -ForegroundColor Cyan
if (Test-Path $StageDir) {
    Remove-Item -Recurse -Force $StageDir
}
New-Item -ItemType Directory -Force -Path (Join-Path $StageDir "EFI\Boot"), (Join-Path $StageDir "efisp") | Out-Null
Copy-Item -Path $BootMenuOut -Destination (Join-Path $StageDir "EFI\Boot\BootMenu.efi") -Force
Copy-Item -Path $DriverOut   -Destination (Join-Path $StageDir "efisp\MemPatchDrv.efi") -Force

$packer = Join-Path $ReleaseRoot "tools\pack_qmcs.py"
$bpb    = Join-Path $ReleaseRoot "tools\templates\qmcs_bpb_4k.bin"
& python $packer --template $bpb $StageDir $QmcsImgOut
if ($LASTEXITCODE -ne 0) {
    throw "pack_qmcs.py failed (exit $LASTEXITCODE)"
}

Write-Host "`nRelease build artifacts:" -ForegroundColor Green
Get-Item $BootMenuOut, $DriverOut, $QmcsImgOut | ForEach-Object {
    $hash = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash
    Write-Host ("  {0,-20} {1,10} bytes  SHA256={2}" -f $_.Name, $_.Length, $hash)
}
