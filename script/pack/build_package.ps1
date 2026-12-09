# script\pack\build_package.ps1

# Package application for Windows
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProjectRoot = Resolve-Path "$PSScriptRoot\..\.."
Set-Location $ProjectRoot

function Test-RequiredPath {
    param (
        [Parameter(Mandatory)]
        [string] $Path,
        [string] $Description = "Path",
        [switch] $Required
    )
    if (Test-Path $Path) { return $true }
    $msg = "$Description not found: $Path"
    if ($Required) { throw $msg }
    Write-Warning $msg
    return $false
}

# -----------------------------------------------------------------------------
# Build NSIS installer
# -----------------------------------------------------------------------------
$NSISExe = "C:\Program Files (x86)\NSIS\makensis.exe"
$NSISScript = Join-Path $ProjectRoot "script\pack\installer.nsi"
$rawPackageHome = if ($env:CMAKE_INSTALL_PREFIX) { $env:CMAKE_INSTALL_PREFIX } else { Join-Path $ProjectRoot "build\package_root" }
$PackageHome = [System.IO.Path]::GetFullPath($rawPackageHome).TrimEnd('\')
$AppVersion = if ($env:PROJECT_VERSION) { $env:PROJECT_VERSION } else { "3.0.1" }

Test-RequiredPath $NSISExe    "NSIS executable" -Required
Test-RequiredPath $NSISScript "NSIS script"     -Required
Test-RequiredPath (Join-Path $PackageHome "bin\appm.exe") "Rust CLI binary" -Required

# The authentication runtime is built by install_build_deps.ps1 into the same
# prepared-runtime prefix as the other Windows packaging dependencies. Keep it
# in the main package so the protected System App is self-contained.
$DexSource = "C:\local\bin\dex.exe"
$DexDestination = Join-Path $PackageHome "bin\dex.exe"
Test-RequiredPath $DexSource "Dex server binary" -Required
Copy-Item $DexSource $DexDestination -Force

# Dex administration web UI (built from the fork's examples/example-app by
# install_build_deps.ps1), packaged under the dexuser name.
$DexuserSource = "C:\local\bin\dexuser.exe"
$DexuserDestination = Join-Path $PackageHome "bin\dexuser.exe"
Test-RequiredPath $DexuserSource "Dex admin UI binary" -Required
Copy-Item $DexuserSource $DexuserDestination -Force

Write-Host "Building NSIS installer..."
& $NSISExe "/DPACKAGE_HOME=$PackageHome" "/DAPP_VERSION=$AppVersion" $NSISScript
if ($LASTEXITCODE -ne 0) { throw "NSIS build failed with exit code $LASTEXITCODE" }
Write-Host "Installer package created successfully."
