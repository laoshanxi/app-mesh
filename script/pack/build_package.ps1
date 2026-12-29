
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

$NSISExe = "C:\Program Files (x86)\NSIS\makensis.exe"
$NSISScript = Join-Path $ProjectRoot "script\pack\installer.nsi"
$rawPackageHome = if ($env:CMAKE_INSTALL_PREFIX) { $env:CMAKE_INSTALL_PREFIX } else { Join-Path $ProjectRoot "build\package_root" }
$PackageHome = [System.IO.Path]::GetFullPath($rawPackageHome).TrimEnd('\')
$AppVersion = if ($env:PROJECT_VERSION) { $env:PROJECT_VERSION } else { "3.0.1" }

Test-RequiredPath $NSISExe    "NSIS executable" -Required
Test-RequiredPath $NSISScript "NSIS script"     -Required
Test-RequiredPath (Join-Path $PackageHome "bin\appm.exe") "Rust CLI binary" -Required

$DexSource = "C:\local\bin\dex.exe"
$DexDestination = Join-Path $PackageHome "bin\dex.exe"
Test-RequiredPath $DexSource "Dex server binary" -Required
Copy-Item $DexSource $DexDestination -Force

$DexuserSource = "C:\local\bin\dexuser.exe"
$DexuserDestination = Join-Path $PackageHome "bin\dexuser.exe"
Test-RequiredPath $DexuserSource "Dex admin UI binary" -Required
Copy-Item $DexuserSource $DexuserDestination -Force

Write-Host "Building NSIS installer..."
& $NSISExe "/DPACKAGE_HOME=$PackageHome" "/DAPP_VERSION=$AppVersion" $NSISScript
if ($LASTEXITCODE -ne 0) { throw "NSIS build failed with exit code $LASTEXITCODE" }
Write-Host "Installer package created successfully."
