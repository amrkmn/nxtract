param(
    [Parameter(Mandatory = $true)][string]$Tag,
    [Parameter(Mandatory = $true)][string]$Target
)

$ErrorActionPreference = "Stop"

$version = $Tag.TrimStart('v')
if ([string]::IsNullOrWhiteSpace($version)) {
    $version = "0.0.0"
}

$arch = if ($Target -like "*aarch64*" -or $Target -like "*arm64*") {
    "arm64"
} else {
    "x64compatible"
}

$outputName = "nxtract-$Target-setup"

$iscc = (Get-Command iscc -ErrorAction SilentlyContinue)?.Source
if (-not $iscc) {
    $candidates = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    )
    $iscc = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}

if (-not $iscc) {
    throw "Inno Setup compiler (ISCC.exe) not found."
}

& $iscc `
    "/DMyAppVersion=$version" `
    "/DMyAppArch=$arch" `
    "/DMyOutputName=$outputName" `
    ".github/scripts/nxtract.iss"

if ($LASTEXITCODE -ne 0) {
    throw "ISCC failed with exit code $LASTEXITCODE"
}
