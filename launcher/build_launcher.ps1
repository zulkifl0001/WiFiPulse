$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$CscExe = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$Source = Join-Path $PSScriptRoot "WiFiPulseLauncher.cs"
$Manifest = Join-Path $PSScriptRoot "WiFiPulse.manifest"
$Icon = Join-Path $RootDir "assets\wifi_pulse_logo.ico"
$OutExe = Join-Path $RootDir "WiFi Pulse.exe"

if (-not (Test-Path $CscExe)) {
    throw "csc.exe not found at $CscExe"
}
if (-not (Test-Path $Icon)) {
    throw "Icon not found at $Icon"
}

& $CscExe `
    /nologo `
    /target:winexe `
    /optimize+ `
    /platform:anycpu `
    /win32icon:"$Icon" `
    /win32manifest:"$Manifest" `
    /r:System.Windows.Forms.dll `
    /out:"$OutExe" `
    "$Source"

if ($LASTEXITCODE -ne 0) {
    throw "csc.exe failed with exit code $LASTEXITCODE"
}

Write-Host "Built $OutExe"
