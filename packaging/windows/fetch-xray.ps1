param(
    [string]$Destination = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$version = '26.11.9'
$expected = '1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$work = Join-Path ([IO.Path]::GetTempPath()) ('sentry-xray-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $zip = Join-Path $work 'xray.zip'
    $url = "https://github.com/XTLS/Xray-core/releases/download/v$version/Xray-windows-64.zip"
    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing

    $actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "Xray-windows-64.zip checksum mismatch: expected $expected, got $actual"
    }

    $out = Join-Path $work 'out'
    Expand-Archive -Path $zip -DestinationPath $out
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    Copy-Item (Join-Path $out 'xray.exe') (Join-Path $Destination 'xray.exe') -Force

    $wintun = Join-Path $out 'wintun.dll'
    $installed = Join-Path $Destination 'wintun.dll'
    if ((Test-Path $wintun) -and -not (Test-Path $installed)) {
        Copy-Item $wintun $installed
    }
    Write-Host "xray-core $version installed to $Destination"
}
finally {
    Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
}
