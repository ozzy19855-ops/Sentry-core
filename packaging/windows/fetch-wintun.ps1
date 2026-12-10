# Downloads the official Wintun driver DLL next to this script and verifies that it carries
# a valid WireGuard LLC Authenticode signature before it is bundled into the installers.
$ErrorActionPreference = 'Stop'
$version = '0.14.1'
$work = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$zip = Join-Path $work "wintun-$version.zip"
$out = Join-Path $work 'wintun'

Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-$version.zip" -OutFile $zip -UseBasicParsing
Expand-Archive -Path $zip -DestinationPath $out -Force
$dll = Join-Path $out 'wintun\bin\amd64\wintun.dll'

$sig = Get-AuthenticodeSignature -FilePath $dll
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'WireGuard LLC') {
    throw "wintun.dll signature check failed: $($sig.Status) $($sig.SignerCertificate.Subject)"
}
Copy-Item $dll (Join-Path $PSScriptRoot 'wintun.dll') -Force
Write-Host "wintun $version staged (signed by $($sig.SignerCertificate.Subject))"
