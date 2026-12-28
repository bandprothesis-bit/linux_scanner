<#
.SYNOPSIS
    Build vulnagent.msi, and sign it when a certificate is given.

.DESCRIPTION
    Run on Windows with the .NET SDK 8 or later (https://dotnet.microsoft.com/download).
    The package gets the version of ..\vulnagent-win.ps1, unless -Version is given.

    With -CertificateThumbprint, signs the scripts inside the package and the package itself with the code signing
    certificate from the certificate store (also one on a token). Needs signtool.exe from the Windows SDK. The
    scripts in the repository are not changed: signed copies are packed.

.EXAMPLE
    .\build.ps1

.EXAMPLE
    .\build.ps1 -CertificateThumbprint 0123456789ABCDEF0123456789ABCDEF01234567
#>
[CmdletBinding()]
param(
    [string]$Output = (Join-Path $PSScriptRoot 'out'),
    [string]$Version,
    [string]$CertificateThumbprint,
    [string]$TimestampServer = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'
$thumb = $CertificateThumbprint -replace '\s', ''
$scripts = Join-Path $PSScriptRoot '..'
$signed = $null
try {
    if ($thumb) {
        $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert | Where-Object { $_.Thumbprint -eq $thumb } | Select-Object -First 1
        if (-not $cert) { throw "no code signing certificate with the thumbprint $thumb in the certificate store" }
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue | Sort-Object FullName | Select-Object -Last 1
        if (-not $signtool) { throw 'signtool.exe not found: install the Windows SDK (Signing Tools for Desktop Apps)' }
        $signed = Join-Path ([IO.Path]::GetTempPath()) "vulnagent-$([guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $signed | Out-Null
        foreach ($f in 'vulnagent-win.ps1', 'vulnagent-harden.ps1', 'install.ps1') {
            Copy-Item (Join-Path $scripts $f) $signed
            $r = Set-AuthenticodeSignature -FilePath (Join-Path $signed $f) -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampServer
            if ($r.Status -ne 'Valid') { throw "could not sign ${f}: $($r.StatusMessage)" }
        }
        $scripts = $signed
    }
    $options = @("-p:ScriptDir=$((Resolve-Path $scripts).Path)")
    if ($Version) { $options += "-p:AgentVersion=$Version" }
    & dotnet build (Join-Path $PSScriptRoot 'vulnagent.wixproj') -c Release -o $Output --no-incremental --nologo @options
    if ($LASTEXITCODE -ne 0) { throw "the build failed (exit $LASTEXITCODE)" }
    $msi = Join-Path $Output 'vulnagent.msi'
    # WiX makes a folder for the language of strings.wxl
    Move-Item (Join-Path $Output 'en-US\vulnagent.msi') $msi -Force
    Remove-Item (Join-Path $Output 'en-US') -Recurse
    if ($thumb) {
        & $signtool.FullName sign /sha1 $thumb /fd SHA256 /tr $TimestampServer /td SHA256 /d vulnagent $msi
        if ($LASTEXITCODE -ne 0) { throw "could not sign $msi (exit $LASTEXITCODE)" }
    }
} finally {
    if ($signed) { Remove-Item $signed -Recurse -Force -ErrorAction SilentlyContinue }
}
Write-Host "$msi$(if (-not $thumb) { ' (not signed)' })"
Write-Host "SHA-256: $((Get-FileHash $msi -Algorithm SHA256).Hash)"
