# Shared by the tests. They install, change and remove vulnagent for real: run them only on a throwaway machine.
$ErrorActionPreference = 'Stop'
$Key = '0123456789abcdef0123456789abcdef01234567'
$AdminKey = 'fedcba9876543210fedcba9876543210fedcba98'
$BinDir = "$env:ProgramFiles\vulnagent"
$DataDir = "$env:ProgramData\vulnagent"
$Conf = "$DataDir\defectdojo.json"
$Work = Join-Path $PSScriptRoot 'work'
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$script:Failed = 0

function Check([string]$What, [bool]$Ok) {
    if ($Ok) { Write-Host "  ok    $What" } else { Write-Host "::error::$What"; $script:Failed++ }
}

function Start-Mock {
    Remove-Item "$Work\uploads.jsonl", "$Work\defectdojo-ca.crt" -ErrorAction SilentlyContinue
    $script:Mock = Start-Process python -ArgumentList "`"$PSScriptRoot\mock_dojo.py`"", "`"$Work`"" -PassThru -NoNewWindow -RedirectStandardOutput "$Work\mock.out" -RedirectStandardError "$Work\mock.err"
    foreach ($i in 1..60) { if ((Get-Content "$Work\mock.out" -ErrorAction SilentlyContinue) -match 'ready') { return }; Start-Sleep -Milliseconds 500 }
    throw "the mock server did not start: $(Get-Content "$Work\mock.err" -Raw)"
}
function Stop-Mock { if ($script:Mock) { Stop-Process -Id $script:Mock.Id -Force -ErrorAction SilentlyContinue } }

function Invoke-Msi([string]$Name, [string]$Arguments) {
    $script:Log = "$Work\$Name.log"
    $p = Start-Process msiexec.exe -ArgumentList "$Arguments /qn /l*v `"$script:Log`"" -Wait -PassThru
    Write-Host "== $Name -> $($p.ExitCode)"
    $p.ExitCode
}
function Get-Config { Get-Content $Conf -Raw | ConvertFrom-Json }
function Get-Task([string]$Name = 'vulnagent') { Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue }
function Get-Entries {
    @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' | Where-Object { $_.GetValue('DisplayName') -eq 'vulnagent' } |
        ForEach-Object { [pscustomobject]@{ DisplayVersion = $_.GetValue('DisplayVersion') } })
}
function Test-Trusted {
    $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$Work\defectdojo-ca.crt"
    Test-Path "Cert:\LocalMachine\Root\$($ca.Thumbprint)"
}
function Get-LogText { [IO.File]::ReadAllText($script:Log) }
