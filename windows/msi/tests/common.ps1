# Shared by the tests. They install, change and remove the agent for real: run them only on a throwaway machine.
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
    Remove-Item "$Work\uploads.jsonl", "$Work\defectdojo-ca.crt", "$Work\actions.jsonl", "$Work\waiting.txt" -ErrorAction SilentlyContinue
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
    @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' | Where-Object { $_.GetValue('DisplayName') -in 'Veltrix', 'vulnagent' } |
        ForEach-Object { [pscustomobject]@{ DisplayName = $_.GetValue('DisplayName'); DisplayVersion = $_.GetValue('DisplayVersion') } })
}
function Test-Trusted {
    $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$Work\defectdojo-ca.crt"
    Test-Path "Cert:\LocalMachine\Root\$($ca.Thumbprint)"
}
# what the agent asked for (take) and reported (result)
# use it as @(Get-Actions ...): in Windows PowerShell 5.1 a single object has no Count
function Get-Actions([string]$Step) {
    @(Get-Content "$Work\actions.jsonl" -Encoding UTF8 -ErrorAction SilentlyContinue | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.step -eq $Step })
}
function Wait-For([int]$Seconds, [scriptblock]$Test) {
    $end = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Test)) { if ((Get-Date) -gt $end) { return $false }; Start-Sleep -Seconds 2 }
    $true
}
# let the agent ask now, and wait until it is done
function Invoke-ActionTask([string[]]$Waiting) {
    [void](Wait-For 120 { (Get-Task 'vulnagent-actions').State -ne 'Running' })
    [IO.File]::WriteAllLines("$Work\waiting.txt", $Waiting)
    $before = @(Get-Actions 'take').Count
    Start-ScheduledTask 'vulnagent-actions'
    [void](Wait-For 60 { @(Get-Actions 'take').Count -gt $before -or (Get-Task 'vulnagent-actions').State -ne 'Running' })
    [void](Wait-For 600 { (Get-Task 'vulnagent-actions').State -ne 'Running' })
}
# {name: value} of what the safe hardening may touch, and of what is around it: registry, audit policy, event logs, firewall log
function Get-Settings {
    $all = @{}
    function Add-Values($Key) { foreach ($n in $Key.GetValueNames()) { $all["$($Key.Name -replace '^HKEY_LOCAL_MACHINE', 'HKLM')\$n"] = "$($Key.GetValueKind($n)) $(@($Key.GetValue($n)) -join ',')" } }
    foreach ($p in 'SOFTWARE\Policies', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies', 'SYSTEM\CurrentControlSet\Control\Lsa',
                   'SYSTEM\CurrentControlSet\Control\SecurityProviders', 'SYSTEM\CurrentControlSet\Control\Terminal Server', 'SYSTEM\CurrentControlSet\Services\LanManServer',
                   'SYSTEM\CurrentControlSet\Services\LanmanWorkstation', 'SYSTEM\CurrentControlSet\Services\LDAP', 'SYSTEM\CurrentControlSet\Services\WinRM') {
        Get-Item "HKLM:\$p" -ErrorAction SilentlyContinue | ForEach-Object { Add-Values $_ }
        Get-ChildItem "HKLM:\$p" -Recurse -ErrorAction SilentlyContinue | ForEach-Object { Add-Values $_ }
    }
    foreach ($p in 'NetBT', 'Tcpip', 'Tcpip6') { Get-Item "HKLM:\SYSTEM\CurrentControlSet\Services\$p\Parameters" -ErrorAction SilentlyContinue | ForEach-Object { Add-Values $_ } }
    $f = "$Work\auditpol.csv"
    & auditpol.exe /backup "/file:$f" | Out-Null
    Get-Content $f | Select-Object -Skip 1 | ConvertFrom-Csv -Header machine, target, sub, guid, incl, excl, value | Where-Object { $_.guid } | ForEach-Object { $all["audit $($_.sub)"] = $_.value }
    Remove-Item $f
    foreach ($l in 'Application', 'Security', 'System') { $all["log $l"] = "$((Get-WinEvent -ListLog $l).MaximumSizeInBytes)" }
    Get-NetFirewallProfile | ForEach-Object { $all["firewall $($_.Name)"] = "$($_.Enabled) $($_.DefaultInboundAction) $($_.LogBlocked) $($_.LogAllowed)" }
    $all
}
function Get-LogText { [IO.File]::ReadAllText($script:Log) }
