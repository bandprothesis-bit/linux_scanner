<#
.SYNOPSIS
    Install the VulnAgent for Windows and register the machine with DefectDojo.

.DESCRIPTION
    Run from an elevated PowerShell on each Windows machine. It:
      * copies vulnagent-win.ps1 and vulnagent-harden.ps1 to
        C:\Program Files\vulnagent (from this folder, or downloads them from
        GitHub when run on its own),
      * writes C:\ProgramData\vulnagent\defectdojo.json, readable only by
        SYSTEM and Administrators because it holds the API token,
      * creates the "vulnagent" scheduled task: daily as SYSTEM, at -At plus
        up to 45 minutes of random delay. It scans for missing updates and
        outdated software, and also finds the AI agents, local AI servers and
        MCP servers on the machine and their risks (turn that part off with
        -NoAiScan),
      * creates the "vulnagent-hardening" task at the same time: it checks the
        machine against the Microsoft security baseline and reports to
        DefectDojo, without changing anything (leave it out with -NoHardening),
      * creates the "vulnagent-actions" task: every 5 minutes it asks DefectDojo
        whether an administrator wants this machine to scan, install security
        updates, restart, check its hardening, or apply or undo the safe part
        of it (leave it out with -NoActions),
      * removes the "vulnagent-ai" task and script of earlier versions: the
        "vulnagent" task does the AI agent scan now,
      * runs the first scan, so the machine shows up in DefectDojo right away,
      * warns when the API key belongs to a DefectDojo administrator.

    Running it again updates the agent and keeps the existing config and time
    of day; values you pass (-Url, -Token, ...) replace the ones in the config.

    The MSI package (windows/msi) installs the scripts itself and runs this
    with -FromMsi for the rest.

.EXAMPLE
    $env:DD_API_TOKEN = '<token>'; .\install.ps1 -Url http://dojo.example.local:8080

.EXAMPLE
    .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$Url,
    [string]$Token,
    [string]$ProductType,
    [string]$ProductName,
    [string]$At = '03:30',
    [switch]$Insecure,
    [switch]$CheckCertificate,
    [switch]$NoRun,
    [switch]$NoHardening,
    [switch]$NoAiScan,
    [switch]$NoActions,
    [switch]$Uninstall,
    [switch]$Purge,
    [switch]$FromMsi,
    [string]$Source = 'https://raw.githubusercontent.com/bandprothesis-bit/linux_scanner/defectdojo/windows/vulnagent-win.ps1'
)

$ErrorActionPreference = 'Stop'
$TaskName = 'vulnagent'
$HardenTask = 'vulnagent-hardening'
$ActionTask = 'vulnagent-actions'
$OldAiTask = 'vulnagent-ai'   # earlier versions: the "vulnagent" task does the AI agent scan now
$BinDir = Join-Path $env:ProgramFiles 'vulnagent'
$DataDir = Join-Path $env:ProgramData 'vulnagent'
$Agent = Join-Path $BinDir 'vulnagent-win.ps1'
$Harden = Join-Path $BinDir 'vulnagent-harden.ps1'
$OldAiScan = Join-Path $BinDir 'vulnagent-ai.ps1'
$Conf = Join-Path $DataDir 'defectdojo.json'
$RegKey = 'HKLM:\SOFTWARE\vulnagent'   # address and group, for the MSI's dialog; never the key
$PowerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (right-click > Run as administrator).'
}

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $HardenTask -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $ActionTask -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $OldAiTask -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $DataDir 'actions.json') -Force -ErrorAction SilentlyContinue
    Remove-Item $RegKey -Recurse -Force -ErrorAction SilentlyContinue
    if ($FromMsi) {
        # Windows Installer removes the scripts. "Uninstall" in Windows has no -Purge, so the API key goes in any case.
        Remove-Item $Conf -Force -ErrorAction SilentlyContinue
    } else {
        Remove-Item $BinDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($Purge) {
        Remove-Item $DataDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host 'VulnAgent removed, including its config and reports.'
    } elseif ($FromMsi) {
        Write-Host "VulnAgent removed, including its config with the API key ($DataDir kept: logs and reports)."
    } else {
        Write-Host "VulnAgent removed ($DataDir kept; add -Purge to delete it)."
    }
    return
}

if ($PSVersionTable.PSVersion.Major -lt 5) {
    Write-Warning 'PowerShell 5.1 is recommended: install WMF 5.1 on Windows Server 2012 R2.'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072  # TLS 1.2

# "<organization name>" copied from the instructions without filling it in
foreach ($o in @(@('Url', $Url), @('ProductType', $ProductType), @('ProductName', $ProductName))) {
    if ($o[1] -match '[<>]') { throw "-$($o[0]) still has a placeholder: $($o[1]). Put your own value there, without < and >." }
}

# 1. agent and hardening script, from this folder or from next to -Source
function Install-Script([string]$Name, [string]$Target, [string]$Marker) {
    $local = if ($PSScriptRoot) { Join-Path $PSScriptRoot $Name } else { '' }
    $src = $Source -replace 'vulnagent-win\.ps1$', $Name
    if ($local -and (Test-Path $local)) {
        Copy-Item $local $Target -Force
    } elseif ($src -match '^https?://') {
        Write-Host "downloading $src"
        Invoke-WebRequest -Uri $src -OutFile $Target -UseBasicParsing
    } else {
        Copy-Item $src $Target -Force
    }
    Unblock-File $Target -ErrorAction SilentlyContinue
    if (-not (Select-String -Path $Target -Pattern $Marker -SimpleMatch -Quiet)) {
        Remove-Item $Target -Force
        throw "$src is not the $Name script"
    }
    Write-Host "installed $Target"
}
if ($FromMsi) {
    foreach ($f in $Agent, $Harden) { if (-not (Test-Path $f)) { throw "$f is missing: repair VulnAgent in Installed apps, or run the MSI again" } }
    # an update keeps the hardening check off where it was turned off
    if ((Get-ItemProperty $RegKey -ErrorAction SilentlyContinue).NoHardening -eq 1) { $NoHardening = [switch]$true }
} else {
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    Install-Script 'vulnagent-win.ps1' $Agent 'vulnagent for Windows'
}
if (-not $NoHardening -and -not $FromMsi) { Install-Script 'vulnagent-harden.ps1' $Harden 'vulnagent hardening for Windows' }
# the separate AI agent scan of earlier versions
Unregister-ScheduledTask -TaskName $OldAiTask -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item $OldAiScan -Force -ErrorAction SilentlyContinue

# 2. config, readable only by SYSTEM and Administrators (SIDs work in every language)
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
& icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "could not restrict access to $DataDir (icacls exit $LASTEXITCODE)" }

$cfg = [ordered]@{
    _comment             = 'VulnAgent for Windows -> DefectDojo. See windows/README.md for all options.'
    url                  = ''
    api_token            = ''
    product_type         = 'Windows servers'
    product_name         = '{host}'
    include_runtimes     = $true
    include_winget       = $true
    include_ai_agents    = $true
    install_updates      = 'none'
    reboot_after_updates = $false
    remote_actions       = $true
}
if (Test-Path $Conf) {
    $old = Get-Content -Path $Conf -Raw | ConvertFrom-Json
    foreach ($p in $old.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
    Write-Host "keeping existing $Conf"
}
if ($Url) { $cfg.url = $Url.TrimEnd('/') }
if ($Token) { $cfg.api_token = $Token } elseif ($env:DD_API_TOKEN) { $cfg.api_token = $env:DD_API_TOKEN }
if ($ProductType) { $cfg.product_type = $ProductType }
if ($ProductName) { $cfg.product_name = $ProductName }
if ($Insecure) { $cfg.verify_tls = $false } elseif ($CheckCertificate) { $cfg.verify_tls = $true }
if ($NoAiScan) { $cfg.include_ai_agents = $false }
if ($NoActions) { $cfg.remote_actions = $false }
if ([string]::IsNullOrWhiteSpace($cfg.product_type) -or $cfg.product_type -match '[<>]') {
    Write-Warning "The DefectDojo organization (product_type) in $Conf is '$($cfg.product_type)'. Using 'Windows servers' instead; for another one, run this again with -ProductType."
    $cfg.product_type = 'Windows servers'
}
if ([string]::IsNullOrWhiteSpace($cfg.product_name) -or $cfg.product_name -match '[<>]') { $cfg.product_name = '{host}' }
if (-not $cfg.url) { throw 'Pass the DefectDojo address: -Url http://<dojo-server>:8080' }
if (-not $cfg.api_token) {
    if (-not [Environment]::UserInteractive) { throw 'Pass the API token with -Token or $env:DD_API_TOKEN' }
    $sec = Read-Host -AsSecureString 'DefectDojo API v2 key'
    $cfg.api_token = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
}
[IO.File]::WriteAllText($Conf, (ConvertTo-Json -InputObject $cfg -Depth 4), (New-Object Text.UTF8Encoding $false))
Write-Host "wrote $Conf"
if (-not (Test-Path $RegKey)) { New-Item -Path $RegKey | Out-Null }
foreach ($v in @(@('Url', $cfg.url, 'String'), @('Group', $cfg.product_type, 'String'),
                 @('Insecure', [int]($cfg.verify_tls -eq $false), 'DWord'), @('NoHardening', [int][bool]$NoHardening, 'DWord'))) {
    New-ItemProperty -Path $RegKey -Name $v[0] -Value $v[1] -PropertyType $v[2] -Force | Out-Null
}

# 3. daily scheduled task as SYSTEM, at the time it already has unless -At is given
if (-not $PSBoundParameters.ContainsKey('At')) {
    $old = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $start = if ($old) { @($old.Triggers)[0].StartBoundary }
    if ("$start" -match 'T(\d\d:\d\d)') { $At = $Matches[1] }
}
$action = New-ScheduledTaskAction -Execute $PowerShellExe `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Agent`""
$trigger = New-ScheduledTaskTrigger -Daily -At $At -RandomDelay (New-TimeSpan -Minutes 45)
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Hours 4) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description 'VulnAgent: scan for missing updates, outdated software and AI agents, report to DefectDojo' -Force | Out-Null
Write-Host "scheduled task '$TaskName' runs daily at $At (+ up to 45 min)$(if (-not $cfg.include_ai_agents) { ', without the AI agent scan' })"

if ($NoHardening) {
    Unregister-ScheduledTask -TaskName $HardenTask -Confirm:$false -ErrorAction SilentlyContinue
    if (-not $FromMsi) { Remove-Item $Harden -Force -ErrorAction SilentlyContinue }
} else {
    # audit only: changes are made by hand with -Apply
    $action = New-ScheduledTaskAction -Execute $PowerShellExe `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Harden`""
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Hours 1) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $HardenTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description 'VulnAgent: compare with the Microsoft security baseline, report to DefectDojo (changes nothing)' -Force | Out-Null
    Write-Host "scheduled task '$HardenTask' runs daily at $At (+ up to 45 min), audit only"
}

if (-not $cfg.remote_actions) {
    Unregister-ScheduledTask -TaskName $ActionTask -Confirm:$false -ErrorAction SilentlyContinue
} else {
    # Every 5 minutes, not in the same second on every machine. Daily and repeated for a day: Windows Server 2012 can't
    # repeat without an end. After a start of Windows it runs early, to report that a restart is done.
    $from = (Get-Date).Date.AddSeconds((Get-Random -Maximum 300))
    $often = New-ScheduledTaskTrigger -Daily -At $from
    $often.Repetition = (New-ScheduledTaskTrigger -Once -At $from -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 1)).Repetition
    $atStart = New-ScheduledTaskTrigger -AtStartup
    $atStart.Delay = 'PT1M'
    $action = New-ScheduledTaskAction -Execute $PowerShellExe `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Agent`" -CheckActions"
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Hours 4) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $ActionTask -Action $action -Trigger $often, $atStart -Principal $principal -Settings $settings `
        -Description 'VulnAgent: do what an administrator asks for in DefectDojo (scan, security updates, restart, hardening)' -Force | Out-Null
    Write-Host "scheduled task '$ActionTask' asks DefectDojo every 5 minutes what to do (scan, security updates, restart, hardening)"
}

# 4. first scan (with the AI agent scan) and hardening check
if (-not $NoRun) {
    Write-Host ''
    Write-Host 'First scan (the Windows Update search can take several minutes)...'
    & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $Agent
    $rc = $LASTEXITCODE
    Write-Host ''
    switch ($rc) {
        0 { Write-Host 'Done: the machine is now in DefectDojo under Assets.' }
        2 { Write-Warning 'Part of the scan or of an upload failed (see the ERROR lines above).' }
        default { Write-Warning "The first scan failed (exit $rc). Fix the error above, then run: Start-ScheduledTask $TaskName" }
    }
    if (-not $NoHardening) {
        Write-Host ''
        Write-Host 'First hardening check (changes nothing)...'
        & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $Harden
        if ($LASTEXITCODE -eq 3) { Write-Warning "The hardening check failed. Fix the error above, then run: Start-ScheduledTask $HardenTask" }
    }
}

# 5. every machine holds this key, so it must not be an administrator's
$keyCheck = & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $Agent -CheckKey
if ($LASTEXITCODE -eq 2) { Write-Host ''; Write-Warning ($keyCheck -join ' ') }

Write-Host ''
Write-Host "Logs:    $DataDir\vulnagent.log (scan and AI agent scan), $DataDir\hardening.log"
Write-Host "Run now: Start-ScheduledTask $TaskName"
if (-not $NoHardening) {
    Write-Host "Hardening: $Harden -DryRun -Html `$env:TEMP\hardening.html  (report only), -Apply safe  (fix)"
}
