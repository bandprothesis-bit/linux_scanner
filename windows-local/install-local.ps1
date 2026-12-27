<#
.SYNOPSIS
    Install vulnagent-local for Windows: daily vulnerability, CISA KEV, AI agent
    and MCP server monitoring, no-restart Windows Update automation, and
    workload-aware OS hardening.

.DESCRIPTION
    Run from an elevated PowerShell on each Windows machine. It:
      * copies vulnagent-local-scan.ps1, vulnagent-local-harden.ps1 and
        vulnagent-local-monitor.ps1 to C:\Program Files\vulnagent-local,
      * creates C:\vulnagent-local, readable only by SYSTEM and Administrators,
        and writes config.json there (safely backing up corrupt configs if any),
      * registers daily scheduled task(s) as SYSTEM under \vulnagent-local\:
          - Default (Unified Monitor):
              * \vulnagent-local\vulnagent-local-daily: runs daily at -At
                (+ random delay, default 15 min). Runs in the background at
                below-normal priority, for 3 hours at most, and only when a
                network is available (-AllowOffline turns that off). Task
                Scheduler tries again twice, 15 min apart, if it fails.
              * \vulnagent-local\vulnagent-local-catchup (auto-enabled on
                workstations/laptops or with -CatchUpOnStartup): runs 5 minutes
                after startup if no successful scan finished in the last 20 hours.
          - Optional (-LegacySplitTasks): separate staggered scan & hardening tasks.
      * supports -InstallUpdates security|all (always with NO automatic restart),
        -AutoHardenSafe (workload-aware safe hardening), -WebhookUrl,
        -WebhookFormat (json|slack|teams|discord), -AlertMinSeverity,
        -WakeToRun, -ScheduleOnly, -Status, and -Uninstall.

    Running it again updates the scripts and keeps config.json. The task is
    created again from the options of this run, so give -At, -AutoHardenSafe,
    -NoHardening, -WakeToRun and the like again each time (also with
    -ScheduleOnly).

.EXAMPLE
    .\install-local.ps1
    Install with daily unified monitoring (03:30 + up to 15 min delay) and
    automatic startup catch-up on workstations.

.EXAMPLE
    .\install-local.ps1 -At '09:00' -RandomDelayMinutes 0 -InstallUpdates security
    Daily scan + no-restart security patching at 09:00 sharp.

.EXAMPLE
    .\install-local.ps1 -InstallUpdates security -WebhookUrl 'https://hooks.slack.com/...' -WebhookFormat slack
    Install with Slack alerts on new High/Critical vulnerabilities and CISA KEV hits.

.EXAMPLE
    .\install-local.ps1 -Status
    Show scheduled task health and latest vulnerability/AI/MCP/hardening summary.

.EXAMPLE
    .\install-local.ps1 -Uninstall
    Remove tasks and installed scripts (keeps C:\vulnagent-local reports/backups; add -Purge to delete all).
#>
[CmdletBinding()]
param(
    [string]$At = '03:30',
    [ValidateRange(0, 180)][int]$RandomDelayMinutes = 15,
    [int]$KeepDays = -1,
    [string[]]$ReportReaders,
    [ValidateSet('none', 'security', 'all')][string]$InstallUpdates,
    [switch]$UnifiedMonitor,
    [switch]$LegacySplitTasks,
    [switch]$AutoHardenSafe,
    [string]$WebhookUrl,
    [ValidateSet('json', 'slack', 'teams', 'discord')][string]$WebhookFormat,
    [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$AlertMinSeverity,
    [switch]$CatchUpOnStartup,
    [switch]$NoStartupCatchUp,
    [switch]$WakeToRun,
    [switch]$AllowOffline,
    [switch]$ScheduleOnly,
    [switch]$Status,
    [switch]$NoRun,
    [switch]$NoHardening,
    [switch]$NoAiScan,
    [switch]$Uninstall,
    [switch]$Purge,
    [string]$Source = 'https://raw.githubusercontent.com/bandprothesis-bit/linux_scanner/defectdojo/windows-local/vulnagent-local-scan.ps1'
)

$ErrorActionPreference = 'Stop'
$TaskPath = '\vulnagent-local\'
$DailyTask = 'vulnagent-local-daily'
$CatchupTask = 'vulnagent-local-catchup'
$LegacyScanTask = 'vulnagent-local-scan'
$LegacyHardenTask = 'vulnagent-local-hardening'
$LegacyMonitorTask = 'vulnagent-local-monitor'
$OldAiTask = 'vulnagent-local-ai'

$BinDir = Join-Path $env:ProgramFiles 'vulnagent-local'
$DataDir = Join-Path "$env:SystemDrive\" 'vulnagent-local'
$OldDataDir = Join-Path $env:ProgramData 'vulnagent-local'
$ReportDir = Join-Path $DataDir 'reports'
$Agent = Join-Path $BinDir 'vulnagent-local-scan.ps1'
$Harden = Join-Path $BinDir 'vulnagent-local-harden.ps1'
$Monitor = Join-Path $BinDir 'vulnagent-local-monitor.ps1'
$OldAiScan = Join-Path $BinDir 'vulnagent-local-ai.ps1'
$Conf = Join-Path $DataDir 'config.json'
$PowerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

if ($Status) {
    $monLocal = if (Test-Path -LiteralPath $Monitor) { $Monitor }
                elseif ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'vulnagent-local-monitor.ps1'))) { Join-Path $PSScriptRoot 'vulnagent-local-monitor.ps1' }
                else { $null }
    if ($monLocal) {
        & $monLocal -Status
        return
    }
    Write-Host 'vulnagent-local is not installed yet.'
    return
}

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (right-click > Run as administrator).'
}

function Remove-ExistingTasks {
    foreach ($name in @($DailyTask, $CatchupTask, $LegacyScanTask, $LegacyHardenTask, $LegacyMonitorTask, $OldAiTask)) {
        Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskPath '\' -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
}

if ($Uninstall) {
    Remove-ExistingTasks
    try {
        $sched = New-Object -ComObject Schedule.Service
        $sched.Connect()
        $sched.GetFolder('\').DeleteFolder('vulnagent-local', 0)
    } catch { }
    Remove-Item $BinDir -Recurse -Force -ErrorAction SilentlyContinue
    if ($Purge) {
        Remove-Item $DataDir, $OldDataDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host 'vulnagent-local removed, including its config, reports and hardening backups.'
    } else {
        Write-Host "vulnagent-local removed ($DataDir kept, with the reports and hardening backups; add -Purge to delete it)."
    }
    return
}

if ($PSVersionTable.PSVersion.Major -lt 5) {
    Write-Warning 'PowerShell 5.1 is recommended: install WMF 5.1 on Windows Server 2012 R2.'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072   # TLS 1.2
if ($WebhookUrl -and $WebhookUrl -notmatch '^https://[^/\s]+') {
    throw '-WebhookUrl must start with https://, because the alerts list the weaknesses of this machine.'
}
if ($UnifiedMonitor -and $LegacySplitTasks) { throw 'Use either -UnifiedMonitor (the default) or -LegacySplitTasks, not both.' }

$useUnified = (-not $LegacySplitTasks)
$parsedAt = $null
try {
    $parsedAt = [datetime]::Parse($At, [Globalization.CultureInfo]::InvariantCulture)
} catch {
    try { $parsedAt = [datetime]::Parse($At) } catch { throw "Invalid -At time '$At'. Use 24-hour HH:mm format (e.g. '03:30' or '09:00')." }
}

# 1. install scripts from local folder or -Source
function Install-Script([string]$Name, [string]$Target, [string]$Marker, [switch]$Optional) {
    $local = if ($PSScriptRoot) { Join-Path $PSScriptRoot $Name } else { '' }
    $src = $Source -replace 'vulnagent-local-scan\.ps1$', $Name
    if ($local -and (Test-Path -LiteralPath $local)) {
        Copy-Item -LiteralPath $local -Destination $Target -Force
    } elseif ($src -match '^https?://') {
        try {
            Write-Host "downloading $src"
            Invoke-WebRequest -Uri $src -OutFile $Target -UseBasicParsing
        } catch {
            if ($Optional) { Write-Warning "optional script $Name not found at $src"; return $false }
            throw
        }
    } elseif (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination $Target -Force
    } elseif ($Optional) {
        return $false
    } else {
        throw "cannot find $Name in $PSScriptRoot or $src"
    }
    Unblock-File $Target -ErrorAction SilentlyContinue
    if (-not (Select-String -Path $Target -Pattern $Marker -SimpleMatch -Quiet)) {
        Remove-Item -LiteralPath $Target -Force -ErrorAction SilentlyContinue
        throw "$src is not the $Name script"
    }
    Write-Host "installed $Target"
    $true
}

$hasMonitor = Test-Path -LiteralPath $Monitor
if (-not $ScheduleOnly) {
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    [void](Install-Script 'vulnagent-local-scan.ps1' $Agent 'vulnagent-local scan for Windows')
    if (-not $NoHardening) { [void](Install-Script 'vulnagent-local-harden.ps1' $Harden 'vulnagent-local hardening for Windows') }
    $hasMonitor = Install-Script 'vulnagent-local-monitor.ps1' $Monitor 'vulnagent-local unified monitor for Windows' -Optional:(-not $useUnified)
    Remove-Item $OldAiScan -Force -ErrorAction SilentlyContinue
} else {
    $need = @($Agent) + @(if ($useUnified) { $Monitor }) + @(if (-not $NoHardening) { $Harden })
    $missing = @($need | Where-Object { -not (Test-Path -LiteralPath $_) })
    if ($missing) { throw "Not installed yet: $($missing -join ', '). Run this once without -ScheduleOnly." }
}

# 2. config and secured data folder C:\vulnagent-local
if ((Test-Path $OldDataDir) -and -not (Test-Path $DataDir)) {
    Move-Item $OldDataDir $DataDir
    Write-Host "moved $OldDataDir to $DataDir"
}
$cfg = [ordered]@{
    _comment              = 'vulnagent-local for Windows: reports stay on this machine. See README.md for all options.'
    include_runtimes      = $true
    include_winget        = $true
    include_cisa_kev      = $true
    include_certificates  = $true
    include_ai_agents     = $true
    install_updates       = 'none'
    exclude_kb            = @()
    max_updates_per_run   = 0
    reboot_after_updates  = $false
    workload_aware        = $true
    event_log_alerts      = $true
    alert_webhook_url     = ''
    alert_webhook_headers = @{}
    alert_webhook_format  = 'json'
    alert_min_severity    = 'High'
    alert_on_new_only     = $true
    hardening_exclude     = @()
    keep_reports_days     = 90
    report_readers        = @()
}
if (Test-Path -LiteralPath $Conf) {
    try {
        $raw = Get-Content -LiteralPath $Conf -Raw
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
            $old = $raw | ConvertFrom-Json
            foreach ($p in $old.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
            Write-Host "keeping existing $Conf"
        }
    } catch {
        $bak = "$Conf.corrupt-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
        Copy-Item -LiteralPath $Conf -Destination $bak -Force -ErrorAction SilentlyContinue
        Write-Warning "Existing $Conf was invalid JSON (backed up to $bak); recreating with defaults."
    }
}
if ($KeepDays -ge 0) { $cfg.keep_reports_days = $KeepDays }
if ($ReportReaders) { $cfg.report_readers = @($ReportReaders | Where-Object { $_ -and $_ -ne 'none' }) }
if ($NoAiScan) { $cfg.include_ai_agents = $false }
if ($InstallUpdates) {
    $cfg.install_updates = $InstallUpdates
    $cfg.reboot_after_updates = $false
}
if ($WebhookUrl) { $cfg.alert_webhook_url = $WebhookUrl }
if ($WebhookFormat) { $cfg.alert_webhook_format = $WebhookFormat }
if ($AlertMinSeverity) { $cfg.alert_min_severity = $AlertMinSeverity }

New-Item -ItemType Directory -Force -Path (Join-Path $ReportDir 'history') | Out-Null
& icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw "could not restrict access to $DataDir (icacls exit $LASTEXITCODE)" }
& icacls.exe (Join-Path $DataDir '*') /reset /T /C /Q | Out-Null
& icacls.exe $DataDir /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
foreach ($r in @($cfg.report_readers)) {
    & icacls.exe $ReportDir /grant "${r}:(OI)(CI)RX" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "could not give $r read access to $ReportDir (icacls exit $LASTEXITCODE)" }
    Write-Host "$r can read $ReportDir"
}

[IO.File]::WriteAllText($Conf, (ConvertTo-Json -InputObject $cfg -Depth 4), (New-Object Text.UTF8Encoding $false))
Write-Host "wrote $Conf"

# 3. daily scheduled task(s) as SYSTEM under \vulnagent-local\
Remove-ExistingTasks
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$isWorkstation = $false
try { $isWorkstation = ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 1) } catch { }
$enableCatchup = if ($NoStartupCatchUp) { $false } elseif ($CatchUpOnStartup) { $true } else { $isWorkstation }

function New-TaskSettings([int]$HoursLimit) {
    $params = @{
        StartWhenAvailable         = $true
        AllowStartIfOnBatteries    = $true
        DontStopIfGoingOnBatteries = $true
        ExecutionTimeLimit         = (New-TimeSpan -Hours $HoursLimit)
        MultipleInstances          = 'IgnoreNew'
        RestartCount               = 2
        RestartInterval            = (New-TimeSpan -Minutes 15)
        Compatibility              = 'Win8'
        Priority                   = 7   # below normal, also for the disk; 4 to 6 are normal
    }
    if (-not $AllowOffline) { $params.RunOnlyIfNetworkAvailable = $true }
    if ($WakeToRun) { $params.WakeToRun = $true }
    New-ScheduledTaskSettingsSet @params
}

if ($useUnified -and $hasMonitor) {
    $triggerParams = @{ Daily = $true; At = $parsedAt.ToString('HH:mm') }
    if ($RandomDelayMinutes -gt 0) { $triggerParams.RandomDelay = (New-TimeSpan -Minutes $RandomDelayMinutes) }
    $trigger = New-ScheduledTaskTrigger @triggerParams

    $mArgs = "-WindowStyle Hidden -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Monitor`""
    if ($NoHardening) { $mArgs += ' -NoHardening' }
    if ($AutoHardenSafe) { $mArgs += ' -AutoHarden' }

    $action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $mArgs
    $settings = New-TaskSettings 3
    Register-ScheduledTask -TaskPath $TaskPath -TaskName $DailyTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description 'vulnagent-local: daily vulnerability, CISA KEV, AI/MCP scan, no-restart Windows Update, and workload-aware hardening' -Force | Out-Null
    $delayText = if ($RandomDelayMinutes -gt 0) { " (+ up to $RandomDelayMinutes min)" } else { ' (exact)' }
    Write-Host "scheduled task '$TaskPath$DailyTask' runs daily at $($parsedAt.ToString('HH:mm'))$delayText, retries=2x15m, updates=$($cfg.install_updates) (no restart), auto-harden=$([bool]$AutoHardenSafe)"

    if ($enableCatchup) {
        $catchupTrigger = New-ScheduledTaskTrigger -AtStartup
        $catchupTrigger.Delay = 'PT5M'
        $catchupArgs = "$mArgs -MinIntervalHours 20 -WaitForNetworkSeconds 90"
        $catchupAction = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $catchupArgs
        $catchupSettings = New-TaskSettings 3
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $CatchupTask -Action $catchupAction -Trigger $catchupTrigger -Principal $principal -Settings $catchupSettings `
            -Description 'vulnagent-local: startup catch-up scan if no successful daily scan completed in the last 20 hours' -Force | Out-Null
        Write-Host "scheduled task '$TaskPath$CatchupTask' runs 5m after startup (skips if scanned within last 20h)"
    }
} else {
    $triggerParams = @{ Daily = $true; At = $parsedAt.ToString('HH:mm') }
    if ($RandomDelayMinutes -gt 0) { $triggerParams.RandomDelay = (New-TimeSpan -Minutes $RandomDelayMinutes) }
    $trigger = New-ScheduledTaskTrigger @triggerParams
    $action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument "-WindowStyle Hidden -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Agent`" -NoRestart"
    $settings = New-TaskSettings 3
    Register-ScheduledTask -TaskPath $TaskPath -TaskName $LegacyScanTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description 'vulnagent-local: scan for missing updates, CISA KEV, outdated software, AI agents and MCP servers (no-restart updates when enabled)' -Force | Out-Null
    Write-Host "scheduled task '$TaskPath$LegacyScanTask' runs daily at $($parsedAt.ToString('HH:mm')) (+ up to $RandomDelayMinutes min)$(if (-not $cfg.include_ai_agents) { ', without the AI agent scan' })"

    if ($NoHardening) {
        Remove-Item $Harden -Force -ErrorAction SilentlyContinue
    } else {
        $hardenAt = $parsedAt.AddMinutes(60).ToString('HH:mm')
        $hardenTrigger = New-ScheduledTaskTrigger -Daily -At $hardenAt -RandomDelay (New-TimeSpan -Minutes 15)
        $hArgs = "-WindowStyle Hidden -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Harden`""
        if ($AutoHardenSafe) { $hArgs += ' -Apply auto' }
        $action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $hArgs
        $settings = New-TaskSettings 1
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $LegacyHardenTask -Action $action -Trigger $hardenTrigger -Principal $principal -Settings $settings `
            -Description 'vulnagent-local: workload-aware OS hardening check against Microsoft baseline / CIS / STIG' -Force | Out-Null
        Write-Host "scheduled task '$TaskPath$LegacyHardenTask' runs daily at $hardenAt (+ up to 15 min), $(if ($AutoHardenSafe) { 'auto workload-safe hardening' } else { 'audit only' })"
    }
}

# 4. first run
if (-not $NoRun -and -not $ScheduleOnly) {
    Write-Host ''
    if ($useUnified -and $hasMonitor) {
        Write-Host 'First unified monitoring run (Windows Update search can take several minutes)...'
        $runArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Monitor, '-WaitForNetworkSeconds', '15')
        if ($NoHardening) { $runArgs += '-NoHardening' }
        if ($AutoHardenSafe) { $runArgs += '-AutoHarden' }
        & $PowerShellExe @runArgs
        switch ($LASTEXITCODE) {
            0 { }
            2 { Write-Warning 'Part of the monitoring run failed (see logs); some reports may be incomplete.' }
            default { Write-Warning "The first monitoring run failed (exit $LASTEXITCODE). Fix the error above, then run: Start-ScheduledTask -TaskPath '$TaskPath' -TaskName '$DailyTask'" }
        }
    } else {
        Write-Host 'First scan (the Windows Update search can take several minutes)...'
        & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $Agent -NoRestart
        switch ($LASTEXITCODE) {
            0 { }
            2 { Write-Warning 'Part of the scan failed (see the ERROR lines above); the report may be incomplete.' }
            default { Write-Warning "The first scan failed (exit $LASTEXITCODE). Fix the error above, then run: Start-ScheduledTask -TaskPath '$TaskPath' -TaskName '$LegacyScanTask'" }
        }
        if (-not $NoHardening) {
            Write-Host ''
            Write-Host 'First hardening check...'
            $firstHardenArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Harden)
            if ($AutoHardenSafe) { $firstHardenArgs += @('-Apply', 'auto') }
            & $PowerShellExe @firstHardenArgs
            switch ($LASTEXITCODE) {
                0 { }
                2 { Write-Warning 'Some hardening checks or changes had errors (see hardening.log).' }
                default { Write-Warning "The hardening check failed (exit $LASTEXITCODE). Fix the error above, then run: Start-ScheduledTask -TaskPath '$TaskPath' -TaskName '$LegacyHardenTask'" }
            }
        }
    }
}
Write-Host ''
Write-Host "Reports: $ReportDir\index.html"
Write-Host "Logs:    $DataDir\scan.log, $DataDir\hardening.log$(if ($hasMonitor) { ", $DataDir\monitor.log" })"
Write-Host "Status:  & '$Monitor' -Status"
if ($useUnified -and $hasMonitor) {
    Write-Host "Run now: Start-ScheduledTask -TaskPath '$TaskPath' -TaskName '$DailyTask'"
} else {
    Write-Host "Run now: Start-ScheduledTask -TaskPath '$TaskPath' -TaskName '$LegacyScanTask'"
}
if (-not $NoHardening) {
    Write-Host "Fix:     & '$Harden' -Apply auto -DryRun   (preview workload-safe fixes), then without -DryRun"
}
