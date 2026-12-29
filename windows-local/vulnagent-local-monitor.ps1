<#
.SYNOPSIS
    Veltrix (vulnagent-local unified monitor for Windows): scans for new vulnerabilities,
    CISA KEV hits, local AI agents and MCP servers, automatically downloads and
    installs Windows updates with NO restart, and runs workload-aware OS hardening.

.DESCRIPTION
    Orchestrates the full daily monitoring cycle sequentially (preventing
    concurrent task races on reports\index.html):

      0. Pre-flight guards:
         - Single instance: monitor.lock is held open while a run is active.
           Windows lets go of it when the run ends or crashes.
         - Optional freshness guard (-MinIntervalHours) so startup catch-up
           triggers skip redundant runs when today's scan already succeeded.
         - Optional network-readiness wait (-WaitForNetworkSeconds) so tasks
           waking from sleep/boot wait for Wi-Fi/DNS before calling Windows Update,
           endoflife.date, OSV.dev, and CISA KEV.
      1. Vulnerability, CISA KEV & AI/MCP scan (vulnagent-local-scan.ps1):
         - Detects missing Windows updates, CISA KEV exploited CVEs, EOL OS and
           runtimes, Outlook/IIS bugs, outdated winget apps, expiring certificates,
           local AI agents, and MCP servers (including OSV checks on pinned MCPs).
         - Compares against the previous run to flag NEW vs FIXED findings.
         - When -InstallUpdates (or config install_updates) is 'security' or
           'all', downloads and installs missing updates silently with STRICT
           NO-RESTART enforcement (-NoRestart).
      2. Workload-aware OS hardening (vulnagent-local-harden.ps1):
         - Auto-detects OS role and active workloads (AD/DNS/DHCP, IIS, SQL,
           Exchange, WinRM, RDS, Hyper-V, File Server, Print Server, Cluster,
           WSUS, Containers).
         - Audits Microsoft Security Baseline + CIS Level 1 + STIG + IIS/SQL.
         - With -AutoHarden, applies safe hardening settings automatically while
           protecting detected running workloads, saving a pre-change policy
           snapshot and JSON backup for -Undo last.
      3. Unified monitoring summary & heartbeat:
         - Writes C:\vulnagent-local\reports\monitor-summary.json combining
           delta counts, CISA KEV totals, patch/reboot state, detected workloads,
           AI/MCP inventory & risks, and hardening compliance score.
         - Writes an Application Event Log heartbeat (Event ID 4100) for SIEM
           health monitoring.

    Exit codes: 0 done, 2 partial failure (check logs), 3 failed.

.EXAMPLE
    .\vulnagent-local-monitor.ps1 -InstallUpdates security
    Scan, detect new vulnerabilities, install missing security updates with NO
    restart, and run a read-only workload-aware hardening audit.

.EXAMPLE
    .\vulnagent-local-monitor.ps1 -MinIntervalHours 20
    Catch-up run: skips if a successful monitoring run finished within 20 hours.

.EXAMPLE
    .\vulnagent-local-monitor.ps1 -Status
    Show scheduled task health and latest vulnerability, AI/MCP, and hardening summary.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [ValidateSet('none', 'security', 'all')][string]$InstallUpdates,
    [switch]$NoPatch,
    [switch]$NoHardening,
    [switch]$AutoHarden,
    [switch]$DryRun,
    [switch]$ForceWorkloads,
    [string]$WebhookUrl,
    [double]$MinIntervalHours = 0,
    [int]$WaitForNetworkSeconds = 60,
    [switch]$Force,
    [switch]$Status
)

$ErrorActionPreference = 'Stop'
$VERSION = '2.0.0'
$DataDir = Join-Path "$env:SystemDrive\" 'vulnagent-local'
if (-not $ConfigPath) { $ConfigPath = Join-Path $DataDir 'config.json' }
$LogFile = Join-Path $DataDir 'monitor.log'
$LockFile = Join-Path $DataDir 'monitor.lock'
$ReportDir = Join-Path $DataDir 'reports'
$SummaryPath = Join-Path $ReportDir 'monitor-summary.json'
$PowerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$ScanScript = Join-Path $PSScriptRoot 'vulnagent-local-scan.ps1'
$HardenScript = Join-Path $PSScriptRoot 'vulnagent-local-harden.ps1'

function Initialize-DataDir {
    if (Test-Path -LiteralPath $DataDir) { return }
    # same access as install-local.ps1 sets: SYSTEM and Administrators only
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    & icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
}

function Write-MonitorLog([string]$Message) {
    $line = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    Write-Host $Message
    try {
        if ((Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt 2MB) {
            Move-Item -LiteralPath $LogFile -Destination "$LogFile.1" -Force
        }
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    } catch { }
}

function Read-JsonSafe([string]$Path) {
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $null }
        $raw = Get-Content -LiteralPath $Path -Raw
        if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
        return ($raw | ConvertFrom-Json)
    } catch { return $null }
}

# the report of this run, or nothing: after a failed or skipped step the file is still that of an earlier run
function Read-NewReport([string]$Kind, [datetime]$Since) {
    $file = Join-Path $ReportDir "$Kind.json"
    if (-not (Test-Path -LiteralPath $file) -or (Get-Item -LiteralPath $file).LastWriteTime -lt $Since) { return $null }
    Read-JsonSafe $file
}

function Write-JsonAtomic([string]$Path, $Object) {
    $enc = New-Object Text.UTF8Encoding $false
    $dir = Split-Path -Path $Path -Parent
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = '{0}.{1}.{2}.tmp' -f $Path, $PID, ([Guid]::NewGuid().ToString('N').Substring(0, 8))
    try {
        [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $Object -Depth 10), $enc)
        for ($attempt = 1; $attempt -le 5; $attempt++) {
            try {
                if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($tmp, $Path, [NullString]::Value) }
                else { [IO.File]::Move($tmp, $Path) }
                return
            } catch {
                if ($attempt -eq 5) { throw }
                Start-Sleep -Milliseconds (150 * $attempt)
            }
        }
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Write-AppEvent([string]$Source, [int]$EventId, [string]$EntryType, [string]$Message) {
    if (-not [Diagnostics.EventLog]::SourceExists($Source)) {
        [Diagnostics.EventLog]::CreateEventSource($Source, 'Application')
    }
    $type = [Diagnostics.EventLogEntryType]::$EntryType
    $clipped = if ($Message.Length -gt 30000) { $Message.Substring(0, 29997) + '...' } else { $Message }
    [Diagnostics.EventLog]::WriteEntry($Source, $clipped, $type, $EventId)
}

function Test-NetworkReady {
    try {
        $nics = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
            $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' -and $_.NetworkInterfaceType -ne 'Tunnel'
        })
        foreach ($nic in $nics) {
            $props = $nic.GetIPProperties()
            if ($props.GatewayAddresses.Count -gt 0) {
                return $true
            }
        }
    } catch { return $true }
    $false
}

function Wait-ForNetwork([int]$MaxSeconds) {
    if ($MaxSeconds -le 0) { return $true }
    if (Test-NetworkReady) { return $true }
    Write-MonitorLog "waiting up to ${MaxSeconds}s for network connectivity (wake/boot readiness)..."
    $deadline = (Get-Date).AddSeconds($MaxSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        if (Test-NetworkReady) {
            Write-MonitorLog 'network is ready'
            return $true
        }
    }
    Write-MonitorLog "WARN network still not ready after ${MaxSeconds}s; continuing with cached/local checks"
    $false
}

# The open file is the lock, not its content: a process ID in it could belong to another program after a restart,
# and then every later run would be skipped.
$script:LockStream = $null
function Enter-MonitorLock {
    try {
        $script:LockStream = [IO.File]::Open($LockFile, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        return $true
    } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        if ($e -isnot [IO.IOException]) { throw }
        Write-MonitorLog 'another vulnagent-local-monitor run is active (monitor.lock is in use); skipping this one'
        return $false
    }
}

function Exit-MonitorLock {
    if ($script:LockStream) { $script:LockStream.Dispose(); $script:LockStream = $null }
    Remove-Item -LiteralPath $LockFile -Force -ErrorAction SilentlyContinue
}

function Show-MonitorStatus {
    Write-Output "=== vulnagent-local Monitor Status ($env:COMPUTERNAME) ==="
    $tasks = @()
    $taskErr = $null
    try {
        $tasks = @(Get-ScheduledTask -TaskPath '\vulnagent-local\*' -ErrorAction SilentlyContinue) +
                 @(Get-ScheduledTask -TaskName 'vulnagent-local-*' -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -ne '\vulnagent-local\' })
    } catch {
        $taskErr = $_.Exception.Message
    }
    if ($taskErr) {
        Write-Output "Scheduled tasks: unable to query ($taskErr; try running elevated)"
    } elseif ($tasks.Count -eq 0) {
        Write-Output 'Scheduled tasks: none registered (run install-local.ps1 from an elevated PowerShell)'
    } else {
        Write-Output ''
        Write-Output 'Scheduled Tasks:'
        foreach ($t in $tasks) {
            $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
            $lastRun = if ($info -and $info.LastRunTime -and $info.LastRunTime.Year -gt 2000) { $info.LastRunTime.ToString('yyyy-MM-dd HH:mm:ss') } else { 'never' }
            $nextRun = if ($info -and $info.NextRunTime -and $info.NextRunTime.Year -gt 2000) { $info.NextRunTime.ToString('yyyy-MM-dd HH:mm:ss') } else { 'n/a' }
            $rc = if ($info) { '0x{0:X}' -f ([uint32]$info.LastTaskResult) } else { 'n/a' }
            Write-Output ("  {0}{1}  [State: {2}]  Last: {3} (Result: {4})  Next: {5}" -f $t.TaskPath, $t.TaskName, $t.State, $lastRun, $rc, $nextRun)
        }
    }
    $sum = Read-JsonSafe $SummaryPath
    Write-Output ''
    if (-not $sum) {
        Write-Output "Latest Summary: none at $SummaryPath, or no access to it (run this from an elevated PowerShell)"
        return
    }
    Write-Output "Latest Run:       $($sum.generated)  ($($sum.agent), duration $($sum.duration_seconds)s)"
    Write-Output "Host / OS:        $($sum.host) - $($sum.os) ($($sum.role))"
    Write-Output "Workloads:        $(if (@($sum.workloads).Count) { @($sum.workloads) -join ', ' } else { 'none' })"
    Write-Output "Pending Reboot:   $(if ($sum.reboot_pending) { 'YES (restart required)' } else { 'no' })"
    if ($sum.scan) {
        Write-Output ("Vulnerabilities:  {0} findings ({1} new, {2} fixed) | Missing updates: {3} ({4} security) | CISA KEV: {5}" -f `
            $sum.scan.findings, $sum.scan.new_count, $sum.scan.fixed_count, $sum.scan.updates_missing, $sum.scan.security_updates_missing, [int]$sum.scan.kev_findings)
    }
    if ($sum.ai) {
        Write-Output ("AI & MCP:         {0} findings ({1} new) | Agents: {2} | MCP servers: {3} | Exposed: {4} | Secrets: {5} | CISA KEV: {6}" -f `
            $sum.ai.findings, $sum.ai.new_count, [int]$sum.ai.agents, [int]$sum.ai.mcp_servers, [int]$sum.ai.exposed_servers, [int]$sum.ai.secrets, [int]$sum.ai.kev_findings)
    }
    if ($sum.hardening) {
        Write-Output ("Hardening:        {0}% compliant ({1} passed, {2} failed, {3} newly failing, {4} workload-guarded)" -f `
            $sum.hardening.score, $sum.hardening.passed, $sum.hardening.failed, $sum.hardening.new_failures, $sum.hardening.guarded_skipped)
    }
    Write-Output "Reports:          $(Join-Path $ReportDir 'index.html')"
}

if ($Status) {
    Show-MonitorStatus
    exit 0
}

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run vulnagent-local-monitor.ps1 from an elevated PowerShell (or as SYSTEM).'
}

Initialize-DataDir
$cfg = Read-JsonSafe $ConfigPath
$lockAcquired = $false
$startedAt = Get-Date

try {
    if (-not (Test-Path -LiteralPath $ScanScript)) { throw "Missing $ScanScript" }

    # Freshness guard for catch-up triggers (e.g., AtStartup on laptops/workstations)
    if ($MinIntervalHours -gt 0 -and -not $Force) {
        $prev = Read-JsonSafe $SummaryPath
        if ($prev -and $prev.generated -and $prev.exit_codes -and [int]$prev.exit_codes.scan -eq 0) {
            try {
                $ageHours = ((Get-Date) - [datetime]$prev.generated).TotalHours
                if ($ageHours -ge 0 -and $ageHours -lt $MinIntervalHours) {
                    Write-MonitorLog ("skipping catch-up run: last successful scan was {0:N1}h ago (< {1}h); pass -Force to override" -f $ageHours, $MinIntervalHours)
                    exit 0
                }
            } catch { }
        }
    }

    $lockAcquired = Enter-MonitorLock
    if (-not $lockAcquired) { exit 0 }

    Write-MonitorLog "vulnagent-local-monitor $VERSION starting on $env:COMPUTERNAME (PID $PID)"
    [void](Wait-ForNetwork $WaitForNetworkSeconds)

    $codes = @()

    # 1. Vulnerability + CISA KEV + AI/MCP scan + optional no-restart Windows Update installation
    $scanArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $ScanScript, '-NoRestart')
    if ($ConfigPath) { $scanArgs += @('-ConfigPath', $ConfigPath) }
    if ($NoPatch) { $scanArgs += '-NoPatch' }
    elseif ($InstallUpdates) { $scanArgs += @('-InstallUpdates', $InstallUpdates) }
    if ($WebhookUrl) { $scanArgs += @('-WebhookUrl', $WebhookUrl) }

    $t1 = Get-Date
    Write-MonitorLog 'step 1/2: running vulnerability, CISA KEV, AI/MCP scan, and no-restart update check'
    & $PowerShellExe @scanArgs
    $scanExit = $LASTEXITCODE
    $scanSecs = [int][Math]::Round(((Get-Date) - $t1).TotalSeconds)
    $codes += $scanExit
    Write-MonitorLog "step 1/2 finished in ${scanSecs}s (exit $scanExit)"

    # 2. Workload-aware OS hardening audit (and optional safe auto-remediation)
    $hardenExit = 0
    $hardenSecs = 0
    if (-not $NoHardening -and (Test-Path -LiteralPath $HardenScript)) {
        $hardenArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $HardenScript)
        if ($ConfigPath) { $hardenArgs += @('-ConfigPath', $ConfigPath) }
        if ($AutoHarden) {
            $hardenArgs += @('-Apply', 'auto')
            if ($DryRun) { $hardenArgs += '-DryRun' }
            if ($ForceWorkloads) { $hardenArgs += '-ForceWorkloads' }
        }
        $t2 = Get-Date
        Write-MonitorLog ("step 2/2: running workload-aware OS hardening ({0})" -f $(if ($AutoHarden) { if ($DryRun) { 'auto dry-run' } else { 'auto apply' } } else { 'audit only' }))
        & $PowerShellExe @hardenArgs
        $hardenExit = $LASTEXITCODE
        $hardenSecs = [int][Math]::Round(((Get-Date) - $t2).TotalSeconds)
        $codes += $hardenExit
        Write-MonitorLog "step 2/2 finished in ${hardenSecs}s (exit $hardenExit)"
    } elseif (-not $NoHardening) {
        Write-MonitorLog "WARN hardening script not found at $HardenScript; skipping step 2"
    }

    # 3. Build unified monitoring summary JSON
    $scanJson = Read-NewReport 'scan' $startedAt
    $aiJson = Read-NewReport 'ai' $startedAt
    $hardenJson = Read-NewReport 'hardening' $startedAt
    $totalSecs = [int][Math]::Round(((Get-Date) - $startedAt).TotalSeconds)

    $scanKev = if ($scanJson -and $scanJson.summary -and $null -ne $scanJson.summary.kev_findings) { [int]$scanJson.summary.kev_findings } else { 0 }
    $aiKev = if ($aiJson -and $aiJson.summary -and $null -ne $aiJson.summary.kev_findings) { [int]$aiJson.summary.kev_findings } else { 0 }
    $totalKev = $scanKev + $aiKev

    $summary = [ordered]@{
        schema_version   = '2.0'
        agent            = "vulnagent-local-monitor $VERSION"
        generated        = (Get-Date).ToString('s')
        duration_seconds = $totalSecs
        step_seconds     = [ordered]@{ scan = $scanSecs; hardening = $hardenSecs }
        host             = if ($scanJson) { $scanJson.host } else { $env:COMPUTERNAME.ToLower() }
        os               = if ($scanJson -and $scanJson.system) { $scanJson.system.os } else { '' }
        role             = if ($hardenJson -and $hardenJson.system) { $hardenJson.system.role } else { '' }
        workloads        = if ($hardenJson -and $hardenJson.workloads) { @($hardenJson.workloads) } else { @() }
        reboot_pending   = if ($scanJson) { [bool]$scanJson.reboot_pending } else { $false }
        restarted        = $false
        kev_total        = $totalKev
        exit_codes       = [ordered]@{ scan = $scanExit; hardening = $hardenExit }
        scan             = if ($scanJson) {
            [ordered]@{
                findings                 = $scanJson.summary.findings
                updates_missing          = $scanJson.summary.updates_missing
                security_updates_missing = $scanJson.summary.security_updates_missing
                kev_findings             = $scanKev
                new_count                = if ($scanJson.since_last) { @($scanJson.since_last.new).Count } else { 0 }
                fixed_count              = if ($scanJson.since_last) { @($scanJson.since_last.fixed).Count } else { 0 }
                new_findings             = if ($scanJson.since_last) { @($scanJson.since_last.new) } else { @() }
                patch                    = $scanJson.patch
            }
        } else { $null }
        ai               = if ($aiJson) {
            [ordered]@{
                findings          = $aiJson.summary.findings
                agents            = $aiJson.summary.agents
                mcp_servers       = $aiJson.summary.mcp_servers
                exposed_servers   = $aiJson.summary.exposed_servers
                secrets           = $aiJson.summary.secrets
                risky_settings    = $aiJson.summary.risky_settings
                vulnerable_agents = $aiJson.summary.vulnerable_agents
                kev_findings      = $aiKev
                new_count         = if ($aiJson.since_last) { @($aiJson.since_last.new).Count } else { 0 }
                fixed_count       = if ($aiJson.since_last) { @($aiJson.since_last.fixed).Count } else { 0 }
                new_findings      = if ($aiJson.since_last) { @($aiJson.since_last.new) } else { @() }
            }
        } else { $null }
        hardening        = if ($hardenJson) {
            [ordered]@{
                score           = $hardenJson.summary.score
                passed          = $hardenJson.summary.passed
                failed          = $hardenJson.summary.failed
                new_failures    = if ($hardenJson.since_last) { @($hardenJson.since_last.new).Count } else { 0 }
                fixed_count     = if ($hardenJson.since_last) { @($hardenJson.since_last.fixed).Count } else { 0 }
                changes_applied = @($hardenJson.changes).Count
                guarded_skipped = @($hardenJson.guarded_skipped).Count
            }
        } else { $null }
    }

    Write-JsonAtomic $SummaryPath $summary
    Write-MonitorLog "wrote unified summary: $SummaryPath (total ${totalSecs}s, CISA KEV: $totalKev)"

    $finalCode = if (-not @($codes | Where-Object { $_ -ne 0 }).Count) { 0 }
                 elseif (-not @($codes | Where-Object { $_ -ne 3 }).Count) { 3 }
                 else { 2 }

    # 4. Application Event Log heartbeat (Event ID 4100) so SIEMs can track daily run health
    $eventLogEnabled = if ($cfg -and $null -ne $cfg.event_log_alerts) { [bool]$cfg.event_log_alerts } else { $true }
    if ($eventLogEnabled) {
        try {
            $entryType = if ($finalCode -eq 3) { 'Error' }
                         elseif ($finalCode -eq 2 -or $totalKev -gt 0) { 'Warning' }
                         else { 'Information' }
            $hb = @(
                "vulnagent-local-monitor $VERSION completed on $($summary.host) in ${totalSecs}s (exit $finalCode)."
                "Scan: $(if ($summary.scan) { "$($summary.scan.findings) findings ($($summary.scan.new_count) new), $($summary.scan.security_updates_missing) missing security updates" } else { 'n/a' })"
                "AI/MCP: $(if ($summary.ai) { "$($summary.ai.agents) agents, $($summary.ai.mcp_servers) MCP servers, $($summary.ai.exposed_servers) exposed, $($summary.ai.secrets) secrets, $($summary.ai.vulnerable_agents) vulnerable" } else { 'n/a' })"
                "CISA KEV (exploited): $totalKev"
                "Hardening: $(if ($summary.hardening) { "$($summary.hardening.score)% compliant ($($summary.hardening.failed) failed, $($summary.hardening.new_failures) new)" } else { 'skipped' })"
                "Pending reboot: $($summary.reboot_pending)"
            )
            Write-AppEvent 'vulnagent-local' 4100 $entryType ($hb -join [Environment]::NewLine)
        } catch {
            Write-MonitorLog "WARN heartbeat event log failed: $($_.Exception.Message)"
        }
    }

    exit $finalCode
} catch {
    Write-MonitorLog "ERROR fatal monitor failure: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    try {
        Write-AppEvent 'vulnagent-local' 4100 'Error' "vulnagent-local-monitor $VERSION failed on $($env:COMPUTERNAME): $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    } catch { }
    exit 3
} finally {
    if ($lockAcquired) { Exit-MonitorLock }
}
