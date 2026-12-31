<#
.SYNOPSIS
    Install VulnAgent without a server (vulnagent-local) on many Windows machines at once over PowerShell remoting.

.DESCRIPTION
    Run from an admin workstation or jump host, in this folder, as a user who
    is administrator on the target machines (for example a domain admin).
    WinRM must be enabled on the targets; it is on by default on domain-joined
    Windows Servers.

    Copies vulnagent-local-scan.ps1, vulnagent-local-harden.ps1,
    vulnagent-local-monitor.ps1 and install-local.ps1, runs the installer
    (unified daily monitor under \vulnagent-local\ by default) and starts the
    first monitoring run in the background as SYSTEM.

.EXAMPLE
    .\deploy-fleet-local.ps1 -ComputerName (Get-Content .\servers.txt) -InstallUpdates security

.EXAMPLE
    .\deploy-fleet-local.ps1 -ComputerName srv01, srv02 -ReportReaders 'CONTOSO\Server Admins' -WebhookUrl 'https://hooks.slack.com/...' -WebhookFormat slack -Credential (Get-Credential)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$ComputerName,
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
    [pscredential]$Credential,
    [switch]$NoRun,
    [switch]$NoHardening,
    [switch]$NoAiScan
)

$ErrorActionPreference = 'Stop'
$files = @(
    (Join-Path $PSScriptRoot 'vulnagent-local-scan.ps1'),
    (Join-Path $PSScriptRoot 'vulnagent-local-harden.ps1'),
    (Join-Path $PSScriptRoot 'vulnagent-local-monitor.ps1'),
    (Join-Path $PSScriptRoot 'install-local.ps1')
)
foreach ($f in $files) {
    if (-not (Test-Path -LiteralPath $f)) { throw "missing ${f}: run this from the windows-local folder of the repository" }
}

$results = @()

foreach ($c in ($ComputerName | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') })) {
    $c = $c.Trim()
    Write-Host "== $c"
    $s = $null
    $remoteDir = "C:\Windows\Temp\vulnagent-local-$([guid]::NewGuid().ToString('N'))"
    try {
        $sp = @{ ComputerName = $c }
        if ($Credential) { $sp.Credential = $Credential }
        $s = New-PSSession @sp
        # A new folder with an unguessable name that only SYSTEM and Administrators can open: any user may create
        # files in C:\Windows\Temp, and in a folder of a known name could swap the scripts before they run.
        Invoke-Command -Session $s -ArgumentList $remoteDir -ScriptBlock {
            param($d)
            New-Item -ItemType Directory -Path $d -ErrorAction Stop | Out-Null
            & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "could not restrict access to $d (icacls exit $LASTEXITCODE)" }
        }
        Copy-Item -ToSession $s -Path $files -Destination $remoteDir -Force
        $out = Invoke-Command -Session $s -ArgumentList $remoteDir, $At, $RandomDelayMinutes, $KeepDays, $ReportReaders, $InstallUpdates, [bool]$LegacySplitTasks, [bool]$AutoHardenSafe, $WebhookUrl, $WebhookFormat, $AlertMinSeverity, [bool]$CatchUpOnStartup, [bool]$NoStartupCatchUp, [bool]$WakeToRun, [bool]$NoRun, [bool]$NoHardening, [bool]$NoAiScan -ScriptBlock {
            param($dir, $at, $delay, $keep, $readers, $instUpd, $split, $autoHarden, $webhook, $whFmt, $minSev, $catchup, $noCatchup, $wake, $norun, $noharden, $noai)
            Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
            $a = @{ At = $at; RandomDelayMinutes = $delay; KeepDays = $keep; NoRun = $true }
            if ($readers) { $a.ReportReaders = $readers }
            if ($instUpd) { $a.InstallUpdates = $instUpd }
            if ($split) { $a.LegacySplitTasks = $true }
            if ($autoHarden) { $a.AutoHardenSafe = $true }
            if ($webhook) { $a.WebhookUrl = $webhook }
            if ($whFmt) { $a.WebhookFormat = $whFmt }
            if ($minSev) { $a.AlertMinSeverity = $minSev }
            if ($catchup) { $a.CatchUpOnStartup = $true }
            if ($noCatchup) { $a.NoStartupCatchUp = $true }
            if ($wake) { $a.WakeToRun = $true }
            if ($noharden) { $a.NoHardening = $true }
            if ($noai) { $a.NoAiScan = $true }
            try {
                & (Join-Path $dir 'install-local.ps1') @a
            } finally {
                Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
            }
            if (-not $norun) {
                if (-not $split) {
                    Start-ScheduledTask -TaskPath '\vulnagent-local\' -TaskName 'vulnagent-local-daily'; 'first unified monitoring run started'
                } else {
                    Start-ScheduledTask -TaskPath '\vulnagent-local\' -TaskName 'vulnagent-local-scan'; 'first scan started (hardening runs on its staggered schedule)'
                }
            }
        }
        $out | ForEach-Object { Write-Host "   $_" }
        $results += [pscustomobject]@{ Computer = $c; Result = 'installed' }
    } catch {
        Write-Warning "${c}: $($_.Exception.Message)"
        $results += [pscustomobject]@{ Computer = $c; Result = "FAILED: $($_.Exception.Message)" }
    } finally {
        if ($s) {
            # already gone after a normal install; left over when copying failed
            try { Invoke-Command -Session $s -ArgumentList $remoteDir -ScriptBlock { param($d) Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue } } catch { }
            Remove-PSSession $s
        }
    }
}

$results | Format-Table -AutoSize -Wrap
Write-Host 'The reports are ready on each machine when its first run finishes (usually 5-15 minutes):'
Write-Host '  C:\vulnagent-local\reports\index.html'
