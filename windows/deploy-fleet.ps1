<#
.SYNOPSIS
    Install the Veltrix agent on many Windows machines at once over PowerShell remoting.

.DESCRIPTION
    Run from an admin workstation or jump host, in this folder, as a user who
    is administrator on the target machines (for example a domain admin).
    WinRM must be enabled on the targets; it is on by default on domain-joined
    Windows Servers.

    For each machine it copies vulnagent-win.ps1, vulnagent-harden.ps1 and
    install.ps1, runs the installer and starts the first scan (with the AI
    agent scan) and hardening check in the background. The API token is
    asked once (or taken from $env:DD_API_TOKEN) and sent over the encrypted
    WinRM session.

.EXAMPLE
    .\deploy-fleet.ps1 -ComputerName (Get-Content .\servers.txt) -Url http://dojo.example.local:8080

.EXAMPLE
    .\deploy-fleet.ps1 -ComputerName srv01, srv02 -Url http://dojo.example.local:8080 -Credential (Get-Credential)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$ComputerName,
    [Parameter(Mandatory = $true)][string]$Url,
    [string]$ProductType,
    [string]$At = '03:30',
    [pscredential]$Credential,
    [switch]$Insecure,
    [switch]$NoRun,
    [switch]$NoHardening,
    [switch]$NoAiScan,
    [switch]$NoActions
)

$ErrorActionPreference = 'Stop'
$files = @((Join-Path $PSScriptRoot 'vulnagent-win.ps1'), (Join-Path $PSScriptRoot 'vulnagent-harden.ps1'),
           (Join-Path $PSScriptRoot 'install.ps1'))
foreach ($f in $files) { if (-not (Test-Path $f)) { throw "missing ${f}: run this from the windows folder of the repository" } }

$tok = $env:DD_API_TOKEN
if (-not $tok) {
    $sec = Read-Host -AsSecureString 'DefectDojo API v2 key'
    $tok = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
}
$results = @()

foreach ($c in ($ComputerName | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') })) {
    $c = $c.Trim()
    Write-Host "== $c"
    $s = $null
    $remoteDir = "C:\Windows\Temp\vulnagent-$([guid]::NewGuid().ToString('N'))"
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
        $out = Invoke-Command -Session $s -ArgumentList $remoteDir, $Url, $tok, $ProductType, $At, [bool]$Insecure, [bool]$NoRun, [bool]$NoHardening, [bool]$NoAiScan, [bool]$NoActions -ScriptBlock {
            param($dir, $url, $tok, $ptype, $at, $insecure, $norun, $noharden, $noai, $noactions)
            Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
            $env:DD_API_TOKEN = $tok
            $a = @{ Url = $url; At = $at; NoRun = $true }
            if ($ptype) { $a.ProductType = $ptype }
            if ($insecure) { $a.Insecure = $true }
            if ($noharden) { $a.NoHardening = $true }
            if ($noai) { $a.NoAiScan = $true }
            if ($noactions) { $a.NoActions = $true }
            try {
                & (Join-Path $dir 'install.ps1') @a
            } finally {
                Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
            }
            # first scan in the background, as SYSTEM, like the nightly run
            if (-not $norun) {
                Start-ScheduledTask -TaskName 'vulnagent'; 'first scan started'
                if (-not $noharden) { Start-ScheduledTask -TaskName 'vulnagent-hardening'; 'first hardening check started' }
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
Write-Host 'The machines appear in DefectDojo when their first scan finishes (usually 5-15 minutes).'
