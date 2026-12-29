<#
.SYNOPSIS
    Active Directory check: runs PingCastle on a schedule and sends its result to DefectDojo.

.DESCRIPTION
    For one computer in each Active Directory domain, not for every machine. The
    vulnagent agent (MSI or install.ps1) must be on it already: this script takes
    the DefectDojo address, the key and the group from the agent's config, each
    time it runs.

    PingCastle is not part of vulnagent. You download it yourself from Netwrix,
    because its license doesn't let others pass it on or earn money with it:

      * Free (Community Edition): a company checks its own domains.
      * Paid license from Netwrix: you check other companies' domains, or offer
        the check as a service. See README.md.

    With -Install (as administrator) it:

      * checks that PingCastle.exe has a valid signature of its maker,
      * copies it and this script to C:\Program Files\vulnagent-ad,
      * writes C:\ProgramData\vulnagent-ad\ad.json; only SYSTEM and
        Administrators can open that folder, because the reports list the weak
        points of the domain,
      * creates the scheduled task "vulnagent-ad", daily as SYSTEM, and starts
        the first check.

    The task starts every day, but checks a domain only when its last check is
    7 days old (every_days in ad.json). On the other days it only sends a result
    that DefectDojo could not take before, for example because it was off.

    SYSTEM signs in to the domain as the computer. PingCastle only reads, and
    needs no administrator of the domain.

    Each domain becomes an asset of its own in DefectDojo, "Active Directory
    <domain>". Problems that PingCastle no longer finds are closed there. Only
    what DefectDojo reads leaves the machine: the rules that failed and the
    domain controllers. PingCastle's full data, which can hold passwords found
    in group policies, is deleted after each check. Its readable report stays in
    C:\ProgramData\vulnagent-ad\reports.

    Log: C:\ProgramData\vulnagent-ad\ad.log

    Exit codes: 0 done, 2 failed for some of the domains, 3 failed.

.EXAMPLE
    .\vulnagent-ad.ps1 -Install -PingCastle C:\Temp\PingCastle.zip -AcceptLicense
    Install, for the domain that this computer is in. Run it again with a newer
    zip to update PingCastle; the settings stay.

.EXAMPLE
    .\vulnagent-ad.ps1 -Install -PingCastle C:\Temp\PingCastle.zip -AcceptLicense -Domain corp.example.com, eu.example.com
    Name the domains. This computer needs a trust to each of them.

.EXAMPLE
    & 'C:\Program Files\vulnagent-ad\vulnagent-ad.ps1' -Now
    Check now, even if the last check is recent.

.EXAMPLE
    & 'C:\Program Files\vulnagent-ad\vulnagent-ad.ps1' -Uninstall
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [string]$PingCastle,
    [switch]$AcceptLicense,
    [string[]]$Domain,
    [string]$ProductType,
    [string]$At = '04:30',
    [switch]$NoRun,
    [switch]$Now,
    [switch]$DryRun,
    [switch]$Uninstall,
    [switch]$Purge
)

$ErrorActionPreference = 'Stop'
$VERSION = '1.0.0'
$SCAN_TYPE = 'PingCastle'
$TimeFormat = "yyyy-MM-dd HH:mm 'UTC'"
$TaskName = 'vulnagent-ad'
$BinDir = Join-Path "$env:ProgramFiles" 'vulnagent-ad'
$DataDir = Join-Path "$env:ProgramData" 'vulnagent-ad'
$Script = Join-Path $BinDir 'vulnagent-ad.ps1'
$ToolDir = Join-Path $BinDir 'PingCastle'
$ConfigPath = Join-Path $DataDir 'ad.json'
$AgentConfig = Join-Path (Join-Path "$env:ProgramData" 'vulnagent') 'defectdojo.json'
$LogFile = Join-Path $DataDir 'ad.log'
$StateFile = Join-Path $DataDir 'state.json'
$ReportDir = Join-Path $DataDir 'reports'
$PowerShellExe = Join-Path "$env:SystemRoot" 'System32\WindowsPowerShell\v1.0\powershell.exe'

$DefaultConfig = [ordered]@{
    domains            = @()                            # empty: the domain of this computer
    product_type       = ''                             # DefectDojo group; empty: the agent's
    product_name       = 'Active Directory {domain}'    # the asset in DefectDojo
    engagement_name    = 'active-directory'
    test_title         = 'pingcastle'
    every_days         = 7
    minimum_severity   = 'Info'
    close_old_findings = $true
    timeout_minutes    = 240                            # for PingCastle, per domain
}

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

function Write-Log([string]$Message) {
    $line = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    Write-Host $Message
    try {
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 2MB) { Move-Item $LogFile "$LogFile.1" -Force }
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    } catch { }
}

function Write-JsonFile([string]$Path, $Object) {
    [IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $Object -Depth 6), (New-Object Text.UTF8Encoding $false))
}

function Read-Settings([string]$Path, $Defaults) {
    $cfg = [ordered]@{}
    foreach ($k in $Defaults.Keys) { $cfg[$k] = $Defaults[$k] }
    if (Test-Path $Path) {
        foreach ($p in (Get-Content -Path $Path -Raw | ConvertFrom-Json).PSObject.Properties) { $cfg[$p.Name] = $p.Value }
    }
    $cfg
}

# where to send it: always as the agent on this machine has it now, so that a new key is used here too
function Get-AgentConfig {
    if (-not (Test-Path $AgentConfig)) {
        throw "the vulnagent agent is not on this machine ($AgentConfig is missing). Install it first, with the MSI or install.ps1"
    }
    $a = Read-Settings $AgentConfig ([ordered]@{ url = ''; api_token = ''; product_type = 'Windows servers'; verify_tls = $true; timeout = 600 })
    if (-not $a.url -or -not $a.api_token) { throw "the DefectDojo address or key is missing in $AgentConfig" }
    $a
}

function Test-DomainName([string]$Name) { $Name.Length -le 253 -and $Name -match '^[a-zA-Z0-9]([a-zA-Z0-9_-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9_-]*[a-zA-Z0-9])?)*$' }

# Domains are named one by one: PingCastle's "*" would check every domain that a trust leads to,
# also those of other companies, who didn't ask for it.
function Get-Domains($Names) {
    $list = @($Names | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $list) {
        $cs = Get-CimInstance Win32_ComputerSystem
        if (-not $cs.PartOfDomain) { throw 'this computer is not in an Active Directory domain. Use one that is' }
        $list = @("$($cs.Domain)".ToLowerInvariant())
    }
    foreach ($d in $list) { if (-not (Test-DomainName $d)) { throw "'$d' is not the name of a domain. Write it like corp.example.com" } }
    $list
}

# --------------------------------------------------------------------------
# PingCastle
# --------------------------------------------------------------------------

# runs as SYSTEM every week, so it has to be the real one
function Assert-Signature([string]$Exe) {
    $s = Get-AuthenticodeSignature -LiteralPath $Exe
    if ("$($s.Status)" -ne 'Valid') { throw "the signature of $Exe is not valid ($($s.Status): $($s.StatusMessage)). Download PingCastle again from Netwrix" }
    $subject = "$($s.SignerCertificate.Subject)"
    if ($subject -notmatch '(^|, )O="?(Netwrix|Ping ?Castle)\b') { throw "$Exe is not signed by Netwrix, but by: $subject" }
    $subject
}

function Copy-PingCastle([string]$From) {
    if (-not (Test-Path -LiteralPath $From)) { throw "$From does not exist" }
    $tmp = $null
    try {
        if ($From -match '\.zip$') {
            $tmp = Join-Path $DataDir ('unzip-' + [guid]::NewGuid().ToString('N'))
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            [IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path -LiteralPath $From).ProviderPath, $tmp)
            $From = $tmp
        }
        $exe = @(Get-ChildItem -LiteralPath $From -Recurse -Filter 'PingCastle.exe' | Where-Object { -not $_.PSIsContainer })[0]
        if (-not $exe) { throw "there is no PingCastle.exe in it. -PingCastle takes the zip file from Netwrix, or the folder it was unpacked to" }
        $signer = Assert-Signature $exe.FullName
        $new = "$ToolDir.new"
        Remove-Item $new -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $new | Out-Null
        # its own files, and not whatever else is in the folder
        Get-ChildItem -LiteralPath $exe.DirectoryName | Where-Object { -not $_.PSIsContainer -and $_.Name -match '^(PingCastle\.exe|.*\.(config|json|rtf|md|dll)|license.*)$' } |
            Copy-Item -Destination $new
        Get-ChildItem $new | Unblock-File -ErrorAction SilentlyContinue
        # a paid license stands in one of these files
        foreach ($f in 'PingCastle.exe.config', 'appsettings.console.json') {
            $old = Join-Path $ToolDir $f
            if ((Test-LicenseKey $old) -and -not (Test-LicenseKey (Join-Path $new $f))) {
                Copy-Item $old $new -Force
                Write-Log "kept your PingCastle license ($f)"
            }
        }
        if (Test-Path $ToolDir) { Remove-Item $ToolDir -Recurse -Force }   # fails while a check is running
        Move-Item $new $ToolDir
        Write-Log "installed PingCastle $($exe.VersionInfo.FileVersion), signed by $signer"
    } finally { if ($tmp) { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Test-LicenseKey([string]$Path) {
    (Test-Path $Path) -and ((Get-Content $Path -Raw) -match '(?i)<LicenseSettings\s+license="[^"\s]|"License"\s*:\s*"[^"\s]')
}

# PingCastle ends with 0 even when it could not reach the domain, so only the report counts
function Invoke-PingCastle([string]$Name, [int]$Minutes) {
    $exe = Join-Path $ToolDir 'PingCastle.exe'
    if (-not (Test-Path $exe)) { throw "$exe is missing: run this script with -Install again" }
    $work = Join-Path $DataDir 'run'
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    # the program unpacks parts of itself: not in C:\Windows\Temp, where others can write
    $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR = Join-Path $DataDir 'dotnet'
    try {
        $p = Start-Process -FilePath $exe -ArgumentList '--healthcheck', '--server', $Name, '--level', 'Normal' -WorkingDirectory $work -PassThru -NoNewWindow `
            -RedirectStandardOutput (Join-Path $work 'out.txt') -RedirectStandardError (Join-Path $work 'err.txt')
        [void]$p.Handle   # without this, Windows PowerShell loses the exit code
        if (-not $p.WaitForExit($Minutes * 60000)) {
            $p.Kill()
            throw "PingCastle was not done after $Minutes minutes and was stopped (timeout_minutes in ad.json)"
        }
        $p.WaitForExit()
        $file = @(Get-ChildItem $work -Filter 'ad_hc_*.xml')[0]
        if (-not $file) {
            $said = (@(Get-Content (Join-Path $work 'out.txt'), (Join-Path $work 'err.txt') -ErrorAction SilentlyContinue | Where-Object { "$_".Trim() } | Select-Object -Last 6) -join ' | ')
            $why = if ($p.ExitCode -eq 6) { ' Its license ran out, or this version is too old: get the current one from Netwrix and run this script with -Install again.' } else { '' }
            throw "PingCastle made no report (exit code $($p.ExitCode)).$why It said: $said"
        }
        $doc = ConvertTo-UploadXml $file.FullName $Name
        $html = @(Get-ChildItem $work -Filter 'ad_hc_*.html')[0]
        if ($html) { Move-Item $html.FullName (Join-Path $ReportDir "$Name.html") -Force }
        $doc
    } finally {
        Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$KeepParts = 'EngineVersion', 'GenerationDate', 'DomainFQDN', 'GlobalScore', 'RiskRules', 'DomainControllers', 'GPPPasswordPolicy'
$KeepOfController = 'DCName', 'OperatingSystem', 'RemoteSpoolerDetected', 'IP', 'RPCInterfacesOpen'

function Remove-OtherChildren($Node, [string[]]$Keep) {
    foreach ($c in @($Node.ChildNodes)) { if ($Keep -cnotcontains $c.LocalName) { [void]$Node.RemoveChild($c) } }
}

# Only what DefectDojo's PingCastle import reads. The full file also has, for example, passwords
# that PingCastle found in group policies.
function ConvertTo-UploadXml([string]$Path, [string]$Name) {
    $doc = New-Object Xml.XmlDocument
    $doc.XmlResolver = $null
    $doc.Load($Path)
    $root = $doc.DocumentElement
    if ($root.LocalName -ne 'HealthcheckData') { throw "PingCastle's report is not readable (it starts with '$($root.LocalName)'). Is encryption turned on in its config file?" }
    Remove-OtherChildren $root $KeepParts
    $fqdn = "$($root.DomainFQDN)"
    if ($fqdn -ne $Name) { throw "PingCastle's report is about '$fqdn', not '$Name'. Put the full name of the domain in ad.json (domains)" }
    $dcs = @($root.SelectNodes('DomainControllers/HealthcheckDomainController'))
    if (-not $dcs) { throw 'PingCastle found no domain controller, so its report is not complete' }
    foreach ($dc in $dcs) { Remove-OtherChildren $dc $KeepOfController }
    $doc
}

# --------------------------------------------------------------------------
# upload
# --------------------------------------------------------------------------

function New-Multipart($Fields, [string]$FileName, [byte[]]$Content) {
    $b = [guid]::NewGuid().ToString('N')
    $enc = New-Object Text.UTF8Encoding $false
    $ms = New-Object IO.MemoryStream
    $head = -join @($Fields.Keys | ForEach-Object { "--$b`r`nContent-Disposition: form-data; name=`"$_`"`r`n`r`n$($Fields[$_])`r`n" })
    $head += "--$b`r`nContent-Disposition: form-data; name=`"file`"; filename=`"$FileName`"`r`nContent-Type: application/xml`r`n`r`n"
    $x = $enc.GetBytes($head); $ms.Write($x, 0, $x.Length)
    $ms.Write($Content, 0, $Content.Length)
    $x = $enc.GetBytes("`r`n--$b--`r`n"); $ms.Write($x, 0, $x.Length)
    @{ body = $ms.ToArray(); type = "multipart/form-data; boundary=$b" }
}

function Enable-TrustAllCertificates {
    if (-not ('VulnagentTrustAll' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Net;
public static class VulnagentTrustAll {
    public static void Enable() { ServicePointManager.ServerCertificateValidationCallback = delegate { return true; }; }
}
'@
    }
    [VulnagentTrustAll]::Enable()
}

# $State[domain].test is the DefectDojo test of the last upload. After somebody moved the asset to
# another group, it is what finds it again.
function Send-Report([string]$File, [string]$Name, $Cfg, $Agent, $State) {
    $content = [IO.File]::ReadAllBytes($File)
    $xml = New-Object Xml.XmlDocument
    $xml.XmlResolver = $null
    $xml.Load($File)
    # the day of the check, not of the upload. In UTC, the server's time: it refuses a day that is still to come there
    $made = [Xml.XmlConvert]::ToDateTimeOffset("$($xml.DocumentElement.GenerationDate)").UtcDateTime
    $base = "$($Agent.url)".TrimEnd('/')
    $product = "$($Cfg.product_name)".Replace('{domain}', $Name)
    $group = if ($Cfg.product_type) { $Cfg.product_type } else { $Agent.product_type }
    $fields = [ordered]@{
        scan_type                   = $SCAN_TYPE
        product_type_name           = $group
        product_name                = $product
        engagement_name             = $Cfg.engagement_name
        test_title                  = $Cfg.test_title
        auto_create_context         = 'true'
        close_old_findings          = "$([bool]$Cfg.close_old_findings)".ToLowerInvariant()
        deduplication_on_engagement = 'true'
        minimum_severity            = $Cfg.minimum_severity
        active                      = 'true'
        verified                    = 'false'
        scan_date                   = $made.ToString('yyyy-MM-dd')
        version                     = "$($xml.DocumentElement.EngineVersion)"
    }
    $req = @{
        Uri = "$base/api/v2/reimport-scan/"; Method = 'Post'
        Headers = @{ Authorization = "Token $($Agent.api_token)"; Accept = 'application/json' }
        UseBasicParsing = $true; TimeoutSec = [int]$Agent.timeout; UserAgent = "vulnagent-ad/$VERSION"
    }
    if (-not $Agent.verify_tls) {
        if ($PSVersionTable.PSVersion.Major -ge 6) { $req.SkipCertificateCheck = $true } else { Enable-TrustAllCertificates }
    }
    $last = $State[$Name].test
    $moved = $false
    while ($true) {
        $mp = New-Multipart $fields 'pingcastle.xml' $content
        $req.Body = $mp.body; $req.ContentType = $mp.type
        try { $r = Invoke-WebRequest @req; break } catch {
            $resp = $_.Exception.Response
            if (-not $resp) { throw "cannot reach DefectDojo at ${base}: $($_.Exception.Message)" }
            $code = [int]$resp.StatusCode
            $detail = $_.ErrorDetails.Message
            if (-not $detail -and $resp -is [Net.HttpWebResponse]) {
                try { $detail = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd() } catch { }
            }
            $conflict = $code -eq 400 -and "$detail" -match 'conflict with the supplied product type'
            if ($conflict -and -not $moved -and $last) {
                $moved = $true
                $fields.Remove('product_type_name')
                $fields['test'] = $last
                continue
            }
            $hint = if ($code -eq 401) { ' (wrong API key?)' }
                    elseif ($code -eq 403) { " (the key's user may not upload into the group of this asset: run ./setup.sh --organization with the name of the group on the DefectDojo server)" }
                    elseif ($conflict) { " (the asset '$product' is in another group than '$group'. If it is this domain, set product_type in ad.json to its group. If it is another domain with the same name, set another product_name)" }
            $text = ("$detail" -replace '\s+', ' ').Trim()
            throw "DefectDojo returned HTTP $code${hint}: $($text.Substring(0, [Math]::Min(1000, $text.Length)))"
        }
    }
    $body = $r.Content
    if ($body -is [byte[]]) { $body = [Text.Encoding]::UTF8.GetString($body) }
    $res = if ($body) { $body | ConvertFrom-Json } else { $null }
    $test = if ($res.test_id) { $res.test_id } else { $res.test }
    if ($test) { $State[$Name].test = $test }
    $stats = @(foreach ($k in 'created', 'closed', 'reactivated', 'untouched') {
        $n = $res.statistics.delta.$k.total.total
        if ($null -ne $n) { "$k $n" }
    }) -join ', '
    Write-Log "${Name}: uploaded to DefectDojo, asset '$product' (test $test)$(if ($stats) { ": $stats" })"
}

# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

function Get-State {
    $state = @{}
    try {
        if (Test-Path $StateFile) {
            foreach ($p in (Get-Content $StateFile -Raw | ConvertFrom-Json).PSObject.Properties) {
                $state[$p.Name] = @{ checked = "$($p.Value.checked)"; test = $p.Value.test }
            }
        }
    } catch { Write-Log "cannot read ${StateFile}: $($_.Exception.Message)" }
    $state
}

# a little less than the days asked for: the daily task doesn't start at the same minute every day
function Test-Due([string]$Checked, [double]$Days, [datetime]$UtcNow) {
    $then = [datetime]::MinValue
    $utc = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    if (-not [datetime]::TryParseExact($Checked, $TimeFormat, [Globalization.CultureInfo]::InvariantCulture, $utc, [ref]$then)) { return $true }
    $then -gt $UtcNow -or ($UtcNow - $then).TotalHours -ge ($Days * 24 - 12)
}

function Invoke-Domain([string]$Name, $Cfg, $Agent, $State) {
    if (-not $State[$Name]) { $State[$Name] = @{ checked = ''; test = $null } }
    $waiting = Join-Path $DataDir "$Name.waiting.xml"
    if ($DryRun -or (Test-Due $State[$Name].checked $Cfg.every_days ([datetime]::UtcNow))) {
        Write-Log "${Name}: PingCastle started"
        $xml = Invoke-PingCastle $Name $Cfg.timeout_minutes
        $rules = @($xml.SelectNodes('/HealthcheckData/RiskRules/HealthcheckRiskRule')).Count
        Write-Log "${Name}: PingCastle $($xml.DocumentElement.EngineVersion) found $rules problem(s), risk $($xml.DocumentElement.GlobalScore) of 100. Report: $(Join-Path $ReportDir "$Name.html")"
        if ($DryRun) {
            $xml.Save((Join-Path $ReportDir "$Name.upload.xml"))
            Write-Log "${Name}: not uploaded (-DryRun). This is what would be sent: $(Join-Path $ReportDir "$Name.upload.xml")"
            return
        }
        $xml.Save($waiting)
        $State[$Name].checked = [datetime]::UtcNow.ToString($TimeFormat)
        Write-JsonFile $StateFile $State
    }
    if (Test-Path $waiting) {
        Send-Report $waiting $Name $Cfg $Agent $State
        Write-JsonFile $StateFile $State
        Remove-Item $waiting -Force
    }
}

function Invoke-Main {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072  # TLS 1.2
        if (-not (Test-Path $ConfigPath)) { throw 'not installed yet: run this script as administrator with -Install (see README.md)' }
        New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null
        $turn = New-Object Threading.Mutex $false, 'Global\vulnagent-ad'
        try { $mine = $turn.WaitOne(0) } catch { $mine = $true }   # AbandonedMutexException: it is ours now
        if (-not $mine) { throw 'another check is still running' }
        $cfg = Read-Settings $ConfigPath $DefaultConfig
        $agent = if ($DryRun) { $null } else { Get-AgentConfig }
        $domains = @(Get-Domains $cfg.domains)
        $state = Get-State
    } catch {
        Write-Log "ERROR $($_.Exception.Message)"
        return 3
    }
    $failed = 0
    foreach ($d in $domains) {
        try { Invoke-Domain $d $cfg $agent $state } catch {
            $failed++
            Write-Log "ERROR ${d}: $($_.Exception.Message)$(if (Test-Path (Join-Path $DataDir "$d.waiting.xml")) { '. The result is kept and sent again tomorrow.' })"
        }
    }
    if (-not $failed) { return 0 }
    if ($failed -eq $domains.Count) { return 3 }
    2
}

# A check by hand runs in the task too: as the computer, like every other check, and not with the
# rights of whoever is signed in. Shows its log, and returns its exit code.
function Start-Check {
    Get-ScheduledTask -TaskName $TaskName | Out-Null
    $seen = if (Test-Path $LogFile) { @(Get-Content $LogFile -Encoding UTF8).Count } else { 0 }
    Start-ScheduledTask -TaskName $TaskName
    do {
        Start-Sleep -Seconds 2
        $state = (Get-ScheduledTask -TaskName $TaskName).State
        $lines = @(Get-Content $LogFile -Encoding UTF8 -ErrorAction SilentlyContinue)
        if ($lines.Count -lt $seen) { $seen = 0 }   # a new log was started
        if ($lines.Count -gt $seen) { $lines[$seen..($lines.Count - 1)] | Write-Host; $seen = $lines.Count }
    } while ("$state" -in 'Running', 'Queued')
    [int](Get-ScheduledTaskInfo -TaskName $TaskName).LastTaskResult
}

function Install-Task {
    $action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Script`""
    $trigger = New-ScheduledTaskTrigger -Daily -At $At -RandomDelay (New-TimeSpan -Minutes 30)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Hours 20) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description 'vulnagent: check Active Directory with PingCastle, report to DefectDojo' -Force | Out-Null
}

function Install-All {
    if (-not $AcceptLicense) {
        throw ("read PingCastle's license first, then run this again with -AcceptLicense. In short: it is free to check your own company's domains. " +
               'To check the domains of other companies, or to offer this as a service, buy a license from Netwrix: https://www.pingcastle.com/services/')
    }
    if (-not $PingCastle) { throw 'name the zip file that you downloaded from Netwrix: -PingCastle C:\Temp\PingCastle.zip' }
    [void](Get-AgentConfig)
    $cfg = Read-Settings $ConfigPath $DefaultConfig
    if ($Domain) { $cfg.domains = @(Get-Domains $Domain) }
    if ($ProductType) { $cfg.product_type = $ProductType }
    $domains = @(Get-Domains $cfg.domains)
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    # everybody may make folders in ProgramData: take it over first, in case somebody made this one
    foreach ($a in @(@('/setowner', '*S-1-5-32-544'), @('/reset'), @('/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F'))) {
        & icacls.exe $DataDir @a | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "could not restrict access to $DataDir (icacls exit $LASTEXITCODE)" }
    }
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    Copy-PingCastle $PingCastle
    if ($PSCommandPath -ne $Script) { Copy-Item $PSCommandPath $Script -Force }
    Unblock-File $Script -ErrorAction SilentlyContinue
    Write-JsonFile $ConfigPath $cfg
    Install-Task
    Write-Host "Domains:  $($domains -join ', ')"
    Write-Host "Schedule: every $($cfg.every_days) days (task '$TaskName', which starts daily at $At and up to 30 minutes later)"
    Write-Host "Settings: $ConfigPath"
    Write-Host "Reports:  $ReportDir"
}

if ($MyInvocation.InvocationName -eq '.') { return }

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run this from an elevated PowerShell (right-click > Run as administrator).'
    exit 3
}
if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item $BinDir -Recurse -Force -ErrorAction SilentlyContinue
    if ($Purge) { Remove-Item $DataDir -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host "vulnagent-ad and its copy of PingCastle removed$(if (-not $Purge) { " ($DataDir kept; add -Purge to delete it)" })."
    exit 0
}
try {
    if ($Install) {
        Install-All
        if ($NoRun) { exit 0 }
        Write-Host ''
        Write-Host 'First check, unless the last one is recent (a few minutes, in a large domain much longer)...'
        exit (Start-Check)
    }
    if ($Now) {
        $state = Get-State
        foreach ($d in @($state.Keys)) { $state[$d].checked = '' }
        Write-JsonFile $StateFile $state
        exit (Start-Check)
    }
} catch {
    Write-Host "ERROR $($_.Exception.Message)"
    exit 3
}
exit [int]@(Invoke-Main)[-1]
