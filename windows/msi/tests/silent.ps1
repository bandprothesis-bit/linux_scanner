<# Silent installation, update, failure and removal, against a stand-in for DefectDojo. Changes this machine. #>
# -Old: the folder old\ that the workflow makes, with the package and the scripts of version 1.1.0
param([Parameter(Mandatory)][string]$Msi, [Parameter(Mandatory)][string]$NextMsi, [Parameter(Mandatory)][string]$Old)
. "$PSScriptRoot\common.ps1"
Start-Mock
try {
    # the address, as people type it
    Add-Type -AssemblyName System.Web.Extensions
    Add-Type -Path (Get-ChildItem "$PSScriptRoot\..\actions" -Recurse -Filter VulnagentSetup.dll | Select-Object -First 1).FullName
    foreach ($t in @(
        @('10.0.0.5', 'https://10.0.0.5:8443'), @(' dojo.example.local ', 'https://dojo.example.local:8443'),
        @('http://10.0.0.5:8443', 'https://10.0.0.5:8443'), @('https://10.0.0.5:8443/dashboard', 'https://10.0.0.5:8443'),
        @('10.0.0.5:8080', 'http://10.0.0.5:8080'), @('http://10.0.0.5:8080', 'http://10.0.0.5:8080'),
        @('https://dojo.example.com', 'https://dojo.example.com'), @('https://dojo.example.com:443/', 'https://dojo.example.com'),
        @('dojo:9000', 'https://dojo:9000'), @('10.0.0.555', $null), @('10.0.5', $null), @('<ip>', $null),
        @('ftp://10.0.0.5', $null), @('10.0.0.5:99999', $null), @('a b', $null), @('', $null))) {
        $got = [Vulnagent.Setup.Server]::NormalizeAddress($t[0])
        Check "address '$($t[0])' -> '$got'" ("$got" -ceq "$($t[1])")
    }

    $rc = Invoke-Msi 'no-settings' "/i `"$Msi`""
    Check 'without settings it refuses' ($rc -eq 1603)
    Check '... and says what is missing' ((Get-LogText) -match 'Enter the IP address or the name of the DefectDojo server')
    $rc = Invoke-Msi 'no-key' "/i `"$Msi`" SERVER=127.0.0.1 GROUP=`"Windows 11`""
    Check 'without a key it refuses' ($rc -eq 1603 -and (Get-LogText) -match 'Enter the API key')
    Check '... and leaves nothing behind' (-not (Test-Path $BinDir) -and -not (Test-Path $DataDir) -and -not (Get-Entries))

    # a file in the place of the folder: install.ps1 fails after the files and the authority are in place
    New-Item -ItemType File -Path $DataDir | Out-Null
    $rc = Invoke-Msi 'failing' "/i `"$Msi`" SERVER=127.0.0.1 GROUP=`"Windows 11`" APIKEY=$Key CACERT=`"$Work\defectdojo-ca.crt`""
    Check 'a failed installation ends with an error' ($rc -eq 1603 -and (Get-LogText) -match 'VulnAgent could not be set up')
    Check '... and is undone' (-not (Test-Path $BinDir) -and -not (Get-Entries) -and -not (Get-Task) -and -not (Test-Trusted) -and -not (Test-Path HKLM:\SOFTWARE\vulnagent))
    Remove-Item $DataDir

    # a script of an earlier, manual installation that was changed after it was created
    New-Item -ItemType Directory $BinDir | Out-Null
    Set-Content "$BinDir\vulnagent-win.ps1" 'old'
    (Get-Item "$BinDir\vulnagent-win.ps1").CreationTime = (Get-Date).AddDays(-30)
    $rc = Invoke-Msi 'install' "/i `"$Msi`" SERVER=http://127.0.0.1:8443 GROUP=`"Windows 11`" APIKEY=$Key CACERT=`"$Work\defectdojo-ca.crt`" SCANTIME=22:15"
    Check 'installs' ($rc -eq 0)
    $c = Get-Config
    Check "server, group and key are saved ($($c.url), $($c.product_type))" ($c.url -ceq 'https://127.0.0.1:8443' -and $c.product_type -ceq 'Windows 11' -and $c.api_token -ceq $Key)
    Check 'the old script is replaced' ((Get-Content "$BinDir\vulnagent-win.ps1" -Raw) -match 'vulnagent for Windows')
    Check 'the API key is not in the log' (-not (Get-LogText).Contains($Key))
    Check 'the API key is not in the registry' (-not ((Get-ItemProperty HKLM:\SOFTWARE\vulnagent | Out-String).Contains($Key)))
    $acl = (Get-Acl $Conf).Access.IdentityReference.Value
    Check "only SYSTEM and Administrators read the config ($acl)" (-not ($acl | Where-Object { $_ -notin 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators' }))
    Check 'the authority is trusted' (Test-Trusted)
    Check 'both tasks run at 22:15' ((Get-Task).Triggers[0].StartBoundary -match 'T22:15' -and (Get-Task 'vulnagent-hardening').Triggers[0].StartBoundary -match 'T22:15')
    Check 'one entry in Installed apps' (@(Get-Entries).Count -eq 1)

    # the first scan and hardening check started by themselves and report with the certificate checked
    $want = 'vulnagent', 'ai-agents', 'hardening'
    foreach ($i in 1..72) {
        $up = @(Get-Content "$Work\uploads.jsonl" -ErrorAction SilentlyContinue | ForEach-Object { $_ | ConvertFrom-Json })
        if (-not ($want | Where-Object { $_ -notin $up.engagement_name })) { break }
        Start-Sleep -Seconds 5
    }
    $up | Format-Table | Out-String | Write-Host
    Check 'the scan, the AI agent scan and the hardening check are uploaded' (-not ($want | Where-Object { $_ -notin $up.engagement_name }))
    Check '... into the group' ($up.Count -gt 0 -and -not ($up | Where-Object { $_.product_type_name -cne 'Windows 11' }))
    foreach ($t in 'vulnagent', 'vulnagent-hardening') { Stop-ScheduledTask $t -ErrorAction SilentlyContinue }

    # actions from DefectDojo
    $t = Get-Task 'vulnagent-actions'
    Check "the task for the actions runs as SYSTEM, every 5 minutes ($($t.Principal.UserId), $($t.Triggers[0].Repetition.Interval))" ($t.Principal.UserId -eq 'SYSTEM' -and $t.Triggers[0].Repetition.Interval -eq 'PT5M')
    Check 'it asks by itself' (Wait-For 330 { @(Get-Actions 'take').Count -gt 0 })
    $q = @(Get-Actions 'take')[0]
    Check "it says who it is and refuses nothing ($($q.machine), $($q.version))" ($q.machine -and $q.version -match '^\d' -and -not @($q.refuses.PSObject.Properties).Count)
    Remove-Item "$Work\uploads.jsonl"
    Invoke-ActionTask 'hardening'
    $r = @(Get-Actions 'result')[-1]
    Check "hardening check on request: $($r.state) $($r.message)" ($r.state -in 'done', 'partial' -and $r.message -match 'checks pass')
    Check '... is uploaded' ((Get-Content "$Work\uploads.jsonl" -ErrorAction SilentlyContinue) -match '"hardening"')

    # the safe hardening, its report, and its undo: compared with what Windows itself says
    $before = Get-Settings
    Invoke-ActionTask 'harden'
    $r = @(Get-Actions 'result')[-1]
    $after = Get-Settings
    Check "safe hardening on request: $($r.state) $($r.message)" ($r.state -in 'done', 'partial' -and $r.message -match '\d+ settings changed: ')
    $rows = @($r.report.settings)
    $rows | Select-Object id, result, note, title | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    $r.report.skipped | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    Check "the report has every setting ($($rows.Count) changed, $(@($r.report.already).Count) already set, $(@($r.report.skipped).Count) left out)" ($rows.Count -gt 10 -and -not @($rows | Where-Object { $_.result -ne 'changed' }).Count)
    $values = @($rows | ForEach-Object { $_.values } | Where-Object { $_ })
    $diff = @($before.Keys + $after.Keys | Select-Object -Unique | Where-Object { $before[$_] -cne $after[$_] } | Sort-Object)
    $diff | ForEach-Object { "  $_`: $($before[$_]) -> $($after[$_])" } | Write-Host
    $unnamed = @($diff | Where-Object { $_ -like 'HKLM\*' -and $_ -notin $values.setting })
    Check "nothing else changed in the registry $unnamed" (-not $unnamed.Count)
    Check "every other change is in the report too ($($diff.Count) changes, $($values.Count) values in the report)" ($diff.Count -gt 10 -and $diff.Count -eq $values.Count)
    Invoke-ActionTask 'unharden'
    $r = @(Get-Actions 'result')[-1]
    Check "undo on request: $($r.state) $($r.message)" ($r.state -in 'done', 'partial' -and $r.message -match '\d+ settings put back: ')
    Check 'its report says that all are put back' ($r.report.kind -eq 'undo' -and @($r.report.settings).Count -eq $rows.Count -and -not @($r.report.settings | Where-Object { $_.result -ne 'restored' }).Count)
    $now = Get-Settings
    $diff = @($before.Keys + $now.Keys | Select-Object -Unique | Where-Object { $before[$_] -cne $now[$_] } | ForEach-Object { "$_`: $($before[$_]) -> $($now[$_])" })
    Check "every setting has its old value again $diff" (-not $diff.Count)
    Invoke-ActionTask 'unharden'
    $r = @(Get-Actions 'result')[-1]
    Check "a second undo does nothing: $($r.message)" ($r.state -eq 'failed' -and $r.message -match 'nothing to undo' -and -not $r.report)

    Invoke-ActionTask 'notepad.exe', 'restart'
    $r = @(Get-Actions 'result')
    Check 'an action that it does not know is refused' ($r[-2].state -eq 'failed' -and $r[-2].message -match "doesn't know")
    Check "restart is announced: $($r[-1].message)" ($r[-1].state -eq 'running' -and $r[-1].message -match '\d\d:\d\d')
    & shutdown.exe /a
    Check '... and Windows had planned it' ($LASTEXITCODE -eq 0)
    $n = $r.Count
    Invoke-ActionTask 'hardening'
    Check 'until the restart it does nothing else' (@(Get-Actions 'result').Count -eq $n)
    $rec = Get-Content "$DataDir\actions.json" -Raw | ConvertFrom-Json
    $rec.last_boot = '2020-01-01T00:00:00'
    [IO.File]::WriteAllText("$DataDir\actions.json", ($rec | ConvertTo-Json))
    Remove-Item "$Work\waiting.txt"
    Start-ScheduledTask 'vulnagent-actions'
    Check 'after the restart it reports the end' (Wait-For 60 { $x = @(Get-Actions 'result')[-1]; $x.state -eq 'done' -and $x.message -match 'Restarted at' })

    # changed by hand after the installation: a broken config must stop an update, and the old version stays
    $good = [IO.File]::ReadAllText($Conf)
    [IO.File]::WriteAllText($Conf, '{ broken')
    $rc = Invoke-Msi 'failing-update' "/i `"$NextMsi`" NOFIRSTSCAN=1"
    Check 'an update that fails ends with an error' ($rc -eq 1603)
    Check '... and keeps the old version' (@(Get-Entries).Count -eq 1 -and @(Get-Entries)[0].DisplayVersion -notmatch '^99\.' -and (Test-Path "$BinDir\vulnagent-win.ps1") -and (Get-Task))
    [IO.File]::WriteAllText($Conf, ($good -replace '"product_type":\s*"Windows 11"', '"product_type": "Moved here"'))
    Remove-ItemProperty HKLM:\SOFTWARE\vulnagent -Name Url, Group   # as after an installation with an older install.ps1
    $rc = Invoke-Msi 'update' "/i `"$NextMsi`" NOFIRSTSCAN=1 NOHARDENING=1 NOACTIONS=1"
    $c = Get-Config
    Check 'updates without asking for the settings' ($rc -eq 0 -and @(Get-Entries).Count -eq 1 -and @(Get-Entries)[0].DisplayVersion -match '^99\.')
    Check '... and keeps key, server, edited group and time' ($c.api_token -ceq $Key -and $c.url -ceq 'https://127.0.0.1:8443' -and $c.product_type -ceq 'Moved here' -and (Get-Task).Triggers[0].StartBoundary -match 'T22:15')
    Check 'NOHARDENING=1 removes the hardening task' (-not (Get-Task 'vulnagent-hardening'))
    Check 'NOACTIONS=1 removes the task for the actions' (-not (Get-Task 'vulnagent-actions'))
    $rc = Invoke-Msi 'older' "/i `"$Msi`""
    Check 'refuses an older version' ($rc -ne 0 -and (Get-LogText) -match 'newer version of VulnAgent')
    $rc = Invoke-Msi 'change' "/i `"$NextMsi`" GROUP=`"Windows servers`" NOFIRSTSCAN=1"
    Check 'changes only the group' ($rc -eq 0 -and (Get-Config).product_type -ceq 'Windows servers' -and (Get-Config).api_token -ceq $Key)
    Check '... and hardening and actions stay off' (-not (Get-Task 'vulnagent-hardening') -and -not (Get-Task 'vulnagent-actions'))

    $rc = Invoke-Msi 'uninstall' "/x `"$NextMsi`""
    Check 'uninstalls' ($rc -eq 0 -and -not (Get-Entries))
    Check '... the scripts are gone' (-not (Test-Path $BinDir))
    Check '... the tasks are gone' (-not (Get-Task) -and -not (Get-Task 'vulnagent-hardening'))
    Check '... the registry values and the authority are gone' (-not (Test-Path HKLM:\SOFTWARE\vulnagent) -and -not (Test-Trusted))
    Check '... the config with the key is gone, the logs stay' (-not (Test-Path $Conf) -and (Test-Path "$DataDir\vulnagent.log"))

    # machines that already have the agent: from before there were actions, with the first MSI and with install.ps1, and
    # with the MSI that was called Veltrix
    $settings = "SERVER=127.0.0.1 GROUP=`"Windows 11`" APIKEY=$Key CACERT=`"$Work\defectdojo-ca.crt`" SCANTIME=21:10 NOFIRSTSCAN=1"
    foreach ($way in 'MSI', 'install.ps1', 'Veltrix') {
        if ($way -eq 'MSI') { $rc = Invoke-Msi 'old-msi' "/i `"$Old\vulnagent.msi`" $settings" }
        elseif ($way -eq 'Veltrix') { $rc = Invoke-Msi 'veltrix-msi' "/i `"$Old\veltrix.msi`" $settings" }
        else {
            Import-Certificate "$Work\defectdojo-ca.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Old\install.ps1" -Url https://127.0.0.1:8443 -Token $Key -ProductType 'Windows 11' -At 21:10 -NoRun | Out-Host
            $rc = $LASTEXITCODE
        }
        if ($way -eq 'Veltrix') { Check 'the version called Veltrix is installed' ($rc -eq 0 -and @(Get-Entries)[0].DisplayName -ceq 'Veltrix' -and (Get-Task 'vulnagent-actions')) }
        else { Check "the old version is installed with $way, without actions" ($rc -eq 0 -and (Get-Task) -and -not (Get-Task 'vulnagent-actions')) }
        $rc = Invoke-Msi "over-old-$way" "/i `"$Msi`" NOFIRSTSCAN=1"
        $c = Get-Config
        Check '... the new MSI installs over it without asking' ($rc -eq 0 -and @(Get-Entries).Count -eq 1 -and (Get-Content "$BinDir\vulnagent-win.ps1" -Raw) -match 'CheckActions')
        Check '... and Installed apps shows it as VulnAgent' (@(Get-Entries)[0].DisplayName -ceq 'VulnAgent')
        Check '... and keeps server, group, key and time' ($c.url -ceq 'https://127.0.0.1:8443' -and $c.product_type -ceq 'Windows 11' -and $c.api_token -ceq $Key -and (Get-Task).Triggers[0].StartBoundary -match 'T21:10')
        Remove-Item "$Work\actions.jsonl" -ErrorAction SilentlyContinue
        Invoke-ActionTask 'hardening'
        Check '... and does what it is asked for' (@(Get-Actions 'result')[-1].message -match 'checks pass')
        $rc = Invoke-Msi 'uninstall-again' "/x `"$Msi`""
        Check '... and uninstalls' ($rc -eq 0 -and -not (Get-Task 'vulnagent-actions') -and -not (Test-Path $Conf))
    }
} finally { Stop-Mock }
if ($script:Failed) { Write-Host "$script:Failed checks failed"; exit 1 }
Write-Host 'all checks passed'
