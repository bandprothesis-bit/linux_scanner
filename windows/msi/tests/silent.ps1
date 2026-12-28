<# Silent installation, update, failure and removal, against a stand-in for DefectDojo. Changes this machine. #>
param([Parameter(Mandatory)][string]$Msi, [Parameter(Mandatory)][string]$NextMsi)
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
    Check 'a failed installation ends with an error' ($rc -eq 1603 -and (Get-LogText) -match 'vulnagent could not be set up')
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

    # changed by hand after the installation: a broken config must stop an update, and the old version stays
    $good = [IO.File]::ReadAllText($Conf)
    [IO.File]::WriteAllText($Conf, '{ broken')
    $rc = Invoke-Msi 'failing-update' "/i `"$NextMsi`" NOFIRSTSCAN=1"
    Check 'an update that fails ends with an error' ($rc -eq 1603)
    Check '... and keeps the old version' (@(Get-Entries).Count -eq 1 -and @(Get-Entries)[0].DisplayVersion -notmatch '^99\.' -and (Test-Path "$BinDir\vulnagent-win.ps1") -and (Get-Task))
    [IO.File]::WriteAllText($Conf, ($good -replace '"product_type":\s*"Windows 11"', '"product_type": "Moved here"'))
    Remove-ItemProperty HKLM:\SOFTWARE\vulnagent -Name Url, Group   # as after an installation with an older install.ps1
    $rc = Invoke-Msi 'update' "/i `"$NextMsi`" NOFIRSTSCAN=1 NOHARDENING=1"
    $c = Get-Config
    Check 'updates without asking for the settings' ($rc -eq 0 -and @(Get-Entries).Count -eq 1 -and @(Get-Entries)[0].DisplayVersion -match '^99\.')
    Check '... and keeps key, server, edited group and time' ($c.api_token -ceq $Key -and $c.url -ceq 'https://127.0.0.1:8443' -and $c.product_type -ceq 'Moved here' -and (Get-Task).Triggers[0].StartBoundary -match 'T22:15')
    Check 'NOHARDENING=1 removes the hardening task' (-not (Get-Task 'vulnagent-hardening'))
    $rc = Invoke-Msi 'older' "/i `"$Msi`""
    Check 'refuses an older version' ($rc -ne 0 -and (Get-LogText) -match 'newer version of vulnagent')
    $rc = Invoke-Msi 'change' "/i `"$NextMsi`" GROUP=`"Windows servers`" NOFIRSTSCAN=1"
    Check 'changes only the group' ($rc -eq 0 -and (Get-Config).product_type -ceq 'Windows servers' -and (Get-Config).api_token -ceq $Key)
    Check '... and hardening stays off' (-not (Get-Task 'vulnagent-hardening'))

    $rc = Invoke-Msi 'uninstall' "/x `"$NextMsi`""
    Check 'uninstalls' ($rc -eq 0 -and -not (Get-Entries))
    Check '... the scripts are gone' (-not (Test-Path $BinDir))
    Check '... the tasks are gone' (-not (Get-Task) -and -not (Get-Task 'vulnagent-hardening'))
    Check '... the registry values and the authority are gone' (-not (Test-Path HKLM:\SOFTWARE\vulnagent) -and -not (Test-Trusted))
    Check '... the config with the key is gone, the logs stay' (-not (Test-Path $Conf) -and (Test-Path "$DataDir\vulnagent.log"))
} finally { Stop-Mock }
if ($script:Failed) { Write-Host "$script:Failed checks failed"; exit 1 }
Write-Host 'all checks passed'
