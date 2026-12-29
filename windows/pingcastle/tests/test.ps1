# Installs, runs and removes vulnagent-ad for real, with a stand-in for PingCastle and for DefectDojo.
# Run it as administrator in Windows PowerShell, and only on a throwaway machine.
$ErrorActionPreference = 'Stop'
$Src = Join-Path (Split-Path $PSScriptRoot) 'vulnagent-ad.ps1'
$Work = Join-Path $PSScriptRoot 'work'
$Bin = "$env:ProgramFiles\vulnagent-ad"
$Data = "$env:ProgramData\vulnagent-ad"
$Agent = "$env:ProgramData\vulnagent"
Remove-Item $Work, C:\fake-fixed -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $Work, "$Work\pc", "$Work\dojo", $Agent | Out-Null
$script:Failed = 0

function Check([string]$What, [bool]$Ok) { if ($Ok) { Write-Host "  ok    $What" } else { Write-Host "::error::$What"; $script:Failed++ } }
# as a user does: another process, its text in $script:Out and its exit code
function Invoke-Ad([string]$Script, [string]$Arguments) {
    $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$Script`" $Arguments" -Wait -PassThru -NoNewWindow -RedirectStandardOutput "$Work\out.txt"
    $script:Out = Get-Content "$Work\out.txt" -Raw
    Write-Host "== $Arguments -> $($p.ExitCode)`n$script:Out"
    $p.ExitCode
}
function Get-Uploads { @(Get-ChildItem "$Work\dojo" -Filter 'upload-*.txt') }
function Get-Upload([int]$N) { [IO.File]::ReadAllText("$Work\dojo\upload-$N.txt") }
function Get-Field([string]$Text, [string]$Name) { if ($Text -match "name=`"$Name`"\r\n\r\n([^\r]*)\r\n") { $Matches[1] } }
function Set-Setting([string]$Name, $Value) {
    $c = Get-Content "$Data\ad.json" -Raw | ConvertFrom-Json
    $c.$Name = $Value
    [IO.File]::WriteAllText("$Data\ad.json", ($c | ConvertTo-Json))
}

# the stand-ins
Add-Type -Path "$PSScriptRoot\FakePingCastle.cs" -OutputAssembly "$Work\pc\PingCastle.exe" -OutputType ConsoleApplication
'{ "License": { "License": "" } }' | Set-Content "$Work\pc\appsettings.console.json"
$mock = Start-Process python -ArgumentList "`"$PSScriptRoot\mock_dojo.py`" `"$Work\dojo`" 8099" -PassThru -NoNewWindow -RedirectStandardOutput "$Work\mock.txt"
try {
    foreach ($i in 1..40) { if ((Get-Content "$Work\mock.txt" -ErrorAction SilentlyContinue) -match 'ready') { break }; Start-Sleep -Milliseconds 250 }
    $install = "-Install -PingCastle `"$Work\pc`" -AcceptLicense -Domain corp.test"

    Write-Host '--- what it refuses'
    Check 'without -AcceptLicense' ((Invoke-Ad $Src "-Install -PingCastle `"$Work\pc`" -Domain corp.test") -eq 3 -and $Out -match 'offer this as a service')
    Check 'without the agent' ((Invoke-Ad $Src $install) -eq 3 -and $Out -match 'agent is not on this machine')
    '{ "url": "http://127.0.0.1:8099", "api_token": "abc123", "product_type": "Group A", "product_name": "{host}" }' | Set-Content "$Agent\defectdojo.json"
    Check 'an unsigned PingCastle' ((Invoke-Ad $Src $install) -eq 3 -and $Out -match 'signature of .* is not valid')
    function Set-Signer([string]$Subject) {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject -CertStoreLocation Cert:\LocalMachine\My
        Export-Certificate -Cert $cert -FilePath "$Work\s.cer" | Out-Null
        Import-Certificate "$Work\s.cer" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
        Set-AuthenticodeSignature "$Work\pc\PingCastle.exe" -Certificate $cert | Out-Null
    }
    Set-Signer 'CN=Somebody, O=Somebody Else'
    Check 'a PingCastle that somebody else signed' ((Invoke-Ad $Src $install) -eq 3 -and $Out -match 'not signed by Netwrix')
    Check 'nothing was installed' (-not (Get-ScheduledTask vulnagent-ad -ErrorAction SilentlyContinue) -and -not (Test-Path "$Bin\PingCastle"))
    Set-Signer 'CN=Test, O=PingCastle Test'
    Check 'all domains at once (*)' ((Invoke-Ad $Src "-Install -PingCastle `"$Work\pc`" -AcceptLicense -Domain *") -eq 3 -and $Out -match 'not the name of a domain')

    Write-Host '--- install, first check'
    Check 'installs' ((Invoke-Ad $Src $install) -eq 0)
    Check 'one upload' ((Get-Uploads).Count -eq 1)
    $u = Get-Upload 1
    Check 'to the right place, with the agent''s key' ($u -match '^/api/v2/reimport-scan/\nToken abc123\n')
    Check 'as a PingCastle scan of its own asset, in the agent''s group' ((Get-Field $u 'scan_type') -eq 'PingCastle' -and (Get-Field $u 'product_name') -eq 'Active Directory corp.test' -and
        (Get-Field $u 'product_type_name') -eq 'Group A' -and (Get-Field $u 'close_old_findings') -eq 'true')
    Check 'with today''s date in UTC' ((Get-Field $u 'scan_date') -eq [datetime]::UtcNow.ToString('yyyy-MM-dd'))
    Check 'with the problems and the domain controller' ($u -match 'T-First' -and $u -match 'T-Second' -and $u -match 'DC1' -and $u -match '192\.0\.2\.1')
    Check 'without passwords and other data' ($u -notmatch 'secret-')
    Check 'the readable report stays' ((Get-Content "$Data\reports\corp.test.html" -Raw) -match 'report of corp.test')
    Check 'the full data does not' (-not (Get-ChildItem $Data -Recurse -Filter *.xml) -and -not (Test-Path "$Data\run"))
    $acl = (& icacls.exe $Data) -join ' '
    Check 'only SYSTEM and Administrators can open the reports' ($acl -match 'SYSTEM' -and $acl -match 'Administrators' -and $acl -notmatch 'Users|Everyone|CREATOR')
    $t = Get-ScheduledTask vulnagent-ad
    Check 'the task runs daily as SYSTEM' ($t.Principal.UserId -eq 'SYSTEM' -and $t.Triggers[0].DaysInterval -eq 1)

    Write-Host '--- the next days'
    $installed = "$Bin\vulnagent-ad.ps1"
    Check 'nothing on the next day' ((Invoke-Ad $installed '') -eq 0 -and (Get-Uploads).Count -eq 1)
    New-Item C:\fake-fixed | Out-Null
    "503`nbusy" | Set-Content "$Work\dojo\answer.txt"
    Check '-Now checks again, and says that DefectDojo refused' ((Invoke-Ad $installed '-Now') -eq 3 -and $Out -match 'HTTP 503' -and $Out -match 'sent again tomorrow')
    Remove-Item "$Work\dojo\answer.txt"
    Check 'the next day sends it, without a new check' ((Invoke-Ad $installed '') -eq 0 -and $Out -notmatch 'PingCastle started' -and (Get-Uploads).Count -eq 3)
    Check 'the same result' ((Get-Upload 3) -match 'T-First' -and (Get-Upload 3) -notmatch 'T-Second')
    Check 'and only once' ((Invoke-Ad $installed '') -eq 0 -and (Get-Uploads).Count -eq 3)
    "400`n[`"Asset conflict with the supplied product type`"]" | Set-Content "$Work\dojo\answer.txt"
    Check 'after a move to another group' ((Invoke-Ad $installed '-Now') -eq 0 -and (Get-Field (Get-Upload 5) 'test') -eq '7' -and -not (Get-Field (Get-Upload 5) 'product_type_name'))
    Remove-Item "$Work\dojo\answer.txt"

    Write-Host '--- domains that fail'
    Set-Setting domains @('corp.test', 'gone.test')
    Check 'one of two' ((Invoke-Ad $installed '-Now') -eq 2 -and $Out -match 'ERROR gone.test: PingCastle made no report .*reached' -and (Get-Uploads).Count -eq 6)
    Set-Setting domains @('expired.test')
    Check 'an expired PingCastle' ((Invoke-Ad $installed '-Now') -eq 3 -and $Out -match 'get the current one from Netwrix')
    Set-Setting domains @()
    Check 'a computer without a domain' ((Invoke-Ad $installed '-Now') -eq 3 -and $Out -match 'not in an Active Directory domain')

    Write-Host '--- update, remove'
    Set-Setting domains @('corp.test')
    Set-Setting every_days 3
    '{ "License": { "License": "my-license" } }' | Set-Content "$Bin\PingCastle\appsettings.console.json"
    Compress-Archive "$Work\pc\*" "$Work\PingCastle.zip"
    Check 'update from a zip file' ((Invoke-Ad $Src "-Install -PingCastle `"$Work\PingCastle.zip`" -AcceptLicense -NoRun") -eq 0)
    $c = Get-Content "$Data\ad.json" -Raw | ConvertFrom-Json
    Check 'keeps the settings' ($c.every_days -eq 3 -and "$($c.domains)" -eq 'corp.test')
    Check 'keeps the PingCastle license' ((Get-Content "$Bin\PingCastle\appsettings.console.json" -Raw) -match 'my-license')
    Check 'removes' ((Invoke-Ad $installed '-Uninstall -Purge') -eq 0 -and -not (Test-Path $Bin) -and -not (Test-Path $Data) -and -not (Get-ScheduledTask vulnagent-ad -ErrorAction SilentlyContinue))
    Check 'leaves the agent' (Test-Path "$Agent\defectdojo.json")
} finally {
    Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
}
if ($script:Failed) { throw "$script:Failed checks failed" }
Write-Host 'all checks passed'
