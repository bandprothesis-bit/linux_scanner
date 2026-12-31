<# Clicks through the installer like a person, against a stand-in for DefectDojo, with screenshots. Changes this machine. #>
param([Parameter(Mandatory)][string]$Msi)
. "$PSScriptRoot\common.ps1"
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
$AE = [Windows.Automation.AutomationElement]
$shots = Join-Path $Work 'screenshots'
New-Item -ItemType Directory -Force -Path $shots | Out-Null
$script:n = 0

function Find-All($Root, $Prop, $Value, $Scope = 'Descendants') {
    @($Root.FindAll([Windows.Automation.TreeScope]::$Scope, (New-Object Windows.Automation.PropertyCondition $Prop, $Value)))
}
# a window of the installer (or a message box) that holds a button with this name
function Wait-Button([string]$Button, [string]$Text = '', [int]$Seconds = 60) {
    $seen = ''
    foreach ($i in 1..($Seconds * 4)) {
        foreach ($w in $AE::RootElement.FindAll([Windows.Automation.TreeScope]::Children, [Windows.Automation.Condition]::TrueCondition)) {
            try {
                if ($w.Current.Name -notmatch '^VulnAgent') { continue }
                $b = Find-All $w $AE::NameProperty $Button | Where-Object { $_.Current.IsEnabled } | Select-Object -First 1
                $all = ($w.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) | ForEach-Object { $_.Current.Name }) -join "`n"
                $seen = "$($w.Current.Name): $all"
                if ($b -and (-not $Text -or $all -match $Text)) { return @{ window = $w; button = $b; text = $all } }
            } catch { }
        }
        Start-Sleep -Milliseconds 250
    }
    Save-Screen 'missing'
    throw "no window with the button '$Button' $Text; last seen: $seen"
}
function Save-Screen([string]$Name) {
    Start-Sleep -Milliseconds 600
    $script:n++
    $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    $img = New-Object Drawing.Bitmap $b.Width, $b.Height
    [Drawing.Graphics]::FromImage($img).CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
    $img.Save((Join-Path $shots ('{0:00}-{1}.png' -f $script:n, $Name)))
}
# BM_CLICK without waiting: a button can open a message box, which would block the call
Add-Type -Namespace T -Name Win -MemberDefinition '[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l); [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h); [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y); [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint x, uint y, uint d, IntPtr e);'
function Click($Found) { [void][T.Win]::PostMessage([IntPtr]$Found.button.Current.NativeWindowHandle, 0xF5, [IntPtr]::Zero, [IntPtr]::Zero); Start-Sleep -Milliseconds 500 }
function Set-Fields($Found, [string[]]$Values) {
    # enabled again once the message box is gone
    foreach ($i in 1..40) { if ($Found.button.Current.IsEnabled -and $Found.window.Current.IsEnabled) { break }; Start-Sleep -Milliseconds 250 }
    $all = @($Found.window.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition))
    $edits = @($all | Where-Object { $_.Current.ClassName -match 'Edit' } | Sort-Object { $_.Current.BoundingRectangle.Top })
    if ($edits.Count -ne $Values.Count) { throw "expected $($Values.Count) fields, found $($edits.Count) in: $(($all | ForEach-Object { $_.Current.ClassName }) -join ', ')" }
    [void][T.Win]::SetForegroundWindow([IntPtr]$Found.window.Current.NativeWindowHandle)
    for ($i = 0; $i -lt $edits.Count; $i++) {
        if ($null -eq $Values[$i]) { continue }
        $r = $edits[$i].Current.BoundingRectangle
        [void][T.Win]::SetCursorPos([int]($r.Left + 20), [int]($r.Top + $r.Height / 2))
        [T.Win]::mouse_event(2, 0, 0, 0, [IntPtr]::Zero); [T.Win]::mouse_event(4, 0, 0, 0, [IntPtr]::Zero); Start-Sleep -Milliseconds 300
        [Windows.Forms.SendKeys]::SendWait('^a{DEL}'); [Windows.Forms.SendKeys]::SendWait($Values[$i]); Start-Sleep -Milliseconds 200
    }
}

Start-Mock
try {
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$Msi`" /l*v `"$Work\dialog.log`"" -PassThru
    $w = Wait-Button 'Next'; Save-Screen 'welcome'; Click $w
    $w = Wait-Button 'Next' 'API'; Save-Screen 'settings'
    Click $w
    $m = Wait-Button 'OK' 'Enter the IP address'; Check 'the server is required' $true; Click $m
    Set-Fields $w '127.0.0.1', '', ''; Click $w
    $m = Wait-Button 'OK' 'Enter the group'; Check 'the group is required' $true; Click $m
    Set-Fields $w $null, 'windows servers', ''; Click $w
    $m = Wait-Button 'OK' 'API key'; Check 'the key is required' $true; Click $m

    Set-Fields $w $null, $null, 'wrongwrongwrongwrongwrong'; Click $w
    $m = Wait-Button 'No' 'fingerprint'
    Save-Screen 'certificate'
    $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$Work\defectdojo-ca.crt"
    $hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($ca.RawData)) -replace '-', ':'
    Check 'the fingerprint is the one of the CA' (($m.text -replace '\s', '').Contains($hash))
    Click (Wait-Button 'Yes' 'fingerprint')
    $m = Wait-Button 'No' 'does not accept this API key'; Save-Screen 'wrong-key'; Check 'a wrong key is found' $true; Click $m

    Set-Fields $w $null, 'No such group', $AdminKey; Click $w
    Start-Sleep -Seconds 1
    $m = Wait-Button 'No' 'administrator'; Save-Screen 'admin-key-unknown-group'
    Check 'an administrator key and an unknown group are found' ($m.text -match "can't report to the group" -and $m.text -match 'Windows 11')
    Click $m

    Set-Fields $w $null, 'windows servers', $Key; Save-Screen 'settings-filled'; Click $w
    $i = Wait-Button 'Install'; Save-Screen 'ready'; Click $i
    $f = Wait-Button 'Finish' '' 180; Save-Screen 'finished'
    Check "the last page names the group" ($f.text -match 'in the group Windows servers')
    Click $f
    Check 'msiexec ends' ($p.WaitForExit(30000))
    $c = Get-Config
    Check "installed with the settings of the dialog ($($c.url), $($c.product_type), verify_tls $($c.verify_tls))" `
        ($c.url -ceq 'https://127.0.0.1:8443' -and $c.product_type -ceq 'Windows servers' -and $c.api_token -ceq $Key -and $c.verify_tls -eq $true)
    Check 'the authority is trusted' (Test-Trusted)
    $log = [IO.File]::ReadAllText("$Work\dialog.log")
    Check 'no API key in the log' (-not $log.Contains($Key) -and -not $log.Contains($AdminKey))

    # opened again: Change, with everything filled in except the key
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$Msi`" /l*v `"$Work\dialog-change.log`"" -PassThru
    Click (Wait-Button 'Next'); $w = Wait-Button 'Change'; Save-Screen 'maintenance'; Click $w
    $w = Wait-Button 'Next' 'keep the key'; Save-Screen 'change-settings'
    Set-Fields $w $null, 'Windows 11', $null; Click $w
    Click (Wait-Button 'Change' 'change' 30)
    $f = Wait-Button 'Finish' '' 180; Save-Screen 'changed'; Click $f
    [void]$p.WaitForExit(30000)
    $c = Get-Config
    Check 'Change moves it to another group and keeps the key' ($c.product_type -ceq 'Windows 11' -and $c.api_token -ceq $Key -and $c.url -ceq 'https://127.0.0.1:8443')
} catch {
    Save-Screen 'error'
    Write-Host "::error::$($_.Exception.Message) $($_.ScriptStackTrace)"; $script:Failed++
} finally { Stop-Mock; Get-Process msiexec -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }
if ($script:Failed) { Write-Host "$script:Failed checks failed"; exit 1 }
Write-Host 'all checks passed'
