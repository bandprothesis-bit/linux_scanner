"""Tests for windows-local/ (scan and hardening without a server) and the Windows installers.
They run on any system: only functions that need no Windows are called.
Run: python3 -m unittest discover tests   (needs pwsh, else they are skipped)"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
LOCAL = os.path.join(ROOT, "windows-local")

# loads only the functions of a script, for scripts that start working when they are loaded
FUNCTIONS = r"""
$ast = [Management.Automation.Language.Parser]::ParseFile('%s', [ref]$null, [ref]$null)
$ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) |
    ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }
"""

# a fake web: $web maps a part of the address to a text, or to a number that is the HTTP error
WEB = r"""
function Invoke-WebRequest($Uri, [switch]$UseBasicParsing, $TimeoutSec, $UserAgent) {
    $script:asked += "$Uri"
    foreach ($k in $web.Keys) { if ("$Uri" -like "*$k*") {
        if ($web[$k] -is [int]) { throw "HTTP $($web[$k])" }
        return [pscustomobject]@{ Content = $web[$k] } } }
    throw 'no connection'
}
$asked = @()
"""
KEV = json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0001", "dateAdded": "2026-12-01", "dueDate": "2026-12-22",
                                       "knownRansomwareCampaignUse": "Known"}]})


@unittest.skipUnless(shutil.which("pwsh"), "pwsh is not installed")
class PwshCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def pwsh(self, script, load):
        """Runs the script and returns what it put in $out."""
        run = os.path.join(self.dir, "run.ps1")
        result = os.path.join(self.dir, "out.json")
        with open(run, "w", encoding="utf-8") as fh:
            fh.write("\n".join([
                "$ErrorActionPreference = 'Stop'", load,
                "$DataDir = '%s'; $LogFile = Join-Path $DataDir 'test.log'; $logged = @()" % self.dir,
                "function Write-Log([string]$Message) { $script:logged += $Message }",
                script, "[IO.File]::WriteAllText('%s', (ConvertTo-Json -InputObject $out -Depth 8))" % result]))
        r = subprocess.run(["pwsh", "-NoProfile", "-File", run], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(r.returncode, 0, r.stdout.decode(errors="replace"))
        with open(result, encoding="utf-8") as fh:
            return json.load(fh)

    def scan(self, script):
        return self.pwsh(script, ". '%s'" % os.path.join(LOCAL, "vulnagent-local-scan.ps1"))

    def harden(self, script):
        return self.pwsh("$BackupDir = Join-Path $DataDir 'hardening'\n$UndoneFile = Join-Path $BackupDir 'undone-checks.json'\n"
                         "New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null\n" + script,
                         ". '%s'" % os.path.join(LOCAL, "vulnagent-local-harden.ps1"))

    def monitor(self, script):
        return self.pwsh("$LockFile = Join-Path $DataDir 'monitor.lock'; $ReportDir = $DataDir\n" + script,
                         FUNCTIONS % os.path.join(LOCAL, "vulnagent-local-monitor.ps1")
                         + "\nfunction Write-MonitorLog([string]$Message) { $script:logged += $Message }")


class Syntax(PwshCase):
    def test_all_windows_scripts_parse(self):
        out = self.pwsh(r"""
$out = @(foreach ($f in Get-ChildItem '%s/windows*/*.ps1') {
    $e = $null
    [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$e)
    foreach ($x in $e) { "$($f.Name):$($x.Extent.StartLineNumber) $($x.Message)" }
})""" % ROOT, "")
        self.assertEqual(out, [])


class Kev(PwshCase):
    def test_list_is_loaded_and_saved(self):
        out = self.scan(WEB + "$web = @{ 'cisa.gov' = '%s' }\n" % KEV
                        + "$m = Get-CisaKevCatalog; $out = @{ n = $m.Count; saved = (Test-Path (Join-Path $DataDir 'cache/cisa-kev.json')) }")
        self.assertEqual(out, {"n": 1, "saved": True})

    def test_copy_on_github_when_cisa_is_blocked(self):
        out = self.scan(WEB + "$web = @{ 'cisa.gov' = '<html>blocked</html>'; 'githubusercontent' = '%s' }\n" % KEV
                        + "$m = Get-CisaKevCatalog; $out = @{ n = $m.Count; asked = @($asked).Count }")
        self.assertEqual(out, {"n": 1, "asked": 2})

    def test_bad_answers_do_not_replace_the_saved_copy(self):
        out = self.scan(WEB + r"""
$file = Join-Path $DataDir 'cache/cisa-kev.json'
New-Item -ItemType Directory -Force (Split-Path $file) | Out-Null
[IO.File]::WriteAllText($file, '%s'); (Get-Item $file).LastWriteTime = (Get-Date).AddDays(-3)
$web = @{ 'cisa.gov' = '{"error": "blocked"}'; 'githubusercontent' = 403 }
$m = Get-CisaKevCatalog
$out = @{ n = $m.Count; kept = ([IO.File]::ReadAllText($file) -match 'CVE-2026-0001'); log = "$logged" }""" % KEV)
        self.assertEqual((out["n"], out["kept"]), (1, True))
        self.assertIn("using the copy from 3 day(s) ago", out["log"])

    def test_no_list_is_a_warning(self):
        out = self.scan(WEB + "$web = @{}; $m = Get-CisaKevCatalog; $out = @{ n = $m.Count; log = \"$logged\" }")
        self.assertEqual(out["n"], 0)
        self.assertIn("WARN CISA KEV list not available", out["log"])

    def test_exploited_finding_is_critical(self):
        out = self.scan(r"""
$f = @{ title = 'Old driver'; severity = 'Medium'; description = 'x'; tags = @('driver'); vulnerability_ids = @('CVE-2026-0001') }
$g = @{ title = 'Other'; severity = 'Low'; description = 'x'; tags = @(); vulnerability_ids = @('CVE-2026-0002') }
$n = Add-CisaKevEnrichment @($f, $g) (ConvertFrom-KevJson '%s')
$out = @{ n = $n; f = $f; g = $g }""" % KEV)
        self.assertEqual((out["n"], out["f"]["severity"], out["g"]["severity"]), (1, "Critical", "Low"))
        self.assertIn("cisa-kev", out["f"]["tags"])
        self.assertIn("ransomware", out["f"]["description"])


class Changes(PwshCase):
    def test_known_finding_that_is_now_exploited(self):
        out = self.scan(r"""
$prev = Join-Path $DataDir 'prev.json'
$old = @{ unique_id_from_tool = 'a'; title = 'A'; severity = 'Medium'; tags = @('x'); vulnerability_ids = @('CVE-2026-0001') }
Write-JsonFile $prev @{ findings = @($old, @{ unique_id_from_tool = 'gone'; title = 'G'; severity = 'Low'; tags = @() }) }
$now = @{ unique_id_from_tool = 'a'; title = 'A'; severity = 'Critical'; tags = @('x', 'cisa-kev'); vulnerability_ids = @('CVE-2026-0001') }
$new = @{ unique_id_from_tool = 'b'; title = 'B'; severity = 'High'; tags = @(); vulnerability_ids = @() }
$c = Compare-Findings $prev @($now, $new) '' $false
$out = @{ new = @($c.new | % { $_.id }); exploited = @($c.exploited | % { $_.id }); fixed = @($c.fixed | % { $_.id }) }""")
        self.assertEqual(out, {"new": ["b"], "exploited": ["a"], "fixed": ["gone"]})


class Alerts(PwshCase):
    SEND = r"""
$posts = @()
function Invoke-RestMethod($Uri, $Method, $Body, $ContentType, $Headers, $TimeoutSec, [switch]$UseBasicParsing) { $script:posts += $Body }
$WebhookUrl = '%s'
$cfg = @{ alert_min_severity = 'High'; event_log_alerts = $false; alert_on_new_only = $true; alert_webhook_format = 'discord' }
$since = @{ new = @(1..10 | %% { @{ severity = 'High'; title = 'x' * 400 } }); exploited = @(); fixed = @() }
Send-MonitoringAlert 'scan' @{ summary = @{ kev_findings = 0 } } $since $cfg @{ host = 'pc' }
$out = @{ posts = $posts; log = "$logged" }"""

    def test_the_webhook_address_is_not_logged(self):
        out = self.scan(self.SEND % "https://discord.example/api/webhooks/1/SECRET")
        self.assertEqual(len(out["posts"]), 1)
        self.assertLessEqual(len(json.loads(out["posts"][0])["content"]), 2000)
        self.assertIn("https://discord.example/...", out["log"])
        self.assertNotIn("SECRET", out["log"])

    def test_http_is_refused(self):
        out = self.scan(self.SEND % "http://siem.example/hook/SECRET")
        self.assertEqual(out["posts"], [])
        self.assertIn("must start with https://", out["log"])
        self.assertNotIn("SECRET", out["log"])

    def test_both_scripts_hide_sign_in_data(self):
        code = "$out = @('https://u:p@h.example/x', 'https://h.example?t=1', 'https://h.example', 'junk' | % { Format-WebhookUrl $_ })"
        want = ["(webhook)", "https://h.example/...", "https://h.example/...", "(webhook)"]
        self.assertEqual(self.scan(code), want)
        self.assertEqual(self.harden(code), want)


class Osv(PwshCase):
    QUERY = r"""
class Resp { [int]$StatusCode } class HttpError : Exception { $Response; HttpError($c) : base("HTTP $c") { $this.Response = [Resp]@{ StatusCode = $c } } }
function Invoke-OsvQuery { throw [HttpError]::new(%d) }
$errs = New-Object Collections.Generic.List[string]; $n = 0; $d = $false
$r = Get-OsvCached 'npm' 'pkg' '1.0' @{} ([ref]$n) ([ref]$d) $errs
$out = @{ errors = $errs.Count; failures = $n }"""

    def test_unknown_package_is_not_an_error(self):
        self.assertEqual(self.scan(self.QUERY % 404), {"errors": 0, "failures": 0})

    def test_blocked_or_throttled_is_an_error(self):
        for code in (403, 429, 500):
            self.assertEqual(self.scan(self.QUERY % code), {"errors": 1, "failures": 1}, code)


class Mcp(PwshCase):
    def test_package_of_a_server(self):
        out = self.scan(r"""$out = @(
    (Get-McpPackage 'docker' @('run', '-i', '--rm', '-e', 'TOKEN', '--cpus', '2', 'mcp/github:1.2')),
    (Get-McpPackage 'C:\node\npx.cmd' @('-y', '@scope/server@1.4.0')),
    (Get-McpPackage 'cmd' @('/c', 'npx', '-y', 'server@latest')),
    (Get-McpPackage 'uvx' @('--from', 'tool==2.0', 'tool')) | % { "$($_.runner) $($_.package) $($_.pinned)" })""")
        self.assertEqual(out, ["docker mcp/github:1.2 True", "npx @scope/server@1.4.0 True", "npx server@latest False",
                               "uvx tool==2.0 True"])

    def test_scope_of_a_file_server(self):
        out = self.scan(r"""$out = @('C:\', 'C:\Users\ann', '~', '%USERPROFILE%', 'C:\Users\ann\project', 'D:\data' |
    % { [bool](Test-McpBroadScope 'npx' @('-y', '@modelcontextprotocol/server-filesystem', $_)) })""")
        self.assertEqual(out, [True, True, True, True, False, False])


class Hardening(PwshCase):
    # a machine with two settings, A-1 and A-2, where 1 is the recommended value
    MACHINE = r"""
$settings = @{ 'A-1' = 0; 'A-2' = 0 }
$ConfigPath = Join-Path $DataDir 'config.json'
[IO.File]::WriteAllText($ConfigPath, '{ "cis_checks": false, "event_log_alerts": false }')
function Assert-Admin { } function Initialize-DataDir { } function New-Context { @{} } function Export-PreChangeSnapshot { 'snapshot' }
function Get-HostInfo { [pscustomobject]@{ host = 'pc'; os = 'Windows 11'; role = 'client'; workloads = @(); build = 26100 } }
function Get-Catalog { foreach ($i in 'A-1', 'A-2') { @{ id = $i; title = "check $i"; fix = 'safe'; area = 'Test'; sev = 'High'; app = $true } } }
function Get-AppCatalog { } function Test-Scope { $true } function Get-WorkloadGuards { [ordered]@{} } function Get-BaselineName { 'baseline' }
function Test-Check($C, $Ctx) { @{ items = @(); state = $settings[$C.id]; ok = $settings[$C.id] -eq 1 } }
function Invoke-Fix($C, $R) { $settings[$C.id] = 1; if ($C.id -eq $script:broken) { throw 'access denied' } }
function Invoke-Restore($C, $S) { $settings[$C.id] = $S }
function ConvertTo-HardeningFinding($R, $Passed) { @{ unique_id_from_tool = $R.id; title = $R.title; severity = 'High' } }
function ConvertTo-HardeningHtml { } function Save-Reports { }
function Run([string]$DoApply, [string]$DoUndo) {
    Remove-Variable Apply -Scope Script   # it only takes the values of -Apply
    New-Variable Apply $DoApply -Scope Script; $script:Undo = $DoUndo
    $code = @(Invoke-Main)[-1]
    "$code $($settings['A-1'])$($settings['A-2'])"
}
"""

    def test_undone_checks(self):
        out = self.harden(r"""
Update-UndoneChecks @('A-1', 'A-2') @()
$a = @((Get-UndoneChecks).Keys | Sort-Object)
Update-UndoneChecks @() @('A-1')
$b = @((Get-UndoneChecks).Keys)
Update-UndoneChecks @() @('A-2')
$out = @{ undone = $a; after = $b; empty = (Get-UndoneChecks).Count; backups = @(Get-ChildItem $BackupDir -Filter 'backup-*.json').Count }""")
        self.assertEqual(out, {"undone": ["A-1", "A-2"], "after": ["A-2"], "empty": 0, "backups": 0})

    def test_undo_is_remembered(self):
        out = self.harden(r"""
$restored = @(); function Invoke-Restore($C, $S) { $script:restored += "$($C.id)=$S" }
Save-Backup (Join-Path $BackupDir 'backup-1.json') @{ changes = @(@{ id = 'A-1'; state = 'old' }) }
$errs = New-Object Collections.Generic.List[string]
[void](Invoke-Undo 'last' @(@{ id = 'A-1'; title = 'x' }) $errs)
$out = @{ restored = $restored; undone = @((Get-UndoneChecks).Keys); left = @(Get-ChildItem $BackupDir -Filter 'backup-*.json').Count }""")
        self.assertEqual(out, {"restored": ["A-1=old"], "undone": ["A-1"], "left": 0})

    def test_nothing_is_applied_with_an_unreadable_config(self):
        out = self.harden(self.MACHINE + r"""
[IO.File]::WriteAllText($ConfigPath, '{ "hardening_exclude": ["A-1" }')
$out = @{ applied = (Run 'safe'); log = "$logged" }""")
        self.assertEqual(out["applied"], "3 00")
        self.assertIn("nothing applied", out["log"])

    def test_nightly_run_leaves_undone_checks_alone(self):
        out = self.harden(self.MACHINE + r"""
$out = @((Run 'auto'), (Run '' 'last'), (Run 'auto'), (Run 'safe'), (Run '' 'last'), (Run 'safe'), (Run 'auto'))""")
        self.assertEqual(out, ["0 11", "0 00", "0 00", "0 11", "0 00", "0 11", "0 11"])

    def test_undo_after_a_fix_that_stopped_halfway(self):
        out = self.harden(self.MACHINE + "$broken = 'A-2'\n$out = @((Run 'safe'), (Run '' 'last'))")
        self.assertEqual(out, ["2 11", "0 00"])


class Monitor(PwshCase):
    def test_only_one_run_at_a_time(self):
        out = self.monitor(r"""
$first = Enter-MonitorLock
$held = $LockStream
$second = Enter-MonitorLock
$held.Dispose()
$LockStream = $null
$afterCrash = Enter-MonitorLock     # the file is still there, but nobody holds it
Exit-MonitorLock
$out = @{ first = $first; second = $second; afterCrash = $afterCrash; file = (Test-Path $LockFile) }""")
        self.assertEqual(out, {"first": True, "second": False, "afterCrash": True, "file": False})

    def test_report_of_an_earlier_run_is_not_used(self):
        out = self.monitor(r"""
$f = Join-Path $DataDir 'scan.json'; [IO.File]::WriteAllText($f, '{"host": "pc"}')
$new = Read-NewReport 'scan' (Get-Date).AddMinutes(-1)
(Get-Item $f).LastWriteTime = (Get-Date).AddDays(-1)
$out = @{ new = $new.host; old = ($null -eq (Read-NewReport 'scan' (Get-Date).AddMinutes(-1))) }""")
        self.assertEqual(out, {"new": "pc", "old": True})


class Names(unittest.TestCase):
    """The application is called Veltrix now. What installed agents depend on keeps the old name."""

    def read(self, *path):
        with open(os.path.join(ROOT, *path), encoding="utf-8") as fh:
            return fh.read()

    def test_installers_that_were_given_out_accept_the_new_scripts(self):
        # they download the scripts and look for these words, or refuse them
        for folder, name, words in (
                ("windows", "vulnagent-win.ps1", "vulnagent for Windows"),
                ("windows", "vulnagent-harden.ps1", "vulnagent hardening for Windows"),
                ("windows-local", "vulnagent-local-scan.ps1", "vulnagent-local scan for Windows"),
                ("windows-local", "vulnagent-local-harden.ps1", "vulnagent-local hardening for Windows"),
                ("windows-local", "vulnagent-local-monitor.ps1", "vulnagent-local unified monitor for Windows")):
            self.assertIn(words, self.read(folder, name))
            installer = "install.ps1" if folder == "windows" else "install-local.ps1"
            self.assertIn("'%s'" % words, self.read(folder, installer))

    def test_an_update_finds_what_is_installed(self):
        package = self.read("windows", "msi", "Package.wxs")
        self.assertIn('UpgradeCode="7D1A9E0B-5C0F-4E55-9C2B-6F2C1B7A4E31"', package)
        self.assertIn('<Directory Id="INSTALLDIR" Name="vulnagent">', package)
        self.assertEqual(package.count(r'Key="SOFTWARE\vulnagent"'), 3)
        installer = self.read("windows", "install.ps1")
        for line in ("$TaskName = 'vulnagent'", "$HardenTask = 'vulnagent-hardening'", "$ActionTask = 'vulnagent-actions'",
                     "$DataDir = Join-Path $env:ProgramData 'vulnagent'", r"$RegKey = 'HKLM:\SOFTWARE\vulnagent'"):
            self.assertIn(line, installer)

    def test_findings_stay_in_the_same_engagement(self):
        # another name would make a second engagement, and leave the old findings open in the first
        agent = self.read("windows", "vulnagent-win.ps1")
        self.assertRegex(agent, r"engagement_name +\= 'vulnagent'")
        self.assertRegex(agent, r"test_title +\= 'vulnagent'")
        self.assertIn("name = 'vulnagent'; type = $SCAN_TYPE", agent)
        self.assertIn('"engagement_name": "vulnagent"', self.read("defectdojo", "vulnagent-dojo.py"))


class Installer(PwshCase):
    def test_placeholders_are_refused(self):
        """The part of install.ps1 between the TLS line and step 1."""
        with open(os.path.join(ROOT, "windows", "install.ps1"), encoding="utf-8") as fh:
            text = fh.read()
        guard = text[text.index('# "<organization name>" copied'):text.index("# 1. agent and hardening script")]
        for value, ok in (("<organization name>", False), ("Site B", True), ("", True)):
            out = self.pwsh("$Url = 'http://dojo.example:8080'; $ProductName = ''; $ProductType = '%s'\n" % value
                            + "$out = 'ok'; try { %s } catch { $out = \"$_\" }" % guard, "")
            self.assertEqual(out == "ok", ok, out)


if __name__ == "__main__":
    unittest.main()
