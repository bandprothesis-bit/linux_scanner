"""Tests for "Apply safe hardening" (vulnagent-harden.ps1 -Apply quick) and its undo, with a stand-in for the
registry and the audit policy. Run: python3 -m unittest discover tests"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SCRIPT = os.path.join(ROOT, "windows", "vulnagent-harden.ps1")
spec = importlib.util.spec_from_file_location(
    "vulnagent_actions", os.path.join(ROOT, "defectdojo", "server", "extra_settings", "vulnagent_actions.py"))
actions = importlib.util.module_from_spec(spec)
spec.loader.exec_module(actions)

# In place of Windows: the registry and the audit policy live in state.json
STUBS = r"""
function Assert-Admin { }
function Initialize-DataDir { foreach ($d in (Join-Path $DataDir 'reports'), $BackupDir) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }
function Get-HostInfo { [pscustomobject]@{ host = 'pc'; short = 'pc'; os = 'Windows Server 2025'; version = '10.0'; ubr = '1'; release = '24H2'
    build = 26100; server = $true; dc = $false; domain = $true; role = 'domain member server'; iis = $null; sql = @() } }
function New-Context { @{ defender = $true; mpMode = 'Normal'; mp = [pscustomobject]@{} } }
$StubFile = Join-Path $DataDir 'state.json'
function Get-State { if (Test-Path $StubFile) { Get-Content $StubFile -Raw | ConvertFrom-Json -AsHashtable } else { @{} } }
function Save-State($S) { $S | ConvertTo-Json | Set-Content $StubFile }
function Get-RegValue([string]$Path, [string]$Name) {
    $s = Get-State; $k = "$Path|$Name"
    if ($s.ContainsKey($k)) { @{ exists = $true; value = $s[$k]; kind = 'DWord' } } else { @{ exists = $false; value = $null; kind = $null } } }
function Set-RegValue([string]$Path, [string]$Name, $Value, [string]$Type) { $s = Get-State; $s["$Path|$Name"] = $Value; Save-State $s }
function Remove-RegValue([string]$Path, [string]$Name) { $s = Get-State; $s.Remove("$Path|$Name"); Save-State $s }
function Get-AuditPolicy { $m = @{}; $s = Get-State
    foreach ($c in Get-Catalog (Get-HostInfo)) { if ($c.kind -eq 'audit') { $m[$c.guid] = 0 } }
    foreach ($k in $s.Keys) { if ($k -like 'audit|*') { $m[$k.Substring(6)] = [int]$s[$k] } }; $m }
function Set-AuditValue([string]$Guid, [int]$Value) { $s = Get-State; $s["audit|$Guid"] = $Value; Save-State $s }
function Get-SecPolicy { @{ 'System Access' = @{}; 'Privilege Rights' = @{} } }
function Send-ToDefectDojo { Write-Log "uploaded to DefectDojo product 'pc' (test 1)" }
"""


@unittest.skipUnless(shutil.which("pwsh"), "pwsh is not installed")
class QuickHardeningTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        os.mkdir(os.path.join(self.dir, "vulnagent"))

    def tearDown(self):
        shutil.rmtree(self.dir)

    def run_script(self, body):
        path = os.path.join(self.dir, "run.ps1")
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"$env:ProgramData = '{self.dir}'\n. '{SCRIPT}'\n{STUBS}\n{body}\n")
        r = subprocess.run(["pwsh", "-NoProfile", "-File", path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        return r.stdout.decode("utf-8", "replace")

    def state(self, new=None):
        path = os.path.join(self.dir, "vulnagent", "state.json")
        if new is not None:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(new, f)
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def report(self):
        with open(os.path.join(self.dir, "vulnagent", "reports", "hardening-changes.json"), encoding="utf-8") as f:
            return json.load(f)

    # the custom checks (event logs, firewall log, SMB 1.0) need Windows: windows/msi/tests runs them
    ONLY = "$Exclude = 'AUD-43', 'FW-04'\n"

    def apply(self, more=""):
        return self.run_script(self.ONLY + more + "$Apply = 'quick'; exit [int]@(Invoke-Main)[-1]")

    def undo(self, which="quick"):
        return self.run_script(f"$Undo = '{which}'; exit [int]@(Invoke-Main)[-1]")

    def test_the_page_names_every_setting(self):
        out = self.run_script("""$h = Get-HostInfo; $all = @(Get-Catalog $h); $h.dc = $true; $all += @(Get-Catalog $h)
            $QuickChecks | ForEach-Object { $id = $_; $c = @($all | Where-Object { $_.id -eq $id })[0]; "quick $id $($c.fix) $($c.kind) $($c.area)" }""")
        rows = [line.split(" ", 4)[1:] for line in out.splitlines() if line.startswith("quick ")]
        shown = []
        for ids, _ in actions.SAFE_SETTINGS:
            for part in ids.split(", "):
                m = re.fullmatch(r"AUD-(\d\d) to AUD-(\d\d)", part)
                shown += [f"AUD-{n:02}" for n in range(int(m[1]), int(m[2]) + 1)] if m else [part]
        self.assertEqual(sorted(shown), sorted(r[0] for r in rows))
        for name, fix, kind, area in rows:
            self.assertEqual(fix, "safe", name)
            self.assertIn(kind, ("reg", "audit", "custom"), name)  # no user rights or password rules
            self.assertNotIn(area, ("Accounts", "User rights", "Remote access", "Defender", "TLS"), name)

    def test_apply_and_undo(self):
        lsa = r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
        wdigest = r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential"
        logon, before = "audit|{0cce9215-69ae-11d9-bed3-505054503030}", {
            wdigest: 1, f"{lsa}|LmCompatibilityLevel": 1, "audit|{0cce9215-69ae-11d9-bed3-505054503030}": 1,
            r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LocalAccountTokenFilterPolicy": 1}
        self.state(before)
        out = self.apply()
        self.assertRegex(out, r"(?m)^\d\d settings changed: AUD-01, .*SYS-08")
        after = self.state()
        self.assertEqual((after[wdigest], after[logon]), (0, 3))
        for key in before:  # what can cut somebody off stays as it was
            if key not in (wdigest, logon):
                self.assertEqual(after[key], before[key])
        doc = self.report()
        self.assertEqual((doc["kind"], doc["level"], doc["host"]), ("apply", "quick", "pc"))
        self.assertGreater(doc["passed_after"], doc["passed_before"])
        rows = {r["id"]: r for r in doc["settings"]}
        self.assertEqual({r["result"] for r in rows.values()}, {"changed"})
        self.assertEqual(rows["LSA-01"]["values"], [{"before": "1", "after": "0", "setting":
                         r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential"}])
        self.assertEqual(rows["AUD-08"]["values"], [{"setting": "Advanced audit policy: Logon", "before": "Success", "after": "Success and Failure"}])
        self.assertEqual([(v["before"], v["after"]) for v in rows["SYS-01"]["values"]], [("not set", "255"), ("not set", "1"), ("not set", "1")])
        # every setting of the list is in the report, and every value that is different now
        listed = [r["id"] for part in ("settings", "already", "skipped") for r in doc[part]]
        self.assertEqual(len(listed), len(set(listed)))
        self.assertIn("LSA-02", [r["id"] for r in doc["already"]])
        self.assertEqual({r["id"]: r["reason"] for r in doc["skipped"]}["FW-04"], "Left out with -Only or -Exclude.")
        self.assertEqual(sum(len(r["values"]) for r in rows.values()), len([k for k in after if after[k] != before.get(k)]))

        self.assertIn("0 settings changed: they were all set already", self.apply())
        self.assertEqual(self.report()["settings"], [])
        self.state({**self.state(), wdigest: 1})  # somebody changes one back, and it is applied again
        self.assertRegex(self.apply(), r"(?m)^1 settings changed: LSA-01")
        self.assertRegex(self.undo(), r"(?m)^\d\d settings put back: AUD-01")
        self.assertEqual({k: v for k, v in self.state().items() if not (k.startswith("audit|") and v == 0)}, before)
        doc = self.report()
        self.assertEqual(doc["kind"], "undo")
        undone = {r["id"]: r for r in doc["settings"]}
        self.assertEqual(sorted(undone), sorted(rows))
        self.assertEqual({r["result"] for r in undone.values()}, {"restored"})
        for name, row in rows.items():
            self.assertEqual([(v["setting"], v["after"], v["before"]) for v in row["values"]],
                             [(v["setting"], v["before"], v["after"]) for v in undone[name]["values"]])
        self.assertIn("ERROR there is nothing to undo", self.undo())

    def test_a_policy_that_wins_is_reported(self):
        self.state({})
        out = self.apply("$real = ${function:Set-RegValue}; function Set-RegValue($Path, $Name, $Value, $Type) { if ($Name -ne 'NoLMHash' -and $Name -ne 'NoAutorun') { & $real $Path $Name $Value $Type } }\n")
        self.assertIn("1 settings did not take the value: SYS-01", out)
        row = next(r for r in self.report()["settings"] if r["id"] == "SYS-01")
        self.assertEqual((row["result"], len(row["values"])), ("reset", 2))
        self.assertIn("Group Policy", row["note"])

    def test_what_fails_is_reported_and_can_be_undone_later(self):
        self.state({})
        fail = "$real = ${function:Set-AuditValue}; function Set-AuditValue($Guid, $Value) { if ($Guid -like '{0cce9215*') { throw 'no access' }; & $real $Guid $Value }\n"
        self.assertIn("ERROR AUD-08: no access", self.apply(fail))
        rows = {r["id"]: r for r in self.report()["settings"]}
        self.assertEqual((rows["AUD-08"]["result"], rows["AUD-08"]["note"], rows["AUD-08"]["values"]), ("failed", "no access", []))
        self.assertEqual(rows["AUD-07"]["result"], "changed")
        self.assertIn("ERROR undo AUD-08: no access", self.run_script(fail + "$Undo = 'quick'; exit [int]@(Invoke-Main)[-1]"))
        out = self.undo()  # only what is left
        self.assertIn("undo: 1 changes", out)
        self.assertIn("0 settings put back: they had their old values already", out)
        self.assertEqual([(r["id"], r["result"]) for r in self.report()["settings"]], [("AUD-08", "same")])
        self.assertIn("ERROR there is nothing to undo", self.undo())

    def test_undo_leaves_what_somebody_did_by_hand(self):
        self.state({})
        self.run_script("$Apply = 'safe'; $Only = 'NET-01'; [void](Invoke-Main)")
        self.assertIn("ERROR there is nothing to undo", self.undo())
        self.assertEqual(len(self.state()), 1)

    def test_accepted_deviations_stay(self):
        self.state({})
        with open(os.path.join(self.dir, "vulnagent", "defectdojo.json"), "w", encoding="utf-8") as f:
            json.dump({"hardening_exclude": ["SYS-01"]}, f)
        out = self.apply()
        self.assertIn("SYS-01", [r["id"] for r in self.report()["skipped"]])
        self.assertNotIn("SYS-01,", re.search(r"(?m)^\d+ settings changed: .*", out)[0] + ",")

    def test_no_more_events_where_a_full_log_stops_windows(self):
        self.state({r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|CrashOnAuditFail": 1})
        out = self.apply()
        self.assertIn("Left out: more security events", out)
        changed = re.search(r"(?m)^\d+ settings changed: .*", out)[0]
        self.assertNotIn("AUD-", changed)
        self.assertIn("NET-05", changed)
        self.assertIn("CrashOnAuditFail", next(r["reason"] for r in self.report()["skipped"] if r["id"] == "AUD-08"))


if __name__ == "__main__":
    unittest.main()
