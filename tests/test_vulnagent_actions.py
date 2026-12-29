"""Tests for the actions on machines: the server's checks, and the Windows agent against a stand-in for
DefectDojo. Run: python3 -m unittest discover tests"""
import http.server
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
spec = importlib.util.spec_from_file_location(
    "vulnagent_actions", os.path.join(ROOT, "defectdojo", "server", "extra_settings", "vulnagent_actions.py"))
actions = importlib.util.module_from_spec(spec)
spec.loader.exec_module(actions)
with open(os.path.join(ROOT, "windows", "vulnagent-win.ps1"), encoding="utf-8") as f:
    AGENT = f.read()


class ServerTest(unittest.TestCase):
    def test_takes_only_what_an_agent_sends(self):
        for bad in (None, [], "x", {}, {"machine": ""}, {"machine": 5}):
            self.assertIsNone(actions.clean_question(bad))
            self.assertIsNone(actions.clean_result(bad))
        self.assertEqual(actions.clean_question({"machine": "pc", "version": 1, "refuses": {"restart": "no\0", "format": "x"}}),
                         ("pc", "1", {"restart": "no"}))
        self.assertEqual(actions.clean_question({"machine": "pc", "refuses": ["restart"]}), ("pc", "", {}))

    def test_an_agent_reports_only_a_result(self):
        for state in ("waiting", "cancelled", "expired", "", None, ["done"]):
            self.assertIsNone(actions.clean_result({"machine": "pc", "state": state}))
        self.assertEqual(actions.clean_result({"machine": "pc", "state": "done", "message": "a\0b" * 9000}), ("pc", "done", ("ab" * 9000)[:4000]))

    def test_the_agent_knows_the_same_actions(self):
        known = re.search(r"switch -CaseSensitive \(\$r\.name\) \{(.*?)default", AGENT, re.S)[1]
        self.assertEqual(sorted(re.findall(r"^\s*'(\w+)'\s+\{", known, re.M)), sorted(actions.ACTIONS))
        version = re.search(r"(?m)^\$VERSION = '([\d.]+)'", AGENT)[1]
        self.assertGreaterEqual([int(n) for n in version.split(".")], [int(n) for n in actions.FIRST_VERSION.split(".")])

    def test_the_tab_is_for_administrators(self):
        self.assertRegex(actions.tab(""), r"^\{% if request\.user\.is_superuser %\}")


class FakeDojo(http.server.BaseHTTPRequestHandler):
    waiting, asked, results, answer = [], [], [], 200

    def do_POST(self):
        cls = type(self)
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.endswith("/take/"):
            cls.asked.append(body)
            reply = {"action": cls.waiting.pop(0) if cls.answer == 200 and cls.waiting else None}
        else:
            cls.results.append((int(self.path.split("/")[-3]), body["state"], body["message"]))
            reply = {"ok": True}
        data = json.dumps(reply).encode()
        self.send_response(cls.answer)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


# In place of Windows: what would run is written to ran.txt. A test may replace these again.
STUBS = """
function Get-ScheduledTask { 'there' }
function Get-LastBoot { [datetime]'2026-12-29T08:00:00' }
function Get-RefusedActions($Cfg) { [ordered]@{} }
function Invoke-ActionScript([string]$Script, [string[]]$Arguments) {
    Add-Content (Join-Path $DataDir 'ran.txt') "$Script $Arguments".Trim()
    [pscustomobject]@{ state = 'done'; message = 'fine' }
}
function shutdown.exe { Add-Content (Join-Path $DataDir 'ran.txt') "shutdown $($args[0..2])"; $global:LASTEXITCODE = 0 }
"""


@unittest.skipUnless(shutil.which("pwsh"), "pwsh is not installed")
class AgentTest(unittest.TestCase):
    def setUp(self):
        self.dojo = type("Dojo", (FakeDojo,), {"waiting": [], "asked": [], "results": []})
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self.dojo)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.dir = tempfile.mkdtemp()
        os.mkdir(os.path.join(self.dir, "vulnagent"))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.dir)

    def file(self, name):
        try:
            with open(os.path.join(self.dir, "vulnagent", name), encoding="utf-8-sig") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def run_agent(self, more="", check="[int]@(Invoke-ActionCheck $cfg ([pscustomobject]@{ host = 'pc'; short = 'pc' }))[-1]"):
        script = os.path.join(self.dir, "run.ps1")
        with open(script, "w", encoding="utf-8") as f:
            f.write("$env:ProgramData = '%s'\n. '%s'\n" % (self.dir, os.path.join(ROOT, "windows", "vulnagent-win.ps1")))
            f.write("$cfg = Read-Config 'none'; $cfg.url = 'http://127.0.0.1:%d'; $cfg.api_token = 'x'\n" % self.server.server_port)
            f.write(STUBS + more + "\nexit (" + check + ")\n")
        r = subprocess.run(["pwsh", "-NoProfile", "-File", script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        return r.returncode, r.stdout.decode("utf-8", "replace")

    def wants(self, *names):
        self.dojo.waiting += [{"id": i, "name": n, "asked_by": "admin"} for i, n in enumerate(names, 1)]

    def test_does_what_waits_in_order(self):
        self.wants("scan", "updates", "hardening")
        self.assertEqual(self.run_agent()[0], 0)
        self.assertEqual(self.file("ran.txt").splitlines(), [
            "vulnagent-win.ps1 -NoPatch", "vulnagent-win.ps1 -InstallUpdates security -Only scan", "vulnagent-harden.ps1"])
        self.assertEqual(self.dojo.results, [(1, "done", "fine"), (2, "done", "fine"), (3, "done", "fine")])
        self.assertEqual(self.file("actions.json"), "")
        self.assertIn("scan, asked for by admin", self.file("vulnagent.log"))

    def test_runs_nothing_that_it_does_not_know(self):
        self.wants("format C:", "SCAN", "../x", "")
        self.run_agent()
        self.assertEqual(self.file("ran.txt"), "")
        self.assertEqual([r[1] for r in self.dojo.results], ["failed"] * 4)

    def test_restart(self):
        self.wants("restart", "scan")
        self.assertEqual(self.run_agent()[0], 0)
        self.assertEqual(self.file("ran.txt").splitlines(), ["shutdown /r /t 300"])
        self.assertEqual(self.dojo.results[-1][:2], (1, "running"))
        self.run_agent()  # still to come: it takes nothing else
        self.assertEqual((len(self.dojo.results), len(self.dojo.waiting)), (1, 1))
        self.run_agent("function Get-LastBoot { (Get-Date).AddDays(1) }")
        self.assertEqual([r[:2] for r in self.dojo.results[1:]], [(1, "done"), (2, "done")])

    def test_restart_that_did_not_happen(self):
        self.wants("restart")
        self.run_agent()
        record = json.loads(self.file("actions.json"))
        record["started"] = "2026-01-01T00:00:00"
        with open(os.path.join(self.dir, "vulnagent", "actions.json"), "w", encoding="utf-8") as f:
            json.dump(record, f)
        self.run_agent()
        self.assertEqual(self.dojo.results[-1][:2], (1, "failed"))
        self.assertIn("did not restart", self.dojo.results[-1][2])

    def test_refuses_updates_and_restart_without_a_checked_certificate(self):
        real = re.search(r"^function Get-RefusedActions.*?^\}", AGENT, re.S | re.M)[0]
        real = real.replace("$PSScriptRoot", "'%s'" % os.path.join(ROOT, "windows"))
        self.wants("updates", "restart", "scan")
        self.run_agent(real)
        self.assertEqual(self.file("ran.txt").splitlines(), ["vulnagent-win.ps1 -NoPatch"])
        self.assertEqual([r[1] for r in self.dojo.results], ["failed", "failed", "done"])
        self.assertEqual(sorted(self.dojo.asked[0]["refuses"]), ["restart", "updates"])
        for url, verify, want in (("https://d", "$true", ""), ("https://d", "$false", "updates restart"), ("http://d", "$true", "updates restart")):
            out = self.run_agent(real, f"$(Write-Host \"<$(@((Get-RefusedActions @{{ url = '{url}'; verify_tls = {verify} }}).Keys))>\"; 0)")[1]
            self.assertIn(f"<{want}>", out)

    def test_an_action_that_was_cut_off(self):
        self.wants("updates")
        self.run_agent("function Invoke-ActionScript { exit 9 }")
        self.assertEqual(self.dojo.results, [])
        self.run_agent()
        self.assertEqual(self.dojo.results[-1][:2], (1, "failed"))
        self.assertEqual(self.file("ran.txt"), "")  # not a second time

    def test_a_result_is_sent_later_when_the_server_is_away(self):
        self.wants("scan")
        self.assertEqual(self.run_agent("function Send-ActionResult { $false }")[0], 2)
        self.dojo.answer = 503
        self.assertEqual(self.run_agent()[0], 2)
        self.dojo.answer, self.dojo.results = 200, []
        self.assertEqual(self.run_agent()[0], 0)
        self.assertEqual(self.dojo.results, [(1, "done", "fine")])
        self.assertEqual(self.file("ran.txt").splitlines(), ["vulnagent-win.ps1 -NoPatch"])

    def test_the_same_problem_is_logged_once(self):
        self.dojo.answer = 404
        for _ in range(3):
            self.assertEqual(self.run_agent()[0], 2)
        self.assertEqual(self.file("vulnagent.log").count("cannot ask DefectDojo"), 1)
        self.dojo.answer = 200
        self.assertEqual(self.run_agent()[0], 0)
        self.assertEqual(self.file("actions.json"), "")

    def test_switched_off(self):
        self.wants("scan")
        self.run_agent("$cfg.remote_actions = $false")
        self.assertEqual(self.dojo.asked, [])

    def test_tells_how_it_went(self):
        cases = (
            (0, ["  searching", "3 findings: High 3", "uploaded to DefectDojo product 'pc' (test 1)"], "done"),
            (2, ["ERROR Windows Update: 0x8024402C"], "partial"), (3, ["something else"], "failed"),
            (0, ["patch: 2 installed, 0 failed, restart required", "RESTART NEEDED to finish"], "done"),
            (0, ["patch: 2 installed, 1 failed"], "partial"), (0, ["patch: 0 installed, 3 failed"], "failed"),
            (2, ["ERROR patch: 0x80240438"], "failed"))
        for code, lines, state in cases:
            quoted = ", ".join("'%s'" % line.replace("'", "''") for line in lines)
            out = self.run_agent(check=f"$(Write-Host ((ConvertTo-ActionResult {code} @({quoted})) | ConvertTo-Json -Compress); 0)")[1]
            result = json.loads(out.strip().splitlines()[-1])
            self.assertEqual(result["state"], state, lines)
            self.assertEqual(result["message"], "\n".join(line for line in lines if "searching" not in line))


if __name__ == "__main__":
    unittest.main()
