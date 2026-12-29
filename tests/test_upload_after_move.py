"""Tests for uploads after a machine was moved to another organization in DefectDojo.
Run: python3 -m unittest discover tests   (the Windows scripts need pwsh, else they are skipped)"""
import contextlib
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))


class FakeDojo(http.server.BaseHTTPRequestHandler):
    """The checks DefectDojo 3.5 makes on a reimport, for one existing asset."""
    organization, test_id, allowed, requests = "Windows servers", 7, True, []
    superuser = False

    def do_GET(self):
        self.reply(200, {"user": {"username": "someone", "is_superuser": self.superuser, "is_staff": False}})

    def do_POST(self):
        cls = type(self)
        body = self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8")
        f = dict(re.findall(r'form-data; name="(\w+)"\r\n\r\n(.*?)\r\n--', body, re.S))
        cls.requests.append(f)
        if f.get("product_type_name", cls.organization) != cls.organization:
            return self.reply(400, ["The fetched product has a conflict with the supplied product type name: "
                                    "supplied product type name - " + f["product_type_name"]])
        if "test" in f and f["test"] != str(cls.test_id):
            return self.reply(400, ["The provided identifiers are inconsistent"])
        if not cls.allowed:
            return self.reply(403, {"detail": "You do not have permission to perform this action."})
        self.reply(201, {"test": cls.test_id, "test_id": cls.test_id})

    def reply(self, code, obj):
        data = json.dumps(obj, indent=1).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class Cases:
    """upload() returns (worked, what the agent logged)."""

    def setUp(self):
        self.dojo = type("Dojo", (FakeDojo,), {"requests": []})
        self.server = http.server.HTTPServer(("127.0.0.1", 0), self.dojo)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.dir)

    def test_follows_its_asset(self):
        self.assertTrue(self.upload()[0])
        self.dojo.organization = "Site B"
        ok, log = self.upload()
        self.assertTrue(ok, log)
        self.assertIn("uploaded to it in its new organization", log)
        last = self.dojo.requests[-1]
        self.assertEqual((last["test"], last["product_name"]), ("7", "pc"))
        self.assertNotIn("product_type_name", last)
        self.assertEqual(len(self.dojo.requests), 3)

    def test_same_name_in_another_organization_is_not_touched(self):
        self.dojo.organization = "Customer B"
        ok, log = self.upload()
        self.assertFalse(ok)
        self.assertEqual(len(self.dojo.requests), 1)
        line = next(x for x in log.splitlines() if "HTTP 400" in x)
        self.assertIn("conflict with the supplied product type name", line)
        self.assertIn("product_name", line)

    def test_another_machines_test_is_refused(self):
        self.upload()
        self.dojo.organization, self.dojo.test_id = "Customer B", 8
        ok, log = self.upload()
        self.assertFalse(ok)
        self.assertEqual(len(self.dojo.requests), 3)
        self.assertIn("inconsistent", log)

    def test_new_organization_without_rights(self):
        self.upload()
        self.dojo.organization, self.dojo.allowed = "Site B", False
        ok, log = self.upload()
        self.assertFalse(ok)
        self.assertIn("HTTP 403 (asset 'pc' was moved", log)
        self.assertIn("setup.sh --organization", log)


class LinuxTest(Cases, unittest.TestCase):
    def upload(self):
        spec = importlib.util.spec_from_file_location("vulnagent_dojo", os.path.join(ROOT, "defectdojo", "vulnagent-dojo.py"))
        agent = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(agent)
        conf = os.path.join(self.dir, "config.json")
        with open(conf, "w", encoding="utf-8") as f:
            json.dump({"state_dir": self.dir}, f)
        cfg = dict(agent.DEFAULT_CONFIG, url=self.url, api_token="x", agent_config=conf, product_type="Windows servers")
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                agent.upload(cfg, {"host": "pc"}, {"version": "1", "findings": []})
        except SystemExit as e:
            return False, out.getvalue() + str(e)
        return True, out.getvalue()


@unittest.skipUnless(shutil.which("pwsh"), "pwsh is not installed")
class WindowsScanTest(Cases, unittest.TestCase):
    script, args = "vulnagent-win.ps1", "'vulnagent' 'vulnagent' 'vulnagent'"

    def upload(self):
        os.makedirs(os.path.join(self.dir, "vulnagent"), exist_ok=True)
        run = os.path.join(self.dir, "run.ps1")
        with open(run, "w", encoding="utf-8") as f:
            f.write("$env:ProgramData = '%s'\n. '%s'\n" % (self.dir, os.path.join(ROOT, "windows", self.script)))
            f.write("$cfg = Read-Config 'none'; $cfg.url = '%s'; $cfg.api_token = 'x'\n" % self.url)
            f.write("try { Send-ToDefectDojo $cfg ([pscustomobject]@{ host = 'pc'; short = 'pc' }) @{ findings = @() } $false %s }\n"
                    "catch { Write-Log \"ERROR $($_.Exception.Message)\"; exit 3 }\n" % self.args)
        r = subprocess.run(["pwsh", "-NoProfile", "-File", run], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return r.returncode == 0, r.stdout.decode("utf-8", "replace")


    def test_warns_about_an_administrators_key(self):
        def check():
            r = subprocess.run(["pwsh", "-NoProfile", "-File", os.path.join(ROOT, "windows", self.script), "-CheckKey",
                                "-Url", self.url, "-Token", "x"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               env=dict(os.environ, ProgramData=self.dir))
            return r.returncode, r.stdout.decode("utf-8", "replace")
        self.assertEqual(check(), (0, ""))
        self.dojo.superuser = True
        code, log = check()
        self.assertEqual(code, 2, log)
        self.assertIn("belongs to the administrator 'someone'", log)
        self.server.shutdown()
        self.server.server_close()
        self.assertEqual(check()[0], 3)


class WindowsHardeningTest(WindowsScanTest):
    script, args = "vulnagent-harden.ps1", ""
    test_warns_about_an_administrators_key = None  # only vulnagent-win.ps1 does this


if __name__ == "__main__":
    unittest.main()
