"""python3 -m unittest discover -s aisoc/tests"""
import contextlib
import importlib.util
import io
import json
import os
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dojo-aisoc.py")
spec = importlib.util.spec_from_file_location("dojo_aisoc", PATH)
sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)


def finding(fid, test=30, **extra):
    return dict({"id": fid, "test": test, "title": "Finding %d" % fid, "severity": "High", "date": "2026-12-01",
                 "description": "**Package:** x", "tags": [], "vulnerability_ids": []}, **extra)


class Fake(BaseHTTPRequestHandler):
    """DefectDojo and AiSOC in one server."""
    data, received, seen_auth, lie_about_count, redirect = {}, [], [], False, None

    def log_message(self, *a):
        pass

    def reply(self, code, body):
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        self.seen_auth.append(self.headers["Authorization"])
        if self.redirect:
            self.send_response(302)
            self.send_header("Location", self.redirect)
            self.end_headers()
            return
        url = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(url.query))
        name = url.path.strip("/").split("/")[-1]
        rows = self.data[name]
        if name == "findings":
            rows = rows.get(int(q["test__engagement__product"]))
            if rows is None:
                return self.reply(500, {})
        start = int(q["offset"])
        self.reply(200, {"count": len(rows) + (1 if name == "findings" and self.lie_about_count else 0),
                         "results": rows[start:start + int(q["limit"])]})

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])).decode())
        self.received.append(body)
        self.reply(200, {"findings_open": len(body["findings"]), "findings_new": 0, "findings_closed": 0})


class SyncTest(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        self.cfg = dict(sync.DEFAULT_CONFIG, defectdojo_url=self.url, aisoc_url=self.url)
        Fake.received, Fake.seen_auth, Fake.lie_about_count, Fake.redirect = [], [], False, None
        Fake.data = {
            "product_types": [{"id": 1, "name": "Windows servers"}],
            "products": [{"id": 10, "name": "win-01", "prod_type": 1}, {"id": 11, "name": "web app", "prod_type": 1}],
            "engagements": [{"id": 20, "name": "vulnagent", "product": 10}, {"id": 21, "name": "pentest", "product": 11},
                            {"id": 22, "name": "hardening", "product": 10}, {"id": 23, "name": "pentest", "product": 10}],
            "tests": [
                {"id": 30, "engagement": 20, "updated": "2026-12-20T04:00:00Z",
                 "description": "win-01 - Microsoft Windows Server 2012 R2 Standard 6.3.9600.22000, 3 updates missing (3 security)"},
                {"id": 31, "engagement": 21, "updated": "2026-12-20T04:00:00Z", "description": None},
                {"id": 32, "engagement": 22, "updated": "2026-12-21T04:00:00Z", "description": "win-01 - CIS: 1 of 2 checks pass"},
                {"id": 33, "engagement": 23, "updated": "2026-12-25T04:00:00Z", "description": None}],
            "findings": {10: [finding(1), finding(2, test=32), finding(3, severity="Info"), finding(4, test=33)]},
        }

    def run_sync(self, **kw):
        dojo = sync.Api("DefectDojo", self.url, "Token d", "", self.cfg)
        aisoc = sync.Api("AiSOC", self.url, "Bearer a", "", self.cfg)
        self.out = io.StringIO()
        with contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.out):
            return sync.sync(dojo, aisoc, self.cfg, **kw)

    def test_sends_only_machines_and_agent_findings(self):
        self.assertEqual(self.run_sync(), 0)
        self.assertEqual(len(Fake.received), 1)
        asset = Fake.received[0]
        self.assertEqual((asset["name"], asset["os"], asset["os_version"], asset["tags"], asset["last_scan"]),
                         ("win-01", "Microsoft Windows Server 2012 R2 Standard", "6.3.9600.22000", ["Windows servers"],
                          "2026-12-21T04:00:00Z"))
        self.assertEqual([(f["external_id"], f["metadata"]["category"]) for f in asset["findings"]],
                         [("1", "vulnagent"), ("2", "hardening")])

    def test_reads_every_page(self):
        Fake.data["findings"][10] = [finding(i) for i in range(1, 2 * sync.PAGE + 2)]
        self.run_sync()
        self.assertEqual(len(Fake.received[0]["findings"]), 2 * sync.PAGE + 1)

    def test_an_incomplete_read_is_not_sent(self):
        Fake.lie_about_count = True
        self.assertEqual(self.run_sync(), 1)
        self.assertEqual(Fake.received, [])

    def test_one_broken_machine_does_not_stop_the_others(self):
        Fake.data["products"].append({"id": 12, "name": "a-broken", "prod_type": 1})
        Fake.data["engagements"].append({"id": 24, "name": "vulnagent", "product": 12})
        Fake.data["tests"].append({"id": 34, "engagement": 24, "updated": "2026-12-20T04:00:00Z", "description": None})
        self.assertEqual(self.run_sync(), 1)
        self.assertEqual([a["name"] for a in Fake.received], ["win-01"])

    def test_a_user_that_sees_nothing_is_an_error(self):
        Fake.data["products"] = []
        with self.assertRaises(sync.SyncError):
            self.run_sync()

    def test_dry_run_sends_nothing(self):
        self.run_sync(dry_run=True)
        self.assertEqual(Fake.received, [])
        self.assertIn("win-01: Microsoft Windows Server 2012 R2 Standard, 2 findings", self.out.getvalue())

    def test_the_key_does_not_follow_a_redirect(self):
        Fake.redirect = self.url + "/elsewhere"
        with self.assertRaises(sync.SyncError):
            self.run_sync()
        self.assertEqual(len(Fake.seen_auth), 1)

    def test_plain_http_to_another_machine_is_refused(self):
        with self.assertRaises(SystemExit):
            sync.Api("AiSOC", "http://aisoc.example.com", "Bearer a", "", self.cfg)
        sync.Api("AiSOC", "http://aisoc.example.com", "Bearer a", "", dict(self.cfg, allow_http=True))


class ConvertTest(unittest.TestCase):
    def convert(self, **extra):
        return sync.convert_finding(finding(7, **extra), "vulnagent", "https://dojo")

    def test_cves_scores_and_enrichment(self):
        out = self.convert(vulnerability_ids=[{"vulnerability_id": "KB5000001"}, {"vulnerability_id": "cve-2026-0001"},
                                              {"vulnerability_id": "CVE-2026-0002"}],
                           cvssv3_score=9.8, epss_score=0.0, known_exploited=True, tags=["priority-1"])
        self.assertEqual(out["cve_id"], "CVE-2026-0001")
        self.assertEqual(out["metadata"]["cves"], ["CVE-2026-0001", "CVE-2026-0002"])
        self.assertEqual((out["cvss_score"], out["epss_score"], out["is_exploited"], out["metadata"]["priority"]), (9.8, 0.0, True, 1))
        self.assertEqual(out["metadata"]["url"], "https://dojo/finding/7")
        self.assertEqual(out["description"], "Package: x")

    def test_exploit_likely_is_not_exploited(self):
        self.assertFalse(self.convert(tags=["exploit-likely", "public-exploit"])["is_exploited"])

    def test_operating_systems(self):
        self.assertEqual(sync.parse_os("a-b - Rocky Linux 8.10 (Green Obsidian), kernel 4.18.0, 900 OS packages, 3 OS updates pending"),
                         ("Rocky Linux 8.10 (Green Obsidian)", "kernel 4.18.0"))
        self.assertEqual(sync.parse_os("h - 3 AI agents and tools, 1 MCP servers"), (None, None))
        self.assertEqual(sync.parse_os(None), (None, None))


if __name__ == "__main__":
    unittest.main()
