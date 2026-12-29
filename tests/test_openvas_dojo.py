"""python3 -m unittest discover tests   (no network, no OpenVAS, no DefectDojo needed)"""
import contextlib
import datetime
import importlib.util
import io
import json
import os
import socket
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("openvas_dojo", os.path.join(HERE, "..", "defectdojo", "openvas", "openvas-dojo.py"))
od = importlib.util.module_from_spec(spec)
spec.loader.exec_module(od)

NET = {"name": "HQ", "ranges": ["192.168.7.0/24"], "exclude": [], "group": "Network devices", "authorized_by": "Jane Doe"}


def result(ip, name, score, oid="1.2.3", hostname="", port="80/tcp", severity_name="High"):
    return ("<result id='x'><name>%s</name><host>%s<asset asset_id='a'/><hostname>%s</hostname></host><port>%s</port>"
            "<nvt oid='%s'><name>%s</name><tags>summary=S</tags></nvt><threat>%s</threat><severity>%s</severity></result>"
            % (name, ip, hostname, port, oid, name, severity_name, score))


def host(ip, end="2026-12-29T11:00:00Z", **details):
    return "<host><ip>%s</ip><start>2026-12-29T10:00:00Z</start><end>%s</end>%s</host>" % (ip, end, "".join(
        "<detail><name>%s</name><value>%s</value></detail>" % i for i in details.items()))


def report(*parts):
    results = "".join(p for p in parts if p.startswith("<result"))
    return ET.fromstring("<report id='r'><report><results>%s</results>%s</report></report>" % (
        results, "".join(p for p in parts if p.startswith("<host"))))


class Networks(unittest.TestCase):
    def refused(self, text, **change):
        with self.assertRaises(od.Problem) as e:
            od.check_network({**NET, **change})
        self.assertIn(text, str(e.exception))

    def test_ranges(self):
        for text, first, last in (("192.168.7.0/24", "192.168.7.0", "192.168.7.255"), ("10.0.0.5", "10.0.0.5", "10.0.0.5"),
                                  ("10.0.0.5-10.0.1.2", "10.0.0.5", "10.0.1.2"), ("10.0.0.5-20", "10.0.0.5", "10.0.0.20")):
            a, b = od.parse_range(text)
            self.assertEqual((str(a), str(b)), (first, last))
        for text in ("", "example.com", "10.0.0.9-10.0.0.1", "10.0.0.0/33", "10.0.0.1-fc00::1", "10.0.0.1;id"):
            with self.assertRaises(od.Problem):
                od.parse_range(text)

    def test_needs_an_authorization(self):
        od.check_network(NET)
        self.refused("authorized", authorized_by=" ")
        self.refused("group", group="")
        self.refused("no ranges", ranges=[])

    def test_authorization_ends(self):
        today = datetime.date.today()
        od.check_network({**NET, "until": today.isoformat()})
        self.refused("ended", until=(today - datetime.timedelta(days=1)).isoformat())
        self.refused("must be a date", until="soon")

    def test_public_and_impossible_addresses(self):
        self.refused("public", ranges=["203.0.113.0/28"])
        od.check_network({**NET, "ranges": ["203.0.113.0/28"], "public": True})
        self.refused("public", ranges=["192.168.255.0-192.169.0.5"])  # leaves the private range
        for r in ("0.0.0.0/0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "::/0"):
            self.refused("can't be scanned", ranges=[r], public=True)

    def test_size(self):
        self.refused("too many", ranges=["10.0.0.0/16"])
        self.refused("too many", ranges=["10.0.0.0/21", "10.1.0.0/21", "10.2.0.0/21"][:2])


class Ports(unittest.TestCase):
    def test_print_ports_are_left_out(self):
        self.assertEqual(od.subtract([(1, 80), (9000, 9200)], od.port_ranges("9100-9107")), [(1, 80), (9000, 9099), (9108, 9200)])
        self.assertEqual(od.subtract([(9101, 9103), (9107, 9110)], [(9100, 9107)]), [(9108, 9110)])
        self.assertEqual(od.subtract([(1, 10)], []), [(1, 10)])


class Report(unittest.TestCase):
    def test_one_report_for_each_device(self):
        r = report(result("192.168.7.9", "Old TLS", 4.3), result("192.168.7.10", "Backdoor", 9.8, hostname="sw1.example"),
                   result("192.168.7.10", "Log entry", 0.0), host("192.168.7.10", hostname="sw1.example", best_os_txt="Switch OS"),
                   host("192.168.7.9"), host("192.168.7.11"))
        devices, unfinished = od.split_report(r, NET)
        self.assertEqual([(ip, n) for ip, _, n, _ in devices], [("192.168.7.9", 1), ("192.168.7.10", 1), ("192.168.7.11", 0)])
        self.assertEqual(unfinished, 0)
        xml = ET.fromstring(devices[1][3])
        found = xml.findall("report/results/result")
        self.assertEqual([f.findtext("name") for f in found], ["Backdoor"])
        self.assertEqual(found[0].findtext("threat"), "Critical")
        self.assertIsNone(found[0].find("host/hostname"))
        self.assertIn("Name: sw1.example", devices[1][1])
        self.assertIn("System: Switch OS", devices[1][1])
        self.assertIsNotNone(ET.fromstring(devices[2][3]).find("report/results"))  # empty, so that DefectDojo closes the old ones

    def test_unfinished_devices_and_strangers_are_left_alone(self):
        r = report(result("192.168.7.9", "x", 5), host("192.168.7.9", end=""), host("10.9.9.9"), host("192.168.7.1"))
        devices, unfinished = od.split_report(r, NET)
        self.assertEqual([d[0] for d in devices], ["192.168.7.1"])
        self.assertEqual(unfinished, 1)

    def test_texts_of_a_device_are_harmless(self):
        text = od.describe(ET.fromstring(host("192.168.7.1", best_os_txt="&lt;img src=x&gt; [a](http://x)`\n\n# b")), NET)
        for c in "<>[]`#":
            self.assertNotIn(c, text)

    def test_severity(self):
        self.assertEqual([od.threat(s) for s in (10, 9, 8.9, 7, 6.9, 4, 3.9, 0.1)],
                         ["Critical", "Critical", "High", "High", "Medium", "Medium", "Low", "Low"])


class FakeGvmd(threading.Thread):
    """Answers GMP on a socket, in small pieces like a real one."""

    def __init__(self, path, answers):
        super().__init__(daemon=True)
        self.answers, self.asked = answers, []
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(path)
        self.server.listen(5)

    def run(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            data = b""
            with contextlib.suppress(OSError):
                while chunk := conn.recv(65536):
                    data += chunk
                    try:
                        request = ET.fromstring(data)
                    except ET.ParseError:
                        continue
                    data = b""
                    self.asked.append(request)
                    answer = self.answers.get(request.tag, "<%s_response status='200' status_text='OK'/>" % request.tag)
                    if callable(answer):
                        answer = answer(request)
                    for i in range(0, len(answer), 50):
                        conn.sendall(answer[i:i + 50].encode())


class Run(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = d.name
        self.config = os.path.join(self.dir, "config.json")
        with open(self.config, "w") as f:
            json.dump({"defectdojo": {"url": "https://dojo.example", "api_token": "t"}, "state_dir": self.dir, "poll_seconds": 0,
                       "openvas": {"socket": os.path.join(self.dir, "s"), "password": "p<&>"}}, f)
        self.uploads, self.groups, self.status = [], ["Network devices"], (201, {"test_id": 5, "product_id": 2})

        def request(dojo, method, path, body=None, ctype=""):
            if path.startswith("product_types/"):
                return 200, {"results": [{"name": g} for g in self.groups]}
            if path == "reimport-scan/":
                self.uploads.append(body.decode())
                return self.status(body.decode()) if callable(self.status) else self.status
            return 200, {}
        p = mock.patch.object(od.Dojo, "request", request)
        p.start()
        self.addCleanup(p.stop)

    def openvas(self, **answers):
        done = report(result("192.168.7.9", "Old TLS", 4.3), host("192.168.7.9"))
        g = FakeGvmd(os.path.join(self.dir, "s"), {
            "get_feeds": "<r status='200'><feed><type>NVT</type><version>202612290000</version></feed></r>",
            "get_configs": lambda r: "<r status='200'><config id='c'><name>Full</name><nvt_count>90000</nvt_count></config></r>",
            "create_config": "<r status='201' id='co'/>",
            "get_preferences": "<r status='200'><preferences>%s</preferences></r>" % "".join(
                "<preference><nvt oid='x'/><id>%d</id><name>%s</name><type>%s</type></preference>" % i for i in (
                    (13, "Exclude printers from scan", "checkbox"), (20, "External out-of-band server", "entry"))),
            "get_port_lists": "<r status='200'><port_list id='p'><name>x</name><port_ranges><port_range><start>1</start><end>10000</end>"
                              "<type>tcp</type></port_range></port_ranges></port_list></r>",
            "create_port_list": "<r status='201' id='pl'/>", "create_target": "<r status='201' id='ta'/>", "create_task": "<r status='201' id='tk'/>",
            "start_task": "<r status='202'><report_id>rep</report_id></r>",
            "get_tasks": lambda r: "<r status='200'><task id='tk'><status>Done</status><progress>100</progress></task></r>" if r.get("task_id") else "<r status='200'/>",
            "get_reports": "<r status='200'>%s</r>" % ET.tostring(done, encoding="unicode"), **answers})
        g.start()
        self.addCleanup(g.server.close)
        return g

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = od.main(["-c", self.config, *args])
        return code, out.getvalue()

    def add(self, *more):
        return self.cli("add", "--name", "HQ", "--range", "192.168.7.0/24", "--group", "Network devices", "--authorized-by", "Jane Doe", *more)

    def test_nothing_is_scanned_without_a_network(self):
        g = self.openvas()
        code, out = self.cli("scan")
        self.assertEqual((code, g.asked), (0, []))
        self.assertIn("nothing was scanned", out)

    def test_an_expired_authorization_written_by_hand_is_not_scanned(self):
        g = self.openvas()
        with open(os.path.join(self.dir, "networks.json"), "w") as f:
            json.dump([{**NET, "until": "2020-01-01"}], f)
        code, out = self.cli("scan")
        self.assertEqual((code, g.asked), (1, []))
        self.assertIn("authorization ended", out)

    def test_scan_and_upload(self):
        g = self.openvas()
        self.assertEqual(self.add("--exclude", "192.168.7.1, 192.168.7.2")[0], 0)
        self.assertEqual(g.asked, [])  # entering a network scans nothing
        code, out = self.cli("scan", "hq")
        self.assertEqual(code, 0, out)
        target = next(r for r in g.asked if r.tag == "create_target")
        self.assertEqual((target.findtext("hosts"), target.findtext("exclude_hosts")), ("192.168.7.0/24", "192.168.7.1,192.168.7.2"))
        ports = next(r for r in g.asked if r.tag == "create_port_list").findtext("port_range")
        self.assertTrue(ports.startswith("T:1-9099,9108-10000,U:"), ports)
        changed = {r.findtext("preference/name"): r.findtext("preference/value") for r in g.asked if r.tag == "modify_config"}
        self.assertEqual(changed, {
            "1.3.6.1.4.1.25623.1.0.12288:13:checkbox:Exclude printers from scan": "bm8=",
            "1.3.6.1.4.1.25623.1.0.12288:20:entry:External out-of-band server": "ZGlzYWJsZWQuaW52YWxpZA=="})
        self.assertEqual({"delete_task", "delete_target"} - {r.tag for r in g.asked}, set())
        self.assertEqual(len(self.uploads), 1)
        for text in ("192.168.7.9 (HQ)", "Network devices", "OpenVAS Parser v2", "vulnagent,openvas"):
            self.assertIn(text, self.uploads[0])
        self.assertIn("1 devices", self.cli("list")[1])
        self.assertEqual(self.cli("upload", "HQ")[0], 0)
        self.assertIn('name="test"\r\n\r\n5', self.uploads[1])  # into the same test: the asset may have a new name
        self.assertNotIn("product_name", self.uploads[1])

    def test_no_scan_when_a_setting_is_gone(self):
        g = self.openvas(get_preferences="<r status='200'/>")
        self.add()
        code, out = self.cli("scan")
        self.assertEqual(code, 1)
        self.assertIn("needs an update", out)
        self.assertNotIn("start_task", [r.tag for r in g.asked])

    def test_a_deleted_test_is_created_again(self):
        self.openvas()
        self.add()
        self.cli("scan")
        self.status = lambda body: (400, '["Test \\"5\\" does not exist"]') if 'name="test"\r\n' in body else (201, {"test_id": 8})
        self.assertEqual(self.cli("upload", "HQ")[0], 0)
        self.assertIn("product_name", self.uploads[-1])

    def test_a_missing_group_is_found_before_the_scan(self):
        g = self.openvas()
        self.add()
        self.groups = []
        code, out = self.cli("scan")
        self.assertEqual((code, g.asked), (1, []))
        self.assertIn('--organization "Network devices"', out)

    def test_a_scan_that_fails_is_stopped_in_openvas(self):
        running = "<r status='200'><task id='tk'><name>vulnagent scan HQ 1</name><status>Running</status></task></r>"
        g = self.openvas(get_tasks=lambda r: "<r status='500' status_text='broken'/>" if r.get("task_id") else running)
        self.add()
        code, out = self.cli("scan")
        self.assertEqual(code, 1)
        after = [r.tag for r in g.asked][[r.tag for r in g.asked].index("start_task"):]
        self.assertIn("stop_task", after)
        self.assertIn("delete_task", after)
        self.assertEqual(self.uploads, [])

    def test_an_interrupted_scan_is_a_failure(self):
        ended = lambda r: "<r status='200'><task id='tk'><status>Interrupted</status><progress>0</progress></task></r>" if r.get("task_id") else "<r status='200'/>"
        self.openvas(get_tasks=ended)
        self.add()
        code, out = self.cli("scan")
        self.assertEqual(code, 1)
        self.assertIn("ended the scan early", out)
        self.assertEqual(len(self.uploads), 1)  # what was finished still counts
        self.assertIn("failed", self.cli("list")[1])

    def test_no_answer_is_a_failure_and_keeps_the_last_results(self):
        g = self.openvas()
        self.add()
        self.assertEqual(self.cli("scan")[0], 0)
        g.answers["get_reports"] = "<r status='200'><report><report><results/></report></report></r>"
        code, out = self.cli("scan")
        self.assertEqual(code, 1)
        self.assertIn("Nothing answered", out)
        self.assertEqual(self.cli("upload", "HQ")[0], 0)
        self.assertEqual(len(self.uploads), 2)

    def test_a_scan_that_takes_too_long_is_stopped_once(self):
        states = iter(["Running", "Stop Requested", "Stop Requested", "Stopped"])
        g = self.openvas(get_tasks=lambda r: "<r status='200'><task id='tk'><status>%s</status><progress>5</progress></task></r>" % next(states)
                         if r.get("task_id") else "<r status='200'/>")
        self.add()
        with open(self.config) as f:
            c = json.load(f)
        with open(self.config, "w") as f:
            json.dump({**c, "max_hours": 0}, f)
        code, out = self.cli("scan")
        self.assertEqual(code, 1, out)
        self.assertIn("max_hours", out)
        self.assertEqual([r.tag for r in g.asked].count("stop_task"), 1)
        self.assertEqual(len(self.uploads), 1)

    def test_only_one_scan_at_a_time(self):
        self.openvas()
        self.add()
        with od.only_one({"state_dir": self.dir}):
            code, out = self.cli("scan")
        self.assertEqual(code, 1)
        self.assertIn("running already", out)

    def test_secrets_are_private(self):
        self.add()
        self.assertEqual(os.stat(os.path.join(self.dir, "networks.json")).st_mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
