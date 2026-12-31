"""Tests for the page CVE Data. Run: python3 -m unittest discover tests"""
import importlib.util
import json
import os
import re
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "..", "defectdojo", "server")


def load(name, *path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SERVER, *path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


page = load("vulnagent_cve", "extra_settings", "vulnagent_cve.py")
FOLDER = page.FOLDER
job = load("enrich_dojo", "enrich", "enrich-dojo.py")


class PageTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        p = mock.patch.object(page, "FOLDER", self.folder)
        p.start()
        self.addCleanup(p.stop)

    def write(self, name, text):
        with open(os.path.join(self.folder, name), "w") as f:
            f.write(text)

    def state(self, **state):
        self.write("state.json", json.dumps(state))

    def test_without_the_job(self):
        self.assertEqual(page.status(), {"phase": "off"})
        with self.assertLogs(page.logger), self.assertRaises(page.NotPossible):
            page.ask()
        self.assertEqual(os.listdir(self.folder), [])

    def test_press_wait_run_done(self):
        self.write("request", "")
        self.assertEqual(page.status()["phase"], "idle")
        page.ask()
        with open(os.path.join(self.folder, "request")) as f:
            number = f.read()
        self.assertRegex(number, job.REQUEST_RE)  # what the job accepts
        self.assertEqual(job.State(self.folder).asked(), number)
        self.assertEqual(page.status()["phase"], "waiting")
        with self.assertRaises(page.NotPossible):
            page.ask()
        self.assertEqual(page.status(time.time() + 61)["phase"], "stuck")

        state = job.State(self.folder)
        state.start(number, True)
        state.step("Downloading: EPSS")
        found = page.status()
        self.assertEqual((found["phase"], found["step"], found["daily"]), ("running", "Downloading: EPSS", False))
        with self.assertRaises(page.NotPossible):
            page.ask()

        state.finish({"result": "ok", "findings": 5, "updated": 2, "failed": 0, "priority": {"1": 1, "2": 0, "3": 3},
                      "sources": [{"name": "CISA KEV", "from": "download", "time": 1767200000, "size": 1500}, {"name": "Microsoft", "from": "off"}]})
        found = page.status()
        self.assertEqual((found["phase"], found["last"]["asked"], found["missing"]), ("idle", True, False))
        self.assertEqual([s["name"] for s in found["sources"]], ["Microsoft", "CISA KEV"])
        self.assertEqual([p[2] for p in found["priorities"]], [1, 0, 3])
        page.ask()  # and again

    def test_a_run_that_broke_off_doesnt_block_the_button(self):
        self.write("request", "")
        self.state(running={"started": 1, "seen": time.time() - page.SILENT - 1})
        found = page.status()
        self.assertEqual((found["phase"], found["broken_off"]), ("idle", True))
        page.ask()

    def test_damaged_state(self):
        self.write("request", "")
        for text in ("", "[]", "{", '{"running": 5, "last": "x"}', '{"last": {"finished": "x", "sources": [3], "priority": []}}'):
            self.write("state.json", text)
            self.assertEqual(page.status()["phase"], "idle", text)

    def test_the_same_names_on_both_sides(self):
        self.assertEqual(set(page.ABOUT), set(job.SOURCES))
        with open(os.path.join(SERVER, "docker-compose.yml")) as f:
            self.assertRegex(f.read(), r"source: /var/lib/enrich-dojo\n +target: " + re.escape(FOLDER) + "\n")
        with open(os.path.join(SERVER, "enrich", "enrich-dojo.path")) as f:
            self.assertIn("PathChanged=/var/lib/enrich-dojo/request\n", f.read())

    def test_menu(self):
        self.assertRegex(page.menu("  ", ' class="x"'), r"^  \{% url 'vulnagent_cve_data' as (\w+) %\}\{% if \1 %\}<a href=\"\{\{ \1 \}\}\" class=\"x\">CVE Data</a>\{% endif %\}\n$")


if __name__ == "__main__":
    unittest.main()
