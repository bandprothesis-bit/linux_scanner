"""python3 -m unittest discover tests   (no network, no DefectDojo needed)"""
import contextlib
import gzip
import importlib.util
import io
import json
import os
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("enrich_dojo", os.path.join(HERE, "..", "defectdojo", "server", "enrich", "enrich-dojo.py"))
ed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed)

NOW = time.mktime((2026, 12, 20, 12, 0, 0, 0, 0, 0))
KEV = json.dumps({"vulnerabilities": [
    {"cveID": "CVE-2026-0001", "dateAdded": "2026-12-10", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2026-0002", "dateAdded": "2026-12-01", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "not a cve", "dateAdded": "x"}]}).encode()
EPSS = gzip.compress(b"#model_version:v1,score_date:2026-12-20\ncve,epss,percentile\n"
                     b"CVE-2026-0001,0.9,0.99\nCVE-2026-0003,0.2,0.9\nCVE-2026-0004,0.001,0.1\n")
EDB = b"id,file,codes\n1,a,CVE-2026-0004;OSVDB-1\n2,b,\n"


def msrc(*vulns):
    return json.dumps({"Vulnerability": [
        {"CVE": cve, "Threats": [{"Type": 0, "Description": {"Value": "Remote Code Execution"}},
                                 {"Type": 1, "Description": {"Value": threat}}],
         "Remediations": [{"Description": {"Value": kb}, "Supercedence": "5000001"}, {"Description": {"Value": "Click to Run"}}]}
        for cve, threat, kb in vulns]}).encode()


DEC = msrc(("CVE-2026-0005", "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected", "5048652"),
           ("CVE-2026-0006", "Publicly Disclosed:No;Exploited:No;Latest Software Release:Exploitation More Likely", "5048652"),
           ("CVE-2026-0007", "Publicly Disclosed:No;Exploited:No;Latest Software Release:Exploitation Less Likely", "5048700"),
           ("CVE-2026-0006", "Publicly Disclosed:No;Exploited:No;Latest Software Release:Exploitation More Likely", "5048701"))


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.cfg = dict(ed.DEFAULT_CONFIG, cache_dir=self.dir.name, msrc_months=1)
        self.web = {self.cfg["kev_url"]: KEV, self.cfg["epss_url"]: EPSS, self.cfg["exploitdb_url"]: EDB,
                    self.cfg["msrc_url"] + "2026-Dec": DEC}
        self.asked = []
        for name, value in (("MIN_KEV", 1), ("MIN_EPSS", 1), ("MIN_EDB", 1), ("download", self.download)):
            p = mock.patch.object(ed, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.out = io.StringIO()
        r = contextlib.redirect_stdout(self.out)
        r.__enter__()
        self.addCleanup(r.__exit__, None, None, None)

    def download(self, url, timeout, accept):
        self.assertEqual(accept, "application/json" if "msrc" in url else "*/*")
        self.asked.append(url)
        res = self.web.get(url, ed.FeedError("unreachable"))
        if isinstance(res, Exception):
            raise res
        return res

    def feeds(self, months=(), now=NOW):
        f = ed.Feeds(self.cfg, now)
        f.load(set(months))
        return f


class Rating(Base):
    def rate(self, ids, severity="High"):
        return ed.rate(ids, severity, self.feeds(), self.cfg)

    def test_kev_is_priority_1_whatever_the_severity(self):
        e = self.rate(["CVE-2026-0001"], "Low")
        self.assertEqual((e["priority"], e["kev"], e["ransomware"], e["kev_date"]), (1, True, True, "2026-12-10"))

    def test_kb_brings_its_cves_and_microsofts_exploited_flag(self):
        e = self.rate(["KB5048652"])
        self.assertEqual(e["cves"], ["CVE-2026-0005", "CVE-2026-0006"])
        self.assertEqual((e["priority"], e["exploited"], e["kev"], e["exploit_likely"]), (1, True, False, True))

    def test_kb_without_exploited_cve(self):
        self.assertEqual(self.rate(["KB5048701"])["priority"], 2)     # more likely
        self.assertEqual(self.rate(["KB5048700"])["priority"], 3)     # less likely
        self.assertEqual(self.rate(["KB5048701"], "Medium")["priority"], 3)

    def test_epss_and_public_exploit(self):
        self.assertEqual(self.rate(["CVE-2026-0003"], "Low")["priority"], 2)
        self.assertEqual(self.rate(["CVE-2026-0004"])["priority"], 2)
        self.assertEqual(self.rate(["CVE-2026-0004"], "Low")["priority"], 3)

    def test_highest_epss_and_earliest_kev_date_win(self):
        e = self.rate(["CVE-2026-0004", "CVE-2026-0002", "CVE-2026-0001"])
        self.assertEqual((e["epss"], e["epss_percentile"], e["kev_date"]), (0.9, 0.99, "2026-12-01"))

    def test_equal_epss_always_names_the_same_cve(self):
        feeds = self.feeds()
        ids = ["CVE-2026-1%03d" % i for i in range(50)]
        feeds.epss = dict.fromkeys(ids, (0.5, 0.9))
        self.assertIn("CVE-2026-1049", ed.rate(ids, "High", feeds, self.cfg)["reasons"][0])

    def test_no_cve_means_no_rating(self):
        self.assertIsNone(self.rate(["KB1234567", "GHSA-xxxx"]))
        self.assertIsNone(self.rate([]))


class Lists(Base):
    def test_unreachable_list_is_an_error_not_an_empty_list(self):
        for url in (self.cfg["epss_url"], self.cfg["exploitdb_url"], self.cfg["msrc_url"] + "2026-Dec"):
            with self.subTest(url), mock.patch.dict(self.web, {url: ed.FeedError("down")}):
                with tempfile.TemporaryDirectory() as d, self.assertRaises(ed.FeedError):
                    self.cfg["cache_dir"] = d
                    self.feeds()

    def test_kev_mirror(self):
        self.web[self.cfg["kev_url"]] = ed.FeedError("403")
        self.web[self.cfg["kev_mirror_url"]] = KEV
        self.assertIn("CVE-2026-0001", self.feeds().kev)

    def test_truncated_or_shrunken_lists_are_refused(self):
        self.web[self.cfg["epss_url"]] = EPSS[:40]
        with self.assertRaises(ed.FeedError):
            self.feeds()
        self.web[self.cfg["epss_url"]] = EPSS
        with mock.patch.object(ed, "MIN_KEV", 1000), self.assertRaises(ed.FeedError):
            self.cfg["cache_dir"] = os.path.join(self.dir.name, "other")
            self.feeds()

    def test_saved_copy_bridges_an_outage_but_not_for_ever(self):
        real = time.time()
        with mock.patch.dict(self.web, {self.cfg["msrc_url"] + ym: DEC for ym in
                                        ["%d-%s" % (y, m) for y in range(2024, 2035) for m in ed.MONTHS]}):
            self.feeds(now=real)
        self.web.clear()
        self.cfg["use_msrc"] = False
        self.assertIn("CVE-2026-0001", self.feeds(now=real + 3 * 86400).kev)
        with self.assertRaises(ed.FeedError):
            self.feeds(now=real + 8 * 86400)

    def test_this_months_msrc_list_may_not_exist_yet_but_older_ones_must(self):
        self.web[self.cfg["msrc_url"] + "2026-Dec"] = FileNotFoundError("404")
        self.assertEqual(self.feeds().kb_cves, {})
        self.web[self.cfg["msrc_url"] + "2026-Oct"] = FileNotFoundError("404")
        with self.assertRaises(ed.FeedError):
            self.feeds([(2026, 10)])

    def test_release_month_of_a_missing_kb_is_loaded(self):
        f = {"vulnerability_ids": [{"vulnerability_id": "KB5040000"}], "mitigation": "Install KB5040000. Released 2025-07-08."}
        self.assertEqual(ed.kb_months([f]), {(2025, 7)})
        self.web[self.cfg["msrc_url"] + "2025-Jul"] = msrc(("CVE-2025-1111", "Exploited:No;Exploitation Less Likely", "5040000"))
        self.assertEqual(self.feeds({(2025, 7)}).kb_cves["KB5040000"], {"CVE-2025-1111"})

    def test_gzip_bomb(self):
        with mock.patch.object(ed, "MAX_UNPACKED", 100), self.assertRaises(ValueError):
            ed.unpack(gzip.compress(b"0" * 1000))


class Changes(Base):
    def setUp(self):
        Base.setUp(self)
        self.e = ed.rate(["CVE-2026-0001"], "High", self.feeds(), self.cfg)
        self.finding = {"id": 1, "severity": "High", "tags": ["vulnagent", "os"], "impact": None, "known_exploited": False,
                        "ransomware_used": False, "kev_date": None, "epss_score": None, "epss_percentile": None}

    def test_second_run_changes_nothing(self):
        diff = ed.changes(self.finding, self.e)
        self.assertEqual(diff["tags"], ["exploited", "kev", "os", "priority-1", "ransomware", "vulnagent"])
        self.assertNotIn("severity", diff)
        self.assertEqual(ed.changes(dict(self.finding, **diff), self.e), {})

    def test_text_written_by_a_person_stays(self):
        self.assertNotIn("impact", ed.changes(dict(self.finding, impact="Checked by Ana"), self.e))

    def test_exploited_set_by_someone_else_stays_but_ours_is_cleared(self):
        calm = ed.rate(["CVE-2026-0004"], "Low", self.feeds(), self.cfg)
        theirs = dict(self.finding, known_exploited=True, kev_date="2026-01-01")
        self.assertNotIn("known_exploited", ed.changes(theirs, calm))
        self.assertNotIn("kev_date", ed.changes(theirs, calm))
        ours = dict(self.finding, **ed.changes(self.finding, self.e))
        diff = ed.changes(ours, calm)
        self.assertEqual((diff["known_exploited"], diff["kev_date"]), (False, None))
        self.assertEqual(diff["tags"], ["os", "priority-3", "public-exploit", "vulnagent"])


class Files(Base):
    def test_linux_report_and_generic_findings(self):
        src, dst = os.path.join(self.dir.name, "in.json"), os.path.join(self.dir.name, "out.json")
        with open(src, "w") as f:
            json.dump({"host": "h", "findings": [{"cves": ["CVE-2026-0001"], "severity": "LOW"},
                                                 {"vulnerability_ids": ["CVE-2026-0003"], "severity": "High"},
                                                 {"title": "no cve", "severity": "High"}]}, f)
        self.cfg["use_msrc"] = False
        self.assertEqual(ed.run_file(self.cfg, src, dst), 0)
        with open(dst) as f:
            rep = json.load(f)
        self.assertEqual([x.get("enrichment", {}).get("priority") for x in rep["findings"]], [1, 2, None])
        self.assertEqual(rep["enrichment"]["by_priority"], {"1": 1, "2": 1, "3": 0})
        self.assertEqual(os.stat(dst).st_mode & 0o777, 0o600)


class NothingWritten(Base):
    def test_no_patch_when_a_list_is_missing(self):
        calls = []

        class FakeDojo(object):
            def __init__(self, cfg):
                pass

            def findings(self):
                return [{"id": 1, "vulnerability_ids": ["CVE-2026-0001"], "severity": "High", "title": "x"}]

            def call(self, *a):
                calls.append(a)

        cfg = os.path.join(self.dir.name, "c.json")
        with open(cfg, "w") as f:
            json.dump({"cache_dir": self.dir.name, "use_msrc": False}, f)
        self.web[self.cfg["epss_url"]] = ed.FeedError("down")
        with mock.patch.object(ed, "Dojo", FakeDojo):
            self.assertEqual(ed.main(["-c", cfg]), 2)
            self.assertEqual(calls, [])
            self.web[self.cfg["epss_url"]] = EPSS
            self.assertEqual(ed.main(["-c", cfg]), 0)
            self.assertEqual(len(calls), 1)


class Service(Base):
    """What the page CVE Data asks for and shows."""

    def setUp(self):
        Base.setUp(self)
        self.state_dir = os.path.join(self.dir.name, "state")
        os.mkdir(self.state_dir)
        self.calls = []
        self.press_during_run = None
        test = self

        class FakeDojo(object):
            def __init__(self, cfg):
                pass

            def findings(self):
                if test.press_during_run:
                    test.press(test.press_during_run)
                    test.press_during_run = None
                return [{"id": 1, "vulnerability_ids": ["CVE-2026-0001"], "severity": "High", "title": "secret-host"},
                        {"id": 2, "vulnerability_ids": [], "severity": "High", "title": "x"}]

            def call(self, *a):
                test.calls.append(a)

        self.config = os.path.join(self.dir.name, "c.json")
        with open(self.config, "w") as f:
            json.dump({"cache_dir": self.dir.name, "msrc_months": 1}, f)
        for ym in ("%d-%s" % (y, m) for y in range(2025, 2036) for m in ed.MONTHS):
            self.web[self.cfg["msrc_url"] + ym] = DEC
        for p in (mock.patch.object(ed, "Dojo", FakeDojo), mock.patch.dict(os.environ, {"STATE_DIRECTORY": self.state_dir}),
                  mock.patch.object(ed.signal, "signal")):
            p.start()
            self.addCleanup(p.stop)

    def press(self, number):
        with open(os.path.join(self.state_dir, "request"), "w") as f:
            f.write(number)

    def run_job(self, *args):
        self.asked = []
        code = ed.main(["-c", self.config] + list(args))
        with open(os.path.join(self.state_dir, "state.json")) as f:
            return code, json.load(f)

    def test_the_daily_run_uses_lists_of_today_and_the_button_downloads_all_four(self):
        self.assertEqual(self.run_job()[0], 0)
        self.assertEqual(len(self.asked), 4)
        code, state = self.run_job()
        self.assertEqual((code, self.asked), (0, []))
        self.assertEqual({s["from"] for s in state["last"]["sources"]}, {"saved"})
        self.press("0123456789abcdef")
        code, state = self.run_job()
        self.assertEqual((code, len(self.asked)), (0, 4))
        self.assertEqual([(s["name"], s["from"]) for s in state["last"]["sources"]], [(n, "download") for n in ed.SOURCES])
        self.assertTrue(state["last"]["asked"] and state["last"]["fresh"])
        self.assertEqual(state["answered"], "0123456789abcdef")
        self.assertNotIn("running", state)
        # the same request isn't answered twice
        self.run_job()
        self.assertEqual(self.asked, [])

    def test_fresh_on_the_command_line(self):
        self.run_job()
        self.run_job("--fresh")
        self.assertEqual(len(self.asked), 4)

    def test_pressed_while_the_daily_run_works(self):
        self.run_job()
        self.press_during_run = "00000000000000aa"
        state = self.run_job()[1]
        self.assertEqual((len(self.asked), state["answered"]), (4, "00000000000000aa"))

    def test_one_source_down_all_are_asked_and_nothing_is_changed(self):
        self.web[self.cfg["epss_url"]] = ed.FeedError("HTTP 503 from epss")
        self.press("0123456789abcdef")
        code, state = self.run_job()
        self.assertEqual((code, self.calls), (2, []))
        self.assertEqual([s["from"] for s in state["last"]["sources"]], ["download", "nowhere", "download", "download"])
        self.assertEqual(state["last"]["result"], "failed")
        self.assertIn("HTTP 503 from epss", state["last"]["problem"])

    def test_a_saved_copy_is_named_as_such(self):
        self.run_job()
        self.web[self.cfg["exploitdb_url"]] = ed.FeedError("HTTP 503 from gitlab")
        self.press("0123456789abcdef")
        code, state = self.run_job()
        self.assertEqual((code, state["last"]["sources"][2]["from"]), (0, "old copy"))
        self.assertIn("503", state["last"]["sources"][2]["problem"])

    def test_state_is_readable_and_names_no_finding(self):
        self.run_job()
        path = os.path.join(self.state_dir, "state.json")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
        with open(path) as f:
            text = f.read()
        self.assertNotIn("secret-host", text)
        self.assertEqual(json.loads(text)["last"]["priority"], {"1": 1, "2": 0, "3": 0})

    def test_a_strange_request_is_no_request(self):
        for text in ("", "../../etc/passwd", "0123456789ABCDEF", "x" * 5000):
            self.press(text)
            self.assertIsNone(ed.State(self.state_dir).asked())

    def test_stopped_by_systemd(self):
        with mock.patch.object(ed.Feeds, "load", side_effect=ed.Stopped()):
            code, state = self.run_job()
        self.assertEqual((code, state["last"]["problem"]), (143, "the job was stopped"))
        self.assertNotIn("running", state)

    def test_by_hand_without_systemd_nothing_is_written(self):
        with mock.patch.dict(os.environ, {"STATE_DIRECTORY": ""}):
            self.assertEqual(ed.main(["-c", self.config]), 0)
        self.assertEqual(os.listdir(self.state_dir), [])


if __name__ == "__main__":
    unittest.main()
