"""Tests for what the reports say. Run: python3 -m unittest discover tests"""
import importlib.util
import os
import unittest

FILE = os.path.join(os.path.dirname(__file__), "..", "defectdojo", "server", "extra_settings", "vulnagent_reports.py")
spec = importlib.util.spec_from_file_location("vulnagent_reports", FILE)
reports = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reports)
MACHINES = {1: {"name": "pc-1"}, 2: {"name": "pc-2"}, 3: {"name": "lnx"}}


def finding(product=1, title="t", severity="High", mitigation="", component="c", tags=(), exploited=False, ransomware=False):
    return {"product": product, "title": title, "severity": severity, "mitigation": mitigation, "component_name": component,
            "tags": set(tags), "known_exploited": exploited, "ransomware_used": ransomware}


def counts(**n):
    return {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "exploited": 0, **n}


class ReportsTest(unittest.TestCase):
    def test_rating_is_the_worst_open_vulnerability(self):
        self.assertEqual(reports.rating(counts(Critical=1, High=3)), "Critical")
        self.assertEqual(reports.rating(counts(High=1, Low=3)), "High")
        self.assertEqual(reports.rating(counts(Medium=1)), "Medium")
        self.assertEqual(reports.rating(counts()), "Low")

    def test_a_known_exploited_one_is_critical_at_any_severity(self):
        self.assertEqual(reports.rating(counts(Medium=1, exploited=1)), "Critical")

    def test_same_update_from_both_sources_is_one_step(self):
        fixes = reports.first_fixes([
            finding(1, "Update A (KB500)", mitigation="Install KB500 with Windows Update, WSUS or your patch tool.", tags=["windows", "os"]),
            finding(2, "CVE-1: Windows", mitigation="Install the update KB500 (Windows Update / WSUS / Intune).")], MACHINES)
        self.assertEqual([(f["text"], f["count"], f["solves"], f["on"]) for f in fixes],
                         [("Install the Windows update KB500.", 2, 2, "pc-1, pc-2")])

    def test_linux_packages_are_one_step_but_not_those_without_a_fix(self):
        fixes = reports.first_fixes([
            finding(3, "CVE-1: openssl", mitigation="Install OS updates (fixed in openssl 3).", component="openssl", tags=["os"]),
            finding(3, "CVE-2: curl", mitigation="Install OS updates (fixed in curl 8).", component="curl", tags=["os"]),
            finding(3, "CVE-3: foo", mitigation="No fixed version published yet. Mitigate or accept the risk.", component="foo", tags=["os"])], MACHINES)
        self.assertEqual([(f["text"], f["about"], f["solves"]) for f in fixes], [
            ("Install the pending Linux package updates.", "curl, openssl", 2),
            ("No fix is published yet for foo: limit its use or accept the risk.", "", 1)])

    def test_exploited_first_then_critical(self):
        fixes = reports.first_fixes([
            finding(mitigation="a"), finding(mitigation="b", severity="Critical"),
            finding(mitigation="c", severity="Medium", exploited=True)], MACHINES)
        self.assertEqual([(f["text"], f["which"]) for f in fixes], [("c", "1 known exploited"), ("b", "1 Critical"), ("a", "1 High")])

    def test_finding_without_a_fix_text(self):
        self.assertEqual(reports.fix_of(finding(title="Odd thing", mitigation=" \n"))[1], "Decide what to do about: Odd thing")
        self.assertEqual(reports.fix_of(finding(title="Odd thing", mitigation=None))[1], "Decide what to do about: Odd thing")

    def test_exploited_vulnerability_on_two_machines_is_one_row(self):
        rows = reports.exploited_vulnerabilities([
            finding(1, "A", "Critical", exploited=True), finding(2, "A", "Critical", exploited=True),
            finding(1, "B", "Info", exploited=True, ransomware=True), finding(1, "C")], MACHINES)
        self.assertEqual([(r["title"], r["count"]) for r in rows], [("B", 1), ("A", 2)])


if __name__ == "__main__":
    unittest.main()
