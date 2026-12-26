"""Tests for the AI-Agents menu entry. Run: python3 -m unittest discover tests"""
import contextlib
import io
import os
import runpy
import tempfile
import unittest

MENU = os.path.join(os.path.dirname(__file__), "..", "defectdojo", "server", "extra_settings", "vulnagent_menu.py")
ACCEPTED = """    <a href="{% url 'accepted_findings' %}" class="x y">{% trans "Risk Accepted Findings" %}</a>\n"""


def load(page):
    """Run the file as DefectDojo's settings do; return the loaders and what it logged."""
    with tempfile.TemporaryDirectory() as d:
        if page is not None:
            with open(os.path.join(d, "base.html"), "w", encoding="utf-8") as f:
                f.write(page)
        inner = ["filesystem", "app_directories"]
        templates = [{"DIRS": [d], "OPTIONS": {"loaders": [("django.template.loaders.cached.Loader", inner)]}}]
        log = io.StringIO()
        with contextlib.redirect_stderr(log):
            runpy.run_path(MENU, init_globals={"TEMPLATES": templates})
        return inner, log.getvalue()


class MenuTest(unittest.TestCase):
    def test_adds_link_after_risk_accepted(self):
        loaders, log = load("before\n" + ACCEPTED + "after\n")
        self.assertEqual(loaders[0], ("django.template.loaders.locmem.Loader", {"base.html":
            "before\n" + ACCEPTED +
            """    <a href="{% url 'open_findings' %}?tags=ai-agent" class="x y">AI-Agents</a>\n""" + "after\n"}))
        self.assertEqual(loaders[1:], ["filesystem", "app_directories"])
        self.assertEqual(log, "")

    def test_leaves_an_unknown_menu_alone(self):
        for page in ("another menu\n", None):
            loaders, log = load(page)
            self.assertEqual(loaders, ["filesystem", "app_directories"])
            self.assertIn("vulnagent_menu:", log)


if __name__ == "__main__":
    unittest.main()
