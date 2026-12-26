"""Tests for the additions to DefectDojo's pages. Run: python3 -m unittest discover tests"""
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
        templates = [{"DIRS": [d], "OPTIONS": {
            "loaders": [("django.template.loaders.cached.Loader", inner)], "context_processors": ["other"]}}]
        log = io.StringIO()
        with contextlib.redirect_stderr(log):
            runpy.run_path(MENU, init_globals={"TEMPLATES": templates})
        return inner, templates[0]["OPTIONS"]["context_processors"], log.getvalue()


class MenuTest(unittest.TestCase):
    def test_adds_link_after_risk_accepted(self):
        loaders, processors, log = load("before\n" + ACCEPTED + "after\n")
        self.assertEqual(loaders[0][0], "django.template.loaders.locmem.Loader")
        self.assertEqual(loaders[0][1]["base.html"], "before\n" + ACCEPTED +
            """    <a href="{% url 'open_findings' %}?tags=ai-agent" class="x y">AI-Agents</a>\n""" + "after\n")
        self.assertIn("vulnagent_machines", loaders[0][1]["dojo/dashboard.html"])
        self.assertEqual(loaders[1:], ["filesystem", "app_directories"])
        self.assertEqual(processors, ["other", "dojo.settings.vulnagent_menu.machines"])
        self.assertEqual(log, "")

    def test_leaves_an_unknown_menu_alone(self):
        loaders, _, log = load("another menu\n")
        self.assertEqual(list(loaders[0][1]), ["dojo/dashboard.html"])
        self.assertIn("no place for AI-Agents", log)

    def test_changes_nothing_without_the_page(self):
        loaders, processors, log = load(None)
        self.assertEqual((loaders, processors), (["filesystem", "app_directories"], ["other"]))
        self.assertIn("nothing added", log)

    def test_count_failure_hides_the_tile(self):
        module = runpy.run_path(MENU)  # as Django imports it: no TEMPLATES, and here no DefectDojo
        with contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertIsNone(module["machines"](None)["vulnagent_machines"]())
        self.assertIn("can't count", log.getvalue())


if __name__ == "__main__":
    unittest.main()
