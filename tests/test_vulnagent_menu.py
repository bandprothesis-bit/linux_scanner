"""Tests for the changes to DefectDojo's pages. Run: python3 -m unittest discover tests"""
import contextlib
import datetime
import importlib.util
import io
import os
import re
import runpy
import sys
import tempfile
import types
import unittest
from types import SimpleNamespace as NS
from unittest import mock

MENU = os.path.join(os.path.dirname(__file__), "..", "defectdojo", "server", "extra_settings", "vulnagent_menu.py")
REPORTS_FILE = os.path.join(os.path.dirname(MENU), "vulnagent_reports.py")
ACTIONS_FILE = os.path.join(os.path.dirname(MENU), "vulnagent_actions.py")
MAIL_FILE = os.path.join(os.path.dirname(MENU), "vulnagent_mail.py")
SYSTEM = """    <a href="{% url 'system_settings' %}" class="s">{% trans "System Settings" %}</a>\n"""
ACCEPTED = """    <a href="{% url 'accepted_findings' %}" class="x y">{% trans "Risk Accepted Findings" %}</a>\n"""
ACTIVE = """    <a href="{% url 'active_engagements' %}" class="x">{% trans "Active Engagements" %}</a>\n"""
OTHERS = """    <a href="{% url 'all_engagements' %}" class="x">{% trans "All" %}</a>\n    <a href="{% url 'dev_env' %}">Env</a>\n"""
MENU_ENDPOINTS = """  <div x-data="{ open: false }">
    <a href="{% url 'endpoint' %}" @click.prevent="open = !open"
       class="x">
      <span>{% trans "Endpoints" %}</span>
    </a>
    <div x-show="open">
      <a href="{% url 'endpoint' %}">All</a>
      <a href="{% url 'vulnerable_endpoints' %}">Vulnerable</a>
      {% if request.user.is_superuser %}
        <a href="{% url 'endpoint_migrate' %}">Migrate</a>
      {% endif %}
    </div>
  </div>
"""
TEMPLATES = """    <a href="{% url 'templates' %}" class="x">{% trans "Finding Templates" %}</a>\n"""
UNUSED = """    <a href="{% url 'note_type' %}" class="x">{% trans "Note Types" %}</a>
    <a href="{% url 'cicd_infrastructure' %}" class="x">{% trans "CI/CD Infrastructure" %}</a>\n"""
ADD_ASSET = """    <a href="{% url 'new_product' %}" class="x">{{ labels.ASSET_CREATE_LABEL }}</a>\n"""
MENU_REPORTS = """    <a href="{% url 'report_builder' %}" @click.prevent="open = !open"
       class="x"><span>{% trans "Reports" %}</span></a>
      <a href="{% url 'report_builder' %}" class="block z">{% trans "Report Builder" %}</a>
"""
MENU_METRICS = """  <div x-data="{ open: false }">
    <a href="{% url 'metrics' %}?date=5&view=dashboard" @click.prevent="open = !open"
       class="x">
      <span>{% trans "Metrics" %}</span>
    </a>
    <div x-show="open">
      <a href="{% url 'metrics' %}?date=5&view=dashboard">Dashboard</a>
      <a href="{% url 'simple_metrics' %}">Simple</a>
    </div>
  </div>
"""
ENDPOINTS_LINK = """  <a href="{% url 'vulnerable_endpoints' %}" class="flex items-center gap-3 px-4 py-2 transition-colors" style="padding-inline-end: 0">
      <i class="fa-solid fa-sitemap w-5 text-center flex-shrink-0"></i>
      <span class="truncate">{% trans "Vulnerable Endpoints" %}</span>
  </a>
"""
LOGO = """  <p>\n    <a href="/"><img src="symbol.svg"/></a>\n  </p>\n"""
TITLE = """<title>
    {% if x %}{{ last.title }} |{% endif %}
    DefectDojo
</title>
<link rel="icon" type="image/svg+xml" href="{% static "dojo/img/favicon.svg" %}"/>
<link rel="alternate icon" type="image/png" href="{% static "dojo/img/favicon.png" %}"/>
<img src="{% static "dojo/img/logo.svg" %}" alt="DefectDojo">
"""
TITLE_AFTER = TITLE.replace("    DefectDojo\n", "    VulnAgent\n").replace('.svg" %}"', '.svg" %}?v=vulnagent"').replace('.png" %}"', '.png" %}?v=vulnagent"')
LOGIN = """<img src="{% static "dojo/img/logo.svg" %}" alt="{% trans 'DefectDojo' %}">\n"""
COVER = """<img src="{% static "dojo/img/logo.png" %}" alt="{% trans 'DefectDojo Logo' %}" width="240"/>\n"""
FOOTER = "{% block footer %}\n<footer>\n" + LOGO + "%s</footer>\n{% endblock %}\n<p>below</p>\n"
TEXT = """  <p class="mt-2">{% dojo_version %}</p>\n  <p>\n    Licensed under <a href="x">BSD</a>.\n  </p>\n"""


STATUS = {  # how each page of DefectDojo 3.5.200 shows it
    "engagement.html": "<td>{{ e.status }}</td>{% if e.status != 'Completed' %}",
    "engagements_all.html": "<td> {{ e.status }} </td>",
    "view_eng.html": "{% if eng.status == \"Blocked\" %}{{ eng.status }}",
    "simple_search.html": "{{ engagement.status }}{{ test.engagement.status }}{{ finding.status }}",
    "engagement_pdf_report.html": "{{ engagement.status }}",
}


FINDING_GROUPS = """{% block content %}\n    {% include "dojo/finding_groups_list_snippet.html" %}\n{% endblock %}\n"""
ENDPOINTS = "<h3>{{ name }}</h3>\n            {% if locations %}\n<table>{% endif %}\n{% if locations %}x{% endif %}\n"


# as DefectDojo 3.5.200 has them, shortened: another button beside the bulk delete, and the menu of a finding
BULK_DELETE = """{% if x|has_object_permission:"delete" %}
    <button type="button"
            title="{% trans 'Delete Findings' %}">
        <a class="white-color delete-bulk" href="#">x</a>
    </button>
{% endif %}
"""
MERGE = """    <button type="button">\n        <a class="white-color merge" href="#">x</a>\n    </button>\n"""
ENTRY = """{% if finding|has_object_permission:"delete" %}<form action="{% url 'delete_finding' finding.id %}"></form>{% endif %}\n"""
GROUP_ENTRY = """{% if group|has_object_permission:"delete" %}<a>x</a>{% endif %}\n"""
FINDING_PAGES = {"findings_list_snippet.html": MERGE + BULK_DELETE + ENTRY, "view_test.html": GROUP_ENTRY + MERGE + BULK_DELETE + ENTRY,
                 "view_finding.html": ENTRY}


def detail(name):
    return """  <tr>\n    <td><strong>{%% trans "%s" %%}</strong></td>\n    <td>\n      {{ x }}\n    </td>\n  </tr>\n""" % name


ASSET_ROW = """  {% for field in personal_notifications_form.visible_fields %}\n  <tr>\n    <td>{{ field.label }}</td>\n  </tr>\n  {% endfor %}\n"""
ASSET = "".join(map(detail, ("Platform", "Lifecycle", "Origin", "User Records", "Revenue", "JIRA"))) + ASSET_ROW
DIVIDER = """    <li role="separator" class="divider"></li>\n"""


def setting(*names):
    """Entries of the Settings menu on an asset's pages, with the line above them."""
    return DIVIDER + "".join("""    <li role="presentation">
      <a href="{%% url '%s' product_tab.product.id %%}">
        <i></i>
      </a>
    </li>\n""" % name for name in names)


SETTINGS = (setting("add_api_scan_configuration", "view_api_scan_configurations") + setting("new_tool_product", "all_tool_product")
            + setting("add_engagement_presets", "engagement_presets"))


def load(page, status=STATUS, endpoints=ENDPOINTS, finding_groups=FINDING_GROUPS, findings=FINDING_PAGES, asset=ASSET):
    """Run the file as DefectDojo's settings do; return the loaders and what it logged."""
    with tempfile.TemporaryDirectory() as d:
        if page is not None:
            with open(os.path.join(d, "base.html"), "w", encoding="utf-8") as f:
                f.write(page)
        os.mkdir(os.path.join(d, "dojo"))
        os.mkdir(os.path.join(d, "dojo", "url"))
        for name, text in {**status, **findings, "url/list.html": endpoints, "finding_groups_list.html": finding_groups,
                           "view_product_details.html": asset,
                           "login.html": LOGIN, "report_cover_page.html": COVER}.items():
            with open(os.path.join(d, "dojo", name), "w", encoding="utf-8") as f:
                f.write(text)
        inner = ["filesystem", "app_directories"]
        templates = [{"DIRS": [d], "OPTIONS": {
            "loaders": [("django.template.loaders.cached.Loader", inner)], "context_processors": ["other"]}}]
        log = io.StringIO()
        with contextlib.redirect_stderr(log):
            runpy.run_path(MENU, init_globals={"TEMPLATES": templates})
        return inner, templates[0]["OPTIONS"]["context_processors"], log.getvalue()


def with_reports():
    """The place where DefectDojo has a copy of vulnagent_reports.py, and a stand-in for Django's urls."""
    spec = importlib.util.spec_from_file_location("vulnagent_reports", REPORTS_FILE)
    reports = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reports)
    settings = types.ModuleType("dojo.settings")
    settings.vulnagent_reports = reports
    urls = types.ModuleType("django.urls")
    urls.re_path = lambda pattern, view, name: (pattern, name)
    return mock.patch.dict(sys.modules, {"dojo": types.ModuleType("dojo"), "dojo.settings": settings,
                                         "django": types.ModuleType("django"), "django.urls": urls})


TABS = """        <li role="presentation"{% if product_tab.tab == 'overview' %} class="active"{% endif %}>
            <a href="{% url 'view_product' product_tab.product.id %}">Overview</a>
        </li>
        <li role="presentation"{% if product_tab.tab == 'components' %} class="active"{% endif %}>
        </li>
"""


def load_with_actions(base):
    """Run the file with vulnagent_actions.py in place; return base.html, the addresses and what it logged."""
    spec = importlib.util.spec_from_file_location("vulnagent_actions", ACTIONS_FILE)
    actions = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(actions)
    actions.urls = lambda prefix: [prefix + "actions"]  # the real one needs Django
    settings = types.ModuleType("dojo.settings")
    settings.vulnagent_actions = actions
    with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(io.StringIO()) as log, mock.patch.dict(
            sys.modules, {"dojo": types.ModuleType("dojo"), "dojo.settings": settings}):
        with open(os.path.join(d, "base.html"), "w", encoding="utf-8") as f:
            f.write(base)
        loaders = ["filesystem"]
        scope = runpy.run_path(MENU, init_globals={"URL_PREFIX": "dojo/", "TEMPLATES": [
            {"DIRS": [d], "OPTIONS": {"loaders": [("django.template.loaders.cached.Loader", loaders)], "context_processors": []}}]})
    return loaders[0][1].get("base.html", ""), scope["EXTRA_URL_PATTERNS"], log.getvalue()


def load_with_mail(backend="django.core.mail.backends.smtp.EmailBackend"):
    """Run the file with vulnagent_mail.py in place; return base.html, the scope and what it logged."""
    spec = importlib.util.spec_from_file_location("vulnagent_mail", MAIL_FILE)
    mail = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mail)
    mail.urls = lambda prefix: [prefix + "smtp"]  # the real one needs Django
    settings = types.ModuleType("dojo.settings")
    settings.vulnagent_mail = mail
    with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(io.StringIO()) as log, mock.patch.dict(
            sys.modules, {"dojo": types.ModuleType("dojo"), "dojo.settings": settings}):
        with open(os.path.join(d, "base.html"), "w", encoding="utf-8") as f:
            f.write(SYSTEM + "after\n")
        loaders = ["filesystem"]
        scope = runpy.run_path(MENU, init_globals={"EMAIL_BACKEND": backend, "URL_PREFIX": "dojo/", "TEMPLATES": [
            {"DIRS": [d], "OPTIONS": {"loaders": [("django.template.loaders.cached.Loader", loaders)], "context_processors": []}}]})
    return loaders[0][1].get("base.html", ""), scope, log.getvalue()


class MenuTest(unittest.TestCase):
    def test_adds_the_tab_actions_after_overview(self):
        page, urls, log = load_with_actions(TABS)
        self.assertEqual(re.findall(r">(Overview|Actions)<|'(components)'", page), [("Overview", ""), ("Actions", ""), ("", "components")])
        self.assertEqual(page.count("{% if request.user.is_superuser %}"), 1)
        self.assertEqual(urls, ["dojo/actions"])
        self.assertNotIn("ctions", log)
        self.assertIn("no place for the tab Actions", load_with_actions("another version")[2])

    def test_adds_the_smtp_settings_below_system_settings(self):
        page, scope, log = load_with_mail()
        self.assertTrue(page.startswith(SYSTEM + "    {% url 'vulnagent_smtp_settings' as"))
        self.assertIn(' class="s">SMTP Settings</a>', page)
        self.assertEqual(scope["EMAIL_BACKEND"], "dojo.settings.vulnagent_mail.connection")
        self.assertEqual(scope["EXTRA_URL_PATTERNS"], ["dojo/smtp"])
        self.assertNotIn("SMTP", log)

    def test_leaves_another_way_to_send_email_alone(self):
        page, scope, log = load_with_mail("my.Backend")
        self.assertNotIn("SMTP", page)
        self.assertEqual(scope["EMAIL_BACKEND"], "my.Backend")
        self.assertIn("no SMTP settings added", log)

    def test_adds_the_reports_above_report_builder(self):
        with with_reports():
            loaders, _, log = load(MENU_REPORTS)
        page = loaders[0][1]["base.html"]
        self.assertNotIn("Reports menu", log)
        self.assertEqual(re.findall(r'class="([^"]*)">([^<]*)</a>', page), [
            ("block z", "Executive Report"), ("block z", "Group Report"), ("block z", "High-Risk Machines"),
            ("block z", '{% trans "Report Builder" %}')])
        # without the pages no entry, and no error on every page of DefectDojo
        self.assertEqual(page.count("as vulnagent_report %}{% if vulnagent_report %}<a "), 3)
        self.assertIn("vulnagent/report.html", loaders[0][1])

    def test_registers_the_reports_next_to_other_pages(self):
        scope = {"TEMPLATES": [], "EXTRA_URL_PATTERNS": ["mine"], "URL_PREFIX": "dojo/"}
        with with_reports(), contextlib.redirect_stderr(io.StringIO()):
            scope = runpy.run_path(MENU, init_globals=scope)
        self.assertEqual(scope["EXTRA_URL_PATTERNS"], [
            "mine", ("^dojo/reports/vulnagent/executive$", "vulnagent_executive_report"),
            ("^dojo/reports/vulnagent/group$", "vulnagent_group_report"),
            ("^dojo/reports/vulnagent/high-risk$", "vulnagent_high_risk_report")])

    def test_leaves_the_reports_menu_alone_without_the_file(self):
        loaders, _, log = load(MENU_REPORTS)
        self.assertNotIn("base.html", loaders[0][1])
        self.assertIn("no reports added", log)

    def test_adds_link_after_risk_accepted(self):
        with with_reports():
            loaders, processors, log = load(TITLE + SETTINGS + UNUSED + ADD_ASSET + MENU_REPORTS + "before\n" + ACTIVE + OTHERS + "</div>\n" + ACCEPTED + TEMPLATES + "after\n" + MENU_ENDPOINTS + MENU_METRICS + FOOTER.replace("%s", TEXT))
        self.assertEqual(loaders[0][0], "django.template.loaders.locmem.Loader")
        self.assertEqual(re.sub(r".* as vulnagent_report .*\n", "", loaders[0][1]["base.html"]), TITLE_AFTER + MENU_REPORTS + "before\n" + ACTIVE + "</div>\n" + ACCEPTED +
            """    <a href="{% url 'open_findings' %}?tags=ai-agent" class="x y">AI-Agents</a>\n""" + "after\n" + ENDPOINTS_LINK + FOOTER.replace("%s", ""))
        self.assertIn("vulnagent_machines", loaders[0][1]["dojo/dashboard.html"])
        self.assertEqual(loaders[1:], ["filesystem", "app_directories"])
        self.assertEqual(processors, ["other", "dojo.settings.vulnagent_menu.machines",
                                      "dojo.settings.vulnagent_menu.critical_machines",
                                      "dojo.settings.vulnagent_menu.group_findings"])
        self.assertEqual(re.sub(r".*no (SMTP settings|actions|Ask VulnAgent|Server Certificate|CVE Data) added.*\n", "", log), "")  # they have tests of their own

    def test_replaces_the_endpoints_menu_with_one_link(self):
        other = MENU_ENDPOINTS.replace("endpoint", "finding")  # the menus next to it stay
        page = load(other + MENU_ENDPOINTS + other)[0][0][1]["base.html"]
        self.assertTrue(page.startswith(other) and page.endswith(other))
        link = page[len(other):-len(other)]
        self.assertEqual(re.findall(r"url '(\w+)'", link), ["vulnerable_endpoints"])
        self.assertIn("Vulnerable Endpoints", link)
        self.assertNotIn("<div", link)

    def test_hides_finding_templates_and_the_metrics_menu(self):
        other = MENU_METRICS.replace("metrics", "users")  # the menus next to it stay
        tab = """<a href="{% url 'view_product_metrics' 1 %}">Metrics</a>\n"""  # and so does the asset's tab
        condition = "{% if x %}\n" + TEMPLATES + "{% endif %}\n"
        page = load(ACCEPTED + condition + other + MENU_METRICS + other + tab)[0][0][1]["base.html"]
        self.assertNotIn("Finding Templates", page)
        self.assertTrue(page.endswith("{% if x %}\n{% endif %}\n" + other + other + tab))

    def test_hides_entries_of_the_configuration_menu(self):
        entry = """{%% if "x"|y:request %%}\n    <a href="{%% url '%s' %%}" class="x">{%% trans "%s" %%}</a>\n{%% endif %%}\n"""
        regulations = entry % ("regulations", "Regulations")  # an entry that stays
        tab = """<a href="{% url 'all_tool_product' 1 %}">View Tools</a>\n"""
        hidden = [("note_type", "Note Types"), ("tool_config", "Tool Configuration"), ("tool_type", "Tool Type"),
                  ("cicd_infrastructure", "CI/CD Infrastructure")]
        page = load(SYSTEM + "".join(entry % h for h in hidden) + regulations + tab + ACCEPTED)[0][0][1]["base.html"]
        for name, text in hidden:
            self.assertNotIn(f"'{name}'", page)
            self.assertNotIn(text, page)
        self.assertIn(SYSTEM, page)
        self.assertIn(regulations + tab, page)

    def test_hides_entries_of_an_assets_settings(self):
        fields, history = setting("add_meta_data", "edit_meta_data"), setting("action_history")
        page = load(fields + SETTINGS + history + ACCEPTED)[0][0][1]["base.html"]
        self.assertTrue(page.startswith(fields + history + ACCEPTED))
        # DefectDojo 3.6 has no tools; the presets go anyway
        page, _, log = load(fields + setting("add_engagement_presets", "engagement_presets") + history + ACCEPTED)
        self.assertTrue(page[0][1]["base.html"].startswith(fields + history + ACCEPTED))
        self.assertNotIn("Presets", log)

    def test_hides_details_and_notifications_of_an_asset(self):
        page = load("")[0][0][1]["dojo/view_product_details.html"]
        self.assertTrue(page.startswith(detail("Platform") + detail("JIRA")))
        # the rows stay in the form, or saving it would clear them
        row = page[len(detail("Platform") + detail("JIRA")):]
        self.assertEqual(re.sub(r"<tr\{% if .*? style=.*?\{% endif %\}>", "<tr>", row), ASSET_ROW)
        self.assertIn('field.name == "sla_breach" or field.name == "sla_breach_combined"', row)

    def test_leaves_an_unknown_asset_page_alone(self):
        loaders, _, log = load("", asset="other")
        self.assertNotIn("dojo/view_product_details.html", loaders[0][1])
        self.assertIn("can't hide every unused detail", log)

    def test_hides_add_asset(self):
        assets = """<a href="{% url 'product' %}">All</a>\n{% if request.user|can_add_product %}\n"""
        groups = """{% endif %}\n<a href="{% url 'add_product_type' %}">{{ labels.ORG_CREATE_LABEL }}</a>\n"""
        page = load(ACCEPTED + assets + ADD_ASSET + groups)[0][0][1]["base.html"]
        self.assertTrue(page.endswith(assets + groups))

    def test_changes_the_name_and_icon_in_the_browser_tab(self):
        loaders, _, log = load(TITLE)
        self.assertEqual(loaders[0][1]["base.html"], TITLE_AFTER)
        self.assertEqual(TITLE_AFTER.count("VulnAgent"), 1)
        self.assertEqual(TITLE_AFTER.count("?v=vulnagent"), 3)
        self.assertNotIn("tab icon", log)

    def test_gives_the_logo_a_new_address_on_every_page_that_has_it(self):
        pages = load("")[0][0][1]
        self.assertEqual(pages["dojo/login.html"], LOGIN.replace(' %}" alt', ' %}?v=vulnagent" alt'))
        self.assertEqual(pages["dojo/report_cover_page.html"], COVER.replace(' %}" alt', ' %}?v=vulnagent" alt'))

    def test_changes_only_a_name_inside_the_title(self):
        loaders, _, log = load("<title>other</title>\n<p>DefectDojo</p>\n")
        self.assertNotIn("base.html", loaders[0][1])
        self.assertIn("no name found in the title", log)
        self.assertIn("no tab icon found", log)

    def test_leaves_the_weekly_activity_off_the_dashboard(self):
        page = load("")[0][0][1]["dojo/dashboard.html"]
        self.assertIn("{% block punchcard %}{% endblock %}", page)
        self.assertIn("{% with punchcard=None %}{{ block.super }}{% endwith %}", page)  # nor its script

    def test_leaves_an_unknown_menu_alone(self):
        loaders, _, log = load("another menu\n")
        self.assertNotIn("base.html", loaders[0][1])
        self.assertIn("no place for AI-Agents", log)
        self.assertIn("no other entries found", log)
        self.assertIn("no Endpoints menu found", log)
        self.assertIn("no Finding Templates found", log)
        self.assertIn("no Metrics menu found", log)
        self.assertIn("no Add Asset found", log)
        self.assertIn("no Engagement Presets found", log)
        self.assertIn("0 of Note Types and CI/CD Infrastructure found", log)
        self.assertIn("no text found", log)

    def test_removes_the_footer_text_without_a_known_menu(self):
        loaders, _, log = load("<p>above</p>\n" + FOOTER.replace("%s", TEXT))
        self.assertEqual(loaders[0][1]["base.html"], "<p>above</p>\n" + FOOTER.replace("%s", ""))
        self.assertIn("no place for AI-Agents", log)
        self.assertNotIn("no text found", log)

    def test_adds_link_when_the_footer_is_unknown(self):
        loaders, _, log = load(ACCEPTED + "<p>other footer</p>\n")
        self.assertIn("AI-Agents", loaders[0][1]["base.html"])
        self.assertIn("<p>other footer</p>", loaders[0][1]["base.html"])
        self.assertIn("no text found", log)

    def test_changes_nothing_without_the_page(self):
        loaders, processors, log = load(None)
        self.assertEqual((loaders, processors), (["filesystem", "app_directories"], ["other"]))
        self.assertIn("nothing added", log)

    def test_count_failure_hides_the_tile(self):
        module = runpy.run_path(MENU)  # as Django imports it: no TEMPLATES, and here no DefectDojo
        with contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertIsNone(module["machines"](None)["vulnagent_machines"]())
        self.assertIn("can't count", log.getvalue())

    def test_lists_the_critical_machines_above_the_endpoints(self):
        pages = load("")[0][0][1]
        page = pages["dojo/url/list.html"]
        self.assertEqual(page.count("vulnagent/critical_machines.html"), 1)
        self.assertLess(page.index("critical_machines.html"), page.index("{% if locations %}"))
        self.assertIn("url_name == 'vulnerable_endpoints'", page)  # not on the other endpoint pages
        self.assertEqual(re.sub(r".*critical_machines.*\n", "", page), ENDPOINTS)
        self.assertIn("vulnagent_critical_machines", pages["vulnagent/critical_machines.html"])

    def test_leaves_an_unknown_endpoints_page_alone(self):
        loaders, _, log = load("", endpoints="other")
        self.assertNotIn("dojo/url/list.html", loaders[0][1])
        self.assertIn("no place for the critical machines", log)

    def test_query_failure_hides_the_critical_machines(self):
        module = runpy.run_path(MENU)
        with contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertIsNone(module["critical_machines"](None)["vulnagent_critical_machines"]())
        self.assertIn("can't list", log.getvalue())

    def test_reports_the_findings_of_the_groups(self):
        pages = load("")[0][0][1]
        self.assertEqual(pages["dojo/finding_groups_list.html"],
                         FINDING_GROUPS.replace("dojo/finding_groups_list_snippet.html", "vulnagent/group_findings.html"))
        report = pages["vulnagent/group_findings.html"]
        self.assertIn("vulnagent_group_findings", report)
        # DefectDojo's own list: below the report, and alone when there is no report
        self.assertEqual(report.count('{% include "dojo/finding_groups_list_snippet.html" %}'), 2)

    def test_leaves_an_unknown_finding_groups_page_alone(self):
        loaders, _, log = load("", finding_groups="other")
        self.assertNotIn("dojo/finding_groups_list.html", loaders[0][1])
        self.assertIn("no place for the findings of the groups", log)

    def test_query_failure_hides_the_report(self):
        module = runpy.run_path(MENU)
        with contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertIsNone(module["group_findings"](None)["vulnagent_group_findings"]())
        self.assertIn("can't report", log.getvalue())

    def test_renames_the_organizations(self):
        labels = types.ModuleType("dojo.organization.labels")
        labels.labels = {"org.all_label": "All Organizations", "org.key": "Key Asset", "org.x": "Organization '%(name)s'"}
        functional = types.ModuleType("django.utils.functional")
        functional.lazy = lambda f, _: f
        with mock.patch.dict(sys.modules, {"dojo.organization.labels": labels, "django.utils.functional": functional, **{
                n: types.ModuleType(n) for n in ("dojo", "dojo.organization", "django", "django.utils")}}):
            runpy.run_path(MENU)["rename_organizations"]()
        self.assertEqual(labels.labels, {"org.all_label": "All Groups", "org.key": "Key Asset", "org.x": "Group '%(name)s'"})

    def test_rename_failure_does_not_stop_the_start(self):
        with contextlib.redirect_stderr(io.StringIO()) as log:
            runpy.run_path(MENU)["rename_organizations"]()
        self.assertIn("can't rename", log.getvalue())

    def test_is_the_first_app(self):
        scope = {"TEMPLATES": [], "INSTALLED_APPS": ("django.contrib.auth", "dojo")}
        with contextlib.redirect_stderr(io.StringIO()):
            scope = runpy.run_path(MENU, init_globals=scope)
        self.assertEqual(scope["INSTALLED_APPS"], ("dojo.settings.vulnagent_menu", "django.contrib.auth", "dojo"))

    def test_replaces_the_status_on_the_pages(self):
        pages = load("")[0][0][1]
        self.assertEqual({n: pages["dojo/" + n] for n in STATUS}, {
            "engagement.html": "<td>{{ e|vulnagent_status }}</td>{% if e.status != 'Completed' %}",
            "engagements_all.html": "<td> {{ e|vulnagent_status }} </td>",
            "view_eng.html": "{% if eng.status == \"Blocked\" %}{{ eng|vulnagent_status }}",
            "simple_search.html": "{{ engagement|vulnagent_status }}{{ test.engagement|vulnagent_status }}{{ finding.status }}",
            "engagement_pdf_report.html": "{{ engagement|vulnagent_status }}"})

    def test_leaves_a_page_without_status_alone(self):
        loaders, _, log = load("", {**STATUS, "view_eng.html": "other"})
        self.assertNotIn("dojo/view_eng.html", loaders[0][1])
        self.assertIn("dojo/engagement.html", loaders[0][1])
        self.assertIn("no engagement status found in this DefectDojo's dojo/view_eng.html", log)


class StatusTest(unittest.TestCase):
    def status(self, *days, status="In Progress", lead="vulnagent", type_="CI/CD", name="scans", title="scans",
               scan_type="Generic Findings Import"):
        tests = [NS(target_end=datetime.datetime(2026, 12, d), title=title, scan_type=scan_type) for d in days]
        engagement = NS(name=name, status=status, engagement_type=type_, lead=lead and NS(username=lead),
                        test_set=NS(all=lambda: tests))
        utils = types.ModuleType("django.utils")  # the two parts of Django that the filter uses
        utils.formats = NS(date_format=lambda d, _: d.strftime("%b. %d, %Y"))
        utils.timezone = NS(is_aware=lambda d: False)
        with mock.patch.dict(sys.modules, {"django": types.ModuleType("django"), "django.utils": utils}):
            return runpy.run_path(MENU)["engagement_status"](engagement)

    def test_agent_engagement_shows_its_last_scan(self):
        self.assertEqual(self.status(26, 27, 25), "Scanned Dec. 27, 2026")

    def test_agent_engagement_made_with_another_users_key(self):
        for name in ("vulnagent", "hardening", "ai-agents", "defender"):
            self.assertEqual(self.status(27, lead="admin", name=name, title=name), "Scanned Dec. 27, 2026")
        self.assertEqual(self.status(27, lead=None, name="hardening", title="hardening"), "Scanned Dec. 27, 2026")
        # made by a person: another kind, another test or another scanner
        self.assertEqual(self.status(lead="admin", name="hardening"), "In Progress")
        self.assertEqual(self.status(27, lead="admin", name="hardening", title="hardening", type_="Interactive"), "In Progress")
        self.assertEqual(self.status(27, lead="admin", name="hardening", title="review"), "In Progress")
        self.assertEqual(self.status(27, lead="admin", name="hardening", title="hardening", scan_type="Nmap Scan"), "In Progress")

    def test_everything_else_keeps_its_status(self):
        self.assertEqual(self.status(), "In Progress")  # nothing uploaded yet
        self.assertEqual(self.status(27, lead="panos"), "In Progress")
        self.assertEqual(self.status(27, lead=None), "In Progress")
        self.assertEqual(self.status(27, type_="Interactive"), "In Progress")
        self.assertEqual(self.status(27, status="On Hold"), "On Hold")
        self.assertEqual(self.status(27, status="Completed"), "Completed")


class KeepFindingsTest(unittest.TestCase):
    def test_hides_every_way_to_delete_a_finding(self):
        loaders, _, log = load("x")
        for name, before in FINDING_PAGES.items():
            page = loaders[0][1]["dojo/" + name]
            self.assertNotIn("delete-bulk", page)
            self.assertIn("{% if False %}<form", page)
            self.assertNotIn('finding|has_object_permission:"delete"', page)
            self.assertEqual(page.count(MERGE), before.count(MERGE))
            self.assertEqual(page.count("{% if"), page.count("{% endif"))
        self.assertIn(GROUP_ENTRY, loaders[0][1]["dojo/view_test.html"])  # a set of findings, not a finding
        self.assertNotIn("to delete a finding", log)

    def test_says_so_when_a_page_changed(self):
        loaders, _, log = load("x", findings={**FINDING_PAGES, "view_test.html": ENTRY, "view_finding.html": "x"})
        self.assertIn("{% if False %}", loaders[0][1]["dojo/view_test.html"])  # hides what it can
        self.assertNotIn("dojo/view_finding.html", loaders[0][1])
        self.assertIn("this DefectDojo's dojo/view_test.html", log)
        self.assertIn("this DefectDojo's dojo/view_finding.html", log)

    def test_middleware_comes_last(self):
        with contextlib.redirect_stderr(io.StringIO()):
            scope = runpy.run_path(MENU, init_globals={"TEMPLATES": [], "MIDDLEWARE": ["a", "b"]})
        self.assertEqual(scope["MIDDLEWARE"], ["a", "b", "dojo.settings.vulnagent_menu.KeepFindings"])

    def test_refuses_only_deleting_findings(self):
        keep = runpy.run_path(MENU)["KeepFindings"]

        def deletes(method, name, **post):
            return keep.deletes(NS(method=method, resolver_match=NS(url_name=name), POST=post))
        for refused in (("DELETE", "finding-detail"), ("DELETE", "findings_detail"), ("POST", "delete_finding")):
            self.assertTrue(deletes(*refused), refused)
        for name in ("finding_bulk_update_all", "finding_bulk_update_all_product"):
            self.assertTrue(deletes("POST", name, delete_bulk_findings="1"))
            self.assertFalse(deletes("POST", name, severity="Low"))
        for name in ("merge_finding", "merge_finding_product"):
            self.assertTrue(deletes("POST", name, finding_action="delete"))
            self.assertFalse(deletes("POST", name, finding_action="inactive"))
        for allowed in (("GET", "finding-detail"), ("PATCH", "finding-detail"), ("DELETE", "product-detail"), ("POST", "delete_product"),
                        ("DELETE", "finding-notes"), ("POST", None)):
            self.assertFalse(deletes(*allowed), allowed)

    def test_takes_delete_off_the_merge_form(self):
        action = NS(choices=[("", "Select an Action"), ("inactive", "Inactive"), ("delete", "Delete")])
        forms = types.ModuleType("dojo.finding.ui.forms")
        forms.MergeFindings = NS(base_fields={"finding_action": action})
        keep = runpy.run_path(MENU)["KeepFindings"]
        with mock.patch.dict(sys.modules, {**{n: types.ModuleType(n) for n in ("dojo", "dojo.finding", "dojo.finding.ui")},
                                           "dojo.finding.ui.forms": forms}):
            self.assertEqual(keep(lambda request: "page")("request"), "page")
        self.assertEqual([c[0] for c in action.choices], ["", "inactive"])


if __name__ == "__main__":
    unittest.main()
