"""Twenty-three changes to DefectDojo's pages, for which it has no setting:

- "AI-Agents" in the Findings menu: the open findings with the tag ai-agent.
- No "Finding Templates" in the Findings menu, and no Metrics menu. Their pages still open by their
  address, and each asset keeps its own Metrics tab.
- No "Tool Type" and "Tool Configuration" in the Configuration menu: connections to other products,
  which the agents don't use and DefectDojo 3.6 removes. The pages still open by their address.
- No "Note Types" and "CI/CD Infrastructure" there either: the agents fill neither, so both lists stay
  empty. Those pages still open by their address too.
- No "Add Asset" in the Assets menu: the agents make their own. All Assets still offers it, in the
  menu of its wrench button.
- Less on the pages of an asset: no API Scan Configurations, Tools and Engagement Presets in its
  Settings menu, no Lifecycle, Origin, User Records and Revenue among its details, and no SLA breach
  among its notifications. Its Edit page still has the four details, and Configuration >
  Notifications still has SLA breach.
- Only "Active Engagements" in the Engagements menu. The pages of the other entries still open by
  their address.
- "Vulnerable Endpoints" as a plain link in place of the Endpoints menu. The pages of its other
  entries still open by their address too.
- "Groups" instead of "Organizations" in the menu and on the pages. The API keeps its names.
- "Machines" on the dashboard: how many assets the signed-in user may see.
- No "Weekly activity, displayed by day, of findings you reported" on the dashboard.
- "VulnAgent" instead of "DefectDojo" as the name in the browser tab, on every page including the
  login page, and a new address for the tab's icon, so that browsers load the icon that setup.sh
  put there instead of the one they remember.
- No text at the bottom of the pages (version, documentation, license and copyright lines), only
  the logo. DefectDojo's license still applies: README.md links to it.
- The date of the last scan as the status of the agents' engagements. DefectDojo never ends an
  engagement that keeps receiving scans, so it would say "In Progress" for ever. Only the text on
  the pages changes: the engagement stays active, and the API still says "In Progress".
- The machines with open Critical or High vulnerabilities on Vulnerable Endpoints. The
  agents report assets and findings, not endpoints, so that page would stay empty.
- The findings of each group of machines, counted by severity, on Open, All and Closed Findings
  Groups. DefectDojo means something else there: sets of findings that somebody put together by
  hand. The agents make none, so those pages would stay empty. Such sets still show, below ours.
- "Executive Report", "Group Report" and "High-Risk Machines" in the Reports menu, above Report
  Builder. The reports themselves are in vulnagent_reports.py.
- "SMTP Settings" in the Configuration menu, below System Settings, for administrators: the mail
  server for the notifications. The page and the mail connection are in vulnagent_mail.py.
- "Server Certificate" in the Configuration menu, for administrators: use a certificate of your own.
  And a line on their dashboard when it ends soon. In vulnagent_certificate.py.
- "CVE Data" in the Configuration menu, for administrators: a button that runs the daily CVE data job
  now, and how its last run went. In vulnagent_cve.py.
- "Actions" among the tabs of each machine, for administrators: ask its agent to scan, update,
  restart or check the hardening. The page and what the agents ask for are in vulnagent_actions.py.
- "Ask VulnAgent" in the main menu, below Dashboard: questions to an AI model about the machines and
  their vulnerabilities, for administrators and, if they allow it, for everybody. Its settings are
  in the Configuration menu. The pages are in vulnagent_ask.py, what the model can look up in
  vulnagent_lookups.py.
- No way to delete a finding: no trash button above the lists, no "Delete" in the menus of the
  findings, no "Delete" when findings are merged. KeepFindings refuses it as well, also in the API
  and for administrators. Findings still go when somebody deletes their test, engagement or asset.

They are made in memory each time DefectDojo starts, to the page templates of the version that
is running, and Django finds them before DefectDojo's own. If a later version changes a page so
that there is no place for a change, that part stays as DefectDojo ships it.

setup.sh loads this file from local_settings.py. DefectDojo's settings run it in their own
scope, which is where TEMPLATES and INSTALLED_APPS come from. Django also imports it as a module:
as an app, for rename_organizations(), and for machines(), critical_machines(), group_findings()
and engagement_status(), and for KeepFindings.
"""
import os
import re
import sys

# The dashboard extends DefectDojo's own dashboard, puts one tile before the first and leaves out the
# weekly activity. Its script draws that chart only if there is a "punchcard", so there it is none.
DASHBOARD = """{% extends "dojo/dashboard.html" %}
{% block add_styles %}
    {{ block.super }}
    @media (min-width: 1400px) {  /* five tiles in one row; DefectDojo's .row is a grid of 12 */
        .row:has(> .vulnagent-machines) { grid-template-columns: repeat(5, minmax(0, 1fr)); }
        .row:has(> .vulnagent-machines) > div { grid-column: auto; }
    }
{% endblock %}
{% block active_engagements %}
    {% with machines=vulnagent_machines %}{% if machines is not None %}
        <div class="col-lg-3 col-md-6 vulnagent-machines">
            <div class="stat-card stat-card--blue">
                <div class="stat-card-body">
                    <div class="stat-card-icon"><i class="fa-solid fa-desktop"></i></div>
                    <div class="stat-card-content">
                        <span class="stat-card-value">{{ machines }}</span>
                        <span class="stat-card-label">Machines</span>
                    </div>
                </div>
                <a href="{% url 'product' %}" class="stat-card-link">
                    <span>View Machines</span>
                    <i class="fa-solid fa-arrow-right"></i>
                </a>
            </div>
        </div>
    {% endif %}{% endwith %}
    {{ block.super }}
{% endblock %}
{% block punchcard %}{% endblock %}
{% block postscript %}{% with punchcard=None %}{{ block.super }}{% endwith %}{% endblock %}
"""


def machines(request):
    """Context processor. The count runs only on a page that shows it."""
    def count():
        try:
            from dojo.product.queries import get_authorized_products  # noqa: PLC0415
            return get_authorized_products("view", user=request.user).distinct().count()
        except (ImportError, AttributeError, TypeError) as e:  # a later version changed this
            print(f"vulnagent_menu: can't count the machines: {e!r}", file=sys.stderr)
            return None
    return {"vulnagent_machines": count}


# One row for each machine, in place of "No endpoints found."; real endpoints stay listed below it.
CRITICAL_MACHINES = """{% load i18n %}{% with machines=vulnagent_critical_machines %}{% if machines is not None %}
<style>#no_endpoints { display: none; }</style>
{% if machines.paginator.count %}
    <div class="clearfix">{% include "dojo/paging_snippet.html" with page=machines prefix="machines_" page_size=True %}</div>
    <div class="table-responsive panel panel-default">
        <table id="vulnagent-critical-machines" class="table table-condensed table-striped table-hover">
            <thead><tr>
                <th scope="col">Machine</th>
                <th scope="col">{{ labels.ORG_LABEL }}</th>
                <th scope="col" class="text-center">Critical</th>
                <th scope="col" class="text-center">High</th>
                <th scope="col" class="text-center">Known exploited</th>
                <th scope="col">Last scan</th>
            </tr></thead>
            <tbody>
            {% for m in machines %}{% url 'product_open_findings' m.product as findings %}<tr>
                <td><a href="{% url 'view_product' m.product %}"><b>{{ m.name }}</b></a></td>
                <td>{{ m.organization }}</td>
                <td class="text-center">{% if m.critical %}<a href="{{ findings }}?severity=Critical&amp;not_tags=hardening"><span class="label severity severity-Critical">{{ m.critical }}</span></a>{% else %}0{% endif %}</td>
                <td class="text-center">{% if m.high %}<a href="{{ findings }}?severity=High&amp;not_tags=hardening"><span class="label severity severity-High">{{ m.high }}</span></a>{% else %}0{% endif %}</td>
                <td class="text-center">{% if m.exploited %}<a href="{{ findings }}?severity=Critical&amp;severity=High&amp;known_exploited=true&amp;not_tags=hardening"><b>{{ m.exploited }}</b></a>{% else %}0{% endif %}</td>
                <td>{{ m.last_scan|date:"DATE_FORMAT" }}</td>
            </tr>{% endfor %}
            </tbody>
        </table>
    </div>
{% else %}
    <p class="text-center" id="vulnagent-no-critical-machines">No machine has open Critical or High vulnerabilities.</p>
{% endif %}
<p class="text-muted">Machines with open Critical or High vulnerabilities, the most Critical ones first. A machine leaves this list when a new scan no longer finds them. Hardening findings are not counted.</p>
{% endif %}{% endwith %}
"""


def critical_machines(request):
    """Context processor. The query runs only on the page that shows the list."""
    def page():
        try:
            from django.db.models import Count, F, Max, Q  # noqa: PLC0415
            from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415
            from dojo.utils import get_page_items  # noqa: PLC0415
            found = get_authorized_findings("view", user=request.user).filter(
                active=True, duplicate=False, false_p=False, risk_accepted=False, out_of_scope=False,
                is_mitigated=False, severity__in=("Critical", "High"),
            ).exclude(tags__name="hardening")
            product = "test__engagement__product"
            rows = found.order_by().values(
                product=F(product), name=F(product + "__name"), organization=F(product + "__prod_type__name"),
            ).annotate(
                critical=Count("id", filter=Q(severity="Critical"), distinct=True),
                high=Count("id", filter=Q(severity="High"), distinct=True),
                exploited=Count("id", filter=Q(known_exploited=True), distinct=True),
                last_scan=Max("test__target_end"),  # each upload moves it to the date of the scan
            ).order_by("-critical", "-high", "-exploited", "name")
            return get_page_items(request, rows, 25, prefix="machines_")
        except Exception as e:  # noqa: BLE001 - a later version changed this; the page itself must still open
            print(f"vulnagent_menu: can't list the critical machines: {e!r}", file=sys.stderr)
            return None
    return {"vulnagent_critical_machines": page}


# In place of "No finding groups found.": one row for each group of machines. DefectDojo's own list
# follows if it has something to show, or if somebody is searching in it.
GROUP_FINDINGS = """{% load i18n %}{% with report=vulnagent_group_findings %}{% if report is not None %}
<div class="panel panel-default"><div class="panel-heading tight">
    <h3><i class="fa-solid fa-bug dd-card-icon" aria-hidden="true"></i>{{ filter_name }} Findings by {{ labels.ORG_LABEL }}</h3>
</div></div>
{% if report.rows.paginator.count %}
    <div class="clearfix">{% include "dojo/paging_snippet.html" with page=report.rows prefix="groups_" page_size=True %}</div>
    <div class="table-responsive panel panel-default">
        <table id="vulnagent-group-findings" class="table table-condensed table-striped table-hover">
            <thead><tr>
                <th scope="col">{{ labels.ORG_LABEL }}</th>
                <th scope="col" class="text-center">Machines</th>
                {% for severity in report.severities %}<th scope="col" class="text-center">{{ severity }}</th>
                {% endfor %}<th scope="col" class="text-center">Total</th>
                <th scope="col" class="text-center">Known exploited</th>
                <th scope="col" class="text-center">Hardening</th>
                <th scope="col">Last scan</th>
            </tr></thead>
            <tbody>
            {% for g in report.rows %}<tr>
                {# not to the group's own page: it refuses users who may see only some of its machines #}
                <td><a href="{% url 'product' %}?prod_type={{ g.group }}"><b>{{ g.group_name }}</b></a></td>
                <td class="text-center"><a href="{% url 'product' %}?prod_type={{ g.group }}">{{ g.machines }}</a></td>
                {% for severity, count in g.counts %}<td class="text-center">{% if count %}<a href="{{ g.findings }}&amp;severity={{ severity }}"><span class="label severity severity-{{ severity }}">{{ count }}</span></a>{% else %}0{% endif %}</td>
                {% endfor %}<td class="text-center">{% if g.total %}<a href="{{ g.findings }}"><b>{{ g.total }}</b></a>{% else %}0{% endif %}</td>
                <td class="text-center">{% if g.exploited %}<a href="{{ g.findings }}&amp;known_exploited=true"><b>{{ g.exploited }}</b></a>{% else %}0{% endif %}</td>
                <td class="text-center">{% if g.hardening %}<a href="{{ g.findings }}&amp;tags=hardening">{{ g.hardening }}</a>{% else %}0{% endif %}</td>
                <td>{{ g.last_scan|date:"DATE_FORMAT" }}</td>
            </tr>{% endfor %}
            </tbody>
        </table>
    </div>
{% else %}
    <p class="text-center" id="vulnagent-no-group-findings">No machine has reported yet.</p>
{% endif %}
<p class="text-muted">{{ report.about }} The numbers include AI agent and hardening findings; the Hardening column says how many are hardening. Vulnerable Endpoints counts only Critical and High findings, without hardening, so it can show less.</p>
{% if finding_groups or filtered.form.has_changed %}
    <p id="vulnagent-own-finding-groups">Below: sets of findings that somebody put together by hand in DefectDojo.</p>
    {% include "dojo/finding_groups_list_snippet.html" %}
{% endif %}
{% else %}{% include "dojo/finding_groups_list_snippet.html" %}{% endif %}{% endwith %}
"""
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
# page: the page with the same findings, what they have in common there, and what it means
GROUP_PAGES = {
    "open_finding_groups": ("open_findings", {"active": True},
                            "Findings that the last scans still see, the most Critical first."),
    "all_finding_groups": ("all_findings", {}, "Every finding ever reported, open or not, the most Critical first."),
    "closed_finding_groups": ("closed_findings", {"is_mitigated": True},
                              "Findings that are fixed: a new scan no longer sees them, or somebody closed them."),
}


def group_findings(request):
    """Context processor. The queries run only on the pages that show the report. A user sees only
    the machines, and so the groups, that they may see elsewhere."""
    def report():
        try:
            from django.db.models import Count, F, Max, Q  # noqa: PLC0415
            from django.urls import reverse  # noqa: PLC0415
            from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415
            from dojo.product.queries import get_authorized_products  # noqa: PLC0415
            from dojo.utils import get_page_items  # noqa: PLC0415
            page, state, about = GROUP_PAGES[request.resolver_match.url_name]
            groups = get_authorized_products("view", user=request.user).order_by().values(
                group=F("prod_type"), group_name=F("prod_type__name"),
            ).annotate(
                machines=Count("id", distinct=True),
                # each upload moves the end of its test to the date of the scan
                last_scan=Max("engagement__test__target_end", filter=Q(engagement__engagement_type="CI/CD")),
            )
            found = get_authorized_findings("view", user=request.user).filter(**state).order_by().values(
                group=F("test__engagement__product__prod_type"))
            counted = {row["group"]: row for row in found.annotate(
                total=Count("id", distinct=True),
                exploited=Count("id", filter=Q(known_exploited=True), distinct=True),
                **{s: Count("id", filter=Q(severity=s), distinct=True) for s in SEVERITIES})}
            hardening = {row["group"]: row["hardening"] for row in found.filter(
                tags__name="hardening").annotate(hardening=Count("id", distinct=True))}
            rows = []
            for group in groups:
                n = counted.get(group["group"], {})
                rows.append({
                    **group, "counts": [(s, n.get(s, 0)) for s in SEVERITIES], "total": n.get("total", 0),
                    "exploited": n.get("exploited", 0), "hardening": hardening.get(group["group"], 0),
                    "findings": f"{reverse(page)}?test__engagement__product__prod_type={group['group']}"})
            rows.sort(key=lambda g: ([-count for _, count in g["counts"]], g["group_name"].lower()))
            return {"rows": get_page_items(request, rows, 25, prefix="groups_"), "severities": SEVERITIES, "about": about}
        except Exception as e:  # noqa: BLE001 - a later version changed this; the page itself must still open
            print(f"vulnagent_menu: can't report the findings of the groups: {e!r}", file=sys.stderr)
            return None
    return {"vulnagent_group_findings": report}


AGENT_USER = "vulnagent"  # setup.sh creates it; whoever uploads first is the engagement's lead
# The engagements that the agents create, each with a test of the same name. The lead alone isn't
# enough: it stays the administrator when the first upload was made with an administrator's key.
AGENT_ENGAGEMENTS = ("vulnagent", "hardening", "ai-agents", "defender")
AGENT_SCAN_TYPE = "Generic Findings Import"


def _from_agent(engagement, tests):
    if engagement.engagement_type != "CI/CD":  # what DefectDojo makes for an upload
        return False
    if engagement.lead is not None and engagement.lead.username == AGENT_USER:
        return True
    return engagement.name in AGENT_ENGAGEMENTS and any(
        t.title == engagement.name and t.scan_type == AGENT_SCAN_TYPE for t in tests)


def engagement_status(engagement):
    """Template filter: "Scanned Dec. 27, 2026" for an agent's engagement, else its own status.

    A status that somebody set by hand (On Hold, Completed, ...) stays as it is."""
    status = getattr(engagement, "status", "")
    try:
        if status != "In Progress":
            return status
        tests = list(engagement.test_set.all())
        if not _from_agent(engagement, tests):
            return status
        # each upload moves the end of its test to the date of the scan
        scans = [t.target_end for t in tests if t.target_end]
        if not scans:
            return status
        from django.utils import formats, timezone  # noqa: PLC0415
        last = max(scans)
        return "Scanned " + formats.date_format(timezone.localtime(last) if timezone.is_aware(last) else last, "DATE_FORMAT")
    except (ImportError, AttributeError, TypeError) as e:  # a later version changed this
        print(f"vulnagent_menu: can't tell the last scan of an engagement: {e!r}", file=sys.stderr)
        return status


def _group(text):
    return str(text).replace("Organization", "Group")


def rename_organizations():
    """DefectDojo keeps these texts in one place. Its forms copy them when they are loaded, so this
    has to come first: that is why this file is also the first of the INSTALLED_APPS."""
    try:
        from django.utils.functional import lazy  # noqa: PLC0415
        from dojo.organization.labels import labels  # noqa: PLC0415
        group = lazy(_group, str)  # translated only when shown, like the originals
        labels.update({key: group(text) for key, text in labels.items()})
    except Exception as e:  # noqa: BLE001 - a later version changed this; DefectDojo must still start
        print(f"vulnagent_menu: can't rename the organizations: {e!r}", file=sys.stderr)


# the pages that show an engagement's status
STATUS_PAGES = ("dojo/engagement.html", "dojo/engagements_all.html", "dojo/view_eng.html",
                "dojo/simple_search.html", "dojo/engagement_pdf_report.html")


def _status_pages(directory):
    """The pages above with engagement_status() in place of the plain status."""
    status = re.compile(r"\{\{ *((?:test\.)?(?:e|eng|engagement))\.status *\}\}")
    pages = {}
    for name in STATUS_PAGES:
        try:
            with open(os.path.join(directory, name), encoding="utf-8") as f:
                page, found = status.subn(r"{{ \1|vulnagent_status }}", f.read())
        except OSError:
            found = 0
        if found:
            pages[name] = page
        else:
            print(f"vulnagent_menu: no engagement status found in this DefectDojo's {name}", file=sys.stderr)
    return pages


def _endpoints_page(directory):
    """DefectDojo's list of endpoints, with the machines above it on "Vulnerable Endpoints"."""
    name = "dojo/url/list.html"
    try:
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            page, found = re.subn(
                r"^[ \t]*\{% if locations %\}",
                "{% if request.resolver_match.url_name == 'vulnerable_endpoints' and not product_tab %}"
                '{% include "vulnagent/critical_machines.html" %}{% endif %}\n'
                r"\g<0>", f.read(), count=1, flags=re.M)
    except OSError:
        found = 0
    if not found:
        print(f"vulnagent_menu: no place for the critical machines in this DefectDojo's {name}", file=sys.stderr)
        return {}
    return {name: page, "vulnagent/critical_machines.html": CRITICAL_MACHINES}


def _finding_pages(directory):
    """The pages with findings, without the ways to delete one. KeepFindings refuses what is left."""
    entry = re.compile(r"""\{% if finding\|has_object_permission:"delete" %\}""")
    button = re.compile(r"""^[ \t]*<button\b[^>]*>(?:(?!</button>).)*?\bdelete-bulk\b(?:(?!</button>).)*</button>[ \t]*\n""", re.M | re.S)
    pages = {}
    for name, bulk in (("dojo/findings_list_snippet.html", True), ("dojo/view_test.html", True), ("dojo/view_finding.html", False)):
        try:
            with open(os.path.join(directory, name), encoding="utf-8") as f:
                page, entries = entry.subn("{% if False %}", f.read())
        except OSError:
            page, entries = "", 0
        page, buttons = button.subn("", page)
        if entries or buttons:
            pages[name] = page
        if not entries or (bulk and not buttons):
            print(f"vulnagent_menu: can't hide every way to delete a finding in this DefectDojo's {name}", file=sys.stderr)
    return pages


class KeepFindings:
    """Middleware: nobody deletes findings, one or many, on the pages or with the API."""

    WHY = "Findings can't be deleted on this server. Close the finding instead, or mark it as a false positive."

    def __init__(self, get_response):
        self.get_response = get_response
        try:  # the choice between "Inactive" and "Delete" for the findings that were merged into another
            from dojo.finding.ui.forms import MergeFindings  # noqa: PLC0415
            action = MergeFindings.base_fields["finding_action"]
            action.choices = [choice for choice in action.choices if choice[0] != "delete"]
        except Exception as e:  # noqa: BLE001 - a later version changed this; deletes() still refuses it
            print(f"vulnagent_menu: can't hide Delete when findings are merged: {e!r}", file=sys.stderr)

    def __call__(self, request):
        return self.get_response(request)

    @staticmethod
    def deletes(request):
        name = request.resolver_match.url_name
        if request.method == "DELETE":
            return name in {"finding-detail", "findings_detail"}  # API v2, API v3
        if request.method != "POST":
            return False
        return (name == "delete_finding"
                or (name in {"finding_bulk_update_all", "finding_bulk_update_all_product"}
                    and bool(request.POST.get("delete_bulk_findings")))
                or (name in {"merge_finding", "merge_finding_product"}
                    and request.POST.get("finding_action") == "delete"))

    def process_view(self, request, view, args, kwargs):
        if not self.deletes(request):
            return None
        print(f"vulnagent_menu: refused to delete findings: {request.method} {request.path}", file=sys.stderr)
        if request.method == "DELETE":
            from django.http import JsonResponse  # noqa: PLC0415
            return JsonResponse({"detail": self.WHY}, status=403)
        from django.core.exceptions import PermissionDenied  # noqa: PLC0415
        raise PermissionDenied(self.WHY)


def _asset_page(directory):
    """An asset's page without the details that the agents don't fill, and without SLA breach among its
    notifications. Those two rows stay in the form, unseen: the form saves all its boxes at once, so
    without them it would clear what somebody had ticked there."""
    name = "dojo/view_product_details.html"
    detail = re.compile(
        r"""^[ \t]*<tr>[ \t]*\n[ \t]*<td><strong>\{% trans "(?:Lifecycle|Origin|User Records|Revenue)" %\}</strong></td>[ \t]*\n"""
        r"""(?:(?![ \t]*</tr>).*\n)*[ \t]*</tr>[ \t]*\n""", re.M)
    row = re.compile(r"""^([ \t]*\{% for field in personal_notifications_form\.visible_fields %\}[ \t]*\n[ \t]*<tr)>""", re.M)
    try:
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            page, details = detail.subn("", f.read())
    except OSError:
        page, details = "", 0
    page, rows = row.subn(
        r"""\1{% if field.name == "sla_breach" or field.name == "sla_breach_combined" %} style="display: none"{% endif %}>""", page)
    if details != 4 or not rows:
        print(f"vulnagent_menu: can't hide every unused detail and notification in this DefectDojo's {name}", file=sys.stderr)
    return {name: page} if details or rows else {}


def _settings_pair(first, second):
    """Two entries of the Settings menu on an asset's pages, with the line above them."""
    entry = (r"""[ \t]*<li role="presentation">[ \t]*\n[ \t]*<a href="\{%% url '%s' [^\n]*\n"""
             r"""(?:(?![ \t]*</li>).*\n)*[ \t]*</li>[ \t]*\n""")
    return re.compile(r"""^[ \t]*<li role="separator" class="divider"></li>[ \t]*\n""" + entry % first + entry % second, re.M)


def _finding_groups_page(directory):
    """The page of Open, All and Closed Findings Groups, with our report in place of its list. The
    report includes that list, see GROUP_FINDINGS."""
    name = "dojo/finding_groups_list.html"
    try:
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            page, found = re.subn(r"""\{% include (["'])dojo/finding_groups_list_snippet\.html\1 %\}""",
                                  '{% include "vulnagent/group_findings.html" %}', f.read(), count=1)
    except OSError:
        found = 0
    if not found:
        print(f"vulnagent_menu: no place for the findings of the groups in this DefectDojo's {name}", file=sys.stderr)
        return {}
    return {name: page, "vulnagent/group_findings.html": GROUP_FINDINGS}


TAB_NAME = "VulnAgent"
IMAGES = "vulnagent"  # part of the address of the logo and the tab icon: give it a new value when they change


def _browser_tab(page):
    """base.html with our name in the title and a new address for the icon and the logo. Browsers
    remember both by their address: Chromium went on showing DefectDojo's icon after the file had
    changed, and an old logo stays for days."""
    page, found = re.subn(r"(<title>(?:(?!</title>).)*?)\bDefectDojo\b", r"\g<1>" + TAB_NAME, page, count=1, flags=re.S)
    if not found:
        print("vulnagent_menu: no name found in the title of this DefectDojo's pages", file=sys.stderr)
    page, found = re.subn(r"""(\{% static (["'])dojo/img/favicon\.(?:svg|png)\2 %\})(?=["'])""", rf"\1?v={IMAGES}", page)
    if not found:
        print("vulnagent_menu: no tab icon found in this DefectDojo's pages", file=sys.stderr)
    return _new_logo(page)[0]


def _new_logo(page):
    """The page with the new address of the logo, and how many it has."""
    return re.subn(r"""(\{% static (["'])dojo/img/logo\.(?:svg|png)\2 %\})(?=["'])""", rf"\1?v={IMAGES}", page)


def _logo_pages(directory):
    """The login page and the cover of DefectDojo's own reports: they have the logo too."""
    pages = {}
    for name in ("dojo/login.html", "dojo/report_cover_page.html"):
        try:
            with open(os.path.join(directory, name), encoding="utf-8") as f:
                page, found = _new_logo(f.read())
        except OSError:
            found = 0
        if found:
            pages[name] = page
        else:
            print(f"vulnagent_menu: no logo found in this DefectDojo's {name}", file=sys.stderr)
    return pages


def _reports():
    """vulnagent_reports.py, or None: without it the Reports menu stays as DefectDojo ships it."""
    try:
        from dojo.settings import vulnagent_reports  # noqa: PLC0415
        return vulnagent_reports
    except ImportError as e:
        print(f"vulnagent_menu: no reports added: {e!r}", file=sys.stderr)
        return None


def _mail(backend):
    """vulnagent_mail.py, or None: without it, or if somebody chose another way to send email, the
    Configuration menu stays as DefectDojo ships it."""
    try:
        from dojo.settings import vulnagent_mail  # noqa: PLC0415
    except ImportError as e:
        print(f"vulnagent_menu: no SMTP settings added: {e!r}", file=sys.stderr)
        return None
    if backend != vulnagent_mail.DEFAULT_BACKEND:
        print(f"vulnagent_menu: no SMTP settings added: EMAIL_BACKEND is {backend}", file=sys.stderr)
        return None
    return vulnagent_mail


def _actions():
    """vulnagent_actions.py, or None: without it the machines' pages stay as DefectDojo ships them."""
    try:
        from dojo.settings import vulnagent_actions  # noqa: PLC0415
        return vulnagent_actions
    except ImportError as e:
        print(f"vulnagent_menu: no actions added: {e!r}", file=sys.stderr)
        return None


def _ask():
    """vulnagent_ask.py, or None: without it there is no Ask VulnAgent."""
    try:
        from dojo.settings import vulnagent_ask, vulnagent_lookups  # noqa: F401, PLC0415
        return vulnagent_ask
    except ImportError as e:
        print(f"vulnagent_menu: no Ask VulnAgent added: {e!r}", file=sys.stderr)
        return None


def _certificate():
    """vulnagent_certificate.py, or None: without it the certificate is changed on the server only."""
    try:
        from dojo.settings import vulnagent_certificate  # noqa: PLC0415
        return vulnagent_certificate
    except ImportError as e:
        print(f"vulnagent_menu: no Server Certificate added: {e!r}", file=sys.stderr)
        return None


def _cve():
    """vulnagent_cve.py, or None: without it the CVE data job runs once a day, or from the command line."""
    try:
        from dojo.settings import vulnagent_cve  # noqa: PLC0415
        return vulnagent_cve
    except ImportError as e:
        print(f"vulnagent_menu: no CVE Data added: {e!r}", file=sys.stderr)
        return None


def _add(templates, reports=None, mail=None, actions=None, ask=None, certificate=None, cve=None):
    # the link is a copy of the one to "Risk Accepted Findings", so it looks the same
    beside = re.compile(
        r"""^([ \t]*)<a href="\{% url 'accepted_findings' %\}"([^>\n]*)>[^\n]*</a>[ \t]*\n""", re.M)
    link = r"""\g<0>\1<a href="{% url 'open_findings' %}?tags=ai-agent"\2>AI-Agents</a>""" + "\n"
    templates_link = re.compile(r"""^[ \t]*<a href="\{% url 'templates' %\}"[^\n]*</a>[ \t]*\n""", re.M)
    tools = re.compile(r"""^[ \t]*<a href="\{% url 'tool_(?:config|type)' %\}"[^\n]*</a>[ \t]*\n""", re.M)
    unused = re.compile(r"""^[ \t]*<a href="\{% url '(?:note_type|cicd_infrastructure)' %\}"[^\n]*</a>[ \t]*\n""", re.M)
    add_asset = re.compile(r"""^[ \t]*<a href="\{% url 'new_product' %\}"[^\n]*</a>[ \t]*\n""", re.M)
    # the links right after "Active Engagements", up to the end of that menu
    others = re.compile(
        r"""^([ \t]*<a href="\{% url 'active_engagements' %\}"[^\n]*</a>[ \t]*\n)"""
        r"""(?:[ \t]*<a href="\{% url '\w+' %\}"[^\n]*</a>[ \t]*\n)+""", re.M)
    # the whole Endpoints menu: from its <div> to the </div> with the same indent
    endpoints = re.compile(
        r"""^([ \t]*)<div x-data="[^"\n]*">[ \t]*\n[ \t]*<a href="\{% url 'endpoint' %\}" @click"""
        r"""(?:(?!^\1</div>).*\n)*?.*\{% url 'vulnerable_endpoints' %\}(?:(?!^\1</div>).*\n)*^\1</div>[ \t]*\n""", re.M)
    # the whole Metrics menu, in the same way
    metrics = re.compile(
        r"""^([ \t]*)<div x-data="[^"\n]*">[ \t]*\n[ \t]*<a href="\{% url 'metrics' %\}[^"\n]*" @click"""
        r"""(?:(?!^\1</div>).*\n)*^\1</div>[ \t]*\n""", re.M)
    # Report Builder's entry in its menu; the link of the menu itself has "@click" and other text
    builder = re.compile(
        r"""^([ \t]*)<a href="\{% url 'report_builder' %\}"([^>\n@]*)>[^\n]*Report Builder[^\n]*</a>[ \t]*\n""", re.M)
    system_settings = re.compile(r"""^([ \t]*)<a href="\{% url 'system_settings' %\}"([^>\n@]*)>[^\n]*</a>[ \t]*\n""", re.M)
    # the whole link to the dashboard in the main menu
    dashboard = re.compile(
        r"""^([ \t]*)<a href="\{% url 'dashboard' %\}" class="flex [^>\n]*>[ \t]*\n(?:(?!^\1</a>).*\n)*?^\1</a>[ \t]*\n""", re.M)
    # the tab after Overview on the pages of an asset
    components = re.compile(r"""^([ \t]*)<li role="presentation"\{% if product_tab\.tab == 'components' %\}""", re.M)
    endpoints_link = (  # like DefectDojo's own link to Components, with room for the longer text
        r"""\1<a href="{% url 'vulnerable_endpoints' %}" class="flex items-center gap-3 px-4 py-2 transition-colors" style="padding-inline-end: 0">""" "\n"
        r"""\1    <i class="fa-solid fa-sitemap w-5 text-center flex-shrink-0"></i>""" "\n"
        r"""\1    <span class="truncate">{% trans "Vulnerable Endpoints" %}</span>""" "\n"
        r"\1</a>" "\n")
    # every paragraph of the footer, except the one with the logo
    footer = re.compile(r"\{% block footer %\}.*?\{% endblock %\}", re.S)
    text = re.compile(r"[ \t]*<p\b[^>]*>(?:(?!</p>|<img\b).)*</p>[ \t]*\n?", re.S)
    pages = {"dojo/dashboard.html": DASHBOARD}
    try:
        with open(os.path.join(templates[0]["DIRS"][0], "base.html"), encoding="utf-8") as f:
            shipped = f.read()
        page, found = beside.subn(link, shipped, count=1)
        if not found:
            print("vulnagent_menu: no place for AI-Agents in this DefectDojo's menu", file=sys.stderr)
        page, found = templates_link.subn("", page, count=1)
        if not found:
            print("vulnagent_menu: no Finding Templates found in this DefectDojo's menu", file=sys.stderr)
        page, found = others.subn(r"\1", page, count=1)
        if not found:
            print("vulnagent_menu: no other entries found in this DefectDojo's Engagements menu", file=sys.stderr)
        page, found = endpoints.subn(endpoints_link, page, count=1)
        if not found:
            print("vulnagent_menu: no Endpoints menu found in this DefectDojo", file=sys.stderr)
        page, found = metrics.subn("", page, count=1)
        if not found:
            print("vulnagent_menu: no Metrics menu found in this DefectDojo", file=sys.stderr)
        page = tools.sub("", page)  # nothing in the log without them: DefectDojo 3.6 has none
        page, found = unused.subn("", page)
        if found != 2:
            print(f"vulnagent_menu: {found} of Note Types and CI/CD Infrastructure found in this DefectDojo's menu", file=sys.stderr)
        page, found = add_asset.subn("", page, count=1)
        if not found:
            print("vulnagent_menu: no Add Asset found in this DefectDojo's menu", file=sys.stderr)
        # nothing in the log without the first two: they need the tools that DefectDojo 3.6 removes
        page = _settings_pair("add_api_scan_configuration", "view_api_scan_configurations").sub("", page)
        page = _settings_pair("new_tool_product", "all_tool_product").sub("", page)
        page, found = _settings_pair("add_engagement_presets", "engagement_presets").subn("", page)
        if not found:
            print("vulnagent_menu: no Engagement Presets found in this DefectDojo's asset pages", file=sys.stderr)
        if reports:
            page, found = builder.subn(lambda m: reports.menu(m[1], m[2]) + m[0], page, count=1)
            if not found:
                print("vulnagent_menu: no place for the reports in this DefectDojo's Reports menu", file=sys.stderr)
            pages.update(reports.PAGES)
        if mail:
            page, found = system_settings.subn(lambda m: m[0] + mail.menu(m[1], m[2]), page, count=1)
            if not found:
                print("vulnagent_menu: no place for the SMTP settings in this DefectDojo's Configuration menu", file=sys.stderr)
            pages.update(mail.PAGES)
        if certificate:
            # right after System Settings, so above the SMTP settings that were added there before
            page, found = system_settings.subn(lambda m: m[0] + certificate.menu(m[1], m[2]), page, count=1)
            if not found:
                print("vulnagent_menu: no place for Server Certificate in this DefectDojo's Configuration menu", file=sys.stderr)
            pages.update(certificate.PAGES)
            pages["dojo/dashboard.html"] += certificate.DASHBOARD  # says when it expires soon
        if cve:
            page, found = system_settings.subn(lambda m: m[0] + cve.menu(m[1], m[2]), page, count=1)
            if not found:
                print("vulnagent_menu: no place for CVE Data in this DefectDojo's Configuration menu", file=sys.stderr)
            pages.update(cve.PAGES)
        if actions:
            page, found = components.subn(lambda m: actions.tab(m[1]) + m[0], page, count=1)
            if not found:
                print("vulnagent_menu: no place for the tab Actions in this DefectDojo's asset pages", file=sys.stderr)
            pages.update(actions.PAGES)
        if ask:
            page, found = dashboard.subn(lambda m: m[0] + ask.entry(m[1]), page, count=1)
            if not found:
                print("vulnagent_menu: no place for Ask VulnAgent in this DefectDojo's menu", file=sys.stderr)
            page, found = system_settings.subn(lambda m: m[0] + ask.menu(m[1], m[2]), page, count=1)
            if not found:
                print("vulnagent_menu: no place for Ask VulnAgent in this DefectDojo's Configuration menu", file=sys.stderr)
            pages.update(ask.PAGES)
        with_text = page
        page = footer.sub(lambda m: text.sub("", m[0]), page, count=1)
        if page == with_text:
            print("vulnagent_menu: no text found in this DefectDojo's footer", file=sys.stderr)
        page = _browser_tab(page)
        if page != shipped:
            pages["base.html"] = page
        pages.update(_logo_pages(templates[0]["DIRS"][0]))
        pages.update(_status_pages(templates[0]["DIRS"][0]))
        pages.update(_endpoints_page(templates[0]["DIRS"][0]))
        pages.update(_finding_groups_page(templates[0]["DIRS"][0]))
        pages.update(_finding_pages(templates[0]["DIRS"][0]))
        pages.update(_asset_page(templates[0]["DIRS"][0]))
        options = templates[0]["OPTIONS"]
        loaders = options["loaders"]
        if loaders[0][0] == "django.template.loaders.cached.Loader":  # always, except in debug mode
            loaders = loaders[0][1]
        options["context_processors"].append("dojo.settings.vulnagent_menu.machines")
        options["context_processors"].append("dojo.settings.vulnagent_menu.critical_machines")
        options["context_processors"].append("dojo.settings.vulnagent_menu.group_findings")
        if certificate:
            options["context_processors"].append("dojo.settings.vulnagent_certificate.context")
        if ask:
            options["context_processors"].append("dojo.settings.vulnagent_ask.context")
        options.setdefault("builtins", []).append("dojo.settings.vulnagent_menu")  # for the filter
        loaders.insert(0, ("django.template.loaders.locmem.Loader", pages))
    except (OSError, LookupError, TypeError, AttributeError) as e:
        print(f"vulnagent_menu: nothing added to DefectDojo's pages: {e!r}", file=sys.stderr)


if "TEMPLATES" in globals():
    _report_pages, _mail_page, _action_pages, _ask_pages, _certificate_page, _cve_page = (
        _reports(), _mail(globals().get("EMAIL_BACKEND")), _actions(), _ask(), _certificate(), _cve())
    _add(TEMPLATES, _report_pages, _mail_page, _action_pages, _ask_pages, _certificate_page, _cve_page)  # noqa: F821
    for _pages in filter(None, (_report_pages, _mail_page, _action_pages, _ask_pages, _certificate_page, _cve_page)):
        EXTRA_URL_PATTERNS = [*globals().get("EXTRA_URL_PATTERNS", ()), *_pages.urls(globals().get("URL_PREFIX", ""))]
    if _mail_page:
        EMAIL_BACKEND = _mail_page.BACKEND
    if "MIDDLEWARE" in globals():
        MIDDLEWARE = [*MIDDLEWARE, "dojo.settings.vulnagent_menu.KeepFindings"]  # noqa: F821
        if _certificate_page:
            MIDDLEWARE += ["dojo.settings.vulnagent_certificate.Uploads"]
    if _certificate_page and "ALLOWED_HOSTS" in globals():
        ALLOWED_HOSTS = _certificate_page.Hosts(ALLOWED_HOSTS)  # noqa: F821
    if "INSTALLED_APPS" in globals():
        INSTALLED_APPS = ("dojo.settings.vulnagent_menu", *INSTALLED_APPS)  # noqa: F821
else:
    try:
        from django.template import Library
        register = Library()
        register.filter("vulnagent_status", engagement_status)
        rename_organizations()
    except ImportError:  # the tests run without Django
        pass
