"""Ten changes to DefectDojo's pages, for which it has no setting:

- "AI-Agents" in the Findings menu: the open findings with the tag ai-agent.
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

They are made in memory each time DefectDojo starts, to the page templates of the version that
is running, and Django finds them before DefectDojo's own. If a later version changes a page so
that there is no place for a change, that part stays as DefectDojo ships it.

setup.sh loads this file from local_settings.py. DefectDojo's settings run it in their own
scope, which is where TEMPLATES and INSTALLED_APPS come from. Django also imports it as a module:
as an app, for rename_organizations(), and for machines(), critical_machines() and
engagement_status().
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


TAB_NAME = "VulnAgent"


def _browser_tab(page):
    """base.html with our name in the title and a new address for the icon. Browsers remember a tab
    icon by its address: Chromium went on showing DefectDojo's after the file had changed."""
    page, found = re.subn(r"(<title>(?:(?!</title>).)*?)\bDefectDojo\b", r"\g<1>" + TAB_NAME, page, count=1, flags=re.S)
    if not found:
        print("vulnagent_menu: no name found in the title of this DefectDojo's pages", file=sys.stderr)
    page, found = re.subn(r"""(\{% static (["'])dojo/img/favicon\.(?:svg|png)\2 %\})(?=["'])""", r"\1?v=vulnagent", page)
    if not found:
        print("vulnagent_menu: no tab icon found in this DefectDojo's pages", file=sys.stderr)
    return page


def _add(templates):
    # the link is a copy of the one to "Risk Accepted Findings", so it looks the same
    beside = re.compile(
        r"""^([ \t]*)<a href="\{% url 'accepted_findings' %\}"([^>\n]*)>[^\n]*</a>[ \t]*\n""", re.M)
    link = r"""\g<0>\1<a href="{% url 'open_findings' %}?tags=ai-agent"\2>AI-Agents</a>""" + "\n"
    # the links right after "Active Engagements", up to the end of that menu
    others = re.compile(
        r"""^([ \t]*<a href="\{% url 'active_engagements' %\}"[^\n]*</a>[ \t]*\n)"""
        r"""(?:[ \t]*<a href="\{% url '\w+' %\}"[^\n]*</a>[ \t]*\n)+""", re.M)
    # the whole Endpoints menu: from its <div> to the </div> with the same indent
    endpoints = re.compile(
        r"""^([ \t]*)<div x-data="[^"\n]*">[ \t]*\n[ \t]*<a href="\{% url 'endpoint' %\}" @click"""
        r"""(?:(?!^\1</div>).*\n)*?.*\{% url 'vulnerable_endpoints' %\}(?:(?!^\1</div>).*\n)*^\1</div>[ \t]*\n""", re.M)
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
        page, found = others.subn(r"\1", page, count=1)
        if not found:
            print("vulnagent_menu: no other entries found in this DefectDojo's Engagements menu", file=sys.stderr)
        page, found = endpoints.subn(endpoints_link, page, count=1)
        if not found:
            print("vulnagent_menu: no Endpoints menu found in this DefectDojo", file=sys.stderr)
        with_text = page
        page = footer.sub(lambda m: text.sub("", m[0]), page, count=1)
        if page == with_text:
            print("vulnagent_menu: no text found in this DefectDojo's footer", file=sys.stderr)
        page = _browser_tab(page)
        if page != shipped:
            pages["base.html"] = page
        pages.update(_status_pages(templates[0]["DIRS"][0]))
        pages.update(_endpoints_page(templates[0]["DIRS"][0]))
        options = templates[0]["OPTIONS"]
        loaders = options["loaders"]
        if loaders[0][0] == "django.template.loaders.cached.Loader":  # always, except in debug mode
            loaders = loaders[0][1]
        options["context_processors"].append("dojo.settings.vulnagent_menu.machines")
        options["context_processors"].append("dojo.settings.vulnagent_menu.critical_machines")
        options.setdefault("builtins", []).append("dojo.settings.vulnagent_menu")  # for the filter
        loaders.insert(0, ("django.template.loaders.locmem.Loader", pages))
    except (OSError, LookupError, TypeError, AttributeError) as e:
        print(f"vulnagent_menu: nothing added to DefectDojo's pages: {e!r}", file=sys.stderr)


if "TEMPLATES" in globals():
    _add(TEMPLATES)  # noqa: F821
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
