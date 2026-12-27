"""Three changes to DefectDojo's pages, for which it has no setting:

- "AI-Agents" in the Findings menu: the open findings with the tag ai-agent.
- "Machines" on the dashboard: how many assets the signed-in user may see.
- No text at the bottom of the pages (version, documentation, license and copyright lines), only
  the logo. DefectDojo's license still applies: README.md links to it.

They are made in memory each time DefectDojo starts, to the page templates of the version that
is running, and Django finds them before DefectDojo's own. If a later version changes a page so
that there is no place for a change, that part stays as DefectDojo ships it.

setup.sh loads this file from local_settings.py. DefectDojo's settings run it in their own
scope, which is where TEMPLATES comes from. Django also imports it as a module, for machines().
"""
import os
import re
import sys

# The dashboard extends DefectDojo's own dashboard and puts one tile before the first.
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


def _add(templates):
    # the link is a copy of the one to "Risk Accepted Findings", so it looks the same
    beside = re.compile(
        r"""^([ \t]*)<a href="\{% url 'accepted_findings' %\}"([^>\n]*)>[^\n]*</a>[ \t]*\n""", re.M)
    link = r"""\g<0>\1<a href="{% url 'open_findings' %}?tags=ai-agent"\2>AI-Agents</a>""" + "\n"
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
        with_text = page
        page = footer.sub(lambda m: text.sub("", m[0]), page, count=1)
        if page == with_text:
            print("vulnagent_menu: no text found in this DefectDojo's footer", file=sys.stderr)
        if page != shipped:
            pages["base.html"] = page
        options = templates[0]["OPTIONS"]
        loaders = options["loaders"]
        if loaders[0][0] == "django.template.loaders.cached.Loader":  # always, except in debug mode
            loaders = loaders[0][1]
        options["context_processors"].append("dojo.settings.vulnagent_menu.machines")
        loaders.insert(0, ("django.template.loaders.locmem.Loader", pages))
    except (OSError, LookupError, TypeError, AttributeError) as e:
        print(f"vulnagent_menu: nothing added to DefectDojo's pages: {e!r}", file=sys.stderr)


if "TEMPLATES" in globals():
    _add(TEMPLATES)  # noqa: F821
