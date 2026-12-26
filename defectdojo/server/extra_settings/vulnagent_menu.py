"""Adds "AI-Agents" to the Findings menu: the open findings with the tag ai-agent.

DefectDojo has no setting for its menu. This takes the page template (base.html) of the
DefectDojo version that is running, each time it starts, adds the link in memory, and lets
Django find that copy before DefectDojo's own. If a later version changes the menu so that the
place for the link is not found, the menu stays as DefectDojo ships it.

setup.sh loads this file from local_settings.py. DefectDojo's settings run it in their own
scope, which is where TEMPLATES comes from.
"""
import os
import re
import sys


def _add_ai_agents(templates):
    # the link is a copy of the one to "Risk Accepted Findings", so it looks the same
    beside = re.compile(
        r"""^([ \t]*)<a href="\{% url 'accepted_findings' %\}"([^>\n]*)>[^\n]*</a>[ \t]*\n""", re.M)
    link = r"""\g<0>\1<a href="{% url 'open_findings' %}?tags=ai-agent"\2>AI-Agents</a>""" + "\n"
    try:
        with open(os.path.join(templates[0]["DIRS"][0], "base.html"), encoding="utf-8") as f:
            page, found = beside.subn(link, f.read(), count=1)
        if not found:
            print("vulnagent_menu: no place for AI-Agents in this DefectDojo's menu", file=sys.stderr)
            return
        loaders = templates[0]["OPTIONS"]["loaders"]
        if loaders[0][0] == "django.template.loaders.cached.Loader":  # always, except in debug mode
            loaders = loaders[0][1]
        loaders.insert(0, ("django.template.loaders.locmem.Loader", {"base.html": page}))
    except (OSError, LookupError, TypeError, AttributeError) as e:
        print(f"vulnagent_menu: AI-Agents not added to the menu: {e!r}", file=sys.stderr)


_add_ai_agents(TEMPLATES)  # noqa: F821
