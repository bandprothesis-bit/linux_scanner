"""The page Configuration > CVE Data, with the button "Check CVEs now".

The CVE data job (enrich/enrich-dojo.py) runs once a day on the server itself, outside of
DefectDojo's containers, with a user of its own. This page, for administrators (superusers), asks for
a run at any time and shows how the last one went:

- FOLDER is the job's state folder on the server. This container can write one file in it, request,
  and only a new number goes into that. systemd on the server watches the file and starts the job
  (enrich/enrich-dojo.path). So the page can start this one job and nothing else, and can't tell it
  what to do.
- The job then downloads all its lists again, also those it saved an hour ago, and writes into
  state.json how far it is, where each list came from and how many findings it changed.

vulnagent_menu.py loads this file while DefectDojo reads its settings, so nothing from Django may be
imported at the top.
"""
import json
import logging
import os
import secrets
import time
from datetime import datetime, timezone

logger = logging.getLogger("dojo.vulnagent_cve")

URL_NAME = "vulnagent_cve_data"
FOLDER = "/run/vulnagent-cve"  # the same as in docker-compose.yml
START = 60  # seconds for the job to start
SILENT = 20 * 60  # seconds without a sign of life until a run counts as broken off; a download may take long
ABOUT = {  # the names that enrich-dojo.py uses
    "Microsoft": "Which CVEs each missing Windows update (KB) fixes, and which of them are exploited",
    "CISA KEV": "CVEs that attackers already use, and ransomware",
    "EPSS": "How likely a CVE is to be exploited in the next 30 days",
    "Exploit-DB": "Whether public exploit code exists",
}


class NotPossible(Exception):
    """Why the job can't be asked, for the administrator."""


def _time(value):
    try:
        return datetime.fromtimestamp(value, timezone.utc) if value else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _dict(value):
    return value if isinstance(value, dict) else {}


def status(now=None):
    """What the page shows. "phase" is off, waiting, running, stuck (asked, but it didn't start) or idle."""
    now = now or time.time()
    path = os.path.join(FOLDER, "request")
    if not os.path.isfile(path) or not os.access(path, os.W_OK):
        return {"phase": "off"}
    try:
        with open(os.path.join(FOLDER, "state.json"), encoding="utf-8") as f:
            state = _dict(json.load(f))
    except (OSError, ValueError):  # it has not run yet
        state = {}
    try:
        with open(path, encoding="ascii") as f:
            number = f.read(100).strip()
        asked_for = now - os.path.getmtime(path)
    except (OSError, ValueError):
        number, asked_for = "", 0
    running, last = _dict(state.get("running")), _dict(state.get("last"))
    seen = running.get("seen")
    if running and isinstance(seen, (int, float)) and now - seen < SILENT:
        phase = "running"
    elif number and number != state.get("answered"):
        phase = "waiting" if asked_for < START else "stuck"
    else:
        phase = "idle"
    found = {"phase": phase, "step": running.get("step"), "daily": not running.get("asked"), "started": _time(running.get("started")),
             "broken_off": bool(running) and phase != "running"}
    if last:
        found["last"] = {**last, "finished": _time(last.get("finished"))}
        # in the order of ABOUT
        sources = {s.get("name"): s for s in last.get("sources") or [] if isinstance(s, dict)}
        found["sources"] = [{**sources[name], "about": about, "time": _time(sources[name].get("time")), "where": sources[name].get("from")}
                            for name, about in ABOUT.items() if name in sources]
        found["missing"] = any(s["where"] == "nowhere" for s in found["sources"])
        priority = _dict(last.get("priority"))
        found["priorities"] = [(n, text, priority.get(n, 0)) for n, text in
                               (("1", "Patch now"), ("2", "Patch soon"), ("3", "Normal patch cycle"))] if priority else []
    return found


def ask():
    """Ask the job for a run."""
    if status()["phase"] in {"waiting", "running"}:
        msg = "A check is running already."
        raise NotPossible(msg)
    try:
        # never creates it: without the file nobody is watching. Closing it is what starts the job.
        with open(os.open(os.path.join(FOLDER, "request"), os.O_WRONLY | os.O_TRUNC), "wb") as f:
            f.write(secrets.token_hex(8).encode())
    except OSError as e:
        logger.exception("the CVE data job can't be asked")
        msg = f"The CVE data job can't be reached ({type(e).__name__}). Run sudo ./setup.sh on the server."
        raise NotPossible(msg) from None


def _page(request):
    from django.contrib import messages  # noqa: PLC0415
    from django.core.exceptions import PermissionDenied  # noqa: PLC0415
    from django.shortcuts import redirect, render  # noqa: PLC0415
    from dojo.utils import add_breadcrumb  # noqa: PLC0415
    if not request.user.is_superuser:  # like DefectDojo's System Settings
        raise PermissionDenied
    if request.method == "POST":
        try:
            ask()
            logger.info("CVE check asked for by %s", request.user.username)
        except NotPossible as e:
            messages.error(request, str(e), extra_tags="alert-danger")
        return redirect(URL_NAME)
    add_breadcrumb(title="CVE data", top_level=False, request=request)
    return render(request, "vulnagent/cve_data.html", {"s": status()})


def urls(prefix=""):
    from django.urls import re_path  # noqa: PLC0415
    from django.views.decorators.cache import never_cache  # noqa: PLC0415
    return [re_path(rf"^{prefix}system_settings/cve_data$", never_cache(_page), name=URL_NAME)]


def menu(indent, attributes):
    """The entry for the Configuration menu, like the one of vulnagent_mail.py."""
    return (f"{indent}{{% url '{URL_NAME}' as vulnagent_cve %}}{{% if vulnagent_cve %}}"
            f'<a href="{{{{ vulnagent_cve }}}}"{attributes}>CVE Data</a>{{% endif %}}\n')


TEMPLATE = """{% extends "base.html" %}
{% block content %}
{{ block.super }}
<hr>
<div class="row"><div class="col-md-12">
<style>.vulnagent-cve p { margin: .5rem 0 1rem; } .vulnagent-cve form { margin: 1rem 0; }</style>
<div class="vulnagent-cve">
<h3>CVE Data</h3>
<p>Every day at about 06:30 this server compares the open findings with four public lists and marks what to patch first. The button does it now, and downloads all four lists again.</p>
{% if s.phase == "off" %}
<div class="alert alert-warning" role="alert" id="vulnagent-cve-status">The CVE data job isn't installed on this server, or it is older than this page. Run <code>sudo ./setup.sh</code> on the server. If it was switched off, set <code>CVE_DATA=true</code> in <code>.env</code> first.</div>
{% else %}
<form method="post">{% csrf_token %}<button class="btn btn-primary" type="submit" name="check"{% if s.phase == "waiting" or s.phase == "running" %} disabled{% endif %}>Check CVEs now</button></form>
{% if s.phase == "waiting" %}<div class="alert alert-info" role="status" id="vulnagent-cve-status"><b>Starting the check.</b></div>
{% elif s.phase == "running" %}<div class="alert alert-info" role="status" id="vulnagent-cve-status"><b>{% if s.daily %}The daily check is running{% else %}Checking{% endif %}</b> since {{ s.started|date:"H:i" }}. {{ s.step }}. This usually takes a minute or two, and goes on if you leave this page.</div>
{% elif s.phase == "stuck" %}<div class="alert alert-danger" role="alert" id="vulnagent-cve-status"><b>The check didn't start.</b> See <code>systemctl status enrich-dojo.path enrich-dojo.service</code> on the server, or run <code>sudo ./setup.sh</code> there.</div>
{% elif s.broken_off %}<div class="alert alert-warning" role="alert" id="vulnagent-cve-status"><b>The check that started at {{ s.started|date:"Y-m-d H:i" }} broke off</b>, for example because the server was restarted. Start it again.</div>
{% endif %}

<h4>Last check</h4>
{% if s.last %}
<p id="vulnagent-cve-last">
{% if s.last.result == "ok" %}<span class="label label-success">Done</span>{% elif s.last.result == "partly" %}<span class="label label-warning">Some findings not updated</span>{% else %}<span class="label label-danger">Failed</span>{% endif %}
{{ s.last.finished|date:"Y-m-d H:i" }} ({% now "T" %}), {% if s.last.asked %}asked for on this page{% else %}started by the server{% endif %}.
{% if s.last.result != "failed" %}Open findings compared: {{ s.last.findings }}. Changed: {{ s.last.updated }}.{% if s.last.failed %} Could not be updated: {{ s.last.failed }}, see <code>journalctl -u enrich-dojo -n 40</code> on the server.{% endif %}{% endif %}</p>
{% if s.last.result == "failed" %}<div class="alert alert-danger" role="alert" id="vulnagent-cve-problem" style="overflow-wrap: anywhere">{% if s.missing %}<b>No finding was changed</b>, because without every list a finding could wrongly look harmless. The table says which list is missing.{% else %}{{ s.last.problem }}{% endif %}</div>{% endif %}
{% if s.sources %}
<div class="table-responsive panel panel-default">
<table class="table table-condensed" id="vulnagent-cve-sources">
    <thead><tr><th scope="col">Source</th><th scope="col">What it adds</th><th scope="col">CVEs in it</th><th scope="col">Downloaded</th><th scope="col">Result</th></tr></thead>
    <tbody>{% for x in s.sources %}<tr>
        <td><b>{{ x.name }}</b></td>
        <td>{{ x.about }}</td>
        <td>{{ x.size|default_if_none:"" }}</td>
        <td>{{ x.time|date:"Y-m-d H:i" }}</td>
        <td style="overflow-wrap: anywhere">{% if x.where == "download" %}<span class="label label-success">New copy</span>{% elif x.where == "saved" %}<span class="label label-default">Saved copy</span>{% elif x.where == "old copy" %}<span class="label label-warning">Not reached, saved copy used</span> {{ x.problem }}{% elif x.where == "off" %}<span class="label label-default">Off</span> in /etc/enrich-dojo/enrich.json{% else %}<span class="label label-danger">Not available</span> {{ x.problem }}{% endif %}</td>
    </tr>{% endfor %}</tbody>
</table>
</div>
{% endif %}
{% if s.priorities %}
<div class="table-responsive panel panel-default">
<table class="table table-condensed" id="vulnagent-cve-priorities">
    <thead><tr><th scope="col">Priority</th><th scope="col">Meaning</th><th scope="col">Open findings</th></tr></thead>
    <tbody>{% for n, meaning, count in s.priorities %}<tr>
        <td><a href="{% url 'open_findings' %}?tags=priority-{{ n }}"><b>priority-{{ n }}</b></a></td><td>{{ meaning }}</td><td>{{ count }}</td>
    </tr>{% endfor %}</tbody>
</table>
</div>
{% endif %}
{% else %}<p id="vulnagent-cve-last">It has not run yet.</p>{% endif %}
<p>This rates the findings that are here already. To look for new vulnerabilities on a machine, open the machine and choose <b>Actions</b>, <b>Scan now</b>, and check the CVEs after that. The lists are compared on this server: nothing about your machines is sent to anybody.</p>
{% if s.phase == "waiting" or s.phase == "running" %}<script>setTimeout(function () { location.reload(); }, {% if s.phase == "waiting" %}2000{% else %}5000{% endif %});</script>{% endif %}
{% endif %}
</div>
</div></div>
{% endblock %}
"""
PAGES = {"vulnagent/cve_data.html": TEMPLATE}
