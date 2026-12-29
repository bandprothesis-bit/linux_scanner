"""The tab Actions on each machine's page: ask its agent to scan now, install the security updates,
restart, or run the hardening check.

- For administrators (superusers) only. Others don't see the tab, and are refused at its address.
- Nothing connects to the machines. The Windows agent (windows/vulnagent-win.ps1 -CheckActions) asks
  every 5 minutes, with the key and over the connection that it uses for its uploads.
- The answer holds only the name of one of the ACTIONS. What the name means is written in the agent,
  so nobody can send a command of their own from here, not even with this server in their hands.
- An action is given out once. If no agent takes it in time it expires, so that a machine that was
  switched off doesn't restart when somebody turns it on the next morning.
- Everything stays in the table vulnagent_actions: who asked for what, when, and how it ended. It
  survives the deletion of the machine, and is in every backup.

All agents have the same key. Whoever has it can take away the actions of any machine in the agents'
groups, or report a false result. It can't ask for an action: only the page can, which needs an
administrator's session.

vulnagent_menu.py loads this file while DefectDojo reads its settings, so nothing from Django may be
imported at the top.
"""
import json
import logging

logger = logging.getLogger("dojo.vulnagent_actions")

URL_NAME, LOG_URL_NAME = "vulnagent_actions", "vulnagent_actions_log"
TAB = "vulnagent-actions"
AGENT_USER = "vulnagent"  # setup.sh creates it. An administrator's key works too, as for the uploads

# name: (button, what it does, hours until it expires). The agent knows the same names.
ACTIONS = {
    "scan": ("Scan now", "Looks for missing updates, outdated software and AI agents, as every night. Installs nothing.", 24),
    "updates": ("Install security updates", "Installs the missing Windows security updates, then scans. Doesn't restart the computer: the result says if a restart is needed.", 24),
    "restart": ("Restart", "Restarts the computer. People signed in to it see a message 5 minutes before, then their programs are closed.", 1),
    "hardening": ("Run hardening check", "Compares the settings with the Microsoft security baseline. Changes nothing.", 24),
}
# state: (text, color of the label)
STATES = {
    "waiting": ("Waiting for the agent", "info"), "running": ("Running", "primary"), "done": ("Done", "success"),
    "partial": ("Partly done", "warning"), "failed": ("Failed", "danger"), "cancelled": ("Cancelled", "default"),
    "expired": ("Expired: the agent didn't ask in time", "default"), "lost": ("No answer from the agent", "warning"),
}
RESULTS = ("running", "done", "partial", "failed")  # what an agent may report
LOST_HOURS = 6  # the agent stops an action after 4 hours
ONLINE_MINUTES = 15  # the agents ask every 5 minutes
LOG_LENGTH = 2000
FIRST_VERSION = "1.2.0"  # the first agent that asks for actions

SCHEMA = """
CREATE TABLE IF NOT EXISTS vulnagent_actions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, product_id integer NOT NULL, machine text NOT NULL,
    action text NOT NULL, state text NOT NULL DEFAULT 'waiting', asked_by text NOT NULL,
    asked_at timestamptz NOT NULL DEFAULT now(), taken_at timestamptz, finished_at timestamptz,
    message text NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS vulnagent_actions_product ON vulnagent_actions (product_id, id);
CREATE TABLE IF NOT EXISTS vulnagent_agents (
    product_id integer PRIMARY KEY, seen timestamptz NOT NULL, version text NOT NULL, refuses text NOT NULL);
"""


class ActionError(Exception):
    """A problem to show to the administrator, in one or two sentences."""


# ---------------------------------------------------------------- the tables

def _query(sql, values=None):
    """Run one statement. The rows it returns, as dicts."""
    from django.db import connection  # noqa: PLC0415
    with connection.cursor() as cursor:
        cursor.execute(sql, values)
        if cursor.description is None:
            return []
        names = [column[0] for column in cursor.description]
        return [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]


def _prepare(product_id=None):
    """Inside a transaction. Makes the tables the first time, lets only one request at a time work on
    a machine, and closes what took too long."""
    # not to_regclass: within a transaction that keeps saying no after another request has made them
    made = "SELECT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'vulnagent_agents') AS made"
    if not _query(made)[0]["made"]:
        _query("SELECT pg_advisory_xact_lock(hashtext('vulnagent_actions'), 0)")  # two requests can't both make them
        if not _query(made)[0]["made"]:  # the other request may have: again would lock against requests that use them
            _query(SCHEMA)
    if product_id is not None:
        _query("SELECT pg_advisory_xact_lock(hashtext('vulnagent_actions'), %s)", [product_id])
    # only this machine's, so that requests of different machines don't wait for each other
    where, values = ("AND product_id = %s ", [product_id]) if product_id is not None else ("", [])
    for name, (_, _, hours) in ACTIONS.items():
        _query("UPDATE vulnagent_actions SET state = 'expired', finished_at = now() WHERE state = 'waiting' "
               f"{where}AND action = %s AND asked_at < now() - make_interval(hours => %s)", [*values, name, hours])
    _query("UPDATE vulnagent_actions SET state = 'lost', finished_at = now() WHERE state = 'running' "
           f"{where}AND taken_at < now() - make_interval(hours => %s)", [*values, LOST_HOURS])


def agent_of(product_id):
    """When the machine's agent last asked, or None if it never did."""
    rows = _query("SELECT seen, version, refuses, seen > now() - make_interval(mins => %s) AS online "
                  "FROM vulnagent_agents WHERE product_id = %s", [ONLINE_MINUTES, product_id])
    return {**rows[0], "refuses": json.loads(rows[0]["refuses"])} if rows else None


def ask(product, action, user):
    """An administrator wants this done."""
    from django.db import transaction  # noqa: PLC0415
    if action not in ACTIONS:
        msg = "There is no such action."
        raise ActionError(msg)
    with transaction.atomic():
        _prepare(product.id)
        agent = agent_of(product.id)
        if agent is None:
            msg = "This computer's agent doesn't ask for actions yet."
            raise ActionError(msg)
        if action in agent["refuses"]:
            raise ActionError(agent["refuses"][action])
        if _query("SELECT 1 FROM vulnagent_actions WHERE product_id = %s AND action = %s AND state IN ('waiting', 'running')",
                  [product.id, action]):
            msg = f"\"{ACTIONS[action][0]}\" is already waiting or running on this computer."
            raise ActionError(msg)
        number = _query("INSERT INTO vulnagent_actions (product_id, machine, action, asked_by) VALUES (%s, %s, %s, %s) RETURNING id",
                        [product.id, product.name, action, user.username])[0]["id"]
    logger.info("action %s: %s on %s, asked by %s", number, action, product.name, user.username)


def cancel(product, number, user):
    """Take back what no agent has taken yet."""
    from django.db import transaction  # noqa: PLC0415
    with transaction.atomic():
        _prepare(product.id)
        if not _query("UPDATE vulnagent_actions SET state = 'cancelled', finished_at = now(), message = %s "
                      "WHERE id = %s AND product_id = %s AND state = 'waiting' RETURNING id",
                      [f"Cancelled by {user.username}.", number, product.id]):
            msg = "Too late to cancel: the agent has already taken this action, or it is over."
            raise ActionError(msg)
    logger.info("action %s on %s cancelled by %s", number, product.name, user.username)


def take(product, version, refuses):
    """The machine's agent asks what to do. Its oldest waiting action, or None."""
    from django.db import transaction  # noqa: PLC0415
    with transaction.atomic():
        _prepare(product.id)
        _query("INSERT INTO vulnagent_agents VALUES (%s, now(), %s, %s) ON CONFLICT (product_id) "
               "DO UPDATE SET seen = EXCLUDED.seen, version = EXCLUDED.version, refuses = EXCLUDED.refuses",
               [product.id, version, json.dumps(refuses)])
        rows = _query("UPDATE vulnagent_actions SET state = 'running', taken_at = now() WHERE id = "
                      "(SELECT min(id) FROM vulnagent_actions WHERE product_id = %s AND state = 'waiting') "
                      "RETURNING id, action AS name, asked_by", [product.id])
    if rows:
        logger.info("action %s: %s taken by the agent of %s", rows[0]["id"], rows[0]["name"], product.name)
    return rows[0] if rows else None


def report(product, number, state, message):
    """The machine's agent says how it went. False if it has no such action running."""
    from django.db import transaction  # noqa: PLC0415
    with transaction.atomic():
        _prepare(product.id)
        # a late answer is still better than none
        found = _query("UPDATE vulnagent_actions SET state = %s, message = %s, finished_at = CASE WHEN %s THEN NULL ELSE now() END "
                       "WHERE id = %s AND product_id = %s AND state IN ('running', 'lost') RETURNING id",
                       [state, message, state == "running", number, product.id])
    if found:
        logger.info("action %s on %s: %s", number, product.name, state)
    return bool(found)


def log(product_id=None):
    """What was asked for, the latest first."""
    where, values = ("WHERE product_id = %s ", [product_id]) if product_id is not None else ("", [])
    rows = _query(f"SELECT * FROM vulnagent_actions {where}ORDER BY id DESC LIMIT %s", [*values, LOG_LENGTH])
    for row in rows:
        row["label"] = ACTIONS[row["action"]][0] if row["action"] in ACTIONS else row["action"]
        row["state_text"], row["color"] = STATES.get(row["state"], (row["state"], "default"))
        row["open"] = row["state"] in {"waiting", "running"}
    return rows


# ---------------------------------------------------------------- for the agents

def _text(value, length):
    return str(value or "").replace("\0", "")[:length]  # PostgreSQL can't store the character 0


def clean_question(data):
    """What an agent sends when it asks: (machine, version, {action: why it refuses it}), or None."""
    if not isinstance(data, dict) or not isinstance(data.get("machine"), str) or not data["machine"]:
        return None
    refuses = data.get("refuses")
    refuses = {name: _text(why, 500) for name, why in refuses.items() if name in ACTIONS} if isinstance(refuses, dict) else {}
    return _text(data["machine"], 255), _text(data.get("version"), 20), refuses


def clean_result(data):
    """What an agent sends when it is done: (machine, state, message), or None."""
    if not isinstance(data, dict) or not isinstance(data.get("machine"), str) or data.get("state") not in RESULTS:
        return None
    return _text(data["machine"], 255), data["state"], _text(data.get("message"), 4000)


def _answer(request, number=None):
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415
    from rest_framework.response import Response  # noqa: PLC0415
    if request.user.username != AGENT_USER and not request.user.is_superuser:
        return Response({"detail": f"Only the key of the user {AGENT_USER} may ask for actions."}, status=403)
    asked = clean_question(request.data) if number is None else clean_result(request.data)
    if asked is None:
        return Response({"detail": "This is not what a vulnagent sends."}, status=400)
    product = get_authorized_products("view", user=request.user).filter(name=asked[0]).first()
    if product is None:
        return Response({"detail": "No machine with this name in the groups of this key."}, status=404)
    if number is None:
        return Response({"action": take(product, *asked[1:])})
    if not report(product, int(number), *asked[1:]):
        return Response({"detail": "This machine has no such action running."}, status=409)
    return Response({"ok": True})


def _api(request, number=None):
    """Only with an API key: a browser's session is not accepted, so no other site can use one."""
    from rest_framework.authentication import TokenAuthentication  # noqa: PLC0415
    from rest_framework.decorators import api_view, authentication_classes, permission_classes  # noqa: PLC0415
    from rest_framework.permissions import IsAuthenticated  # noqa: PLC0415
    from rest_framework.settings import api_settings  # noqa: PLC0415
    # DefectDojo's own class, which also refuses expired keys. None when API keys are switched off
    by_key = [c for c in api_settings.DEFAULT_AUTHENTICATION_CLASSES if issubclass(c, TokenAuthentication)]
    view = api_view(["POST"])(authentication_classes(by_key)(permission_classes([IsAuthenticated])(_answer)))
    return view(request, number=number)


# ---------------------------------------------------------------- the pages

def _page(request, pid):
    from django.contrib import messages  # noqa: PLC0415
    from django.core.exceptions import PermissionDenied  # noqa: PLC0415
    from django.db import transaction  # noqa: PLC0415
    from django.shortcuts import get_object_or_404, redirect, render  # noqa: PLC0415
    from dojo.models import Product  # noqa: PLC0415
    from dojo.utils import Product_Tab, get_page_items  # noqa: PLC0415
    if not request.user.is_superuser:
        raise PermissionDenied
    product = get_object_or_404(Product, id=pid)
    if request.method == "POST":
        try:
            if request.POST.get("cancel", "").isdecimal():
                cancel(product, int(request.POST["cancel"]), request.user)
                messages.success(request, "Cancelled.", extra_tags="alert-success")
            else:
                ask(product, request.POST.get("action"), request.user)
                messages.success(request, "The agent does this when it asks the next time, usually within 5 minutes.", extra_tags="alert-success")
        except ActionError as e:
            messages.error(request, f"{e} Nothing was changed.", extra_tags="alert-danger")
        return redirect(URL_NAME, pid=product.id)
    with transaction.atomic():
        _prepare()
        agent, rows = agent_of(product.id), log(product.id)
    busy = {row["action"] for row in rows if row["open"]}
    buttons = [{"name": name, "label": label, "about": about, "hours": hours, "busy": name in busy,
                "refused": agent["refuses"].get(name) if agent else None} for name, (label, about, hours) in ACTIONS.items()]
    return render(request, "vulnagent/actions.html", {
        "product": product, "product_tab": Product_Tab(product, title="Actions", tab=TAB), "agent": agent, "buttons": buttons,
        "busy": bool(busy), "log": get_page_items(request, rows, 25), "first_version": FIRST_VERSION})


def _log_page(request):
    from django.core.exceptions import PermissionDenied  # noqa: PLC0415
    from django.db import transaction  # noqa: PLC0415
    from django.shortcuts import render  # noqa: PLC0415
    from dojo.models import Product  # noqa: PLC0415
    from dojo.utils import add_breadcrumb, get_page_items  # noqa: PLC0415
    if not request.user.is_superuser:
        raise PermissionDenied
    with transaction.atomic():
        _prepare()
        rows = log()
    existing = set(Product.objects.filter(id__in={row["product_id"] for row in rows}).values_list("id", flat=True))
    for row in rows:
        row["exists"] = row["product_id"] in existing
    add_breadcrumb(title="Actions on all machines", top_level=False, request=request)
    return render(request, "vulnagent/actions_log.html", {
        "all_machines": True, "busy": any(row["open"] for row in rows), "log": get_page_items(request, rows, 25), "length": LOG_LENGTH})


def urls(prefix=""):
    from django.urls import re_path  # noqa: PLC0415
    from django.views.decorators.cache import never_cache  # noqa: PLC0415
    from django.views.decorators.csrf import csrf_exempt  # noqa: PLC0415
    api = csrf_exempt(never_cache(_api))  # it takes no session, see there
    return [
        re_path(rf"^{prefix}product/(?P<pid>\d{{1,9}})/actions$", never_cache(_page), name=URL_NAME),
        re_path(rf"^{prefix}veltrix/actions$", never_cache(_log_page), name=LOG_URL_NAME),
        re_path(rf"^{prefix}vulnagent/actions$", never_cache(_log_page)),  # its old address, for bookmarks
        # the agents that are installed ask here: don't rename these two
        re_path(rf"^{prefix}api/v2/vulnagent/actions/take/$", api),
        re_path(rf"^{prefix}api/v2/vulnagent/actions/(?P<number>\d{{1,18}})/result/$", api),
    ]


def tab(indent):
    """The tab, which looks like the others of an asset. If the page is missing for any reason, so is
    the tab: a {% url %} that finds nothing would otherwise break every page of an asset."""
    return (f"{indent}{{% if request.user.is_superuser %}}{{% url '{URL_NAME}' product_tab.product.id as vulnagent_actions %}}{{% if vulnagent_actions %}}\n"
            f"{indent}<li role=\"presentation\"{{% if product_tab.tab == '{TAB}' %}} class=\"active\"{{% endif %}}>\n"
            f'{indent}    <a href="{{{{ vulnagent_actions }}}}" data-testid="product-tab-vulnagent-actions">\n'
            f'{indent}        <span class="fa-solid fa-bolt" aria-hidden="true"></span>\n'
            f'{indent}        <span class="hidden-xs">Actions</span>\n'
            f"{indent}    </a>\n"
            f"{indent}</li>\n"
            f"{indent}{{% endif %}}{{% endif %}}\n")


LOG = """{% if log.paginator.count %}
<div class="clearfix">{% include "dojo/paging_snippet.html" with page=log page_size=True %}</div>
<div class="table-responsive panel panel-default">
    <table id="vulnagent-actions-log" class="table table-condensed table-striped">
        <thead><tr>
            {% if all_machines %}<th scope="col">Machine</th>{% endif %}
            <th scope="col">Action</th><th scope="col">Asked by</th><th scope="col">Asked</th>
            <th scope="col">Started</th><th scope="col">Finished</th><th scope="col">Result</th>
        </tr></thead>
        <tbody>{% for a in log %}<tr>
            {% if all_machines %}<td>{% if a.exists %}<a href="{% url 'vulnagent_actions' a.product_id %}">{{ a.machine }}</a>{% else %}{{ a.machine }} (deleted){% endif %}</td>{% endif %}
            <td><b>{{ a.label }}</b></td>
            <td>{{ a.asked_by }}</td>
            <td>{{ a.asked_at|date:"Y-m-d H:i" }}</td>
            <td>{{ a.taken_at|date:"Y-m-d H:i" }}</td>
            <td>{{ a.finished_at|date:"Y-m-d H:i" }}</td>
            <td><span class="label label-{{ a.color }}">{{ a.state_text }}</span>
                {% if a.state == "waiting" and not all_machines %}<form method="post" style="display: inline">{% csrf_token %}<button class="btn btn-xs btn-default" name="cancel" value="{{ a.id }}">Cancel</button></form>{% endif %}
                {% if a.message %}<div style="white-space: pre-wrap; overflow-wrap: anywhere; margin-top: 4px">{{ a.message }}</div>{% endif %}</td>
        </tr>{% endfor %}</tbody>
    </table>
</div>
{% else %}<p id="vulnagent-no-actions">Nothing yet.</p>{% endif %}
{% if busy %}<script>setTimeout(function () { location.reload(); }, 30000);</script>{% endif %}
"""

PAGE = """{% extends "base.html" %}
{% block content %}
{{ block.super }}
<div class="row"><div class="col-md-12">
<h3>Actions</h3>
{% if not agent %}
<div class="alert alert-warning" role="alert" id="vulnagent-agent-status"><b>This computer doesn't ask for actions yet.</b> It needs version {{ first_version }} or later of the Windows agent: install the new vulnagent.msi over the old one. The buttons work about 5 minutes after that, once the computer has reported a scan. Linux agents can't do this yet.</div>
{% elif agent.online %}<p id="vulnagent-agent-status"><b>The agent is online.</b> It last asked {{ agent.seen|timesince }} ago (version {{ agent.version }}).</p>
{% else %}<div class="alert alert-warning" role="alert" id="vulnagent-agent-status"><b>The agent last asked {{ agent.seen|timesince }} ago.</b> The computer is probably switched off, or can't reach this server. What you ask for now waits until it is back, but not longer than the time below.</div>
{% endif %}
<div class="table-responsive panel panel-default">
    <table class="table" id="vulnagent-actions"><tbody>
    {% for b in buttons %}<tr>
        <td style="width: 1%; white-space: nowrap"><form method="post"{% if b.name == "restart" %} onsubmit="return confirm(this.dataset.question)" data-question="Restart {{ product.name }}? People signed in to it get 5 minutes to save their work, then it restarts."{% endif %}>{% csrf_token %}
            <button class="btn {% if b.name == 'restart' %}btn-danger{% else %}btn-primary{% endif %}" style="width: 100%" name="action" value="{{ b.name }}"{% if not agent or b.busy or b.refused %} disabled{% endif %}>{{ b.label }}</button></form></td>
        <td>{{ b.about }}{% if b.busy %} <b>Already waiting or running.</b>{% endif %}
            {% if b.refused %}<br><b>Not possible on this computer:</b> {{ b.refused }}{% else %}<br><span class="text-muted">Waits up to {{ b.hours }} hour{{ b.hours|pluralize }} for the computer.</span>{% endif %}</td>
    </tr>{% endfor %}
    </tbody></table>
</div>
<h4>Log</h4>
{% include "vulnagent/actions_table.html" %}
<p class="text-muted">Times are in {% now "T" %}. The results are what the agent reports. <a href="{% url 'vulnagent_actions_log' %}">Actions on all machines</a></p>
</div></div>
{% endblock %}
"""

LOG_PAGE = """{% extends "base.html" %}
{% block content %}
{{ block.super }}
<div class="row"><div class="col-md-12">
<h3>Actions on all machines</h3>
{% include "vulnagent/actions_table.html" %}
<p class="text-muted">The last {{ length }} at most. To ask for one, open a machine and its tab Actions. Times are in {% now "T" %}. The results are what the agents report.</p>
</div></div>
{% endblock %}
"""
PAGES = {"vulnagent/actions.html": PAGE, "vulnagent/actions_log.html": LOG_PAGE, "vulnagent/actions_table.html": LOG}
