"""The tab Actions on each machine's page: ask its agent to scan now, install the security updates,
restart, run the hardening check, apply the safe hardening or undo it.

- For administrators (superusers) only. Others don't see the tab, and are refused at its address.
- Nothing connects to the machines. The Windows agent (windows/vulnagent-win.ps1 -CheckActions) asks
  every 5 minutes, with the key and over the connection that it uses for its uploads.
- The answer holds only the name of one of the ACTIONS. What the name means is written in the agent,
  so nobody can send a command of their own from here, not even with this server in their hands.
- An action is given out once. If no agent takes it in time it expires, so that a machine that was
  switched off doesn't restart when somebody turns it on the next morning.
- What changes settings sends a report: every setting with its value before and after. It has a page
  of its own, linked in the log, which can be printed or saved as a PDF.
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
import re

logger = logging.getLogger("dojo.vulnagent_actions")

URL_NAME, LOG_URL_NAME, REPORT_URL_NAME = "vulnagent_actions", "vulnagent_actions_log", "vulnagent_actions_report"
TAB = "vulnagent-actions"
AGENT_USER = "vulnagent"  # setup.sh creates it. An administrator's key works too, as for the uploads

# name: (button, what it does, hours until it expires). The agent knows the same names.
ACTIONS = {
    "scan": ("Scan now", "Looks for missing updates, outdated software and AI agents, as every night. Installs nothing.", 24),
    "updates": ("Install security updates", "Installs the missing Windows security updates, then scans. Doesn't restart the computer: the result says if a restart is needed.", 24),
    "restart": ("Restart", "Restarts the computer. People signed in to it see a message 5 minutes before, then their programs are closed.", 1),
    "hardening": ("Run hardening check", "Compares the settings with the Microsoft security baseline. Changes nothing.", 24),
    "harden": ("Apply safe hardening", "Turns on the settings of the Microsoft security baseline that nobody notices, then runs the hardening check. The old values are saved on the computer. Some settings start to work after the next restart.", 24),
    "unharden": ("Undo safe hardening", "Puts back every value that \"Apply safe hardening\" changed on this computer, then runs the hardening check.", 24),
}
# the first agent that knows an action, where it is not the first one that asks for any
SINCE = {"harden": "1.4.0", "unharden": "1.4.0"}
CONFIRM = {  # the question before it, after the name of the machine
    "restart": ("Restart", "People signed in to it get 5 minutes to save their work, then it restarts."),
    "harden": ("Apply the safe hardening to", "It changes settings of Windows. You can put them back with \"Undo safe hardening\"."),
    "unharden": ("Undo the safe hardening of", "The settings go back to what they were, which is less secure."),
}
# What "Apply safe hardening" sets: $QuickChecks in windows/vulnagent-harden.ps1, which must stay the same
SAFE_SETTINGS = (
    ("AUD-01 to AUD-30, AUD-40", "Records more security events: sign-ins, changes of accounts, groups and policies, started programs (without their command lines), access to file shares and USB drives"),
    ("AUD-43", "Lets the event logs grow larger (Security 192 MB, System and Application 32 MB each), so that they reach further back"),
    ("FW-04", "Lets Windows Firewall log connections. It blocks nothing more than before"),
    ("LSA-01, LSA-02", "Keeps Windows from holding passwords in memory as plain text, and from storing the old LAN Manager form of new passwords"),
    ("LSA-12", "Servers: records where NTLM sign-ins are still used. It blocks none"),
    ("NET-04, NET-05, NET-06", "Ignores network packets that try to redirect traffic or take away the computer's NetBIOS name"),
    ("NET-08", "Signs requests to the directory (LDAP) when the server can do it"),
    ("SMB-09, SMB-10", "Windows 11 24H2 and Server 2025: slows down password guessing on file shares, and records devices that connect without signing or encryption. It blocks none"),
    ("SYS-01", "Turns off AutoPlay, so USB drives and discs don't start anything by themselves. They still open as usual"),
    ("SYS-05, SYS-08", "Keeps two Windows defaults on: protected system objects, and the mark on files that come from the internet"),
)
REPORTS = {"harden": "Safe Hardening Report", "unharden": "Safe Hardening Undone"}  # the actions with a report
# what happened to a setting: (text, whether somebody should look at it)
OUTCOMES = {
    "changed": ("Changed", False), "restart": ("Changed, takes effect after a restart", False),
    "restored": ("Put back", False), "same": ("Had its old value already", False),
    "reset": ("Did not take the value", True), "failed": ("Failed", True),
}
SAFE_NOTE = ("It doesn't touch remote access, sign-in, passwords, user rights, file shares, name lookup, printing, TLS or the antivirus, "
             "because a change there can cut somebody off or stop an older application. Those stay in the findings, for you to decide. "
             "In a domain, a Group Policy that sets one of these values wins.")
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
CREATE TABLE IF NOT EXISTS vulnagent_action_reports (action_id bigint PRIMARY KEY, report text NOT NULL);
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
    made = "SELECT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'vulnagent_action_reports') AS made"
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


def _number(version):
    return tuple(int(n) for n in version.split(".")) if re.fullmatch(r"\d+(\.\d+)*", version) else (0,)


def renamed(text):
    """An agent's text for the page. The agents write DefectDojo, which people here know as VulnAgent. Not in
    the database, so that results from before show it too. A machine's name, which is in quotes, stays."""
    return re.sub(r"(?<![\w'./-])DefectDojo\b(?![./-]\w)", "VulnAgent", text)


def refusal(agent, action):
    """Why this agent can't do it, or None."""
    if action in SINCE and _number(agent["version"]) < _number(SINCE[action]):
        return f"it needs version {SINCE[action]} or later of the agent. Install the new vulnagent.msi over the old one."
    return renamed(agent["refuses"].get(action, "")) or None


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
        why = refusal(agent, action)
        if why:
            msg = f"Not possible on this computer: {why}"
            raise ActionError(msg)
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


def report(product, number, state, message, details=None):
    """The machine's agent says how it went. False if it has no such action running."""
    from django.db import transaction  # noqa: PLC0415
    with transaction.atomic():
        _prepare(product.id)
        # a late answer is still better than none
        found = _query("UPDATE vulnagent_actions SET state = %s, message = %s, finished_at = CASE WHEN %s THEN NULL ELSE now() END "
                       "WHERE id = %s AND product_id = %s AND state IN ('running', 'lost') RETURNING id, action",
                       [state, message, state == "running", number, product.id])
        if found and details and found[0]["action"] in REPORTS:
            _query("INSERT INTO vulnagent_action_reports VALUES (%s, %s) ON CONFLICT (action_id) DO UPDATE SET report = EXCLUDED.report",
                   [number, json.dumps(details)])
    if found:
        logger.info("action %s on %s: %s", number, product.name, state)
    return bool(found)


def log(product_id=None):
    """What was asked for, the latest first."""
    where, values = ("WHERE product_id = %s ", [product_id]) if product_id is not None else ("", [])
    return _shown(_query("SELECT *, EXISTS (SELECT 1 FROM vulnagent_action_reports WHERE action_id = id) AS has_report "
                         f"FROM vulnagent_actions {where}ORDER BY id DESC LIMIT %s", [*values, LOG_LENGTH]))


def _shown(rows):
    for row in rows:
        row["label"] = ACTIONS[row["action"]][0] if row["action"] in ACTIONS else row["action"]
        row["state_text"], row["color"] = STATES.get(row["state"], (row["state"], "default"))
        row["open"] = row["state"] in {"waiting", "running"}
        row["message"] = renamed(row["message"])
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


def _list(value, length):
    return [entry for entry in value if isinstance(entry, dict)][:length] if isinstance(value, list) else []


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 100000 else None


def clean_report(data):
    """The report about changed settings, with nothing in it but what the page shows, or None."""
    if not isinstance(data, dict) or data.get("kind") not in {"apply", "undo"}:
        return None
    return {
        "kind": data["kind"], "restart_needed": data.get("restart_needed") is True,
        **{key: _text(data.get(key), 200) for key in ("host", "system", "agent", "baseline")},
        **{key: _count(data.get(key)) for key in ("checks", "passed_before", "passed_after")},
        "settings": [{
            **{key: _text(row.get(key), length) for key, length in (("id", 20), ("area", 50), ("title", 300), ("why", 1000), ("note", 1000))},
            "result": row["result"] if row.get("result") in OUTCOMES else "failed",
            "values": [{key: _text(value.get(key), 500) for key in ("setting", "before", "after")} for value in _list(row.get("values"), 50)],
        } for row in _list(data.get("settings"), 500)],
        "already": [{"id": _text(row.get("id"), 20), "title": _text(row.get("title"), 300)} for row in _list(data.get("already"), 500)],
        "skipped": [{"id": _text(row.get("id"), 20), "title": _text(row.get("title"), 300), "reason": _text(row.get("reason"), 1000)}
                    for row in _list(data.get("skipped"), 500)],
    }


def clean_result(data):
    """What an agent sends when it is done: (machine, state, message, report or None), or None."""
    if not isinstance(data, dict) or not isinstance(data.get("machine"), str) or data.get("state") not in RESULTS:
        return None
    return _text(data["machine"], 255), data["state"], _text(data.get("message"), 4000), clean_report(data.get("report"))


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
        try:  # for the page Server Certificate
            from dojo.settings import vulnagent_certificate  # noqa: PLC0415
            vulnagent_certificate.seen(request, product.id)
        except ImportError:
            pass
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
                "question": "{0} {2}? {1}".format(*CONFIRM[name], product.name) if name in CONFIRM else None,
                "refused": refusal(agent, name) if agent else None} for name, (label, about, hours) in ACTIONS.items()]
    return render(request, "vulnagent/actions.html", {
        "product": product, "product_tab": Product_Tab(product, title="Actions", tab=TAB), "agent": agent, "buttons": buttons,
        "safe_settings": SAFE_SETTINGS, "safe_note": SAFE_NOTE,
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


def _report_page(request, number):
    from django.core.exceptions import PermissionDenied  # noqa: PLC0415
    from django.db import transaction  # noqa: PLC0415
    from django.http import Http404  # noqa: PLC0415
    from django.shortcuts import render  # noqa: PLC0415
    from dojo.models import Product  # noqa: PLC0415
    if not request.user.is_superuser:
        raise PermissionDenied
    with transaction.atomic():
        _prepare()
        rows = _shown(_query("SELECT * FROM vulnagent_actions JOIN vulnagent_action_reports ON action_id = id WHERE id = %s", [int(number)]))
    if not rows:
        raise Http404
    action, details = rows[0], json.loads(rows[0]["report"])
    for row in details["settings"]:
        row["outcome"], row["attention"] = OUTCOMES[row["result"]]
    good = [row for row in details["settings"] if not row["attention"]]
    bad = [row for row in details["settings"] if row["attention"]]
    title = REPORTS.get(action["action"], action["label"])
    return render(request, "vulnagent/actions_report.html", {
        "a": action, "r": details, "title": title, "good": good, "bad": bad, "undo": details["kind"] == "undo",
        "values": sum(len(row["values"]) for row in details["settings"]), "exists": Product.objects.filter(id=action["product_id"]).exists(),
        "file_name": f"VulnAgent {title} {action['machine']} {action['finished_at']:%Y-%m-%d}"})


def urls(prefix=""):
    from django.urls import re_path  # noqa: PLC0415
    from django.views.decorators.cache import never_cache  # noqa: PLC0415
    from django.views.decorators.csrf import csrf_exempt  # noqa: PLC0415
    api = csrf_exempt(never_cache(_api))  # it takes no session, see there
    return [
        re_path(rf"^{prefix}product/(?P<pid>\d{{1,9}})/actions$", never_cache(_page), name=URL_NAME),
        re_path(rf"^{prefix}vulnagent/actions$", never_cache(_log_page), name=LOG_URL_NAME),
        re_path(rf"^{prefix}vulnagent/actions/(?P<number>\d{{1,18}})/report$", never_cache(_report_page), name=REPORT_URL_NAME),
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
                {% if a.has_report %}<a href="{% url 'vulnagent_actions_report' a.id %}"><b>Report: every setting with its value before and after</b></a>{% endif %}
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
        <td style="width: 1%; white-space: nowrap"><form method="post"{% if b.question %} onsubmit="return confirm(this.dataset.question)" data-question="{{ b.question }}"{% endif %}>{% csrf_token %}
            <button class="btn {% if b.name == 'restart' %}btn-danger{% elif b.name == 'unharden' %}btn-default{% else %}btn-primary{% endif %}" style="width: 100%" name="action" value="{{ b.name }}"{% if not agent or b.busy or b.refused %} disabled{% endif %}>{{ b.label }}</button></form></td>
        <td>{{ b.about }}{% if b.busy %} <b>Already waiting or running.</b>{% endif %}
            {% if b.refused %}<br><b>Not possible on this computer:</b> {{ b.refused }}{% else %}<br><span class="text-muted">Waits up to {{ b.hours }} hour{{ b.hours|pluralize }} for the computer.</span>{% endif %}
            {% if b.name == "harden" %}<details id="vulnagent-safe-settings" style="margin-top: 4px"><summary style="cursor: pointer">Which settings?</summary>
                <ul style="white-space: normal; margin: 4px 0; padding-left: 20px; list-style: disc">{% for ids, what in safe_settings %}<li>{{ what }}. <span class="text-muted">({{ ids }})</span></li>{% endfor %}</ul>
                <p style="white-space: normal">{{ safe_note }}</p></details>{% endif %}</td>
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
# Everything in it comes from the machine. Django escapes it: never mark any of it as safe.
REPORT_PAGE = """{% load static %}<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{ file_name }}</title>
<link rel="icon" href="{% static 'dojo/img/favicon.svg' %}?v=vulnagent">
<style>
:root { color-scheme: light; --ink: #14213d; --muted: #566074; --line: #dde2ea; }
* { box-sizing: border-box; }
body { margin: 0; background: #e9edf2; color: var(--ink); font: 14px/1.5 Inter, "Segoe UI", system-ui, -apple-system, Arial, sans-serif; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
a { color: inherit; }
.bar { position: sticky; top: 0; display: flex; gap: 18px; align-items: center; justify-content: space-between; padding: 10px 24px; background: var(--ink); color: #fff; }
.bar a { color: #fff; text-decoration: none; } .bar a:hover { text-decoration: underline; }
.bar button { font: inherit; font-weight: 600; padding: 5px 12px; border: 0; border-radius: 6px; background: #2dd4b4; color: var(--ink); cursor: pointer; }
.bar :focus-visible { outline: 2px solid #2dd4b4; outline-offset: 2px; }
main { max-width: 1080px; margin: 24px auto; padding: 44px 52px; background: #fff; box-shadow: 0 1px 4px #14213d22; }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 24px; padding-bottom: 20px; border-bottom: 2px solid var(--ink); }
header img { height: 38px; max-width: 220px; }
h1 { margin: 0; font-size: 28px; line-height: 1.2; overflow-wrap: anywhere; }
h2 { margin: 34px 0 10px; font-size: 18px; break-after: avoid; }
p { margin: 6px 0; max-width: 84ch; }
.muted { color: var(--muted); }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: 4px 18px; margin: 20px 0; }
.facts dt { color: var(--muted); } .facts dd { margin: 0; overflow-wrap: anywhere; }
.tiles { display: grid; grid-template-columns: repeat(4, 1fr); border-block: 1px solid var(--line); break-inside: avoid; }
.tiles div { padding: 12px 16px; border-left: 1px solid var(--line); }
.tiles div:first-child { border-left: 0; padding-left: 0; }
.tiles b { display: block; font-size: 26px; line-height: 1.2; }
.note { margin: 14px 0; padding: 10px 14px; border: 1px solid #d9b458; border-radius: 6px; background: #fdf8ea; break-inside: avoid; }
table { width: 100%; border-collapse: collapse; font-size: 13px; table-layout: fixed; }
th { text-align: left; font-weight: 600; color: var(--muted); border-bottom: 1px solid var(--ink); }
th, td { padding: 7px 12px 7px 0; vertical-align: top; overflow-wrap: anywhere; }
thead { display: table-header-group; }
tbody { break-inside: avoid; border-bottom: 1px solid var(--line); }
.id { width: 74px; white-space: nowrap; font-weight: 600; } .what { width: 32%; } .value { width: 14%; }
td.after { font-weight: 600; }
code { font: 12.5px/1.5 ui-monospace, Consolas, monospace; }
ul.plain { margin: 0; padding: 0; list-style: none; columns: 2; column-gap: 32px; font-size: 13px; } ul.plain li { break-inside: avoid; padding: 2px 0; }
.notes { margin-top: 40px; padding-top: 14px; border-top: 2px solid var(--ink); font-size: 13px; }
.notes h2 { margin-top: 0; font-size: 15px; }
@media (max-width: 760px) { main { margin: 0; padding: 24px 18px; } .tiles { grid-template-columns: 1fr 1fr; } header { flex-direction: column; } ul.plain { columns: 1; }
    .scroll { overflow-x: auto; } .scroll table { min-width: 760px; } }
@media print {
    @page { size: A4; margin: 14mm; @bottom-right { content: counter(page) " / " counter(pages); font: 9pt Arial, sans-serif; color: #566074; }
            @bottom-left { content: "Confidential"; font: 9pt Arial, sans-serif; color: #566074; } }
    body { background: #fff; font-size: 10pt; } .bar { display: none; } main { max-width: none; margin: 0; padding: 0; box-shadow: none; }
    table, ul.plain { font-size: 8.5pt; } th, td { padding-top: 4px; padding-bottom: 4px; } h2 { margin-top: 18px; } a { text-decoration: none; }
}
</style>
</head>
<body>
<nav class="bar" aria-label="Report">
    {% if exists %}<a href="{% url 'vulnagent_actions' a.product_id %}">&larr; Actions of {{ a.machine }}</a>{% else %}<a href="{% url 'vulnagent_actions_log' %}">&larr; Actions on all machines</a>{% endif %}
    <button type="button" id="print">Print or save as PDF</button>
</nav>
<main>
<header>
    <div><h1>{{ title }}: {{ a.machine }}</h1><p class="muted">{{ a.finished_at|date:"DATE_FORMAT" }}</p></div>
    <img src="{% static 'dojo/img/logo.svg' %}?v=vulnagent" alt="">
</header>
<dl class="facts">
    <dt>Computer</dt><dd>{{ r.host }}, {{ r.system }}</dd>
    <dt>Asked by</dt><dd>{{ a.asked_by }}, {{ a.asked_at|date:"Y-m-d H:i" }}</dd>
    <dt>Done</dt><dd>{{ a.taken_at|date:"Y-m-d H:i" }} to {{ a.finished_at|date:"H:i" }} ({% now "T" %}), result: {{ a.state_text }}</dd>
    <dt>Compared with</dt><dd>{{ r.baseline }}</dd>
    {% if r.passed_after is not None and r.checks %}<dt>Checks that pass</dt><dd>{% if r.passed_before is not None %}{{ r.passed_before }} before, {% endif %}{{ r.passed_after }} {% if undo %}now{% else %}after{% endif %}, of {{ r.checks }}</dd>{% endif %}
</dl>
<div class="tiles">
    <div><b>{{ good|length }}</b>Setting{{ good|length|pluralize }} {% if undo %}put back{% else %}changed{% endif %}<br><span class="muted">{{ values }} value{{ values|pluralize }} in Windows</span></div>
    <div><b>{{ bad|length }}</b>Need{{ bad|length|pluralize:"s," }} a look</div>
    {% if not undo %}<div><b>{{ r.already|length }}</b>Already set</div>
    <div><b>{{ r.skipped|length }}</b>Left out</div>{% endif %}
</div>
{% if r.restart_needed %}<p class="note"><b>Restart needed.</b> Some of the changes take effect after the next restart of the computer.</p>{% endif %}

{% if bad %}
<h2>Needs a look</h2>
<div class="scroll"><table><thead><tr><th scope="col" class="id">ID</th><th scope="col" class="what">Setting</th><th scope="col" class="value">Result</th><th scope="col">Why</th></tr></thead>{% for s in bad %}
    <tbody><tr><td class="id">{{ s.id }}</td><td>{{ s.title }}</td><td>{{ s.outcome }}</td><td>{{ s.note }}</td></tr></tbody>{% endfor %}
</table></div>
{% endif %}

<h2>{% if undo %}What was put back{% else %}What was changed{% endif %}</h2>
{% if r.settings %}
<div class="scroll"><table id="vulnagent-changes"><thead><tr><th scope="col" class="id">ID</th><th scope="col" class="what">Setting and why it matters</th><th scope="col">Where in Windows</th><th scope="col" class="value">Before</th><th scope="col" class="value">After</th></tr></thead>{% for s in r.settings %}{% if s.values or not s.attention %}
    <tbody>{% for v in s.values %}<tr>{% if forloop.first %}<td class="id" rowspan="{{ s.values|length }}">{{ s.id }}</td><td rowspan="{{ s.values|length }}"><b>{{ s.title }}</b><br><span class="muted">{{ s.why }}{% if s.outcome != "Changed" and s.outcome != "Put back" %}<br>{{ s.outcome }}.{% endif %}</span></td>{% endif %}
        <td>{{ v.setting }}</td><td>{{ v.before }}</td><td class="after">{{ v.after }}</td></tr>{% empty %}<tr><td class="id">{{ s.id }}</td><td><b>{{ s.title }}</b><br><span class="muted">{{ s.why }}</span></td><td colspan="3">{{ s.outcome }}.</td></tr>{% endfor %}</tbody>{% endif %}{% endfor %}
</table></div>
{% else %}<p>Nothing: {% if undo %}no setting had to be put back{% else %}every setting of the safe hardening had its value already, or was left out{% endif %}.</p>{% endif %}

{% if r.skipped %}
<h2>Left out on this computer</h2>
<div class="scroll"><table><thead><tr><th scope="col" class="id">ID</th><th scope="col" style="width: 50%">Setting</th><th scope="col">Why</th></tr></thead>{% for s in r.skipped %}
    <tbody><tr><td class="id">{{ s.id }}</td><td>{{ s.title }}</td><td>{{ s.reason }}</td></tr></tbody>{% endfor %}
</table></div>
{% endif %}
{% if r.already %}
<h2>Already set, not changed</h2>
<ul class="plain">{% for s in r.already %}<li><b>{{ s.id }}</b> {{ s.title }}</li>{% endfor %}</ul>
{% endif %}

<section class="notes">
{% if undo %}<h2>About this report</h2>
<p>These settings have the values from before the first &ldquo;Apply safe hardening&rdquo; again. To turn the safe hardening on again, use that button on the tab Actions of this computer.</p>
{% else %}<h2>How to undo this</h2>
<p>Open this computer in VulnAgent, tab Actions, and choose <b>Undo safe hardening</b>. It puts back every value in the column Before. Or do it on the computer, in PowerShell as administrator:</p>
<p><code>&amp; &quot;$env:ProgramFiles\\vulnagent\\vulnagent-harden.ps1&quot; -Undo quick</code></p>
{% endif %}
<p class="muted">Written by {{ r.agent }} on the computer. The values were read again after the change.</p>
</section>
</main>
<script>document.getElementById("print").addEventListener("click", function () { window.print(); });</script>
</body>
</html>
"""
PAGES = {"vulnagent/actions_report.html": REPORT_PAGE, "vulnagent/actions.html": PAGE, "vulnagent/actions_log.html": LOG_PAGE, "vulnagent/actions_table.html": LOG}
