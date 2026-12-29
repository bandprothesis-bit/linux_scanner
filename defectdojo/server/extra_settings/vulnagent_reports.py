"""Three ready-made reports for DefectDojo's Reports menu, each one page that can be printed or saved
as a PDF from the browser:

- Executive Report: for management. The overall risk, the groups, the machines most at risk, the
  vulnerabilities that are being exploited, and what to do first.
- Group Report: the same for one group of machines, with each machine and its main findings.
- High-Risk Machines: every machine with an open Critical or High vulnerability, or with one that is
  known to be exploited, and the fix for each.

They read the findings each time they open and store nothing. A user sees only the machines that they
may see elsewhere in DefectDojo. What is counted, and how the risk is rated, is printed at the end of
each report: keep that text (NOTES in the template) in step with the code.

vulnagent_menu.py loads this file while DefectDojo reads its settings, so nothing from Django may be
imported at the top. It adds the pages through EXTRA_URL_PATTERNS, which DefectDojo has for this.
"""
import re

STALE_DAYS = 7  # the agents scan every day
SEVERITIES = ("Critical", "High", "Medium", "Low")
# how much a report shows; it says so where it leaves something out
TOP_MACHINES = 5
TOP_FIXES = {"executive": 5, "group": 10, "high-risk": 10}
TOP_EXPLOITED = 10
MACHINES_IN_DETAIL = {"group": 25, "high-risk": 200}
FINDINGS_PER_MACHINE = {"group": 5, "high-risk": 50}
NAMES = 5

# kind: (name of the page for {% url %}, title, entry in the menu)
REPORTS = {
    "executive": ("vulnagent_executive_report", "Executive Report", "Executive Report"),
    "group": ("vulnagent_group_report", "Group Report", "Group Report"),
    "high-risk": ("vulnagent_high_risk_report", "High-Risk Machines Report", "High-Risk Machines"),
}


# ---------------------------------------------------------------- the numbers

def rating(row):
    """The worst open vulnerability, and Critical for any that is known to be exploited. The rule is
    printed on every report. No score: nobody could check one."""
    if row["exploited"]:
        return "Critical"
    return next((s for s in SEVERITIES if row[s]), "Low")


def fix_of(finding):
    """(key, text, about): findings with the same key are solved by the same work. The agents write
    one mitigation for each finding, so forty holes in one Linux machine would be forty things to do."""
    tags = finding["tags"]
    lines = [line.strip() for line in (finding["mitigation"] or "").splitlines() if line.strip()]
    text = lines[0] if lines else ""
    kb = re.match(r"Install (?:the update )?(KB\d+)\b", text)
    if kb:
        return ("kb", kb[1]), f"Install the Windows update {kb[1]}.", finding["title"]
    component = finding["component_name"] or ""
    if text.startswith("No fixed version"):
        return ("none", component or finding["title"]), f"No fix is published yet for {component or finding['title']}: limit its use or accept the risk.", ""
    if "windows" not in tags and tags & {"os", "os-managed", "advisory"}:
        return ("linux",), "Install the pending Linux package updates.", component
    if not text:
        return ("title", finding["title"]), "Decide what to do about: " + finding["title"], ""
    return ("text", text), text, finding["title"]


def _some(names, n=NAMES):
    names = sorted(names, key=str.lower)
    return ", ".join(names[:n]) + (f" and {len(names) - n} more" if len(names) > n else "")


def first_fixes(findings, machines):
    """What to do, the most urgent first: known exploited, then Critical, then High."""
    fixes = {}
    for f in findings:
        key, text, about = fix_of(f)
        fix = fixes.setdefault(key, {"text": text, "about": set(), "machines": set(), "solves": 0, "exploited": 0, "Critical": 0, "High": 0})
        if about:
            fix["about"].add(about)
        fix["machines"].add(f["product"])
        fix["solves"] += 1
        fix["exploited"] += f["known_exploited"]
        if f["severity"] in fix:
            fix[f["severity"]] += 1
    out = sorted(fixes.values(), key=lambda x: (-x["exploited"], -x["Critical"], -x["High"], -len(x["machines"]), x["text"]))
    for fix in out:
        fix["on"] = _some([machines[m]["name"] for m in fix["machines"]])
        fix["count"] = len(fix["machines"])
        fix["about"] = _some(fix["about"], 3)
        fix["which"] = ", ".join(f"{fix[k]} {name}" for k, name in (
            ("Critical", "Critical"), ("High", "High"), ("exploited", "known exploited")) if fix[k])
    return out


def exploited_vulnerabilities(findings, machines):
    """One row for each vulnerability that is known to be exploited, however many machines have it."""
    rows = {}
    for f in findings:
        if f["known_exploited"]:
            row = rows.setdefault(f["title"], {"title": f["title"], "severity": f["severity"], "ransomware": False,
                                               "fix": fix_of(f)[1], "machines": set()})
            row["ransomware"] = row["ransomware"] or f["ransomware_used"]
            row["machines"].add(f["product"])
    out = sorted(rows.values(), key=lambda r: (not r["ransomware"], (*SEVERITIES, "Info").index(r["severity"]), -len(r["machines"]), r["title"]))
    for row in out:
        row["on"] = _some([machines[m]["name"] for m in row["machines"]])
        row["count"] = len(row["machines"])
    return out


def _total(machines):
    machines = list(machines)
    out = {key: sum(m[key] for m in machines) for key in (*SEVERITIES, "info", "hardening", "exploited")}
    out["open"] = sum(out[s] for s in SEVERITIES)
    out["all"] = out["open"] + out["info"] + out["hardening"]
    out["machines"] = len(machines)
    out["at_risk"] = sum(m["at_risk"] for m in machines)
    out["never"] = sum(m["last_scan"] is None for m in machines)
    out["stale"] = sum(m["stale"] for m in machines)
    out["recent"] = out["machines"] - out["never"] - out["stale"]
    scans = [m["last_scan"] for m in machines if m["last_scan"]]
    out["last_scan"] = max(scans) if scans else None
    # without any scan there is nothing to rate; a finding that somebody added by hand still counts
    out["risk"] = rating(out) if scans or out["all"] else "Not scanned"
    return out


def _worst_first(row):
    return (-row["exploited"], -row["Critical"], -row["High"], -row["Medium"], -row["Low"], row["name"].lower())


def _load(user, group=None):
    """(machines, urgent findings, is there exploit data). The conditions are those of critical_machines()
    in vulnagent_menu.py, so that Critical and High equal Vulnerable Endpoints."""
    from django.db.models import Count, F, Max, Q  # noqa: PLC0415
    from django.utils import timezone  # noqa: PLC0415
    from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415

    products = get_authorized_products("view", user=user)
    found = get_authorized_findings("view", user=user).filter(
        active=True, duplicate=False, false_p=False, risk_accepted=False, out_of_scope=False, is_mitigated=False)
    if group is not None:
        products = products.filter(prod_type=group)
        found = found.filter(test__engagement__product__prod_type=group)

    today = timezone.localdate()
    machines = {}
    for m in products.order_by().values("id", "name", group=F("prod_type"), group_name=F("prod_type__name")).annotate(
            # each upload moves the end of its test to the date of the scan
            last_scan=Max("engagement__test__target_end", filter=Q(engagement__engagement_type="CI/CD"))):
        last = m["last_scan"]
        if last is not None and hasattr(last, "tzinfo"):
            last = timezone.localtime(last).date() if timezone.is_aware(last) else last.date()
        machines[m["id"]] = {**m, "last_scan": last, "stale": last is not None and (today - last).days > STALE_DAYS,
                             "info": 0, "hardening": 0, "exploited": 0, **dict.fromkeys(SEVERITIES, 0)}

    product = F("test__engagement__product")
    vulnerabilities = found.exclude(tags__name="hardening")
    severity = {s: Count("id", filter=Q(severity=s), distinct=True) for s in SEVERITIES}
    for row in vulnerabilities.order_by().values(product=product).annotate(
            info=Count("id", filter=Q(severity="Info"), distinct=True),
            exploited=Count("id", filter=Q(known_exploited=True), distinct=True), **severity):
        if row["product"] in machines:
            machines[row.pop("product")].update(row)
    for row in found.filter(tags__name="hardening").order_by().values(product=product).annotate(n=Count("id", distinct=True)):
        if row["product"] in machines:
            machines[row["product"]]["hardening"] = row["n"]
    for m in machines.values():
        m["open"] = sum(m[s] for s in SEVERITIES)
        m["at_risk"] = bool(m["Critical"] or m["High"] or m["exploited"])
        scanned = m["last_scan"] or m["open"] or m["info"] or m["hardening"] or m["exploited"]
        m["risk"] = rating(m) if scanned else "Not scanned"

    urgent = vulnerabilities.filter(Q(severity__in=("Critical", "High")) | Q(known_exploited=True)).order_by()
    findings = {f["id"]: {**f, "tags": set()} for f in urgent.values(
        "id", "title", "severity", "mitigation", "component_name", "known_exploited", "ransomware_used", "epss_score", "date",
        product=product) if f["product"] in machines}
    for finding, tag in urgent.filter(tags__name__in=("windows", "os", "os-managed", "advisory")).values_list("id", "tags__name"):
        if finding in findings:
            findings[finding]["tags"].add(tag)
    # the daily CVE job gives each finding with a CVE one of these tags
    exploit_data = vulnerabilities.filter(tags__name__in=("priority-1", "priority-2", "priority-3")).exists()
    return machines, list(findings.values()), exploit_data


def _groups(machines):
    groups = {}
    for m in machines:
        groups.setdefault((m["group"], m["group_name"]), []).append(m)
    return sorted(({"id": key[0], "name": key[1], **_total(members)} for key, members in groups.items()), key=_worst_first)


def _details(kind, machines, findings):
    """The machines at risk with their findings, the most urgent first."""
    by_machine = {}
    for f in findings:
        by_machine.setdefault(f["product"], []).append(f)
    out = []
    shown = FINDINGS_PER_MACHINE[kind]
    for m in [m for m in machines if m["at_risk"]][:MACHINES_IN_DETAIL[kind]]:
        rows = sorted(by_machine.get(m["id"], ()), key=lambda f: (
            not f["known_exploited"], (*SEVERITIES, "Info").index(f["severity"]), -(f["epss_score"] or 0), f["title"]))
        for f in rows[:shown]:
            f["fix"] = " ".join((f["mitigation"] or "").split()) or "No fix given: open the finding."
        out.append({**m, "findings": rows[:shown], "more": max(0, len(rows) - shown)})
    return out


def report(request, kind):
    """The page. DefectDojo's middleware has already sent anybody who isn't signed in to the login page;
    login_required (see urls()) makes sure of that here too."""
    from django.http import Http404  # noqa: PLC0415
    from django.shortcuts import render  # noqa: PLC0415
    from django.utils import timezone  # noqa: PLC0415
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415

    choices = []
    chosen = None
    if kind != "executive":
        choices = list(get_authorized_products("view", user=request.user).order_by().values_list(
            "prod_type", "prod_type__name").distinct())
        choices.sort(key=lambda c: c[1].lower())
        asked = request.GET.get("group", "")
        if asked:
            # also for a group that exists: a user must not learn the names of the other groups
            chosen = next((c for c in choices if str(c[0]) == asked), None)
            if chosen is None:
                raise Http404
    machines, findings, exploit_data = _load(request.user, chosen[0] if chosen else None)
    if kind == "group" and chosen is None and machines:  # opened from the menu: the group most at risk
        worst = _groups(machines.values())[0]
        chosen = (worst["id"], worst["name"])
        machines = {key: m for key, m in machines.items() if m["group"] == worst["id"]}
        findings = [f for f in findings if f["product"] in machines]

    rows = sorted(machines.values(), key=_worst_first)
    total = _total(rows)
    exploited = exploited_vulnerabilities(findings, machines)
    fixes = first_fixes(findings, machines)
    at_risk = [m for m in rows if m["at_risk"]]
    details = _details(kind, rows, findings) if kind != "executive" else []
    title = REPORTS[kind][1]
    response = render(request, "vulnagent/report.html", {
        "kind": kind, "title": title, "choices": choices, "chosen": chosen, "now": timezone.localtime(),
        "menu": [(name, entry, k == kind) for k, (name, _, entry) in REPORTS.items()],
        "file_name": " ".join(filter(None, ("Veltrix", title, chosen and chosen[1], timezone.localdate().isoformat()))),
        "total": total, "severities": [(s, total[s]) for s in SEVERITIES], "most": max([total[s] for s in SEVERITIES] + [1]),
        "groups": _groups(rows) if kind == "executive" else [],
        "machines": {"executive": at_risk[:TOP_MACHINES], "group": rows, "high-risk": at_risk}[kind],
        "at_risk": at_risk,
        "fixes": fixes[:TOP_FIXES[kind]], "more_fixes": max(0, len(fixes) - TOP_FIXES[kind]),
        "exploited": exploited[:TOP_EXPLOITED], "more_exploited": max(0, len(exploited) - TOP_EXPLOITED),
        "exploited_machines": sum(bool(m["exploited"]) for m in rows),
        "details": details, "more_details": len(at_risk) - len(details) if details else 0,
        "old_scans": [m for m in rows if m["stale"] or m["last_scan"] is None],
        "no_exploit_data": bool(total["open"]) and not exploit_data, "stale_days": STALE_DAYS,
    })
    response["Cache-Control"] = "private, no-store"  # a list of weak points: no copy on a shared computer
    return response


# ---------------------------------------------------------------- for vulnagent_menu.py

def _page(kind):
    def view(request):
        from django.contrib.auth.decorators import login_required  # noqa: PLC0415
        from django.views.decorators.http import require_safe  # noqa: PLC0415
        return require_safe(login_required(report))(request, kind)
    return view


def urls(prefix=""):
    from django.urls import re_path  # noqa: PLC0415
    # the second address is the one from before the new name, for bookmarks
    return [re_path(rf"^{prefix}reports/{app}/{kind}$", _page(kind), name=name if app == "veltrix" else None)
            for app in ("veltrix", "vulnagent") for kind, (name, _, _) in REPORTS.items()]


def menu(indent, attributes):
    """The entries for the Reports menu, with the look of DefectDojo's own link to Report Builder. If
    the pages are missing for any reason, so are the entries: a {% url %} that finds nothing would
    otherwise break every page."""
    return "".join(
        f"{indent}{{% url '{name}' as vulnagent_report %}}{{% if vulnagent_report %}}"
        f'<a href="{{{{ vulnagent_report }}}}"{attributes}>{entry}</a>{{% endif %}}\n'
        for name, _, entry in REPORTS.values())


# Titles, machine names and fixes come from the scanned machines. Django escapes them all: never mark
# one of them as safe, and don't turn a finding's own references into links.
TEMPLATE = """{% load static %}<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{ file_name }}</title>
<link rel="icon" href="{% static 'dojo/img/favicon.svg' %}?v=veltrix">
<style>
:root { color-scheme: light; --ink: #14213d; --muted: #566074; --line: #dde2ea; --soft: #f5f7fa; --accent: #0a7f6d;
        --critical: #a3142c; --high: #cf4a0c; --medium: #a87400; --low: #3b6ea8; --none: #6b7280; }
* { box-sizing: border-box; }
body { margin: 0; background: #e9edf2; color: var(--ink); font: 14px/1.5 Inter, "Segoe UI", system-ui, -apple-system, Arial, sans-serif;
       -webkit-print-color-adjust: exact; print-color-adjust: exact; }
a { color: inherit; text-decoration-color: #a9b3c4; text-underline-offset: 2px; }
.bar { position: sticky; top: 0; z-index: 1; display: flex; flex-wrap: wrap; gap: 8px 18px; align-items: center; padding: 10px 24px; background: var(--ink); color: #fff; }
.bar a { color: #fff; text-decoration: none; padding: 4px 0; border-bottom: 2px solid transparent; }
.bar a:hover, .bar a[aria-current] { border-color: #2dd4b4; }
.bar form { display: flex; gap: 8px; align-items: center; margin: 0; }
.bar .space { flex: 1; }
.bar select, .bar button { font: inherit; padding: 5px 10px; border: 0; border-radius: 6px; background: #fff; color: var(--ink); max-width: 260px; }
.bar button { background: #2dd4b4; font-weight: 600; cursor: pointer; }
.bar :focus-visible { outline: 2px solid #2dd4b4; outline-offset: 2px; }
main { max-width: 1000px; margin: 24px auto; padding: 44px 52px; background: #fff; box-shadow: 0 1px 4px #14213d22; }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 24px; padding-bottom: 20px; border-bottom: 2px solid var(--ink); }
header img { height: 38px; max-width: 220px; }
h1 { margin: 0; font-size: 28px; line-height: 1.2; letter-spacing: -.01em; overflow-wrap: anywhere; }
h2 { margin: 34px 0 10px; font-size: 18px; break-after: avoid; }
h3 { margin: 24px 0 6px; font-size: 15px; break-after: avoid; overflow-wrap: anywhere; }
p { margin: 6px 0; max-width: 78ch; }
.muted { color: var(--muted); }
.verdict { display: flex; gap: 22px; align-items: center; margin: 24px 0 18px; padding: 18px 22px; background: var(--soft); border-radius: 8px; break-inside: avoid; }
.verdict .level { flex: none; min-width: 128px; text-align: center; }
.verdict .level b { display: block; margin-top: 2px; font-size: 24px; line-height: 1.2; }
.verdict .text { font-size: 15px; }
.tiles { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0; border-block: 1px solid var(--line); break-inside: avoid; }
.tiles div { padding: 12px 16px; border-left: 1px solid var(--line); }
.tiles div:first-child { border-left: 0; padding-left: 0; }
.tiles b { display: block; font-size: 26px; line-height: 1.2; }
.note { margin: 14px 0; padding: 10px 14px; border: 1px solid #d9b458; border-radius: 6px; background: #fdf8ea; break-inside: avoid; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { text-align: left; font-weight: 600; color: var(--muted); border-bottom: 1px solid var(--ink); }
th, td { padding: 7px 10px 7px 0; vertical-align: top; }
td { border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
tr { break-inside: avoid; }
thead { display: table-header-group; }
.n { width: 72px; text-align: right; padding-right: 14px; font-variant-numeric: tabular-nums; white-space: nowrap; }
.date, .risk { width: 104px; white-space: nowrap; }
.wide { width: 40%; }
.dot { white-space: nowrap; font-weight: 600; }
.dot::before { content: ""; display: inline-block; width: 9px; height: 9px; margin-right: 6px; border-radius: 50%; background: var(--c); }
.Critical { --c: var(--critical); } .High { --c: var(--high); } .Medium { --c: var(--medium); } .Low { --c: var(--low); } .Info, .Not { --c: var(--none); }
.chart { max-width: 620px; }
.chart td, .chart th { border: 0; padding: 4px 12px 4px 0; vertical-align: middle; }
.chart th { width: 90px; color: var(--ink); }
.chart i { display: block; height: 14px; border-radius: 0 4px 4px 0; background: var(--c); }
.tag { display: inline-block; padding: 0 6px; border: 1px solid var(--critical); border-radius: 4px; color: var(--critical); font-size: 11px; font-weight: 600; white-space: nowrap; }
ol.fixes { margin: 0; padding: 0; list-style: none; counter-reset: fix; }
ol.fixes li { counter-increment: fix; position: relative; padding: 10px 0 10px 34px; border-bottom: 1px solid var(--line); break-inside: avoid; overflow-wrap: anywhere; }
ol.fixes li::before { content: counter(fix); position: absolute; left: 0; font-size: 18px; line-height: 1.3; font-weight: 700; color: var(--accent); }
.notes { margin-top: 40px; padding-top: 14px; border-top: 2px solid var(--ink); font-size: 12.5px; color: var(--muted); }
.notes h2 { margin-top: 0; font-size: 15px; color: var(--ink); }
.notes ul { margin: 0; padding-left: 18px; } .notes li { margin: 4px 0; max-width: 92ch; }
@media (max-width: 760px) { main { margin: 0; padding: 24px 18px; } .tiles { grid-template-columns: 1fr 1fr; } .verdict, header { flex-direction: column; align-items: flex-start; }
    .scroll { overflow-x: auto; } .scroll table { min-width: 620px; } }
@media print {
    @page { size: A4; margin: 15mm 14mm 16mm; @bottom-right { content: counter(page) " / " counter(pages); font: 9pt Arial, sans-serif; color: #566074; }
            @bottom-left { content: "Confidential"; font: 9pt Arial, sans-serif; color: #566074; } }
    body { background: #fff; font-size: 10pt; } .bar { display: none; } main { max-width: none; margin: 0; padding: 0; box-shadow: none; }
    a { text-decoration: none; } table { font-size: 9pt; } h2 { margin-top: 18px; } h3 { margin-top: 14px; }
    th, td { padding-top: 4px; padding-bottom: 4px; } ol.fixes li { padding-top: 6px; padding-bottom: 6px; } .verdict { margin: 14px 0 12px; padding: 12px 18px; } .note { margin: 10px 0; padding: 7px 12px; } .notes { margin-top: 18px; padding-top: 8px; font-size: 8pt; line-height: 1.4; } .notes li { margin: 2px 0; }
}
</style>
</head>
<body>
<nav class="bar" aria-label="Reports">
    <a href="{% url 'dashboard' %}">&larr; Dashboard</a>
    {% for name, entry, current in menu %}<a href="{% url name %}{% if chosen and name != 'vulnagent_executive_report' %}?group={{ chosen.0 }}{% endif %}"{% if current %} aria-current="page"{% endif %}>{{ entry }}</a>
    {% endfor %}<span class="space"></span>
    {% if kind != "executive" and choices %}<form method="get"><label for="group">Group</label>
        <select id="group" name="group">{% if kind == "high-risk" %}<option value="">All groups</option>{% endif %}
        {% for id, name in choices %}<option value="{{ id|stringformat:'d' }}"{% if chosen and chosen.0 == id %} selected{% endif %}>{{ name }}</option>
        {% endfor %}</select><noscript><button>Show</button></noscript></form>{% endif %}
    <button type="button" id="print">Print or save as PDF</button>
</nav>
<main>
<header>
    <div>
        <h1>{{ title }}{% if kind == "group" and chosen %}: {{ chosen.1 }}{% endif %}</h1>
        <p class="muted">{{ now|date:"DATE_FORMAT" }}{% if kind == "high-risk" %} &middot; {% if chosen %}Group: {{ chosen.1 }}{% else %}All groups{% endif %}{% endif %}{% if total.last_scan %} &middot; Latest scan: {{ total.last_scan|date:"DATE_FORMAT" }}{% endif %}</p>
    </div>
    <img src="{% static 'dojo/img/logo.svg' %}?v=veltrix" alt="">
</header>

{% if not total.machines %}<p style="margin-top:24px">No machine has reported yet, or none that your account may see.</p>{% else %}

<section class="verdict" aria-label="Overall risk">
    <div class="level {{ total.risk }}"><span class="muted">Overall risk</span><b style="color: var(--c)">{{ total.risk }}</b></div>
    <div class="text">
    {% if total.risk == "Not scanned" %}These machines have not been scanned yet, so their risk is not known.
    {% elif total.exploited %}{{ exploited_machines }} machine{{ exploited_machines|pluralize }} ha{{ exploited_machines|pluralize:"s,ve" }} a vulnerability that attackers already use. Fix {{ exploited_machines|pluralize:"it,these" }} first.
    {% elif total.Critical %}{{ total.Critical }} Critical vulnerabilit{{ total.Critical|pluralize:"y is,ies are" }} open. None of the open vulnerabilities is known to be used in attacks.
    {% elif total.High %}No Critical vulnerability is open, but {{ total.High }} High one{{ total.High|pluralize }} need{{ total.High|pluralize:"s," }} an update or a change.
    {% else %}No Critical or High vulnerability is open on the scanned machines.{% endif %}
    {% if total.at_risk %}<br>{{ total.at_risk }} of {{ total.machines }} machine{{ total.machines|pluralize }} {{ total.at_risk|pluralize:"is,are" }} at high risk.{% endif %}
    </div>
</section>

<div class="tiles">
    <div><b>{{ total.machines }}</b>Machine{{ total.machines|pluralize }}<br><span class="muted">{{ total.recent }} scanned in the last {{ stale_days }} days</span></div>
    <div><b>{{ total.at_risk }}</b>High-risk machine{{ total.at_risk|pluralize }}</div>
    <div><b>{{ total.open }}</b>Open vulnerabilit{{ total.open|pluralize:"y,ies" }}</div>
    <div><b>{{ total.exploited }}</b>Known exploited</div>
</div>

{% if old_scans %}<p class="note"><b>{{ old_scans|length }} machine{{ old_scans|length|pluralize }} not scanned in the last {{ stale_days }} days:</b>
{% for m in old_scans|slice:":10" %}{{ m.name }} ({% if m.last_scan %}{{ m.last_scan|date:"DATE_FORMAT" }}{% else %}never{% endif %}){% if not forloop.last %}, {% endif %}{% endfor %}{% if old_scans|length > 10 %} and {{ old_scans|length|add:"-10" }} more{% endif %}. What this report says about {{ old_scans|length|pluralize:"it,them" }} may be out of date.</p>{% endif %}
{% if no_exploit_data %}<p class="note"><b>No data about attacks.</b> The daily CVE job has not rated these findings, so &ldquo;Known exploited&rdquo; may be too low, and the risk with it.</p>{% endif %}

{% if kind != "high-risk" %}
<h2>Open vulnerabilities by severity</h2>
<table class="chart"><tbody>{% for severity, count in severities %}
    <tr class="{{ severity }}"><th scope="row">{{ severity }}</th><td>{% if count %}<i style="width: {% widthratio count most 100 %}%; min-width: 3px"></i>{% endif %}</td><td class="n">{{ count }}</td></tr>{% endfor %}
</tbody></table>
{% endif %}

{% if fixes %}
<h2>What to do first</h2>
<ol class="fixes">{% for fix in fixes %}
    <li><b>{{ fix.text|truncatechars:300 }}</b>{% if fix.about %}<br>{{ fix.about|truncatechars:300 }}{% endif %}<br>
    <span class="muted">Solves {{ fix.solves }} vulnerabilit{{ fix.solves|pluralize:"y,ies" }} ({{ fix.which }}) on {{ fix.count }} machine{{ fix.count|pluralize }}: {{ fix.on }}</span></li>{% endfor %}
</ol>
{% if more_fixes %}<p class="muted">{{ more_fixes }} more step{{ more_fixes|pluralize }} for Critical and High vulnerabilities {{ more_fixes|pluralize:"is,are" }} not shown here.{% if kind != "high-risk" %} The High-Risk Machines Report lists them by machine.{% endif %}</p>{% endif %}
{% endif %}

{% if exploited and kind != "high-risk" %}
<h2>Known to be exploited</h2>
<p class="muted">Used in real attacks, according to CISA or Microsoft.</p>
<div class="scroll"><table><thead><tr><th scope="col" class="wide">Vulnerability</th><th scope="col" class="risk">Severity</th><th scope="col">Machines</th><th scope="col">Fix</th></tr></thead><tbody>{% for v in exploited %}
    <tr><td>{{ v.title|truncatechars:200 }}{% if v.ransomware %} <span class="tag">Used by ransomware</span>{% endif %}</td><td><span class="dot {{ v.severity }}">{{ v.severity }}</span></td><td>{{ v.on }}</td><td>{{ v.fix|truncatechars:200 }}</td></tr>{% endfor %}
</tbody></table></div>
{% if more_exploited %}<p class="muted">{{ more_exploited }} more not shown here.</p>{% endif %}
{% endif %}

{% if kind == "executive" %}
<h2>Groups</h2>
<div class="scroll"><table><thead><tr><th scope="col">Group</th><th scope="col" class="risk">Risk</th><th scope="col" class="n">Machines</th><th scope="col" class="n">High-risk</th><th scope="col" class="n">Critical</th><th scope="col" class="n">High</th><th scope="col" class="n">Exploited</th><th scope="col" class="date">Last scan</th></tr></thead><tbody>{% for g in groups %}
    <tr><td><a href="{% url 'vulnagent_group_report' %}?group={{ g.id|stringformat:'d' }}">{{ g.name }}</a></td><td><span class="dot {{ g.risk }}">{{ g.risk }}</span></td><td class="n">{{ g.machines }}</td><td class="n">{{ g.at_risk }}</td><td class="n">{{ g.Critical }}</td><td class="n">{{ g.High }}</td><td class="n">{{ g.exploited }}</td><td>{{ g.last_scan|date:"DATE_FORMAT"|default:"Never" }}</td></tr>{% endfor %}
</tbody></table></div>
{% endif %}

{% if machines %}
<h2>{% if kind == "executive" %}Machines most at risk{% elif kind == "group" %}Machines{% else %}High-risk machines{% endif %}</h2>
<div class="scroll"><table><thead><tr><th scope="col">Machine</th>{% if kind != "group" %}<th scope="col">Group</th>{% endif %}<th scope="col" class="risk">Risk</th><th scope="col" class="n">Critical</th><th scope="col" class="n">High</th>{% if kind == "group" %}<th scope="col" class="n">Medium</th><th scope="col" class="n">Low</th>{% endif %}<th scope="col" class="n">Exploited</th><th scope="col" class="date">Last scan</th></tr></thead><tbody>{% for m in machines %}
    <tr><td><a href="{% url 'view_product' m.id %}">{{ m.name }}</a></td>{% if kind != "group" %}<td>{{ m.group_name }}</td>{% endif %}<td><span class="dot {{ m.risk }}">{{ m.risk }}</span></td><td class="n">{{ m.Critical }}</td><td class="n">{{ m.High }}</td>{% if kind == "group" %}<td class="n">{{ m.Medium }}</td><td class="n">{{ m.Low }}</td>{% endif %}<td class="n">{{ m.exploited }}</td><td>{{ m.last_scan|date:"DATE_FORMAT"|default:"Never" }}</td></tr>{% endfor %}
</tbody></table></div>
{% if kind == "executive" and at_risk|length > machines|length %}<p class="muted">The first {{ machines|length }} of {{ at_risk|length }} high-risk machines. The High-Risk Machines Report lists them all.</p>{% endif %}
{% elif kind == "high-risk" %}<p>No machine has an open Critical or High vulnerability, or one that is known to be exploited.</p>
{% endif %}

{% if details %}
<h2>{% if kind == "group" %}Main findings by machine{% else %}What to fix on each machine{% endif %}</h2>
{% for m in details %}
<h3>{{ m.name }}</h3>
<div class="scroll"><table><thead><tr><th scope="col" class="risk">Severity</th><th scope="col" class="wide">Vulnerability</th><th scope="col">Fix</th><th scope="col" class="date">Open since</th></tr></thead><tbody>{% for f in m.findings %}
    <tr><td><span class="dot {{ f.severity }}">{{ f.severity }}</span></td><td><a href="{% url 'view_finding' f.id %}">{{ f.title|truncatechars:300 }}</a>{% if f.ransomware_used %} <span class="tag">Used by ransomware</span>{% elif f.known_exploited %} <span class="tag">Known exploited</span>{% endif %}</td><td>{{ f.fix|truncatechars:400 }}</td><td>{{ f.date|date:"DATE_FORMAT" }}</td></tr>{% endfor %}
</tbody></table></div>
{% if m.more %}<p class="muted">{{ m.more }} more Critical or High on this machine{% if kind == "group" %}: see the High-Risk Machines Report{% else %}: see its findings in the portal{% endif %}.</p>{% endif %}
{% endfor %}
{% if more_details %}<p class="muted">{{ more_details }} more high-risk machine{{ more_details|pluralize }} {{ more_details|pluralize:"is,are" }} in the table above without {{ more_details|pluralize:"its,their" }} findings.</p>{% endif %}
{% endif %}

<section class="notes">
<h2>How this report counts</h2>
<ul>
    <li><b>Risk.</b> The rating of a machine is the severity of its worst open vulnerability, and Critical if any of them is known to be used in attacks. The overall risk is that of the worst machine.</li>
    <li><b>High-risk machine.</b> Its risk is Critical or High: it has an open Critical or High vulnerability, or one that is known to be exploited.</li>
    <li><b>Open vulnerabilities</b> are what the last scan of each machine still found, rated Critical, High, Medium or Low. The same one on five machines counts five times. Accepted risks and false positives are left out.</li>
    <li><b>Not counted:</b> {{ total.hardening }} open hardening finding{{ total.hardening|pluralize }} (settings to tighten) and {{ total.info }} for information only. With them, {{ total.all }} finding{{ total.all|pluralize }} {{ total.all|pluralize:"is,are" }} open in the portal.</li>
    <li><b>Machines.</b> The report covers the {{ total.machines }} machine{{ total.machines|pluralize }} that the signed-in account may see{% if chosen %} in this group{% endif %}.</li>
</ul>
</section>
{% endif %}
</main>
<script>
(function () {
    var group = document.getElementById("group");
    if (group) group.addEventListener("change", function () { group.form.submit(); });
    document.getElementById("print").addEventListener("click", function () { window.print(); });
    // a PDF keeps its links: without this, one sent to a customer would hold this server's address
    var links = [];
    window.addEventListener("beforeprint", function () {
        document.querySelectorAll("main a[href]").forEach(function (a) { links.push([a, a.getAttribute("href")]); a.removeAttribute("href"); });
    });
    window.addEventListener("afterprint", function () {
        links.forEach(function (l) { l[0].setAttribute("href", l[1]); }); links = [];
    });
})();
</script>
</body>
</html>
"""
PAGES = {"vulnagent/report.html": TEMPLATE}
