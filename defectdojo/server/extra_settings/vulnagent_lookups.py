"""What Ask VulnAgent (vulnagent_ask.py) can look up in DefectDojo to answer a question.

This file is the limit of what the AI model can do. It can ask for the lookups in TOOLS and for
nothing else, so these rules hold whatever it is told, also by text in a finding:

- Every lookup only reads. None of them takes SQL, a command, a file name or an address.
- Every lookup starts from the findings and machines that DefectDojo shows to the person who asked
  (get_authorized_findings and get_authorized_products), so nobody learns more than on the pages.
- What the model sends is checked against the schema before anything runs (check()).
- Every answer has a limit, and says so when it leaves something out.

The schemas here are sent to the model, and a conversation keeps the ones it started with. "Open",
"at risk" and the order of the fixes mean the same as in the reports: both use vulnagent_reports.py.

DefectDojo's settings load this file with vulnagent_ask.py, so nothing from Django may be imported at
the top.
"""
import datetime
import json
import re

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
MOST = 50            # rows in one answer
SIZE = 24000         # characters in one answer; about 8,000 tokens
LONG = {"description": 3000, "mitigation": 2000, "impact": 1500, "references": 1000}


class LookupProblem(Exception):
    """The model asked for something that isn't there. It gets this text and can try again."""


# ---------------------------------------------------------------- what the model can ask for

GROUP = {"type": "string", "description": "Only this group of machines, by its exact name."}
MACHINE = {"type": "string", "description": "Only this machine, by its exact name."}
LIMIT = {"type": "integer", "minimum": 1, "maximum": MOST, "description": f"How many rows to return, at most {MOST}. Default 20."}
FILTERS = {
    "machine": MACHINE,
    "group": GROUP,
    "status": {"type": "string", "enum": ["open", "closed", "accepted"],
               "description": "open (default): the last scan still found it. closed: a later scan no longer found it. accepted: somebody accepted the risk."},
    "kind": {"type": "string", "enum": ["vulnerabilities", "hardening", "all"],
             "description": "vulnerabilities (default): everything except hardening. hardening: only settings that should be stricter."},
    "severity": {"type": "array", "items": {"type": "string", "enum": list(SEVERITIES)}, "description": "Only these severities."},
    "vulnerability_id": {"type": "string", "description": "One CVE, KB or advisory number, for example CVE-2024-38063 or KB5031364."},
    "text": {"type": "string", "description": "Words that the title or the affected product contains, for example Exchange or OpenSSL."},
    "tag": {"type": "string", "description": "A DefectDojo tag. Useful ones: ai-agent (installed AI agents), windows, os, priority-1 (fix first), priority-2, priority-3."},
    "known_exploited": {"type": "boolean", "description": "true: only vulnerabilities that attackers are known to use."},
    "ransomware": {"type": "boolean", "description": "true: only vulnerabilities that ransomware groups are known to use."},
    "min_epss": {"type": "number", "minimum": 0, "maximum": 1, "description": "Only with at least this EPSS probability of being exploited, 0 to 1."},
    "found_from": {"type": "string", "description": "First found on or after this date, YYYY-MM-DD."},
    "found_to": {"type": "string", "description": "First found on or before this date, YYYY-MM-DD."},
    "closed_from": {"type": "string", "description": "Closed on or after this date, YYYY-MM-DD. Use it with status closed."},
    "closed_to": {"type": "string", "description": "Closed on or before this date, YYYY-MM-DD. Use it with status closed."},
}


def _tool(name, description, properties, required=()):
    return {"name": name, "description": description,
            "input_schema": {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}}


TOOLS = [
    _tool("overview", "The state of all machines, or of one group: open vulnerabilities by severity, how many are known to be exploited, "
          "machines at risk, machines without a recent scan, and the same numbers for each group. Start here for general questions.",
          {"group": GROUP}),
    _tool("list_machines", "Machines with their group, risk, open vulnerabilities by severity, and date of the last scan, the most urgent first.",
          {"group": GROUP, "name_contains": {"type": "string", "description": "Part of the machine's name."},
           "only": {"type": "string", "enum": ["all", "at_risk", "exploited", "old_scan", "never_scanned"],
                    "description": "at_risk: with an open Critical, High or known exploited vulnerability. old_scan: the last scan is more than 7 days ago. Default all."},
           "limit": LIMIT, "skip": {"type": "integer", "minimum": 0, "maximum": 100000, "description": "Leave out this many rows, to get the next ones."}}),
    _tool("search_findings", "Findings that match all the filters, with their machine and a short fix, and how many match in total.",
          {**FILTERS, "sort": {"type": "string", "enum": ["urgent", "newest", "oldest"],
                               "description": "urgent (default): known exploited first, then by severity and EPSS."},
           "limit": LIMIT, "skip": {"type": "integer", "minimum": 0, "maximum": 100000, "description": "Leave out this many rows, to get the next ones."}}),
    _tool("count_findings", "Count the findings that match all the filters, for each value of one property, the largest first. "
          "Use it for \"how many\", \"which machines have\" and \"what is most common\" instead of reading long lists.",
          {**FILTERS, "by": {"type": "string", "enum": ["severity", "machine", "group", "title", "product", "vulnerability_id", "month_found", "month_closed"],
                             "description": "product: the affected software."},
           "limit": LIMIT}, ["by"]),
    _tool("get_finding", "Everything about one finding: description, fix, impact, references, dates and tags.",
          {"id": {"type": "integer", "minimum": 1, "maximum": 2147483647, "description": "The finding's number, from another lookup."}}, ["id"]),
    _tool("what_to_fix_first", "The work that removes the most urgent open vulnerabilities, most urgent first: each update or step with how "
          "many findings it solves and on which machines, and the known exploited vulnerabilities.",
          {"group": GROUP, "machine": MACHINE, "limit": LIMIT}),
]
NAMES = {tool["name"]: tool["input_schema"] for tool in TOOLS}


def check(name, asked):
    """What the model asked for, with nothing in it that the schema doesn't allow."""
    schema = NAMES.get(name)
    if schema is None:
        raise LookupProblem("There is no lookup with this name.")
    if not isinstance(asked, dict):
        raise LookupProblem("The input must be an object.")
    clean = {}
    for key, value in asked.items():
        rule = schema["properties"].get(key)
        if rule is None:
            raise LookupProblem(f"{key[:40]!r} is not an input of {name}.")
        if value is None or value in ("", []):
            continue  # not chosen
        clean[key] = _value(key, value, rule)
    for key in schema["required"]:
        if key not in clean:
            raise LookupProblem(f"{key} is missing.")
    return clean


def _value(key, value, rule):
    kind = rule["type"]
    if kind == "array":
        if not isinstance(value, list) or len(value) > 20:
            raise LookupProblem(f"{key} must be a short list.")
        return [_value(key, entry, rule["items"]) for entry in value]
    if kind == "boolean":
        if not isinstance(value, bool):
            raise LookupProblem(f"{key} must be true or false.")
        return value
    if kind in {"integer", "number"}:
        if isinstance(value, bool) or not isinstance(value, int if kind == "integer" else (int, float)):
            raise LookupProblem(f"{key} must be a number.")
        if not rule["minimum"] <= value <= rule["maximum"]:
            raise LookupProblem(f"{key} must be from {rule['minimum']} to {rule['maximum']}.")
        return value
    if not isinstance(value, str) or len(value) > 300 or "\0" in value:
        raise LookupProblem(f"{key} must be a short text.")
    if "enum" in rule and value not in rule["enum"]:
        raise LookupProblem(f"{key} must be one of: {', '.join(rule['enum'])}.")
    if key.endswith(("_from", "_to")):
        try:
            return datetime.date.fromisoformat(value)
        except ValueError:
            raise LookupProblem(f"{key} must be a date like 2026-12-31.") from None
    return value.strip()


# ---------------------------------------------------------------- the lookups

def _reports():
    from dojo.settings import vulnagent_reports  # noqa: PLC0415
    return vulnagent_reports


def _group(user, name):
    """The number of a group that this person may see."""
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415
    groups = dict(get_authorized_products("view", user=user).order_by().values_list("prod_type", "prod_type__name").distinct())
    for number, group in groups.items():
        if group.lower() == name.lower():
            return number
    known = ", ".join(sorted(groups.values(), key=str.lower)[:40]) or "none"
    raise LookupProblem(f"There is no group with this name. The groups are: {known}.")


def _machine(user, name):
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415
    machines = get_authorized_products("view", user=user).order_by("name")
    found = list(machines.filter(name__iexact=name).values_list("id", flat=True)[:20])
    if found:
        return found
    near = list(machines.filter(name__icontains=name).values_list("name", flat=True)[:10])
    raise LookupProblem("There is no machine with this name." + (f" Similar names: {', '.join(near)}." if near else ""))


def _findings(user, asked):
    """The findings that match the filters. Without filters: the same open vulnerabilities as in the reports."""
    from django.db.models import Q  # noqa: PLC0415
    from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415
    from dojo.vulnerability.queries import finding_ids_with_vulnerability_ids  # noqa: PLC0415
    found = get_authorized_findings("view", user=user).filter(duplicate=False, false_p=False, out_of_scope=False)
    status = asked.get("status", "open")
    if status == "open":
        found = found.filter(active=True, risk_accepted=False, is_mitigated=False)
    elif status == "closed":
        found = found.filter(is_mitigated=True)
    else:
        found = found.filter(risk_accepted=True)
    kind = asked.get("kind", "vulnerabilities")
    if kind == "vulnerabilities":
        found = found.exclude(tags__name="hardening")
    elif kind == "hardening":
        found = found.filter(tags__name="hardening")
    if "machine" in asked:
        found = found.filter(test__engagement__product__in=_machine(user, asked["machine"]))
    if "group" in asked:
        found = found.filter(test__engagement__product__prod_type=_group(user, asked["group"]))
    if "severity" in asked:
        found = found.filter(severity__in=asked["severity"])
    if "vulnerability_id" in asked:
        found = found.filter(id__in=finding_ids_with_vulnerability_ids(asked["vulnerability_id"], lookup="iexact"))
    for word in asked.get("text", "").split()[:8]:
        found = found.filter(Q(title__icontains=word) | Q(component_name__icontains=word))
    if "tag" in asked:
        found = found.filter(tags__name=asked["tag"].lower())
    for key, field in (("known_exploited", "known_exploited"), ("ransomware", "ransomware_used")):
        if key in asked:
            found = found.filter(**{field: True}) if asked[key] else found.exclude(**{field: True})
    if "min_epss" in asked:
        found = found.filter(epss_score__gte=asked["min_epss"])
    for key, field in (("found_from", "date__gte"), ("found_to", "date__lte"),
                       ("closed_from", "mitigated__date__gte"), ("closed_to", "mitigated__date__lte")):
        if key in asked:
            found = found.filter(**{field: asked[key]})
    return found


def _short(text, length):
    text = " ".join((text or "").split())
    return text if len(text) <= length else text[:length].rstrip() + " ..."


def _slim(row):
    """Without what is empty: every character costs, and "false" twenty times says nothing."""
    return {key: value for key, value in row.items() if value not in (None, "", False, [])}


def _vulnerability_ids(numbers):
    from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415
    out = {}
    for finding, name in FindingVulnerabilityReference.objects.filter(finding_id__in=numbers).order_by(
            "id").values_list("finding_id", "vulnerability__vulnerability_id"):
        out.setdefault(finding, []).append(name)
    return out


def overview(user, asked):
    reports = _reports()
    machines, findings, exploit_data = reports._load(user, _group(user, asked["group"]) if "group" in asked else None)

    def numbers(total):
        return {"risk": total["risk"], "machines": total["machines"], "machines_at_risk": total["at_risk"],
                "open_vulnerabilities": {severity: total[severity] for severity in reports.SEVERITIES},
                "known_exploited": total["exploited"], "hardening_findings": total["hardening"],
                "machines_with_a_scan_older_than_7_days": total["stale"], "machines_never_scanned": total["never"],
                "newest_scan": total["last_scan"]}
    groups = reports._groups(machines.values())
    out = numbers(reports._total(machines.values()))
    if not exploit_data and out["machines"]:
        out["note"] = "There is no data yet about which vulnerabilities are exploited: the daily CVE job hasn't run."
    out["exploited_vulnerabilities"] = [
        _slim({"title": row["title"], "severity": row["severity"], "ransomware": row["ransomware"], "machines": row["count"]})
        for row in reports.exploited_vulnerabilities(findings, machines)[:10]]
    out["groups"] = [{"name": group["name"], **numbers(group)} for group in groups[:MOST]]
    return out, f"{out['machines']} machines"


def list_machines(user, asked):
    reports = _reports()
    machines, _, _ = reports._load(user, _group(user, asked["group"]) if "group" in asked else None)
    keep = {"all": lambda m: True, "at_risk": lambda m: m["at_risk"], "exploited": lambda m: m["exploited"],
            "old_scan": lambda m: m["stale"], "never_scanned": lambda m: m["last_scan"] is None}[asked.get("only", "all")]
    part = asked.get("name_contains", "").lower()
    rows = sorted((m for m in machines.values() if keep(m) and part in m["name"].lower()), key=reports._worst_first)
    skip = asked.get("skip", 0)
    return {"total": len(rows), "machines": [
        {"id": m["id"], "name": m["name"], "group": m["group_name"], "risk": m["risk"],
         **{severity: m[severity] for severity in reports.SEVERITIES}, "known_exploited": m["exploited"],
         "hardening_findings": m["hardening"], "last_scan": m["last_scan"] or "never"}
        for m in rows[skip:skip + asked.get("limit", 20)]]}, f"{len(rows)} found"


def search_findings(user, asked):
    from django.db.models import F  # noqa: PLC0415
    found = _findings(user, asked)
    total = found.order_by().values("id").distinct().count()
    order = {"urgent": (F("known_exploited").desc(nulls_last=True), "numerical_severity", F("epss_score").desc(nulls_last=True), "id"),
             "newest": ("-date", "numerical_severity", "id"), "oldest": ("date", "numerical_severity", "id")}[asked.get("sort", "urgent")]
    skip = asked.get("skip", 0)
    rows = list(found.order_by(*order).values(
        "id", "title", "severity", "component_name", "component_version", "date", "mitigated", "mitigation", "known_exploited", "ransomware_used",
        "epss_score", machine=F("test__engagement__product__name"), machine_id=F("test__engagement__product"),
        group=F("test__engagement__product__prod_type__name"))[skip:skip + asked.get("limit", 20)])
    names = _vulnerability_ids([row["id"] for row in rows])
    return {"total": total, "findings": [_slim({
        "id": row["id"], "title": row["title"], "severity": row["severity"], "machine": row["machine"], "machine_id": row["machine_id"],
        "group": row["group"], "vulnerability_ids": names.get(row["id"], [])[:6],
        "product": " ".join(filter(None, (row["component_name"], row["component_version"]))),
        "found": row["date"], "closed": row["mitigated"] and row["mitigated"].date(),
        "known_exploited": bool(row["known_exploited"]), "ransomware": bool(row["ransomware_used"]),
        "epss": row["epss_score"] and round(row["epss_score"], 3), "fix": _short(row["mitigation"], 200)}) for row in rows]}, f"{total} found"


def count_findings(user, asked):
    from django.db.models import Count, F  # noqa: PLC0415
    from django.db.models.functions import TruncMonth  # noqa: PLC0415
    by = asked["by"]
    value = {"severity": F("severity"), "machine": F("test__engagement__product"), "group": F("test__engagement__product__prod_type__name"),
             "title": F("title"), "product": F("component_name"), "vulnerability_id": F("vulnerability_references__vulnerability__vulnerability_id"),
             "month_found": TruncMonth("date"), "month_closed": TruncMonth("mitigated")}[by]
    found = _findings(user, asked)
    rows = found.order_by().values(value=value).annotate(
        findings=Count("id", distinct=True), machines=Count("test__engagement__product", distinct=True))
    if by.startswith("month"):
        rows = rows.order_by(F("value").desc(nulls_last=True))
    else:
        rows = rows.order_by("-findings", "value")
    different = rows.count()
    rows = list(rows[:asked.get("limit", 20)])
    machines = {}
    if by == "machine":
        from dojo.models import Product  # noqa: PLC0415
        machines = {number: (name, group) for number, name, group in Product.objects.filter(
            id__in=[row["value"] for row in rows]).values_list("id", "name", "prod_type__name")}
    out = []
    for row in rows:
        value = row["value"]
        if by == "machine":
            name, group = machines.get(value, ("", ""))
            out.append({"machine": name, "machine_id": value, "group": group, "findings": row["findings"]})
        else:
            if by.startswith("month") and value:
                value = value.strftime("%Y-%m")
            out.append({by: value or "not given", "findings": row["findings"], "machines": row["machines"]})
    total = found.order_by().values("id").distinct().count()
    return {"total_findings": total, "different_values": different, "counts": out}, f"{total} found"


def get_finding(user, asked):
    from django.db.models import F  # noqa: PLC0415
    from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415
    mine = get_authorized_findings("view", user=user).filter(id=asked["id"])
    row = mine.values(
        "id", "title", "severity", "active", "is_mitigated", "risk_accepted", "false_p", "duplicate", "date", "mitigated", "component_name",
        "component_version", "file_path", "cvssv3", "cvssv3_score", "epss_score", "known_exploited", "ransomware_used", "kev_date", *LONG,
        machine=F("test__engagement__product__name"), machine_id=F("test__engagement__product"),
        group=F("test__engagement__product__prod_type__name")).first()
    if row is None:  # the same answer for one that exists, but not for this person
        raise LookupProblem("There is no finding with this number.")
    status = ("closed" if row["is_mitigated"] else "risk accepted" if row["risk_accepted"] else "false positive" if row["false_p"]
              else "duplicate" if row["duplicate"] else "open" if row["active"] else "inactive")
    for key in ("is_mitigated", "risk_accepted", "false_p", "duplicate", "active"):
        del row[key]
    for key, length in LONG.items():
        text = (row[key] or "").strip()
        row[key] = text if len(text) <= length else text[:length] + "\n[cut here: open the finding for the rest]"
    row["mitigated"] = row["mitigated"] and row["mitigated"].date()
    row["tags"] = sorted(filter(None, mine.values_list("tags__name", flat=True)))
    row["vulnerability_ids"] = _vulnerability_ids([row["id"]]).get(row["id"], [])[:60]
    return _slim({"status": status, **row}), "1 found"


def what_to_fix_first(user, asked):
    reports = _reports()
    machines, findings, _ = reports._load(user, _group(user, asked["group"]) if "group" in asked else None)
    if "machine" in asked:
        chosen = set(_machine(user, asked["machine"]))
        findings = [f for f in findings if f["product"] in chosen]
    fixes = reports.first_fixes(findings, machines)
    exploited = reports.exploited_vulnerabilities(findings, machines)
    limit = asked.get("limit", 20)
    return {"total_fixes": len(fixes), "fixes": [
        _slim({"fix": _short(fix["text"], 300), "about": _short(fix["about"], 200), "solves": fix["which"], "machines": fix["count"], "on": fix["on"]})
        for fix in fixes[:limit]],
        "total_exploited": len(exploited), "exploited": [
        _slim({"title": row["title"], "severity": row["severity"], "ransomware": row["ransomware"], "fix": _short(row["fix"], 200),
               "machines": row["count"], "on": row["on"]}) for row in exploited[:limit]]}, f"{len(fixes)} found"


LOOKUPS = {"overview": overview, "list_machines": list_machines, "search_findings": search_findings, "count_findings": count_findings,
           "get_finding": get_finding, "what_to_fix_first": what_to_fix_first}


def run(user, name, asked):
    """(answer for the model, what came out in a few words). Raises LookupProblem."""
    asked = check(name, asked)
    out, found = LOOKUPS[name](user, asked)
    return fit(out), found


def fit(out):
    """As JSON, not longer than SIZE: the end of the longest list is left out, and the answer says so."""
    text = json.dumps(out, ensure_ascii=False, default=str)
    while len(text) > SIZE:
        lists = [key for key, value in out.items() if isinstance(value, list) and len(value) > 1]
        if not lists:
            return text[:SIZE] + " [cut here]"
        key = max(lists, key=lambda k: len(json.dumps(out[k], default=str)))
        out = {**out, key: out[key][:len(out[key]) * 3 // 4], "cut": "The answer was too long: ask for fewer rows, or use skip for the next ones."}
        text = json.dumps(out, ensure_ascii=False, default=str)
    return text


# ---------------------------------------------------------------- for the pages

LABELS = {"overview": "Overview", "list_machines": "Machines", "search_findings": "Findings", "count_findings": "Number of findings",
          "get_finding": "Finding", "what_to_fix_first": "What to fix first"}


def describe(name, asked):
    """One lookup in words, for the person who asked and for the log. It is text from the model."""
    asked = asked if isinstance(asked, dict) else {}
    parts = []
    for key, value in asked.items():
        if key in {"limit", "skip"} or value in (None, "", []):
            continue
        if isinstance(value, list):
            value = ", ".join(map(str, value))
        elif isinstance(value, bool):
            value = "yes" if value else "no"
        parts.append(f"{re.sub('[^a-z ]', '', str(key).replace('_', ' '))[:30]}: {_short(str(value), 80)}")
    label = LABELS.get(name, "Unknown lookup")
    return label + (f" ({'; '.join(parts)})" if parts else "")
