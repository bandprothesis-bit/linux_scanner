#!/usr/bin/env python3
"""
dojo-aisoc - copy the scanned machines and their findings from DefectDojo to AiSOC.

Runs on one server, never on the scanned machines. Every Windows and Linux agent
already reports to DefectDojo, so this needs no change on them.

  * one AiSOC asset per DefectDojo asset (product),
  * findings that are no longer active in DefectDojo are closed in AiSOC,
  * DefectDojo is only read, and a machine that cannot be read completely is
    skipped, so a failed read never closes findings.

Needs the AiSOC patches in aisoc/patches and only the Python 3.6+ standard library.

  dojo-aisoc                 sync, using /etc/vulnagent/aisoc.json
  dojo-aisoc --dry-run       read DefectDojo and show what would be sent
"""

import argparse
import json
import os
import re
import socket
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0.0"
SOURCE = "defectdojo"
PAGE = 200
MAX_FINDINGS = 20000  # what AiSOC accepts for one asset
SEVERITIES = ["Info", "Low", "Medium", "High", "Critical"]
LOOPBACK = ("localhost", "127.0.0.1", "::1")

DEFAULT_CONFIG = {
    "defectdojo_url": "",            # https://dojo.example.com:8443
    "defectdojo_token": "",          # API v2 key of a user authorized on the organizations (or env DD_API_TOKEN)
    "defectdojo_ca_file": "",
    "aisoc_url": "http://127.0.0.1:8000",
    "aisoc_api_key": "",             # key with only the scope assets:sync (or env AISOC_API_KEY)
    "aisoc_ca_file": "",
    # Only assets with one of these engagements are machines; other DefectDojo products are left out.
    "engagements": ["vulnagent", "hardening", "ai-agents", "defender"],
    "minimum_severity": "Low",       # Info also sends inventory entries, such as valid certificates
    "allow_http": False,             # plain HTTP to another machine exposes the keys
    "timeout": 120,
}

CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
WINDOWS = re.compile(r"^(?P<os>.*Windows.*) (?P<version>\d+\.\d+\.\d+(?:\.\d+)?)?\.?, \d+ updates missing")
LINUX = re.compile(r"^(?P<os>.+), kernel (?P<kernel>[^,]+), ")


class SyncError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would send the API key along to wherever a redirect points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Api(object):
    def __init__(self, name, url, auth, ca_file, cfg):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise SystemExit("%s url is missing or not a http(s) address: %r" % (name, url))
        if parts.scheme == "http" and parts.hostname not in LOOPBACK and not cfg["allow_http"]:
            raise SystemExit("%s url uses plain HTTP to another machine, which exposes the API key. "
                             "Use https, or set \"allow_http\": true for a closed lab network." % name)
        self.name, self.url, self.auth, self.timeout = name, url.rstrip("/"), auth, cfg["timeout"]
        context = ssl.create_default_context(cafile=ca_file or None)
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=context))

    def call(self, method, path, params=None, body=None):
        url = self.url + path + ("?" + urllib.parse.urlencode(params) if params else "")
        req = urllib.request.Request(url, method=method, headers={
            "Authorization": self.auth, "Accept": "application/json", "Content-Type": "application/json",
            "User-Agent": "dojo-aisoc/" + VERSION}, data=None if body is None else json.dumps(body).encode("utf-8"))
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            hint = {401: " (wrong or expired API key?)", 403: " (the key lacks the permission)",
                    404: " (is the address right, and is AiSOC patched?)"}.get(e.code, "")
            raise SyncError("%s returned HTTP %d%s for %s: %s" % (
                self.name, e.code, hint, path, e.read().decode("utf-8", "replace")[:500]))
        except (urllib.error.URLError, socket.timeout, OSError, ValueError) as e:
            raise SyncError("cannot read %s at %s: %s" % (self.name, self.url, getattr(e, "reason", e)))

    def pages(self, path, **params):
        """Every row of a DefectDojo list. Raises when the list changed while it was read."""
        rows, offset = {}, 0
        while True:
            page = self.call("GET", path, dict(params, limit=PAGE, offset=offset))
            for row in page["results"]:
                rows[row["id"]] = row
            offset += PAGE
            if offset >= page["count"] or not page["results"]:
                break
        if len(rows) != page["count"]:
            raise SyncError("%s changed while it was read (%d of %d rows)" % (path, len(rows), page["count"]))
        return list(rows.values())


def load_config(path):
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
        if os.name == "posix" and os.stat(path).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            print("warning: %s holds API keys but others can read it. Run: chmod 600 %s" % (path, path), file=sys.stderr)
    except (OSError, ValueError) as e:
        raise SystemExit("cannot read %s: %s" % (path, e))
    cfg.update({k: v for k, v in user.items() if not k.startswith("_")})
    cfg["defectdojo_token"] = cfg["defectdojo_token"] or os.environ.get("DD_API_TOKEN", "")
    cfg["aisoc_api_key"] = cfg["aisoc_api_key"] or os.environ.get("AISOC_API_KEY", "")
    if cfg["minimum_severity"] not in SEVERITIES:
        raise SystemExit("minimum_severity must be one of %s" % ", ".join(SEVERITIES))
    return cfg


def clip(s, n):
    s = str(s or "")
    return s if len(s) <= n else s[:n - 3] + "..."


def plain(s):
    """The agents write DefectDojo markdown; AiSOC shows plain text."""
    return clip((s or "").replace("**", ""), 20000)


def parse_os(description):
    """The agents put the OS into the description of the scan: '<host> - <os> <version>, ...'"""
    text = (description or "").partition(" - ")[2]
    m = WINDOWS.match(text)
    if m:
        return clip(m.group("os"), 100), clip(m.group("version"), 100) or None
    m = LINUX.match(text)
    if m:
        return clip(m.group("os"), 100), clip("kernel " + m.group("kernel"), 100)
    return None, None


def convert_finding(f, category, dojo_url):
    ids = [v["vulnerability_id"] if isinstance(v, dict) else v for v in f.get("vulnerability_ids") or []]
    cves = [i.upper() for i in ids if CVE.match(i)]
    tags = f.get("tags") or []
    priority = next((n for n in (1, 2, 3) if "priority-%d" % n in tags), None)
    score = next((f[k] for k in ("cvssv4_score", "cvssv3_score") if f.get(k) is not None), None)
    meta = {
        "category": category,
        "cves": cves,
        "component": f.get("component_name"),
        "component_version": f.get("component_version"),
        "solution": plain(f.get("mitigation")),
        "impact": plain(f.get("impact")),
        "references": [r.strip() for r in (f.get("references") or "").splitlines() if r.strip()][:20],
        "priority": priority,
        "url": "%s/finding/%d" % (dojo_url, f["id"]),
    }
    return {
        "external_id": str(f["id"]),
        "title": clip(f.get("title") or "Finding %d" % f["id"], 512),
        "severity": f["severity"].lower(),
        "cve_id": cves[0] if cves else None,
        "description": plain(f.get("description")),
        "cvss_score": score,
        "epss_score": f.get("epss_score"),
        "is_exploited": bool(f.get("known_exploited") or f.get("ransomware_used") or "exploited" in tags),
        "first_found": f["date"][:10] + "T00:00:00Z" if f.get("date") else None,
        "metadata": {k: v for k, v in meta.items() if v},
    }


def convert_asset(product, organization, tests, findings, cfg):
    """tests: [(engagement name, test)], findings: active DefectDojo findings of this product."""
    category = {t["id"]: name for name, t in tests}
    floor = SEVERITIES.index(cfg["minimum_severity"])
    os_name = os_version = None
    for _, test in tests:
        name, version = parse_os(test.get("description"))
        if name:
            os_name, os_version = name, version
    asset = {
        "source": SOURCE,
        "external_id": str(product["id"]),
        "name": clip(product["name"], 512),
        "os": os_name,
        "os_version": os_version,
        "tags": [organization] if organization else [],
        "last_scan": max(t["updated"] for _, t in tests),
        "findings": [convert_finding(f, category[f["test"]], cfg["defectdojo_url"].rstrip("/")) for f in findings
                     if f["test"] in category and f["severity"] in SEVERITIES and SEVERITIES.index(f["severity"]) >= floor],
    }
    if len(asset["findings"]) > MAX_FINDINGS:
        raise SyncError("%d findings, more than the %d AiSOC accepts. Raise minimum_severity." % (
            len(asset["findings"]), MAX_FINDINGS))
    return {k: v for k, v in asset.items() if v is not None}


def machines(dojo, cfg):
    """[(product, organization, [(engagement name, test)])] for every product an agent reports to."""
    wanted = set(cfg["engagements"])
    engagements = {e["id"]: e for e in dojo.pages("/api/v2/engagements/", o="created") if e["name"] in wanted}
    tests = {}
    for t in dojo.pages("/api/v2/tests/", o="created"):
        e = engagements.get(t["engagement"])
        if e and t.get("updated"):
            tests.setdefault(e["product"], []).append((e["name"], t))
    organizations = {p["id"]: p["name"] for p in dojo.pages("/api/v2/product_types/")}
    return [(p, organizations.get(p["prod_type"]), tests[p["id"]])
            for p in dojo.pages("/api/v2/products/", o="id") if p["id"] in tests]


def sync(dojo, aisoc, cfg, dry_run=False):
    """Returns the number of machines that failed."""
    found = machines(dojo, cfg)
    if not found:
        raise SyncError("DefectDojo shows no scanned machines to this user. Is the user authorized on the organizations?")
    failed = 0
    for product, organization, tests in sorted(found, key=lambda x: x[0]["name"]):
        try:
            findings = dojo.pages("/api/v2/findings/", o="id", active="true", duplicate="false",
                                  test__engagement__product=product["id"])
            asset = convert_asset(product, organization, tests, findings, cfg)
            if dry_run:
                print("%s: %s, %d findings" % (asset["name"], asset.get("os") or "OS not reported", len(asset["findings"])))
                continue
            r = aisoc.call("PUT", "/api/v1/assets/sync", body=asset)
            print("%s: %d open, %d new, %d closed" % (asset["name"], r["findings_open"], r["findings_new"], r["findings_closed"]))
        except SyncError as e:
            failed += 1
            print("FAILED %s: %s" % (product["name"], e), file=sys.stderr)
    print("%d machines, %d failed" % (len(found), failed))
    return failed


def main(argv=None):
    ap = argparse.ArgumentParser(description="Copy scanned machines and findings from DefectDojo to AiSOC.")
    ap.add_argument("-c", "--config", default="/etc/vulnagent/aisoc.json")
    ap.add_argument("--dry-run", action="store_true", help="read DefectDojo, send nothing")
    ap.add_argument("-V", "--version", action="version", version="dojo-aisoc " + VERSION)
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    if not cfg["defectdojo_token"]:
        raise SystemExit("defectdojo_token is not set (config, or env DD_API_TOKEN)")
    if not cfg["aisoc_api_key"] and not args.dry_run:
        raise SystemExit("aisoc_api_key is not set (config, or env AISOC_API_KEY)")
    dojo = Api("DefectDojo", cfg["defectdojo_url"], "Token " + cfg["defectdojo_token"], cfg["defectdojo_ca_file"], cfg)
    aisoc = Api("AiSOC", cfg["aisoc_url"], "Bearer " + cfg["aisoc_api_key"], cfg["aisoc_ca_file"], cfg)
    try:
        return 1 if sync(dojo, aisoc, cfg, args.dry_run) else 0
    except SyncError as e:
        print("FAILED: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
