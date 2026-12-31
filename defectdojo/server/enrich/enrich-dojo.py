#!/usr/bin/env python3
"""
enrich-dojo - add exploit data to the findings in DefectDojo, so the ones to patch first stand out.

A severity says how bad a vulnerability could be, not whether anybody uses it. Once a
day, on the DefectDojo server (never on a scanned machine), this job

  1. reads the open vulnagent and Defender findings from DefectDojo,
  2. downloads four public lists and matches them locally,
       CISA KEV    vulnerabilities known to be exploited, and by ransomware
       EPSS        probability of exploitation in the next 30 days
       Exploit-DB  public exploit code
       MSRC        Microsoft's exploited / exploitation-more-likely rating, and
                   which CVEs a missing Windows update (KB) fixes
  3. writes DefectDojo's own EPSS / KEV fields, tags (priority-1, exploited, kev, ...)
     and the reasons in the finding's Impact field. The severity is never changed.

Nothing about your machines is sent out: whole lists are downloaded, no CVE or host
name is looked up online. If a list cannot be downloaded and the saved copy is too
old, nothing is written, so a network problem never looks like "not exploited".

As a systemd service it also answers the button "Check CVEs now" of DefectDojo's page
Configuration > CVE Data. The page writes a number into the file request in the job's state
folder, which starts the service (enrich-dojo.path). The job then downloads every list again
and says in state.json how far it is and how it went. See extra_settings/vulnagent_cve.py.

Only the Python 3.6+ standard library is required.

  enrich-dojo --dry-run                 show what would change
  enrich-dojo                           update DefectDojo
  enrich-dojo --fresh                   the same, and download every list again
  enrich-dojo --file scan.json -o out.json   enrich a report file instead
"""

import argparse
import csv
import datetime
import io
import json
import os
import re
import signal
import socket
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

VERSION = "1.1.0"
MARK = "Exploit data (enrich-dojo):"      # first line of an Impact text this job wrote

DEFAULT_CONFIG = {
    "url": "",                            # https://defectdojo.example.com
    "api_token": "",                      # or env DD_API_TOKEN
    "verify_tls": True,
    "ca_file": "",                        # relative = next to the config file
    "timeout": 120,
    "tags": ["vulnagent", "defender"],    # only findings with one of these tags; [] = all
    "epss_threshold": 0.1,                # EPSS from here on means priority 2
    "use_exploitdb": True,
    "use_msrc": True,
    "msrc_months": 3,                     # newest MSRC months to load, plus the month of each missing KB
    "cache_dir": "",                      # default: $CACHE_DIRECTORY (systemd) or ~/.cache/enrich-dojo
    "max_cache_days": 7,                  # an older saved list is not used when a download fails
    "kev_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "kev_mirror_url": "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
    "epss_url": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    "exploitdb_url": "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
    "msrc_url": "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/",
}

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
KB_RE = re.compile(r"^KB\d{6,8}$")
REQUEST_RE = re.compile(r"^[0-9a-f]{16}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
MAX_DOWNLOAD = 64 * 1024 * 1024
MAX_UNPACKED = 256 * 1024 * 1024
MAX_MSRC_DOCS = 36
FRESH_HOURS = 20                          # a saved list this new is not downloaded again
SOURCES = ("CISA KEV", "EPSS", "Exploit-DB", "Microsoft")
# fewer entries than this = a broken download, not a real list
MIN_KEV, MIN_EPSS, MIN_EDB = 1000, 100000, 10000
OUR_TAGS = {"priority-1", "priority-2", "priority-3", "exploited", "kev", "ransomware",
            "public-exploit", "exploit-likely"}


class FeedError(Exception):
    pass


class Stopped(BaseException):
    """systemd stops the job (or its time is up)."""


def log(msg, *args):
    print(msg % args if args else msg, flush=True)


# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------

def load_config(path, required=True):
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
    except OSError as e:
        if required:
            raise SystemExit("cannot read %s: %s" % (path, e.strerror))
        user = {}
    except ValueError as e:
        raise SystemExit("cannot parse %s: %s" % (path, e))
    else:
        if os.name == "posix" and os.stat(path).st_mode & stat.S_IRWXO:
            log("warning: %s holds a token but is readable by every user (chmod o= it)", path)
    cfg.update({k: v for k, v in user.items() if not k.startswith("_")})
    cfg["api_token"] = cfg["api_token"] or os.environ.get("DD_API_TOKEN", "")
    if cfg["ca_file"]:
        cfg["ca_file"] = os.path.join(os.path.dirname(os.path.abspath(path)), cfg["ca_file"])
    cfg["cache_dir"] = (cfg["cache_dir"] or os.environ.get("CACHE_DIRECTORY", "").split(":")[0]
                        or os.path.expanduser("~/.cache/enrich-dojo"))
    return cfg


# --------------------------------------------------------------------------
# what the page CVE Data shows
# --------------------------------------------------------------------------

class State(object):
    """The files request and state.json in the job's state folder. Without a folder (a run by hand,
    or an old systemd) it does nothing. state.json never names a machine or a finding, because
    every user of this server can read it."""

    def __init__(self, folder):
        self.folder = folder
        self.data = self.load()

    def load(self):
        if not self.folder:
            return {}
        try:
            with open(os.path.join(self.folder, "state.json"), encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def save(self):
        if not self.folder:
            return
        path = os.path.join(self.folder, "state.json")
        try:
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=1)
            os.chmod(path + ".tmp", 0o644)  # DefectDojo's container has another user
            os.replace(path + ".tmp", path)
        except OSError as e:  # the findings matter more than this page
            log("warning: cannot write %s: %s", path, e.strerror)

    def asked(self):
        """The number that the page wrote, if no run has answered it yet."""
        if not self.folder:
            return None
        try:
            with open(os.path.join(self.folder, "request"), "rb") as f:
                number = f.read(100).decode("ascii", "replace").strip()
        except OSError:
            return None
        return number if REQUEST_RE.match(number) and number != self.data.get("answered") else None

    def start(self, number, fresh):
        if number:
            self.data["answered"] = number
        self.data["running"] = {"started": int(time.time()), "asked": bool(number), "fresh": fresh}
        self.step("Reading the open findings")

    def step(self, text):
        if self.data.get("running"):
            self.data["running"].update(step=text, seen=int(time.time()))
            self.save()

    def finish(self, result):
        run = self.data.pop("running", None) or {}
        self.data["last"] = dict(result, started=run.get("started"), finished=int(time.time()),
                                 asked=bool(run.get("asked")), fresh=bool(run.get("fresh")))
        self.save()


# --------------------------------------------------------------------------
# public lists
# --------------------------------------------------------------------------

class HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.HTTPError(newurl, code, "redirect away from https refused", headers, fp)
        return urllib.request.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)


def download(url, timeout, accept="*/*", retries=3):
    if not url.lower().startswith("https://"):
        raise FeedError("%s is not an https address" % url)
    opener = urllib.request.build_opener(HttpsOnly)
    host = urllib.parse.urlsplit(url).netloc
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "enrich-dojo/" + VERSION,
                                                       "Accept": accept})
            with opener.open(req, timeout=timeout) as r:
                data = r.read(MAX_DOWNLOAD + 1)
            if len(data) > MAX_DOWNLOAD:
                raise FeedError("the file from %s is larger than expected" % host)
            return data
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise FileNotFoundError(url)
            error = "HTTP %d from %s" % (e.code, host)
            if e.code not in (429, 500, 502, 503, 504):
                break
        except (urllib.error.URLError, socket.timeout, OSError) as e:
            error = "cannot reach %s: %s" % (host, getattr(e, "reason", e))
        if attempt < retries - 1:
            time.sleep(2 ** (attempt + 1))
    raise FeedError(error)


def unpack(data):
    """gunzip with a size limit; plain data is returned as it is."""
    if data[:2] != b"\x1f\x8b":
        return data
    out = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        text = out.decompress(data, MAX_UNPACKED)
    except zlib.error as e:
        raise ValueError("damaged gzip file: %s" % e)
    if out.unconsumed_tail:
        raise ValueError("unpacked file is larger than expected")
    if not out.eof:
        raise ValueError("incomplete gzip file")
    return text


def parse_kev(data):
    out = {}
    for v in json.loads(data.decode("utf-8"))["vulnerabilities"]:
        cve, added = str(v.get("cveID", "")).strip().upper(), str(v.get("dateAdded", ""))
        if CVE_RE.match(cve):
            out[cve] = {"date": added if DATE_RE.match(added) else None,
                        "ransomware": v.get("knownRansomwareCampaignUse") == "Known"}
    if len(out) < MIN_KEV:
        raise ValueError("only %d entries" % len(out))
    return out


def parse_epss(data):
    out = {}
    rows = csv.reader(line for line in io.StringIO(unpack(data).decode("utf-8")) if not line.startswith("#"))
    if [c.strip() for c in next(rows, [])[:3]] != ["cve", "epss", "percentile"]:
        raise ValueError("unknown columns")
    for row in rows:
        if len(row) >= 3 and CVE_RE.match(row[0]):
            score, pct = float(row[1]), float(row[2])
            if not (0 <= score <= 1 and 0 <= pct <= 1):
                raise ValueError("score out of range for %s" % row[0])
            out[row[0]] = (score, pct)
    if len(out) < MIN_EPSS:
        raise ValueError("only %d entries" % len(out))
    return out


def parse_exploitdb(data):
    out, n = set(), 0
    for row in csv.DictReader(io.StringIO(data.decode("utf-8", "replace"))):
        n += 1
        out.update(c for c in (x.strip().upper() for x in (row.get("codes") or "").split(";")) if CVE_RE.match(c))
    if n < MIN_EDB or not out:
        raise ValueError("only %d entries" % n)
    return out


def text_of(x):
    """MSRC wraps strings as {"Value": "..."}"""
    return str((x.get("Value") if isinstance(x, dict) else x) or "")


def parse_msrc(data):
    """One month: ({cve: "exploited" | "likely" | ""}, {KB: set of CVEs it fixes})"""
    status, kbs = {}, {}
    vulns = json.loads(data.decode("utf-8-sig"))["Vulnerability"]
    for v in vulns or []:
        cve = str(v.get("CVE", "")).strip().upper()
        if not CVE_RE.match(cve):
            continue
        texts = [text_of(t.get("Description")).lower() for t in v.get("Threats") or []]
        texts = [t for t in texts if "exploited:" in t]
        if any("exploited:yes" in t or "exploitation detected" in t for t in texts):
            status[cve] = "exploited"
        elif any("exploitation more likely" in t for t in texts):
            status[cve] = "likely"
        else:
            status[cve] = ""
        for r in v.get("Remediations") or []:
            kb = "KB" + text_of(r.get("Description")).strip().upper().replace("KB", "", 1).strip()
            if KB_RE.match(kb):
                kbs.setdefault(kb, set()).add(cve)
    return status, kbs


def pack_msrc(parsed):
    """A month is about 25 MB as downloaded; only this part of it is saved."""
    return json.dumps([parsed[0], {kb: sorted(cves) for kb, cves in parsed[1].items()}]).encode("utf-8")


def read_msrc(data):
    status, kbs = json.loads(data.decode("utf-8"))
    return status, {kb: set(cves) for kb, cves in kbs.items()}


class Feeds(object):
    """Downloaded lists with a saved copy each. A list is either usable or a FeedError."""

    def __init__(self, cfg, now=None, fresh=False, step=None):
        self.cfg = cfg
        self.now = now or time.time()
        self.fresh = fresh                # download every list again, also one saved an hour ago
        self.step = step or (lambda text: None)
        self.sources = []                 # for each list: where it came from this time, and its size
        self.kev, self.epss, self.exploits = {}, {}, set()
        self.msrc_status, self.kb_cves = {}, {}
        self.info = {}

    def fetch(self, name, urls, parse, fresh_hours=FRESH_HOURS, pack=None, read_saved=None,
              accept="*/*"):
        """The list, and a note of where it came from in self.got."""
        read_saved = read_saved or parse
        if self.fresh:
            fresh_hours = 0
        path = os.path.join(self.cfg["cache_dir"], name)
        try:
            age = max(0.0, self.now - os.path.getmtime(path)) / 3600
        except OSError:
            age = None
        if age is not None and age < fresh_hours:
            try:
                result = self.read(path, read_saved)
                self.got = {"from": "saved", "time": int(self.now - age * 3600)}
                return result
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                age = None  # damaged copy: download again
        errors, missing = [], 0
        for url in urls:
            try:
                data = download(url, self.cfg["timeout"], accept)
                result = parse(data)
            except FileNotFoundError:
                missing += 1
                errors.append("HTTP 404 from " + urllib.parse.urlsplit(url).netloc)
                continue
            except FeedError as e:
                errors.append(str(e))
                continue
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                errors.append("unusable data from %s: %s" % (urllib.parse.urlsplit(url).netloc, e))
                continue
            os.makedirs(self.cfg["cache_dir"], mode=0o700, exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "wb") as f:
                f.write(pack(result) if pack else data)
            os.replace(tmp, path)
            self.got = {"from": "download", "time": int(time.time())}
            return result
        if age is not None and age <= float(self.cfg["max_cache_days"]) * 24:
            try:
                result = self.read(path, read_saved)
                log("warning: %s: %s. Using the copy saved %d hours ago.", name, "; ".join(errors), age)
                self.got = {"from": "old copy", "time": int(self.now - age * 3600), "problem": "; ".join(errors)}
                return result
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                pass
        if missing == len(urls):
            raise FileNotFoundError(name)
        raise FeedError("%s: %s" % (name, "; ".join(errors)))

    @staticmethod
    def read(path, parse):
        with open(path, "rb") as f:
            return parse(f.read())

    def source(self, name, load):
        """Load one of the lists and note how that went. Returns what went wrong, if anything did."""
        self.step("Downloading: " + name if self.fresh else "Reading the list: " + name)
        self.got = {}
        try:
            size = load()
        except (FileNotFoundError, FeedError) as e:
            problem = str(e) if isinstance(e, FeedError) else "%s: not found at the configured address" % e
            self.sources.append({"name": name, "from": "nowhere", "problem": problem})
            return problem
        self.sources.append(dict(self.got, name=name, size=size))
        return None

    def load(self, kb_months):
        c = self.cfg

        def kev():
            self.kev = self.fetch("kev.json", [u for u in (c["kev_url"], c["kev_mirror_url"]) if u], parse_kev)
            return len(self.kev)

        def epss():
            self.epss = self.fetch("epss.csv.gz", [c["epss_url"]], parse_epss)
            return len(self.epss)

        def exploitdb():
            self.exploits = self.fetch("exploitdb.csv", [c["exploitdb_url"]], parse_exploitdb)
            return len(self.exploits)

        def msrc():
            self.load_msrc(kb_months)
            return len(self.msrc_status)

        lists = [(SOURCES[0], kev, True), (SOURCES[1], epss, True), (SOURCES[2], exploitdb, c["use_exploitdb"]),
                 (SOURCES[3], msrc, c["use_msrc"])]
        problems = []
        for name, load, wanted in lists:  # all of them, so that one run says everything that is wrong
            if wanted:
                problems.append(self.source(name, load))
            else:
                self.sources.append({"name": name, "from": "off"})
        if any(problems):
            raise FeedError("; ".join(filter(None, problems)))
        self.info = {"kev": len(self.kev), "epss": len(self.epss), "exploitdb_cves": len(self.exploits)}
        if c["use_msrc"]:
            self.info.update(msrc_cves=len(self.msrc_status), msrc_kbs=len(self.kb_cves))
        log("lists: %s", ", ".join("%s %d" % kv for kv in sorted(self.info.items())))

    def load_msrc(self, kb_months):
        today = datetime.datetime.fromtimestamp(self.now, datetime.timezone.utc).date()
        recent = []
        y, m = today.year, today.month
        for _ in range(max(1, int(self.cfg["msrc_months"]))):
            recent.append((y, m))
            y, m = (y - 1, 12) if m == 1 else (y, m - 1)
        months = sorted(set(recent) | set(x for x in kb_months if (2016, 4) <= x <= recent[0]), reverse=True)
        if len(months) > MAX_MSRC_DOCS:
            log("warning: updates from %d different months are missing; reading the newest %d months",
                len(months), MAX_MSRC_DOCS)
            months = months[:MAX_MSRC_DOCS]
        got = []
        for n, ym in enumerate(months):
            self.step("%s: Microsoft, month %d of %d" % ("Downloading" if self.fresh else "Reading the list", n + 1, len(months)))
            doc = "%d-%s" % (ym[0], MONTHS[ym[1] - 1])
            try:
                status, kbs = self.fetch("msrc-%s.json" % doc, [self.cfg["msrc_url"].rstrip("/") + "/" + doc], parse_msrc,
                                         FRESH_HOURS if ym in recent else 24 * 7, pack_msrc, read_msrc,
                                         "application/json")  # anything else gets XML
            except FileNotFoundError:
                if ym == recent[0]:
                    continue  # this month's list comes out on patch Tuesday
                raise FeedError("MSRC has no list for " + doc)
            got.append(self.got)
            rank = {"": 0, "likely": 1, "exploited": 2}
            for cve, s in status.items():
                if rank[s] >= rank[self.msrc_status.get(cve, "")]:
                    self.msrc_status[cve] = s
            for kb, cves in kbs.items():
                self.kb_cves.setdefault(kb, set()).update(cves)
        # one line for all months: the worst of them, and the oldest of those
        order = ["old copy", "saved", "download"]
        self.got = min(got, key=lambda g: (order.index(g["from"]), g["time"])) if got else {"from": "download", "time": int(time.time())}


# --------------------------------------------------------------------------
# rating
# --------------------------------------------------------------------------

def some(cves, n=5):
    cves = sorted(cves, key=lambda c: [int(x) for x in c.split("-")[1:]], reverse=True)
    return ", ".join(cves[:n]) + (" and %d more" % (len(cves) - n) if len(cves) > n else "")


def rate(ids, severity, feeds, cfg):
    """Everything the lists say about one finding, or None when it has no CVE."""
    ids = set(str(i).strip().upper() for i in ids)
    cves = set(i for i in ids if CVE_RE.match(i))
    from_kb = set()
    for kb in ids:
        if KB_RE.match(kb):
            from_kb |= feeds.kb_cves.get(kb, set())
    cves |= from_kb
    if not cves:
        return None
    kev = set(c for c in cves if c in feeds.kev)
    ransomware = set(c for c in kev if feeds.kev[c]["ransomware"])
    ms_exploited = set(c for c in cves if feeds.msrc_status.get(c) == "exploited")
    likely = set(c for c in cves if feeds.msrc_status.get(c) == "likely")
    public = cves & feeds.exploits
    top = max((c for c in cves if c in feeds.epss), key=lambda c: (feeds.epss[c], c), default=None)  # c: same answer every run
    epss, percentile = feeds.epss[top] if top else (None, None)
    exploited = kev | ms_exploited
    serious = str(severity).lower() in ("critical", "high")

    if exploited:
        priority = 1
    elif (epss or 0) >= float(cfg["epss_threshold"]) or (serious and (public or likely)):
        priority = 2
    else:
        priority = 3

    reasons = []
    if kev:
        reasons.append("Known to be exploited (CISA KEV): " + some(kev))
    if ms_exploited - kev:
        reasons.append("Exploited according to Microsoft: " + some(ms_exploited - kev))
    if ransomware:
        reasons.append("Used by ransomware: " + some(ransomware))
    if public:
        reasons.append("Public exploit code (Exploit-DB): " + some(public))
    if likely:
        reasons.append("Microsoft rates exploitation more likely: " + some(likely))
    if top:
        reasons.append("Chance of exploitation in the next 30 days (EPSS): %.1f%% (%s)" % (epss * 100, top))
    if from_kb:
        reasons.append("This update fixes %d %s (MSRC)" % (len(from_kb), "CVE" if len(from_kb) == 1 else "CVEs"))
    dates = sorted(feeds.kev[c]["date"] for c in kev if feeds.kev[c]["date"])
    return {
        "priority": priority, "exploited": bool(exploited), "kev": bool(kev),
        "kev_date": dates[0] if dates else None, "ransomware": bool(ransomware),
        "epss": epss, "epss_percentile": percentile, "public_exploit": bool(public),
        "exploit_likely": bool(likely), "cves": sorted(cves), "reasons": reasons,
    }


def tags_for(e):
    tags = {"priority-%d" % e["priority"]}
    for key, tag in (("exploited", "exploited"), ("kev", "kev"), ("ransomware", "ransomware"),
                     ("public_exploit", "public-exploit"), ("exploit_likely", "exploit-likely")):
        if e[key]:
            tags.add(tag)
    return tags


LABEL = {1: "Priority 1: patch now", 2: "Priority 2: patch soon", 3: "Priority 3: normal patch cycle"}


def changes(finding, e):
    """The fields of a DefectDojo finding that have to change (empty = up to date)."""
    old_tags = set(finding.get("tags") or [])
    ours = "exploited" in old_tags  # we set known_exploited earlier, so we may also clear it
    want = {
        "epss_score": e["epss"], "epss_percentile": e["epss_percentile"],
        "known_exploited": e["exploited"], "ransomware_used": e["ransomware"], "kev_date": e["kev_date"],
        "tags": sorted((old_tags - OUR_TAGS) | tags_for(e)),
    }
    if not ours:  # keep what another tool or a person set
        for k in ("known_exploited", "ransomware_used", "kev_date"):
            want[k] = want[k] or finding.get(k)
        want["known_exploited"] = bool(want["known_exploited"])
        want["ransomware_used"] = bool(want["ransomware_used"])
    if e["epss"] is None:
        want.pop("epss_score"), want.pop("epss_percentile")
    impact = finding.get("impact") or ""
    if not impact.strip() or impact.startswith(MARK):
        want["impact"] = "\n".join([MARK, "", "**%s**" % LABEL[e["priority"]], ""] + ["* " + r for r in e["reasons"]])
    have = dict(finding, tags=sorted(old_tags), impact=impact.replace("\r\n", "\n"))
    return {k: v for k, v in want.items() if have.get(k) != v}


# --------------------------------------------------------------------------
# DefectDojo
# --------------------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None  # a redirect would carry the API token to another address


class Dojo(object):
    def __init__(self, cfg):
        if not cfg["url"] or not cfg["api_token"]:
            raise SystemExit("url and api_token must be set in the config file (or env DD_API_TOKEN)")
        self.base = cfg["url"].rstrip("/") + "/api/v2/"
        self.cfg = cfg
        ctx = ssl.create_default_context(cafile=cfg["ca_file"] or None)
        if not cfg["verify_tls"]:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))

    def call(self, method, path, body=None, retries=3):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        for attempt in range(retries):
            req = urllib.request.Request(self.base + path, data=data, method=method, headers={
                "Authorization": "Token " + self.cfg["api_token"], "Content-Type": "application/json",
                "Accept": "application/json", "User-Agent": "enrich-dojo/" + VERSION})
            try:
                with self.opener.open(req, timeout=self.cfg["timeout"]) as r:
                    return json.loads(r.read().decode("utf-8") or "null")
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:300]
                if e.code in (429, 502, 503, 504) and attempt < retries - 1:
                    time.sleep(2 ** (attempt + 1))
                    continue
                hint = {301: " (wrong url: http or https?)", 302: " (wrong url: http or https?)",
                        401: " (wrong API token?)", 403: " (the token's user may not edit findings)"}.get(e.code, "")
                raise RuntimeError("DefectDojo returned HTTP %d%s: %s" % (e.code, hint, detail))
            except (urllib.error.URLError, socket.timeout, OSError) as e:
                if attempt < retries - 1:
                    time.sleep(2 ** (attempt + 1))
                    continue
                raise RuntimeError("cannot reach DefectDojo at %s: %s" % (self.cfg["url"], getattr(e, "reason", e)))

    def findings(self, page=250):
        query = {"active": "true", "duplicate": "false", "o": "id", "limit": page}
        if self.cfg["tags"]:
            query["tags"] = ",".join(self.cfg["tags"])
        out, offset = {}, 0
        while True:
            res = self.call("GET", "findings/?" + urllib.parse.urlencode(dict(query, offset=offset)))
            for f in res["results"]:
                out[f["id"]] = f
            offset += page
            if not res["results"] or offset >= res["count"]:
                return list(out.values())


def ids_of(f):
    ids = [v.get("vulnerability_id") if isinstance(v, dict) else v for v in f.get("vulnerability_ids") or []]
    return [i for i in ids + list(f.get("cves") or []) if i]


def kb_months(findings):
    """The months whose MSRC lists name the missing updates: a KB's release month."""
    out = set()
    for f in findings:
        if any(KB_RE.match(str(i).upper()) for i in ids_of(f)):
            m = re.search(r"Released (\d{4})-(\d{2})-\d{2}", f.get("mitigation") or "")
            if m and 1 <= int(m.group(2)) <= 12:
                out.add((int(m.group(1)), int(m.group(2))))
    return out


def run_dojo(cfg, dry_run, fresh=False, state=None, result=None):
    """result: a dict that gets what the page CVE Data shows, as far as the run came."""
    state = state or State("")
    result = {} if result is None else result
    dojo = Dojo(cfg)
    findings = dojo.findings()
    log("%d open findings in DefectDojo", len(findings))
    feeds = Feeds(cfg, fresh=fresh, step=state.step)
    result["sources"] = feeds.sources
    feeds.load(kb_months(findings))
    counts = {1: 0, 2: 0, 3: 0}
    changed = failed = 0
    urgent = []
    shown = 0
    for n, f in enumerate(findings):
        if time.time() - shown > 3:
            shown = time.time()
            state.step("Updating the findings: %d of %d" % (n, len(findings)))
        e = rate(ids_of(f), f.get("severity"), feeds, cfg)
        if not e:
            continue
        counts[e["priority"]] += 1
        if e["priority"] == 1:
            urgent.append((f, e))
        diff = changes(f, e)
        if not diff:
            continue
        if not dry_run:
            try:
                dojo.call("PATCH", "findings/%d/" % f["id"], diff)
            except RuntimeError as err:
                failed += 1
                log("finding %d: %s", f["id"], err)
                if failed >= 10 and not changed:
                    raise RuntimeError("giving up: no finding could be updated")
                continue
        changed += 1
    result.update(findings=len(findings), priority={str(k): v for k, v in counts.items()}, updated=changed, failed=failed)
    for f, e in urgent[:20]:
        log("  priority 1: #%d %s - %s", f["id"], f["title"][:90], e["reasons"][0])
    if len(urgent) > 20:
        log("  ... and %d more: filter by tag priority-1 in DefectDojo", len(urgent) - 20)
    log("priority 1: %d, priority 2: %d, priority 3: %d, without a CVE: %d", counts[1], counts[2], counts[3],
        len(findings) - sum(counts.values()))
    log("%s %d findings%s", "dry run: would update" if dry_run else "updated", changed,
        ", %d failed" % failed if failed else "")
    return 1 if failed else 0


def run_service(cfg, fresh, state):
    """run_dojo(), told to the page CVE Data. And once more if somebody pressed its button meanwhile:
    systemd doesn't start a service that is still running."""
    while True:
        number, result, error = state.asked(), {}, None
        if number:
            log("asked for on the page CVE Data: downloading every list again")
        state.start(number, fresh or bool(number))
        try:
            code = run_dojo(cfg, False, fresh or bool(number), state, result)
            result["result"] = "partly" if code else "ok"
        except (FeedError, RuntimeError, OSError) as e:
            error = e
            result.update(result="failed", problem=str(e))
        except BaseException as e:
            result.update(result="failed", problem="the job was stopped" if isinstance(e, Stopped)
                          else "%s: %s" % (type(e).__name__, e))
            raise
        finally:
            state.finish(result)
        if not state.asked():
            if error:
                raise error
            return code
        if error:
            log("ERROR: %s", error)


# --------------------------------------------------------------------------
# report files
# --------------------------------------------------------------------------

def run_file(cfg, path, output, fresh=False):
    try:
        with open(path, encoding="utf-8-sig") as f:
            rep = json.load(f)
        findings = rep["findings"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise SystemExit("%s is not a scan report: %s" % (path, e))
    feeds = Feeds(cfg, fresh=fresh)
    feeds.load(kb_months(findings))
    counts = {1: 0, 2: 0, 3: 0}
    for f in findings:
        e = rate(ids_of(f), f.get("severity"), feeds, cfg)
        if e:
            f["enrichment"] = e
            counts[e["priority"]] += 1
        else:
            f.pop("enrichment", None)
    rep["enrichment"] = {
        "tool": "enrich-dojo " + VERSION,
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lists": feeds.info, "by_priority": {str(k): v for k, v in counts.items()},
    }
    # a report describes a machine's weak points: readable by its owner only
    tmp = output + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=1)
    os.replace(tmp, output)
    log("wrote %s: priority 1: %d, priority 2: %d, priority 3: %d", output, counts[1], counts[2], counts[3])
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Add exploit data (KEV, EPSS, Exploit-DB, MSRC) to DefectDojo findings.")
    ap.add_argument("-c", "--config", default="/etc/enrich-dojo/enrich.json")
    ap.add_argument("--dry-run", action="store_true", help="show the result, change nothing in DefectDojo")
    ap.add_argument("--fresh", action="store_true",
                    help="download every list again, also those saved in the last %d hours" % FRESH_HOURS)
    ap.add_argument("--file", help="enrich this report (vulnagent or vulnagent-win JSON) instead of DefectDojo")
    ap.add_argument("-o", "--output", help="where to write the enriched copy of --file")
    ap.add_argument("-V", "--version", action="version", version="enrich-dojo " + VERSION)
    args = ap.parse_args(argv)
    if bool(args.file) != bool(args.output):
        ap.error("--file and --output go together")
    cfg = load_config(args.config, required=not args.file)
    try:
        if args.file:
            return run_file(cfg, args.file, args.output, args.fresh)
        folder = os.environ.get("STATE_DIRECTORY", "").split(":")[0]  # set by systemd
        if not folder or args.dry_run:
            return run_dojo(cfg, args.dry_run, args.fresh)

        def stop(*_):
            raise Stopped()
        signal.signal(signal.SIGTERM, stop)
        return run_service(cfg, args.fresh, State(folder))
    except FeedError as e:
        log("ERROR: %s", e)
        log("nothing was changed: without this list a finding could wrongly look unexploited")
        return 2
    except (RuntimeError, OSError) as e:
        log("ERROR: %s", e)
        return 2
    except Stopped:
        log("stopped before it was finished")
        return 143


if __name__ == "__main__":
    sys.exit(main())
