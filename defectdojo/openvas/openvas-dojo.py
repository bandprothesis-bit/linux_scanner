#!/usr/bin/env python3
"""
openvas-dojo - scan devices that can't have an agent with OpenVAS, results to DefectDojo.

It scans only the networks that an administrator entered here, each with the name of the person
who authorized the scan. There are none after the installation, and it never looks for networks
by itself. For each network it:
  1. runs an OpenVAS scan with gentle settings (printers included, their print port left out),
  2. uploads every device that answered as its own DefectDojo asset, in the group (organization)
     of that network. Fixed findings close, new ones are added, history is kept. A device that
     didn't answer, or that the scan didn't finish, stays as it was.

  openvas-dojo add --name "HQ printers" --range 192.0.2.0/24 --group "Network devices" \\
                   --authorized-by "Jane Doe, IT manager, e-mail of 2026-12-29"
  openvas-dojo list                    the networks, and when they were last scanned
  openvas-dojo check                   is OpenVAS ready, does DefectDojo accept the key?
  openvas-dojo scan "HQ printers"      scan one network now
  openvas-dojo scan                    scan all of them (the weekly timer does this)
  openvas-dojo stop                    stop the scan that is running
  openvas-dojo upload "HQ printers"    upload the last results again, without a scan
  openvas-dojo remove "HQ printers"

Run it as root on the scanner. Only the Python 3.8+ standard library is required.
"""

import argparse
import base64
import copy
import datetime
import fcntl
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET

VERSION = "1.0.0"
SCAN_TYPE = "OpenVAS Parser v2"
MAX_ADDRESSES = 4095  # gvmd's own limit for one target

DEFAULT_CONFIG = {
    "defectdojo": {"url": "", "api_token": "", "verify_tls": True, "ca_file": "", "timeout": 600},
    "openvas": {"socket": "/opt/openvas/run/gvmd/gvmd.sock", "username": "admin", "password": ""},
    "state_dir": "/var/lib/openvas-dojo",
    "engagement_name": "openvas",
    "test_title": "openvas",
    "product_name": "{ip} ({network})",
    "devices_at_once": 10,
    "tests_per_device": 3,
    "max_hours": 24,
    "min_qod": 70,
    "udp_ports": "53,67,69,123,137,161,500,623,1900,5060,5353",
    "exclude_tcp_ports": "9100-9107",
    "alive_test": "ICMP, TCP-ACK Service & ARP Ping",
}

# fixed ids of the OpenVAS feed
SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"      # OpenVAS Default
FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
IANA_TCP = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"     # All IANA assigned TCP
XML_FORMAT = "a994b278-1f62-11e1-96ac-406186ea4fc5"
GLOBAL_SETTINGS = "1.3.6.1.4.1.25623.1.0.12288"
# "Full and fast" with these changes: it stops testing a device as soon as it recognizes a printer,
# and it names a server on the internet (oast.live) that a tested device may be made to contact.
# No test used that server in December 2026, but the tests change every day.
SETTINGS = {"Exclude printers from scan": "no", "External out-of-band server": "disabled.invalid"}
OURS = "vulnagent"  # the names of what we create in OpenVAS start with this


class Problem(Exception):
    """Something the administrator has to know or fix: shown without a traceback."""


def log(msg, *args):
    print(msg % args if args else msg, flush=True)


# --------------------------------------------------------------------------
# configuration and the list of networks
# --------------------------------------------------------------------------

def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        if default is not None:
            return default
        raise Problem("no such file: %s (run setup.sh first)" % path)
    except OSError as e:
        raise Problem("cannot read %s: %s" % (path, e.strerror))
    except ValueError as e:
        raise Problem("cannot parse %s: %s" % (path, e))


def write_json(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def load_config(path):
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    for k, v in read_json(path).items():
        if k.startswith("_"):
            continue
        if isinstance(cfg.get(k), dict):
            cfg[k].update({a: b for a, b in v.items() if not a.startswith("_")})
        else:
            cfg[k] = v
    cfg["defectdojo"]["api_token"] = os.environ.get("DD_API_TOKEN") or cfg["defectdojo"]["api_token"]
    ca = cfg["defectdojo"]["ca_file"]
    if ca and not os.path.isabs(ca):
        cfg["defectdojo"]["ca_file"] = os.path.join(os.path.dirname(os.path.abspath(path)), ca)
    return cfg


def parse_range(text):
    """(first address, last address) of "192.0.2.0/24", "192.0.2.10-192.0.2.20", "192.0.2.10-20"
    or a single address."""
    text = text.strip()
    try:
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            return net[0], net[-1]
        if "-" in text:
            a, b = (p.strip() for p in text.split("-", 1))
            first = ipaddress.ip_address(a)
            if first.version == 4 and b.isdigit():
                b = a.rsplit(".", 1)[0] + "." + b
            last = ipaddress.ip_address(b)
            if first.version != last.version or last < first:
                raise ValueError
            return first, last
        return (ipaddress.ip_address(text),) * 2
    except ValueError:
        raise Problem("not an address or range: %r (use 192.0.2.0/24, 192.0.2.10-192.0.2.20 or 192.0.2.10)" % text)


FORBIDDEN = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "::/127", "fe80::/10", "ff00::/8")]
PRIVATE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def check_network(n):
    """Raises Problem unless this entry may be scanned. Runs when it is entered and before every
    scan, so an entry written into networks.json by hand has to pass too."""
    for key, what in (("name", "a name"), ("group", "a group (DefectDojo organization)"),
                      ("authorized_by", "the person who authorized the scan (authorized_by)")):
        if not str(n.get(key) or "").strip():
            raise Problem("network %r needs %s" % (n.get("name") or "?", what))
    if not n.get("ranges"):
        raise Problem("network %r has no ranges" % n["name"])
    total = 0
    for text in n["ranges"]:
        first, last = parse_range(text)
        total += int(last) - int(first) + 1
        for net in FORBIDDEN:
            if net.version == first.version and first <= net[-1] and last >= net[0]:
                raise Problem("%s: %s can't be scanned" % (n["name"], text))
        inside = any(p.version == first.version and first in p and last in p for p in PRIVATE)
        if not inside and not n.get("public"):
            raise Problem("%s: %s contains public internet addresses. If they belong to the customer and the "
                          "authorization names them, add them with --public" % (n["name"], text))
    if total > MAX_ADDRESSES:
        raise Problem("%s: %d addresses are too many for one entry (at most %d, for example a /21 and a /22): "
                      "split it" % (n["name"], total, MAX_ADDRESSES))
    for text in n.get("exclude") or []:
        parse_range(text)
    if n.get("until"):
        try:
            until = datetime.date.fromisoformat(n["until"])
        except ValueError:
            raise Problem("%s: 'until' must be a date like 2027-06-30" % n["name"])
        if until < datetime.date.today():
            raise Problem("%s: the authorization ended on %s. Not scanned" % (n["name"], n["until"]))


def in_ranges(ip, ranges):
    addr = ipaddress.ip_address(ip)
    for text in ranges:
        first, last = parse_range(text)
        if first.version == addr.version and first <= addr <= last:
            return True
    return False


def find_network(networks, name):
    for n in networks:
        if n.get("name", "").lower() == name.lower():
            return n
    raise Problem("no network named %r. Known: %s" % (name, ", ".join(n["name"] for n in networks) or "none"))


# --------------------------------------------------------------------------
# OpenVAS: GMP, its control protocol, over gvmd's socket
# --------------------------------------------------------------------------

def el(tag, text=None, *children, **attrs):
    e = ET.Element(tag, {k: str(v) for k, v in attrs.items()})
    if text is not None:
        e.text = str(text)
    e.extend(children)
    return e


class Gmp:
    def __init__(self, cfg):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(900)  # a large report takes a while
        try:
            self.sock.connect(cfg["socket"])
        except OSError as e:
            raise Problem("OpenVAS doesn't answer yet (%s: %s). After a start it needs a few minutes: "
                          "cd /opt/openvas && sudo docker compose ps" % (cfg["socket"], e.strerror))
        self.call(el("authenticate", None, el("credentials", None, el("username", cfg["username"]),
                                              el("password", cfg["password"]))))

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def call(self, request):
        """Send one command, return the root of the answer. Raises Problem unless its status is 2xx."""
        name = request.tag
        try:
            self.sock.sendall(ET.tostring(request, encoding="utf-8"))
            parser, depth, root = ET.XMLPullParser(("start", "end")), 0, None
            while root is None:
                data = self.sock.recv(1 << 16)
                if not data:
                    raise Problem("OpenVAS closed the connection during %s" % name)
                parser.feed(data)
                if hasattr(parser, "flush"):  # else expat 2.6 and later may keep the end of the answer for itself
                    parser.flush()
                for event, e in parser.read_events():
                    depth += 1 if event == "start" else -1
                    if depth == 0:
                        root = e
        except OSError as e:
            raise Problem("connection to OpenVAS lost during %s: %s" % (name, e))
        if not root.get("status", "").startswith("2"):
            raise Problem("OpenVAS refused %s: %s %s" % (name, root.get("status"), root.get("status_text")))
        return root

    # ---- readiness

    def missing(self):
        """What OpenVAS still has to load before it can scan, or ''."""
        feeds = {f.findtext("type"): f for f in self.call(el("get_feeds")).iter("feed")}
        nvt = feeds.get("NVT")
        if nvt is None or not (nvt.findtext("version") or "").strip():
            return "the vulnerability tests"
        if any(f.find("currently_syncing") is not None for f in feeds.values()):
            return "an update of the feed"
        for kind, what, tag in ((FULL_AND_FAST, "the scan settings", "config"), (IANA_TCP, "the port lists", "port_list")):
            try:
                self.call(el("get_%ss" % tag, **{tag + "_id": kind}))
            except Problem:
                return what
        # the settings of the feed are complete only when every family of tests is loaded
        if int(self.call(el("get_configs", config_id=FULL_AND_FAST)).findtext(".//config/nvt_count") or 0) < 1000:
            return "the vulnerability tests"
        return ""

    def feed_version(self):
        for f in self.call(el("get_feeds")).iter("feed"):
            if f.findtext("type") == "NVT":
                return f.findtext("version") or "?"
        return "?"

    # ---- our scan settings and ports

    def find(self, kind, name):
        for e in self.call(el("get_%ss" % kind, filter='name="%s" rows=-1' % name)).findall(kind):
            if e.findtext("name") == name:
                return e.get("id")
        return None

    def scan_config(self):
        """A copy of "Full and fast" with our SETTINGS."""
        name = "%s: network devices %s" % (OURS, uuid.uuid5(uuid.NAMESPACE_OID, repr(SETTINGS)).hex[:8])
        found = self.find("config", name)
        if found:
            return found
        new = self.call(el("create_config", None, el("copy", FULL_AND_FAST), el("name", name))).get("id")
        try:
            prefs = {p.findtext("name"): p for p in self.call(
                el("get_preferences", nvt_oid=GLOBAL_SETTINGS, config_id=new)).iter("preference")}
            for setting, value in SETTINGS.items():
                p = prefs.get(setting)
                if p is None:  # better no scan than one that does something else than README.md says
                    raise Problem("the tests of OpenVAS have no setting %r any more: this script needs an update" % setting)
                full = ":".join((GLOBAL_SETTINGS, p.findtext("id"), p.findtext("type"), setting))
                self.call(el("modify_config", None, el(
                    "preference", None, el("nvt", None, oid=GLOBAL_SETTINGS), el("name", full),
                    el("value", base64.b64encode(value.encode()).decode())), config_id=new))
        except Problem:
            self.call(el("delete_config", config_id=new, ultimate=1))
            raise
        return new

    def port_list(self, cfg):
        """The TCP ports with an assigned service, without the ports where a printer prints whatever
        it receives, and a few UDP ports of network devices."""
        ports = self.call(el("get_port_lists", port_list_id=IANA_TCP, details=1))
        tcp = [(int(r.findtext("start")), int(r.findtext("end"))) for r in ports.iter("port_range")
               if (r.findtext("type") or "tcp").lower() == "tcp"]
        spec = "T:" + ",".join(("%d-%d" % r if r[0] != r[1] else "%d" % r[0])
                               for r in subtract(tcp, port_ranges(cfg["exclude_tcp_ports"])))
        if cfg["udp_ports"]:
            spec += ",U:" + cfg["udp_ports"]
        name = "%s: network devices %s" % (OURS, uuid.uuid5(uuid.NAMESPACE_OID, spec).hex[:8])
        return self.find("port_list", name) or self.call(
            el("create_port_list", None, el("name", name), el("port_range", spec))).get("id")

    # ---- scans

    def clean(self):
        """Delete what an earlier run left behind (it was interrupted)."""
        for kind in ("task", "target"):
            for e in self.call(el("get_%ss" % kind, filter="rows=-1")).findall(kind):
                if (e.findtext("name") or "").startswith(OURS + " scan "):
                    if kind == "task" and e.findtext("status") in ("Running", "Requested", "Queued", "Processing"):
                        self.call(el("stop_task", task_id=e.get("id")))
                    self.call(el("delete_" + kind, ultimate=1, **{kind + "_id": e.get("id")}))

    def start(self, cfg, network):
        config, ports = self.scan_config(), self.port_list(cfg)
        name = "%s scan %s %s" % (OURS, network["name"], uuid.uuid4().hex[:8])
        target = self.call(el(
            "create_target", None, el("name", name), el("hosts", ",".join(network["ranges"])),
            el("exclude_hosts", ",".join(network.get("exclude") or [])),
            el("alive_tests", cfg["alive_test"]), el("port_list", None, id=ports))).get("id")
        prefs = [el("preference", None, el("scanner_name", k), el("value", v)) for k, v in (
            ("max_hosts", cfg["devices_at_once"]), ("max_checks", cfg["tests_per_device"]))]
        task = self.call(el(
            "create_task", None, el("name", name), el("config", None, id=config), el("target", None, id=target),
            el("scanner", None, id=SCANNER), el("preferences", None, *prefs))).get("id")
        report = self.call(el("start_task", task_id=task)).findtext("report_id")
        return task, target, report

    def progress(self, task):
        t = self.call(el("get_tasks", task_id=task)).find("task")
        return t.findtext("status") or "?", int(float((t.findtext("progress") or "0").strip() or 0))

    def report(self, report, min_qod):
        return self.call(el("get_reports", report_id=report, format_id=XML_FORMAT, details=1, ignore_pagination=1,
                            filter="apply_overrides=1 min_qod=%d levels=chml rows=-1 first=1" % min_qod)).find("report")


def port_ranges(text):
    out = []
    for part in filter(None, (p.strip() for p in str(text or "").split(","))):
        a, _, b = part.partition("-")
        out.append((int(a), int(b or a)))
    return out


def subtract(ranges, without):
    """The ports in ranges that are not in without, both lists of (first, last)."""
    for lo, hi in without:
        kept = []
        for a, b in ranges:
            if a < lo:
                kept.append((a, min(b, lo - 1)))
            if b > hi:
                kept.append((max(a, hi + 1), b))
        ranges = kept
    return sorted(ranges)


# --------------------------------------------------------------------------
# the results of one scan, device by device
# --------------------------------------------------------------------------

def threat(score):
    """OpenVAS calls everything from 7.0 on High in some versions; DefectDojo has Critical."""
    return next((name for least, name in ((9.0, "Critical"), (7.0, "High"), (4.0, "Medium")) if score >= least), "Low")


def split_report(report, network):
    """[(ip, description, number of findings, XML for DefectDojo)] for every device that answered and
    that the scan finished, and the number of unfinished ones."""
    inner = report.find("report")
    if inner is None:
        raise Problem("the report of OpenVAS is empty")
    results = {}
    for r in inner.findall("results/result"):
        score = float(r.findtext("severity") or 0)
        host = r.find("host")
        if score <= 0 or host is None:
            continue
        r = copy.deepcopy(r)
        host = r.find("host")
        # DefectDojo recognizes a finding by its address, too. A name that DNS gives only sometimes
        # would close and reopen it.
        for name in host.findall("hostname"):
            host.remove(name)
        for tag in ("threat", "original_threat"):
            for t in r.findall(tag):
                t.text = threat(score)
        results.setdefault((host.text or "").strip(), []).append(r)
    devices, unfinished = [], 0
    for h in inner.findall("host"):
        ip = (h.findtext("ip") or "").strip()
        if not ip or not in_ranges(ip, network["ranges"]):
            continue
        if not (h.findtext("end") or "").strip():
            unfinished += 1
            continue
        found = results.get(ip, [])
        body = el("report", None, el("report", None, el("results", None, *found, start=1, max=len(found))),
                  format_id=XML_FORMAT)
        devices.append((ip, describe(h, network), len(found), ET.tostring(body, encoding="utf-8")))
    return sorted(devices, key=lambda d: int(ipaddress.ip_address(d[0]))), unfinished


def describe(host, network):
    """What OpenVAS knows about the device, for the asset's page: an address alone says little."""
    details = {}
    for d in host.findall("detail"):
        value = (d.findtext("value") or "").strip()
        if value:
            details.setdefault(d.findtext("name") or "", value)
    lines = ["Found by the network scan (OpenVAS) of \"%s\". It has no agent." % network["name"]]
    for label, name in (("Address", None), ("Name", "hostname"), ("System", "best_os_txt"), ("MAC address", "MAC"),
                        ("Open TCP ports", "tcp_ports")):
        value = (host.findtext("ip") or "").strip() if name is None else details.get(name)
        if value:
            # a device chooses some of these texts itself: no line breaks, no markup
            value = re.sub(r"[^\w .,:;/()+@-]+", " ", value).strip()
            lines.append("%s: %s" % (label, value[:300]))
    return "\n\n".join(lines)


# --------------------------------------------------------------------------
# DefectDojo
# --------------------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):  # a redirected upload arrives empty, and the key would go elsewhere
        return None


class Dojo:
    def __init__(self, cfg):
        dd = cfg["defectdojo"]
        if not dd["url"] or not dd["api_token"]:
            raise Problem("the address or key of DefectDojo is not set: run setup.sh --url https://...:8443")
        self.cfg, self.url, self.token, self.timeout = cfg, dd["url"].rstrip("/"), dd["api_token"], dd["timeout"]
        if dd["ca_file"]:
            ctx = ssl.create_default_context(cafile=dd["ca_file"])
        elif not dd["verify_tls"]:
            ctx = ssl._create_unverified_context()
        else:
            ctx = ssl.create_default_context()
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
        self.record_path = os.path.join(cfg["state_dir"], "uploads.json")
        self.record = read_json(self.record_path, {})

    def request(self, method, path, body=None, ctype="application/json"):
        for attempt in range(4):
            req = urllib.request.Request(self.url + "/api/v2/" + path, data=body, method=method, headers={
                "Authorization": "Token " + self.token, "Content-Type": ctype, "Accept": "application/json",
                "User-Agent": "openvas-dojo/" + VERSION})
            try:
                with self.opener.open(req, timeout=self.timeout) as r:
                    return r.status, json.loads(r.read().decode("utf-8") or "{}")
            except urllib.error.HTTPError as e:
                text = " ".join(e.read().decode("utf-8", "replace").split())
                if e.code in (502, 503, 504) and attempt < 3:
                    time.sleep(5 * (attempt + 1))
                    continue
                return e.code, text
            except (urllib.error.URLError, socket.timeout, OSError, ValueError) as e:
                if attempt == 3 or isinstance(getattr(e, "reason", None), ssl.SSLError):
                    raise Problem("cannot reach DefectDojo at %s: %s" % (self.url, getattr(e, "reason", e)))
                time.sleep(5 * (attempt + 1))

    def check(self, groups):
        """The names of the groups that don't exist or that the key can't see."""
        status, res = self.request("GET", "product_types/?limit=1")
        if status != 200:
            raise Problem("DefectDojo answers HTTP %s%s: %s" % (
                status, " (wrong key?)" if status in (401, 403) else "", str(res)[:300]))
        missing = []
        for g in groups:
            status, res = self.request("GET", "product_types/?" + urllib.parse.urlencode({"name": g, "limit": 100}))
            if status != 200 or not any(p.get("name") == g for p in res.get("results", [])):
                missing.append(g)
        return missing

    def upload(self, network, ip, description, xml, date):
        """Returns the changes ({"created": 1, ...})."""
        cfg = self.cfg
        product = cfg["product_name"].format(ip=ip, network=network["name"])
        common = {
            "scan_type": SCAN_TYPE, "close_old_findings": "true", "minimum_severity": "Low", "active": "true",
            "verified": "false", "scan_date": date, "version": "openvas-dojo " + VERSION,
            "tags": "vulnagent,openvas", "apply_tags_to_findings": "true"}
        names = {
            "product_type_name": network["group"], "product_name": product, "engagement_name": cfg["engagement_name"],
            "test_title": cfg["test_title"], "auto_create_context": "true", "deduplication_on_engagement": "true"}
        # The test of the last upload comes first: with it, a device can be renamed or moved to another
        # group in DefectDojo, for example from its address to "Printer 2nd floor".
        key = "|".join((self.url, network["name"], ip))
        known = self.record.get(key)
        for where in ([{"test": known}] if known else []) + [names]:
            body, ctype = multipart(dict(common, **where), "openvas.xml", xml)
            status, res = self.request("POST", "reimport-scan/", body, ctype)
            gone = "test" in where and (status == 404 or (status == 400 and "does not exist" in str(res)))
            if not gone:  # else somebody deleted it: start again with a new one
                break
        if status not in (200, 201):
            hint = {401: " (wrong key?)",
                    403: " (the key may not upload into the group '%s': run ./setup.sh --organization \"%s\" on the "
                         "DefectDojo server)" % (network["group"], network["group"])}.get(status, "")
            if status == 400 and "conflict with the supplied product type" in str(res):
                hint = " (an asset named '%s' is already in another group)" % product
            raise Problem("DefectDojo answers HTTP %s%s: %s" % (status, hint, str(res)[:500]))
        test = res.get("test_id") or res.get("test")
        if test and test != known:
            self.record[key] = test
            write_json(self.record_path, self.record)
        if res.get("product_id"):
            self.request("PATCH", "products/%s/" % res["product_id"], json.dumps({"description": description}).encode())
        stats = res.get("statistics") or {}
        delta = stats.get("delta") or {"created": stats.get("after")}  # the first upload has no delta
        return {k: ((delta.get(k) or {}).get("total") or {}).get("total", 0) for k in ("created", "closed", "reactivated")}


def multipart(fields, filename, content):
    boundary = uuid.uuid4().hex
    parts = [('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (boundary, k, v)).encode("utf-8")
             for k, v in fields.items()]
    parts.append(('--%s\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\n'
                  'Content-Type: application/xml\r\n\r\n' % (boundary, filename)).encode("utf-8"))
    parts += [content, ("\r\n--%s--\r\n" % boundary).encode("utf-8")]
    return b"".join(parts), "multipart/form-data; boundary=" + boundary


# --------------------------------------------------------------------------
# a run
# --------------------------------------------------------------------------

def state_file(cfg, network):
    return os.path.join(cfg["state_dir"], "last-%s.xml" % uuid.uuid5(uuid.NAMESPACE_OID, network["name"].lower()).hex[:12])


def wait_ready(cfg, minutes):
    """OpenVAS loads a new feed for a while after every update; a scan started then misses tests."""
    end, said = time.time() + minutes * 60, None
    while True:
        try:
            with Gmp(cfg["openvas"]) as gmp:
                what = gmp.missing()
            what = what and "OpenVAS is still loading " + what
        except Problem as e:
            what = str(e)
        if not what:
            return
        if time.time() > end:
            raise Problem(what)
        if what != said:
            log("waiting: %s", what)
            said = what
        time.sleep(30)


def scan(cfg, network, started):
    """Scan one network and save the report. Returns it, and what went wrong during the scan, or ''."""
    log("== %s: %s%s, authorized by %s", network["name"], ", ".join(network["ranges"]),
        " without " + ", ".join(network["exclude"]) if network.get("exclude") else "", network["authorized_by"])
    with Gmp(cfg["openvas"]) as gmp:
        gmp.clean()
        task, target, report_id = gmp.start(cfg, network)
        end, shown, status, stopped = time.time() + float(cfg["max_hours"]) * 3600, 0, "", False
        try:
            while status not in ("Done", "Stopped", "Interrupted"):
                time.sleep(cfg.get("poll_seconds", 20))
                status, percent = gmp.progress(task)
                if percent >= shown + 10:
                    shown = percent - percent % 10
                    log("   %d%%", shown)
                if status not in ("Done", "Stopped", "Interrupted") and time.time() > end and not stopped:
                    stopped = True
                    log("   stopping after %s hours (max_hours): the devices that are finished are uploaded", cfg["max_hours"])
                    gmp.call(el("stop_task", task_id=task))
            report = gmp.report(report_id, int(cfg["min_qod"]))
        except BaseException:
            try:  # Ctrl+C, a stopped service: never leave a scan running that nobody watches
                gmp.close()
                with Gmp(cfg["openvas"]) as again:
                    again.clean()
            except Problem as e:
                log("   could not stop the scan in OpenVAS: %s", e)
            raise
        report.set("scan_date", started.date().isoformat())
        if report.find("report/host") is not None:  # else keep the results of the scan before
            path = state_file(cfg, network)
            fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(ET.tostring(report, encoding="utf-8"))
            os.replace(path + ".tmp", path)
        gmp.call(el("delete_task", task_id=task, ultimate=1))
        gmp.call(el("delete_target", target_id=target, ultimate=1))
    if status == "Done":
        return report, ""
    if stopped:
        return report, "The scan wasn't finished within %s hours (max_hours). Split the network into smaller ranges" % cfg["max_hours"]
    return report, "OpenVAS ended the scan early (%s): cd /opt/openvas && sudo docker compose logs --tail 50 ospd-openvas" % status


def upload_report(cfg, network, report):
    devices, unfinished = split_report(report, network)
    dojo, failed = Dojo(cfg), 0
    for ip, description, found, xml in devices:
        try:
            c = dojo.upload(network, ip, description, xml, report.get("scan_date") or datetime.date.today().isoformat())
            log("   %-39s %3d findings: %d new, %d closed, %d reopened", ip, found, c["created"], c["closed"], c["reactivated"])
        except Problem as e:
            failed += 1
            log("   %-39s NOT UPLOADED: %s", ip, e)
    log("   %d devices answered, %d uploaded%s", len(devices) + unfinished, len(devices) - failed,
        ", %d not finished by the scan" % unfinished if unfinished else "")
    if failed:
        raise Problem("%d devices were not uploaded. The results are kept: openvas-dojo upload \"%s\"" % (failed, network["name"]))
    return len(devices)


def run(cfg, networks, names, wait):
    """Scan the named networks, or all. A problem with one doesn't stop the others."""
    chosen = [find_network(networks, n) for n in names] or networks
    if not chosen:
        log("no networks entered, so nothing was scanned. Add one with: openvas-dojo add --help")
        return 0
    failed, allowed = 0, []
    for n in chosen:
        try:
            check_network(n)
            allowed.append(n)
        except Problem as e:
            failed += 1
            log("PROBLEM: %s", e)
    if not allowed:
        return 1
    # before a scan of hours, not after it
    for g in Dojo(cfg).check(sorted({n["group"] for n in allowed})):
        failed += 1
        log("PROBLEM: DefectDojo has no group '%s' that this key may use. On the DefectDojo server: "
            "sudo ./setup.sh --organization \"%s\"", g, g)
        allowed = [n for n in allowed if n["group"] != g]
    if allowed:
        wait_ready(cfg, wait)
    history_path = os.path.join(cfg["state_dir"], "history.json")
    for n in allowed:
        started = datetime.datetime.now()
        try:
            report, trouble = scan(cfg, n, started)
            count = upload_report(cfg, n, report)
            if trouble or not count:
                raise Problem("%d devices uploaded. %s" % (count, trouble or "Nothing answered: can the scanner reach this network?"))
            result = "%d devices" % count
        except Problem as e:
            failed += 1
            result = "failed: %s" % e
            log("PROBLEM: %s: %s", n["name"], e)
        history = read_json(history_path, {})
        history[n["name"]] = {"started": started.isoformat(" ", "minutes"), "result": result[:300],
                              "ranges": n["ranges"], "authorized_by": n["authorized_by"]}
        write_json(history_path, history)
    return 1 if failed else 0


def only_one(cfg):
    """One scan at a time on this machine. Returns the open lock file."""
    f = open(os.path.join(cfg["state_dir"], "lock"), "a+")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise Problem("a scan is running already (see: journalctl -u openvas-dojo -f, or stop it: openvas-dojo stop)")
    f.seek(0)
    f.truncate()
    f.write(str(os.getpid()))
    f.flush()
    return f


def stop(cfg):
    path = os.path.join(cfg["state_dir"], "lock")
    try:
        with open(path, "r+") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.kill(int(f.read()), signal.SIGTERM)
                log("stopping. OpenVAS needs up to a minute to end its tests.")
                return 0
    except FileNotFoundError:
        pass
    log("no scan is running")
    return 0


def add_network(path, networks, args):
    split = [r.strip() for text in args.range for r in text.split(",") if r.strip()]
    skip = [r.strip() for text in args.exclude or [] for r in text.split(",") if r.strip()]
    entry = {"name": args.name.strip(), "ranges": split, "exclude": skip, "group": args.group.strip(),
             "authorized_by": args.authorized_by.strip(), "entered": datetime.date.today().isoformat()}
    if args.until:
        entry["until"] = args.until
    if args.public:
        entry["public"] = True
    check_network(entry)
    same = [n for n in networks if n.get("name", "").lower() == entry["name"].lower()]
    networks = [n for n in networks if n not in same] + [entry]
    write_json(path, networks)
    log("%s '%s': %s", "changed" if same else "added", entry["name"], ", ".join(split))
    log("Nothing was scanned yet. The weekly timer scans it, or start now: sudo openvas-dojo scan \"%s\"", entry["name"])
    log("DefectDojo needs the group once (on its server): sudo ./setup.sh --organization \"%s\"", entry["group"])


def show(cfg, networks):
    if not networks:
        log("no networks entered. Add one with: openvas-dojo add --help")
    history = read_json(os.path.join(cfg["state_dir"], "history.json"), {})
    for n in networks:
        last = history.get(n.get("name"))
        log("%s\n   ranges:     %s%s\n   group:      %s\n   authorized: %s%s\n   last scan:  %s", n.get("name"),
            ", ".join(n.get("ranges") or []), "  (without %s)" % ", ".join(n["exclude"]) if n.get("exclude") else "",
            n.get("group"), n.get("authorized_by"), ", until " + n["until"] if n.get("until") else "",
            "%s, %s" % (last["started"], last["result"]) if last else "never")
        try:
            check_network(n)
        except Problem as e:
            log("   PROBLEM:    %s", e)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan devices without an agent with OpenVAS, results to DefectDojo.")
    ap.add_argument("-c", "--config", default="/etc/openvas-dojo/config.json")
    ap.add_argument("-V", "--version", action="version", version="openvas-dojo " + VERSION)
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("add", help="enter a network that may be scanned, or change it")
    p.add_argument("--name", required=True, help="unique, for example the customer and the site")
    p.add_argument("--range", required=True, action="append",
                   help="192.0.2.0/24, 192.0.2.10-192.0.2.20 or 192.0.2.10; repeat it or separate with commas")
    p.add_argument("--exclude", action="append", help="addresses in it that must not be scanned, for example machines with an agent")
    p.add_argument("--group", required=True, help="the DefectDojo group (organization) for its devices")
    p.add_argument("--authorized-by", required=True, help="who authorized the scan, and where that is written down")
    p.add_argument("--until", help="last day of the authorization, YYYY-MM-DD: no scans after it")
    p.add_argument("--public", action="store_true", help="the range has public internet addresses, and the authorization names them")
    sub.add_parser("list", help="the networks, and when they were last scanned")
    sub.add_parser("check", help="is OpenVAS ready, and does DefectDojo accept the key?")
    sub.add_parser("stop", help="stop the running scan; nothing of that network is uploaded")
    p = sub.add_parser("remove", help="never scan this network again")
    p.add_argument("name")
    p = sub.add_parser("scan", help="scan now: the named networks, or all")
    p.add_argument("name", nargs="*")
    p.add_argument("--wait", type=int, default=180, metavar="MINUTES", help="how long to wait until OpenVAS has loaded its tests")
    p = sub.add_parser("upload", help="upload the last results of a network again, without a scan")
    p.add_argument("name")
    args = ap.parse_args(argv)

    try:
        cfg = load_config(args.config)
        path = os.path.join(os.path.dirname(os.path.abspath(args.config)), "networks.json")
        networks = read_json(path, [])
        if args.command == "add":
            add_network(path, networks, args)
        elif args.command == "remove":
            gone = find_network(networks, args.name)
            write_json(path, [n for n in networks if n is not gone])
            log("removed '%s'. Its devices stay in DefectDojo until you delete them there.", gone["name"])
        elif args.command == "list":
            show(cfg, networks)
        elif args.command == "stop":
            return stop(cfg)
        elif args.command == "check":
            with Gmp(cfg["openvas"]) as gmp:
                what = gmp.missing()
                log("OpenVAS:    %s", "still loading " + what if what else "ready, tests of " + gmp.feed_version())
            missing = Dojo(cfg).check(sorted({n["group"] for n in networks if n.get("group")}))
            log("DefectDojo: accepts the key%s", "".join(
                "\n            missing group '%s': on its server, sudo ./setup.sh --organization \"%s\"" % (g, g) for g in missing))
            return 1 if what or missing else 0
        else:
            signal.signal(signal.SIGTERM, lambda *a: sys.exit(143))  # so that a stop ends the scan in OpenVAS, too
            with only_one(cfg):
                if args.command == "scan":
                    return run(cfg, networks, args.name, args.wait)
                n = find_network(networks, args.name)
                if not os.path.exists(state_file(cfg, n)):
                    raise Problem("no results of '%s' are saved: scan it first" % n["name"])
                upload_report(cfg, n, ET.parse(state_file(cfg, n)).getroot())
        return 0
    except Problem as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
