"""The page Configuration > Server Certificate: a certificate of your own for this server.

Without it, a certificate has to be copied into certs/ on the server by hand, and every machine that
trusted the old one stops reporting. This page is for administrators (superusers):

- The certificate that setup.sh made always stays in use for every name and address that the new one
  doesn't contain. So agents that connect to the IP address go on as before when a certificate for a
  name is added. nginx/start.sh makes the choice, by the name that the client asks for.
- It checks a certificate before it is used, and warns about machines that would stop reporting. That
  is what the table vulnagent_addresses is for: the address each machine connected to last.
- Afterwards it connects to the web server itself. If that doesn't answer with the new certificate,
  the one from before comes back.
- The key is never shown, logged or written to this container's disk. It goes through BOX, a folder in
  memory shared with nginx, which puts it into certs/ and deletes it from there. This container can't
  read certs/.

vulnagent_menu.py loads this file while DefectDojo reads its settings, so nothing from Django may be
imported at the top.
"""
import contextlib
import hashlib
import ipaddress
import logging
import os
import re
import secrets
import shutil
import socket
import ssl
import time
import warnings as warnings_module
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("dojo.vulnagent_certificate")

URL_NAME = "vulnagent_server_certificate"
BOX = "/run/vulnagent-certificate"  # the same as in nginx/start.sh and docker-compose.yml
MAX_FILE = 256 * 1024
WAIT = 20  # seconds for the web server to take a change
SOON = 30  # days before its end that a certificate is called expiring
NAME = re.compile(r"(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
SCHEMA = """
CREATE TABLE IF NOT EXISTS vulnagent_addresses (
    product_id integer PRIMARY KEY, address text NOT NULL, linux boolean NOT NULL, seen timestamptz NOT NULL)
"""


class CertificateError(Exception):
    """A problem to show to the administrator, in one or two sentences."""


# ---------------------------------------------------------------- names and addresses

def _ip(name):
    try:
        return ipaddress.ip_address(name)
    except ValueError:
        return None


def covers(names, address):
    """Is a certificate with these names valid for this address?"""
    if _ip(address):
        return any(_ip(name) == _ip(address) for name in names)
    address = address.lower()
    return address in names or ("." in address and "*." + address.split(".", 1)[1] in names)


def serves(names, address):
    """Does the web server answer with this certificate there? The same choice as in nginx/start.sh:
    a client that connects to an IP address doesn't say which one."""
    return any(_ip(name) for name in names) if _ip(address) else covers(names, address)


# ---------------------------------------------------------------- reading the files

class Certificate:
    """What there is to say about a certificate. Never holds a key."""

    def __init__(self, certificate, names=None):
        from cryptography import x509  # noqa: PLC0415
        self.x509 = certificate
        self.names = names_of(certificate) if names is None else names
        common = certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        self.name = self.names[0] if self.names else common[0].value if common else certificate.subject.rfc4514_string()
        self.issuer = _title(certificate.issuer)
        self.start, self.end = certificate.not_valid_before_utc, certificate.not_valid_after_utc

    @property
    def days(self):
        return (self.end - datetime.now(timezone.utc)).days

    @property
    def state(self):
        return "expired" if self.end <= datetime.now(timezone.utc) else "soon" if self.days < SOON else "ok"

    @property
    def fingerprint(self):
        from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
        return self.x509.fingerprint(hashes.SHA256()).hex(":").upper()


def _title(name):
    from cryptography.x509 import NameOID  # noqa: PLC0415
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        found = name.get_attributes_for_oid(oid)
        if found:
            return str(found[0].value)
    return name.rfc4514_string() or "?"


def names_of(certificate):
    """The DNS names and IP addresses in it. Browsers and agents ignore the common name."""
    from cryptography import x509  # noqa: PLC0415
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (x509.ExtensionNotFound, ValueError):
        return []
    names = [name.lower() for name in san.get_values_for_type(x509.DNSName) if NAME.fullmatch(name.lower())]
    return list(dict.fromkeys(names + [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]))


def _keys_and_certificates(data, password):
    """What one file holds: PEM with any number of parts, DER, or PKCS #12 (.pfx, .p12)."""
    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.serialization import pkcs12, pkcs7  # noqa: PLC0415
    secret = password.encode() or None
    if b"-----BEGIN" in data:
        keys, certificates = [], []
        for kind, block in ((m[1], m[0]) for m in re.finditer(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", data, re.S)):
            if kind.endswith(b"PRIVATE KEY"):
                encrypted = b"ENCRYPTED" in block
                if encrypted and not secret:
                    msg = "The private key is protected with a password. Enter it."
                    raise CertificateError(msg)
                try:
                    keys.append(serialization.load_pem_private_key(block, secret if encrypted else None))
                except Exception:  # noqa: BLE001 - many kinds, and their text can say something about the key
                    msg = "The private key can't be read. Is the password right?" if encrypted else "The private key can't be read: the file is damaged, or of a kind that isn't supported."
                    raise CertificateError(msg) from None
            elif kind in {b"CERTIFICATE", b"X509 CERTIFICATE", b"TRUSTED CERTIFICATE"}:
                with contextlib.suppress(ValueError):
                    certificates.append(x509.load_pem_x509_certificate(block))
            elif kind == b"PKCS7":
                with contextlib.suppress(ValueError):
                    certificates += pkcs7.load_pem_pkcs7_certificates(block)
            elif kind.endswith(b"CERTIFICATE REQUEST"):
                msg = "This is a certificate request (CSR). Send it to your certificate authority, and upload the certificate that it gives you."
                raise CertificateError(msg)
        return keys, certificates
    with contextlib.suppress(ValueError):
        return [], [x509.load_der_x509_certificate(data)]
    with contextlib.suppress(ValueError):
        return [], pkcs7.load_der_pkcs7_certificates(data)
    try:
        return [serialization.load_der_private_key(data, None)], []
    except Exception:  # noqa: BLE001, S110 - then it is something else
        pass
    try:
        try:
            key, certificate, others = pkcs12.load_key_and_certificates(data, secret)
        except ValueError:
            if secret:
                raise
            key, certificate, others = pkcs12.load_key_and_certificates(data, b"")  # "no password" is written in two ways
    except ValueError as e:
        if "password" in str(e).lower():
            msg = "The password doesn't open this file." if secret else "This file is protected with a password. Enter it."
        else:
            msg = "One of the files is neither a certificate nor a key that can be read here. Use .pem, .crt, .cer, .key, .p7b, .pfx or .p12."
        raise CertificateError(msg) from None
    except Exception:  # noqa: BLE001 - for example the old RC2 encryption
        msg = 'This .pfx file has an old kind of encryption. Export it again from Windows with "AES256-SHA256".'
        raise CertificateError(msg) from None
    return [key] if key else [], [c for c in (certificate, *others) if c]


def _public(key):
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _chain(certificate, others):
    """The certificates above it, in order, as far as they are among the others."""
    chain, last = [], certificate
    while last.issuer != last.subject and len(chain) < 10:
        for other in others:
            with contextlib.suppress(Exception):
                last.verify_directly_issued_by(other)
                chain.append(other)
                last = other
                break
        else:
            break
    return chain


def public_ca(certificate, chain):
    """Does it come from a CA that every computer knows? Checked against the list of Mozilla."""
    import certifi  # noqa: PLC0415
    from cryptography import x509  # noqa: PLC0415
    from cryptography.x509 import verification  # noqa: PLC0415
    try:
        name = names_of(certificate)[0]
        subject = x509.IPAddress(_ip(name)) if _ip(name) else x509.DNSName(name.replace("*", "any", 1))
        roots = []
        with open(certifi.where(), "rb") as f, warnings_module.catch_warnings():
            warnings_module.simplefilter("ignore")
            for block in re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", f.read(), re.S):
                with contextlib.suppress(ValueError):  # one that this version of the library refuses
                    roots.append(x509.load_pem_x509_certificate(block))
        verification.PolicyBuilder().store(verification.Store(roots)).build_server_verifier(subject).verify(certificate, chain)
    except Exception:  # noqa: BLE001 - whatever it is, computers can't be expected to trust it
        return False
    return True


def read(files, password=""):
    """The certificate, the text for nginx.crt, the key for nginx.key and if a public CA made it.
    files: the content of what was uploaded, in any order. A CertificateError says what is wrong."""
    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: PLC0415

    def no(msg):
        raise CertificateError(msg)

    keys, certificates = [], []
    for data in files:
        k, c = _keys_and_certificates(data, password)
        keys += k
        certificates += c
    if not certificates:
        no("There is no certificate in these files.")
    if not keys:
        no("The private key is missing. It is in a file of its own (often .key), or together with the certificate in a .pfx file.")
    key, certificate = next(((k, c) for k in keys for c in certificates if _public(k.public_key()) == _public(c.public_key())), (None, None))
    if not certificate:
        no("The private key doesn't belong to this certificate. It has to be the one that was made with the certificate request.")

    found = Certificate(certificate)
    # the server's own jobs use these two, with the certificate of setup.sh
    found.names = [n for n in found.names if n != "localhost" and not (_ip(n) and _ip(n).is_loopback)]
    now = datetime.now(timezone.utc)
    if found.end <= now:
        no(f"This certificate expired on {found.end:%Y-%m-%d}.")
    if found.start > now + timedelta(minutes=5):
        no(f"This certificate is only valid from {found.start:%Y-%m-%d %H:%M} UTC.")
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size < 2048:  # noqa: PLR2004
            no(f"The key has only {key.key_size} bits. Browsers and Windows want at least 2048.")
    elif not (isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name in {"secp256r1", "secp384r1"}):
        no("Browsers and Windows don't accept this kind of key for a server. Use RSA with 2048 bits or more, or ECDSA with P-256 or P-384.")
    if certificate.signature_hash_algorithm and certificate.signature_hash_algorithm.name in {"md5", "sha1"}:
        no("This certificate is signed with an old method (SHA-1 or MD5), which browsers and Windows refuse.")
    if not found.names:
        no("This certificate has no DNS name or IP address in its field Subject Alternative Name. Browsers and the agents need one there.")
    try:
        usage = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if not {x509.ExtendedKeyUsageOID.SERVER_AUTH, x509.ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE} & set(usage):
            no("This certificate isn't made for a server: its usage doesn't include Server Authentication.")
    except x509.ExtensionNotFound:
        pass
    with contextlib.suppress(x509.ExtensionNotFound):
        if certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            no("This is the certificate of a certificate authority, not of a server.")

    others = [c for c in certificates if c != certificate]
    chain = _chain(certificate, others)
    public = public_ca(certificate, chain)
    if not public:
        with contextlib.suppress(x509.ExtensionNotFound):  # only public CAs log their certificates
            certificate.extensions.get_extension_for_class(x509.PrecertificateSignedCertificateTimestamps)
            if not chain:
                no(f"The intermediate certificate is missing: {found.issuer}. Your certificate authority offers it as chain, CA bundle or full chain. Add it below.")
    if public:  # computers have the root. A private one is sent along: the MSI offers to trust it
        chain = [c for c in chain if c.issuer != c.subject]
    pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (certificate, *chain))
    secret = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return found, pem, secret, public


# ---------------------------------------------------------------- the web server

def current():
    """What the web server uses: builtin, and active and before if there are any. None if it doesn't
    take part: plain HTTP, or an older docker-compose.yml."""
    from cryptography import x509  # noqa: PLC0415
    found = {}
    for which in ("builtin", "active", "before"):
        try:
            with open(f"{BOX}/public/{which}.crt", "rb") as f:
                certificate = x509.load_pem_x509_certificate(f.read())
            found[which] = Certificate(certificate, None if which == "builtin" else _names(which))
        except (OSError, ValueError):
            found[which] = None
    return found if os.path.isdir(f"{BOX}/public") else None


def _names(which="active"):
    try:
        with open(f"{BOX}/public/{which}.names", encoding="ascii") as f:
            return f.read().split()
    except (OSError, ValueError):
        return []


class Hosts(list):
    """ALLOWED_HOSTS: those of .env, and the names in your own certificate, without a restart."""

    def __iter__(self):
        yield from super().__iter__()
        for name in _names():
            yield name[1:] if name.startswith("*.") else f"[{name}]" if ":" in name else name


def _request(action, files=None):
    """Hand a request to nginx/start.sh and wait for its answer."""
    number = secrets.token_hex(8)
    folder = f"{BOX}/{number}"
    try:
        os.mkdir(folder, 0o700)
        try:
            for name, content in {"id": number.encode(), "action": action.encode(), **(files or {})}.items():
                with open(os.open(f"{folder}/{name}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    f.write(content)
            os.rename(folder, f"{BOX}/request")  # refused if there is one
        except OSError:
            shutil.rmtree(folder, ignore_errors=True)
            raise
    except OSError as e:
        logger.exception("no request to the web server possible")
        msg = f"The web server can't be reached ({type(e).__name__}). Run sudo ./setup.sh on the server."
        raise CertificateError(msg) from None
    answer = f"{BOX}/answer-{number}"
    for _ in range(WAIT * 5):
        time.sleep(0.2)
        with contextlib.suppress(FileNotFoundError):
            with open(answer, encoding="utf-8") as f:
                text = f.read().strip()
            os.unlink(answer)
            if text != "ok":
                raise CertificateError(text)
            return
    shutil.rmtree(f"{BOX}/request", ignore_errors=True)  # with the key in it
    msg = "The web server didn't answer. See sudo docker compose logs --tail 20 nginx on the server."
    raise CertificateError(msg)


def _served(name):
    """The certificate (DER) that the web server really answers with for this name."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # it is compared, byte by byte
    with socket.create_connection((os.environ.get("VULNAGENT_WEB", "nginx"), 8443), timeout=5) as raw, \
            context.wrap_socket(raw, server_hostname=None if _ip(name) else name.replace("*", "any", 1)) as s:
        return s.getpeercert(binary_form=True)


def _wait_for(name, expected):
    """nginx takes a moment to start its new processes."""
    problem = "it still answers with another certificate"
    for _ in range(20):
        try:
            if hashlib.sha256(_served(name)).digest() == expected:
                return None
        except (OSError, ValueError, TypeError) as e:
            problem = f"{type(e).__name__}: {e}"
        time.sleep(0.5)
    return problem


@contextlib.contextmanager
def _alone():
    """One change at a time."""
    from django.db import connection, transaction  # noqa: PLC0415
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_try_advisory_xact_lock(hashtext('vulnagent_certificate'))")
            if not cursor.fetchone()[0]:
                msg = "Somebody else is changing the certificate right now."
                raise CertificateError(msg)
        yield


def use(certificate, pem, key):
    """Switch to this certificate. If the web server doesn't answer with it, switch back."""
    from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
    with _alone():
        _request("use", {"nginx.crt": pem, "nginx.key": key, "names": ("\n".join(certificate.names) + "\n").encode()})
        problem = _wait_for(certificate.names[0], certificate.x509.fingerprint(hashes.SHA256()))
        if problem:
            _request("undo")
            msg = f"The web server didn't work with this certificate ({problem}), so the one from before is back."
            raise CertificateError(msg)


# ---------------------------------------------------------------- the machines

def _query(sql, values=None):
    from django.db import connection  # noqa: PLC0415
    with connection.cursor() as cursor:
        cursor.execute(sql, values)
        return cursor.fetchall() if cursor.description else []


def _table_exists():
    return _query("SELECT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'vulnagent_addresses')")[0][0]


def seen(request, product_id):
    """Remember the address that a machine's agent connected to. A problem here never stops the agent."""
    from django.db import transaction  # noqa: PLC0415
    try:
        address = _host(request.get_host())
        linux = request.headers.get("User-Agent", "").startswith("vulnagent-dojo/")
        with transaction.atomic():
            if not _table_exists():
                _query("SELECT pg_advisory_xact_lock(hashtext('vulnagent_addresses'))")
                _query(SCHEMA)
            _query("INSERT INTO vulnagent_addresses VALUES (%s, %s, %s, now()) ON CONFLICT (product_id) DO UPDATE "
                   "SET address = EXCLUDED.address, linux = EXCLUDED.linux, seen = EXCLUDED.seen", [product_id, address, linux])
    except Exception:
        logger.exception("can't store the address that a machine uses")


def _host(host):
    """Without the port, and without the brackets of IPv6."""
    return re.sub(r":\d+$", "", host).strip("[]").lower()


class Uploads:
    """Middleware: which address did the agent of this upload use?"""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if (request.method == "POST" and request.path.endswith("/api/v2/reimport-scan/") and response.status_code < 300  # noqa: PLR2004
                and request.headers.get("User-Agent", "").startswith("vulnagent-")):
            data = getattr(response, "data", None)
            if isinstance(data, dict) and isinstance(data.get("product_id"), int):
                seen(request, data["product_id"])
        return response


def machines():
    """The machines that reported in the last 30 days, with the address they used."""
    if not _table_exists():
        return []
    rows = _query("SELECT p.name, a.address, a.linux FROM vulnagent_addresses a JOIN dojo_product p ON p.id = a.product_id "
                  "WHERE a.seen > now() - interval '30 days' ORDER BY lower(p.name)")
    return [{"name": name, "address": address, "linux": linux} for name, address, linux in rows]


def problems(found, new, public, active=None, builtin=None):
    """The machines that may stop reporting with the new certificate, by what is the matter.
    active: the certificate of your own that is in use until now, builtin: the one of setup.sh."""
    missing, untrusted, pinned = [], [], []
    names, issuer = new.names, new.x509.issuer
    for machine in found:
        address = machine["address"]
        if not serves(names, address):
            # it stays with the certificate of setup.sh, or goes back to it
            if active and serves(active.names, address) and not (builtin and covers(builtin.names, address)):
                missing.append(machine)
        elif not covers(names, address):
            missing.append(machine)
        elif active and serves(active.names, address) and active.x509.issuer == issuer:
            pass  # a renewal: it trusts the same CA already
        elif not public:
            untrusted.append(machine)
        elif machine["linux"]:
            pinned.append(machine)
    return {"missing": missing, "untrusted": untrusted, "pinned": pinned}


def _list(found):
    shown = [f"{m['name']} ({m['address']})" for m in found[:10]]
    return ", ".join(shown) + (f" and {len(found) - 10} more" if len(found) > 10 else "")  # noqa: PLR2004


def warnings(found, issuer):
    """problems(), in words."""
    texts = []
    if found["missing"]:
        texts.append(f"These machines connect to an address that isn't in the new certificate, and will stop reporting: {_list(found['missing'])}.")
    if found["untrusted"]:
        texts.append(f"No public certificate authority made this certificate, but {issuer}. These machines will stop reporting unless they trust it already: {_list(found['untrusted'])}.")
    if found["pinned"]:
        texts.append("These Linux machines stop reporting if /etc/vulnagent/defectdojo.json there names a ca_file. "
                     f"Take that line out first: {_list(found['pinned'])}.")
    return texts


# ---------------------------------------------------------------- the page

def _form(*args, **kwargs):
    from django import forms  # noqa: PLC0415

    class CertificateForm(forms.Form):
        certificate = forms.FileField(label="Certificate", help_text="A .pfx or .p12 file with the key in it, or the certificate as .crt, .cer or .pem")
        key = forms.FileField(label="Private key", required=False, help_text="Not needed with a .pfx file")
        chain = forms.FileField(label="Intermediate certificates", required=False, help_text="If they came in a file of their own: chain, CA bundle")
        password = forms.CharField(label="Password", max_length=1024, required=False, strip=False, help_text="Only if the .pfx file or the key has one",
                                   widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}))
        anyway = forms.BooleanField(label="Use it even if machines may stop reporting", required=False)

        def clean(self):
            data = super().clean()
            for name in ("certificate", "key", "chain"):
                if data.get(name) and data[name].size > MAX_FILE:
                    self.add_error(name, "This file is too large for a certificate or a key.")
            return data

    return CertificateForm(*args, **kwargs)


def _change(request, form, state):
    """What the pressed button asks for. The text to show."""
    user = request.user.username
    active, before = state["active"], state["before"]
    if "stop" in request.POST and active:
        with _alone():
            _request("none")
        logger.info("own server certificate for %s switched off by %s", ", ".join(active.names), user)
        return "The server uses only VulnAgent's own certificate again."
    if "back" in request.POST and before:
        if before.state == "expired":
            msg = "That certificate has expired."
            raise CertificateError(msg)
        with _alone():
            _request("back")
        logger.info("server certificate changed back to %s by %s", before.fingerprint, user)
        return f"The server uses the certificate from before again, for {', '.join(before.names)}."
    if not form.is_valid():
        return None
    data = form.cleaned_data
    new, pem, key, public = read([data[name].read() for name in ("certificate", "key", "chain") if data[name]], data["password"])
    found = warnings(problems(machines(), new, public, active, state["builtin"]), new.issuer)
    if found and not data["anyway"]:
        request.vulnagent_warned = True
        msg = " ".join(found) + ' To use it all the same, choose the files again and tick "Use it even if machines may stop reporting".'
        raise CertificateError(msg)
    use(new, pem, key)
    logger.info("server certificate %s for %s, made by %s, uploaded by %s", new.fingerprint, ", ".join(new.names), new.issuer, user)
    return f"The server now uses this certificate for {', '.join(new.names)}, until {new.end:%Y-%m-%d}."


def _page(request):
    from django.conf import settings  # noqa: PLC0415
    from django.contrib import messages  # noqa: PLC0415
    from django.http import HttpResponseRedirect  # noqa: PLC0415
    from django.http.request import validate_host  # noqa: PLC0415
    from django.shortcuts import redirect, render  # noqa: PLC0415
    from dojo.utils import add_breadcrumb  # noqa: PLC0415
    state, form, host = current(), None, re.sub(r":\d+$", "", request.get_host())
    if request.method == "POST" and state:
        form = _form(request.POST, request.FILES)
        try:
            if not request.is_secure():
                msg = "Open this page with https:// first: the key would cross the network in clear text."
                raise CertificateError(msg)
            said = _change(request, form, state)
            if said:
                messages.success(request, said, extra_tags="alert-success")
                if not validate_host(host, settings.ALLOWED_HOSTS):
                    # this name was only in the certificate that is gone
                    return HttpResponseRedirect(settings.SITE_URL.rstrip("/") + request.path)
                return redirect(URL_NAME)
        except CertificateError as e:
            messages.error(request, f"{e} Nothing was changed.", extra_tags="alert-danger")
            if "stop" in request.POST or "back" in request.POST:
                form = None
        state = current()
    form = form or _form()
    if "anyway" not in form.data and not getattr(request, "vulnagent_warned", False):
        del form.fields["anyway"]
    found = machines()
    active = state and state["active"]
    port = re.search(r":(\d+)/*$", settings.SITE_URL)
    add_breadcrumb(title="Server certificate", top_level=False, request=request)
    return render(request, "vulnagent/server_certificate.html", {
        "form": form, "state": state, "machines": found, "site": settings.SITE_URL,
        "with_own": [m for m in found if active and serves(active.names, m["address"])],
        "links": [f"https://{f'[{n}]' if ':' in n else n}{port[0].rstrip('/') if port else ''}" for n in active.names if "*" not in n][:10] if active else []})


def _guarded(request):
    """Keep the uploaded key off the disk: DefectDojo writes every upload to a file in /tmp. This has
    to happen before anything reads the form, so the check against forged requests comes after it."""
    from django.core.exceptions import PermissionDenied  # noqa: PLC0415
    from django.core.files.uploadhandler import MemoryFileUploadHandler  # noqa: PLC0415
    from django.http import HttpResponse  # noqa: PLC0415
    from django.views.decorators.csrf import csrf_protect  # noqa: PLC0415
    if not request.user.is_superuser:  # like DefectDojo's System Settings
        raise PermissionDenied

    class InMemory(MemoryFileUploadHandler):
        def handle_raw_input(self, input_data, META, content_length, boundary, encoding=None):  # noqa: N803
            self.activated = True

    if request.method == "POST":
        if int(request.headers.get("Content-Length") or 0) > 4 * MAX_FILE:
            return HttpResponse("These files are too large for a certificate and a key.", status=413, content_type="text/plain")
        request.upload_handlers = [InMemory(request)]
    return csrf_protect(_page)(request)


def urls(prefix=""):
    from django.urls import re_path  # noqa: PLC0415
    from django.views.decorators.cache import never_cache  # noqa: PLC0415
    from django.views.decorators.csrf import csrf_exempt  # noqa: PLC0415
    from django.views.decorators.debug import sensitive_post_parameters  # noqa: PLC0415
    # exempt only from the first check: _guarded() makes it itself
    view = csrf_exempt(never_cache(sensitive_post_parameters("password")(_guarded)))
    return [re_path(rf"^{prefix}system_settings/certificate$", view, name=URL_NAME)]


def menu(indent, attributes):
    """The entry for the Configuration menu, like the one of vulnagent_mail.py."""
    return (f"{indent}{{% url '{URL_NAME}' as vulnagent_certificate %}}{{% if vulnagent_certificate %}}"
            f'<a href="{{{{ vulnagent_certificate }}}}"{attributes}>Server Certificate</a>{{% endif %}}\n')


def context(request):
    """Context processor: a certificate of your own that ends soon, for the dashboard. Administrators only."""
    def ending():
        user = getattr(request, "user", None)
        if not (user and user.is_superuser and _names()):
            return None
        active = (current() or {}).get("active")
        return active if active and active.state != "ok" else None
    return {"vulnagent_certificate_ending": ending}


DASHBOARD = """{% block finding_stats_tiles %}{% with ending=vulnagent_certificate_ending %}{% if ending %}
<div class="alert alert-{% if ending.state == 'expired' %}danger{% else %}warning{% endif %}" role="alert" id="vulnagent-certificate-ending">
    The server certificate for {{ ending.name }} {% if ending.state == 'expired' %}expired{% else %}expires{% endif %} on {{ ending.end|date:"DATE_FORMAT" }}. Machines that use it {% if ending.state == 'expired' %}can't report{% else %}stop reporting then{% endif %}.
    <a href="{% url 'vulnagent_server_certificate' %}">Upload a new one</a>
</div>{% endif %}{% endwith %}{{ block.super }}{% endblock %}
"""

TEMPLATE = """{% extends "base.html" %}
{% block content %}
{{ block.super }}
<hr>
<div class="row"><div class="col-md-12">
<style>.vulnagent-certificate { margin: 1rem 0; } .vulnagent-certificate p { margin: .5rem 0 1rem; }</style>
<h3>Server Certificate</h3>
{% if not state %}
<div class="alert alert-warning" role="alert">This page doesn't work here: the server uses plain HTTP (DD_HTTPS=false in .env), or its web container was started without nginx/start.sh. After an update, run <code>sudo ./setup.sh</code> on the server.</div>
{% else %}
<div class="table-responsive panel panel-default">
<table class="table table-condensed" id="vulnagent-certificates">
    <thead><tr><th scope="col">Certificate</th><th scope="col">Used for</th><th scope="col">Issued by</th><th scope="col">Valid until</th><th scope="col">SHA-256 fingerprint</th></tr></thead>
    <tbody>
    {% if state.active %}{% with c=state.active %}<tr id="vulnagent-own-certificate">
        <td><b>Your own</b></td>
        <td>{{ c.names|join:", " }}</td>
        <td>{{ c.issuer }}</td>
        <td>{{ c.end|date:"DATE_FORMAT" }} {% if c.state == "expired" %}<span class="label label-danger">Expired</span>{% elif c.state == "soon" %}<span class="label label-warning">{{ c.days }} days left</span>{% endif %}</td>
        <td><small style="word-break: break-all">{{ c.fingerprint }}</small></td>
    </tr>{% endwith %}{% endif %}
    {% if state.builtin %}{% with c=state.builtin %}<tr>
        <td><b>Installed with the server</b></td>
        <td>{% if state.active %}Every other address{% else %}Every address{% endif %}</td>
        <td>{{ c.issuer }}</td>
        <td>{{ c.end|date:"DATE_FORMAT" }} {% if c.state == "expired" %}<span class="label label-danger">Expired</span>{% elif c.state == "soon" %}<span class="label label-warning">{{ c.days }} days left: sudo ./setup.sh --renew-cert</span>{% endif %}</td>
        <td><small style="word-break: break-all">{{ c.fingerprint }}</small></td>
    </tr>{% endwith %}{% endif %}
    </tbody>
</table>
</div>
{% if links %}<p class="vulnagent-certificate">Open the server with your certificate: {% for link in links %}<a href="{{ link }}">{{ link }}</a>{% if not forloop.last %}, {% endif %}{% endfor %}. Your DNS has to point {{ links|length|pluralize:"this name,these names" }} to this server.</p>{% endif %}
{% if state.active or state.before %}
<form method="post" class="vulnagent-certificate">{% csrf_token %}
    {% if state.before %}<button class="btn btn-default" type="submit" name="back"{% if with_own %} onclick="return confirm('Machines that connect with your certificate now: {{ with_own|length }}. Change it?')"{% endif %}>Go back to the previous certificate (valid until {{ state.before.end|date:"DATE_FORMAT" }})</button>{% endif %}
    {% if state.active %}<button class="btn btn-danger" type="submit" name="stop" onclick="return confirm('Use only the certificate that was installed with the server?{% if with_own %} Machines that connect with your certificate now: {{ with_own|length }}. They may stop reporting.{% endif %}')">Stop using your certificate</button>{% endif %}
</form>
{% endif %}
</div></div>
<div class="row"><div class="col-md-12 vulnagent-certificate">
<h4>{% if state.active %}Replace your certificate{% else %}Use your own certificate{% endif %}</h4>
<p>It is checked first, and nothing is changed if something is wrong with it. It is then used for the names it contains. The certificate that was installed with the server stays in use for every other address, so machines that connect to another one go on reporting. The private key can't be read or downloaded here afterwards.</p>
</div></div>
<div class="row">
<form method="post" enctype="multipart/form-data" autocomplete="off">{% csrf_token %}
    {% include "dojo/form_fields.html" with form=form %}
    <div class="form-group"><div class="col-sm-offset-2 col-sm-10">
        <input class="btn btn-primary" type="submit" name="save" value="Check and use this certificate">
    </div></div>
</form>
</div>
<div class="row"><div class="col-md-12 vulnagent-certificate">
<h4>Machines and the address they use</h4>
{% if machines %}
<div class="table-responsive panel panel-default">
<table class="table table-condensed table-striped" id="vulnagent-addresses">
    <thead><tr><th scope="col">Machine</th><th scope="col">Address of this server</th><th scope="col">Certificate</th></tr></thead>
    <tbody>{% for m in machines %}<tr><td>{{ m.name }}</td><td>{{ m.address }}</td><td>{% if m in with_own %}Your own{% else %}Installed with the server{% endif %}</td></tr>{% endfor %}</tbody>
</table>
</div>
{% else %}<p>No machine has reported since this page was added. Windows machines show up within 5 minutes, Linux machines after their next scan.</p>{% endif %}
<p>Links in emails and reports use {{ site }}. To change that, set DD_SITE_URL in .env on the server and run <code>sudo ./setup.sh</code>.</p>
{% endif %}
</div></div>
{% endblock %}
"""
PAGES = {"vulnagent/server_certificate.html": TEMPLATE}
