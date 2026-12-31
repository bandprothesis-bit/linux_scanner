"""Tests for the page Server Certificate. Run: python3 -m unittest discover tests"""
import importlib.util
import ipaddress
import os
import re
import stat
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    from cryptography.hazmat.primitives.serialization import pkcs12, pkcs7
except ImportError:
    x509 = None

SERVER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "defectdojo", "server")
spec = importlib.util.spec_from_file_location(
    "vulnagent_certificate", os.path.join(SERVER, "extra_settings", "vulnagent_certificate.py"))
page = importlib.util.module_from_spec(spec)
spec.loader.exec_module(page)
PEM = serialization.Encoding.PEM if x509 else None


def make(name="CA", names=(), issuer=None, days=90, start=-1, key=None, ca=False, usage=None, algorithm=None):
    """(certificate, key), signed by issuer, which is such a pair too, or by itself."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer[0].subject if issuer else subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now + timedelta(days=start)).not_valid_after(now + timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if names:
        b = b.add_extension(x509.SubjectAlternativeName(
            [x509.IPAddress(ipaddress.ip_address(n)) if re.fullmatch(r"[\d.]+|.*:.*", n) else x509.DNSName(n) for n in names]), critical=False)
    if usage:
        b = b.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    signer = issuer[1] if issuer else key
    return b.sign(signer, None if isinstance(signer, ed25519.Ed25519PrivateKey) else algorithm or hashes.SHA256()), key


def pem(certificate):
    return certificate.public_bytes(PEM)


def key_pem(key, password=None):
    return key.private_bytes(PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption())


@unittest.skipUnless(x509, "needs the Python package cryptography")
class ReadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = make("Example Root", ca=True)
        cls.middle = make("Example Issuing CA", issuer=cls.root, ca=True)
        cls.leaf = make("dojo", ["dojo.example.com", "10.0.0.5"], issuer=cls.middle)

    def refuses(self, text, files, password=""):
        with self.assertRaises(page.CertificateError) as e:
            page.read(files, password)
        self.assertIn(text, str(e.exception))

    def test_puts_the_chain_in_order_whatever_the_order_of_the_files(self):
        parts = [pem(self.root[0]), key_pem(self.leaf[1]), pem(self.middle[0]), pem(self.leaf[0])]
        found, crt, key, public = page.read([b"\n".join(parts)])
        self.assertEqual(crt, pem(self.leaf[0]) + pem(self.middle[0]) + pem(self.root[0]))
        self.assertEqual((found.names, found.issuer, public), (["dojo.example.com", "10.0.0.5"], "Example Issuing CA", False))
        self.assertEqual(serialization.load_pem_private_key(key, None).private_numbers(), self.leaf[1].private_numbers())
        self.assertNotIn(b"PRIVATE", crt)

    def test_reads_every_usual_kind_of_file(self):
        der = serialization.Encoding.DER
        c, k = self.leaf
        plain = key_pem(k)
        old = k.private_bytes(PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.BestAvailableEncryption(b"pw"))
        others = [self.middle[0], self.root[0]]
        pfx = lambda e: pkcs12.serialize_key_and_certificates(b"x", k, c, others, e)  # noqa: E731
        for files, password in (
                ([c.public_bytes(der), plain], ""),
                ([c.public_bytes(der), k.private_bytes(der, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())], ""),
                ([pem(c), key_pem(k, b"pw")], "pw"), ([pem(c), old], "pw"), ([pem(c), plain], "not needed"),
                ([pkcs7.serialize_certificates([c, *others], der), plain], ""), ([pkcs7.serialize_certificates([c, *others], PEM), plain], ""),
                ([pfx(serialization.BestAvailableEncryption(b"pw"))], "pw"), ([pfx(serialization.NoEncryption())], "")):
            self.assertEqual(page.read(files, password)[0].x509, c)

    def test_says_what_is_wrong(self):
        c, k = self.leaf
        plain = key_pem(k)
        pfx = pkcs12.serialize_key_and_certificates(b"x", k, c, None, serialization.BestAvailableEncryption(b"pw"))
        self.refuses("private key is missing", [pem(c)])
        self.refuses("no certificate", [plain])
        self.refuses("doesn't belong", [pem(c), key_pem(self.root[1])])
        self.refuses("protected with a password. Enter it", [pem(c), key_pem(k, b"pw")])
        self.refuses("Is the password right?", [pem(c), key_pem(k, b"pw")], "wrong")
        self.refuses("protected with a password. Enter it", [pfx])
        self.refuses("doesn't open this file", [pfx], "wrong")
        self.refuses("neither a certificate nor a key", [b"hello"])
        self.refuses("neither a certificate nor a key", [b""])
        request = x509.CertificateSigningRequestBuilder().subject_name(c.subject).sign(k, hashes.SHA256())
        self.refuses("certificate request (CSR)", [request.public_bytes(PEM), plain])

    def test_refuses_what_browsers_and_agents_would_refuse(self):
        def try_(text, **options):
            made = make("x", **{"names": ["a.example.com"], "issuer": self.root, **options})
            self.refuses(text, [pem(made[0]), key_pem(made[1])])
        try_("expired on", start=-9, days=-2)
        try_("only valid from", start=2)
        try_("no DNS name", names=[])
        try_("no DNS name", names=["localhost", "127.0.0.1"])
        try_("1024 bits", key=rsa.generate_private_key(65537, 1024))
        try_("this kind of key", key=ed25519.Ed25519PrivateKey.generate())
        try_("this kind of key", key=ec.generate_private_key(ec.SECP521R1()))
        try_("Server Authentication", usage=x509.ExtendedKeyUsageOID.CLIENT_AUTH)
        try_("certificate authority, not of a server", ca=True)
        ok = make("x", ["a.example.com"], self.root, key=rsa.generate_private_key(65537, 2048), usage=x509.ExtendedKeyUsageOID.SERVER_AUTH)
        page.read([pem(ok[0]), key_pem(ok[1])])

    def test_never_repeats_the_password_or_the_key(self):
        for files in ([pem(self.leaf[0]), key_pem(self.leaf[1], b"pw")], [b"\x30\x82" + b"s3cret" * 20]):
            with self.assertRaises(page.CertificateError) as e:
                page.read(files, "s3cret")
            self.assertNotIn("s3cret", str(e.exception))


@unittest.skipUnless(x509 and importlib.util.find_spec("certifi"), "needs the Python packages cryptography and certifi")
class PublicTest(unittest.TestCase):
    """A CA of our own in place of Mozilla's list."""

    def setUp(self):
        import certifi
        self.root, self.middle = self.sign("Root", None, True), None
        self.middle = self.sign("Issuing", self.root, True)
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"# a comment\n" + pem(self.root[0]))
        self.addCleanup(os.unlink, f.name)
        where, certifi.where = certifi.where, lambda: f.name
        self.addCleanup(setattr, certifi, "where", where)

    @staticmethod
    def sign(name, issuer, ca, logged=False):
        """As strict as a public CA has to be."""
        key = ec.generate_private_key(ec.SECP256R1())
        subject, now = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)]), datetime.now(timezone.utc)
        signer = issuer or (None, key)
        usage = dict.fromkeys(("content_commitment", "key_encipherment", "data_encipherment", "key_agreement", "encipher_only", "decipher_only"), False)
        b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer[0].subject if issuer else subject).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=90))
             .add_extension(x509.BasicConstraints(ca, None), critical=True)
             .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=ca, crl_sign=ca, **usage), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer[1].public_key()), critical=False))
        if not ca:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("*.example.com")]), critical=False)
            b = b.add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        if logged:  # an empty list of signed timestamps: enough to look like a certificate of a public CA
            b = b.add_extension(x509.UnrecognizedExtension(x509.ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS, b"\x04\x02\x00\x00"), critical=False)
        return b.sign(signer[1], hashes.SHA256()), key

    def test_knows_a_public_ca_and_leaves_out_its_root(self):
        leaf = self.sign("x", self.middle, False)
        _, crt, _, public = page.read([pem(leaf[0]) + pem(self.middle[0]) + pem(self.root[0]), key_pem(leaf[1])])
        self.assertEqual((crt, public), (pem(leaf[0]) + pem(self.middle[0]), True))
        self.assertFalse(page.read([pem(leaf[0]), key_pem(leaf[1])])[3])

    def test_asks_for_the_missing_intermediate_certificate(self):
        leaf = self.sign("x", self.middle, False, logged=True)
        with self.assertRaisesRegex(page.CertificateError, "intermediate certificate is missing: Issuing"):
            page.read([pem(leaf[0]), key_pem(leaf[1])])
        self.assertTrue(page.read([pem(leaf[0]), key_pem(leaf[1]), pem(self.middle[0])])[3])


class AddressTest(unittest.TestCase):
    def test_names_and_wildcards(self):
        names = ["dojo.example.com", "*.example.org", "10.0.0.5"]
        for address, covered, served in (
                ("dojo.example.com", True, True), ("DOJO.example.com", True, True), ("x.example.org", True, True),
                ("example.org", False, False), ("a.b.example.org", False, False), ("other", False, False),
                ("10.0.0.5", True, True), ("10.0.0.6", False, True)):  # to an IP address: no choice possible
            self.assertEqual((page.covers(names, address), page.serves(names, address)), (covered, served), address)
        self.assertFalse(page.serves(["dojo.example.com"], "10.0.0.5"))

    @unittest.skipUnless(x509, "needs the Python package cryptography")
    def test_warns_only_about_machines_that_may_stop(self):
        root, other = make("Root", ca=True), make("Other", ca=True)

        def cert(*names, by=root):
            return page.Certificate(make("x", list(names), issuer=by)[0])

        def check(address, *args, linux=False, **options):
            found = page.problems([{"name": "PC", "address": address, "linux": linux}], *args, **options)
            return [kind for kind, machines in found.items() if machines]

        name = cert("dojo.example.com")
        self.assertEqual(check("10.0.0.5", name, False), [])                    # keeps the certificate of setup.sh
        self.assertEqual(check("dojo.example.com", name, True), [])             # a public CA
        self.assertEqual(check("dojo.example.com", name, True, linux=True), ["pinned"])
        self.assertEqual(check("dojo.example.com", name, False), ["untrusted"])
        self.assertEqual(check("dojo.example.com", name, False, active=name), [])  # renewed by the same CA
        self.assertEqual(check("dojo.example.com", name, False, active=cert("dojo.example.com", by=other)), ["untrusted"])
        self.assertEqual(check("10.0.0.6", cert("10.0.0.5"), True), ["missing"])
        self.assertEqual(check("old.example.com", name, True, active=cert("old.example.com")), ["missing"])
        self.assertEqual(check("old.example.com", name, True, active=cert("old.example.com"), builtin=cert("old.example.com")), [])

    def test_host_without_the_port(self):
        self.assertEqual([page._host(h) for h in ("Dojo.example.com:8443", "10.0.0.5:8443", "10.0.0.5", "[fd00::1]:8443", "[fd00::1]")],
                         ["dojo.example.com", "10.0.0.5", "10.0.0.5", "fd00::1", "fd00::1"])

    def test_allowed_hosts_follow_the_certificate(self):
        with tempfile.TemporaryDirectory() as box:
            page.BOX, before = box, page.BOX
            try:
                hosts = page.Hosts(("10.0.0.5",))
                self.assertEqual([*hosts], ["10.0.0.5"])
                os.mkdir(f"{box}/public")
                with open(f"{box}/public/active.names", "w", encoding="ascii") as f:
                    f.write("dojo.example.com\n*.example.org\nfd00::1\n")
                self.assertEqual([*hosts], ["10.0.0.5", "dojo.example.com", ".example.org", "[fd00::1]"])
            finally:
                page.BOX = before


class PageTest(unittest.TestCase):
    def test_menu_entry_disappears_with_the_page(self):
        self.assertRegex(page.menu("  ", ' class="x"'), r"^  \{% url 'vulnagent_server_certificate' as (\w+) %\}\{% if \1 %\}<a href=\"\{\{ \1 \}\}\" class=\"x\">Server Certificate</a>\{% endif %\}\n$")

    def test_every_form_is_protected(self):
        self.assertEqual(page.TEMPLATE.count("<form"), page.TEMPLATE.count("{% csrf_token %}"))


@unittest.skipUnless(x509, "needs the Python package cryptography")
class WebServerTest(unittest.TestCase):
    """nginx/start.sh with an nginx that only writes down what it was told."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = folder.name
        for name in ("ssl", "box", "bin"):
            os.mkdir(f"{self.dir}/{name}")
        with open(f"{self.dir}/bin/nginx", "w", encoding="ascii") as f:
            f.write(f'#!/bin/sh\necho "$@" >> {self.dir}/told\n')
        os.chmod(f"{self.dir}/bin/nginx", 0o755)
        self.root = make("Root", ca=True)
        self.write("ssl/nginx.crt", pem(self.root[0]))

    def write(self, name, content):
        with open(f"{self.dir}/{name}", "wb") as f:
            f.write(content)

    def run_sh(self, code):
        env = {"PATH": f"{self.dir}/bin:{os.environ['PATH']}", "VULNAGENT_SSL": f"{self.dir}/ssl", "VULNAGENT_BOX": f"{self.dir}/box",
               "VULNAGENT_CONF": "x.conf", "VULNAGENT_MAP": f"{self.dir}/map"}
        # "sh -c CODE NAME --test": . takes the arguments of the shell
        r = subprocess.run(["sh", "-c", f'. "$0"; {code}', f"{SERVER}/nginx/start.sh", "--test"],
                           env=env, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(r.stderr, "")
        return r.stdout.strip()

    def request(self, action, number="", names=("dojo.example.com",), key=None):
        folder = f"{self.dir}/work"
        os.makedirs(folder, exist_ok=True)
        self.write("work/action", action.encode())
        if action == "use":
            c, k = make("x", [n for n in names if n != "bad name;"], issuer=self.root)
            self.write("work/nginx.crt", pem(c))
            self.write("work/nginx.key", key_pem(key or k))
            self.write("work/names", ("\n".join(names) + "\n").encode())
        return self.run_sh(f'read_state; handle "{folder}" "{number}"')

    def state(self):
        with open(f"{self.dir}/ssl/own.state", encoding="ascii") as f:
            return f.read().split()

    def owned(self):
        return sorted(n for n in os.listdir(f"{self.dir}/ssl") if n.startswith("own-"))

    def test_use_back_stop_and_undo(self):
        self.assertEqual(self.request("use", "a1"), "")
        self.assertEqual(self.state(), ["a1", "-"])
        self.assertEqual(stat.S_IMODE(os.stat(f"{self.dir}/ssl/own-a1/nginx.key").st_mode), 0o640)
        self.request("use", "a2")
        self.assertEqual(self.state(), ["a2", "a1"])
        self.request("use", "a3")
        self.assertEqual((self.state(), self.owned()), (["a3", "a2"], ["own-a2", "own-a3"]))  # older ones are deleted
        self.request("back")
        self.assertEqual(self.state(), ["a2", "a3"])
        self.request("undo")
        self.assertEqual((self.state(), self.owned()), (["a3", "-"], ["own-a3"]))
        self.request("none")
        self.assertEqual((self.state(), self.owned()), (["-", "a3"], ["own-a3"]))
        self.request("back")
        self.assertEqual(self.state(), ["a3", "-"])
        with open(f"{self.dir}/told", encoding="ascii") as f:
            self.assertEqual(set(f), {"-c x.conf -s reload\n"})

    def test_refuses_what_nginx_cannot_use(self):
        self.request("use", "a1")
        self.assertIn("can't use this certificate", self.request("use", "a2", key=self.root[1]))
        self.assertIn("can't use this certificate", self.request("use", "a3", names=["bad name;"]))
        self.assertIn("doesn't know this request", self.request("format"))
        self.assertEqual((self.state(), self.owned()), (["a1", "-"], ["own-a1"]))

    def test_map(self):
        def rules():
            with open(f"{self.dir}/map", encoding="ascii") as f:
                return re.findall(r'^    (?:"(.*)"|(default)) (\S+);$', f.read(), re.M)
        self.request("use", "a1", ["dojo.example.com", "*.example.org"])
        ssl_ = f"{self.dir}/ssl"
        self.assertEqual(rules(), [("", "default", f"{ssl_}/nginx"), (r"~*^dojo\.example\.com$", "", f"{ssl_}/own-a1/nginx"),
                                   (r"~*^[^.]+\.example\.org$", "", f"{ssl_}/own-a1/nginx")])
        self.request("use", "a2", ["10.0.0.5", "a.example.com"])
        self.assertEqual([r[0] for r in rules()], ["", r"~*^a\.example\.com$", "~^([0-9.]*|.*:.*)$"])

    def test_a_damaged_certificate_is_left_out_at_the_start(self):
        self.request("use", "a1")
        self.write("ssl/own-a1/nginx.key", b"")
        self.assertEqual(self.run_sh('read_state; write_map; echo "$ACTIVE"; cat "$MAP"').count("own-a1"), 0)

    def test_shows_no_key(self):
        self.request("use", "a1")
        self.request("use", "a2")
        self.run_sh("read_state; publish")
        self.assertEqual(sorted(os.listdir(f"{self.dir}/box")), ["public"])
        self.assertEqual(sorted(os.listdir(f"{self.dir}/box/public")), ["active.crt", "active.names", "before.crt", "before.names", "builtin.crt"])
        for name in os.listdir(f"{self.dir}/box/public"):
            with open(f"{self.dir}/box/public/{name}", encoding="ascii") as f:
                self.assertNotIn("PRIVATE", f.read())


if __name__ == "__main__":
    unittest.main()
