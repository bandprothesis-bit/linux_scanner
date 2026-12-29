"""Tests for the SMTP settings. Run: python3 -m unittest discover tests"""
import importlib.util
import os
import re
import smtplib
import socket
import ssl
import subprocess
import tempfile
import unittest

SERVER = os.path.join(os.path.dirname(__file__), "..", "defectdojo", "server")
spec = importlib.util.spec_from_file_location("vulnagent_mail", os.path.join(SERVER, "extra_settings", "vulnagent_mail.py"))
mail = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mail)


def explain(error, host="mail.example.com"):
    return mail.explain(error, {"host": host, "port": 587}, "me@example.com")


class MailTest(unittest.TestCase):
    def test_says_what_to_do_about_a_refused_sign_in(self):
        refused = smtplib.SMTPAuthenticationError(535, b"5.7.8 no")
        self.assertIn("didn't accept the user name and password", explain(refused))
        self.assertIn("app password", explain(refused, "smtp.gmail.com"))
        self.assertIn("Microsoft 365 doesn't allow", explain(smtplib.SMTPAuthenticationError(535, b"5.7.139 disabled")))

    def test_tells_the_other_failures_apart(self):
        for error, text in (
                (ssl.SSLCertVerificationError("x"), "certificate"), (ssl.SSLError("x"), "port 465 needs SSL/TLS"),
                (socket.gaierror("x"), "Can't find the mail server"), (TimeoutError("x"), "No answer from mail.example.com port 587"),
                (ConnectionRefusedError("x"), "Nothing listens"), (OSError("x"), "could not be sent"),
                (smtplib.SMTPSenderRefused(550, b"no", "me"), "doesn't let this sender (me@example.com)"),
                (smtplib.SMTPRecipientsRefused({"a@b.c": (550, b"no")}), "refused the recipient")):
            self.assertIn(text, explain(error))

    def test_never_repeats_the_password(self):
        try:
            "pässword".encode("ascii")
        except UnicodeError as e:
            self.assertNotIn("ssword'", explain(e))
            self.assertNotIn("\\xe4", explain(e))

    def test_page_has_no_field_for_the_stored_password(self):
        self.assertNotIn("password }}", mail.TEMPLATE)
        self.assertIn("csrf_token", mail.TEMPLATE)

    def test_menu_entry_disappears_with_the_page(self):
        self.assertRegex(mail.menu("  ", ' class="x"'), r"^  \{% url 'vulnagent_smtp_settings' as (\w+) %\}\{% if \1 %\}<a href=\"\{\{ \1 \}\}\" class=\"x\">SMTP Settings</a>\{% endif %\}\n$")


class ScriptTest(unittest.TestCase):
    def test_setup_unchecks_the_thirty_options(self):
        with open(os.path.join(SERVER, "setup.sh"), encoding="utf-8") as f:
            names = re.search(r'NAMES = """(.*?)"""', f.read(), re.S)[1].split()
        self.assertEqual((len(names), len(set(names))), (30, 30))
        self.assertNotIn("enable_deduplication", names)

    def test_email_sh_takes_only_the_old_mail_server_out_of_env(self):
        with open(os.path.join(SERVER, "email.sh"), encoding="utf-8") as f:
            function = re.search(r"^forget_env\(\) \{.*?^\}", f.read(), re.S | re.M)[0]
        with tempfile.TemporaryDirectory() as d:
            env = os.path.join(d, ".env")
            with open(env, "w", encoding="utf-8") as f:
                f.write("A=1\n# mail server, written by email.sh\nDD_EMAIL_URL=smtp://u:p@h:25\nB=2\n")
            run = [subprocess.run(["bash", "-euc", function + "\nif forget_env; then echo changed; fi"], cwd=d,
                                  capture_output=True, text=True, check=True).stdout for _ in range(2)]
            self.assertEqual(run, ["changed\n", ""])
            with open(env, encoding="utf-8") as f:
                self.assertEqual(f.read(), "A=1\nB=2\n")
            self.assertEqual(os.stat(env).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
