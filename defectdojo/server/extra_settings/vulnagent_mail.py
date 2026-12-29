"""The page Configuration > SMTP Settings: which mail server DefectDojo sends its notifications through.

DefectDojo itself takes the mail server only from the environment variable DD_EMAIL_URL, which means
editing .env and a restart. This page is for administrators (superusers) and works at once:

- It saves nothing unless the mail server accepts a test email with the new settings.
- The settings are one row in a table of their own, vulnagent_mail, encrypted with
  DD_CREDENTIAL_AES_256_KEY like DefectDojo's own stored credentials. So they are in every backup, and
  readable only together with .env.
- The password is never shown again, and never logged. To use the stored one with another server or
  user name it has to be typed again: otherwise somebody at an open session could have it sent to a
  server of their own.
- connection() is DefectDojo's EMAIL_BACKEND: it reads the row for each connection. Without a row it
  uses DD_EMAIL_URL, where earlier versions of email.sh put the mail server.

email.sh does the same from the command line, through setup() and turn_off().

vulnagent_menu.py loads this file while DefectDojo reads its settings, so nothing from Django may be
imported at the top.
"""
import json
import logging
import re
import smtplib
import socket
import ssl

logger = logging.getLogger("dojo.vulnagent_mail")

DEFAULT_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
BACKEND = "dojo.settings.vulnagent_mail.connection"
URL_NAME = "vulnagent_smtp_settings"
KEYS = ("host", "port", "encryption", "user", "password")
ENCRYPTIONS = (("starttls", "STARTTLS (usual for ports 587 and 25)"), ("ssl", "SSL/TLS (usual for port 465)"),
               ("none", "None (only for a relay in your own network, without a user name)"))
TIMEOUT = 10  # seconds for each answer of the mail server: it must not hold up a page or the background jobs


class MailSettingsError(Exception):
    """A problem to show to the administrator, in one or two sentences."""


# ---------------------------------------------------------------- the stored settings

def load():
    """The settings saved here, or None."""
    from django.db import connection as db  # noqa: PLC0415
    from dojo.utils import prepare_for_view  # noqa: PLC0415
    with db.cursor() as cursor:
        cursor.execute("SELECT to_regclass('vulnagent_mail')")
        if cursor.fetchone()[0] is None:
            return None
        cursor.execute("SELECT settings FROM vulnagent_mail WHERE id = 1")
        row = cursor.fetchone()
    if row is None:
        return None
    text = prepare_for_view(row[0])
    if not text:  # don't fall back to another server without a word
        msg = ("The stored mail settings can't be read: DD_CREDENTIAL_AES_256_KEY in .env is not the one they were "
               "saved with. Enter them again.")
        raise MailSettingsError(msg)
    return json.loads(text)


def _store(server):
    from django.db import connection as db  # noqa: PLC0415
    from dojo.utils import dojo_crypto_encrypt  # noqa: PLC0415
    text = dojo_crypto_encrypt(json.dumps({key: server[key] for key in KEYS}))
    with db.cursor() as cursor:
        cursor.execute("CREATE TABLE IF NOT EXISTS vulnagent_mail (id integer PRIMARY KEY CHECK (id = 1), settings text NOT NULL)")
        cursor.execute("INSERT INTO vulnagent_mail VALUES (1, %s) ON CONFLICT (id) DO UPDATE SET settings = EXCLUDED.settings", [text])


def _forget():
    from django.db import connection as db  # noqa: PLC0415
    with db.cursor() as cursor:
        cursor.execute("DROP TABLE IF EXISTS vulnagent_mail")


def _from_env():
    """What DD_EMAIL_URL says, or None if it isn't set (then it is localhost, see docker-compose.yml)."""
    from django.conf import settings  # noqa: PLC0415
    if settings.EMAIL_HOST in {"", "localhost"}:
        return None
    encryption = "ssl" if getattr(settings, "EMAIL_USE_SSL", False) else "starttls" if getattr(settings, "EMAIL_USE_TLS", False) else "none"
    return {"host": settings.EMAIL_HOST, "port": settings.EMAIL_PORT, "encryption": encryption,
            "user": settings.EMAIL_HOST_USER or "", "password": settings.EMAIL_HOST_PASSWORD or ""}


def current():
    """The mail server in use, or None."""
    return load() or _from_env()


# ---------------------------------------------------------------- sending

def _connect(server, **options):
    from django.core.mail.backends.smtp import EmailBackend  # noqa: PLC0415
    # Django checks the certificate of the mail server, with both kinds of encryption
    return EmailBackend(**{
        "host": server["host"], "port": int(server["port"]), "username": server["user"], "password": server["password"],
        "use_tls": server["encryption"] == "starttls", "use_ssl": server["encryption"] == "ssl", "timeout": TIMEOUT, **options})


def connection(fail_silently=False, **options):  # noqa: FBT002 - Django calls it like this
    """DefectDojo's EMAIL_BACKEND."""
    options = {key: value for key, value in options.items() if value is not None}
    server = load()
    if server:
        return _connect(server, fail_silently=fail_silently, **options)
    from django.core.mail.backends.smtp import EmailBackend  # noqa: PLC0415
    return EmailBackend(fail_silently=fail_silently, **{"timeout": TIMEOUT, **options})


def explain(error, server, sender):
    """What an error of the mail server means and what to do about it, then the error itself."""
    host, answer = server["host"], str(error)
    if isinstance(error, smtplib.SMTPAuthenticationError):
        answer = f"{error.smtp_code} {error.smtp_error.decode(errors='replace')}"
        why = "The mail server didn't accept the user name and password."
        if "5.7.139" in answer or "5.7.30" in answer:
            why = "Microsoft 365 doesn't allow signing in with a password for this mailbox."
        elif "gmail" in host.lower() or "google" in host.lower():
            why = "Gmail needs an app password here, not the normal password."
    elif isinstance(error, smtplib.SMTPRecipientsRefused):
        answer = "; ".join(f"{a}: {c} {m.decode(errors='replace')}" for a, (c, m) in error.recipients.items())
        why = "The mail server refused the recipient. Without a user name, many servers only accept their own domain."
    elif isinstance(error, smtplib.SMTPSenderRefused):
        answer = f"{error.smtp_code} {error.smtp_error.decode(errors='replace')}"
        why = f"The mail server doesn't let this sender ({sender}) send."
    elif isinstance(error, ssl.SSLCertVerificationError):
        why = "The certificate of the mail server isn't valid for this name, or its CA isn't a public one."
    elif isinstance(error, ssl.SSLError):
        why = "No encrypted connection: port 465 needs SSL/TLS, ports 587 and 25 need STARTTLS."
    elif isinstance(error, smtplib.SMTPNotSupportedError):
        why = "The mail server doesn't offer this. For encryption (STARTTLS), try SSL/TLS; for signing in, leave the user name empty."
    elif isinstance(error, UnicodeError):
        # Python's message repeats the text, which can be the password
        return "The user name and password can only contain plain ASCII characters."
    elif isinstance(error, socket.gaierror):
        why = f"Can't find the mail server {host}: check the name and this server's DNS."
    elif isinstance(error, (TimeoutError, smtplib.SMTPServerDisconnected)):
        why = f"No answer from {host} port {server['port']}: is the port right, and does the firewall let this server out to it?"
    elif isinstance(error, ConnectionRefusedError):
        why = f"Nothing listens on {host} port {server['port']}."
    else:
        why = "The test email could not be sent."
    return f"{why} ({type(error).__name__}: {answer})"


def send_test(to="", server=None, sender=""):
    """Send a test email with these settings, or with those in use. Return its recipient."""
    from django.conf import settings  # noqa: PLC0415
    from django.core.mail import EmailMessage  # noqa: PLC0415
    from dojo.models import System_Settings  # noqa: PLC0415
    system = System_Settings.objects.get(no_cache=True)
    using, sender, to = server or current(), sender or system.email_from, to or system.mail_notifications_to
    if not using or not to:
        msg = "No mail server is set up yet."
        raise MailSettingsError(msg)
    try:
        EmailMessage("VulnAgent: test email", f"DefectDojo at {settings.SITE_URL} can send email through {using['host']}.\n",
                     sender, [to], connection=_connect(using)).send()
    except Exception as e:  # every failure gets a line of help, not an error page
        raise MailSettingsError(explain(e, using, sender)) from None
    return to


# ---------------------------------------------------------------- on and off

def setup(server, sender, to):
    """Send a test email, then save the mail server and switch the email notifications on. What is
    sent is chosen only the first time, so changes made later on DefectDojo's pages stay."""
    from django.db import transaction  # noqa: PLC0415
    from dojo.models import Notifications, System_Settings  # noqa: PLC0415
    if server["host"].lower() == "smtp.gmail.com":
        server = {**server, "password": server["password"].replace(" ", "")}  # Google shows an app password in four groups
    sender = f"VulnAgent <{sender}>"
    send_test(to, server, sender)
    with transaction.atomic():
        _store(server)
        system = System_Settings.objects.get(no_cache=True)
        system.enable_mail_notifications = True
        system.email_from = sender
        system.mail_notifications_to = to
        system.team_name = system.team_name or "VulnAgent"  # begins every subject
        system.save()
        chosen = Notifications.objects.filter(user=None, product=None, template=False).first() or Notifications()
        events = [f.name for f in Notifications._meta.fields if f.__class__.__name__ == "MultiSelectField"]
        if not any("mail" in (getattr(chosen, event) or []) for event in events):
            for event in ("scan_added", "sla_breach_combined", "risk_acceptance_expiration"):
                setattr(chosen, event, [*(getattr(chosen, event) or []), "mail"])
            chosen.save()


def turn_off():
    """No more email notifications, and forget the mail server and its password."""
    from django.db import transaction  # noqa: PLC0415
    from dojo.models import System_Settings  # noqa: PLC0415
    with transaction.atomic():
        system = System_Settings.objects.get(no_cache=True)
        system.enable_mail_notifications = False
        system.save()
        _forget()


# ---------------------------------------------------------------- the page

def _form(*args, stored=None, **kwargs):
    from django import forms  # noqa: PLC0415

    class SmtpSettingsForm(forms.Form):
        host = forms.CharField(label="Mail server", max_length=253, help_text="Its name or IP address, for example smtp.office365.com")
        port = forms.IntegerField(label="Port", min_value=1, max_value=65535, initial=587)
        encryption = forms.ChoiceField(label="Encryption", choices=ENCRYPTIONS)
        user = forms.CharField(label="User name", max_length=320, required=False,
                               help_text="Leave it empty if the mail server needs none")
        password = forms.CharField(
            label="Password", max_length=1024, required=False, strip=False,
            widget=forms.PasswordInput(attrs={"autocomplete": "new-password", **(
                {"placeholder": "Stored. Leave empty to keep it"} if stored and stored["password"] else {})}))
        sender = forms.EmailField(label="Send from", max_length=180, help_text="The address that the emails come from. Often it has to be the user name")
        to = forms.EmailField(label="Send notifications to", max_length=200, help_text="One address. For several people, use a group address")

        def clean_host(self):
            host = self.cleaned_data["host"]
            if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
                msg = "That is not the name or IP address of a server."
                raise forms.ValidationError(msg)
            return host

        def clean(self):
            data = super().clean()
            if self.errors:
                return data
            if not data["user"]:
                data["password"] = ""
            elif data["encryption"] == "none":
                self.add_error("encryption", "Without encryption the password would cross the network in clear text.")
            elif not data["password"]:
                if stored and stored["password"] and all(str(data[k]) == str(stored[k]) for k in ("host", "port", "encryption", "user")):
                    data["password"] = stored["password"]
                else:
                    self.add_error("password", "Enter the password. The stored one is only used with the same server, port, encryption and user name.")
            return data

    return SmtpSettingsForm(*args, **kwargs)


def _page(request):
    from email.utils import parseaddr  # noqa: PLC0415

    from django.contrib import messages  # noqa: PLC0415
    from django.core.exceptions import PermissionDenied  # noqa: PLC0415
    from django.shortcuts import redirect, render  # noqa: PLC0415
    from dojo.models import System_Settings  # noqa: PLC0415
    from dojo.utils import add_breadcrumb  # noqa: PLC0415
    if not request.user.is_superuser:  # like DefectDojo's System Settings
        raise PermissionDenied

    unreadable, stored = "", None
    try:
        stored = current()
    except MailSettingsError as e:
        unreadable = str(e)
    form = None
    if request.method == "POST":
        try:
            if "off" in request.POST:
                turn_off()
                logger.info("mail server removed by %s", request.user.username)
                left = " An older version of email.sh left a mail password in .env: sudo ./email.sh --off removes it." if _from_env() else ""
                messages.success(request, "Email notifications are off, and the mail server is forgotten." + left, extra_tags="alert-success")
                return redirect(URL_NAME)
            if "test" in request.POST:
                messages.success(request, f"Test email sent to {send_test()}.", extra_tags="alert-success")
                return redirect(URL_NAME)
            form = _form(request.POST, stored=stored)
            if form.is_valid():
                data = form.cleaned_data
                setup({key: data[key] for key in KEYS}, data["sender"], data["to"])
                logger.info("mail server set to %s port %s by %s", data["host"], data["port"], request.user.username)
                messages.success(request, f"Saved. Email notifications are on, and a test email is on its way to {data['to']}.", extra_tags="alert-success")
                return redirect(URL_NAME)
        except MailSettingsError as e:
            messages.error(request, f"{e} Nothing was changed.", extra_tags="alert-danger")

    system = System_Settings.objects.get(no_cache=True)
    if form is None:
        sender = parseaddr(system.email_from)[1]
        form = _form(stored=stored, initial={
            **{key: value for key, value in (stored or {}).items() if key != "password"},
            "sender": "" if sender == "no-reply@example.com" else sender, "to": system.mail_notifications_to})
    add_breadcrumb(title="SMTP settings", top_level=False, request=request)
    return render(request, "vulnagent/smtp_settings.html", {
        "form": form, "server": stored, "unreadable": unreadable, "mail_on": system.enable_mail_notifications})


def urls(prefix=""):
    from django.urls import re_path  # noqa: PLC0415
    from django.views.decorators.cache import never_cache  # noqa: PLC0415
    from django.views.decorators.debug import sensitive_post_parameters  # noqa: PLC0415
    return [re_path(rf"^{prefix}system_settings/smtp$", never_cache(sensitive_post_parameters("password")(_page)), name=URL_NAME)]


def menu(indent, attributes):
    """The entry for the Configuration menu, which looks like the one to System Settings. If the page
    is missing for any reason, so is the entry: a {% url %} that finds nothing would otherwise break
    every page."""
    return (f"{indent}{{% url '{URL_NAME}' as vulnagent_smtp %}}{{% if vulnagent_smtp %}}"
            f'<a href="{{{{ vulnagent_smtp }}}}"{attributes}>SMTP Settings</a>{{% endif %}}\n')


TEMPLATE = """{% extends "base.html" %}
{% block content %}
{{ block.super }}
<hr>
<div class="row"><div class="col-md-12">
<h3>SMTP Settings</h3>
{% if unreadable %}<div class="alert alert-danger" role="alert">{{ unreadable }}</div>{% endif %}
<p id="vulnagent-mail-status">{% if server and mail_on %}<b>Email notifications are on.</b> They are sent through {{ server.host }}.
{% elif server %}<b>Email notifications are off.</b> The mail server {{ server.host }} is stored. To switch them on, save this page again.
{% else %}<b>Email notifications are off.</b> Enter your mail server to switch them on.{% endif %}</p>
<p>When you save, a test email is sent first. Nothing is changed unless the mail server accepts it. The password is stored encrypted and is never shown again.</p>
</div></div>
<div class="row">
<form method="post" autocomplete="off">{% csrf_token %}
    {% include "dojo/form_fields.html" with form=form %}
    <div class="form-group"><div class="col-sm-offset-2 col-sm-10">
        <input class="btn btn-primary" type="submit" name="save" value="Save and send test email">
        {% if server %}<input class="btn btn-default" type="submit" name="test" value="Send another test email" formnovalidate title="With the stored settings">{% endif %}
        {% if server or unreadable or mail_on %}<input class="btn btn-danger" type="submit" name="off" value="Turn off and forget the password" formnovalidate>{% endif %}
    </div></div>
</form>
</div>
<div class="row"><div class="col-md-12">
<h4>What to enter</h4>
<ul>
    <li><b>Microsoft 365:</b> smtp.office365.com, port 587, STARTTLS, and a mailbox that may sign in with a password (SMTP AUTH). Microsoft switches this kind of sign-in off from the end of January 2027. The connector for relaying, port 25 without a user name, keeps working.</li>
    <li><b>Gmail, Google Workspace:</b> smtp.gmail.com, port 587, STARTTLS, and an app password instead of the normal one.</li>
    <li><b>Company mail server:</b> ask its administrator. Many accept mail from known servers without a user name.</li>
</ul>
<p>What is sent: the new, reactivated and closed findings after each scan that changed something, and risk acceptances that expire. To change that, open <a href="{% url 'notifications' %}">Notifications</a> and select the scope <i>System</i>.</p>
</div></div>
{% endblock %}
"""
PAGES = {"vulnagent/smtp_settings.html": TEMPLATE}
