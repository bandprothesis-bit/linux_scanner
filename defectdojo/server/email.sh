#!/usr/bin/env bash
# Let DefectDojo send its notifications by email.
#
#   sudo ./email.sh                  # asks for the mail server and sends a test email
#   sudo ./email.sh --test           # send another test email (--test NAME@EXAMPLE.COM: to someone else)
#   sudo ./email.sh --off            # stop sending emails and forget the mail password
#
# The password is typed here without being shown, and kept only in .env (mode 600). Nothing is
# changed unless the mail server accepts the test email. What to enter for Microsoft 365, Gmail
# or a company mail server: see "Email notifications" in README.md.
set -euo pipefail

usage() { sed -n '4,6p' "$0" | sed 's/^# *//'; }
MODE=setup; TEST_TO=""
case "${1:-}" in
    "") ;;
    --test) MODE=test; TEST_TO=${2:-} ;;
    --off) MODE=off ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
esac

cd "$(dirname "$(readlink -f "$0")")"
[ "$(id -u)" -eq 0 ] || { echo "Run it as root: sudo $0 $*" >&2; exit 1; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[ -f .env ] || die "no .env here: run setup.sh first"
[ -n "$(docker compose ps -q --status running uwsgi 2>/dev/null)" ] || die "DefectDojo isn't running: run ./setup.sh first"
grep -q DD_EMAIL_URL docker-compose.yml || die "docker-compose.yml is an older version, without the email setting: update this folder (see README.md)"

# Sends the test email with DefectDojo's own mail code. Reads the answers from standard input,
# so the password is never on a command line, where "ps" would show it. When it was accepted,
# prints the DD_EMAIL_URL to store: everything special is percent-encoded there, which makes it
# safe in .env for both Compose and the shell.
read -r -d '' SEND <<'PY' || true
import smtplib, socket, ssl, sys
from urllib.parse import quote
from django.conf import settings
from django.core.mail import EmailMessage, get_connection

host, port, crypt, user, password, sender, to, site = sys.stdin.read().split("\n")[:8]
if host.lower() == "smtp.gmail.com":
    password = password.replace(" ", "")  # Google shows an app password in four groups
settings.configure()
try:
    connection = get_connection(
        "django.core.mail.backends.smtp.EmailBackend", host=host, port=int(port), username=user,
        password=password, use_tls=crypt == "starttls", use_ssl=crypt == "ssl", timeout=20)
    EmailMessage(
        "VulnAgent: test email", f"DefectDojo at {site} can send email through {host}.\n",
        f"VulnAgent <{sender}>", [to], connection=connection).send()
except Exception as e:  # every failure gets one line of help, not a traceback
    answer = str(e)
    if isinstance(e, smtplib.SMTPAuthenticationError):
        answer = f"{e.smtp_code} {e.smtp_error.decode(errors='replace')}"
        why = "the mail server didn't accept the user name and password"
        if "5.7.139" in answer or "5.7.30" in answer:
            why = "Microsoft 365 doesn't allow signing in with a password for this mailbox (see README.md)"
        elif "gmail" in host.lower() or "google" in host.lower():
            why = "Gmail needs an app password here, not the normal password (see README.md)"
    elif isinstance(e, smtplib.SMTPRecipientsRefused):
        answer = "; ".join(f"{a}: {c} {m.decode(errors='replace')}" for a, (c, m) in e.recipients.items())
        why = "the mail server refused the recipient. Without a user name, many servers only accept their own domain"
    elif isinstance(e, smtplib.SMTPSenderRefused):
        answer = f"{e.smtp_code} {e.smtp_error.decode(errors='replace')}"
        why = f"the mail server doesn't let this sender ({sender}) send"
    elif isinstance(e, ssl.SSLCertVerificationError):
        why = "the certificate of the mail server isn't valid for this name, or its CA isn't a public one"
    elif isinstance(e, ssl.SSLError):
        why = "no encrypted connection: port 465 needs ssl, ports 587 and 25 need starttls"
    elif isinstance(e, smtplib.SMTPNotSupportedError):
        why = "the mail server doesn't offer this: for encryption (STARTTLS), try ssl; for signing in, leave the user name empty"
    elif isinstance(e, UnicodeError):
        answer, why = "", "the user name and password can only contain plain ASCII characters"
    elif isinstance(e, socket.gaierror):
        why = f"can't find the mail server {host}: check the name and this server's DNS"
    elif isinstance(e, (TimeoutError, smtplib.SMTPServerDisconnected)):
        why = f"no answer from {host} port {port}: is the port right, and does the firewall let this server out to it?"
    elif isinstance(e, ConnectionRefusedError):
        why = f"nothing listens on {host} port {port}"
    else:
        why = "the test email could not be sent"
    print(f"{why}\n       {type(e).__name__}: {answer}", file=sys.stderr)
    sys.exit(1)
scheme = {"starttls": "smtp+tls", "ssl": "smtp+ssl", "none": "smtp"}[crypt]
login = f"{quote(user, safe='')}:{quote(password, safe='')}@" if user else ""
print(f"DD_EMAIL_URL={scheme}://{login}{host}:{port}")
PY

# In DefectDojo's database: emails on or off, sender, recipient, and what is sent. The choice of
# notifications is made only once, so changes made later on DefectDojo's pages stay.
dojo_settings() {
    docker compose exec -T -e "MAIL_ON=$1" -e "MAIL_FROM=${2:-}" -e "MAIL_TO=${3:-}" uwsgi python manage.py shell 2>/dev/null <<'PY' | grep -qx MAIL_SETTINGS_SAVED
import os
from dojo.models import Notifications, System_Settings

def save():
    s = System_Settings.objects.get(no_cache=True)
    s.enable_mail_notifications = os.environ["MAIL_ON"] == "1"
    if s.enable_mail_notifications:
        s.email_from = f"VulnAgent <{os.environ['MAIL_FROM']}>"
        s.mail_notifications_to = os.environ["MAIL_TO"]
        s.team_name = s.team_name or "VulnAgent"  # begins every subject
        n = Notifications.objects.filter(user=None, product=None, template=False).first() or Notifications()
        events = [f.name for f in Notifications._meta.fields if f.__class__.__name__ == "MultiSelectField"]
        if not any("mail" in (getattr(n, e) or []) for e in events):
            for e in ("scan_added", "sla_breach_combined", "risk_acceptance_expiration"):
                setattr(n, e, [*(getattr(n, e) or []), "mail"])
            n.save()
    s.save()
    print("MAIL_SETTINGS_SAVED")

save()
PY
}

# Store DD_EMAIL_URL in .env, or remove it when there is none. printf is part of the shell, so
# the password doesn't show in the list of processes here either.
store() {
    local tmp
    tmp=$(mktemp .env.XXXXXX)   # mode 600, and ignored by git
    grep -vE '^(DD_EMAIL_URL=|# mail server, written by email\.sh)' .env > "$tmp"
    [ -z "$1" ] || printf '# mail server, written by email.sh\n%s\n' "$1" >> "$tmp"
    mv "$tmp" .env
}

# The containers read .env only when they are created
restart() {
    echo "Restarting DefectDojo with the new setting (about a minute)..."
    docker compose up -d >/dev/null 2>&1 || die "DefectDojo didn't start: docker compose logs --tail 40 initializer uwsgi"
    # it answers 502 until it has loaded: don't say it is ready before that
    local url i code=""
    if [ "$(sed -n 's/^DD_HTTPS=//p' .env)" = true ]; then url="https://127.0.0.1:$(sed -n 's/^DD_TLS_PORT=//p' .env)/login"
    else url="http://127.0.0.1:$(sed -n 's/^DD_PORT=//p' .env)/login"; fi
    command -v curl >/dev/null || return 0
    for i in $(seq 1 60); do
        code=$(curl -sk --noproxy '*' -m 10 -o /dev/null -w '%{http_code}' "$url" || true)
        case "$code" in 200|302) return 0 ;; esac
        sleep 2
    done
    echo "WARNING: DefectDojo's web page doesn't answer yet (${code:-nothing}): docker compose logs --tail 60 uwsgi nginx"
}

# Notifications are sent by the container celeryworker: check from there, with what it runs with
from_worker() {
    docker compose exec -T -e "MAIL_TO=$1" celeryworker python manage.py shell 2>/dev/null <<'PY'
import os
from django.conf import settings
from django.core.mail import EmailMessage, get_connection
from dojo.models import System_Settings

def run():
    s, to = System_Settings.objects.get(no_cache=True), os.environ["MAIL_TO"]
    if not s.enable_mail_notifications:
        return print("ERROR: emails are off: run ./email.sh to set them up")
    try:
        if to == "-":  # only sign in
            c = get_connection()
            c.open()
            c.close()
        else:
            to = to or s.mail_notifications_to
            EmailMessage("VulnAgent: test email", f"DefectDojo at {settings.SITE_URL} can send email.\n", s.email_from, [to]).send()
    except Exception as e:
        return print(f"ERROR: {type(e).__name__}: {e}")
    print(f"OK {to}")

run()
PY
}

if [ "$MODE" = test ]; then
    out=$(from_worker "$TEST_TO") || true
    case "$out" in
        *"OK "*) echo "Test email sent to ${out##*OK }"; exit 0 ;;
        *"ERROR: "*) die "${out##*ERROR: }" ;;
        *) die "no answer from DefectDojo: docker compose ps" ;;
    esac
fi

if [ "$MODE" = off ]; then
    dojo_settings 0 || die "could not change DefectDojo's settings: docker compose logs --tail 40 uwsgi"
    store ""
    restart
    echo "Emails are off, and the mail password is removed from .env. Backups made before still contain it."
    exit 0
fi

ask() { # ask VARIABLE "question" [default]
    local answer=""
    read -r -p "$2${3:+ [$3]}: " answer || true
    printf -v "$1" '%s' "${answer:-${3:-}}"
}
is_address() { [[ "$1" =~ ^[A-Za-z0-9._%+\'-]+@[A-Za-z0-9.-]+$ ]]; }

cat <<'EOF2'
DefectDojo sends its notifications through your mail server.
  Microsoft 365:  smtp.office365.com, port 587   (read README.md first: Microsoft is ending this)
  Gmail:          smtp.gmail.com, port 587       (needs an app password)
  Other:          ask the administrator of the mail server

EOF2
ask host "Mail server"
[[ "$host" =~ ^[A-Za-z0-9.-]+$ ]] || die "that is not the name or IP address of a server"
ask port "Port" 587
[[ "$port" =~ ^[0-9]{1,5}$ ]] || die "the port must be a number"
if [ "$port" = 465 ]; then crypt=ssl; else crypt=starttls; fi
ask crypt "Encryption: starttls, ssl or none" "$crypt"
case "$crypt" in starttls|ssl|none) ;; *) die "answer starttls, ssl or none" ;; esac
ask user "User name (empty: the server needs none)"
password=""
if [ -n "$user" ]; then
    [ "$crypt" != none ] || die "without encryption the password would cross the network in clear text: use starttls or ssl"
    IFS= read -r -s -p "Password (not shown): " password || true
    echo
    [ -n "$password" ] || die "no password"
fi
if is_address "$user"; then ask sender "Send from this address" "$user"; else ask sender "Send from this address"; fi
is_address "$sender" || die "that is not an email address"
ask to "Send notifications to this address"
is_address "$to" || die "enter one email address (for several people, use a group address)"

echo
echo "Sending a test email to $to..."
site=$(sed -n 's/^DD_SITE_URL=//p' .env)
url=$(printf '%s\n' "$host" "$port" "$crypt" "$user" "$password" "$sender" "$to" "$site" \
    | docker compose exec -T uwsgi python -c "$SEND") || die "the test email failed (above). Nothing was changed."
unset password
case "$url" in DD_EMAIL_URL=*) ;; *) die "no answer from DefectDojo: docker compose ps. Nothing was changed." ;; esac
echo "Accepted by $host."

dojo_settings 1 "$sender" "$to" || die "could not change DefectDojo's settings: docker compose logs --tail 40 uwsgi"
store "$url"
# a mail server that stops answering must not hold up DefectDojo's background jobs
settings=extra_settings/local_settings.py
if ! grep -qs '^EMAIL_TIMEOUT' "$settings"; then
    [ ! -s "$settings" ] || [ -z "$(tail -c 1 "$settings")" ] || echo >> "$settings"
    printf '# added by email.sh: seconds to wait for the mail server\nEMAIL_TIMEOUT = 20\n' >> "$settings"
    chmod 644 "$settings"
fi
restart
out=$(from_worker -) || true
case "$out" in *"OK "*) ;; *) die "the settings are saved, but DefectDojo can't sign in to the mail server: ${out##*ERROR: }" ;; esac

cat <<EOF2

Emails are on. Look for the test email in $to (also in the spam folder).
  Sent there:     new, reactivated and closed findings after each scan that changed something,
                  and risk acceptances that expire
  Change that:    in DefectDojo, Configuration > Notifications, scope "System"
  Another test:   ./email.sh --test
EOF2
