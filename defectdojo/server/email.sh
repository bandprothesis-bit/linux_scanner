#!/usr/bin/env bash
# Let DefectDojo send its notifications by email.
#
#   sudo ./email.sh                  # asks for the mail server and sends a test email
#   sudo ./email.sh --test           # send another test email (--test NAME@EXAMPLE.COM: to someone else)
#   sudo ./email.sh --off            # stop sending emails and forget the mail password
#
# The same as the page Configuration > SMTP Settings in DefectDojo, and the same settings. The
# password is typed here without being shown, and stored encrypted in DefectDojo's database. Nothing
# is changed unless the mail server accepts the test email. What to enter for Microsoft 365, Gmail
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

# The page Configuration > SMTP Settings and this script share their code and their settings:
# extra_settings/vulnagent_mail.py. Answers go in on standard input, so the password is never on a
# command line, where "ps" would show it. Prints "MAIL_OK ..." or "MAIL_ERROR ...".
mail() { # mail CONTAINER CODE
    docker compose exec -T "$1" python manage.py shell -c "import sys
from django.conf import settings
try:
    from dojo.settings import vulnagent_mail as mail
    if settings.EMAIL_BACKEND != mail.BACKEND:
        raise ImportError
    answers = sys.stdin.read().split('\\n')
    print('MAIL_OK', $2)
except ImportError:
    print('MAIL_ERROR this DefectDojo runs without the SMTP settings: update this folder and run ./setup.sh (see README.md)')
except mail.MailSettingsError as e:
    print('MAIL_ERROR', e)" 2>/dev/null
}
# Stop unless it said MAIL_OK; what follows is in REPLY
check() {
    case "$1" in
        *"MAIL_OK "*) REPLY=${1##*MAIL_OK } ;;
        *"MAIL_ERROR "*) die "${1##*MAIL_ERROR }${2:+ $2}" ;;
        *) die "no answer from DefectDojo: docker compose ps; docker compose logs --tail 40 uwsgi" ;;
    esac
}

# Earlier versions of this script kept the mail server and its password in .env
forget_env() {
    local tmp
    grep -q '^DD_EMAIL_URL=' .env || return 1
    tmp=$(mktemp .env.XXXXXX)   # mode 600, and ignored by git
    grep -vE '^(DD_EMAIL_URL=|# mail server, written by email\.sh)' .env > "$tmp"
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

if [ "$MODE" = test ]; then
    # notifications are sent by the container celeryworker: check from there
    check "$(printf '%s' "$TEST_TO" | mail celeryworker "mail.send_test(answers[0])" || true)"
    echo "Test email sent to $REPLY"
    exit 0
fi

if [ "$MODE" = off ]; then
    check "$(mail uwsgi "mail.turn_off()" </dev/null || true)"
    if forget_env; then restart; fi
    echo "Emails are off, and the mail password is removed. Backups made before still contain it."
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
check "$(printf '%s\n' "$host" "$port" "$crypt" "$user" "$password" "$sender" "$to" \
    | mail uwsgi "mail.setup(dict(zip(mail.KEYS, answers)), answers[5], answers[6])" || true)" "Nothing was changed."
unset password
echo "Accepted by $host."
if forget_env; then restart; fi

cat <<EOF2

Emails are on. Look for the test email in $to (also in the spam folder).
  Sent there:     new, reactivated and closed findings after each scan that changed something,
                  and risk acceptances that expire
  Change that:    in DefectDojo, Configuration > Notifications, scope "System"
  Another test:   ./email.sh --test
EOF2
