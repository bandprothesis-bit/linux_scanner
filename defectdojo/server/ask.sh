#!/usr/bin/env bash
# Set up Ask VulnAgent: questions about the machines and their vulnerabilities, answered by an AI model.
#
#   sudo ./ask.sh                    # asks for the address and the key of the AI service
#   sudo ./ask.sh --url URL --key-file FILE [--model NAME] [--proxy URL] [--everyone]
#                                    # without questions; FILE is - for standard input
#   sudo ./ask.sh --test             # ask the AI model a test question
#   sudo ./ask.sh --status           # on or off, and the number of questions this month
#   sudo ./ask.sh --off              # switch it off and forget the key
#
# The same as the page Configuration > Ask VulnAgent, and the same settings. The key is stored
# encrypted in DefectDojo's database and is never on a command line. Nothing is changed unless the AI
# model answers a test question. Only administrators may ask, unless you use --everyone. Where the
# address and the key come from: defectdojo/ask-gateway/README.md in the repository.
#
# What leaves this server: the questions, and what is looked up to answer them (machine names,
# software and versions, vulnerabilities, settings). Without a question, nothing is sent.
set -euo pipefail

usage() { sed -n '4,9p' "$0" | sed 's/^# *//'; }
MODE=setup; URL=""; KEY_FILE=""; MODEL=""; PROXY=""; EVERYONE=""
value() { [ $# -ge 2 ] && [ -n "$2" ] || { echo "$1 needs a value" >&2; exit 2; }; }
while [ $# -gt 0 ]; do
    case "$1" in
        --url) value "$@"; URL=$2; shift ;;
        --key-file) value "$@"; KEY_FILE=$2; shift ;;
        --model) value "$@"; MODEL=$2; shift ;;
        --proxy) value "$@"; PROXY=$2; shift ;;
        --everyone) EVERYONE=yes ;;
        --test) MODE=test ;;
        --status) MODE=status ;;
        --off) MODE=off ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run it as root: sudo $0"
key=""
if [ -n "$KEY_FILE" ]; then   # before "cd": the path is seen from where you are
    if [ "$KEY_FILE" = - ]; then IFS= read -r key || true
    else [ -r "$KEY_FILE" ] || die "can't read $KEY_FILE"; IFS= read -r key < "$KEY_FILE" || true; fi
    [ -n "$key" ] || die "the key is empty"
fi
cd "$(dirname "$(readlink -f "$0")")"
[ -f .env ] || die "no .env here: run setup.sh first"
[ -n "$(docker compose ps -q --status running uwsgi 2>/dev/null)" ] || die "DefectDojo isn't running: run ./setup.sh first"

# The page and this script share their code: extra_settings/vulnagent_ask.py. The answers go in on
# standard input, so the key is never on a command line, where "ps" would show it. Prints "ASK_OK ..."
# or "ASK_ERROR ...".
vulnagent() { # vulnagent CODE
    docker compose exec -T uwsgi python manage.py shell -c "import sys
try:
    from dojo.settings import vulnagent_ask as ask
    answers = sys.stdin.read().split('\\n')
    print('ASK_OK', $1)
except ImportError:
    print('ASK_ERROR this DefectDojo runs without Ask VulnAgent: update this folder and run ./setup.sh (see README.md)')
except ask.AskError as e:
    print('ASK_ERROR', e)" 2>/dev/null
}
# Stop unless it said ASK_OK; what follows is in REPLY
check() {
    case "$1" in
        *"ASK_OK "*) REPLY=${1##*ASK_OK } ;;
        *"ASK_ERROR "*) die "${1##*ASK_ERROR }${2:+ $2}" ;;
        *) die "no answer from DefectDojo: docker compose ps; docker compose logs --tail 40 uwsgi" ;;
    esac
}

case "$MODE" in
    test)
        check "$(vulnagent "ask.test()" </dev/null || true)"
        echo "The AI model at $REPLY answered."
        exit 0 ;;
    status)
        check "$(vulnagent "ask.status()" </dev/null || true)"
        echo "$REPLY"
        exit 0 ;;
    off)
        check "$(vulnagent "ask.turn_off()" </dev/null || true)"
        echo "Ask VulnAgent is off, and the key is removed. Backups made before still contain it, encrypted."
        exit 0 ;;
esac

if [ -z "$URL" ] || [ -z "$key" ]; then
    [ -t 0 ] || die "use --url and --key-file, or run it in a terminal"
    echo "Address and key of the AI service (your provider's gateway.sh makes both)."
    [ -n "$URL" ] || read -r -p "Address, which ends with /v1/messages: " URL || true
    if [ -z "$key" ]; then IFS= read -r -s -p "Key (not shown): " key || true; echo; fi
    [ -n "$URL" ] && [ -n "$key" ] || die "both are needed"
fi

echo "Asking the AI model a test question..."
check "$(printf '%s\n' "$URL" "$key" "$MODEL" "$PROXY" "$EVERYONE" \
    | vulnagent "ask.setup_from(answers)" || true)" "Nothing was changed."
unset key

cat <<EOF2
The AI model at $REPLY answered. Ask VulnAgent is on.
  Where:     "Ask VulnAgent" in the menu, below Dashboard
  Who:       $([ -n "$EVERYONE" ] && echo "every user, about the machines that they may see" || echo "administrators (--everyone: all users)")
  Settings:  Configuration > Ask VulnAgent, also with all questions and answers
EOF2
