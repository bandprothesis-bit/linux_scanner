#!/usr/bin/env bash
# DefectDojo for vulnagent: first-time setup, and safe to run again.
#
#   sudo ./setup.sh --host dojo.example.local     # HTTPS with a certificate from a local CA
#   sudo ./setup.sh --host 10.0.0.5 --http        # plain HTTP on 8080 (closed lab networks only)
#   sudo ./setup.sh --branding                    # apply branding/ (the logo) without anything else
#   sudo ./setup.sh --uncheck-settings            # on an existing server: untick System Settings, see below
#
# It writes .env with random secrets (never overwritten), creates the certificate,
# starts DefectDojo, waits until it answers, and creates the API user "vulnagent" for
# the agents. It also installs a daily job on this server that adds CVE data (known exploited,
# EPSS, public exploits) to the findings: see enrich/README.md. Run it again to start
# DefectDojo after a change, or with --agent-token to print the agents' API key again.
set -euo pipefail

DD_VERSION_DEFAULT=3.5.200
NGINX_UID=1001            # the user the defectdojo-nginx image runs as

usage() {
    cat <<'EOF'
Usage: sudo ./setup.sh [options]

  --host NAME        DNS name or IP address the agents and browsers use (default: this
                     machine's full host name). Put it in the certificate and allowed hosts.
  --http             Plain HTTP on port 8080 instead of HTTPS on 8443. Only for closed
                     lab networks: API keys then cross the network in clear text.
  --install-docker   Install Docker and the Compose plugin with apt (Debian, Ubuntu).
  --renew-cert       Issue a new server certificate from the local CA (keeps the CA).
  --agent-token      Only print the API key of the "vulnagent" user again.
  --new-agent-token  Replace that key with a new one (the old key stops working).
  --organization NAME  Let the agents upload into this organization too, and create it if
                     missing. Changes nothing else; repeat it for several. "Linux servers",
                     "Windows servers" and "Windows endpoints" are always set up.
  --no-agent-user    Don't create the "vulnagent" API user.
  --no-cve-data      Don't install the daily job that adds CVE data to the findings, now or
                     on later runs (it writes CVE_DATA=false to .env).
  --uncheck-settings Untick the 30 options of System Settings that a new installation starts
                     without (integrations, notifications, SLA, benchmarks, CVSS, ...; the list
                     is in README.md). Without this, an existing server keeps its settings.
  --no-pull          Don't download the images (they were loaded with docker load).
  --branding         Only apply the logo from branding/ and the hidden menu links, then
                     restart the web container (see branding/README.md).
  -h, --help         This help.
EOF
}

HOST=""; HTTP=0; INSTALL_DOCKER=0; RENEW=0; TOKEN_ONLY=0; NEW_TOKEN=0; AGENT_USER=1; PULL=1; ORGS=""; BRANDING_ONLY=0; NO_CVE_DATA=0; UNCHECK=0
while [ $# -gt 0 ]; do
    case "$1" in
        --host) HOST=${2:?--host needs a value}; shift 2 ;;
        --host=*) HOST=${1#--host=}; shift ;;
        --http) HTTP=1; shift ;;
        --install-docker) INSTALL_DOCKER=1; shift ;;
        --renew-cert) RENEW=1; shift ;;
        --agent-token) TOKEN_ONLY=1; shift ;;
        --new-agent-token) TOKEN_ONLY=1; NEW_TOKEN=1; shift ;;
        --organization) ORGS="$ORGS${2:?--organization needs a name}"$'\n'; shift 2 ;;
        --organization=*) ORGS="$ORGS${1#--organization=}"$'\n'; shift ;;
        --no-agent-user) AGENT_USER=0; shift ;;
        --no-cve-data) NO_CVE_DATA=1; shift ;;
        --uncheck-settings) UNCHECK=1; shift ;;
        --no-pull) PULL=0; shift ;;
        --branding) BRANDING_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

cd "$(dirname "$(readlink -f "$0")")"
[ "$(id -u)" -eq 0 ] || { echo "Run it as root: sudo $0 $*" >&2; exit 1; }

say() { printf '\n== %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# random string of letters and digits (safe in .env, URLs and shell)
rand() { local s=""; while [ ${#s} -lt "$1" ]; do s+=$(head -c 96 /dev/urandom | base64 | tr -dc 'A-Za-z0-9'); done; printf '%s' "${s:0:$1}"; }

# The agent API user: get or create. It is an ordinary user (not staff) that belongs to the
# organizations the agents upload into. Open-source DefectDojo 3 ignores roles, so this
# membership is what lets it create one asset per machine there, and nowhere else.
agent_token() {
    docker compose exec -T -e "VULNAGENT_NEW_TOKEN=$NEW_TOKEN" -e "VULNAGENT_ORGS=$ORGS" uwsgi python manage.py shell 2>/dev/null <<'PY' | sed -n 's/^VULNAGENT_TOKEN=//p'
import os
from dojo.models import Dojo_User, Product_Type
from dojo.authorization.models import Global_Role
from rest_framework.authtoken.models import Token
u, created = Dojo_User.objects.get_or_create(username="vulnagent", defaults={
    "first_name": "VulnAgent", "last_name": "agents", "email": "vulnagent@localhost", "is_active": True})
if created:
    u.set_unusable_password()
    u.save()
# earlier versions of this script gave it the global role Maintainer: more than it needs
Global_Role.objects.filter(user=u, role__name="Maintainer").delete()
names = ["Linux servers", "Windows servers", "Windows endpoints"] + [n.strip() for n in os.environ["VULNAGENT_ORGS"].splitlines()]
for name in filter(None, names):
    org, _ = Product_Type.objects.get_or_create(name=name)
    org.authorized_users.add(u)
    # the CVE data job, once it is set up, works in the same organizations
    for job in Dojo_User.objects.filter(username="vulnagent-enrich"):
        org.authorized_users.add(job)
if os.environ.get("VULNAGENT_NEW_TOKEN") == "1":
    Token.objects.filter(user=u).delete()
t, _ = Token.objects.get_or_create(user=u)
print("VULNAGENT_TOKEN=" + t.key)
PY
}

# The user of the CVE data job: like the agent user, and in the same organizations. It has its
# own key, so replacing the agents' key doesn't stop the job.
enrich_token() {
    docker compose exec -T uwsgi python manage.py shell 2>/dev/null <<'PY' | sed -n 's/^ENRICH_TOKEN=//p'
from dojo.models import Dojo_User, Product_Type
from rest_framework.authtoken.models import Token
u, created = Dojo_User.objects.get_or_create(username="vulnagent-enrich", defaults={
    "first_name": "VulnAgent", "last_name": "CVE data", "email": "vulnagent-enrich@localhost", "is_active": True})
if created:
    u.set_unusable_password()
    u.save()
for name in ["Linux servers", "Windows servers", "Windows endpoints"]:
    Product_Type.objects.get_or_create(name=name)[0].authorized_users.add(u)
for org in Product_Type.objects.filter(authorized_users__username="vulnagent"):
    org.authorized_users.add(u)
t, _ = Token.objects.get_or_create(user=u)
print("ENRICH_TOKEN=" + t.key)
PY
}

# Is certs/nginx.crt the one that setup.sh made with its own CA?
own_ca() { [ -f ca/defectdojo-ca.crt ] && openssl verify -CAfile ca/defectdojo-ca.crt certs/nginx.crt >/dev/null 2>&1; }

# Install or update the daily CVE data job. A problem here never stops the DefectDojo setup:
# it returns 1 with the reason in CVE_STATUS.
install_cve_data() {
    local etok site local_url ca_args=() new=0
    [ -f enrich/install-enrich.sh ] || { CVE_STATUS="not installed: the folder enrich/ is missing here"; return 1; }
    command -v python3 >/dev/null || { CVE_STATUS="not installed: python3 is missing"; return 1; }
    [ -d /run/systemd/system ] || { CVE_STATUS="not installed: this machine doesn't use systemd"; return 1; }
    etok=$(enrich_token) || true
    [ -n "$etok" ] || { CVE_STATUS="not installed: could not create its DefectDojo user"; return 1; }
    site=$(printf '%s' "$DD_SITE_URL" | sed 's|/*$||')
    if [ "$DD_HTTPS" = true ]; then
        # not 127.0.0.1: a certificate from the page Server Certificate is never used for "localhost"
        local_url="https://localhost:$DD_TLS_PORT"
        if own_ca; then
            ca_args=(--ca ca/defectdojo-ca.crt)
            # the job trusts only this CA, so it needs the address where its certificate is always used
            if command -v curl >/dev/null \
                && curl -sf --noproxy '*' --cacert ca/defectdojo-ca.crt -m 15 -o /dev/null "$local_url/login"; then site=$local_url; fi
        # the certificate was replaced since: stop trusting only the CA of setup.sh
        elif cmp -s ca/defectdojo-ca.crt /etc/enrich-dojo/ca.crt; then ca_args=(--no-ca)
        fi
    else
        local_url="http://127.0.0.1:$DD_PORT"
    fi
    # some servers can't reach themselves by their public name: then use the local address
    if command -v curl >/dev/null \
        && ! curl -sk --noproxy '*' -m 15 -o /dev/null "$site/login" \
        && curl -sk --noproxy '*' -m 15 -o /dev/null "$local_url/login"; then site=$local_url; fi
    [ -f /etc/enrich-dojo/enrich.json ] || new=1
    DD_API_TOKEN="$etok" sh enrich/install-enrich.sh --quiet --url "$site" ${ca_args[@]+"${ca_args[@]}"} \
        || { CVE_STATUS="not installed: see the message above"; return 1; }
    CVE_STATUS="every day at about 06:30   (now: Configuration > CVE Data; log: journalctl -u enrich-dojo)"
    if [ "$new" -eq 1 ]; then
        systemctl start --no-block enrich-dojo.service || true
        CVE_STATUS="first run started, then every day at about 06:30   (log: journalctl -u enrich-dojo)"
    fi
}

# ---------------------------------------------------------------- branding
# The logo, symbol and browser tab icon: your files in branding/ (*.svg or *.png), else the
# VulnAgent ones in branding/default/. And the sidebar links "Support" and "Upgrade to Pro"
# hidden. DefectDojo has no setting for either, so
# docker-compose.override.yml mounts these files over the ones in the nginx image.
OVERRIDE=docker-compose.override.yml
OVERRIDE_MARK="# written by setup.sh from branding/"
STATIC=/usr/share/nginx/html/static/dojo
BRANDING_CHANGED=0; BRANDING_SKIPPED=0

# wrap a PNG in an SVG of the same size: DefectDojo's pages load only the .svg files
png_to_svg() {
    [ "$(head -c 8 "$1" | od -An -tx1 | tr -d ' \n')" = 89504e470d0a1a0a ] || die "$1 is not a PNG file"
    local w h
    w=$((16#$(od -An -tx1 -j16 -N4 "$1" | tr -d ' \n')))
    h=$((16#$(od -An -tx1 -j20 -N4 "$1" | tr -d ' \n')))
    printf '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d"><image width="%d" height="%d" href="data:image/png;base64,%s"/></svg>\n' \
        "$w" "$h" "$w" "$h" "$w" "$h" "$(base64 -w0 "$1")" > "$2"
}

apply_branding() {
    local gen=branding/.generated mounts="" f dir src image before after
    mkdir -p branding "$gen"
    chmod 755 branding "$gen"
    image="${DD_IMAGE_REGISTRY:-docker.io}/defectdojo/defectdojo-nginx:$DD_VERSION"
    before=$(cat "$gen/applied" 2>/dev/null || true)
    for f in logo symbol favicon; do
        src=""; dir=branding
        if [ ! -f "branding/$f.svg" ] && [ ! -f "branding/$f.png" ]; then
            [ "${BRANDING_VULNAGENT:-true}" = true ] || continue
            dir=branding/default
        fi
        if [ -f "$dir/$f.svg" ]; then src="$dir/$f.svg"
        elif [ -f "$dir/$f.png" ]; then png_to_svg "$dir/$f.png" "$gen/$f.svg"; src="$gen/$f.svg"
        fi
        [ -n "$src" ] || continue
        chmod 644 "$src"
        mounts="$mounts      - ./$src:$STATIC/img/$f.svg:ro\n"
        # the report cover page (logo) and old browsers (favicon) load the .png
        if [ "$f" != symbol ] && [ -f "$dir/$f.png" ]; then
            chmod 644 "$dir/$f.png"
            mounts="$mounts      - ./$dir/$f.png:$STATIC/img/$f.png:ro\n"
        fi
        echo "   $f: $src"
    done
    if [ "${BRANDING_HIDE_SUPPORT:-true}" = true ]; then
        # a copy of the stylesheet of this DefectDojo version, plus one rule
        if [ "$(cat "$gen/css.image" 2>/dev/null)" != "$image" ] || [ ! -s "$gen/datatables-dd.css" ]; then
            docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null
            docker run --rm --entrypoint cat "$image" "$STATIC/css/datatables-dd.css" > "$gen/datatables-dd.css.tmp" \
                || die "could not read datatables-dd.css from $image. Set BRANDING_HIDE_SUPPORT=false in .env to skip hiding the links."
            printf '\n/* setup.sh: hide the sidebar links "Support" and "Upgrade to Pro" */\na[href$="/support"],a[href*="/support#"]{display:none!important}\n' >> "$gen/datatables-dd.css.tmp"
            mv "$gen/datatables-dd.css.tmp" "$gen/datatables-dd.css"
            echo "$image" > "$gen/css.image"
        fi
        chmod 644 "$gen/datatables-dd.css"
        mounts="$mounts      - ./$gen/datatables-dd.css:$STATIC/css/datatables-dd.css:ro\n"
        echo "   Support and Upgrade to Pro links: hidden"
    fi
    [ -n "$mounts" ] || echo "   nothing to change: DefectDojo's own logo and menu"
    if [ -f "$OVERRIDE" ] && ! head -1 "$OVERRIDE" | grep -qxF "$OVERRIDE_MARK"; then
        echo "WARNING: $OVERRIDE was not written by setup.sh, so it is left alone and the branding is not applied."
        [ -z "$mounts" ] || { echo "         Add these lines to it, under services: > nginx: > volumes:"; printf '%b' "$mounts"; }
        BRANDING_SKIPPED=1
        return 0
    fi
    if [ -n "$mounts" ]; then
        { echo "$OVERRIDE_MARK"; echo "# Don't edit: setup.sh rewrites it. Put your files in branding/ (see branding/README.md)."
          printf 'services:\n  nginx:\n    volumes:\n%b' "$mounts"; } > "$OVERRIDE.tmp"
        mv "$OVERRIDE.tmp" "$OVERRIDE"
    else
        rm -f "$OVERRIDE"
    fi
    # the web container keeps a mounted file's old content until it is recreated
    after=$( { [ ! -f "$OVERRIDE" ] || cat "$OVERRIDE" $(sed -n 's|^      - \./\([^:]*\):.*|\1|p' "$OVERRIDE"); } | sha256sum | cut -c1-64)
    [ "$before" = "$after" ] || BRANDING_CHANGED=1
    echo "$after" > "$gen/applied"
}

# ---------------------------------------------------------------- system settings
# A new installation starts with these boxes of Configuration > System Settings unchecked; half of
# them are checked in DefectDojo's own default. It happens once: the file UNCHECK_MARK says that it
# is still to be done, so it isn't lost when the first setup stops halfway, and what an
# administrator ticks later stays.
UNCHECK_MARK=.uncheck-settings
uncheck_settings() {
    docker compose exec -T uwsgi python manage.py shell 2>/dev/null <<'PY' | sed -n 's/^UNCHECKED=//p'
from dojo.models import System_Settings

NAMES = """
    add_vulnerability_id_to_jira_label enable_github enable_slack_notifications enable_msteams_notifications
    enable_mail_notifications enable_webhooks_notifications enforce_verified_status enforce_verified_status_jira
    enforce_verified_status_product_grading enforce_verified_status_metrics false_positive_history
    retroactive_false_positive_history
    enable_product_tag_inheritance enable_benchmark enable_similar_findings engagement_auto_close enable_finding_sla
    enable_notify_sla_active enable_notify_sla_active_verified enable_notify_sla_jira_only
    enable_notify_sla_exponential_backoff allow_anonymous_survey_repsonse
    enable_endpoint_metadata_import enable_user_profile_editable enable_product_tracking_files enable_finding_groups
    enable_ui_table_based_searching enable_calendar enable_cvss3_display enable_cvss4_display
""".split()

def mail_server():
    try:
        from dojo.settings import vulnagent_mail
        return vulnagent_mail.current()
    except Exception:
        return True  # can't tell: leave the emails as they are

def run():
    s = System_Settings.objects.get(no_cache=True)
    names = [n for n in NAMES if hasattr(s, n)]  # a later version may drop one
    kept = ""
    if s.enable_mail_notifications and mail_server():
        names.remove("enable_mail_notifications")
        kept = " (Enable mail notifications stays on: a mail server is set up)"
    for n in names:
        setattr(s, n, False)
    s.save()
    print(f"UNCHECKED={len(names)} options{kept}")

run()
PY
}

# ---------------------------------------------------------------- name
# On servers updated on December 29 to 31, 2026, the application was called Veltrix. Bring the name
# VulnAgent back where that setup.sh or the SMTP page saved the other one and people see it: in the
# emails, and as the name of the two API users. A name that somebody chose stays.
restore_name() {
    docker compose exec -T uwsgi python manage.py shell 2>/dev/null <<'PY' | sed -n 's/^NAME=//p'
from dojo.models import Dojo_User, System_Settings
n = Dojo_User.objects.filter(username__in=["vulnagent", "vulnagent-enrich"], first_name="Veltrix").update(first_name="VulnAgent")
s = System_Settings.objects.get(no_cache=True)
saved = (s.email_from, s.team_name)
if (s.email_from or "").startswith("Veltrix <"):
    s.email_from = s.email_from.replace("Veltrix <", "VulnAgent <", 1)
if s.team_name == "Veltrix":
    s.team_name = "VulnAgent"
if saved != (s.email_from, s.team_name):
    s.save()
    n += 1
print("NAME=" + ("Veltrix is VulnAgent again in the emails and the names of the API users" if n else "nothing to change"))
PY
}

# ---------------------------------------------------------------- menu
# "AI-Agents" in the Findings menu, only "Active Engagements" in the Engagements menu, "Machines" on
# the dashboard and no weekly activity there, "VulnAgent" in the browser tab, no text in the footer, and the date of the last scan as the status of the agents' engagements:
# extra_settings/vulnagent_menu.py, which also adds the reports in vulnagent_reports.py, the SMTP settings in vulnagent_mail.py, the server certificate in vulnagent_certificate.py, the button Check CVEs now in vulnagent_cve.py, the actions on machines in vulnagent_actions.py and Ask VulnAgent in vulnagent_ask.py and vulnagent_lookups.py, loaded by one line in local_settings.py. Your own settings in that file stay.
apply_menu() {
    local f=extra_settings/local_settings.py
    [ -f extra_settings/vulnagent_menu.py ] || { echo "   AI-Agents and Machines not added: extra_settings/vulnagent_menu.py is missing here"; return 0; }
    if ! grep -qs 'vulnagent_menu\.py' "$f"; then
        [ ! -s "$f" ] || [ -z "$(tail -c 1 "$f")" ] || echo >> "$f"
        cat >> "$f" <<'PY'
# added by setup.sh: "AI-Agents" in the menu, "Machines" on the dashboard, no footer text, last scan as engagement status. To undo them, put a # before the include line.
from split_settings.tools import include as _include, optional as _optional
_include(_optional("vulnagent_menu.py"))
PY
        chmod 644 "$f"
    fi
    chmod 644 extra_settings/vulnagent_menu.py
    echo "   Findings can't be deleted, only closed"
    if [ -f extra_settings/vulnagent_reports.py ]; then
        chmod 644 extra_settings/vulnagent_reports.py
        echo "   Reports menu: Executive Report, Group Report, High-Risk Machines"
    else
        echo "   reports not added: extra_settings/vulnagent_reports.py is missing here"
    fi
    if [ -f extra_settings/vulnagent_mail.py ]; then
        chmod 644 extra_settings/vulnagent_mail.py
        echo "   Configuration menu: SMTP Settings"
    else
        echo "   SMTP settings not added: extra_settings/vulnagent_mail.py is missing here"
    fi
    if [ -f extra_settings/vulnagent_certificate.py ]; then
        chmod 644 extra_settings/vulnagent_certificate.py
        echo "   Configuration menu: Server Certificate"
    else
        echo "   Server Certificate not added: extra_settings/vulnagent_certificate.py is missing here"
    fi
    if [ -f extra_settings/vulnagent_cve.py ]; then
        chmod 644 extra_settings/vulnagent_cve.py
        echo "   Configuration menu: CVE Data, with the button Check CVEs now"
    else
        echo "   CVE Data not added: extra_settings/vulnagent_cve.py is missing here"
    fi
    if [ -f extra_settings/vulnagent_actions.py ]; then
        chmod 644 extra_settings/vulnagent_actions.py
        echo "   Tab Actions on each machine's page (administrators only)"
    else
        echo "   actions on machines not added: extra_settings/vulnagent_actions.py is missing here"
    fi
    if [ -f extra_settings/vulnagent_ask.py ] && [ -f extra_settings/vulnagent_lookups.py ]; then
        chmod 644 extra_settings/vulnagent_ask.py extra_settings/vulnagent_lookups.py
        echo "   Menu: Ask VulnAgent (off until you enter an AI service: ./ask.sh or Configuration > Ask VulnAgent)"
    else
        echo "   Ask VulnAgent not added: extra_settings/vulnagent_ask.py or vulnagent_lookups.py is missing here"
    fi
    echo "   Findings menu: AI-Agents; Engagements menu: Active Engagements only; dashboard: Machines, no weekly activity; browser tab: VulnAgent; footer: only the logo; engagements: date of the last scan; Findings Groups: report for each group"
}

# DefectDojo reads extra_settings/ only when it starts. Is the running one older than the files?
settings_changed() {
    local f
    [ -n "$(docker compose ps -q uwsgi 2>/dev/null)" ] || return 1
    for f in extra_settings/*.py; do
        [ -f "$f" ] || continue
        docker compose exec -T uwsgi cat "/app/dojo/settings/${f##*/}" 2>/dev/null </dev/null | cmp -s - "$f" || return 0
    done
    return 1
}

# ---------------------------------------------------------------- 1. Docker
if ! docker compose version >/dev/null 2>&1; then
    if [ "$INSTALL_DOCKER" -eq 1 ]; then
        say "installing Docker"
        command -v apt-get >/dev/null || die "--install-docker works only with apt (Debian, Ubuntu). Install Docker Engine and the Compose plugin, then run this again."
        . /etc/os-release
        pkgs="docker.io docker-compose-v2"
        [ "${ID:-}" = debian ] && pkgs="docker.io docker-compose"
        apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q $pkgs openssl curl
        systemctl enable --now docker
        docker compose version >/dev/null 2>&1 || die "Docker is installed, but 'docker compose' doesn't work. Install the Compose v2 plugin."
    else
        die "Docker with the Compose plugin is needed ('docker compose version' failed). Run with --install-docker on Debian/Ubuntu, or see README.md."
    fi
fi
command -v openssl >/dev/null || die "openssl is needed"

if [ -n "$ORGS" ]; then
    tok=$(agent_token) || true
    [ -n "$tok" ] || die "could not set up the organizations: is DefectDojo running (docker compose ps)?"
    printf 'The agents can upload into:\n  Linux servers\n  Windows servers\n  Windows endpoints\n'
    printf '%s' "$ORGS" | sed 's/^/  /'
    exit 0
fi

if [ "$TOKEN_ONLY" -eq 1 ]; then
    tok=$(agent_token) || true
    [ -n "$tok" ] || die "could not read the token: is DefectDojo running (docker compose ps)?"
    echo "$tok"; exit 0
fi

# ---------------------------------------------------------------- 2. .env
[ -f .env ] || [ "$BRANDING_ONLY" -eq 0 ] || die "no .env yet: run ./setup.sh --host <name> first"
mkdir -p certs ca extra_settings backups branding
chmod 700 ca backups
if [ ! -f .env ]; then
    say "writing .env with new random secrets"
    [ -n "$HOST" ] || HOST=$(hostname -f 2>/dev/null || hostname)
    ips=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -v '^$' | grep -v ':' || true)
    names="$HOST"; for ip in $ips localhost 127.0.0.1; do case ",$names," in *",$ip,"*) ;; *) names="$names,$ip" ;; esac; done
    if [ "$HTTP" -eq 1 ]; then
        https=false; cookies=False; site="http://$HOST:8080"; origins="[]"
    else
        https=true; cookies=True; site="https://$HOST:8443"
        origins=$(printf '%s\n' ${names//,/ } | sed 's|.*|https://&:8443|' | paste -sd, -)
    fi
    adminpw=$(rand 24)
    until printf '%s' "$adminpw" | grep -q '[A-Z]' && printf '%s' "$adminpw" | grep -q '[a-z]' && printf '%s' "$adminpw" | grep -q '[0-9]'; do adminpw=$(rand 24); done
    umask 077
    cat > .env <<EOF
# DefectDojo for VulnAgent. Written by setup.sh on $(date -u +%Y-%m-%d). Keep this file secret
# and back it up: without DD_CREDENTIAL_AES_256_KEY a database backup can't be fully restored.

# version: run ./backup.sh, change it, then run ./setup.sh
DD_VERSION=$DD_VERSION_DEFAULT
DD_IMAGE_REGISTRY=docker.io

# how the server is reached
DD_HOSTNAME=$HOST
DD_HTTPS=$https
DD_SECURE_COOKIES=$cookies
DD_SITE_URL=$site
DD_ALLOWED_HOSTS=$names
DD_CSRF_TRUSTED_ORIGINS=$origins
DD_BIND_ADDRESS=0.0.0.0
DD_PORT=8080
DD_TLS_PORT=8443

# admin user, created on the first start only (change the password in DefectDojo afterwards)
DD_ADMIN_USER=admin
DD_ADMIN_MAIL=admin@defectdojo.local
DD_ADMIN_PASSWORD=$adminpw

# look: hide the sidebar links "Support" and "Upgrade to Pro", DefectDojo's Pro banner and
# "Book a Pro demo" link, and its GitHub star prompt. Your logo: see branding/README.md.
BRANDING_HIDE_SUPPORT=true
# the VulnAgent logo where branding/ has no logo of yours; false = DefectDojo's own
BRANDING_VULNAGENT=true
DD_OS_MESSAGE_ENABLED=False
DD_GITHUB_STAR_PROMPT_ENABLED=False

# the daily job that adds CVE data to the findings (enrich/README.md)
CVE_DATA=true

# secrets
DD_DATABASE_PASSWORD=$(rand 32)
DD_SECRET_KEY=$(rand 50)
DD_CREDENTIAL_AES_256_KEY=$(rand 32)
EOF
    umask 022
    chmod 600 .env
    : > "$UNCHECK_MARK"
else
    say "keeping the existing .env"
    [ -z "$HOST" ] || echo "   (--host is used only when .env is created; edit DD_HOSTNAME, DD_SITE_URL, DD_ALLOWED_HOSTS and DD_CSRF_TRUSTED_ORIGINS in .env to change it)"
fi
if [ "$NO_CVE_DATA" -eq 1 ]; then
    if grep -q '^CVE_DATA=' .env; then sed -i 's/^CVE_DATA=.*/CVE_DATA=false/' .env; else printf '\nCVE_DATA=false\n' >> .env; fi
fi
set -a; . ./.env; set +a

if [ "$BRANDING_ONLY" -eq 1 ]; then
    say "logo and menu (branding/)"
    apply_branding
    [ "$BRANDING_SKIPPED" -eq 0 ] || exit 1
    if [ -n "$(docker compose ps -q nginx)" ]; then
        docker compose up -d --force-recreate --no-deps nginx
        echo "applied: reload DefectDojo in the browser with Ctrl+F5"
    else
        echo "DefectDojo isn't running: start it with ./setup.sh"
    fi
    exit 0
fi

[ "$UNCHECK" -eq 0 ] || : > "$UNCHECK_MARK"

# ---------------------------------------------------------------- 3. certificate
if [ "$DD_HTTPS" = true ]; then
    if [ ! -f certs/nginx.crt ] || [ "$RENEW" -eq 1 ]; then
        if [ -f certs/nginx.crt ] && [ ! -f ca/ca.key ]; then
            die "certs/nginx.crt was not made by setup.sh (no ca/ca.key): replace certs/nginx.crt and certs/nginx.key yourself"
        fi
        if [ ! -f ca/ca.key ]; then
            say "creating a local certificate authority (ca/defectdojo-ca.crt, valid 10 years)"
            openssl req -x509 -new -nodes -newkey rsa:3072 -sha256 -days 3650 \
                -keyout ca/ca.key -out ca/defectdojo-ca.crt \
                -subj "/CN=DefectDojo local CA ($DD_HOSTNAME)" \
                -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
                -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
            chmod 600 ca/ca.key
        fi
        say "issuing the server certificate for $DD_ALLOWED_HOSTS (valid 825 days)"
        san=""
        for n in ${DD_ALLOWED_HOSTS//,/ }; do
            [ "$n" = "*" ] && continue
            if [[ "$n" =~ ^[0-9.]+$ ]]; then san="$san,IP:$n"; else san="$san,DNS:$n"; fi
        done
        tmp=$(mktemp -d)
        openssl req -new -nodes -newkey rsa:2048 -keyout "$tmp/server.key" -out "$tmp/server.csr" -subj "/CN=$DD_HOSTNAME" 2>/dev/null
        printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "${san#,}" > "$tmp/ext"
        openssl x509 -req -in "$tmp/server.csr" -CA ca/defectdojo-ca.crt -CAkey ca/ca.key -CAcreateserial -CAserial ca/ca.srl \
            -days 825 -sha256 -extfile "$tmp/ext" -out "$tmp/server.crt" 2>/dev/null
        cat "$tmp/server.crt" ca/defectdojo-ca.crt > certs/nginx.crt
        install -m 640 "$tmp/server.key" certs/nginx.key
        rm -rf "$tmp"
        [ "$RENEW" -eq 1 ] && docker compose restart nginx >/dev/null 2>&1 || true
    fi
    # the nginx container runs as uid 1001 (group 0): it must be able to read the key, and to save a
    # certificate from the page Server Certificate in certs/ (see nginx/start.sh)
    chown "$NGINX_UID:0" certs certs/nginx.key certs/nginx.crt
    chmod 755 nginx; chmod 644 nginx/start.sh
    chmod 640 certs/nginx.key; chmod 644 certs/nginx.crt
    openssl x509 -in certs/nginx.crt -noout -checkend 2592000 >/dev/null || echo "WARNING: certs/nginx.crt expires within 30 days: run ./setup.sh --renew-cert, or replace it"
    # ca/ is closed to everyone but root because of ca.key. The certificate itself is public:
    # a copy outside ca/ can be fetched with scp by an ordinary user.
    if own_ca; then install -m 644 ca/defectdojo-ca.crt defectdojo-ca.crt
    elif cmp -s ca/defectdojo-ca.crt defectdojo-ca.crt; then rm -f defectdojo-ca.crt; fi   # certificate replaced
fi
if [ "$RENEW" -eq 1 ]; then
    [ "$DD_HTTPS" = true ] && echo "certificate renewed" || echo "HTTPS is off (DD_HTTPS=false in .env): no certificate to renew"
    exit 0
fi

# ---------------------------------------------------------------- 4. start
if [ "$PULL" -eq 1 ]; then
    say "downloading DefectDojo $DD_VERSION (about 1.5 GB the first time)"
    docker compose pull -q
fi
say "logo and menu (branding/)"
apply_branding
apply_menu
[ -d /var/lib/enrich-dojo ] || install -d -m 755 /var/lib/enrich-dojo   # mounted into DefectDojo; install-enrich.sh gives it to the CVE data job
say "starting"
restart=0; if settings_changed; then restart=1; fi
docker compose up -d
if [ "$restart" -eq 1 ]; then docker compose restart uwsgi celeryworker celerybeat; fi
if [ "$BRANDING_CHANGED" -eq 1 ]; then docker compose up -d --force-recreate --no-deps nginx >/dev/null; fi

say "waiting for the database setup (the first start takes 3 to 5 minutes)"
for i in $(seq 1 180); do
    cid=$(docker compose ps -aq initializer)
    st=$( [ -n "$cid" ] && docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$cid" || echo "none 0")
    case "$st" in
        "exited 0") break ;;
        exited*) docker compose logs --tail 40 initializer; die "the initializer failed (above). Fix it, then run ./setup.sh again." ;;
    esac
    sleep 5
done
[ "${st:-}" = "exited 0" ] || die "the initializer did not finish within 15 minutes: docker compose logs initializer"

if [ "$DD_HTTPS" = true ]; then url="https://127.0.0.1:$DD_TLS_PORT/login"; else url="http://127.0.0.1:$DD_PORT/login"; fi
if command -v curl >/dev/null; then
    for i in $(seq 1 60); do
        code=$(curl -sk -o /dev/null -w '%{http_code}' "$url" || true)
        case "$code" in 200|302) break ;; esac
        # still 502 after a minute: nginx may have an old address of uwsgi, which it reads only at start
        if [ "$i" -eq 12 ] && [ "$code" = 502 ]; then docker compose restart nginx || true; fi
        sleep 5
    done
    case "${code:-}" in 200|302) echo "DefectDojo answers ($url: HTTP $code)" ;; *) echo "WARNING: $url answered '${code:-nothing}' after 5 minutes: docker compose logs uwsgi nginx" ;; esac
fi

if [ -f "$UNCHECK_MARK" ]; then
    say "unchecking options in System Settings"
    done_=$(uncheck_settings) || true
    if [ -n "$done_" ]; then echo "   $done_"; rm -f "$UNCHECK_MARK"
    else echo "WARNING: could not uncheck the options in System Settings: run ./setup.sh again"; fi
fi

renamed=$(restore_name) || true
[ -n "$renamed" ] || echo "WARNING: could not look for the name Veltrix in DefectDojo's settings: run ./setup.sh again"
[ "${renamed:-nothing to change}" = "nothing to change" ] || echo "   $renamed"

# ---------------------------------------------------------------- 5. agent API user
tok=""
if [ "$AGENT_USER" -eq 1 ]; then
    tok=$(agent_token) || true
    [ -n "$tok" ] || echo "WARNING: could not create the vulnagent API user: run ./setup.sh --agent-token to try again"
fi

# ---------------------------------------------------------------- 6. CVE data
CVE_STATUS="off (CVE_DATA=false in .env)"
if [ "${CVE_DATA:-true}" = true ]; then
    say "daily job that adds CVE data to the findings"
    install_cve_data || echo "WARNING: CVE data job $CVE_STATUS. DefectDojo itself works without it; fix it and run ./setup.sh again."
elif [ -f /etc/systemd/system/enrich-dojo.timer ]; then
    sh enrich/install-enrich.sh --uninstall || true
fi

# ---------------------------------------------------------------- 7. summary
pub=$(printf '%s' "$DD_SITE_URL" | sed 's|/*$||')
cat <<EOF

==========================================================================
DefectDojo $DD_VERSION is running: $pub
  Admin:     $DD_ADMIN_USER / $DD_ADMIN_PASSWORD   (also in .env; change it after the first login)
EOF
[ -n "$tok" ] && echo "  Agent key: $tok   (user vulnagent; print it again with ./setup.sh --agent-token)"
[ ! -f defectdojo-ca.crt ] || echo "  CA:        $(pwd)/defectdojo-ca.crt   (copy it to the agents, see README.md)"
echo "  CVE data:  $CVE_STATUS"
cat <<EOF

Firewall: the agents and browsers need TCP $( [ "$DD_HTTPS" = true ] && echo "$DD_TLS_PORT (and $DD_PORT, which redirects)" || echo "$DD_PORT" ).
Backups:  ./backup.sh   (add it to cron, see README.md)
==========================================================================
EOF
