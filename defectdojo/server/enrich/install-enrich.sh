#!/bin/sh
# Install the CVE data job for DefectDojo with a daily systemd timer. ../setup.sh runs this by
# itself. Run it by hand only for a DefectDojo that was not set up with setup.sh, on that
# server, not on scanned machines.
#   sudo sh install-enrich.sh --url https://dojo.example.local:8443 --ca my-ca.crt
#   sudo sh install-enrich.sh --no-ca         (the certificate comes from a public CA)
#   sudo sh install-enrich.sh                 (keeps an existing config)
#   sudo sh install-enrich.sh --uninstall
# The API token goes into /etc/enrich-dojo/enrich.json, or in the environment as DD_API_TOKEN.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=/usr/local/sbin/enrich-dojo
CONF_DIR=/etc/enrich-dojo
CONF=$CONF_DIR/enrich.json
JOB_USER=enrich-dojo
STATE=/var/lib/enrich-dojo
DOJO_UID=1001             # the user that DefectDojo's containers run as
UNIT_DIR=/etc/systemd/system

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo sh $0)" >&2; exit 1; }

URL=""; CA=""; NO_CA=""; QUIET=0
while [ $# -gt 0 ]; do
    case "$1" in
        --url) URL=${2:?--url needs a value}; shift 2 ;;
        --ca) CA=${2:?--ca needs a file}; shift 2 ;;
        --no-ca) NO_CA=1; shift ;;
        --quiet) QUIET=1; shift ;;
        --uninstall)
            systemctl disable --now enrich-dojo.timer enrich-dojo.path 2>/dev/null || true
            rm -f "$BIN" "$UNIT_DIR/enrich-dojo.service" "$UNIT_DIR/enrich-dojo.timer" "$UNIT_DIR/enrich-dojo.path"
            # not the folder itself: DefectDojo's container has it mounted. Without the files its page says that the job is off
            rm -f "$STATE/request" "$STATE/state.json"
            systemctl daemon-reload
            echo "CVE data job removed ($CONF kept; tags and fields in DefectDojo stay)."
            exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }
command -v systemctl >/dev/null 2>&1 || { echo "systemd is required for the daily timer" >&2; exit 1; }
[ -z "$CA" ] || [ -f "$CA" ] || { echo "no such file: $CA" >&2; exit 1; }

install -m 0755 "$HERE/enrich-dojo.py" "$BIN"
id "$JOB_USER" >/dev/null 2>&1 || \
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$JOB_USER"
install -d -m 0750 -o root -g "$JOB_USER" "$CONF_DIR"
install -d -m 0700 -o "$JOB_USER" -g "$JOB_USER" /var/cache/enrich-dojo
# the page CVE Data in DefectDojo writes the file request here, and nothing else (see enrich-dojo.path)
install -d -m 0755 -o "$JOB_USER" -g "$JOB_USER" "$STATE"
[ -f "$STATE/request" ] && [ ! -L "$STATE/request" ] || { rm -f "$STATE/request"; install -m 0644 -o "$DOJO_UID" -g "$DOJO_UID" /dev/null "$STATE/request"; }
# only if it is wrong: any chown counts as a change and would start the job. -h: never through a link
[ "$(stat -c %u "$STATE/request")" = "$DOJO_UID" ] || chown -h "$DOJO_UID" "$STATE/request"
if [ ! -f "$CONF" ]; then
    install -m 0640 -o root -g "$JOB_USER" "$HERE/enrich.example.json" "$CONF"
    echo "created $CONF"
fi
install -m 0644 "$HERE/enrich-dojo.service" "$HERE/enrich-dojo.timer" "$HERE/enrich-dojo.path" "$UNIT_DIR/"
if [ -n "$CA" ]; then
    install -m 0644 "$CA" "$CONF_DIR/ca.crt"
fi
if [ -n "$URL" ] || [ -n "$CA" ] || [ -n "$NO_CA" ] || [ -n "${DD_API_TOKEN:-}" ]; then
    DD_URL="$URL" DD_CA="$CA" DD_NO_CA="$NO_CA" python3 - "$CONF" <<'PY'
import json, os, sys
p = sys.argv[1]
with open(p) as f:
    c = json.load(f)
if os.environ.get("DD_URL"):
    c["url"] = os.environ["DD_URL"]
if os.environ.get("DD_CA"):
    c["ca_file"] = "ca.crt"
elif os.environ.get("DD_NO_CA"):
    c["ca_file"] = ""
if os.environ.get("DD_API_TOKEN"):
    c["api_token"] = os.environ["DD_API_TOKEN"]
with open(p, "w") as f:
    json.dump(c, f, indent=2)
PY
fi
systemctl daemon-reload
systemctl enable --now enrich-dojo.timer enrich-dojo.path
[ "$QUIET" -eq 0 ] || { echo "CVE data job installed ($CONF)"; exit 0; }

cat <<EOT

Next:
  1. sudo nano $CONF                  (url and token, if not given above)
  2. sudo -u $JOB_USER $BIN --dry-run    (shows what would change)
  3. sudo systemctl start enrich-dojo && journalctl -u enrich-dojo -n 40    (first run now)
EOT
