#!/bin/sh
# Install the exploit-data job for DefectDojo with a daily systemd timer.
# Run it on the DefectDojo server only, not on scanned machines.
#   sudo sh defectdojo/install-enrich.sh --url https://dojo.example.local:8443 --ca /opt/defectdojo/ca/defectdojo-ca.crt
#   sudo sh defectdojo/install-enrich.sh                 (keeps an existing config)
#   sudo sh defectdojo/install-enrich.sh --uninstall
# The API token goes into /etc/enrich-dojo/enrich.json, or in the environment as DD_API_TOKEN.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=/usr/local/sbin/enrich-dojo
CONF_DIR=/etc/enrich-dojo
CONF=$CONF_DIR/enrich.json
JOB_USER=enrich-dojo
UNIT_DIR=/etc/systemd/system

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo sh $0)" >&2; exit 1; }

URL=""; CA=""
while [ $# -gt 0 ]; do
    case "$1" in
        --url) URL=${2:?--url needs a value}; shift 2 ;;
        --ca) CA=${2:?--ca needs a file}; shift 2 ;;
        --uninstall)
            systemctl disable --now enrich-dojo.timer 2>/dev/null || true
            rm -f "$BIN" "$UNIT_DIR/enrich-dojo.service" "$UNIT_DIR/enrich-dojo.timer"
            systemctl daemon-reload
            echo "Exploit-data job removed ($CONF kept; tags and fields in DefectDojo stay)."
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
if [ ! -f "$CONF" ]; then
    install -m 0640 -o root -g "$JOB_USER" "$HERE/enrich.example.json" "$CONF"
    echo "created $CONF"
fi
install -m 0644 "$HERE/enrich-dojo.service" "$HERE/enrich-dojo.timer" "$UNIT_DIR/"
if [ -n "$CA" ]; then
    install -m 0644 "$CA" "$CONF_DIR/ca.crt"
fi
if [ -n "$URL" ] || [ -n "$CA" ] || [ -n "${DD_API_TOKEN:-}" ]; then
    DD_URL="$URL" DD_CA="$CA" python3 - "$CONF" <<'PY'
import json, os, sys
p = sys.argv[1]
with open(p) as f:
    c = json.load(f)
if os.environ.get("DD_URL"):
    c["url"] = os.environ["DD_URL"]
if os.environ.get("DD_CA"):
    c["ca_file"] = "ca.crt"
if os.environ.get("DD_API_TOKEN"):
    c["api_token"] = os.environ["DD_API_TOKEN"]
with open(p, "w") as f:
    json.dump(c, f, indent=2)
PY
fi
systemctl daemon-reload
systemctl enable --now enrich-dojo.timer

cat <<EOT

Next:
  1. sudo nano $CONF                  (url and token, if not given above)
  2. sudo -u $JOB_USER $BIN --dry-run    (shows what would change)
  3. sudo systemctl start enrich-dojo && journalctl -u enrich-dojo -n 40    (first run now)
EOT
