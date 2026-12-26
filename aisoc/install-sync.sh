#!/bin/sh
# Install the DefectDojo -> AiSOC sync with a systemd timer (every 4 hours).
# Run it on the AiSOC server, never on the scanned machines.
#   sudo sh aisoc/install-sync.sh
#   sudo sh aisoc/install-sync.sh --uninstall
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=/usr/local/sbin/dojo-aisoc
CONF=/etc/vulnagent/aisoc.json
UNIT_DIR=/etc/systemd/system

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo sh $0)" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now dojo-aisoc.timer 2>/dev/null || true
    rm -f "$BIN" "$UNIT_DIR/dojo-aisoc.service" "$UNIT_DIR/dojo-aisoc.timer"
    systemctl daemon-reload
    echo "AiSOC sync removed ($CONF kept)."
    exit 0
fi

command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }
command -v systemctl >/dev/null 2>&1 || { echo "systemd is required for the timer" >&2; exit 1; }

install -m 0755 "$HERE/dojo-aisoc.py" "$BIN"
[ -d /etc/vulnagent ] || install -d -m 0750 /etc/vulnagent
if [ ! -f "$CONF" ]; then
    install -m 0600 "$HERE/aisoc.example.json" "$CONF"
    echo "created $CONF"
else
    echo "keeping existing $CONF"
fi
install -m 0644 "$HERE/dojo-aisoc.service" "$HERE/dojo-aisoc.timer" "$UNIT_DIR/"
systemctl daemon-reload
systemctl enable dojo-aisoc.timer

cat <<EOF

Next:
  1. sudo nano $CONF                     (DefectDojo address and key, AiSOC key)
  2. sudo $BIN --dry-run                 (reads DefectDojo, sends nothing)
  3. sudo systemctl start dojo-aisoc.service dojo-aisoc.timer
EOF
