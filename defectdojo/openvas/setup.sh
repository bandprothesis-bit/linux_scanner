#!/usr/bin/env bash
# OpenVAS (Greenbone Community Edition) for devices without an agent, with results that go to
# DefectDojo by themselves. For a VM of its own; see README.md. Safe to run again: it then updates
# OpenVAS and keeps the settings and networks.
#
#   sudo DD_API_TOKEN=<agent key> ./setup.sh --install-docker --url https://dojo.example.local:8443 --ca defectdojo-ca.crt
#
# It scans nothing: add the networks that you may scan with "openvas-dojo add" afterwards.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: sudo ./setup.sh [options]

  --url URL          DefectDojo, for example https://dojo.example.local:8443
  --ca FILE          its CA certificate (defectdojo-ca.crt from the DefectDojo server)
  --no-ca            its certificate comes from a public CA
  --schedule WHEN    when to scan every week, as a systemd calendar time in this server's time
                     zone (default: "Sat 20:00")
  --install-docker   install Docker and the Compose plugin with apt (Debian 13, Ubuntu)
  --no-pull          don't download newer images
  --shared           allow it on the DefectDojo server itself (see README.md for what that needs)
  --uninstall        stop and remove OpenVAS and its data. Keeps /etc/openvas-dojo and what is in DefectDojo
  -h, --help         this help

The API key comes from the environment (DD_API_TOKEN), or is asked for.
USAGE
}

URL=""; CA=""; NO_CA=0; SCHEDULE=""; INSTALL_DOCKER=0; PULL=1; SHARED=0; UNINSTALL=0
while [ $# -gt 0 ]; do
    case "$1" in
        --url) URL=${2:?--url needs a value}; shift 2 ;;
        --ca) CA=${2:?--ca needs a file}; shift 2 ;;
        --no-ca) NO_CA=1; shift ;;
        --schedule) SCHEDULE=${2:?--schedule needs a value}; shift 2 ;;
        --install-docker) INSTALL_DOCKER=1; shift ;;
        --no-pull) PULL=0; shift ;;
        --shared) SHARED=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "Run it as root: sudo $0" >&2; exit 1; }
say() { printf '\n== %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
CONF=/etc/openvas-dojo/config.json

if [ "$UNINSTALL" -eq 1 ]; then
    systemctl disable --now openvas-dojo.timer 2>/dev/null || true
    systemctl stop openvas-dojo.service 2>/dev/null || true
    [ ! -f /opt/openvas/docker-compose.yml ] || docker compose -f /opt/openvas/docker-compose.yml down -v --rmi all
    rm -f /usr/local/sbin/openvas-dojo /etc/systemd/system/openvas-dojo.service /etc/systemd/system/openvas-dojo.timer
    rm -f /etc/systemd/system/openvas-dojo.timer.d/schedule.conf
    systemctl daemon-reload
    echo "OpenVAS removed. Kept: /etc/openvas-dojo (key, networks), /var/lib/openvas-dojo (last results) and /opt/openvas."
    exit 0
fi

# ---------------------------------------------------------------- 1. checks, before anything changes
command -v python3 >/dev/null || die "python3 is needed"
[ -d /run/systemd/system ] || die "systemd is needed for the weekly scan"
# even for an IPv4 network OpenVAS needs IPv6 sockets to find out which addresses answer. It needs no
# IPv6 address, so net.ipv6.conf.all.disable_ipv6=1 is fine, but ipv6.disable=1 isn't.
python3 -I -c 'import socket; socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)' 2>/dev/null \
    || die "this server's kernel runs without IPv6, and OpenVAS then finds no devices. Remove ipv6.disable=1 from its boot options (/etc/default/grub, then update-grub and a restart)"
if [ -n "$CA" ]; then openssl x509 -in "$CA" -noout 2>/dev/null || die "not a certificate: $CA"; fi
if [ -n "$SCHEDULE" ]; then
    systemd-analyze calendar "$SCHEDULE" >/dev/null 2>&1 || die "--schedule: systemd doesn't understand '$SCHEDULE' (examples: \"Sat 20:00\", \"*-*-1 22:00\")"
fi
[ -n "$URL" ] || [ -f "$CONF" ] || die "--url is needed the first time"
case "$URL" in
    ""|https://*) ;;
    http://*) echo "WARNING: the API key and the results will cross the network in clear text (http://)" ;;
    *) die "--url must start with https://" ;;
esac

mem=$(awk '/^MemTotal/ {print int($2 / 1024)}' /proc/meminfo)
need=5500
if docker ps --format '{{.Image}}' 2>/dev/null | grep -q defectdojo-django; then
    [ "$SHARED" -eq 1 ] || die "DefectDojo runs on this server. OpenVAS belongs on a VM of its own (README.md says why). To put it here anyway: --shared"
    need=11500
fi
[ "$mem" -ge "$need" ] || die "this server has $mem MB of memory, and at least $need MB are needed"
if [ ! -f /opt/openvas/docker-compose.yml ]; then
    root=$(docker info -f '{{.DockerRootDir}}' 2>/dev/null || true)
    [ -d "${root:-}" ] || root=/var
    free=$(df -Pm "$root" | awk 'NR == 2 {print $4}')
    [ "$free" -ge 20000 ] || die "$root has $free MB free, and 20000 MB are needed (README.md: how to enlarge it on Ubuntu)"
fi

if ! docker compose version >/dev/null 2>&1; then
    [ "$INSTALL_DOCKER" -eq 1 ] || die "Docker with the Compose plugin is needed. Run with --install-docker on Debian 13 or Ubuntu, or see https://docs.docker.com/engine/install/"
    say "installing Docker"
    command -v apt-get >/dev/null || die "--install-docker works only with apt (Debian, Ubuntu)"
    . /etc/os-release
    pkgs="docker.io docker-compose-v2"
    [ "${ID:-}" != debian ] || pkgs="docker.io docker-compose"
    apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q $pkgs
    systemctl enable --now docker
    docker compose version >/dev/null 2>&1 || die "Docker is installed, but 'docker compose' doesn't work. Install the Compose v2 plugin."
fi

# ---------------------------------------------------------------- 2. files and settings
say "settings in /etc/openvas-dojo"
if [ ! -f "$CONF" ] && [ -z "${DD_API_TOKEN:-}" ]; then
    [ -t 0 ] || die "set DD_API_TOKEN to the agents' API key (on the DefectDojo server: sudo ./setup.sh --agent-token)"
    read -rsp "API key of DefectDojo (on its server: sudo ./setup.sh --agent-token): " DD_API_TOKEN; echo
    [ -n "$DD_API_TOKEN" ] || die "no key given"
fi
install -d -m 0700 /etc/openvas-dojo /var/lib/openvas-dojo
[ -z "$CA" ] || install -m 0644 "$CA" /etc/openvas-dojo/defectdojo-ca.crt
install -d -m 0755 /opt/openvas
# the socket in here controls the scanner: only root gets to it from the host
install -d -m 0700 /opt/openvas/run
install -d -m 0777 /opt/openvas/run/gvmd
if [ "$HERE" != /opt/openvas ]; then
    install -m 0644 "$HERE/docker-compose.yml" /opt/openvas/
    install -m 0755 "$HERE/update-feed.sh" /opt/openvas/
fi
install -m 0755 "$HERE/openvas-dojo.py" /usr/local/sbin/openvas-dojo
[ -f /etc/openvas-dojo/networks.json ] || (umask 077; echo "[]" > /etc/openvas-dojo/networks.json)
DD_URL="$URL" DD_CA="$CA" DD_NO_CA="$NO_CA" DD_API_TOKEN="${DD_API_TOKEN:-}" python3 -I - "$CONF" <<'PY'
import json, os, secrets, sys
path = sys.argv[1]
c = {}
if os.path.exists(path):
    with open(path, encoding="utf-8") as f:
        c = json.load(f)
dd, ov, env = c.setdefault("defectdojo", {}), c.setdefault("openvas", {}), os.environ
if env["DD_URL"]:
    dd["url"] = env["DD_URL"].rstrip("/")
if env["DD_API_TOKEN"]:
    dd["api_token"] = env["DD_API_TOKEN"].strip()
if env["DD_CA"]:
    dd["ca_file"] = "defectdojo-ca.crt"
elif env["DD_NO_CA"] == "1":
    dd["ca_file"] = ""
ov.setdefault("password", secrets.token_hex(24))
fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
os.replace(path + ".tmp", path)
PY

# ---------------------------------------------------------------- 3. OpenVAS
cd /opt/openvas
if [ "$PULL" -eq 1 ]; then
    say "downloading OpenVAS and its tests"
    docker compose pull -q
fi
say "starting"
docker compose up -d
# the image creates the user admin with the password admin
pw=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["openvas"]["password"])' "$CONF")
ok=0
for _ in $(seq 1 60); do
    if docker compose exec -T -u gvmd gvmd gvmd --user=admin --new-password="$pw" >/dev/null 2>&1 </dev/null; then ok=1; break; fi
    sleep 5
done
[ "$ok" -eq 1 ] || die "OpenVAS didn't start within 5 minutes: cd /opt/openvas && docker compose logs gvmd pg-gvm"

# ---------------------------------------------------------------- 4. weekly scan
install -m 0644 "$HERE/openvas-dojo.service" "$HERE/openvas-dojo.timer" /etc/systemd/system/
if [ -n "$SCHEDULE" ]; then
    install -d -m 0755 /etc/systemd/system/openvas-dojo.timer.d
    printf '[Timer]\nOnCalendar=\nOnCalendar=%s\n' "$SCHEDULE" > /etc/systemd/system/openvas-dojo.timer.d/schedule.conf
fi
systemctl daemon-reload
systemctl enable openvas-dojo.timer
systemctl restart openvas-dojo.timer

cat <<EOT

==========================================================================
OpenVAS is installed. It has scanned nothing, and it won't until you enter a network.
The first time it needs a while to load its tests. See if it is ready:

  sudo openvas-dojo check

Then enter a network that you have written permission to scan:

  sudo openvas-dojo add --help

Next weekly scan: $(systemctl list-timers openvas-dojo.timer --no-pager --no-legend | awk '{print $1, $2, $3, $4}')
==========================================================================
EOT
