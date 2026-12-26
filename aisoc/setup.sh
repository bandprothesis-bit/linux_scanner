#!/bin/sh
# Build and start AiSOC with the asset inventory patches. Safe to run again.
#   sudo ./setup.sh                 get, patch, build and start AiSOC
#   sudo ./setup.sh --no-start      stop after building the images
#   sudo ./setup.sh --new-key       create the upload-only key for dojo-aisoc
set -eu

AISOC_REPO=https://github.com/beenuar/AiSOC
AISOC_TAG=v24.5.0
AISOC_COMMIT=241cea1230f39bfc72e3505f0bf21f807525c2ff
PATCH_LEVEL=1
# Measured: about 21 GB of images, build cache and language model. The rest is for the build and your data.
DISK_GB=30
DIR=${AISOC_DIR:-/opt/aisoc}
API=${AISOC_API:-http://127.0.0.1:8000}

HERE=$(cd "$(dirname "$0")" && pwd)
VERSION=${AISOC_TAG#v}
IMAGE_TAG=$VERSION-assets$PATCH_LEVEL

die() { echo "$*" >&2; exit 1; }

FULL="Free up space or enlarge the disk, then run this script again. It continues where it stopped.
  what Docker uses:           docker system df
  room in the volume group:   vgs   (Ubuntu Server often leaves half of the disk unused)"

check_disk() {
    # Images that are already here need no room again.
    have=0 missing=0
    for i in $(docker compose config --images | sort -u); do
        size=$(docker image inspect -f '{{.Size}}' "$i" 2>/dev/null) || { missing=1; continue; }
        have=$((have + size / 1000000))
    done
    need=$((DISK_GB - have / 1000))
    [ "$missing" = 1 ] && [ "$need" -ge 5 ] || need=5
    # Newer Docker versions keep the images in containerd's folder.
    for d in "$(docker info -f '{{.DockerRootDir}}')" /var/lib/containerd; do
        [ -d "$d" ] || continue
        free=$(($(df -Pk "$d" | awk 'NR == 2 { print $4 }') / 1000000))
        [ "$free" -ge "$need" ] || die "Not enough disk space: $d has $free GB free, AiSOC needs $need GB.
$FULL
To try anyway: AISOC_SKIP_DISK_CHECK=1"
    done
}

new_key() {
    # The keys go through python and stdin, so neither shows up in the process list.
    python3 - "$API" <<'EOF'
import getpass, json, sys, urllib.error, urllib.request
api = sys.argv[1].rstrip("/") + "/api/v1"
tty = open("/dev/tty", "r+b", buffering=0)
def ask(q):
    tty.write(q.encode()); return tty.readline().decode().strip()
def post(path, body, token=None):
    head = {"Content-Type": "application/json"}
    if token: head["Authorization"] = "Bearer " + token
    try:
        with urllib.request.urlopen(urllib.request.Request(api + path, json.dumps(body).encode(), head), timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit("AiSOC answered HTTP %d: %s" % (e.code, e.read().decode("utf-8", "replace")[:500]))
    except OSError as e:
        sys.exit("cannot reach AiSOC at %s: %s" % (api, e))
tty.write(b"Sign in with the AiSOC administrator: the account 'make up' created, not a DefectDojo user.\n"
          b"Lost the password? Run this in /opt/aisoc: sudo make bootstrap ARGS=--reset-password\n\n")
email = ask("AiSOC admin email [admin@aisoc.internal]: ") or "admin@aisoc.internal"
login = post("/auth/login", {"email": email, "password": getpass.getpass("Password: ")})
if login.get("mfa_required"):
    login = post("/auth/mfa/verify", {"mfa_token": login["mfa_token"], "code": ask("Second factor code: ")})
if not login.get("access_token"):
    sys.exit("No session. If this account must enrol a second factor first, sign in to the console once.")
key = post("/api-keys", {"name": "dojo-aisoc", "scopes": ["assets:sync"]}, login["access_token"])
print("\nUpload-only key, shown once. Put it in /etc/vulnagent/aisoc.json as aisoc_api_key:\n\n  %s\n" % key["key"])
EOF
}

START=1
case "${1:-}" in
    --new-key) new_key; exit 0 ;;
    --no-start) START=0 ;;
    "") ;;
    *) sed -n '2,5p' "$0"; exit 2 ;;
esac

for c in git docker python3 make; do
    command -v "$c" >/dev/null 2>&1 || die "$c is required"
done
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required"

if [ ! -d "$DIR/.git" ]; then
    git clone --quiet --depth 1 --branch "$AISOC_TAG" "$AISOC_REPO" "$DIR"
fi
cd "$DIR"
# A tag can be moved, a commit cannot.
[ "$(git rev-parse HEAD)" = "$AISOC_COMMIT" ] ||
    die "$DIR is not AiSOC $AISOC_TAG ($AISOC_COMMIT). See 'Upgrade' in README.md."

for p in "$HERE"/patches/*.patch; do
    if git apply --reverse --check "$p" 2>/dev/null; then
        echo "already applied: $(basename "$p")"
    else
        git apply --check "$p" || die "$(basename "$p") does not apply to $DIR. Were its files changed by hand?"
        git apply "$p"
        echo "applied: $(basename "$p")"
    fi
done

# 'make' stops reading docker-compose.override.yml once a port had to move, so the
# image names are patched into docker-compose.yml instead.
grep -q "linux-scanner/aisoc-api:$IMAGE_TAG$" docker-compose.yml ||
    die "patches/0002-local-images.patch does not name the images $IMAGE_TAG"

python3 scripts/ensure_env.py
# The other images must be the same release as the patched ones.
if grep -q '^AISOC_VERSION=' .env; then
    sed -i "s/^AISOC_VERSION=.*/AISOC_VERSION=$AISOC_TAG/" .env
else
    echo "AISOC_VERSION=$AISOC_TAG" >> .env
fi

[ -n "${AISOC_SKIP_DISK_CHECK:-}" ] || check_disk
# Pulling first makes a full disk or a blocked registry stop the script here.
docker compose pull --quiet --policy missing || die "Downloading the AiSOC images failed, see above. If it says 'no space left on device':
$FULL"
AISOC_BUILD_VERSION=$VERSION docker compose build api web || die "Building the patched images failed, see above. If it says 'no space left on device':
$FULL"
[ "$START" = 1 ] || { echo "Built. Start it with: cd $DIR && make up"; exit 0; }
make up
# 'make up' also succeeds when it could not create the administrator. This prints the
# password if that is still to do, and changes nothing otherwise.
ports=
[ ! -f docker-compose.ports.yml ] || ports="-f docker-compose.yml -f docker-compose.ports.yml"
# shellcheck disable=SC2086
docker compose $ports run --rm -T --no-deps api python -m app.scripts.bootstrap_admin ||
    die "AiSOC runs, but has no administrator yet. Fix the error above, then: cd $DIR && sudo make bootstrap"
echo
echo "Next: sudo $HERE/setup.sh --new-key"
