#!/bin/sh
# Get the newest vulnerability tests before a scan. openvas-dojo.service runs this. The programs
# themselves are updated only by setup.sh.
set -eu
cd /opt/openvas
FEED="vulnerability-tests notus-data data-objects report-formats"
old=$(docker compose images -q $FEED 2>/dev/null | sort -u)
docker compose pull -q $FEED
# a scan that starts while the tests are being copied would miss some: wait until they are there
docker compose up -d --wait --wait-timeout 1800 $FEED
# drop the versions that were replaced: each is a few GB
new=$(docker compose images -q $FEED | sort -u)
for i in $old; do
    case "$new" in *"$i"*) ;; *) docker image rm "$i" >/dev/null 2>&1 || true ;; esac
done
