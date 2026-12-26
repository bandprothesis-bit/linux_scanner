# AiSOC as the asset inventory portal

This add-on shows every scanned Windows and Linux machine, with its open findings, in the web console of [AiSOC](https://github.com/beenuar/AiSOC).

```
Windows and Linux agents  ->  DefectDojo  ->  dojo-aisoc (every 4 hours)  ->  AiSOC
```

DefectDojo stays the system of record. The agents don't change, and no AiSOC key is ever stored on a scanned machine. If you stop using AiSOC, nothing else is affected.

AiSOC 24.5.0 has no page for assets, and its asset API answers with an error. The patches in [`patches/`](patches/) add:

- an **Assets** page: all machines, with search by name, OS or CVE, and filters for exploited findings, critical findings and machines not scanned for 7 days,
- a page per machine with its open and closed findings, the fix, CVEs, EPSS score and priority,
- an upload API, and an API key scope (`assets:sync`) that can do nothing except upload assets,
- the fixes for the asset API, and for its start script: it failed with IPv6 turned off, and published a moved database port on every network interface.

## What you need

- A Linux server with 8 GB of memory and a 60 GB disk for AiSOC alone. The installation itself takes about 21 GB, and `setup.sh` asks for 30 GB free before it starts. Use a VM of its own: AiSOC can start on a server where another program holds one of its ports (Redis, PostgreSQL), but the next `make up` then fails.
  Ubuntu Server often gives the system only half of the disk. If `sudo vgs` shows free space, use it: `sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv`.
- IPv6 not disabled in the kernel (`ipv6.disable=1`). Turning it off with `sysctl` is fine.
- Docker with Compose v2, `git`, `make` and Python 3.9 or later.
- HTTPS access from that server to your DefectDojo (TCP 8443).

## 1. Install AiSOC

```bash
sudo ./aisoc/setup.sh
```

This downloads the pinned AiSOC release to `/opt/aisoc`, checks its commit, applies the patches, builds the two changed images (`api` and `web`) and starts AiSOC. At the end AiSOC prints the administrator's password once. Save it. The account is `admin@aisoc.internal`.

If the script stops, for example because the disk is full, fix the cause and run it again. If you lost the password, set a new one:

```bash
cd /opt/aisoc && sudo make bootstrap ARGS=--reset-password
```

The console listens on `http://localhost:3000` on the server only. To open it to your colleagues, put a reverse proxy with HTTPS in front of it. Don't set `AISOC_BIND_ADDR` to a public address: that also exposes the databases.

## 2. Create the two keys

**AiSOC**, an upload-only key:

```bash
sudo ./aisoc/setup.sh --new-key
```

It asks for the AiSOC administrator's email and password, not a DefectDojo login.

**DefectDojo**, a user for reading:

1. Create a normal user, for example `aisoc-sync`. Leave *Staff* and *Superuser* off.
2. Add it to *Authorized users* on every organization you want in AiSOC.
3. Create its API v2 key.

The open-source DefectDojo has no read-only role, so this user could also edit findings. The sync only reads. An organization this user isn't authorized on is missing from AiSOC, without an error.

## 3. Install the sync

```bash
sudo sh aisoc/install-sync.sh
```

If your DefectDojo uses its own CA, copy `/opt/defectdojo/ca/defectdojo-ca.crt` from the DefectDojo server to `/etc/vulnagent/defectdojo-ca.crt`. Then edit `/etc/vulnagent/aisoc.json`:

| Setting | Value |
|---|---|
| `defectdojo_url` | `https://<defectdojo-host>:8443` |
| `defectdojo_token` | the API key of `aisoc-sync` |
| `defectdojo_ca_file` | `/etc/vulnagent/defectdojo-ca.crt` |
| `aisoc_api_key` | the key from `setup.sh --new-key` |
| `minimum_severity` | `Low` by default. `Info` also sends the certificate inventory |

Plain HTTP to another machine is refused, because it would expose the key. For a DefectDojo without HTTPS on a closed network, set `"allow_http": true`.

```bash
sudo dojo-aisoc --dry-run
sudo systemctl start dojo-aisoc.service dojo-aisoc.timer
journalctl -u dojo-aisoc
```

The dry run lists the machines and sends nothing.

## How it behaves

- A finding that is fixed, or no longer active in DefectDojo, is closed in AiSOC at the next sync.
- A machine that can't be read completely is skipped, so a failed read never closes findings.
- An owner or criticality that someone sets in AiSOC is kept.
- "Exploited", EPSS and priority appear when DefectDojo has them.

## Limits

- A machine deleted from DefectDojo stays in AiSOC and moves to "Not scanned for 7 days".
- One update can fix many CVEs. Search finds all of them, but AiSOC's own matching with the CISA KEV list only sees the first CVE of each finding.
- All machines go into one AiSOC tenant. The organization is a tag on the machine, not an access boundary, so don't give one customer a login while several share an AiSOC.

## Upgrade

The patches belong to one AiSOC release, and AiSOC releases often. `setup.sh` refuses any other commit. To move to a newer release:

1. Try it in a separate folder. Clone the new tag and run `git apply --check` with each file in `aisoc/patches/`. A patch that fails has to be adapted first.
2. Set `AISOC_TAG` and `AISOC_COMMIT` in `setup.sh`, and the image names in `patches/0002-local-images.patch`. Raise `PATCH_LEVEL` when only the patches change.
3. In `/opt/aisoc`, remove the old patches with `git apply --reverse`, using the patch files that are installed. Then `git fetch --depth 1 origin tag <new tag>` and `git checkout <new tag>`.
4. Run `sudo ./aisoc/setup.sh --no-start`, then `make upgrade` in `/opt/aisoc`. It makes a backup, updates the database and starts AiSOC.

Check first whether the new release has its own asset page. Then most of this may no longer be needed.

## Licence

AiSOC is AGPL-3.0, so the files in `patches/` are too. If you let customers or colleagues use this modified AiSOC over the network, section 13 of the licence requires that you offer them its source code, including these patches. The sync script is separate and only talks to AiSOC over its API.

AiSOC is a young project (first release in April 2026) with one listed maintainer. Keep DefectDojo as the place where the data lives.

## Tests

```bash
python3 -m unittest discover -s aisoc/tests
```

`0001-asset-inventory.patch` brings its own tests for the API and the console page, which run inside an AiSOC checkout.
