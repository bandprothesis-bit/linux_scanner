# Which findings to patch first

A severity says how bad a vulnerability could be. It does not say whether anybody uses it. `enrich-dojo` adds that to every open VulnAgent and Defender finding in DefectDojo, once a day.

It runs **on the DefectDojo server only**. Nothing changes on the scanned Windows and Linux machines.

## What it adds

| Tag | Meaning | Source |
|---|---|---|
| `priority-1` | Patch now: at least one CVE in the finding is being exploited | CISA KEV or Microsoft |
| `priority-2` | Patch soon: EPSS of 10% or more, or a High or Critical finding with public exploit code or Microsoft's rating "exploitation more likely" | EPSS, Exploit-DB, Microsoft |
| `priority-3` | Normal patch cycle | |
| `exploited`, `kev`, `ransomware`, `public-exploit`, `exploit-likely` | Why it got that priority | |

It also fills in DefectDojo's own fields **EPSS score**, **EPSS percentile**, **Known exploited**, **Ransomware used** and **KEV date**, and writes the reasons with the CVE numbers into **Impact**. You can filter and sort on all of these.

- **Windows updates:** a finding such as "KB5134635 is missing" often lists no CVEs. The job looks up in Microsoft's monthly list which CVEs the KB fixes, and rates the finding by the worst one.
- **The severity is never changed**, and an Impact text that a person wrote is left alone.
- **Findings without a CVE** (end-of-life software, certificates, hardening) get no priority. An end-of-life Windows version still needs attention, although it has no `priority` tag.

## What leaves your network

Only downloads. The job fetches complete public lists and compares them on the server, so no host name, software list or CVE of yours is sent to anybody. The server needs HTTPS to:

| Host | List |
|---|---|
| `www.cisa.gov` (or its mirror `raw.githubusercontent.com`) | Known exploited vulnerabilities |
| `epss.empiricalsecurity.com` | EPSS scores |
| `gitlab.com` | Exploit-DB index (about 11 MB) |
| `api.msrc.microsoft.com` | Microsoft security updates (about 25 MB for each month) |

If a list cannot be downloaded, the saved copy is used for up to 7 days. After that the job stops and changes nothing, because a missing list would make exploited vulnerabilities look harmless.

## Install

`setup.sh` of [defectdojo/server](../README.md) does everything: it creates the DefectDojo user `vulnagent-enrich`, installs the job and starts the first run. On a server that already runs, update the folder and run `setup.sh` again ([how](../README.md#update-an-existing-installation)).

Run it now, with new copies of all lists: *Configuration → CVE Data → Check CVEs now* in DefectDojo (administrators only), or on the server:

```bash
sudo -u enrich-dojo /usr/local/sbin/enrich-dojo --fresh
```

A run without `--fresh`, like the daily one, uses the lists that were downloaded in the last 20 hours, and for older months of Microsoft's list those of the last 7 days.

See what the last run did:

```bash
journalctl -u enrich-dojo -n 40
```

See what a run would change, without changing anything:

```bash
sudo -u enrich-dojo /usr/local/sbin/enrich-dojo --dry-run
```

After that open **Findings → Open findings** in DefectDojo and filter on the tag `priority-1`.

Settings are in `/etc/enrich-dojo/enrich.json`. `setup.sh` sets the address, the key and its own CA there each time it runs, and keeps everything else that you change.

### Another organization

The job works in *Linux servers*, *Windows servers*, *Windows endpoints* and every organization that you add with `./setup.sh --organization "Site B servers"`.

### A DefectDojo that was not set up with setup.sh

Create the job's user in the folder with DefectDojo's `docker-compose.yml`. It is not staff and can only see and change what is in the organizations in the list. This prints the token.

```bash
sudo docker compose exec -T uwsgi python manage.py shell <<'PY'
from dojo.models import Dojo_User, Product_Type
from rest_framework.authtoken.models import Token
u, new = Dojo_User.objects.get_or_create(username="vulnagent-enrich", defaults={"is_active": True})
if new:
    u.set_unusable_password()
    u.save()
for name in ["Windows servers", "Windows endpoints", "Linux servers"]:
    Product_Type.objects.get_or_create(name=name)[0].authorized_users.add(u)
print("token:", Token.objects.get_or_create(user=u)[0].key)
PY
```

Then install the job. Leave out `--ca` if the certificate comes from a public CA.

```bash
sudo DD_API_TOKEN=<token> sh defectdojo/server/enrich/install-enrich.sh --url https://<host>:8443 --ca my-ca.crt
```

## Report files

The same data can be added to a report file, for a portal or a SIEM that does not read from DefectDojo:

```bash
python3 defectdojo/server/enrich/enrich-dojo.py --file latest.json -o enriched.json
```

Every finding with a CVE gets an `enrichment` object. The enriched file is not meant for importing into DefectDojo.

```json
{"priority": 1, "exploited": true, "kev": true, "kev_date": "2026-12-16", "ransomware": false,
 "epss": 0.80786, "epss_percentile": 0.99639, "public_exploit": false, "exploit_likely": true,
 "cves": ["CVE-2026-145705"], "reasons": ["Known to be exploited (CISA KEV): CVE-2026-145705"]}
```

## Limits

- Microsoft's list says which CVEs a KB fixes in any product, so a finding can count a CVE of a neighbouring Windows version that shares the KB.
- A cumulative update also contains earlier months' fixes, but Microsoft lists only the CVEs that are new in it. A machine that missed several months can be worse off than the finding shows.
- Exploit-DB does not have every public exploit. No `public-exploit` tag does not mean that there is none.

## Looking up one CVE from Claude

For questions about a single CVE there is a pinned version of cve-mcp-server for your workstation: [cve-mcp/README.md](../../cve-mcp/README.md).
