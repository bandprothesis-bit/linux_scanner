# DefectDojo server for VulnAgent (Docker)

A ready-to-run DefectDojo for the Linux and Windows agents: one folder, one command. It is DefectDojo's own Docker Compose setup, prepared for production:

- **Pinned version:** DefectDojo 3.5.200, with the PostgreSQL 18 and Valkey images that release uses. Upgrades happen when you change `DD_VERSION`.
- **No default passwords:** `setup.sh` writes random secrets to `.env`. Compose refuses to start without them; DefectDojo's own file falls back to secrets that are public.
- **HTTPS out of the box:** a certificate from a local CA that `setup.sh` creates, and your own certificate if you add one (see [Your own certificate](#your-own-certificate)). Port 8080 redirects to 8443.
- **API user for the agents:** `vulnagent`, which can upload into the groups (organizations) *Linux servers*, *Windows servers* and *Windows endpoints* and creates one asset per machine there. Its API key is printed at the end.
- **CVE data on every finding:** a daily job marks which vulnerabilities attackers already use, with data from CISA, EPSS, Exploit-DB and Microsoft (see [CVE data](#cve-data)).
- **Images from Docker Hub.** DefectDojo's file pulls through `registry.defectdojo.com`, which logs each pull with your IP address for DefectDojo's sales contact.
- **Ready for production use:** health checks, restart after a reboot, log rotation, and `backup.sh` and `restore.sh`.
- **VulnAgent logo, no Pro promotions:** the VulnAgent logo replaces DefectDojo's. To show your own, put it in `branding/`. The sidebar links *Support* and *Upgrade to Pro*, the Pro banner and the GitHub star prompt are hidden (see [Your logo and menu](#your-logo-and-menu)).

## What you need

- A Linux VM: Ubuntu Server 24.04 LTS or Debian 13 is easiest. 4 vCPU, 8 GB RAM, 50 GB disk. A fixed IP address or a DNS name.
- Docker Engine with the Compose plugin. `setup.sh --install-docker` installs both on Ubuntu and Debian 13. On other systems, follow [Docker's install guide](https://docs.docker.com/engine/install/). On Debian 12 too: its `docker-compose` package is the old version 1.
- Internet access to Docker Hub on the first start (about 1.5 GB of images). For a server without internet, see [Server without internet access](#server-without-internet-access).
- Inbound TCP 8443 (HTTPS) from the machines and the browsers, and 8080 if you want the redirect.

## Install

Copy this folder (`defectdojo/server`) to the server, for example to `/opt/defectdojo`, then run:

```bash
cd /opt/defectdojo && sudo ./setup.sh --install-docker --host dojo.example.local
```

`--host` is the name or IP address that the agents and browsers use. `setup.sh` also puts the server's own IP addresses into the certificate, so both the name and the IP work.

It takes 5 to 10 minutes the first time. At the end it prints:

```text
DefectDojo 3.5.200 is running: https://dojo.example.local:8443
  Admin:     admin / <password>   (also in .env; change it after the first login)
  Agent key: <40 characters>   (user vulnagent; print it again with ./setup.sh --agent-token)
  CA:        /opt/defectdojo/defectdojo-ca.crt   (copy it to the agents, see README.md)
  CVE data:  first run started, then every day at about 06:30   (log: journalctl -u enrich-dojo)
```

Log in at that address as `admin`. The browser warns about the certificate until you trust `defectdojo-ca.crt` on your PC: double-click it, *Install Certificate*, *Local Machine*, *Trusted Root Certification Authorities*. Or use your own certificate (see [Your own certificate](#your-own-certificate)).

For a closed lab network without HTTPS, use `sudo ./setup.sh --host 10.0.0.5 --http`, which serves plain HTTP on 8080. The API keys then cross the network in clear text.

Running `setup.sh` again is safe: it keeps `.env`, the certificate and the API keys, starts whatever isn't running, installs the CVE data job if it is missing, and prints the summary again.

## Update an existing installation

To get a newer version of this folder on a server that already runs, copy the new files over the old ones and run `setup.sh` again. The copy replaces only the files of this repository: `.env`, `ca/`, `certs/`, `backups/`, your logo and the database stay.

```bash
sudo /opt/defectdojo/backup.sh
```

```bash
curl -fsSL https://github.com/bandprothesis-bit/linux_scanner/archive/refs/heads/defectdojo.tar.gz | sudo tar xz -C /opt/defectdojo --strip-components=3 --no-same-owner linux_scanner-defectdojo/defectdojo/server
```

```bash
cd /opt/defectdojo && sudo ./setup.sh
```

## Connect the agents

Copy the CA certificate from the server to your PC, and from there to the machines. Any user of the server can read this copy. The CA's key stays in `ca/`, which only root can open.

```bash
scp <user>@dojo.example.local:/opt/defectdojo/defectdojo-ca.crt .
```

Use the `https://...:8443` address directly. The agents don't follow the redirect from 8080: a redirected upload arrives as an empty request.

**Linux** (see [../README.md](../README.md)):

```bash
sudo DD_API_TOKEN=<agent key> sh defectdojo/install.sh --url https://dojo.example.local:8443
```

```bash
sudo cp defectdojo-ca.crt /etc/vulnagent/defectdojo-ca.crt
```

Then set `"ca_file": "/etc/vulnagent/defectdojo-ca.crt"` in `/etc/vulnagent/defectdojo.json`, before the first upload. The Defender connector uses the same `ca_file` setting in its config.

**Windows** (see [../../windows/README.md](../../windows/README.md)): trust the CA first, in an administrator PowerShell:

```powershell
Import-Certificate -FilePath .\defectdojo-ca.crt -CertStoreLocation Cert:\LocalMachine\Root
$env:DD_API_TOKEN = '<agent key>'; .\install.ps1 -Url https://dojo.example.local:8443
```

For many machines, distribute `defectdojo-ca.crt` with Group Policy (*Computer Configuration → Policies → Windows Settings → Security Settings → Public Key Policies → Trusted Root Certification Authorities*), or with an Intune *Trusted certificate* profile.

The CA can sign certificates for any name, so keep `ca/ca.key` on the server only. It never leaves the `ca` folder and isn't mounted into any container.

After its first upload, each machine appears under *Assets → All Assets*, in the group *Linux servers* or *Windows servers*, or in the one chosen when the agent was installed. *Windows endpoints* is there for PCs: enter it as the group in the MSI, or use `install.ps1 -ProductType "Windows endpoints"`. Open a machine's *Engagements* tab to see its scan (`vulnagent`), hardening check (`hardening`) and AI agent scan (`ai-agents`) separately. To see the AI agent findings of all machines, open *Findings → AI-Agents*. For the others, bookmark a tag filter, for example `https://dojo.example.local:8443/finding/open?tags=hardening`.

DefectDojo 3 calls products *assets* and product types *organizations*. `setup.sh` makes its pages say *Groups* instead of *Organizations*: where this guide or `--organization` says organization, look for *Group* on the pages. The API and the agents' settings keep the old names (`product_type`, `product_name`, `-ProductType`).

### Move a machine to another organization

Change the organization on the asset's *Edit* page. The machine keeps uploading into the same asset, with its history. For an organization the agents don't use yet, first let them in, once per organization: `sudo ./setup.sh --organization "Site B servers"`. Until then their uploads fail with HTTP 403.

The agent recognizes its own asset by the DefectDojo test that it uploaded into last time. If it has no record of that (it never uploaded with this agent version, or its data folder was deleted), the upload fails with HTTP 400 and the log says why: set `product_type` in the machine's `defectdojo.json` to the new organization. This also keeps two machines with the same name in different organizations apart: the second one gets the same error, and needs its own `product_name`.

## Daily operation

Run these in the folder, as root.

| To do this | Run |
|---|---|
| See what runs | `docker compose ps` |
| Logs | `docker compose logs --tail 100 uwsgi` (or `nginx`, `celeryworker`, `initializer`) |
| Stop, start | `docker compose down`, `docker compose up -d` (data is kept in Docker volumes) |
| Restart after changing `.env` | `docker compose up -d` |
| Reset the admin password | `docker compose exec uwsgi ./manage.py changepassword admin` |
| Print the agents' API key again | `./setup.sh --agent-token` |
| Let the agents upload into another organization | `./setup.sh --organization "Site B servers"` (created if missing) |
| Replace the agents' API key | `./setup.sh --new-agent-token` (the old one stops working) |
| New server certificate from the local CA (it lasts 825 days) | `./setup.sh --renew-cert` |
| Use your own certificate, or renew it | *Configuration → Server Certificate* in DefectDojo (see [Your own certificate](#your-own-certificate)) |
| Set up Ask VulnAgent | *Configuration → Ask VulnAgent* in DefectDojo, or `./ask.sh` (see [Ask VulnAgent](#ask-vulnagent)) |
| Set up emails, or send a test email | *Configuration → SMTP Settings* in DefectDojo, or `./email.sh`, `./email.sh --test` (see [Email notifications](#email-notifications)) |
| Apply a new logo from `branding/` | `./setup.sh --branding` |

DefectDojo restarts by itself after a reboot.

## CVE data

**Check now:** administrators (superusers) open *Configuration → CVE Data* in DefectDojo and press *Check CVEs now*. The job then downloads all four lists again (Microsoft, CISA KEV, EPSS and Exploit-DB), compares them with the open findings and shows for each list whether a new copy arrived. This usually takes a minute or two. It rates the findings that are there already: to look for new vulnerabilities on a machine, use *Actions → Scan now* on its page first.

`setup.sh` installs a job on this server that runs every day at about 06:30, after the agents' uploads. It compares the open findings with public lists and adds the tags `priority-1`, `priority-2` or `priority-3`, the EPSS score, whether the vulnerability is known to be exploited, and the reasons. For a missing Windows update it looks up which CVEs the update fixes. To see what to patch first, open *Findings → Open findings* with the tag `priority-1`.

It only downloads complete lists, so nothing about your machines leaves the network. The server needs HTTPS to the hosts in [enrich/README.md](enrich/README.md), which also explains the tags and the settings.

| To do this | Run |
|---|---|
| Run it now, with new copies of all lists | *Configuration → CVE Data → Check CVEs now* in DefectDojo |
| Run it now, with the lists of the last 20 hours | `systemctl start enrich-dojo` (the first run takes a few minutes) |
| See what it did | `journalctl -u enrich-dojo -n 40` |
| See when it runs next | `systemctl list-timers enrich-dojo.timer` |
| Remove it and keep it off | `./setup.sh --no-cve-data` |
| Turn it on again | set `CVE_DATA=true` in `.env`, then `./setup.sh` |

The job has its own user on the server (`enrich-dojo`, without any rights) and its own DefectDojo user (`vulnagent-enrich`), which can only work in the organizations that the agents upload into.

The button works through the folder `/var/lib/enrich-dojo`: DefectDojo's container can write one file there, `request`, which holds nothing but a random number. systemd watches it (`enrich-dojo.path`) and starts the job. The page can't start anything else on the server. Who pressed the button is in `docker compose logs uwsgi | grep vulnagent_cve`.

## Email notifications

DefectDojo sends no emails until you tell it which mail server to use. As an administrator (superuser), open *Configuration → SMTP Settings*, enter the mail server, the sign-in, the sender and the recipient, and click *Save and send test email*. Nothing is saved unless the mail server accepts the test email. After that, email notifications are on, without a restart.

`email.sh` does the same from the command line. It asks the same questions, and both change the same settings:

```bash
sudo ./email.sh
```

The password is stored in DefectDojo's database, encrypted with `DD_CREDENTIAL_AES_256_KEY` from `.env`. It is never shown again. To send it to another server, port or user name, you have to type it again.

| Mail server | What to enter |
|---|---|
| Company mail server or relay | Its name and port. Many accept mail from known servers without a user name: leave it empty, and ask the administrator to allow this server's IP address. If a relay inside your network has no certificate from a public CA, answer `none` for the encryption. That works only without a user name. |
| Microsoft 365, relay (no password) | Your domain's MX name, for example `contoso-com.mail.protection.outlook.com`, port 25, `starttls`, no user name. It needs a static public IP address and [a connector for it](https://learn.microsoft.com/exchange/mail-flow-best-practices/how-to-set-up-a-multifunction-device-or-application-to-send-email-using-microsoft-365-or-office-365#configure-an-ip-address-based-connector-for-smtp-relay) in the Exchange admin center. |
| Microsoft 365, mailbox and password | `smtp.office365.com`, port 587. Only for now: Microsoft switches password sign-in off [from the end of January 2027](https://techcommunity.microsoft.com/blog/exchange/reminder-smtp-auth-basic-authentication-will-be-disabled-by-default-soon/4583078). An administrator can exempt a mailbox until March 31, 2027. |
| Gmail, Google Workspace | `smtp.gmail.com`, port 587, the full address, and an [app password](https://support.google.com/accounts/answer/185833) instead of the normal one. App passwords need 2-Step Verification, and an organization can turn them off. |

Use a separate mailbox for this, not a personal one: its password is in every backup, together with the key that decrypts it.

These emails go to the address you entered:
- **After a scan:** the new, reactivated and closed findings, with their severity and links, most severe first. A scan that changed nothing sends no email.
- **When a risk acceptance expires,** or is about to.
- **When a finding passes its deadline (SLA):** one email per machine, every morning, from 3 days before to 7 days after the deadline. This is off at first. To switch it on, tick *Enable Finding SLA's* and *Enable Notify SLA's Breach for active Findings* in *Configuration → System Settings*. DefectDojo's bell then shows an alert for each of these findings too. A finding that was reported while *Enable Finding SLA's* was off has no deadline until it is saved again.

DefectDojo can't limit the emails to one severity. To choose other events, open *Configuration → Notifications* and select the scope *System*. For several recipients use a group address, or let each person tick *mail* in their own notification settings: they get emails about the machines they may see, at the address in their DefectDojo profile. They can change that address themselves only when *Enable user profile for writing* is ticked in *System Settings*.

| To do this | Run |
|---|---|
| Send another test email | *Send another test email* on the page, `./email.sh --test`, or `./email.sh --test name@example.com` |
| Change the server, password, sender or recipient | the page, or `./email.sh` again |
| Stop all emails and forget the password | *Turn off and forget the password* on the page, or `./email.sh --off` |
| See why an email didn't arrive | `docker compose logs --tail 200 celeryworker` |

On a server where an earlier version of `email.sh` set up the emails, they keep working after an update: the mail server is then still in `.env` (`DD_EMAIL_URL`), and the page shows it. What you save on the page replaces it. Running `./email.sh` or `./email.sh --off` also takes the old password out of `.env`.

## Ask VulnAgent

*Ask VulnAgent* in the menu answers questions like "What should we fix first this week, and why?" or "Which machines have a vulnerable OpenSSL?", in any language. An AI model reads the data in this DefectDojo for it. It is **off** until you give it an AI service: the address and the key come from the gateway in [`ask-gateway/`](../ask-gateway/README.md), which one Azure subscription runs for many DefectDojo servers.

As an administrator (superuser), enter both under *Configuration → Ask VulnAgent*, or on the command line:

```bash
sudo ./ask.sh
```

For many servers, without questions:

```bash
sudo ./ask.sh --url https://ADDRESS/default/models/anthropic/v1/messages --key-file customer-a.key
```

- **What leaves this server:** the question, and what is looked up to answer it: machine names, software and versions, vulnerabilities and settings. Without a question, nothing is sent. The model may run outside the EU.
- **It can only read.** The model can ask this server for six fixed lookups (`extra_settings/vulnagent_lookups.py`). It can't change a finding, start a scan or an update, run a command, or open an address. For that, administrators use the tab *Actions* of a machine.
- **Who can ask:** administrators only, until you tick *Every user may ask*. Each person gets answers only about the machines that they may see in DefectDojo.
- **Texts in findings can't give it orders that matter.** They come from the scanned machines, so somebody could hide instructions for the model in one. The worst that can do is make an answer wrong. Links and images of the model are not shown.
- **Answers can be wrong.** Above each answer you see what was looked up, and the machines and findings in it are links. Open them before you act.
- **Limits:** 50 questions for each person and 300 in total each day; change them on the settings page. The gateway adds a budget for each month.
- **Log:** *All questions and answers* on the settings page shows who asked what, the lookups, the answer and the tokens, for a year. A conversation can be continued for 30 days.

| To | Do this |
|---|---|
| Test it | `./ask.sh --test`, or *Test and save* on the page |
| See if it is on, and how much it is used | `./ask.sh --status` |
| Use a proxy | `./ask.sh ... --proxy http://proxy.example.com:3128`, or on the page |
| Switch it off and forget the key | `./ask.sh --off`, or *Turn off and forget the key* on the page |
| See why it doesn't answer | the message on the page, then `docker compose logs --tail 200 uwsgi` |

The key is stored encrypted in the database, and is never shown again. If you change the address or the proxy, enter the key again: so nobody can have the stored one sent to a server of their own.

## Actions on machines

Administrators (superusers) see the tab **Actions** on the page of each machine: *Scan now*, *Install security updates*, *Restart*, *Run hardening check*, *Apply safe hardening* and *Undo safe hardening*. The [Windows agent](../../windows/README.md#actions-from-defectdojo) from version 1.2.0 on asks every 5 minutes whether something waits for it, does it, and reports the result. Nothing connects to the machines, and only these six actions exist. The last two need version 1.4.0 of the agent.

- The page says when the agent last asked. For a machine with an older agent, or with Linux, it says that and the buttons are off. Install the new `vulnagent.msi` over the old agent: it keeps the server, group and key.
- The **log** below the buttons says who asked for what and when, when the agent started and finished it, and the result. *Actions on all machines* at the bottom shows it for every machine, also for deleted ones. It is in the database, so also in the backups. DefectDojo's own log has it as well: `docker compose logs uwsgi | grep vulnagent_actions`.
- **Safe hardening** changes only settings that nobody notices: *Which settings?* below its button lists them, and [what they are and what is left out](../../windows/README.md#safe-hardening) is explained with the agent. Each run, and each undo, has a **report** in the log: every setting with its value before and after, what was set already, what was left out and why. *Print or save as PDF* is at the top of it. Reports stay in the database, also when the machine is deleted.
- An action that waits can be cancelled. A restart expires after 1 hour, the others after 24 hours, so a computer that was off doesn't restart by surprise.

**One key for all agents.** Whoever has the key of the user `vulnagent` can't start an action. They can take away an action that waits for another machine, or report a false result for it, so the log shows what an agent *said*. If a machine is lost or broken into, replace the key: `sudo ./setup.sh --new-agent-token`, then update the agents. And whoever signs in as an administrator can restart every machine: give superuser rights to few people, and turn on multi-factor sign-in if your identity provider has it.

## Backups

```bash
sudo ./backup.sh
```

This writes `backups/<date>-<time>/` while DefectDojo keeps running:
- `database.dump`: the PostgreSQL database, with the encrypted mail password, the encrypted key and the questions of Ask VulnAgent, and the log of the actions.
- `media.tar.gz`: uploaded files.
- `config.tar.gz`: `.env` with the secrets, the certificates, the CA and your logo (`branding/`).
- `VERSION`: the DefectDojo version.

Backups older than 14 days are deleted (`--keep 30` to change that). `--dir /mnt/backup` writes them somewhere else.

Every night, at 02:00:

```bash
echo '0 2 * * * root /opt/defectdojo/backup.sh >> /var/log/defectdojo-backup.log 2>&1' | sudo tee /etc/cron.d/defectdojo-backup
```

Copy the backups to another machine as well. They contain the secrets, so keep them private.

**Restore**, on the same server or a new one: copy this folder and the backup there, then:

```bash
sudo ./restore.sh backups/20261117-020000
```

It replaces the database and the uploaded files, after you confirm. On a new server without `.env`, it takes `.env`, the certificates and the CA from the backup. That way the secrets match the database, and the agents keep trusting the server, as long as its name stays the same. It runs the DefectDojo version the backup was made with. On a new server, run `sudo ./setup.sh` once afterwards: it installs the CVE data job, which isn't in the backup.

## Upgrade

DefectDojo releases often: see [its releases](https://github.com/DefectDojo/django-DefectDojo/releases). To upgrade:

1. Back up: `sudo ./backup.sh`.
2. Set the new version in `.env`, for example `DD_VERSION=3.6.0`.
3. Download and restart with `setup.sh`. It keeps `.env` and the certificate, and also renews the copy of the stylesheet that hides the *Support* links, which belongs to one version:

```bash
sudo ./setup.sh
```

The `initializer` container applies the database changes before DefectDojo starts; `setup.sh` waits for it. If you upgrade with `docker compose pull && docker compose up -d` instead, run `sudo ./setup.sh --branding` afterwards. If a release changes the PostgreSQL or Valkey image in DefectDojo's own `docker-compose.yml`, change it here too. Major PostgreSQL versions need a dump and restore, which is what `backup.sh` and `restore.sh` do.

## System Settings on a new installation

A new installation starts with these options of *Configuration → System Settings* unchecked. DefectDojo itself starts with half of them on:

- **Integrations and notifications:** vulnerability Id as a JIRA label, GitHub, Slack, Microsoft Teams, mail and webhook notifications. Saving the *SMTP Settings* page ticks *Enable mail notifications*.
- **Verified status:** the four *Enforce Verified Status* options. Metrics and grades then count every finding, not only verified ones.
- **False positives:** false positive history and retroactive false positive history.
- **Assets and engagements:** asset tag inheritance, benchmarks, similar findings, engagement auto-close, endpoint metadata import, tracked files, finding groups, calendar.
- **SLA:** finding SLAs and the four SLA notification options. No deadlines are shown or calculated.
- **Other:** anonymous survey responses, users editing their own profile, table-based filtering and sorting, CVSS3 and CVSS4 display.

The VulnAgent pages (*Vulnerable Endpoints*, *Findings Groups*, the reports) work the same without them. What you tick later stays: `setup.sh` unchecks them only once, on the first installation. An update leaves the settings of an existing server alone. To uncheck them there too:

```bash
sudo ./setup.sh --uncheck-settings
```

*Enable mail notifications* stays on if a mail server is set up.

## Your logo and menu

DefectDojo has no setting for its logo, and its sidebar always shows *Support* and *Upgrade to Pro*. `setup.sh` changes both by mounting files over the ones in the web container, with a `docker-compose.override.yml` that it writes itself.

Without files of your own it shows the VulnAgent logo from `branding/default/`. To use yours:

1. Put your logo in `branding/` as `logo.svg` or `logo.png` (the wide logo, shown 20 pixels high in the header and on the login page). Optionally add `symbol.svg`/`.png` (the square logo in the footer) and `favicon.svg`/`.png` (the browser tab). A PNG is wrapped into an SVG automatically. To take the logo from an older DefectDojo server where it was set up by hand:

   ```bash
   sudo scp <user>@<old-server>:~/django-DefectDojo/branding/logo.svg /opt/defectdojo/branding/logo.svg
   ```

2. Apply it. Only the web container restarts:

   ```bash
   cd /opt/defectdojo && sudo ./setup.sh --branding
   ```

3. Reload DefectDojo with **Ctrl+F5**: browsers keep logos in their cache.

What is hidden, and how to bring it back:

| Item | Hidden by | To show it again |
|---|---|---|
| DefectDojo's own logo | the files in `branding/`, or else in `branding/default/` | `BRANDING_VULNAGENT=false` in `.env`, without files of your own in `branding/`, then `./setup.sh --branding` |
| Sidebar links *Support* and *Upgrade to Pro* | a CSS rule in a copy of `datatables-dd.css` | `BRANDING_HIDE_SUPPORT=false` in `.env`, then `./setup.sh --branding` |
| Pro banner and *Book a Pro demo* in the user menu | `DD_OS_MESSAGE_ENABLED=False` | set it to `True` in `.env`, then `docker compose up -d` |
| GitHub star prompt | `DD_GITHUB_STAR_PROMPT_ENABLED=False` | set it to `True` in `.env`, then `docker compose up -d` |

The *Status* of the agents' engagements shows the date of the last scan, for example *Scanned Dec. 27, 2026*. DefectDojo itself says *In Progress* for as long as an engagement can receive scans, even when every scan was uploaded. An old date means that the machine stopped reporting. This is only the text on the pages: the engagements stay active, and the filters and the API still call them *In Progress*. It applies to the engagements `vulnagent`, `hardening`, `ai-agents` and `defender` that the agents create, and to any other that was created with the agents' key. Those that people create keep their own status, and so does one that you set to *On Hold* or *Completed*.

*Vulnerable Endpoints* in the menu lists the machines that have open Critical or High vulnerabilities, the ones with the most Critical first, with links to those findings. The agents report machines and findings, not endpoints, so DefectDojo's own list there stays empty. The page reads the findings each time it opens: a machine leaves the list when a new scan no longer finds its last Critical or High one, or when you close it, accept its risk or mark it as a false positive. An old date under *Last scan* means that the machine stopped reporting, so its row may be out of date. Hardening findings are not counted: they are settings to tighten, not vulnerabilities; see them with the tag filter `hardening`. *Known exploited* comes from the daily CVE job ([enrich/README.md](enrich/README.md)) and stays 0 without it. Each user sees only the machines of their organizations. This link replaces DefectDojo's *Endpoints* menu; its other pages still open by their address: `/endpoint`, `/endpoint/host`, `/endpoint/host/vulnerable` and, for administrators, `/endpoint/migrate`.

*Findings → Open, All* and *Closed Findings Groups* show a short report with one row for each group of machines, the one with the most Critical first: its machines, its findings by severity, how many of them are known to be exploited, how many are hardening, and the date of the last scan. Each number links to those findings, and equals DefectDojo's own *Open*, *All* or *Closed Findings* page for that group. So AI agent and hardening findings are included, unlike on *Vulnerable Endpoints*. Each user sees only their own machines there. In DefectDojo a *finding group* is something else, a set of findings that somebody put together by hand; the agents make none, which is why these pages were empty. Such sets still appear, below the report.

*Reports* has three ready-made reports, above DefectDojo's *Report Builder*. Each opens with one click, reads the findings at that moment, and becomes a PDF with *Print or save as PDF*:

| Report | What it holds |
|---|---|
| *Executive Report* | For management: the overall risk, open vulnerabilities by severity, what to do first, what is known to be exploited, the groups and the machines most at risk. |
| *Group Report* | The same for one group, with all its machines and the main findings of each one at risk. Choose the group at the top; it opens with the one most at risk. |
| *High-Risk Machines* | Every machine with an open Critical or High vulnerability, or with one that is known to be exploited, and the fix for each. For all groups or one. |

The reports count like *Vulnerable Endpoints*: hardening findings, accepted risks and false positives are left out, and Critical and High per machine are the same numbers. Unlike that page, a machine also counts as high-risk when its only urgent vulnerability is a Medium or Low one that is known to be exploited. The end of each report says how it counts and how many findings it leaves out. The risk of a machine is the severity of its worst open vulnerability, and Critical if one of them is known to be exploited; that comes from the daily CVE job, and the report says so when the job has not run. Machines that were not scanned in the last 7 days are named at the top. Each user gets a report on their own machines only, so sign in with an account that sees all of a customer's machines, and only those, before you make a report for that customer. A saved PDF holds no links to this server. The numbers for these limits are at the top of `extra_settings/vulnagent_reports.py`.

*Configuration → SMTP Settings* is described under [Email notifications](#email-notifications), *Server Certificate* under [Your own certificate](#your-own-certificate), *CVE Data* under [CVE data](#cve-data), *Ask VulnAgent* in the menu and in *Configuration* under [Ask VulnAgent](#ask-vulnagent).

*Findings → AI-Agents* is added by `setup.sh` as well: it lists the open findings with the tag `ai-agent`. So is *Machines* on the dashboard: the number of assets that the signed-in user may see. The dashboard no longer has the panel *Weekly activity, displayed by day, of findings you reported*. The browser tab says *VulnAgent* instead of *DefectDojo*, on the login page too. `setup.sh` also removes the text at the bottom of every page (version, documentation link, license and copyright lines) and leaves the logo there; the version is `DD_VERSION` in `.env`, and DefectDojo's license is in [its repository](https://github.com/DefectDojo/django-DefectDojo/blob/master/LICENSE.md). The *Engagements* menu keeps only *Active Engagements*; the other pages still open by their address, for example `/engagement/all`, `/test_type` or `/dev_env`. *Finding Templates* and the whole *Metrics* menu are hidden in the same way: their pages still open at `/template` and `/metrics?date=5&view=dashboard`, and each asset keeps its own *Metrics* tab. So are *Tool Type* and *Tool Configuration* in the *Configuration* menu (`/tool_type`, `/tool_config`): they connect DefectDojo to other products such as SonarQube, the agents don't use them, and DefectDojo 3.6 removes them. *Note Types* and *CI/CD Infrastructure* are hidden from that menu too (`/note_type`, `/cicd_infrastructure`), because the agents fill neither list. And so is *Add Asset* in the *Assets* menu, because the agents make their own assets; to add one by hand, use the wrench button on *All Assets*. The pages of an asset don't show *API Scan Configurations*, *Tools* and *Engagement Presets* in the *Settings* menu, the details *Lifecycle*, *Origin*, *User Records* and *Revenue* (they are still on the *Edit* page), and *SLA breach* among the notifications: *Configuration → Notifications* still has it, for all machines at once. Hidden is not off: what somebody had ticked for one asset before stays ticked. To undo all of these, put a `#` before the `_include(...)` line in `extra_settings/local_settings.py`, then run `sudo ./setup.sh`. They are applied again to each DefectDojo version at start, so an upgrade needs nothing extra.

**Findings can't be deleted**, so that the record of what was found stays complete. The trash button above the lists, *Delete* in the menus of the findings and *Delete* when findings are merged are gone, and the server refuses it for everybody, administrators included, on the pages and in the API, with a line in `docker compose logs uwsgi`. Close a finding instead, or mark it as a false positive or an accepted risk; the agents still close what a new scan no longer finds. Deleting a test, an engagement, an asset or a group still deletes the findings in it. If a finding has to go after all, for example because it holds a password, delete it on the server by the number in its address: `sudo docker compose exec uwsgi python manage.py shell -c "from dojo.models import Finding; Finding.objects.get(id=123).delete()"`.

The links are only hidden: the support page still opens if someone types its address. Your own files stay out of git (see `.gitignore`), and `backup.sh` saves them. If a `docker-compose.override.yml` of your own already exists, `setup.sh` leaves it alone and prints the lines to add to it. Details: [branding/README.md](branding/README.md).

## Your own certificate

As an administrator (superuser), open *Configuration → Server Certificate* with `https://` and upload:

- a `.pfx` or `.p12` file with its password, or
- the certificate (`.crt`, `.cer`, `.pem`), its private key, and the intermediate certificates if they came in a file of their own.

It is checked first: that the key belongs to it, its dates, names and purpose, and that no intermediate certificate is missing. DefectDojo then connects to its own web server, and goes back to the certificate from before if that doesn't answer with the new one. There is no restart, and the names in the certificate need no change in `.env` to work.

**Agents that are installed keep reporting.** The certificate that `setup.sh` made stays in use for every address that yours doesn't contain. Agents that connect to `https://<ip-address>:8443` see no difference when you add a certificate for `dojo.example.com`. The page lists the address that each machine used, and refuses a certificate that may cut machines off until you confirm it:

- The machine uses a name in your certificate, and no public CA made it. It has to trust your company's CA first, for example with Group Policy (see [Connect the agents](#connect-the-agents)).
- A Linux machine uses a name in your certificate, and its `/etc/vulnagent/defectdojo.json` names a `ca_file`. Remove that setting, or point it to the new CA.
- Your certificate contains an IP address. It is then used for every IP address, because a client that connects to one doesn't say which.

Windows machines without internet access may not know every public CA. Machines that haven't reported since this page exists are not in the list, so check them yourself.

New agents can use the name in your certificate, for example `https://dojo.example.com:8443`. With a public CA, they need no CA file. The name has to point to this server in your DNS. Links in emails and reports keep the address in `DD_SITE_URL`.

*Stop using your certificate* and *Go back to the previous certificate* undo a change. On the dashboard, administrators see a warning 30 days before your certificate ends. Renew it on the same page in time: machines that use it stop reporting on that day. Public CAs issue certificates for 200 days at most, and [for 100 days from March 15, 2027](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/).

Servers where `certs/nginx.crt` and `certs/nginx.key` were replaced by hand keep working: `setup.sh` never overwrites a certificate it didn't create. If a company CA issued that one, tell the CVE data job which: `sudo sh enrich/install-enrich.sh --ca company-ca.crt`.

## Server without internet access

On a machine with internet and Docker, in this folder (with any `.env`, for example one made by `setup.sh` there):

```bash
docker compose pull && docker save $(docker compose config --images) | gzip > defectdojo-images.tar.gz
```

Copy `defectdojo-images.tar.gz` and this folder to the server, then load the images and run setup:

```bash
gunzip -c defectdojo-images.tar.gz | sudo docker load
```

```bash
sudo ./setup.sh --host dojo.example.local --no-pull
```

Install Docker on that server from your own package mirror first; `--install-docker` needs the distribution's package servers.

## Settings (`.env`)

| Setting | Meaning |
|---|---|
| `DD_VERSION` | DefectDojo version (image tag). |
| `DD_IMAGE_REGISTRY` | `docker.io` (Docker Hub), or your own registry mirror. |
| `DD_HOSTNAME`, `DD_SITE_URL` | The server's name and address, used in links that DefectDojo sends. |
| `DD_ALLOWED_HOSTS` | Names and addresses DefectDojo answers to, separated by commas. Add a new name here. |
| `DD_CSRF_TRUSTED_ORIGINS` | The same names as `https://<name>:8443`. Add a new name here as well, or logging in through it fails. |
| `DD_HTTPS`, `DD_SECURE_COOKIES` | `true`/`True` for HTTPS (default); `false`/`False` for plain HTTP on 8080. |
| `DD_BIND_ADDRESS` | `0.0.0.0` listens on every address. Set one address to listen only there, for example `127.0.0.1` behind your own reverse proxy. |
| `DD_PORT`, `DD_TLS_PORT` | Published ports, 8080 and 8443. The redirect from 8080 always points to 8443. |
| `DD_ADMIN_*` | The admin account, created on the first start only. |
| `BRANDING_HIDE_SUPPORT` | `true` (default): hide the sidebar links *Support* and *Upgrade to Pro*. See [Your logo and menu](#your-logo-and-menu). |
| `BRANDING_VULNAGENT` | `true` (default): show the VulnAgent logo where `branding/` has no file of yours. `false`: DefectDojo's own. |
| `DD_OS_MESSAGE_ENABLED`, `DD_GITHUB_STAR_PROMPT_ENABLED` | `False` (default here; DefectDojo's own default is `True`): no Pro banner, *Book a Pro demo* link or GitHub star prompt. |
| `CVE_DATA` | `true` (default): install the daily job that adds CVE data. See [CVE data](#cve-data). |
| `DD_EMAIL_URL` | Only on servers where an earlier version of `email.sh` wrote it: the mail server and its password. The page *SMTP Settings* comes first. See [Email notifications](#email-notifications). |
| `DD_DATABASE_PASSWORD`, `DD_SECRET_KEY`, `DD_CREDENTIAL_AES_256_KEY` | Secrets. Don't change them after the first start: the database password is set once, and the AES key decrypts stored credentials. |

Python settings that have no variable go into `extra_settings/` (see the README there).

## Security notes

- **Docker bypasses the host firewall.** Ports that Docker publishes are not blocked by `ufw` or firewalld rules. To limit who can reach DefectDojo, use the network's firewall, a cloud security group, rules in iptables' `DOCKER-USER` chain, or `DD_BIND_ADDRESS`.
- **Rights of the `vulnagent` user.** It is an ordinary user without staff rights. It can see, add and change assets, engagements and findings in the organizations it belongs to, but not delete them, and it has no access to other organizations. If a machine with the key is lost, replace the key with `./setup.sh --new-agent-token`: the old key stops working at once. Then update the agents with the new one.
- **The mail password** can be used, but not read, by administrators (superusers) of DefectDojo: only they can open *SMTP Settings*, and the page never shows the password. The certificate of the mail server is always checked. The change is logged with the user's name, without the password: `docker compose logs uwsgi | grep vulnagent_mail`.
- **The private key of your own certificate** can be replaced, but not read, by administrators. It is not written to the disk of the DefectDojo container, which hands it to the web container through a folder in memory and can't read `certs/`. There it is a file like the key that `setup.sh` made, and `backup.sh` saves both. Changes are logged with the user's name: `docker compose logs uwsgi | grep vulnagent_certificate`.
- **The key of the AI service** is kept like the mail password: administrators can use or replace it, but not read it. What Ask VulnAgent can do and what it sends is under [Ask VulnAgent](#ask-vulnagent).
- **The admin password** printed by `setup.sh` is also in `.env`. Change it after the first login. The one in `.env` is only used on the very first start.
- **Changing the registry.** `DD_IMAGE_REGISTRY=registry.defectdojo.com` pulls through DefectDojo's registry instead. It avoids Docker Hub's rate limits, but logs your pulls.

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| `Bad Request (400)` in the browser | The name in the address bar isn't in `DD_ALLOWED_HOSTS`. Add it in `.env`, then `docker compose up -d`. |
| `502 Bad Gateway` for more than a few minutes | The web container has an old address of DefectDojo: `docker compose restart nginx`. If that doesn't help, read `docker compose logs --tail 60 uwsgi`. |
| `CSRF verification failed` when logging in | The address isn't in `DD_CSRF_TRUSTED_ORIGINS` (with `https://` and `:8443`). |
| `setup.sh`: `the initializer failed` | Read the log it prints. A full disk or too little memory are the usual causes. |
| `toomanyrequests` while downloading | Docker Hub's rate limit for anonymous downloads. Run `docker login` with a free Docker account, or use a registry mirror. |
| Agents: `certificate verify failed` / `could not establish trust relationship` | The agent doesn't trust `defectdojo-ca.crt` yet (see [Connect the agents](#connect-the-agents)), or the address they use isn't in the certificate. Add the name to `DD_ALLOWED_HOSTS`, then run `./setup.sh --renew-cert`. |
| Agents: `HTTP 405` or an empty upload | They use `http://...:8080`, which redirects. Use `https://...:8443`. |
